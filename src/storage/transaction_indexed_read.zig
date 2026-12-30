//! Storage-only view of the verified checkpoint. The supervisor owns the
//! unlinked file and cache lifetime. An arena can only borrow the read view.
//! Keeping custody and admission out of this module lets offline storage
//! tools authenticate bytes without importing the transaction service.
const std = @import("std");
const Io = std.Io;
const arena = @import("arena.zig");
const index = @import("transaction_checkpoint_index.zig");
const escrow = @import("transaction_escrow_file.zig");
const retention = @import("transaction_retention.zig");
const Digest = [32]u8;

const block_bytes = 4096;
const block_bits = 6;
const block_count = 1 << block_bits;
const Block = struct {
    start: u64,
    len: usize,
    bytes: [block_bytes]u8,
};

// A bounded read-ahead for clustered metadata. Large values split runs, so
// opening a small key never prefetches the intervening media. An ineligible
// shape stays on demand. A short read or failed authentication is an error.
const Compact = struct {
    const max_bytes = 512 * 1024;
    const max_runs = 16;
    const Run = struct { start: u64, base: usize, len: usize };

    pages: index.PackedIndex,
    runs: [max_runs]Run = undefined,
    count: usize = 0,
    data: []u8 = &.{},

    fn plan(self: *Compact, objects: usize) ?usize {
        var total: usize = 0;
        for (0..objects) |position| {
            const loc = self.pages.at(position);
            if (loc.len == 0 or loc.len > block_bytes) continue;
            if (loc.len > max_bytes - total) return null;
            const prev = if (self.count > 0) &self.runs[self.count - 1] else null;
            if (prev == null or prev.?.start + prev.?.len != loc.offset) {
                if (self.count == max_runs) return null;
                self.runs[self.count] = .{ .start = loc.offset, .base = total, .len = 0 };
                self.count += 1;
            }
            self.runs[self.count - 1].len += @intCast(loc.len);
            total += @intCast(loc.len);
        }
        return total;
    }

    fn slice(self: *const Compact, start: u64, len: usize) ?[]const u8 {
        if (len == 0) return &.{};
        for (self.runs[0..self.count]) |run| {
            if (start < run.start) return null;
            const relative = start - run.start;
            if (relative >= run.len) continue;
            if (len > run.len - relative) return null;
            return self.data[run.base + @as(usize, @intCast(relative)) ..][0..len];
        }
        return null;
    }

    fn load(a: std.mem.Allocator, h: *State) !?Compact {
        const pages = try index.PackedIndex.load(a, h.io, h.escrow_file.file, h.seal) orelse return null;
        var packed_view = Compact{ .pages = pages };
        errdefer packed_view.deinit(a);
        const objects = std.math.cast(usize, h.stats.objects) orelse return error.RetentionLimit;
        const size = packed_view.plan(objects) orelse {
            packed_view.deinit(a);
            return null;
        };
        packed_view.data = try a.alloc(u8, size);
        for (packed_view.runs[0..packed_view.count]) |run| {
            const dest = packed_view.data[run.base..][0..run.len];
            if (try h.escrow_file.file.readPositionalAll(h.io, dest, run.start) != dest.len) return error.Corrupt;
        }
        for (0..objects) |position| {
            const loc = pages.at(position);
            if (loc.len > block_bytes) continue;
            const bytes = packed_view.slice(loc.offset, @intCast(loc.len)) orelse return error.Corrupt;
            if (!std.meta.eql(arena.blake3Multihash(bytes), pages.hashAt(position))) return error.Corrupt;
        }
        return packed_view;
    }

    fn deinit(self: *Compact, a: std.mem.Allocator) void {
        if (self.data.len != 0) {
            std.crypto.secureZero(u8, self.data);
            a.rawFree(self.data, .of(u8), @returnAddress());
        }
        self.pages.deinit(a);
    }
};

pub const State = struct {
    io: Io,
    escrow_file: escrow.File,
    seal: index.Seal,
    stats: retention.Limits,
    mutex: Io.Mutex = .init,
    pages: *index.Cache,
    blocks: []Block,
    compact: ?Compact = null,
    /// Borrowed only for an exclusive offline proof. No live reader shares
    /// the view until the proof has released its inventory.
    inventory: ?*std.DynamicBitSetUnmanaged = null,

    pub fn init(a: std.mem.Allocator, io: Io, held: escrow.File, seal: index.Seal, limits: retention.Limits) !State {
        if (!std.meta.eql(try index.stats(seal), limits)) return error.Corrupt;
        const pages = try a.create(index.Cache);
        errdefer a.destroy(pages);
        pages.* = .{};
        const blocks = try a.alloc(Block, block_count);
        for (blocks) |*block| block.len = 0;
        return .{ .io = io, .escrow_file = held, .seal = seal, .stats = limits, .pages = pages, .blocks = blocks };
    }

    /// One installation per live descriptor. Readers copy from the cache
    /// under the same lock used for ordinary index and block cache fills.
    pub fn prefetch(self: *State, a: std.mem.Allocator) !bool {
        self.mutex.lockUncancelable(self.io);
        defer self.mutex.unlock(self.io);
        try self.escrow_file.check(self.io);
        if (self.compact != null) return true;
        var candidate = try Compact.load(a, self);
        errdefer if (candidate) |*value| value.deinit(a);
        try self.escrow_file.check(self.io);
        self.compact = candidate;
        return candidate != null;
    }

    /// The issuer closes the file, including on an aborted initialization.
    pub fn deinit(self: *State, a: std.mem.Allocator) void {
        if (self.compact) |*value| value.deinit(a);
        std.crypto.secureZero(u8, std.mem.sliceAsBytes(self.blocks));
        a.free(self.blocks);
        std.crypto.secureZero(u8, std.mem.asBytes(self.pages));
        a.destroy(self.pages);
        std.crypto.secureZero(u8, std.mem.asBytes(self));
    }

    pub fn borrow(self: *State) *Reader {
        return @ptrCast(self);
    }
};

pub const Reader = opaque {
    fn owner(self: *Reader) *State {
        return @ptrCast(@alignCast(self));
    }

    fn file(self: *Reader) Io.File {
        return self.owner().escrow_file.file;
    }

    pub fn locate(self: *Reader, hash: arena.Hash) !?index.Location {
        const h = self.owner();
        try h.escrow_file.check(h.io);
        h.mutex.lockUncancelable(h.io);
        defer h.mutex.unlock(h.io);
        var ordinal: u64 = undefined;
        const found = if (h.compact) |*value|
            value.pages.locate(hash, &ordinal)
        else
            try index.locateRankedCached(h.io, self.file(), h.seal, hash, h.pages, &ordinal);
        const loc = found orelse return null;
        if (ordinal >= h.stats.objects) return error.Corrupt;
        if (h.inventory) |visited| {
            if (ordinal >= visited.capacity()) return error.Corrupt;
            visited.set(@intCast(ordinal));
        }
        if (loc.offset > h.stats.bytes or loc.len > h.stats.bytes - loc.offset) return error.Corrupt;
        return loc;
    }

    // A cold worker typically follows scattered addresses. Cache small
    // objects by exact position without fetching their unrelated neighbors.
    // Large streaming reads remain outside the cache. Nothing borrows a
    // cache slice beyond the lock, including on an error path.
    fn readAt(self: *Reader, start: u64, dest: []u8) !void {
        const h = self.owner();
        if (start > h.stats.bytes or dest.len > h.stats.bytes - start) return error.Corrupt;
        if (dest.len == 0) return;
        if (dest.len > block_bytes) {
            if (try self.file().readPositionalAll(h.io, dest, start) != dest.len) return error.Corrupt;
            return;
        }
        h.mutex.lockUncancelable(h.io);
        defer h.mutex.unlock(h.io);
        if (h.compact) |*value| {
            if (value.slice(start, dest.len)) |cached| {
                @memcpy(dest, cached);
                return;
            }
        }
        const slot = (start *% 0x9e3779b97f4a7c15) >> (64 - block_bits);
        const block = &h.blocks[@intCast(slot)];
        if (block.len != dest.len or block.start != start) {
            block.len = 0;
            if (try self.file().readPositionalAll(h.io, block.bytes[0..dest.len], start) != dest.len) return error.Corrupt;
            block.start = start;
            block.len = dest.len;
        }
        @memcpy(dest, block.bytes[0..dest.len]);
    }

    /// The caller already reserved the complete size. Even a range read
    /// authenticates all bytes. A null destination asks for verification
    /// only and never allocates an object-sized scratch buffer.
    pub fn read(self: *Reader, hash: arena.Hash, loc: index.Location, start: u64, out: ?[]u8) !void {
        if (hash[0] != 0x1e or hash[1] != 0x20 or start > loc.len or loc.offset > self.owner().stats.bytes or
            loc.len > self.owner().stats.bytes - loc.offset) return error.Corrupt;
        const dest: []u8 = out orelse &.{};
        if (dest.len > loc.len - start) return error.InvalidRange;
        if (dest.len == loc.len) {
            try self.readAt(loc.offset, dest);
            if (!std.meta.eql(arena.blake3Multihash(dest), hash)) return error.Corrupt;
        } else {
            var scratch: [64 * 1024]u8 = undefined;
            defer std.crypto.secureZero(u8, &scratch);
            var digest = std.crypto.hash.Blake3.init(.{});
            var off: u64 = 0;
            while (off < loc.len) {
                const n: usize = @intCast(@min(scratch.len, loc.len - off));
                try self.readAt(loc.offset + off, scratch[0..n]);
                digest.update(scratch[0..n]);
                const lo = @max(off, start);
                const hi = @min(off + n, start + dest.len);
                if (lo < hi) @memcpy(dest[@intCast(lo - start)..@intCast(hi - start)], scratch[@intCast(lo - off)..@intCast(hi - off)]);
                off += n;
            }
            var actual: Digest = undefined;
            digest.final(&actual);
            if (!std.mem.eql(u8, &actual, hash[2..])) return error.Corrupt;
        }
        try self.owner().escrow_file.check(self.owner().io);
    }
};

test "transaction checkpoint read-ahead respects its byte limit and never hides corruption" {
    const t = std.testing;
    const a = t.allocator;
    const io = t.io;
    var tmp = t.tmpDir(.{});
    defer tmp.cleanup();
    const Source = struct {
        snapshot: *const retention.Snapshot,
        damage: bool,
        seal: index.Seal = undefined,

        fn write(self: *@This(), file: Io.File) !void {
            self.seal = try index.build(t.allocator, t.io, file, self.snapshot);
            if (self.damage) try file.writePositionalAll(t.io, &.{0xff}, 0);
        }
    };
    for ([_]usize{ 1, 128, 129 }) |count| {
        var builder = retention.Builder.init(a, .{ .objects = count, .bytes = block_bytes * count });
        defer builder.deinit();
        var data = [_]u8{0} ** block_bytes;
        for (0..count) |i| {
            data[0] = @intCast(i);
            try builder.put(arena.blake3Multihash(&data), &data);
        }
        const snapshot = try builder.finish();
        defer snapshot.release();
        var source = Source{ .snapshot = snapshot, .damage = count == 1 };
        const held = try escrow.create(io, tmp.dir, &source, Source.write);
        defer held.close(io);
        var state = try State.init(a, io, held, source.seal, snapshot.stats());
        defer state.deinit(a);
        if (source.damage) {
            try t.expectError(error.Corrupt, state.prefetch(a));
            try t.expect(state.compact == null);
            continue;
        }
        var visited = try std.DynamicBitSetUnmanaged.initEmpty(a, count);
        defer visited.deinit(a);
        state.inventory = &visited;
        defer state.inventory = null;
        try t.expectEqual(count == 128, try state.prefetch(a));
        try t.expectEqual(0, visited.count());
        const reader = state.borrow();
        const item = snapshot.at(count - 1).?;
        for (0..2) |_| {
            const location = (try reader.locate(item.hash)).?;
            var out: [1]u8 = undefined;
            try reader.read(item.hash, location, 0, &out);
            try t.expectEqual(item.bytes[0], out[0]);
        }
        try t.expectEqual(1, visited.count());
        try t.expect(visited.isSet(count - 1));
    }
}
