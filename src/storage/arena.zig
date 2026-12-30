//! Content-addressed blob arena implementing GROVE SPEC sections 1 and 2.
//! Whole-file reads authenticate the entire blob; chunked reads authenticate
//! selected groups against a Bao outboard. Format-2 metadata is address-bound.
//! Callers serialize ordinary Arena calls (C ABI engine mutex). RetainedReader
//! alone may read concurrently; it never borrows writer state or fault counters.
const std = @import("std");
const Io = std.Io;
const loose = @import("transaction_loose.zig");
const faultio = @import("grove_fault_io.zig");
pub const blake3_wide = @import("blake3_wide.zig");
const Allocator = std.mem.Allocator;
pub const metadata = @import("grove_arena_meta.zig");
pub const chunked = @import("grove_chunk.zig");
pub const uring_sync = @import("uring_sync.zig");
pub const pack = @import("arena_pack.zig");

pub const SealedMeta = struct { key_id: []const u8, bucketed_size: u64 };

pub const Hash = [34]u8;
pub const Range = chunked.Range;
pub const Options = struct {
    transaction: ?loose.Profile = null,
    max_blob_bytes: u64 = 256 * 1024 * 1024,
    sync: bool = true,
    redaction: bool = true,
    /// Required to create/read kind-12 roots; callers supply FORMAT's UUID.
    store_id: ?[16]u8 = null,
    /// RK-03a: how `commitGroup` issues its grouped fsyncs (tests force each path).
    group_sync: uring_sync.Mode = .auto,
    /// RK-06b: grouped `put`s of blobs up to 1 MiB go into one pack frame per `commitGroup`
    /// (one append + one sync). false = the RK-03a file path. Reads always handle both layouts.
    pack: bool = false,
    /// Pack segment roll threshold (format constant 64 MiB; tests lower it to exercise rolls).
    pack_segment_bytes: u64 = pack.segment_limit,
};
/// RK-03a: a group that reaches this many unsynced temp files syncs and publishes them early
/// (bounded descriptors); durability is only ever earlier than requested, never later.
pub const group_max_pending: usize = 256;

pub fn blake3Multihash(bytes: []const u8) Hash {
    var hash: Hash = undefined;
    hash[0..2].* = .{ 0x1e, 0x20 };
    if (bytes.len >= blake3_wide.wide_threshold) {
        blake3_wide.hash(bytes, hash[2..34]);
    } else {
        std.crypto.hash.Blake3.hash(bytes, hash[2..34], .{});
    }
    return hash;
}
pub fn sha256Multihash(bytes: []const u8) Hash {
    var hash: Hash = undefined;
    hash[0..2].* = .{ 0x12, 0x20 };
    std.crypto.hash.sha2.Sha256.hash(bytes, hash[2..34], .{});
    return hash;
}
pub fn hexName(hash: Hash) [68]u8 {
    return std.fmt.bytesToHex(hash, .lower);
}
fn blobPath(hash: Hash) [71]u8 {
    const hex = hexName(hash);
    var path: [71]u8 = undefined;
    path[0..2].* = hex[4..6].*;
    path[2] = '/';
    path[3..].* = hex;
    return path;
}
fn syncDirectory(dir: Io.Dir, io: Io) !void {
    const file = try dir.openFile(io, ".", .{ .allow_directory = true });
    defer file.close(io);
    try file.sync(io);
}
pub const Arena = struct {
    allocator: Allocator,
    io: Io,
    dir: Io.Dir,
    options: Options,
    fault: faultio.State = .{},
    // Independent of mutation/publication: never held across a writer syscall.
    // Arena address, io and options remain stable from open through close.
    read_gate: Io.Mutex = .init,
    read_drained: Io.Condition = .init,
    read_pins: usize = 0,
    read_closing: bool = false,
    /// RK-03a grouped sync state (writer-only, serialized like every other mutation).
    syncer: uring_sync.Syncer = .{},
    group: ?Group = null,
    /// RK-06b pack state (heap: stable for `ReadSource`); null when `packs/` is absent and
    /// `options.pack` is off.
    packs: ?*pack.Pack = null,

    /// Blobs `put` while a group is open: written to their temp file, not yet synced or renamed.
    pub const Group = struct {
        pending: std.ArrayList(Pending) = .empty,
        /// Distinct shard directories to sync at commit (new blobs and dedup hits).
        shards: std.ArrayList([2]u8) = .empty,
        /// RK-06b: blobs for the frame of this group (owned copies, write order).
        framed: std.ArrayList(pack.Blob) = .empty,

        const Pending = struct { temp: [20]u8, path: [71]u8, hash: Hash, file: Io.File, renamed: bool = false };

        fn noteShard(g: *Group, a: Allocator, shard: [2]u8) !void {
            for (g.shards.items) |have| if (std.mem.eql(u8, &have, &shard)) return;
            try g.shards.append(a, shard);
        }
        /// Closes every temp file and deletes those not renamed into place.
        fn release(g: *Group, arena: *Arena) void {
            for (g.pending.items) |p| {
                p.file.close(arena.io);
                if (!p.renamed) arena.dir.deleteFile(arena.io, &p.temp) catch {};
            }
            g.pending.clearRetainingCapacity();
            g.shards.clearRetainingCapacity();
            for (g.framed.items) |b| arena.allocator.free(b.bytes);
            g.framed.clearRetainingCapacity();
        }
        fn deinit(g: *Group, arena: *Arena) void {
            g.release(arena);
            g.pending.deinit(arena.allocator);
            g.shards.deinit(arena.allocator);
            g.framed.deinit(arena.allocator);
        }
    };

    pub fn open(allocator: Allocator, io: Io, parent: Io.Dir, name: []const u8, options: Options) !Arena {
        try parent.createDirPath(io, name);
        if (options.sync) {
            // Flush every level, including entries left unsynced by an earlier open.
            var components = std.fs.path.componentIterator(name);
            for (0..name.len) |_| {
                const component = components.next() orelse break;
                const level = try parent.openDir(io, component.path, .{});
                defer level.close(io);
                try syncDirectory(level, io);
            }
            try syncDirectory(parent, io);
        }
        const dir = try parent.openDir(io, name, .{});
        errdefer dir.close(io);
        const packs = try pack.Pack.load(allocator, io, dir, .writer, options.sync, options.pack_segment_bytes, options.pack);
        return .{ .allocator = allocator, .io = io, .dir = dir, .options = options, .packs = packs };
    }
    /// Exclusive writer access required. Existing views may finish on other
    /// threads; no new capture may begin after owner destruction starts.
    pub fn close(self: *Arena) void {
        self.abortGroup();
        self.syncer.deinit();
        self.drainReaders();
        if (self.packs) |p| p.deinit();
        self.dir.close(self.io);
    }

    // ---- RK-03a grouped publication ----------------------------------------------------------
    /// Opens a group: until `commitGroup`/`abortGroup`, `put` writes each new blob to its own temp
    /// file without syncing or renaming it. Only `put` participates; other mutators refuse.
    pub fn beginGroup(self: *Arena) error{GroupActive}!void {
        if (self.group != null) return error.GroupActive;
        self.group = .{};
    }
    /// Durability order, all before returning success: (i) fsync every group temp file
    /// (one io_uring batch, or the sequential loop), (ii) rename each into place, (iii) fsync each
    /// distinct shard directory once and the arena directory once (one batch). Any error returns
    /// unchanged; temps not renamed are deleted, renamed blobs stay (unreferenced, as in `put`).
    /// The group is closed either way.
    pub fn commitGroup(self: *Arena) !void {
        return self.commitGroupFramed(.{});
    }
    /// RK-06b: as `commitGroup`; the group's framed blobs are appended as one frame carrying `ctx`
    /// (2.1 steps 3b-3d) after the loose part is published. Returns only after S1 succeeded.
    pub fn commitGroupFramed(self: *Arena, ctx: pack.Context) !void {
        var g = self.group orelse return error.NoGroup;
        self.group = null;
        defer g.deinit(self);
        try self.publishGroup(&g);
        if (g.framed.items.len != 0) try self.packs.?.append(self.dir, faultio.link(&self.fault), ctx, g.framed.items);
    }
    /// Discards an open group (no-op without one): temp files are closed and deleted.
    pub fn abortGroup(self: *Arena) void {
        var g = self.group orelse return;
        self.group = null;
        g.deinit(self);
    }
    fn publishGroup(self: *Arena, g: *Group) !void {
        const link = faultio.link(&self.fault);
        const mode = self.options.group_sync;
        if (self.options.sync and g.pending.items.len != 0) {
            const files = try self.allocator.alloc(Io.File, g.pending.items.len);
            defer self.allocator.free(files);
            for (g.pending.items, files) |p, *file| file.* = p.file;
            try self.syncer.syncAll(self.io, mode, link, .file_sync, files);
        }
        try g.shards.ensureUnusedCapacity(self.allocator, g.pending.items.len);
        for (g.pending.items) |*p| {
            try faultio.boundary(link, .parent_create);
            try self.dir.createDirPath(self.io, p.path[0..2]);
            try faultio.rename(link, self.io, self.dir, &p.temp, &p.path, false);
            p.renamed = true;
            try g.noteShard(self.allocator, p.path[0..2].*);
        }
        if (!self.options.sync or g.shards.items.len == 0) return;
        // Shards first, the arena directory last (the sequential order of `put`).
        const dirs = try self.allocator.alloc(Io.File, g.shards.items.len + 1);
        defer self.allocator.free(dirs);
        var opened: usize = 0;
        defer for (dirs[0..opened]) |d| d.close(self.io);
        for (g.shards.items) |shard| {
            const sub = try self.dir.openDir(self.io, &shard, .{});
            defer sub.close(self.io);
            dirs[opened] = try sub.openFile(self.io, ".", .{ .allow_directory = true });
            opened += 1;
        }
        dirs[opened] = try self.dir.openFile(self.io, ".", .{ .allow_directory = true });
        opened += 1;
        try self.syncer.syncAll(self.io, mode, link, .directory_sync, dirs);
    }
    /// Group branch of `put` after the chunk-store dedup: a current blob only joins the dir syncs.
    fn putGrouped(self: *Arena, g: *Group, bytes: []const u8, hash: Hash) !Hash {
        const path = blobPath(hash);
        if (self.packedLoc(hash) != null) return hash; // durable since its frame commit point
        if (self.options.pack and bytes.len <= pack.max_blob_bytes) {
            for (g.framed.items) |b| if (std.mem.eql(u8, &b.hash, &hash)) return hash;
            if (try self.hasLoose(hash)) {
                if (try self.existingBlobCurrent(hash, bytes)) {
                    if (self.options.sync) try g.noteShard(self.allocator, path[0..2].*);
                    return hash;
                }
                // A damaged loose copy: reads take the loose branch first, so heal it on the
                // file path below (rename over it), exactly as RK-03a does.
            } else {
                if (!pack.fits(pack.max_owner_bytes, g.framed.items, bytes.len)) {
                    // Frame bound reached: append what we have now (durability only earlier).
                    try self.packs.?.append(self.dir, faultio.link(&self.fault), .{}, g.framed.items);
                    for (g.framed.items) |b| self.allocator.free(b.bytes);
                    g.framed.clearRetainingCapacity();
                }
                try g.framed.ensureUnusedCapacity(self.allocator, 1);
                g.framed.appendAssumeCapacity(.{ .hash = hash, .bytes = try self.allocator.dupe(u8, bytes) });
                return hash;
            }
        }
        if (try self.hasLoose(hash)) {
            if (try self.existingBlobCurrent(hash, bytes)) {
                if (self.options.sync) try g.noteShard(self.allocator, path[0..2].*);
                return hash;
            }
            // The blob on disk is corrupt; the group replaces it via rename.
        }
        if (g.pending.items.len >= group_max_pending) {
            try self.publishGroup(g);
            g.release(self);
        }
        try g.pending.ensureUnusedCapacity(self.allocator, 1);
        var random: [8]u8 = undefined;
        self.io.random(&random);
        var temp: [20]u8 = undefined;
        temp[0..4].* = "tmp-".*;
        temp[4..].* = std.fmt.bytesToHex(random, .lower);
        const file = try self.dir.createFile(self.io, &temp, .{ .exclusive = true });
        errdefer {
            file.close(self.io);
            self.dir.deleteFile(self.io, &temp) catch {};
        }
        try faultio.writeAs(faultio.link(&self.fault), self.io, file, .metadata_write, .arena, bytes, 0);
        g.pending.appendAssumeCapacity(.{ .temp = temp, .path = path, .hash = hash, .file = file });
        return hash;
    }
    pub fn drainReaders(self: *Arena) void {
        self.read_gate.lockUncancelable(self.io);
        defer self.read_gate.unlock(self.io);
        self.read_closing = true;
        self.read_drained.broadcast(self.io);
        while (self.read_pins != 0) self.read_drained.waitUncancelable(self.io, &self.read_gate);
    }
    /// The lifetime gate protects admission and a pin only. Descriptor opening,
    /// authentication and allocation happen after unlocking; close waits for
    /// the pin even when preparation is still in progress.
    pub fn retainReader(self: *Arena, expected_store: [16]u8) !RetainedReader {
        if (self.options.transaction) |profile| if (profile.batch != null or profile.replay_cache != null) return error.InvalidProfile;
        var source: ReadSource = undefined;
        {
            self.read_gate.lockUncancelable(self.io);
            defer self.read_gate.unlock(self.io);
            if (self.read_closing) return error.Closed;
            const actual = self.options.store_id orelse return error.IdentityMismatch;
            if (!std.mem.eql(u8, &actual, &expected_store)) return error.IdentityMismatch;
            if (self.read_pins == std.math.maxInt(usize)) return error.LimitExceeded;
            source = .{ .io = self.io, .dir = self.dir, .options = self.options, .packs = self.packs };
            self.read_pins += 1;
        }
        errdefer self.releaseReadPin(source.io);
        source.dir = try source.dir.openDir(source.io, ".", .{});
        return .{ .owner = self, .source = source };
    }
    fn releaseReadPin(self: *Arena, io: Io) void {
        self.read_gate.lockUncancelable(io);
        defer self.read_gate.unlock(io);
        std.debug.assert(self.read_pins != 0);
        self.read_pins -= 1;
        if (self.read_pins == 0) self.read_drained.broadcast(io);
    }
    fn chunkStore(self: *Arena) chunked.Store {
        return .{ .allocator = self.allocator, .io = self.io, .dir = self.dir, .uuid = self.options.store_id orelse .{0} ** 16, .sync = self.options.sync, .max_blob_bytes = self.options.max_blob_bytes, .fault = faultio.link(&self.fault) };
    }
    pub fn putChunked(self: *Arena, bytes: []const u8) !Hash {
        if (bytes.len > self.options.max_blob_bytes) return error.BlobTooLarge;
        const hash = blake3Multihash(bytes);
        if (try self.has(hash)) {
            const got = try self.get(self.allocator, hash, null);
            defer self.allocator.free(got);
            if (try self.chunkStore().has(hash)) try self.chunkStore().syncPublished(hash);
            return hash;
        }
        return self.chunkStore().put(bytes);
    }
    /// True only for names put/putSealed create: `tmp-` + 16 lowercase hex.
    pub fn isOrphanTempName(name: []const u8) bool {
        if (name.len != 20 or !std.mem.startsWith(u8, name, "tmp-")) return false;
        for (name[4..]) |c| switch (c) {
            '0'...'9', 'a'...'f' => {},
            else => return false,
        };
        return true;
    }
    /// Deletes temp files and rootless chunk directories left by interrupted puts.
    /// The caller must hold the store owner LOCK, so no live put can own any of them.
    /// Only exact temp-file names and exact rootless chunk-directory names are removed.
    pub fn removeOrphanTemps(self: *Arena) !usize {
        const root = try self.dir.openDir(self.io, ".", .{ .iterate = true });
        defer root.close(self.io);
        var removed: usize = try self.chunkStore().removeOrphans();
        var iterator = root.iterate();
        while (try iterator.next(self.io)) |entry| {
            if (entry.kind != .file or !isOrphanTempName(entry.name)) continue;
            root.deleteFile(self.io, entry.name) catch |err| switch (err) {
                error.FileNotFound => continue,
                else => return err,
            };
            removed += 1;
        }
        if (removed != 0 and self.options.sync) try faultio.syncDir(faultio.link(&self.fault), self.io, self.dir, .directory_sync);
        return removed;
    }
    pub const InventoryPage = struct {
        addresses: []Hash,
        more: bool,
        pub fn deinit(self: InventoryPage, a: Allocator) void {
            a.free(self.addresses);
        }
    };
    fn hexAddress(name: []const u8) !Hash {
        if (name.len != 68) return error.Corrupt;
        for (name) |c| switch (c) {
            '0'...'9', 'a'...'f' => {},
            else => return error.Corrupt,
        };
        var hash: Hash = undefined;
        _ = std.fmt.hexToBytes(&hash, name) catch return error.Corrupt;
        if (hash[0] != 0x1e or hash[1] != 0x20) return error.Corrupt;
        return hash;
    }
    fn offerAddress(selected: []Hash, count: *usize, hash: Hash, after: []const u8) void {
        if (std.mem.order(u8, &hash, after) != .gt) return;
        var i: usize = 0;
        while (i < count.* and std.mem.order(u8, &selected[i], &hash) == .lt) : (i += 1) {}
        if (i < count.* and std.mem.eql(u8, &selected[i], &hash)) return;
        if (i == selected.len) return;
        const end = @min(count.*, selected.len - 1);
        std.mem.copyBackwards(Hash, selected[i + 1 .. end + 1], selected[i..end]);
        selected[i] = hash;
        count.* = @min(count.* + 1, selected.len);
    }
    /// Read-only exclusive byte cursor, canonical address order. Directory walks
    /// retain at most limit+1 addresses, independent of inventory size. Callers
    /// hold the owner/engine lock across the complete walk. Temps, seal sidecars
    /// and rootless chunk staging are never published inventory entries.
    pub fn inventory(self: *Arena, a: Allocator, after: []const u8, limit: u32) !InventoryPage {
        if (limit == 0 or limit > 1024 or after.len > 512) return error.InvalidScan;
        const selected = try a.alloc(Hash, @as(usize, limit) + 1);
        defer a.free(selected);
        var count: usize = 0;
        const root = try self.dir.openDir(self.io, ".", .{ .iterate = true, .follow_symlinks = false });
        defer root.close(self.io);
        var it = root.iterate();
        while (try it.next(self.io)) |entry| {
            if (isOrphanTempName(entry.name)) {
                if (entry.kind != .file) return error.Corrupt;
                continue;
            }
            if (entry.name.len == 76 and std.mem.endsWith(u8, entry.name, ".chunked")) {
                const hash = try hexAddress(entry.name[0..68]);
                if (entry.kind != .directory) return error.Corrupt;
                const dir = try root.openDir(self.io, entry.name, .{ .follow_symlinks = false });
                defer dir.close(self.io);
                const stat = dir.statFile(self.io, "root", .{ .follow_symlinks = false }) catch |err| switch (err) {
                    error.FileNotFound => continue, // unpublished staging
                    else => return err,
                };
                if (stat.kind != .file or stat.size > 65585) return error.Corrupt;
                var bytes: [65585]u8 = undefined;
                const file = try dir.openFile(self.io, "root", .{ .follow_symlinks = false });
                defer file.close(self.io);
                const n: usize = @intCast(stat.size);
                if (try faultio.readAll(.arena, self.io, file, bytes[0..n], 0) != n) return error.Corrupt;
                const published = try chunked.decodeRoot(bytes[0..n], self.options.store_id orelse .{0} ** 16, hash);
                if (published.total_len > self.options.max_blob_bytes) return error.Corrupt;
                offerAddress(selected, &count, hash, after);
                continue;
            }
            if (self.packs != null and std.mem.eql(u8, entry.name, pack.dir_name) and entry.kind == .directory) continue;
            if (entry.name.len != 2 or entry.kind != .directory) return error.Corrupt;
            for (entry.name) |c| switch (c) {
                '0'...'9', 'a'...'f' => {},
                else => return error.Corrupt,
            };
            const shard = try root.openDir(self.io, entry.name, .{ .iterate = true, .follow_symlinks = false });
            defer shard.close(self.io);
            var files = shard.iterate();
            while (try files.next(self.io)) |item| {
                if (item.kind != .file) return error.Corrupt;
                const sidecar = std.mem.endsWith(u8, item.name, ".sealed");
                const temp = std.mem.endsWith(u8, item.name, ".redact.tmp");
                const name = if (sidecar) item.name[0 .. item.name.len - 7] else if (temp) item.name[0 .. item.name.len - 11] else item.name;
                const hash = try hexAddress(name);
                if (!std.mem.eql(u8, entry.name, name[4..6])) return error.Corrupt;
                if (sidecar) {
                    const meta = (try self.sealedMeta(a, hash)) orelse return error.Corrupt;
                    a.free(meta.key_id);
                    if (!try self.has(hash)) return error.Corrupt;
                } else if (!temp) offerAddress(selected, &count, hash, after);
            }
        }
        if (self.packs) |p| {
            const packed_addresses = try p.addresses(a);
            defer a.free(packed_addresses);
            for (packed_addresses) |hash| offerAddress(selected, &count, hash, after);
        }
        return .{ .addresses = try a.dupe(Hash, selected[0..@min(count, limit)]), .more = count > limit };
    }
    /// Null for ordinary/chunked live objects; NotFound for absent objects.
    /// A partially redacted chunked object reports its link too. Multiple group
    /// links must agree: the kind-3 row has exactly one ciphertext address.
    /// Valid per-group redactions with different links cannot be represented;
    /// refuse UnrepresentableRedaction instead of inventing a whole-blob link.
    pub fn redactionLink(self: *Arena, hash: Hash) !?Hash {
        const path = blobPath(hash);
        const file = self.dir.openFile(self.io, &path, .{ .follow_symlinks = false }) catch |err| switch (err) {
            error.FileNotFound => return self.chunkRedactionLink(hash),
            else => return err,
        };
        defer file.close(self.io);
        return self.readRedaction(file, (try file.stat(self.io)).size, hash);
    }
    fn chunkRedactionLink(self: *Arena, hash: Hash) !?Hash {
        const dir = self.dir.openDir(self.io, &chunked.path(hash), .{ .follow_symlinks = false }) catch |err| switch (err) {
            error.FileNotFound => return error.NotFound,
            else => return err,
        };
        defer dir.close(self.io);
        const root_stat = dir.statFile(self.io, "root", .{ .follow_symlinks = false }) catch |err| switch (err) {
            error.FileNotFound => return error.NotFound,
            else => return err,
        };
        if (root_stat.kind != .file) return error.Corrupt;
        const raw = dir.readFileAlloc(self.io, "root", self.allocator, .limited(65585)) catch |err| switch (err) {
            error.FileNotFound => return error.NotFound,
            error.StreamTooLong => return error.Corrupt,
            else => return err,
        };
        defer self.allocator.free(raw);
        const root = try chunked.decodeRoot(raw, self.options.store_id orelse .{0} ** 16, hash);
        if (root.total_len > self.options.max_blob_bytes) return error.Corrupt;
        const count = if (root.total_len == 0) 1 else (root.total_len - 1) / chunked.group_size + 1;
        var link: ?Hash = null;
        var index: u64 = 0;
        while (index < count) : (index += 1) {
            const group_name = try chunked.groupName(index);
            const group_stat = try dir.statFile(self.io, &group_name, .{ .follow_symlinks = false });
            if (group_stat.kind != .file) return error.Corrupt;
            const start = index * chunked.group_size;
            const got = self.chunkStore().get(self.allocator, hash, .{ .start = start, .end = start }) catch |err| switch (err) {
                error.Redacted => {
                    const group = try dir.openFile(self.io, &group_name, .{ .follow_symlinks = false });
                    defer group.close(self.io);
                    const target = (try self.readRedaction(group, (try group.stat(self.io)).size, hash)) orelse return error.Corrupt;
                    if (link) |prior| {
                        if (!std.mem.eql(u8, &prior, &target)) return error.UnrepresentableRedaction;
                    }
                    link = target;
                    continue;
                },
                else => return err,
            };
            self.allocator.free(got);
        }
        return link;
    }
    pub fn has(self: *Arena, hash: Hash) !bool {
        if (try self.hasLoose(hash)) return true;
        if (self.packedLoc(hash) != null) return true;
        return self.chunkStore().has(hash);
    }
    fn hasLoose(self: *Arena, hash: Hash) !bool {
        const path = blobPath(hash);
        const file = self.dir.openFile(self.io, &path, .{}) catch |err| switch (err) {
            error.FileNotFound => return false,
            else => return err,
        };
        file.close(self.io);
        return true;
    }
    /// RK-06b: where a packed copy of `hash` lives (published frames only), or null.
    pub fn packedLoc(self: *Arena, hash: Hash) ?pack.Loc {
        const p = self.packs orelse return null;
        return p.lookup(hash);
    }
    /// A redaction refuses before healing. Identical content is retained;
    /// an ordinary damaged blob can still be healed by its authentic bytes.
    fn existingBlobCurrent(self: *Arena, hash: Hash, bytes: []const u8) !bool {
        const path = blobPath(hash);
        const file = try self.dir.openFile(self.io, &path, .{});
        defer file.close(self.io);
        const size = (try file.stat(self.io)).size;
        if (try self.readRedaction(file, size, hash) != null) return error.Redacted;
        if (size != bytes.len) return false;
        var buffer: [64 * 1024]u8 = undefined;
        var offset: usize = 0;
        while (offset < size) {
            const chunk = @min(@as(usize, buffer.len), size - offset);
            if (try faultio.readAll(.arena, self.io, file, buffer[0..chunk], offset) != chunk) return false;
            if (!std.mem.eql(u8, buffer[0..chunk], bytes[offset..][0..chunk])) return false;
            offset += chunk;
        }
        return true;
    }
    /// RS-03: open an existing arena without creating, sweeping or syncing anything.
    pub fn openReadOnly(allocator: Allocator, io: Io, parent: Io.Dir, name: []const u8, options: Options) !Arena {
        var o = options;
        o.sync = false;
        o.pack = false;
        const dir = try parent.openDir(io, name, .{});
        errdefer dir.close(io);
        const packs = try pack.Pack.load(allocator, io, dir, .read_only, false, o.pack_segment_bytes, false);
        return .{ .allocator = allocator, .io = io, .dir = dir, .options = o, .packs = packs };
    }
    /// Admission hint for profiles restricted to loose, immutable blobs.
    /// The caller still authenticates the bytes and enforces the read limit.
    pub fn looseBlobSize(self: *const Arena, hash: Hash) !u64 {
        if (self.options.transaction) |profile| {
            if (try profile.staged(hash, self.options.max_blob_bytes)) |bytes| return bytes.len;
            if (try profile.verifyIndexed(hash, self.options.max_blob_bytes)) |len| return len;
            const object = loose.openObserved(self.io, self.dir, hash, self.options.max_blob_bytes, profile) catch |err| switch (err) {
                error.NotFound => return error.Corrupt,
                else => return err,
            };
            defer object.file.close(self.io);
            try object.confirm(self.io);
            return object.stat.size;
        }
        const path = blobPath(hash);
        const info = self.dir.statFile(self.io, &path, .{ .follow_symlinks = false }) catch |err| switch (err) {
            error.FileNotFound => return error.Corrupt,
            else => return err,
        };
        if (info.kind != .file or info.size > self.options.max_blob_bytes) return error.Corrupt;
        return info.size;
    }

    pub fn put(self: *Arena, bytes: []const u8) !Hash {
        try faultio.reserve(faultio.link(&self.fault));
        if (bytes.len > self.options.max_blob_bytes) return error.BlobTooLarge;
        if (self.options.transaction != null) return loose.put(self, bytes);
        const hash = blake3Multihash(bytes);
        if (self.group) |*g| for (g.pending.items) |p| {
            if (std.mem.eql(u8, &p.hash, &hash)) return hash; // same bytes already in this group
        };
        if (try self.chunkStore().has(hash)) {
            const got = try self.chunkStore().get(self.allocator, hash, null);
            defer self.allocator.free(got);
            try self.chunkStore().syncPublished(hash);
            return hash;
        }
        if (self.group) |*g| return self.putGrouped(g, bytes, hash);
        if (self.packedLoc(hash) != null) return hash; // durable since its frame commit point
        if (try self.hasLoose(hash)) {
            if (try self.existingBlobCurrent(hash, bytes)) {
                if (self.options.sync) {
                    const path = blobPath(hash);
                    const shard = try self.dir.openDir(self.io, path[0..2], .{});
                    defer shard.close(self.io);
                    try faultio.syncDir(faultio.link(&self.fault), self.io, shard, .directory_sync);
                    try faultio.syncDir(faultio.link(&self.fault), self.io, self.dir, .directory_sync);
                }
                return hash;
            }
            // The blob on disk is corrupt; fall through and replace it via rename.
        }
        var random: [8]u8 = undefined;
        self.io.random(&random);
        var temp: [20]u8 = undefined;
        temp[0..4].* = "tmp-".*;
        temp[4..].* = std.fmt.bytesToHex(random, .lower);
        const file = try self.dir.createFile(self.io, &temp, .{ .exclusive = true });
        defer file.close(self.io);
        defer self.dir.deleteFile(self.io, &temp) catch {};
        try faultio.writeAs(faultio.link(&self.fault), self.io, file, .metadata_write, .arena, bytes, 0);
        if (self.options.sync) try faultio.sync(faultio.link(&self.fault), self.io, file, .file_sync);
        const path = blobPath(hash);
        try faultio.boundary(faultio.link(&self.fault), .parent_create);
        try self.dir.createDirPath(self.io, path[0..2]);
        try faultio.rename(faultio.link(&self.fault), self.io, self.dir, &temp, &path, false);
        if (self.options.sync) {
            const shard = try self.dir.openDir(self.io, path[0..2], .{});
            defer shard.close(self.io);
            try faultio.syncDir(faultio.link(&self.fault), self.io, shard, .directory_sync);
            try faultio.syncDir(faultio.link(&self.fault), self.io, self.dir, .directory_sync);
        }
        return hash;
    }
    /// Incremental writer with the publication semantics of `put` and no
    /// whole-blob buffer: peak extra memory is a constant plus the largest chunk.
    pub const Stream = struct {
        arena: *Arena,
        file: ?Io.File,
        temp: [20]u8,
        hasher: std.crypto.hash.Blake3,
        size: u64 = 0,
        /// Set when the blob limit was crossed: the temp file is already gone.
        dead: bool = false,

        pub fn write(self: *Stream, chunk: []const u8) !void {
            if (self.dead) return error.BlobTooLarge;
            const total = std.math.add(u64, self.size, chunk.len) catch return error.BlobTooLarge;
            if (total > self.arena.options.max_blob_bytes) {
                self.discard();
                self.dead = true;
                return error.BlobTooLarge;
            }
            if (chunk.len == 0) return;
            const file = self.file.?;
            try faultio.write(faultio.link(&self.arena.fault), self.arena.io, file, .metadata_write, chunk, self.size);
            self.hasher.update(chunk);
            self.size = total;
        }
        fn discard(self: *Stream) void {
            if (self.file) |file| {
                file.close(self.arena.io);
                self.arena.dir.deleteFile(self.arena.io, &self.temp) catch {};
                self.file = null;
            }
        }
        /// Closes and removes the temporary file; the stream must not be used again.
        pub fn abort(self: *Stream) void {
            self.discard();
        }
        pub fn finish(self: *Stream) !Hash {
            defer self.discard();
            const a = self.arena;
            try faultio.reserve(faultio.link(&a.fault));
            if (self.dead) return error.BlobTooLarge;
            var hash: Hash = undefined;
            hash[0..2].* = .{ 0x1e, 0x20 };
            self.hasher.final(hash[2..34]);
            if (try a.chunkStore().has(hash)) {
                try a.chunkStore().syncPublished(hash);
                return hash;
            }
            const path = blobPath(hash);
            if (try a.has(hash)) {
                if (try self.existingBlobCurrent(hash)) {
                    if (a.options.sync) try a.syncRedaction(&path);
                    return hash;
                }
                // The blob on disk is corrupt; replace it via rename.
            }
            const file = self.file.?;
            // H-09: a failed chunk may have left partial bytes past `size` (the stream stays
            // usable after a failed write); publish exactly the accepted bytes.
            try file.setLength(a.io, self.size);
            if (a.options.sync) try faultio.sync(faultio.link(&a.fault), a.io, file, .file_sync);
            try faultio.boundary(faultio.link(&a.fault), .parent_create);
            try a.dir.createDirPath(a.io, path[0..2]);
            try faultio.rename(faultio.link(&a.fault), a.io, a.dir, &self.temp, &path, false);
            // The temporary name is gone; do not delete a later file of that name.
            file.close(a.io);
            self.file = null;
            if (a.options.sync) try a.syncRedaction(&path);
            return hash;
        }
        /// Same decision as `Arena.existingBlobCurrent`, comparing against the temp file.
        fn existingBlobCurrent(self: *Stream, hash: Hash) !bool {
            const a = self.arena;
            const path = blobPath(hash);
            const existing = try a.dir.openFile(a.io, &path, .{});
            defer existing.close(a.io);
            const size = (try existing.stat(a.io)).size;
            if (try a.readRedaction(existing, size, hash) != null) return error.Redacted;
            if (size != self.size) return false;
            const mine = self.file.?;
            var left: [32 * 1024]u8 = undefined;
            var right: [32 * 1024]u8 = undefined;
            var offset: u64 = 0;
            while (offset < size) {
                const n: usize = @intCast(@min(@as(u64, left.len), size - offset));
                if (try existing.readPositionalAll(a.io, left[0..n], offset) != n) return false;
                if (try mine.readPositionalAll(a.io, right[0..n], offset) != n) return false;
                if (!std.mem.eql(u8, left[0..n], right[0..n])) return false;
                offset += n;
            }
            return true;
        }
    };
    pub fn beginStream(self: *Arena) !Stream {
        var random: [8]u8 = undefined;
        self.io.random(&random);
        var temp: [20]u8 = undefined;
        temp[0..4].* = "tmp-".*;
        temp[4..].* = std.fmt.bytesToHex(random, .lower);
        const file = try self.dir.createFile(self.io, &temp, .{ .exclusive = true, .read = true });
        return .{ .arena = self, .file = file, .temp = temp, .hasher = std.crypto.hash.Blake3.init(.{}) };
    }
    pub fn putStream(self: *Arena, chunks: []const []const u8) !Hash {
        var size: usize = 0;
        for (chunks) |chunk| {
            size = std.math.add(usize, size, chunk.len) catch return error.BlobTooLarge;
            if (size > self.options.max_blob_bytes) return error.BlobTooLarge;
        }
        const bytes = try self.allocator.alloc(u8, size);
        defer self.allocator.free(bytes);
        var offset: usize = 0;
        for (chunks) |chunk| {
            @memcpy(bytes[offset..][0..chunk.len], chunk);
            offset += chunk.len;
        }
        return self.put(bytes);
    }
    pub fn putSealed(self: *Arena, ciphertext: []const u8, meta: SealedMeta) !Hash {
        if (self.group != null) return error.GroupActive;
        try faultio.reserve(faultio.link(&self.fault));
        if (meta.key_id.len == 0 or meta.key_id.len > 255 or !std.unicode.utf8ValidateSlice(meta.key_id)) return error.InvalidSealedMeta;
        const hash = try self.put(ciphertext);
        const path = sealedPath(hash);
        const bytes = try metadata.encodeSealed(self.allocator, .{ .address = hash, .key_id = meta.key_id, .bucketed_size = meta.bucketed_size });
        defer self.allocator.free(bytes);
        const existing = try self.sealedMeta(self.allocator, hash);
        if (existing) |stored| {
            defer self.allocator.free(stored.key_id);
            if (stored.bucketed_size != meta.bucketed_size or !std.mem.eql(u8, stored.key_id, meta.key_id)) return error.Immutable;
            if (self.options.sync) {
                const shard = try self.dir.openDir(self.io, path[0..2], .{});
                defer shard.close(self.io);
                try faultio.syncDir(faultio.link(&self.fault), self.io, shard, .directory_sync);
                try faultio.syncDir(faultio.link(&self.fault), self.io, self.dir, .directory_sync);
            }
            return hash;
        }
        var random: [8]u8 = undefined;
        self.io.random(&random);
        var temp: [20]u8 = undefined;
        temp[0..4].* = "tmp-".*;
        temp[4..].* = std.fmt.bytesToHex(random, .lower);
        const file = try self.dir.createFile(self.io, &temp, .{ .exclusive = true });
        defer file.close(self.io);
        defer self.dir.deleteFile(self.io, &temp) catch {};
        try faultio.writeAs(faultio.link(&self.fault), self.io, file, .metadata_write, .arena, bytes, 0);
        if (self.options.sync) try faultio.sync(faultio.link(&self.fault), self.io, file, .file_sync);
        // A deduplicated chunked blob has no ordinary shard directory yet.
        try faultio.boundary(faultio.link(&self.fault), .parent_create);
        try self.dir.createDirPath(self.io, path[0..2]);
        try faultio.rename(faultio.link(&self.fault), self.io, self.dir, &temp, &path, false);
        if (self.options.sync) {
            const shard = try self.dir.openDir(self.io, path[0..2], .{});
            defer shard.close(self.io);
            try faultio.syncDir(faultio.link(&self.fault), self.io, shard, .directory_sync);
            try faultio.syncDir(faultio.link(&self.fault), self.io, self.dir, .directory_sync);
        }
        return hash;
    }
    pub fn sealedMeta(self: *Arena, allocator: Allocator, hash: Hash) !?SealedMeta {
        const path = sealedPath(hash);
        const file = self.dir.openFile(self.io, &path, .{}) catch |err| switch (err) {
            error.FileNotFound => return null,
            else => return err,
        };
        defer file.close(self.io);
        const size = (try file.stat(self.io)).size;
        if (size > metadata.max_sealed_bytes) return error.Corrupt;
        var buffer: [metadata.max_sealed_bytes + 1]u8 = undefined;
        const len: usize = @intCast(size);
        if (try faultio.readAll(.arena, self.io, file, buffer[0 .. len + 1], 0) != len) return error.Corrupt;
        const stored = metadata.decodeSealed(allocator, buffer[0..len], hash) catch |err| switch (err) {
            error.IdentityMismatch, error.UnsupportedVersion => return error.Corrupt,
            else => return err,
        };
        return .{ .key_id = stored.key_id, .bucketed_size = stored.bucketed_size };
    }
    fn readRedaction(self: *Arena, file: Io.File, size: u64, hash: Hash) !?Hash {
        return (ReadSource{ .io = self.io, .dir = self.dir, .options = self.options }).readRedaction(file, size, hash);
    }
    fn syncRedaction(self: *Arena, path: []const u8) !void {
        const shard = try self.dir.openDir(self.io, path[0..2], .{});
        defer shard.close(self.io);
        try faultio.syncDir(faultio.link(&self.fault), self.io, shard, .directory_sync);
        try faultio.syncDir(faultio.link(&self.fault), self.io, self.dir, .directory_sync);
    }
    pub fn redact(self: *Arena, address: Hash, ciphertext: Hash) !void {
        try faultio.reserve(faultio.link(&self.fault));
        if (!self.options.redaction) return error.InvalidRecord;
        if (try self.chunkStore().has(address)) {
            try self.requireRedactionTarget(address, ciphertext);
            return self.chunkStore().redact(address, ciphertext);
        }
        const path = blobPath(address);
        // RK-06b: a packed blob cannot be redacted.
        if (!try self.hasLoose(address) and self.packedLoc(address) != null) return error.PackedBlob;
        const plain = self.get(self.allocator, address, null) catch |err| switch (err) {
            error.Redacted => {
                const file = try self.dir.openFile(self.io, &path, .{});
                defer file.close(self.io);
                const target = (try self.readRedaction(file, (try file.stat(self.io)).size, address)) orelse return error.Corrupt;
                if (!std.mem.eql(u8, &target, &ciphertext)) return error.Immutable;
                // Also finish a previous rename whose directory sync failed.
                try self.syncRedaction(&path);
                return;
            },
            else => return err,
        };
        defer self.allocator.free(plain);
        try self.requireRedactionTarget(address, ciphertext);
        try self.publishRedaction(address, ciphertext);
    }
    /// Restore a whole-address stub without the original plaintext. Callers
    /// serialize this with all arena mutations, as for redact. Live destinations
    /// (including partially redacted chunked blobs) are immutable here.
    /// An absent chunked source needs no root/outboard: kind 8 binds its address.
    pub fn importRedaction(self: *Arena, address: Hash, ciphertext: Hash) !void {
        if (!self.options.redaction or address[0] != 0x1e or address[1] != 0x20 or
            ciphertext[0] != 0x1e or ciphertext[1] != 0x20 or
            std.mem.eql(u8, &address, &ciphertext)) return error.InvalidRecord;
        try self.requireCiphertext(address, ciphertext);
        const path = blobPath(address);
        const existing = self.dir.openFile(self.io, &path, .{}) catch |err| switch (err) {
            error.FileNotFound => null,
            else => return err,
        };
        if (existing) |file| {
            defer file.close(self.io);
            const target = try self.readRedaction(file, (try file.stat(self.io)).size, address);
            if (target) |stored| {
                if (!std.mem.eql(u8, &stored, &ciphertext)) return error.Immutable;
                try faultio.sync(faultio.link(&self.fault), self.io, file, .file_sync);
                return self.syncRedaction(&path);
            }
            // Authenticate ordinary data before refusing; never heal/overwrite it.
            const plain = try self.get(self.allocator, address, null);
            self.allocator.free(plain);
            return error.Immutable;
        }
        if (try self.chunkStore().has(address)) {
            return self.requireImportedChunkRedaction(address, ciphertext);
        }
        try self.publishRedaction(address, ciphertext);
    }
    fn requireImportedChunkRedaction(self: *Arena, address: Hash, ciphertext: Hash) !void {
        const dir = try self.dir.openDir(self.io, &chunked.path(address), .{});
        defer dir.close(self.io);
        const raw = dir.readFileAlloc(self.io, "root", self.allocator, .limited(65585)) catch |err| switch (err) {
            error.StreamTooLong => return error.Corrupt,
            else => return err,
        };
        defer self.allocator.free(raw);
        const root = try chunked.decodeRoot(raw, self.options.store_id orelse .{0} ** 16, address);
        const count = if (root.total_len == 0) 1 else (root.total_len - 1) / chunked.group_size + 1;
        var index: u64 = 0;
        while (index < count) : (index += 1) {
            const start = index * chunked.group_size;
            // Empty ranges still authenticate the selected group's Bao path.
            const plain = self.chunkStore().get(self.allocator, address, .{ .start = start, .end = start }) catch |err| switch (err) {
                error.Redacted => {
                    const name = try chunked.groupName(index);
                    const file = try dir.openFile(self.io, &name, .{});
                    defer file.close(self.io);
                    const stored = (try self.readRedaction(file, (try file.stat(self.io)).size, address)) orelse return error.Corrupt;
                    if (!std.mem.eql(u8, &stored, &ciphertext)) return error.Immutable;
                    try faultio.sync(faultio.link(&self.fault), self.io, file, .file_sync);
                    continue;
                },
                else => return err,
            };
            self.allocator.free(plain);
            return error.Immutable;
        }
        try faultio.syncDir(faultio.link(&self.fault), self.io, dir, .directory_sync);
        try faultio.syncDir(faultio.link(&self.fault), self.io, self.dir, .directory_sync);
    }
    fn publishRedaction(self: *Arena, address: Hash, ciphertext: Hash) !void {
        const record = try metadata.encodeRedaction(self.allocator, .{ .address = address, .ciphertext = ciphertext });
        defer self.allocator.free(record);
        const path = blobPath(address);
        try faultio.boundary(faultio.link(&self.fault), .parent_create);
        try self.dir.createDirPath(self.io, path[0..2]);
        var temp: [82]u8 = undefined;
        temp[0..71].* = path;
        temp[71..].* = ".redact.tmp".*;
        const file = try self.dir.createFile(self.io, &temp, .{ .read = true, .permissions = .fromMode(0o600) });
        defer file.close(self.io);
        defer self.dir.deleteFile(self.io, &temp) catch {};
        try faultio.writeAs(faultio.link(&self.fault), self.io, file, .metadata_write, .arena, record, 0);
        var verified: [metadata.redaction_bytes + 1]u8 = undefined;
        if (try faultio.readAll(.arena, self.io, file, &verified, 0) != record.len) return error.Corrupt;
        const stored = metadata.decodeRedaction(verified[0..record.len], address) catch return error.Corrupt;
        if (!std.mem.eql(u8, &stored.ciphertext, &ciphertext)) return error.Corrupt;
        try faultio.sync(faultio.link(&self.fault), self.io, file, .file_sync);
        try faultio.rename(faultio.link(&self.fault), self.io, self.dir, &temp, &path, false);
        try self.syncRedaction(&path);
    }
    // GROVE reference Arena::redact: self/unsealed targets are Immutable;
    // missing targets are NotFound and redacted targets remain Redacted.
    fn requireRedactionTarget(self: *Arena, address: Hash, ciphertext: Hash) !void {
        if (std.mem.eql(u8, &address, &ciphertext)) return error.Immutable;
        const sealed = try self.get(self.allocator, ciphertext, null);
        defer self.allocator.free(sealed);
        const meta = (try self.sealedMeta(self.allocator, ciphertext)) orelse return error.Immutable;
        defer self.allocator.free(meta.key_id);
    }
    fn requireCiphertext(self: *Arena, address: Hash, ciphertext: Hash) !void {
        if (!self.options.redaction or std.mem.eql(u8, &address, &ciphertext)) return error.InvalidRecord;
        const meta = (try self.sealedMeta(self.allocator, ciphertext)) orelse return error.NotFound;
        defer self.allocator.free(meta.key_id);
        const bytes = self.get(self.allocator, ciphertext, null) catch |err| switch (err) {
            error.Redacted => return error.NotFound,
            else => return err,
        };
        self.allocator.free(bytes);
    }
    pub fn redactChunkGroup(self: *Arena, address: Hash, index: u64, ciphertext: Hash) !void {
        try self.requireCiphertext(address, ciphertext);
        return self.chunkStore().redactGroup(address, index, ciphertext);
    }

    /// Authenticate a loose, non-redacted blob using bounded scratch space.
    /// Transaction storage must keep objects immutable under the domain lock,
    /// including retained reads outside the writer mutex and read-only seeds.
    /// This does not resolve packs or chunked storage.
    pub fn verifyLooseBlob(self: *const Arena, hash: Hash) !void {
        if (self.options.transaction) |profile| {
            if (try profile.staged(hash, self.options.max_blob_bytes) != null) return;
            if (try profile.verifyIndexed(hash, self.options.max_blob_bytes) != null) return;
        }
        const object = try loose.openObserved(self.io, self.dir, hash, self.options.max_blob_bytes, self.options.transaction);
        const file = object.file;
        defer file.close(self.io);
        const opened = if (self.options.transaction != null) object.stat else try file.stat(self.io);
        var digest = std.crypto.hash.Blake3.init(.{});
        var scratch: [64 * 1024]u8 = undefined;
        var offset: u64 = 0;
        while (offset < opened.size) {
            const len: usize = @intCast(@min(scratch.len, opened.size - offset));
            if (try faultio.readAll(.arena, self.io, file, scratch[0..len], offset) != len) return error.Corrupt;
            digest.update(scratch[0..len]);
            offset += len;
        }
        if (self.options.transaction == null and try file.readPositionalAll(self.io, scratch[0..1], opened.size) != 0) return error.Corrupt;
        var actual: [32]u8 = undefined;
        digest.final(&actual);
        if (!std.mem.eql(u8, &actual, hash[2..34])) return error.Corrupt;
        if (self.options.transaction != null) return object.confirm(self.io);
        const finished = try file.stat(self.io);
        if (finished.size != opened.size or !std.meta.eql(finished.mtime, opened.mtime) or
            !std.meta.eql(finished.ctime, opened.ctime)) return error.Corrupt;
    }

    pub fn get(self: *Arena, allocator: Allocator, hash: Hash, range: ?Range) ![]u8 {
        return (ReadSource{ .io = self.io, .dir = self.dir, .options = self.options, .packs = self.packs }).get(allocator, hash, range);
    }
};

/// Immutable read configuration, with no allocator/cache/fault link borrowed
/// from Arena. Its descriptor is borrowed from RetainedReader during operations.
pub const ReadSource = struct {
    io: Io,
    dir: Io.Dir,
    options: Options,
    /// RK-06b: the owner's pack index (lives until the owner closes; retained readers pin it).
    packs: ?*pack.Pack = null,

    fn chunkStore(self: ReadSource, allocator: Allocator) chunked.Store {
        // Both allocator fields belong to this operation; the fault link is none.
        return .{ .allocator = allocator, .io = self.io, .dir = self.dir, .uuid = self.options.store_id orelse .{0} ** 16, .sync = false, .max_blob_bytes = self.options.max_blob_bytes };
    }
    // A redaction still replaces the blob itself in one rename. Its envelope
    // authenticates both addresses; ordinary content with envelope-like bytes
    // remains content when its BLAKE3 address matches.
    fn readRedaction(self: ReadSource, file: Io.File, size: u64, hash: Hash) !?Hash {
        if (!self.options.redaction) return null;
        var record: [metadata.redaction_bytes]u8 = undefined;
        const n: usize = @intCast(@min(size, record.len));
        if (try faultio.readAll(.arena, self.io, file, record[0..n], 0) != n) return error.Corrupt;
        if (size <= record.len and std.mem.eql(u8, &blake3Multihash(record[0..n]), &hash)) return null;
        const magic = std.mem.startsWith(u8, record[0..n], "RGRV0002");
        const bound = n >= 50 and std.mem.eql(u8, record[16..50], &hash);
        // Recognize damaged metadata by either magic or address. Large ordinary
        // blobs may begin with the envelope magic too; they still take the full
        // content verification path unless the embedded address binds this file.
        if (size > record.len and !bound) return null;
        if (!magic and !bound) return null;
        if (size != record.len) return error.Corrupt;
        const redaction = metadata.decodeRedaction(&record, hash) catch return error.Corrupt;
        return redaction.ciphertext;
    }
    pub fn get(self: ReadSource, allocator: Allocator, hash: Hash, range: ?Range) ![]u8 {
        if (self.options.transaction) |profile| {
            if (try profile.staged(hash, self.options.max_blob_bytes)) |bytes| {
                const selected = range orelse Range{ .start = 0, .end = bytes.len };
                const end = @min(selected.end, bytes.len);
                if (selected.start > end) return error.InvalidRange;
                return allocator.dupe(u8, bytes[@intCast(selected.start)..@intCast(end)]);
            }
            if (try profile.indexedObject(hash, self.options.max_blob_bytes)) |loc| {
                const selected = range orelse Range{ .start = 0, .end = loc.len };
                const end = @min(selected.end, loc.len);
                if (selected.start > end) return error.InvalidRange;
                const len = std.math.cast(usize, end - selected.start) orelse return error.Corrupt;
                const out = try allocator.alloc(u8, len);
                errdefer allocator.free(out);
                try profile.indexed.?.read(hash, loc, selected.start, out);
                return out;
            }
        }
        const path = blobPath(hash);
        const object = if (self.options.transaction) |profile|
            try loose.openObserved(self.io, self.dir, hash, self.options.max_blob_bytes, profile)
        else
            null;
        const file = if (object) |held|
            held.file
        else
            self.dir.openFile(self.io, &path, .{}) catch |err| switch (err) {
                error.FileNotFound => {
                    // 3.1 step 2: the pack (published frames only), every read authenticated.
                    if (self.packs) |p| if (p.lookup(hash)) |loc| {
                        // Verify the whole packed blob even for a slice. Enforce
                        // the reader's limit before allocating the backing bytes.
                        if (loc.len > self.options.max_blob_bytes) return error.Corrupt;
                        const bytes = try pack.Pack.readBlob(allocator, self.io, self.dir, loc, hash);
                        const selected = range orelse Range{ .start = 0, .end = bytes.len };
                        const end = @min(selected.end, bytes.len);
                        if (selected.start > end) {
                            allocator.free(bytes);
                            return error.InvalidRange;
                        }
                        if (selected.start == 0 and end == bytes.len) return bytes;
                        defer allocator.free(bytes);
                        return allocator.dupe(u8, bytes[@intCast(selected.start)..@intCast(end)]);
                    };
                    return self.chunkStore(allocator).get(allocator, hash, range);
                },
                else => return err,
            };
        defer file.close(self.io);
        const size = if (object) |held| held.stat.size else (try file.stat(self.io)).size;
        if (try self.readRedaction(file, size, hash) != null) return error.Redacted;
        if (size > self.options.max_blob_bytes or size > std.math.maxInt(usize)) return error.Corrupt;
        const bytes = try allocator.alloc(u8, @intCast(size));
        errdefer allocator.free(bytes);
        // The fresh loose open already checked the path and charged the full
        // size. A hit retains cancellation, descriptor and digest checks.
        const cache = if (range == null and object != null and !self.options.redaction) self.options.transaction.?.replay_cache else null;
        const hit = if (cache) |held| held.copy(hash, object.?.stat, bytes) else false;
        if (hit) {
            try self.io.checkCancel();
        } else if (try faultio.readAll(.arena, self.io, file, bytes, 0) != bytes.len) return error.Corrupt;
        if (object) |held| {
            try held.confirm(self.io);
        } else {
            var extra: [1]u8 = undefined;
            if (try file.readPositionalAll(self.io, &extra, size) != 0) return error.Corrupt;
        }
        if (!std.mem.eql(u8, &blake3Multihash(bytes), &hash)) return error.Corrupt;
        if (!hit) if (cache) |held| held.remember(hash, object.?.stat, bytes);
        const selected = range orelse Range{ .start = 0, .end = size };
        const end = @min(selected.end, size);
        if (selected.start > end) return error.InvalidRange;
        if (selected.start == 0 and end == size) return bytes;
        const part = try allocator.dupe(u8, bytes[@intCast(selected.start)..@intCast(end)]);
        allocator.free(bytes);
        return part;
    }
};

/// Move-only native lease. release requires exclusive access to this lease;
/// independent read operations may share source with independent allocators.
/// The owning Arena and its Io runtime stay alive until the last release.
pub const RetainedReader = struct {
    owner: *Arena,
    source: ReadSource,

    pub fn release(self: *RetainedReader) void {
        const owner = self.owner;
        const io = self.source.io;
        self.source.dir.close(io);
        owner.releaseReadPin(io);
        self.* = undefined;
    }
};

const testing = std.testing;
test "10000 deterministic round trips" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var arena = try Arena.open(testing.allocator, testing.io, tmp.dir, "arena", .{ .sync = false });
    defer arena.close();
    var prng = std.Random.DefaultPrng.init(1);
    var buffer: [700]u8 = undefined;
    for (0..10_000) |i| {
        const bytes = buffer[0 .. i % 700];
        prng.random().bytes(bytes);
        const hash = try arena.put(bytes);
        try testing.expectEqual(blake3Multihash(bytes), hash);
        const got = try arena.get(testing.allocator, hash, null);
        defer testing.allocator.free(got);
        try testing.expectEqualSlices(u8, bytes, got);
        try testing.expect(try arena.has(hash));
    }
}
fn fileCount(dir: Io.Dir) !usize {
    var iterator = dir.iterate();
    var count: usize = 0;
    for (0..10_001) |_| {
        const entry = (try iterator.next(testing.io)) orelse return count;
        if (entry.kind == .file) count += 1;
    }
    return error.TooManyFiles;
}
test "orphan temp removal touches only exact temp names" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var arena = try Arena.open(testing.allocator, testing.io, tmp.dir, "arena", .{ .sync = false });
    defer arena.close();
    const hash = try arena.put("kept");
    // Two case variants can alias one file. Check the exact uppercase spelling
    // directly and give the on-disk decoy a distinct stem on every filesystem.
    try testing.expect(!Arena.isOrphanTempName("tmp-0123456789ABCDEF"));
    const decoys = [_][]const u8{ "tmp-x", "tmpfoo", "tmp-1123456789ABCDEF", "tmp-0123456789abcde", "tmp-0123456789abcdef0", "xtmp-0123456789abcde" };
    for ([_][]const u8{ "tmp-0123456789abcdef", "tmp-fedcba9876543210" } ++ decoys) |name| {
        const file = try arena.dir.createFile(testing.io, name, .{ .exclusive = true });
        file.close(testing.io);
    }
    try arena.dir.createDirPath(testing.io, "tmp-aaaaaaaaaaaaaaaa");
    try testing.expectEqual(@as(usize, 2), try arena.removeOrphanTemps());
    try testing.expectEqual(@as(usize, 0), try arena.removeOrphanTemps());
    for ([_][]const u8{ "tmp-0123456789abcdef", "tmp-fedcba9876543210" }) |name|
        try testing.expectError(error.FileNotFound, arena.dir.openFile(testing.io, name, .{}));
    for (decoys) |name| (try arena.dir.openFile(testing.io, name, .{})).close(testing.io);
    (try arena.dir.openDir(testing.io, "tmp-aaaaaaaaaaaaaaaa", .{})).close(testing.io);
    const got = try arena.get(testing.allocator, hash, null);
    defer testing.allocator.free(got);
    try testing.expectEqualStrings("kept", got);
}
test "idempotent put preserves shard file count" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var arena = try Arena.open(testing.allocator, testing.io, tmp.dir, "arena", .{ .sync = false });
    defer arena.close();
    const hash = try arena.put("same");
    const path = blobPath(hash);
    const shard = try arena.dir.openDir(testing.io, path[0..2], .{ .iterate = true });
    defer shard.close(testing.io);
    const before = try fileCount(shard);
    try testing.expectEqual(hash, try arena.put("same"));
    try testing.expectEqual(before, try fileCount(shard));
}
test "ranges clamp and reject reversed bounds" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var arena = try Arena.open(testing.allocator, testing.io, tmp.dir, "arena", .{ .sync = false });
    defer arena.close();
    var bytes: [10_000]u8 = undefined;
    for (&bytes, 0..) |*byte, i| byte.* = @truncate(i);
    const hash = try arena.put(&bytes);
    const middle = try arena.get(testing.allocator, hash, .{ .start = 100, .end = 200 });
    defer testing.allocator.free(middle);
    try testing.expectEqualSlices(u8, bytes[100..200], middle);
    const tail = try arena.get(testing.allocator, hash, .{ .start = 9990, .end = 20000 });
    defer testing.allocator.free(tail);
    try testing.expectEqualSlices(u8, bytes[9990..], tail);
    try testing.expectError(error.InvalidRange, arena.get(testing.allocator, hash, .{ .start = 5, .end = 3 }));
}
test "corrupt blob is refused" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var arena = try Arena.open(testing.allocator, testing.io, tmp.dir, "arena", .{ .sync = false });
    defer arena.close();
    const hash = try arena.put("blob");
    const path = blobPath(hash);
    const file = try arena.dir.openFile(testing.io, &path, .{ .mode = .read_write });
    defer file.close(testing.io);
    try file.writePositionalAll(testing.io, "X", 0);
    try testing.expectError(error.Corrupt, arena.get(testing.allocator, hash, null));
}
test "missing blob" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var arena = try Arena.open(testing.allocator, testing.io, tmp.dir, "arena", .{ .sync = false });
    defer arena.close();
    const hash = blake3Multihash("missing");
    try testing.expectError(error.NotFound, arena.get(testing.allocator, hash, null));
    try testing.expect(!try arena.has(hash));
}
test "durable put and get" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var arena = try Arena.open(testing.allocator, testing.io, tmp.dir, "arena", .{ .sync = true });
    defer arena.close();
    const hash = try arena.put("durable");
    const got = try arena.get(testing.allocator, hash, null);
    defer testing.allocator.free(got);
    try testing.expectEqualStrings("durable", got);
}
test "empty BLAKE3 multihash hex" {
    const hex = hexName(blake3Multihash(""));
    try testing.expect(std.mem.startsWith(u8, &hex, "1e20af1349b9f5f9a1a6a0404dea36dcc949"));
}

fn sealedPath(hash: Hash) [78]u8 {
    var path: [78]u8 = undefined;
    path[0..71].* = blobPath(hash);
    path[71..].* = ".sealed".*;
    return path;
}

test "sealed metadata round trip and immutable sidecar" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var arena = try Arena.open(testing.allocator, testing.io, tmp.dir, "arena", .{});
    defer arena.close();
    var prng = std.Random.DefaultPrng.init(42);
    var bytes: [4096]u8 = undefined;
    prng.random().bytes(&bytes);
    const hash = try arena.putSealed(&bytes, .{ .key_id = "k1", .bucketed_size = 4096 });
    try testing.expectEqual(blake3Multihash(&bytes), hash);
    const meta = (try arena.sealedMeta(testing.allocator, hash)).?;
    defer testing.allocator.free(meta.key_id);
    try testing.expectEqualStrings("k1", meta.key_id);
    try testing.expectEqual(@as(u64, 4096), meta.bucketed_size);
    try testing.expectEqual(hash, try arena.putSealed(&bytes, meta));
    try testing.expectError(error.Immutable, arena.putSealed(&bytes, .{ .key_id = "k2", .bucketed_size = 4096 }));
    try testing.expectEqual(null, try arena.sealedMeta(testing.allocator, try arena.put("plain")));
}

test "stream concatenation and sealed key limits" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var arena = try Arena.open(testing.allocator, testing.io, tmp.dir, "arena", .{ .sync = false });
    defer arena.close();
    try testing.expectEqual(try arena.put("abcde"), try arena.putStream(&.{ "ab", "", "cde" }));
    try testing.expectError(error.InvalidSealedMeta, arena.putSealed("x", .{ .key_id = "", .bucketed_size = 1 }));
    const key = [_]u8{'k'} ** 256;
    try testing.expectError(error.InvalidSealedMeta, arena.putSealed("x", .{ .key_id = &key, .bucketed_size = 1 }));
    arena.options.max_blob_bytes = 4;
    try testing.expectError(error.BlobTooLarge, arena.putStream(&.{ "ab", "cde" }));
}

fn allocationScenario(allocator: Allocator) !void {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var arena = try Arena.open(allocator, testing.io, tmp.dir, "arena", .{ .sync = false });
    defer arena.close();
    const hash = try arena.putStream(&.{ "ab", "cde" });
    _ = try arena.put("second");
    const sealed = try arena.putSealed("third", .{ .key_id = "k1", .bucketed_size = 8 });
    const bytes = try arena.get(allocator, hash, .{ .start = 1, .end = 4 });
    defer allocator.free(bytes);
    const meta = (try arena.sealedMeta(allocator, sealed)).?;
    defer allocator.free(meta.key_id);
}

test "arena allocation failure sweep" {
    try testing.checkAllAllocationFailures(testing.allocator, allocationScenario, .{});
}

test "malformed sealed sidecars are corrupt" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var arena = try Arena.open(testing.allocator, testing.io, tmp.dir, "arena", .{ .sync = false });
    defer arena.close();
    const hash = try arena.put("ciphertext");
    const path = sealedPath(hash);
    const cases = [_][]const u8{
        "",
        "\x01\x00\x00",
        "\x02\x00\x00\x00\x00\x00\x00\x00\x00\x01\x00k",
        "\x01\x00\x00\x00\x00\x00\x00\x00\x00\x01\x00kk",
        "\x01\x00\x00\x00\x00\x00\x00\x00\x00\x02\x00k",
    };
    for (cases) |bytes| {
        const file = try arena.dir.createFile(testing.io, &path, .{});
        defer file.close(testing.io);
        try file.writePositionalAll(testing.io, bytes, 0);
        try testing.expectError(error.Corrupt, arena.sealedMeta(testing.allocator, hash));
    }
}

test "durable deduplicated puts and sealed puts" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var arena = try Arena.open(testing.allocator, testing.io, tmp.dir, "arena", .{ .sync = true });
    defer arena.close();
    const hash = try arena.put("durable dedup");
    try testing.expectEqual(hash, try arena.put("durable dedup"));
    const meta: SealedMeta = .{ .key_id = "k1", .bucketed_size = 32 };
    const sealed = try arena.putSealed("durable sealed dedup", meta);
    try testing.expectEqual(sealed, try arena.putSealed("durable sealed dedup", meta));
}

test "durable open creates nested arena" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var arena = try Arena.open(testing.allocator, testing.io, tmp.dir, "a/b/arena", .{ .sync = true });
    defer arena.close();
    const hash = try arena.put("nested");
    try testing.expect(try arena.has(hash));
}

test "redaction requires readable sealed ciphertext and never restores plaintext" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var store = try Arena.open(testing.allocator, testing.io, tmp.dir, "arena", .{});
    defer store.close();
    const plain = try store.put("plain");
    const unsealed = try store.put("unsealed");
    try testing.expectError(error.Immutable, store.redact(plain, unsealed));
    const intact = try store.get(testing.allocator, plain, null);
    defer testing.allocator.free(intact);
    try testing.expectEqualStrings("plain", intact);
    const cipher = try store.putSealed("cipher", .{ .key_id = "k", .bucketed_size = 8 });
    try store.redact(plain, cipher);
    try testing.expectError(error.Redacted, store.put("plain"));
    try testing.expectError(error.Redacted, store.get(testing.allocator, plain, null));
    try testing.expect(try store.has(plain));
    // Mark recognition must also work when the blob limit is below record size.
    store.options.max_blob_bytes = 8;
    try testing.expectError(error.Redacted, store.get(testing.allocator, plain, .{ .start = 0, .end = 0 }));
}

test "arena put heals a corrupt blob" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var arena = try Arena.open(testing.allocator, testing.io, tmp.dir, "arena", .{ .sync = false });
    defer arena.close();
    const bytes = "heal-me-0123456789";
    const hash = try arena.put(bytes);
    const path = blobPath(hash);
    {
        const file = try arena.dir.openFile(testing.io, &path, .{ .mode = .read_write });
        defer file.close(testing.io);
        var stored: [bytes.len]u8 = undefined;
        try testing.expectEqual(bytes.len, try file.readPositionalAll(testing.io, &stored, 0));
        stored[3] ^= 0x01;
        try file.writePositionalAll(testing.io, &stored, 0);
    }
    try testing.expectError(error.Corrupt, arena.get(testing.allocator, hash, null));
    try testing.expectEqual(hash, try arena.put(bytes));
    const healed = try arena.get(testing.allocator, hash, null);
    defer testing.allocator.free(healed);
    try testing.expectEqualStrings(bytes, healed);
}

test "arena put keeps a redacted blob redacted" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var arena = try Arena.open(testing.allocator, testing.io, tmp.dir, "arena", .{ .sync = false });
    defer arena.close();
    const plain = try arena.put("redact-me");
    const cipher = try arena.putSealed("cipher", .{ .key_id = "k", .bucketed_size = 8 });
    try arena.redact(plain, cipher);
    try testing.expectError(error.Redacted, arena.put("redact-me"));
    try testing.expectError(error.Redacted, arena.get(testing.allocator, plain, null));
}

test "oversize writes return BlobTooLarge" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var arena = try Arena.open(testing.allocator, testing.io, tmp.dir, "arena", .{ .sync = false, .max_blob_bytes = 4 });
    defer arena.close();
    const h_ok = try arena.put("abcd");
    try testing.expectEqual(blake3Multihash("abcd"), h_ok);
    try testing.expect(try arena.has(h_ok));
    try testing.expectError(error.BlobTooLarge, arena.put("abcde"));
    try testing.expect(!try arena.has(blake3Multihash("abcde")));
    var stream = try arena.beginStream();
    try stream.write("ab");
    try stream.write("cd");
    const s_hash = try stream.finish();
    try testing.expectEqual(blake3Multihash("abcd"), s_hash);
    try testing.expect(try arena.has(s_hash));
    var stream2 = try arena.beginStream();
    try stream2.write("ab");
    try testing.expectError(error.BlobTooLarge, stream2.write("cde"));
    try testing.expectError(error.BlobTooLarge, stream2.finish());
}

test "blake3Multihash matches std across wide_threshold and parallel_threshold" {
    const alloc = testing.allocator;
    const buf = try alloc.alloc(u8, (1 << 20) + 1);
    defer alloc.free(buf);
    var prng = std.Random.DefaultPrng.init(0xA4E4A);
    prng.random().bytes(buf);
    for ([_]usize{
        0,
        blake3_wide.wide_threshold - 1,
        blake3_wide.wide_threshold,
        blake3_wide.wide_threshold + 1,
        blake3_wide.parallel_threshold - 1,
        blake3_wide.parallel_threshold,
        1 << 20,
        (1 << 20) + 1,
    }) |n| {
        var want: Hash = undefined;
        want[0..2].* = .{ 0x1e, 0x20 };
        std.crypto.hash.Blake3.hash(buf[0..n], want[2..34], .{});
        try testing.expectEqual(want, blake3Multihash(buf[0..n]));
    }
}
