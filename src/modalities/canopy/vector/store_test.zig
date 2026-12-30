//! Canopy CV-07 tests: the vector store (store.zig) over the arena BlobPort (port_arena.zig) and two
//! PublishPort test doubles that live only here: `MemPublish` (in memory) and
//! `FilePublish` (one file per publication, committed by rename, with the fault points of
//! src/storage/grove_fault_io.zig:11 so a child process can be killed at each of them). The library is
//! reached as @import("rural") (build.zig testModule). Every test that touches files uses its own
//! std.testing.tmpDir; every random input comes from a fixed seed.
const std = @import("std");
const builtin = @import("builtin");
const rural = @import("rural");
const st = rural.canopy_vector_store;
const ports = rural.canopy_vector_ports;
const pa = rural.canopy_vector_port_arena;
const ts = rural.canopy_vector_truth_segment;
const mf = rural.canopy_vector_manifest;
const d2 = rural.canopy_vector_definition2;
const se = rural.canopy_vector_search_exact;
const dv = st.derived;
const dc = dv.catalog;
const vf = rural.vector_formats;
const arena_mod = rural.grove_arena;
const fault_io = pa.fault_io;
const t = std.testing;
const io = t.io;
const Allocator = std.mem.Allocator;
const store_source = @embedFile("store.zig");

const space_id: ts.SpaceId = [_]u8{1} ++ [_]u8{0x11} ** 32;
const store_uuid: [16]u8 = .{0x6b} ** 16;

fn definition(seed: u64) d2.Definition {
    return .{ .space_id = space_id, .budget_class = .unspecified, .retention = .unspecified, .locator = "", .seed = seed, .default_class = .exact, .default_delta_log2 = 20, .q8 = false, .bits = null, .graph = null, .query = .{ .b_q = 1, .l_search = 1, .gamma_num = 0, .gamma_den = 1 } };
}

fn spaceOf(dims: u32) st.Space {
    return .{ .space_id = space_id, .dims = dims, .definition = definition(1) };
}

fn hexDump(bytes: []const u8) void {
    for (bytes) |b| std.debug.print("{x:0>2}", .{b});
    std.debug.print("\n", .{});
}

var fixture_mismatch = false;

fn expectHex(comptime name: []const u8, comptime hex: []const u8, actual: []const u8) void {
    var want: [hex.len / 2]u8 = undefined;
    _ = std.fmt.hexToBytes(&want, hex) catch unreachable;
    if (!std.mem.eql(u8, &want, actual)) {
        std.debug.print("frozen fixture {s} mismatch; actual bytes:\n", .{name});
        hexDump(actual);
        fixture_mismatch = true;
    }
}

// ---- PublishPort test double 1: in memory ------------------------------------------------------

const MemPublish = struct {
    allocator: Allocator,
    pubs: std.ArrayList(MemPub) = .empty,
    next_seq: u64 = 1,
    /// Refuse (commit nothing) the next publication that carries a manifest.
    fail_next_manifest: bool = false,
    publishes: usize = 0,

    const MemPub = struct { seq: u64, tail: [][]const u8, manifest: ?[]const u8 };

    fn deinit(self: *MemPublish) void {
        for (self.pubs.items) |p| {
            for (p.tail) |r| self.allocator.free(r);
            self.allocator.free(p.tail);
            if (p.manifest) |m| self.allocator.free(m);
        }
        self.pubs.deinit(self.allocator);
    }

    fn port(self: *MemPublish) ports.PublishPort {
        return .{ .ctx = self, .vtable = &.{ .publish = publish, .replay = replay } };
    }

    fn publish(ctx: *anyopaque, p: ports.Publication) ports.PublishError!u64 {
        const self: *MemPublish = @ptrCast(@alignCast(ctx));
        if (p.manifest != null and self.fail_next_manifest) {
            self.fail_next_manifest = false;
            return error.InputOutput;
        }
        const tail = try self.allocator.alloc([]const u8, p.tail.len);
        for (p.tail, 0..) |r, i| tail[i] = try self.allocator.dupe(u8, r);
        const m: ?[]const u8 = if (p.manifest) |x| try self.allocator.dupe(u8, x) else null;
        try self.pubs.append(self.allocator, .{ .seq = self.next_seq, .tail = tail, .manifest = m });
        self.next_seq += 1;
        self.publishes += 1;
        return self.next_seq - 1;
    }

    fn replay(ctx: *anyopaque, v: ports.ReplayVisitor) anyerror!void {
        const self: *MemPublish = @ptrCast(@alignCast(ctx));
        var current: ?[]const u8 = null;
        for (self.pubs.items) |p| {
            if (p.manifest) |m| current = m;
        }
        if (current) |m| try v.manifest(v.ctx, m);
        for (self.pubs.items) |p| if (p.tail.len > 0) try v.publication(v.ctx, p.seq, p.tail);
    }

    fn currentManifest(self: *const MemPublish) ?[]const u8 {
        var current: ?[]const u8 = null;
        for (self.pubs.items) |p| {
            if (p.manifest) |m| current = m;
        }
        return current;
    }

    /// Every committed byte, for the "store bytes identical" checks.
    fn digest(self: *const MemPublish) [32]u8 {
        var h = std.crypto.hash.sha2.Sha256.init(.{});
        for (self.pubs.items) |p| {
            h.update(std.mem.asBytes(&p.seq));
            for (p.tail) |r| h.update(r);
            if (p.manifest) |m| h.update(m);
        }
        return h.finalResult();
    }
};

// ---- PublishPort test double 2: one file per publication, with fault points --------------------

const FilePublish = struct {
    allocator: Allocator,
    dir: std.Io.Dir,
    fault: fault_io.State = .{},
    next_seq: u64 = 1,

    const prefix = "pub-";

    fn open(allocator: Allocator, parent: std.Io.Dir, name: []const u8) !FilePublish {
        try parent.createDirPath(io, name);
        var self: FilePublish = .{ .allocator = allocator, .dir = try parent.openDir(io, name, .{ .iterate = true }) };
        const seqs = try self.list();
        defer allocator.free(seqs);
        if (seqs.len > 0) self.next_seq = seqs[seqs.len - 1] + 1;
        return self;
    }

    fn close(self: *FilePublish) void {
        self.dir.close(io);
    }

    fn list(self: *FilePublish) ![]u64 {
        var out: std.ArrayList(u64) = .empty;
        errdefer out.deinit(self.allocator);
        var it = self.dir.iterate();
        while (try it.next(io)) |e| {
            if (e.kind != .file or !std.mem.startsWith(u8, e.name, prefix) or e.name.len != prefix.len + 16) continue;
            try out.append(self.allocator, try std.fmt.parseInt(u64, e.name[prefix.len..], 16));
        }
        std.mem.sort(u64, out.items, {}, std.sort.asc(u64));
        return out.toOwnedSlice(self.allocator);
    }

    fn nameOf(seq: u64) [prefix.len + 16]u8 {
        var n: [prefix.len + 16]u8 = undefined;
        _ = std.fmt.bufPrint(&n, prefix ++ "{x:0>16}", .{seq}) catch unreachable;
        return n;
    }

    fn port(self: *FilePublish) ports.PublishPort {
        return .{ .ctx = self, .vtable = &.{ .publish = publish, .replay = replay } };
    }

    fn mapErr(err: anyerror) ports.PublishError {
        return switch (err) {
            error.OutOfMemory => error.OutOfMemory,
            error.NoSpaceLeft => error.NoSpaceLeft,
            else => error.InputOutput,
        };
    }

    fn publish(ctx: *anyopaque, p: ports.Publication) ports.PublishError!u64 {
        const self: *FilePublish = @ptrCast(@alignCast(ctx));
        return self.publishInner(p) catch |err| mapErr(err);
    }

    fn publishInner(self: *FilePublish, p: ports.Publication) !u64 {
        var buf: std.ArrayList(u8) = .empty;
        defer buf.deinit(self.allocator);
        var w4: [4]u8 = undefined;
        std.mem.writeInt(u32, &w4, @intCast(p.tail.len), .little);
        try buf.appendSlice(self.allocator, &w4);
        for (p.tail) |r| {
            std.mem.writeInt(u32, &w4, @intCast(r.len), .little);
            try buf.appendSlice(self.allocator, &w4);
            try buf.appendSlice(self.allocator, r);
        }
        if (p.manifest) |m| {
            try buf.append(self.allocator, 1);
            std.mem.writeInt(u32, &w4, @intCast(m.len), .little);
            try buf.appendSlice(self.allocator, &w4);
            try buf.appendSlice(self.allocator, m);
        } else try buf.append(self.allocator, 0);
        const link = fault_io.link(&self.fault);
        const seq = self.next_seq;
        {
            const file = try self.dir.createFile(io, "tmp-pub", .{});
            defer file.close(io);
            try fault_io.writeAs(link, io, file, .intent_write, .log, buf.items, 0);
            try fault_io.sync(link, io, file, .intent_sync);
        }
        const name = nameOf(seq);
        try fault_io.rename(link, io, self.dir, "tmp-pub", &name, false);
        try fault_io.syncDir(link, io, self.dir, .publication_sync);
        fault_io.observe(link, .acknowledge);
        self.next_seq += 1;
        return seq;
    }

    const Parsed = struct { tail: [][]const u8, manifest: ?[]const u8 };

    fn parse(a: Allocator, bytes: []const u8) !Parsed {
        var at: usize = 0;
        if (bytes.len < 4) return error.Corrupt;
        const n = std.mem.readInt(u32, bytes[0..4], .little);
        at = 4;
        const tail = try a.alloc([]const u8, n);
        for (tail) |*r| {
            if (bytes.len < at + 4) return error.Corrupt;
            const len = std.mem.readInt(u32, bytes[at..][0..4], .little);
            at += 4;
            if (bytes.len < at + len) return error.Corrupt;
            r.* = bytes[at..][0..len];
            at += len;
        }
        if (bytes.len < at + 1) return error.Corrupt;
        var manifest: ?[]const u8 = null;
        if (bytes[at] == 1) {
            at += 1;
            if (bytes.len < at + 4) return error.Corrupt;
            const len = std.mem.readInt(u32, bytes[at..][0..4], .little);
            at += 4;
            if (bytes.len < at + len) return error.Corrupt;
            manifest = bytes[at..][0..len];
            at += len;
        } else at += 1;
        if (at != bytes.len) return error.Corrupt;
        return .{ .tail = tail, .manifest = manifest };
    }

    fn replay(ctx: *anyopaque, v: ports.ReplayVisitor) anyerror!void {
        const self: *FilePublish = @ptrCast(@alignCast(ctx));
        var arena = std.heap.ArenaAllocator.init(self.allocator);
        defer arena.deinit();
        const a = arena.allocator();
        const seqs = try self.list();
        defer self.allocator.free(seqs);
        const parsed = try a.alloc(Parsed, seqs.len);
        var current: ?[]const u8 = null;
        for (seqs, 0..) |seq, i| {
            const name = nameOf(seq);
            const bytes = try self.dir.readFileAlloc(io, &name, a, .limited(1 << 24));
            parsed[i] = try parse(a, bytes);
            if (parsed[i].manifest) |m| current = m;
        }
        if (current) |m| try v.manifest(v.ctx, m);
        for (seqs, parsed) |seq, p| if (p.tail.len > 0) try v.publication(v.ctx, seq, p.tail);
    }

    /// Count of committed publications that carry a manifest, and the decoded current one.
    fn manifestCount(self: *FilePublish) !usize {
        const seqs = try self.list();
        defer self.allocator.free(seqs);
        var n: usize = 0;
        for (seqs) |seq| {
            const name = nameOf(seq);
            const bytes = try self.dir.readFileAlloc(io, &name, self.allocator, .limited(1 << 24));
            defer self.allocator.free(bytes);
            const p = try parse(self.allocator, bytes);
            defer self.allocator.free(p.tail);
            if (p.manifest != null) n += 1;
        }
        return n;
    }
};

// ---- a counting BlobPort wrapper (records every address read) ----------------------------------

const CountingBlob = struct {
    inner: ports.BlobPort,
    allocator: Allocator,
    puts: std.ArrayList(ports.Addr) = .empty,
    gets: std.ArrayList(ports.Addr) = .empty,

    fn deinit(self: *CountingBlob) void {
        self.puts.deinit(self.allocator);
        self.gets.deinit(self.allocator);
    }
    fn port(self: *CountingBlob) ports.BlobPort {
        return .{ .ctx = self, .vtable = &.{ .put = put, .get = get, .has = has } };
    }
    fn put(ctx: *anyopaque, bytes: []const u8) ports.BlobError!ports.Addr {
        const self: *CountingBlob = @ptrCast(@alignCast(ctx));
        const addr = try self.inner.put(bytes);
        try self.puts.append(self.allocator, addr);
        return addr;
    }
    fn get(ctx: *anyopaque, a: Allocator, addr: ports.Addr, range: ?ports.Range) ports.BlobError![]u8 {
        const self: *CountingBlob = @ptrCast(@alignCast(ctx));
        try self.gets.append(self.allocator, addr);
        return self.inner.get(a, addr, range);
    }
    fn has(ctx: *anyopaque, addr: ports.Addr) ports.BlobError!bool {
        const self: *CountingBlob = @ptrCast(@alignCast(ctx));
        return self.inner.has(addr);
    }
    fn gotAddr(self: *const CountingBlob, addr: ports.Addr) bool {
        for (self.gets.items) |g| if (std.mem.eql(u8, &g, &addr)) return true;
        return false;
    }
};

// ---- reference model ---------------------------------------------------------------------------

const ModelEntry = struct { kind: st.Kind, revision: u64, partition: u32, vector: []const f32 };
const Model = std.StringHashMapUnmanaged(ModelEntry);

fn modelApply(a: Allocator, m: *Model, batch: []const st.Put) !void {
    for (batch) |e| switch (e) {
        .row => |r| try m.put(a, r.id, .{ .kind = .row, .revision = r.revision, .partition = r.partition, .vector = r.vector }),
        .tombstone => |x| try m.put(a, x.id, .{ .kind = .tombstone, .revision = x.revision, .partition = 0, .vector = &.{} }),
    };
}

fn sameBits(x: []const f32, y: []const f32) bool {
    if (x.len != y.len) return false;
    for (x, y) |p, q| if (@as(u32, @bitCast(p)) != @as(u32, @bitCast(q))) return false;
    return true;
}

/// The store's latest-revision view equals the model exactly (every id, kind, revision, partition,
/// every f32 bit), and holds no other id.
fn storeMatches(store: *const st.Store, m: *const Model, buf: []f32) bool {
    if (store.idCount() != m.count()) return false;
    var it = m.iterator();
    while (it.next()) |e| {
        const got = store.lookup(e.key_ptr.*, buf) orelse return false;
        const want = e.value_ptr.*;
        if (got.kind != want.kind or got.revision != want.revision) return false;
        if (want.kind == .row and (got.partition != want.partition or !sameBits(buf[0..store.dims], want.vector))) return false;
    }
    return true;
}

/// Every segment decodes strictly (done by open), its part roots equal computePartRoot over its rows,
/// and every published dead bit is exactly "a later segment holds the id".
fn checkSegments(a: Allocator, store: *const st.Store) !void {
    for (0..store.segmentCount()) |i| {
        const seg = store.segmentView(i);
        const vec = try a.alloc(f32, seg.dims * seg.row_count);
        defer a.free(vec);
        const rows = try a.alloc(ts.Row, seg.row_count);
        defer a.free(rows);
        for (0..seg.row_count) |r| rows[r] = .{ .partition = 0, .id = seg.rowId(r), .revision = seg.rowRevision(r), .vector = seg.readRowVector(r, vec[r * seg.dims ..][0..seg.dims]) };
        for (0..seg.partCount()) |pi| {
            const pe = seg.partAt(pi);
            const root = try ts.computePartRoot(space_id, rows[pe.first_row..][0..pe.row_count]);
            try t.expectEqualSlices(u8, &pe.merkle_root, &root);
        }
        const persisted = store.persistedDead(i);
        var count: u32 = 0;
        for (0..seg.row_count) |r| {
            var later = false;
            for (i + 1..store.segmentCount()) |j| {
                if (segmentHolds(store.segmentView(j), seg.rowId(r))) later = true;
            }
            const bit = (persisted[r / 64] >> @intCast(r % 64)) & 1 == 1;
            try t.expectEqual(later, bit);
            if (bit) count += 1;
        }
        try t.expectEqual(count, store.segmentEntry(i).dead_count);
    }
}

fn segmentHolds(seg: ts.Segment, id: []const u8) bool {
    for (0..seg.row_count) |r| if (std.mem.eql(u8, seg.rowId(r), id)) return true;
    var it = seg.tombstones();
    while (it.next()) |x| if (std.mem.eql(u8, x.id, id)) return true;
    return false;
}

// ---- (b) put, stale revision, idempotence ------------------------------------------------------

fn row(id: []const u8, revision: u64, partition: u32, vector: []const f32) st.Put {
    return .{ .row = .{ .id = id, .revision = revision, .partition = partition, .vector = vector } };
}
fn tomb(id: []const u8, revision: u64) st.Put {
    return .{ .tombstone = .{ .id = id, .revision = revision } };
}

fn fileCount(dir: std.Io.Dir) !usize {
    var walker = try dir.walk(t.allocator);
    defer walker.deinit();
    var n: usize = 0;
    while (try walker.next(io)) |e| {
        if (e.kind == .file) n += 1;
    }
    return n;
}

test "store: put is acknowledged after publish; stale revision refused; repeats are no-ops" {
    var tmp = t.tmpDir(.{});
    defer tmp.cleanup();
    var blob = pa.ArenaBlob.init(t.allocator, io, tmp.dir, "arena", .{ .store_id = store_uuid, .sync = false });
    defer blob.deinit();
    var mem: MemPublish = .{ .allocator = t.allocator };
    defer mem.deinit();
    var store = try st.Store.open(t.allocator, spaceOf(2), .{ .tail_seal_rows = 3, .tail_seal_bytes = 1 << 20 }, blob.port(), mem.port());
    defer store.deinit();

    const v1 = [_]f32{ 1, 2 };
    const r1 = try store.put(&.{row("a", 1, 0, &v1)});
    try t.expectEqual(@as(?u64, 1), r1.seq);
    try t.expectEqual(@as(u32, 1), r1.appended);
    // the first publication carries the generation-0 manifest: exactly one manifest is current.
    const m0 = try mf.decode(mem.currentManifest().?);
    try t.expectEqual(@as(u64, 0), m0.generation);
    try t.expectEqual(@as(u32, 0), m0.segment_count);
    try t.expectEqualSlices(u8, &(try d2.definitionId(definition(1))), &m0.definition_id);

    // idempotent: same (id, revision, bytes) again = no-op, store bytes identical.
    const before = mem.digest();
    const rep = try store.put(&.{row("a", 1, 0, &v1)});
    try t.expectEqual(@as(?u64, null), rep.seq);
    try t.expectEqual(@as(u32, 1), rep.repeated);
    try t.expectEqualSlices(u8, &before, &mem.digest());

    // equal revision with different bytes, partition or kind; lower revision: StaleRevision.
    const v2 = [_]f32{ 1, 3 };
    try t.expectError(error.StaleRevision, store.put(&.{row("a", 1, 0, &v2)}));
    try t.expectError(error.StaleRevision, store.put(&.{row("a", 1, 7, &v1)}));
    try t.expectError(error.StaleRevision, store.put(&.{tomb("a", 1)}));
    const negzero = [_]f32{ 1, 2 };
    _ = negzero;
    const zero_pos = [_]f32{ 0.0, 2 };
    const zero_neg = [_]f32{ -0.0, 2 };
    _ = try store.put(&.{row("z", 4, 0, &zero_pos)});
    try t.expectError(error.StaleRevision, store.put(&.{row("z", 4, 0, &zero_neg)}));
    try t.expectError(error.StaleRevision, store.put(&.{row("z", 3, 0, &zero_pos)}));
    // a put with one new and one stale entry is refused whole; nothing is published.
    const mid = mem.digest();
    try t.expectError(error.StaleRevision, store.put(&.{ row("new", 1, 0, &v1), row("a", 1, 0, &v2) }));
    try t.expect(store.lookup("new", null) == null);
    try t.expectEqualSlices(u8, &mid, &mem.digest());
    // duplicate id in one put: typed refusal.
    try t.expectError(error.DuplicateId, store.put(&.{ row("d", 1, 0, &v1), tomb("d", 2) }));
    try t.expectEqualSlices(u8, &mid, &mem.digest());
    // validation refusals
    try t.expectError(error.EmptyPut, store.put(&.{}));
    try t.expectError(error.InvalidId, store.put(&.{row("", 1, 0, &v1)}));
    try t.expectError(error.InvalidId, store.put(&.{row(&([_]u8{'x'} ** 161), 1, 0, &v1)}));
    try t.expectError(error.InvalidId, store.put(&.{row("\xff", 1, 0, &v1)}));
    try t.expectError(error.InvalidRevision, store.put(&.{row("b", 0, 0, &v1)}));
    try t.expectError(error.DimensionMismatch, store.put(&.{row("b", 1, 0, &.{1})}));
    try t.expectError(error.NonFinite, store.put(&.{row("b", 1, 0, &.{ std.math.nan(f32), 1 })}));
    try t.expectError(error.NonFinite, store.put(&.{row("b", 1, 0, &.{ 1, std.math.inf(f32) })}));
    try t.expectEqualSlices(u8, &mid, &mem.digest());

    // tombstone, tombstone repeat = no-op; higher revision row after a tombstone is accepted.
    _ = try store.put(&.{tomb("a", 2)});
    const tb = mem.digest();
    try t.expectEqual(@as(?u64, null), (try store.put(&.{tomb("a", 2)})).seq);
    try t.expectEqualSlices(u8, &tb, &mem.digest());
    try t.expectEqual(st.Kind.tombstone, store.lookup("a", null).?.kind);

    // repeats are recognised against sealed segment rows and tombstones too.
    try t.expect((try store.sealIfDue()) != null);
    try t.expectEqual(@as(usize, 1), store.segmentCount());
    const sealed = mem.digest();
    try t.expectEqual(@as(?u64, null), (try store.put(&.{tomb("a", 2)})).seq);
    try t.expectEqual(@as(?u64, null), (try store.put(&.{row("z", 4, 0, &zero_pos)})).seq);
    try t.expectError(error.StaleRevision, store.put(&.{row("z", 4, 0, &zero_neg)}));
    try t.expectEqualSlices(u8, &sealed, &mem.digest());
    var out: [2]f32 = undefined;
    const got = store.lookup("z", &out).?;
    try t.expectEqual(@as(u64, 4), got.revision);
    try t.expect(sameBits(&out, &zero_pos));
    _ = try store.put(&.{row("a", 3, 1, &v2)});
    try t.expectEqual(@as(u64, 3), store.lookup("a", &out).?.revision);
    try t.expect(sameBits(&out, &v2));
}

test "store: configuration and open refusals" {
    var mem: MemPublish = .{ .allocator = t.allocator };
    defer mem.deinit();
    var tmp = t.tmpDir(.{});
    defer tmp.cleanup();
    var blob = pa.ArenaBlob.init(t.allocator, io, tmp.dir, "arena", .{ .store_id = store_uuid, .sync = false });
    defer blob.deinit();
    const lim: st.Limits = .{ .tail_seal_rows = 2, .tail_seal_bytes = 1 << 20 };
    try t.expectError(error.InvalidConfig, st.Store.open(t.allocator, spaceOf(0), lim, blob.port(), mem.port()));
    try t.expectError(error.InvalidConfig, st.Store.open(t.allocator, spaceOf(65537), lim, blob.port(), mem.port()));
    try t.expectError(error.InvalidConfig, st.Store.open(t.allocator, spaceOf(2), .{ .tail_seal_rows = 0, .tail_seal_bytes = 1 }, blob.port(), mem.port()));
    var other = spaceOf(2);
    other.definition.space_id[5] ^= 1;
    try t.expectError(error.InvalidConfig, st.Store.open(t.allocator, other, lim, blob.port(), mem.port()));
    var bad_def = spaceOf(2);
    bad_def.definition.seed = 0;
    try t.expectError(error.InvalidConfig, st.Store.open(t.allocator, bad_def, lim, blob.port(), mem.port()));
    {
        var s = try st.Store.open(t.allocator, spaceOf(2), lim, blob.port(), mem.port());
        defer s.deinit();
        _ = try s.put(&.{ row("a", 1, 0, &.{ 1, 2 }), row("b", 1, 1, &.{ 3, 4 }) });
        _ = (try s.sealIfDue()).?;
        _ = try s.put(&.{row("a", 2, 0, &.{ 5, 6 })});
        try t.expectError(error.UnsortedPartitions, s.pin(&.{ 2, 1 }));
        try t.expectError(error.UnsortedPartitions, s.pin(&.{ 1, 1 }));
    }
    // the committed manifest names definition(1): another definition is refused.
    var def2 = spaceOf(2);
    def2.definition = definition(2);
    try t.expectError(error.DefinitionMismatch, st.Store.open(t.allocator, def2, lim, blob.port(), mem.port()));
    // a committed dimension that differs from the descriptor is Corrupt (segment dims).
    try t.expectError(error.Corrupt, st.Store.open(t.allocator, spaceOf(3), lim, blob.port(), mem.port()));
    // damaged truth blob: Corrupt, never a partial store.
    const m = try mf.decode(mem.currentManifest().?);
    const addr = m.segmentAt(0).truth_addr;
    const hex = arena_mod.hexName(addr[0..34].*);
    var path: [77]u8 = undefined;
    @memcpy(path[0..6], "arena/");
    path[6..8].* = hex[4..6].*;
    path[8] = '/';
    path[9..].* = hex;
    const file = try tmp.dir.openFile(io, &path, .{ .mode = .read_write });
    var one: [1]u8 = undefined;
    _ = try file.readPositionalAll(io, &one, 40);
    try file.writePositionalAll(io, &.{one[0] ^ 0x01}, 40);
    file.close(io);
    try t.expectError(error.Corrupt, st.Store.open(t.allocator, spaceOf(2), lim, blob.port(), mem.port()));
}

test "store: a dead bitmap that differs from the recomputation is Corrupt at open" {
    var tmp = t.tmpDir(.{});
    defer tmp.cleanup();
    var blob = pa.ArenaBlob.init(t.allocator, io, tmp.dir, "arena", .{ .store_id = store_uuid, .sync = false });
    defer blob.deinit();
    var mem: MemPublish = .{ .allocator = t.allocator };
    defer mem.deinit();
    const lim: st.Limits = .{ .tail_seal_rows = 2, .tail_seal_bytes = 1 << 20 };
    {
        var s = try st.Store.open(t.allocator, spaceOf(2), lim, blob.port(), mem.port());
        defer s.deinit();
        _ = try s.put(&.{ row("a", 1, 0, &.{ 1, 2 }), row("b", 1, 0, &.{ 3, 4 }) });
        _ = (try s.sealIfDue()).?;
        _ = try s.put(&.{ row("a", 2, 0, &.{ 5, 6 }), row("c", 1, 0, &.{ 7, 8 }) });
        const r = (try s.sealIfDue()).?;
        try t.expectEqual(@as(u32, 1), r.dead_updates);
    }
    // forge: a valid dead blob marking row "b" (not superseded) instead of "a", and a manifest naming it.
    const m = try mf.decode(mem.currentManifest().?);
    var entries: [2]mf.SegmentEntry = undefined;
    _ = try m.copySegments(&entries);
    var buf: [st.dead.encodedLen(2)]u8 = undefined;
    const forged = try st.dead.encode(entries[0].truth_digest, 2, &.{0b10}, &buf);
    entries[0].dead_addr = try blob.port().put(forged);
    var mbuf: [mf.header_bytes + 2 * mf.segment_entry_bytes]u8 = undefined;
    const bytes = try mf.encode(.{ .space_id = m.space_id, .definition_id = m.definition_id, .generation = m.generation + 1, .sealed_through = m.sealed_through, .segments = &entries }, &mbuf);
    _ = try mem.port().publish(.{ .manifest = bytes });
    try t.expectError(error.Corrupt, st.Store.open(t.allocator, spaceOf(2), lim, blob.port(), mem.port()));
}

// ---- (d) seal ----------------------------------------------------------------------------------

test "store: seal sorts by (partition, id), part roots equal computePartRoot, generation + 1, tail replays above sealed_through only" {
    var tmp = t.tmpDir(.{});
    defer tmp.cleanup();
    var blob = pa.ArenaBlob.init(t.allocator, io, tmp.dir, "arena", .{ .store_id = store_uuid, .sync = false });
    defer blob.deinit();
    var mem: MemPublish = .{ .allocator = t.allocator };
    defer mem.deinit();
    const lim: st.Limits = .{ .tail_seal_rows = 3, .tail_seal_bytes = 1 << 20 };
    var store = try st.Store.open(t.allocator, spaceOf(3), lim, blob.port(), mem.port());
    defer store.deinit();
    const s1 = (try store.put(&.{ row("a", 1, 2, &.{ 1, 2, 3 }), row("b", 1, 1, &.{ 4, 5, 6 }) })).seq.?;
    try t.expect((try store.sealIfDue()) == null); // 2 < 3
    const s2 = (try store.put(&.{ row("c", 1, 1, &.{ 7, 8, 9 }), row("d", 1, 0, &.{ 1, 1, 1 }) })).seq.?;
    const s3 = (try store.put(&.{row("a", 2, 0, &.{ 2, 2, 2 })})).seq.?;
    try t.expectEqual(@as(u64, 5), store.tailEntries());
    // shortest run of whole publications reaching 3 entries: s1, s2.
    const r = (try store.sealIfDue()).?;
    try t.expectEqual(@as(u64, 1), r.generation);
    try t.expectEqual(s1, r.seq_lo);
    try t.expectEqual(s2, r.sealed_through);
    try t.expectEqual(@as(u32, 4), r.rows);
    try t.expectEqual(@as(u64, 1), store.tailEntries()); // s3 stays in the tail
    const seg = store.segmentView(0);
    const want = [_]struct { p: u32, id: []const u8 }{ .{ .p = 0, .id = "d" }, .{ .p = 1, .id = "b" }, .{ .p = 1, .id = "c" }, .{ .p = 2, .id = "a" } };
    for (want, 0..) |w, i| try t.expectEqualStrings(w.id, seg.rowId(i));
    try t.expectEqual(@as(usize, 3), seg.partCount());
    for (0..3) |pi| try t.expectEqual(want[seg.partAt(pi).first_row].p, seg.partAt(pi).partition);
    try checkSegments(t.allocator, &store);
    const m = try mf.decode(mem.currentManifest().?);
    try t.expectEqual(@as(u64, 1), m.generation);
    try t.expectEqual(s2, m.sealed_through);
    try t.expectEqualSlices(u8, &r.truth_addr, &m.segmentAt(0).truth_addr);
    try t.expectEqualSlices(u8, &seg.digest, &m.segmentAt(0).truth_digest);
    try t.expectEqualSlices(u8, &m.manifest_id, &store.snapshot().manifest_id.?);
    // "a" rev 1 in the segment is superseded by the tail: not current, but not in the published bitmap.
    try t.expectEqual(@as(u32, 0), m.segmentAt(0).dead_count);
    var pin = try store.pin(null);
    defer pin.release();
    try t.expectEqual(@as(u64, 1 << 3), pin.segments[0].dead[0]); // rows (d, b, c, a): "a" = row 3
    _ = s3;

    // recovery replays only the publications above sealed_through.
    var re = try st.Store.open(t.allocator, spaceOf(3), lim, blob.port(), mem.port());
    defer re.deinit();
    try t.expectEqual(@as(u64, 1), re.tailEntries());
    try t.expectEqual(@as(usize, 1), re.tailPublications());
    try t.expectEqual(store.snapshot().generation, re.snapshot().generation);
    try t.expectEqual(store.snapshot().tail_through, re.snapshot().tail_through);
    var out: [3]f32 = undefined;
    try t.expectEqual(@as(u64, 2), re.lookup("a", &out).?.revision);
    try t.expect(sameBits(&out, &.{ 2, 2, 2 }));
}

test "store: a run holding only tombstones is extended by whole publications until it keeps a row" {
    var tmp = t.tmpDir(.{});
    defer tmp.cleanup();
    var blob = pa.ArenaBlob.init(t.allocator, io, tmp.dir, "arena", .{ .store_id = store_uuid, .sync = false });
    defer blob.deinit();
    var mem: MemPublish = .{ .allocator = t.allocator };
    defer mem.deinit();
    var store = try st.Store.open(t.allocator, spaceOf(1), .{ .tail_seal_rows = 1, .tail_seal_bytes = 1 << 20 }, blob.port(), mem.port());
    defer store.deinit();
    _ = try store.put(&.{tomb("x", 1)});
    try t.expect((try store.sealIfDue()) == null);
    _ = try store.put(&.{ row("y", 1, 0, &.{1}), row("x2", 1, 0, &.{2}) });
    _ = try store.put(&.{tomb("x2", 2)});
    const r = (try store.sealIfDue()).?;
    try t.expectEqual(@as(u32, 2), r.rows); // run = first two publications (x tomb, y, x2)
    try t.expectEqual(@as(u32, 1), r.tombs);
    try t.expectEqual(@as(u64, 1), store.tailEntries());
    const r2 = (try store.sealIfDue());
    try t.expect(r2 == null); // tail: one tombstone only
    // the bytes limit also triggers
    var s2 = try st.Store.open(t.allocator, spaceOf(1), .{ .tail_seal_rows = 1000, .tail_seal_bytes = 1 }, blob.port(), mem.port());
    defer s2.deinit();
    _ = try s2.put(&.{row("w", 1, 0, &.{3})});
    const r3 = (try s2.sealIfDue()).?;
    try t.expectEqual(@as(u64, 2), r3.generation);
    try t.expectEqual(@as(u32, 1), r3.dead_updates); // x2 row in segment 1 superseded by its tombstone
    try checkSegments(t.allocator, &s2);
}

// ---- (c) orphan --------------------------------------------------------------------------------

test "store: orphan truth blob of a refused manifest publish is never read and is adopted by the next seal" {
    var tmp = t.tmpDir(.{});
    defer tmp.cleanup();
    var ablob = pa.ArenaBlob.init(t.allocator, io, tmp.dir, "arena", .{ .store_id = store_uuid });
    defer ablob.deinit();
    var mem: MemPublish = .{ .allocator = t.allocator };
    defer mem.deinit();
    const lim: st.Limits = .{ .tail_seal_rows = 2, .tail_seal_bytes = 1 << 20 };
    var first: ports.Addr = undefined;
    var orphan: ports.Addr = undefined;
    var orphan_dead: ports.Addr = undefined;
    {
        var cb: CountingBlob = .{ .inner = ablob.port(), .allocator = t.allocator };
        defer cb.deinit();
        var store = try st.Store.open(t.allocator, spaceOf(2), lim, cb.port(), mem.port());
        defer store.deinit();
        _ = try store.put(&.{ row("a", 1, 0, &.{ 1, 2 }), row("b", 1, 0, &.{ 3, 4 }) });
        first = (try store.sealIfDue()).?.truth_addr;
        _ = try store.put(&.{ row("a", 2, 0, &.{ 5, 6 }), row("c", 1, 0, &.{ 7, 8 }) });
        mem.fail_next_manifest = true;
        const puts_before = cb.puts.items.len;
        try t.expectError(error.InputOutput, store.sealIfDue());
        // the truth blob and the dead bitmap of segment 1 were written and synced; no manifest names them.
        try t.expectEqual(puts_before + 2, cb.puts.items.len);
        orphan = cb.puts.items[puts_before];
        orphan_dead = cb.puts.items[puts_before + 1];
        try t.expect(try ablob.port().has(orphan));
        try t.expectEqual(@as(u64, 1), store.snapshot().generation);
        try t.expectEqual(@as(u64, 2), store.tailEntries());
    }
    const arena_dir = try tmp.dir.openDir(io, "arena", .{ .iterate = true });
    defer arena_dir.close(io);
    const files_before = try fileCount(arena_dir);
    var cb: CountingBlob = .{ .inner = ablob.port(), .allocator = t.allocator };
    defer cb.deinit();
    var store = try st.Store.open(t.allocator, spaceOf(2), lim, cb.port(), mem.port());
    defer store.deinit();
    // recovery reads exactly the blobs the current manifest names, never the orphan.
    try t.expectEqual(@as(usize, 1), cb.gets.items.len);
    try t.expect(cb.gotAddr(first));
    try t.expect(!cb.gotAddr(orphan) and !cb.gotAddr(orphan_dead));
    const r = (try store.sealIfDue()).?;
    try t.expectEqualSlices(u8, &orphan, &r.truth_addr);
    try t.expectEqualSlices(u8, &orphan_dead, &store.segmentEntry(0).dead_addr);
    try t.expectEqual(files_before, try fileCount(arena_dir)); // adopted, nothing new, nothing removed
    try checkSegments(t.allocator, &store);
}

// ---- (f) zero cost -----------------------------------------------------------------------------

const CountingAllocator = struct {
    child: Allocator,
    allocs: usize = 0,

    fn allocator(self: *CountingAllocator) Allocator {
        return .{ .ptr = self, .vtable = &.{ .alloc = alloc, .resize = resize, .remap = remap, .free = free } };
    }
    fn alloc(ctx: *anyopaque, len: usize, alignment: std.mem.Alignment, ret: usize) ?[*]u8 {
        const self: *CountingAllocator = @ptrCast(@alignCast(ctx));
        self.allocs += 1;
        return self.child.rawAlloc(len, alignment, ret);
    }
    fn resize(ctx: *anyopaque, memory: []u8, alignment: std.mem.Alignment, new_len: usize, ret: usize) bool {
        const self: *CountingAllocator = @ptrCast(@alignCast(ctx));
        self.allocs += 1;
        return self.child.rawResize(memory, alignment, new_len, ret);
    }
    fn remap(ctx: *anyopaque, memory: []u8, alignment: std.mem.Alignment, new_len: usize, ret: usize) ?[*]u8 {
        const self: *CountingAllocator = @ptrCast(@alignCast(ctx));
        self.allocs += 1;
        return self.child.rawRemap(memory, alignment, new_len, ret);
    }
    fn free(ctx: *anyopaque, memory: []u8, alignment: std.mem.Alignment, ret: usize) void {
        const self: *CountingAllocator = @ptrCast(@alignCast(ctx));
        self.child.rawFree(memory, alignment, ret);
    }
};

fn threadCount() !usize {
    var dir = try std.Io.Dir.cwd().openDir(io, "/proc/self/task", .{ .iterate = true });
    defer dir.close(io);
    var it = dir.iterate();
    var n: usize = 0;
    while (try it.next(io)) |_| n += 1;
    return n;
}

test "store: zero cost with no space data: no allocation, no file, no I/O, no thread" {
    var tmp = t.tmpDir(.{});
    defer tmp.cleanup();
    var counting: CountingAllocator = .{ .child = t.allocator };
    const a = counting.allocator();
    var mem: MemPublish = .{ .allocator = t.allocator };
    defer mem.deinit();
    var sink: fault_io.Sink = .{};
    const threads_before = try threadCount();
    fault_io.active = &sink;
    {
        var blob = pa.ArenaBlob.init(a, io, tmp.dir, "arena", .{ .store_id = store_uuid });
        defer blob.deinit();
        var store = try st.Store.open(a, spaceOf(1024), .{ .tail_seal_rows = 1, .tail_seal_bytes = 1 }, blob.port(), mem.port());
        defer store.deinit();
        try t.expect((try store.sealIfDue()) == null);
        try t.expect(store.lookup("a", null) == null);
        var pin = try store.pin(null);
        pin.release();
        try t.expectEqual(@as(?mf.ManifestId, null), store.snapshot().manifest_id);
        try t.expect(!blob.isOpen());
    }
    fault_io.active = null;
    try t.expectEqual(@as(usize, 0), counting.allocs);
    try t.expectEqual(@as(u64, 0), sink.totalWritten());
    for (sink.read) |n| try t.expectEqual(@as(u64, 0), n);
    try t.expectEqual(@as(u64, 0), sink.file_syncs + sink.dir_syncs);
    try t.expectEqual(@as(usize, 0), mem.publishes);
    tmp.dir.access(io, "arena", .{}) catch |err| {
        try t.expectEqual(error.FileNotFound, err);
        try t.expectEqual(threads_before, try threadCount());
        return;
    };
    return error.ArenaCreated;
}

// ---- (g) chunked segment ------------------------------------------------------------------------

test "store: a segment above 64 KiB goes through putChunked and ranged gets return the exact bytes" {
    var tmp = t.tmpDir(.{});
    defer tmp.cleanup();
    var blob = pa.ArenaBlob.init(t.allocator, io, tmp.dir, "arena", .{ .store_id = store_uuid });
    defer blob.deinit();
    var mem: MemPublish = .{ .allocator = t.allocator };
    defer mem.deinit();
    const dims = 512;
    var store = try st.Store.open(t.allocator, spaceOf(dims), .{ .tail_seal_rows = 40, .tail_seal_bytes = 1 << 30 }, blob.port(), mem.port());
    defer store.deinit();
    var prng = std.Random.DefaultPrng.init(0x64);
    const r = prng.random();
    var vec: [dims]f32 = undefined;
    var ids: [40][8]u8 = undefined;
    for (0..40) |i| {
        for (&vec) |*x| x.* = @floatFromInt(r.intRangeAtMost(i32, -1000, 1000));
        _ = try std.fmt.bufPrint(&ids[i], "row-{d:0>4}", .{i});
        _ = try store.put(&.{row(&ids[i], 1, @intCast(i % 3), &vec)});
    }
    const res = (try store.sealIfDue()).?;
    const seg = store.segmentView(0);
    try t.expect(seg.bytes.len > pa.chunk_threshold);
    const hash = try pa.arenaHash(res.truth_addr);
    const arena_dir = try tmp.dir.openDir(io, "arena", .{});
    defer arena_dir.close(io);
    try arena_dir.access(io, &arena_mod.chunked.path(hash), .{});
    const port = blob.port();
    for (0..32) |_| {
        const start = r.uintLessThan(usize, seg.bytes.len);
        const end = start + r.uintAtMost(usize, seg.bytes.len - start);
        const got = try port.get(t.allocator, res.truth_addr, .{ .start = start, .end = end });
        defer t.allocator.free(got);
        try t.expectEqualSlices(u8, seg.bytes[start..end], got);
    }
    // reopen reads it back through the chunked path and decodes strictly
    var re = try st.Store.open(t.allocator, spaceOf(dims), .{ .tail_seal_rows = 40, .tail_seal_bytes = 1 << 30 }, blob.port(), mem.port());
    defer re.deinit();
    try t.expectEqualSlices(u8, seg.bytes, re.segmentView(0).bytes);
    try checkSegments(t.allocator, &re);
}

// ---- (e) latest-revision resolution on seeded histories -----------------------------------------

const hist_ids = [_][]const u8{ "k0", "k1", "k2", "k3", "k4", "k5", "k6", "k7" };

fn checkReadSide(a: Allocator, store: *st.Store, m: *const Model, authorised: ?[]const u32) !void {
    var pin = try store.pin(authorised);
    defer pin.release();
    // every current row of an authorised partition appears exactly once: live segment rows + tail rows.
    var seen: usize = 0;
    var buf: [8]f32 = undefined;
    for (pin.segments) |si| {
        const seg = si.segment;
        for (0..seg.row_count) |r| {
            const id = seg.rowId(r);
            const want = m.get(id).?;
            const current = want.kind == .row and want.revision == seg.rowRevision(r);
            const dead_bit = (si.dead[r / 64] >> @intCast(r % 64)) & 1 == 1;
            try t.expectEqual(!current, dead_bit);
        }
        for (si.parts) |pe| {
            if (authorised) |list| try t.expect(std.mem.indexOfScalar(u32, list, pe.partition) != null);
            for (pe.first_row..pe.first_row + pe.row_count) |r| {
                if ((si.dead[r / 64] >> @intCast(r % 64)) & 1 == 0) seen += 1;
            }
        }
    }
    for (pin.tail) |tr| {
        const want = m.get(tr.id).?;
        try t.expect(want.kind == .row and want.revision == tr.revision and want.partition == tr.partition and sameBits(tr.vector, want.vector));
        seen += 1;
    }
    var expect: usize = 0;
    var it = m.iterator();
    while (it.next()) |e| {
        if (e.value_ptr.kind != .row) continue;
        if (authorised) |list| if (std.mem.indexOfScalar(u32, list, e.value_ptr.partition) == null) continue;
        expect += 1;
    }
    try t.expectEqual(expect, seen);
    _ = a;
    _ = &buf;
}

test "store: latest-revision resolution over 3 segments + tail equals the reference model (10^3 seeded histories)" {
    var tmp = t.tmpDir(.{});
    defer tmp.cleanup();
    var blob = pa.ArenaBlob.init(t.allocator, io, tmp.dir, "arena", .{ .store_id = store_uuid, .sync = false });
    defer blob.deinit();
    var prng = std.Random.DefaultPrng.init(0xe5eed);
    const r = prng.random();
    const dims = 4;
    var buf: [dims]f32 = undefined;
    var histories_with_dead: usize = 0;
    for (0..1000) |h| {
        var arena = std.heap.ArenaAllocator.init(t.allocator);
        defer arena.deinit();
        const a = arena.allocator();
        var mem: MemPublish = .{ .allocator = t.allocator };
        defer mem.deinit();
        const lim: st.Limits = .{ .tail_seal_rows = r.intRangeAtMost(u32, 2, 6), .tail_seal_bytes = 1 << 20 };
        var store = try st.Store.open(t.allocator, spaceOf(dims), lim, blob.port(), mem.port());
        defer store.deinit();
        var model: Model = .empty;
        var ops: usize = 0;
        while (store.segmentCount() < 3 or ops < 12) : (ops += 1) {
            // one put: 1..3 distinct ids
            const n = r.intRangeAtMost(usize, 1, 3);
            var picked: [3]usize = undefined;
            var batch: [3]st.Put = undefined;
            var k: usize = 0;
            while (k < n) {
                const id = r.uintLessThan(usize, hist_ids.len);
                if (std.mem.indexOfScalar(usize, picked[0..k], id) != null) continue;
                picked[k] = id;
                const cur = model.get(hist_ids[id]);
                const rev = if (cur) |c| c.revision + r.intRangeAtMost(u64, 1, 3) else r.intRangeAtMost(u64, 1, 5);
                const choice = r.uintLessThan(u8, 10);
                if (cur != null and choice == 0) {
                    const c = cur.?; // exact repeat
                    batch[k] = if (c.kind == .row) row(hist_ids[id], c.revision, c.partition, c.vector) else tomb(hist_ids[id], c.revision);
                } else if (choice <= 2) {
                    batch[k] = tomb(hist_ids[id], rev);
                } else {
                    const v = try a.alloc(f32, dims);
                    for (v) |*x| x.* = @as(f32, @floatFromInt(r.intRangeAtMost(i32, -64, 64))) / 8.0;
                    batch[k] = row(hist_ids[id], rev, r.uintLessThan(u32, 3), v);
                }
                k += 1;
            }
            // occasionally a stale attempt first: refused, nothing changes
            if (r.uintLessThan(u8, 8) == 0) {
                const id = hist_ids[picked[0]];
                if (model.get(id)) |c| {
                    const stale_rev = c.revision - (if (c.revision > 1) r.uintLessThan(u64, 2) else 0);
                    const v = try a.alloc(f32, dims);
                    @memset(v, 99);
                    try t.expectError(error.StaleRevision, store.put(&.{row(id, stale_rev, c.partition, v)}));
                }
            }
            _ = try store.put(batch[0..n]);
            try modelApply(a, &model, batch[0..n]);
            if (store.segmentCount() < 3 or r.boolean()) _ = try store.sealIfDue();
        }
        // leave a non-empty tail: one more put, no seal
        {
            const v = try a.alloc(f32, dims);
            for (v) |*x| x.* = @floatFromInt(r.intRangeAtMost(i32, -8, 8));
            const id = hist_ids[r.uintLessThan(usize, hist_ids.len)];
            const rev = if (model.get(id)) |c| c.revision + 1 else 1;
            const last = [_]st.Put{row(id, rev, r.uintLessThan(u32, 3), v)};
            _ = try store.put(&last);
            try modelApply(a, &model, &last);
        }
        try t.expect(store.segmentCount() >= 3 and store.tailEntries() >= 1);
        try t.expect(storeMatches(&store, &model, &buf));
        try checkSegments(t.allocator, &store);
        try checkReadSide(a, &store, &model, null);
        try checkReadSide(a, &store, &model, &.{ 0, 2 });
        for (0..store.segmentCount()) |i| {
            if (store.segmentEntry(i).dead_count != 0) histories_with_dead += 1;
        }
        // recovery gives the same answers
        var re = try st.Store.open(t.allocator, spaceOf(dims), lim, blob.port(), mem.port());
        defer re.deinit();
        try t.expect(storeMatches(&re, &model, &buf));
        try t.expectEqual(store.snapshot().generation, re.snapshot().generation);
        try t.expectEqual(store.snapshot().tail_through, re.snapshot().tail_through);
        try t.expectEqual(store.tailEntries(), re.tailEntries());
        _ = h;
    }
    try t.expect(histories_with_dead > 500);
}

test "store: a pinned snapshot stays valid after later puts, seals and store close" {
    var tmp = t.tmpDir(.{});
    defer tmp.cleanup();
    var blob = pa.ArenaBlob.init(t.allocator, io, tmp.dir, "arena", .{ .store_id = store_uuid, .sync = false });
    defer blob.deinit();
    var mem: MemPublish = .{ .allocator = t.allocator };
    defer mem.deinit();
    var store = try st.Store.open(t.allocator, spaceOf(2), .{ .tail_seal_rows = 2, .tail_seal_bytes = 1 << 20 }, blob.port(), mem.port());
    _ = try store.put(&.{ row("a", 1, 0, &.{ 1, 2 }), row("b", 1, 0, &.{ 3, 4 }) });
    _ = (try store.sealIfDue()).?;
    _ = try store.put(&.{row("c", 1, 0, &.{ 5, 6 })});
    var pin = try store.pin(null);
    defer pin.release();
    const snap = pin.snapshot;
    _ = try store.put(&.{ row("a", 2, 0, &.{ 7, 8 }), tomb("c", 2) });
    _ = (try store.sealIfDue()).?;
    try t.expect(store.snapshot().generation == snap.generation + 1);
    store.deinit();
    try t.expectEqual(@as(usize, 1), pin.segments.len);
    try t.expectEqual(@as(u64, 0), pin.segments[0].dead[0]);
    try t.expectEqualStrings("a", pin.segments[0].segment.rowId(0));
    try t.expectEqual(@as(usize, 1), pin.tail.len);
    try t.expectEqualStrings("c", pin.tail[0].id);
    try t.expect(sameBits(pin.tail[0].vector, &.{ 5, 6 }));
}

// ---- (a) crash matrix ---------------------------------------------------------------------------

const F = struct {
    pub const FaultPoint = fault_io.Point;
    pub const FaultAction = fault_io.Action;
    pub const FaultHook = struct { context: *anyopaque, visit: *const fn (*anyopaque, FaultPoint, u64) FaultAction };
};
const n_points = @typeInfo(fault_io.Point).@"enum".fields.len;

const Cut = struct {
    counts: [n_points]u64 = .{0} ** n_points,
    point: ?fault_io.Point = null,
    nth: u64 = 0,

    fn visit(ctx: *anyopaque, point: F.FaultPoint, _: u64) F.FaultAction {
        const self: *Cut = @ptrCast(@alignCast(ctx));
        const i = @intFromEnum(point);
        self.counts[i] += 1;
        if (self.point) |p| if (p == point and self.counts[i] == self.nth) return .crash;
        return .proceed;
    }
};

const crash_dims = 3;
const crash_puts = 14;
const crash_limits: st.Limits = .{ .tail_seal_rows = 4, .tail_seal_bytes = 1 << 20 };
const crash_ids = [_][]const u8{ "c0", "c1", "c2", "c3", "c4" };

/// The deterministic workload: every put is new or an exact repeat (never stale).
fn crashPlan(a: Allocator) ![]const []const st.Put {
    var prng = std.Random.DefaultPrng.init(0xc0c7);
    const r = prng.random();
    var model: Model = .empty;
    const plan = try a.alloc([]const st.Put, crash_puts);
    for (plan) |*p| {
        const n = r.intRangeAtMost(usize, 1, 3);
        const batch = try a.alloc(st.Put, n);
        var picked: [3]usize = undefined;
        var k: usize = 0;
        while (k < n) {
            const id = r.uintLessThan(usize, crash_ids.len);
            if (std.mem.indexOfScalar(usize, picked[0..k], id) != null) continue;
            picked[k] = id;
            const cur = model.get(crash_ids[id]);
            const choice = r.uintLessThan(u8, 10);
            if (cur != null and choice == 0) {
                const c = cur.?;
                batch[k] = if (c.kind == .row) row(crash_ids[id], c.revision, c.partition, c.vector) else tomb(crash_ids[id], c.revision);
            } else if (cur != null and choice <= 2) {
                batch[k] = tomb(crash_ids[id], cur.?.revision + 1);
            } else {
                const v = try a.alloc(f32, crash_dims);
                for (v) |*x| x.* = @floatFromInt(r.intRangeAtMost(i32, -9, 9));
                batch[k] = row(crash_ids[id], if (cur) |c| c.revision + 1 else 1, r.uintLessThan(u32, 2), v);
            }
            k += 1;
        }
        try modelApply(a, &model, batch);
        p.* = batch;
    }
    return plan;
}

/// What the crash workload does besides put and seal.
const CrashMode = enum {
    truth,
    /// Every q8 table is built, stored and catalogued after each seal.
    derived,
    /// As `derived`, with the planted fault: the blob port acknowledges a blob it has not written, so
    /// the catalogue record is published before the blob is on the disk.
    derived_unsynced,

    fn space(self: CrashMode) st.Space {
        return if (self == .truth) spaceOf(crash_dims) else q8Space(crash_dims);
    }
};

fn openParts(dir: std.Io.Dir, blob: *pa.ArenaBlob, fp: *FilePublish, a: Allocator) !void {
    blob.* = pa.ArenaBlob.init(a, io, dir, "arena", .{ .store_id = store_uuid });
    fp.* = try FilePublish.open(a, dir, "log");
}

/// Runs the workload; after each acknowledged put appends one byte to `ledger` (no sync needed: the
/// cut is SIGKILL, the page cache survives).
fn runWorkload(dir: std.Io.Dir, plan: []const []const st.Put, cut: ?*Cut, mode: CrashMode) !void {
    const a = std.heap.page_allocator;
    var blob: pa.ArenaBlob = undefined;
    var fp: FilePublish = undefined;
    try openParts(dir, &blob, &fp, a);
    defer blob.deinit();
    defer fp.close();
    var fc: FileCatalog = undefined;
    if (mode != .truth) fc = try FileCatalog.open(a, dir);
    defer if (mode != .truth) fc.close();
    if (cut) |c| {
        const hook: *F.FaultHook = try a.create(F.FaultHook);
        hook.* = .{ .context = c, .visit = Cut.visit };
        (try blob.handle()).fault.attach(F, hook);
        fp.fault.attach(F, hook);
        if (mode != .truth) fc.fault.attach(F, hook);
    }
    var store = try st.Store.open(a, mode.space(), crash_limits, blob.port(), fp.port());
    defer store.deinit();
    var late: LateBlob = .{ .inner = blob.port(), .allocator = a };
    if (mode != .truth) try store.attachDerived(.{ .metric = .dot, .threads = 1, .blob = if (mode == .derived) blob.port() else late.port(), .catalog = fc.port() });
    const ledger = try dir.createFile(io, "ledger", .{});
    defer ledger.close(io);
    for (plan, 0..) |batch, i| {
        _ = try store.put(batch);
        try ledger.writePositionalAll(io, &.{1}, i);
        _ = try store.sealIfDue();
        if (mode != .truth) buildAll(&store);
        try late.flush();
    }
}

fn verifyRecovered(dir: std.Io.Dir, plan: []const []const st.Put, mode: CrashMode) !void {
    const a = t.allocator;
    var arena = std.heap.ArenaAllocator.init(a);
    defer arena.deinit();
    const ma = arena.allocator();
    const ledger = dir.readFileAlloc(io, "ledger", a, .limited(1024)) catch |err| switch (err) {
        error.FileNotFound => try a.dupe(u8, ""),
        else => return err,
    };
    const acked = ledger.len;
    a.free(ledger);
    var m_acked: Model = .empty;
    for (plan[0..acked]) |b| try modelApply(ma, &m_acked, b);
    var m_inflight: Model = .empty;
    for (plan[0..@min(acked + 1, plan.len)]) |b| try modelApply(ma, &m_inflight, b);

    var blob: pa.ArenaBlob = undefined;
    var fp: FilePublish = undefined;
    try openParts(dir, &blob, &fp, a);
    defer blob.deinit();
    defer fp.close();
    var buf: [crash_dims]f32 = undefined;
    // the kernel's recovery first (chapter 05 section 2): under the owner lock the arena removes the
    // temp files and rootless chunk directories of interrupted puts (src/storage/arena.zig:272,
    // chapter 03 section 4 item 7); committed blobs are never touched.
    _ = try (try blob.handle()).removeOrphanTemps();
    {
        var store = try st.Store.open(a, mode.space(), crash_limits, blob.port(), fp.port());
        defer store.deinit();
        // every acknowledged row survives with identical bytes and latest revision; the in-flight put
        // is wholly present or wholly absent; nothing else is visible.
        if (!storeMatches(&store, &m_acked, &buf) and !storeMatches(&store, &m_inflight, &buf)) return error.RecoveredStateMismatch;
        // exactly one manifest is current once anything was committed; its segments decode strictly
        // (open) and their part roots equal computePartRoot.
        if (acked > 0) try t.expect(store.snapshot().manifest_id != null);
        if (store.snapshot().manifest_id) |id| {
            try t.expect(try fp.manifestCount() >= 1);
            var cur: ?[]const u8 = null;
            var probe: struct {
                last: *?[]const u8,
                fn onM(ctx: *anyopaque, bytes: []const u8) anyerror!void {
                    const s: *@This() = @ptrCast(@alignCast(ctx));
                    s.last.* = try t.allocator.dupe(u8, bytes);
                }
                fn onP(_: *anyopaque, _: u64, _: []const []const u8) anyerror!void {}
            } = .{ .last = &cur };
            try fp.port().replay(.{ .ctx = &probe, .manifest = @TypeOf(probe).onM, .publication = @TypeOf(probe).onP });
            defer if (cur) |c| t.allocator.free(c);
            const m = try mf.decode(cur.?);
            try t.expectEqualSlices(u8, &id, &m.manifest_id);
        }
        try checkSegments(a, &store);
        if (mode != .truth) try verifyDerived(dir, &store, blob.port());
        // the store keeps working: a retried seal adopts any orphan and a new put is acknowledged.
        _ = try store.sealIfDue();
        _ = try store.put(&.{row("after", 1, 0, &.{ 1, 2, 3 })});
    }
    var store = try st.Store.open(a, mode.space(), crash_limits, blob.port(), fp.port());
    defer store.deinit();
    try t.expect(store.lookup("after", null) != null);
    try checkSegments(a, &store);
}

/// Kill a child at every visit of every fault point of the workload and verify what is left. Returns
/// the visits of a run without a cut; `tally` counts the cuts that verified and, for the planted
/// fault only, those that ended in error.CatalogBeforeBlob.
const Tally = struct { passed: u64 = 0, caught: u64 = 0 };

fn crashMatrix(plan: []const []const st.Put, mode: CrashMode, tally: *Tally) !Cut {
    var dry: Cut = .{};
    {
        var tmp = t.tmpDir(.{});
        defer tmp.cleanup();
        try runWorkload(tmp.dir, plan, &dry, mode);
        try verifyRecovered(tmp.dir, plan, mode);
    }
    const linux = std.os.linux;
    for (std.enums.values(fault_io.Point)) |point| {
        const n_visits = dry.counts[@intFromEnum(point)];
        var nth: u64 = 1;
        while (nth <= n_visits) : (nth += 1) {
            var tmp = t.tmpDir(.{});
            defer tmp.cleanup();
            const pid = linux.fork();
            try t.expectEqual(.SUCCESS, std.posix.errno(pid));
            if (pid == 0) {
                var cut: Cut = .{ .point = point, .nth = nth };
                runWorkload(tmp.dir, plan, &cut, mode) catch linux.exit_group(91);
                linux.exit_group(92);
            }
            var status: u32 = undefined;
            while (true) {
                const waited = linux.waitpid(@intCast(pid), &status, 0);
                if (std.posix.errno(waited) == .INTR) continue;
                try t.expectEqual(pid, waited);
                break;
            }
            if (!linux.W.IFSIGNALED(status) or linux.W.TERMSIG(status) != linux.SIG.KILL) {
                std.debug.print("cut {s}#{d}: child not killed (status {x})\n", .{ @tagName(point), nth, status });
                return error.CutNotReached;
            }
            if (verifyRecovered(tmp.dir, plan, mode)) |_| {
                tally.passed += 1;
            } else |err| {
                if (mode == .derived_unsynced and err == error.CatalogBeforeBlob) {
                    tally.caught += 1;
                    continue;
                }
                std.debug.print("cut {s}#{d}: {s}\n", .{ @tagName(point), nth, @errorName(err) });
                return err;
            }
        }
    }
    return dry;
}

fn visits(dry: Cut) struct { total: u64, points: usize } {
    var total: u64 = 0;
    var points: usize = 0;
    for (dry.counts) |c| {
        total += c;
        if (c > 0) points += 1;
    }
    return .{ .total = total, .points = points };
}

test "store: crash matrix: a kill at every fault point during put and seal loses no acknowledged row" {
    if (builtin.os.tag != .linux) return error.SkipZigTest;
    var plan_arena = std.heap.ArenaAllocator.init(t.allocator);
    defer plan_arena.deinit();
    const plan = try crashPlan(plan_arena.allocator());
    var tally: Tally = .{};
    const v = visits(try crashMatrix(plan, .truth, &tally));
    // 153 cuts over the 10 points the put and seal paths reach (arena: reserve, parent_create,
    // metadata_write, file_sync, metadata_rename, directory_sync; publish: intent_write, intent_sync,
    // publication_sync, acknowledge); the other points belong to the log and page paths.
    try t.expectEqual(v.total, tally.passed);
    try t.expectEqual(@as(u64, 153), v.total);
    try t.expectEqual(@as(usize, 10), v.points);
}

test "derived q8: crash matrix: a kill at every fault point of build and publish keeps every row and every answer" {
    if (builtin.os.tag != .linux) return error.SkipZigTest;
    var plan_arena = std.heap.ArenaAllocator.init(t.allocator);
    defer plan_arena.deinit();
    const plan = try crashPlan(plan_arena.allocator());
    var tally: Tally = .{};
    const dry = try crashMatrix(plan, .derived, &tally);
    const v = visits(dry);
    try t.expectEqual(v.total, tally.passed);
    // the 153 cuts of put and seal plus 48 of build and publish, over the same points and the four of
    // the catalogue double (settled_write, settled_sync, settled_directory_sync, audit_commit).
    try t.expectEqual(@as(u64, 201), v.total);
    try t.expectEqual(@as(usize, 14), v.points);
    try t.expect(dry.counts[@intFromEnum(fault_io.Point.audit_commit)] >= 3);
}

test "derived q8: planted fault: a catalogue record published before its blob is written is caught by the kill test" {
    if (builtin.os.tag != .linux) return error.SkipZigTest;
    var plan_arena = std.heap.ArenaAllocator.init(t.allocator);
    defer plan_arena.deinit();
    const plan = try crashPlan(plan_arena.allocator());
    var tally: Tally = .{};
    const v = visits(try crashMatrix(plan, .derived_unsynced, &tally));
    try t.expectEqual(v.total, tally.passed + tally.caught);
    try t.expect(tally.caught > 0);
}

// ---- (i) derived q8 tables (CV-14) -------------------------------------------------------------

fn q8Space(dims: u32) st.Space {
    var s = spaceOf(dims);
    s.definition.q8 = true;
    return s;
}

fn buildAll(store: *st.Store) void {
    while (store.takeDerivedJob()) |taken| {
        var job = taken;
        job.run();
        store.adoptDerived(&job);
    }
}

/// CatalogPort double 1: in memory.
const MemCatalog = struct {
    allocator: Allocator,
    records: std.ArrayList([]u8) = .empty,
    fail: bool = false,

    fn deinit(self: *MemCatalog) void {
        for (self.records.items) |x| self.allocator.free(x);
        self.records.deinit(self.allocator);
    }
    fn port(self: *MemCatalog) dv.CatalogPort {
        return .{ .ctx = self, .vtable = &.{ .publish = publish, .replay = replay } };
    }
    fn publish(ctx: *anyopaque, record: []const u8) ports.PublishError!void {
        const self: *MemCatalog = @ptrCast(@alignCast(ctx));
        if (self.fail) return error.InputOutput;
        const copy = try self.allocator.dupe(u8, record);
        errdefer self.allocator.free(copy);
        try self.records.append(self.allocator, copy);
    }
    fn replay(ctx: *anyopaque, v: dv.CatalogVisitor) anyerror!void {
        const self: *MemCatalog = @ptrCast(@alignCast(ctx));
        for (self.records.items) |x| try v.record(v.ctx, x);
        if (self.fail) return error.InputOutput;
    }
};

/// CatalogPort double 2: one file per record under `catalog/`, committed by rename, with fault points
/// the put and seal paths do not use.
const FileCatalog = struct {
    allocator: Allocator,
    dir: std.Io.Dir,
    fault: fault_io.State = .{},
    next: u32 = 0,

    fn open(allocator: Allocator, parent: std.Io.Dir) !FileCatalog {
        try parent.createDirPath(io, "catalog");
        var self: FileCatalog = .{ .allocator = allocator, .dir = try parent.openDir(io, "catalog", .{}) };
        while (try self.exists(self.next)) self.next += 1;
        return self;
    }
    fn close(self: *FileCatalog) void {
        self.dir.close(io);
    }
    fn nameOf(n: u32) [12]u8 {
        var out: [12]u8 = undefined;
        _ = std.fmt.bufPrint(&out, "rec-{x:0>8}", .{n}) catch unreachable;
        return out;
    }
    fn exists(self: *FileCatalog, n: u32) !bool {
        const f = self.dir.openFile(io, &nameOf(n), .{}) catch |err| return if (err == error.FileNotFound) false else err;
        f.close(io);
        return true;
    }
    fn port(self: *FileCatalog) dv.CatalogPort {
        return .{ .ctx = self, .vtable = &.{ .publish = publish, .replay = replay } };
    }
    fn publish(ctx: *anyopaque, record: []const u8) ports.PublishError!void {
        const self: *FileCatalog = @ptrCast(@alignCast(ctx));
        return self.publishInner(record) catch |err| FilePublish.mapErr(err);
    }
    fn publishInner(self: *FileCatalog, record: []const u8) !void {
        const link = fault_io.link(&self.fault);
        {
            const file = try self.dir.createFile(io, "tmp-rec", .{});
            defer file.close(io);
            try fault_io.writeAs(link, io, file, .settled_write, .log, record, 0);
            try fault_io.sync(link, io, file, .settled_sync);
        }
        try fault_io.rename(link, io, self.dir, "tmp-rec", &nameOf(self.next), false);
        try fault_io.syncDir(link, io, self.dir, .settled_directory_sync);
        fault_io.observe(link, .audit_commit);
        self.next += 1;
    }
    fn replay(ctx: *anyopaque, v: dv.CatalogVisitor) anyerror!void {
        const self: *FileCatalog = @ptrCast(@alignCast(ctx));
        for (0..self.next) |n| {
            const bytes = try self.dir.readFileAlloc(io, &nameOf(@intCast(n)), self.allocator, .limited(1 << 16));
            defer self.allocator.free(bytes);
            try v.record(v.ctx, bytes);
        }
    }
};

/// The planted fault: `put` returns the right address at once, `get` answers from memory (a page cache
/// that was never synced), and the bytes reach the arena only in `flush`.
const LateBlob = struct {
    inner: ports.BlobPort,
    allocator: Allocator,
    waiting: std.ArrayList([]u8) = .empty,

    fn port(self: *LateBlob) ports.BlobPort {
        return .{ .ctx = self, .vtable = &.{ .put = put, .get = get, .has = has } };
    }
    fn find(self: *LateBlob, addr: ports.Addr) ?[]const u8 {
        for (self.waiting.items) |b| if (std.mem.eql(u8, &ports.addrFromHash34(arena_mod.blake3Multihash(b)), &addr)) return b;
        return null;
    }
    fn put(ctx: *anyopaque, bytes: []const u8) ports.BlobError!ports.Addr {
        const self: *LateBlob = @ptrCast(@alignCast(ctx));
        try self.waiting.append(self.allocator, try self.allocator.dupe(u8, bytes));
        return ports.addrFromHash34(arena_mod.blake3Multihash(bytes));
    }
    fn get(ctx: *anyopaque, a: Allocator, addr: ports.Addr, range: ?ports.Range) ports.BlobError![]u8 {
        const self: *LateBlob = @ptrCast(@alignCast(ctx));
        if (self.find(addr)) |b| return a.dupe(u8, b);
        return self.inner.get(a, addr, range);
    }
    fn has(ctx: *anyopaque, addr: ports.Addr) ports.BlobError!bool {
        const self: *LateBlob = @ptrCast(@alignCast(ctx));
        return self.find(addr) != null or try self.inner.has(addr);
    }
    fn flush(self: *LateBlob) !void {
        for (self.waiting.items) |b| {
            _ = try self.inner.put(b);
            self.allocator.free(b);
        }
        self.waiting.clearRetainingCapacity();
    }
};

const Answer = struct { id: []const u8, label: u64 };
const Answers = struct { hits: []Answer, complete: bool, stage_q_rows: usize, derived_ignored: usize, derived_corrupt: usize };

/// The exact top k over the current pin, with the pinned tables or with none.
fn answers(a: Allocator, store: *st.Store, metric: dv.q8.Metric, q: []const f32, k: usize, with_tables: bool) !Answers {
    var pin = try store.pin(null);
    defer pin.release();
    var parts: std.ArrayList(u32) = .empty;
    const segs = try a.alloc(se.SegmentInput, pin.segments.len);
    for (pin.segments, segs) |x, *y| {
        y.* = .{ .segment = x.segment, .q8 = if (with_tables) x.q8 else null, .dead = x.dead };
        for (x.parts) |pe| try parts.append(a, pe.partition);
    }
    const tail = try a.alloc(se.TailRow, pin.tail.len);
    for (pin.tail, tail) |x, *y| {
        y.* = .{ .id = x.id, .partition = x.partition, .vector = x.vector };
        try parts.append(a, x.partition);
    }
    std.mem.sort(u32, parts.items, {}, std.sort.asc(u32));
    var n: usize = 0;
    for (parts.items) |p| if (n == 0 or parts.items[n - 1] != p) {
        parts.items[n] = p;
        n += 1;
    };
    const input: se.Input = .{
        .names = .{ .space_id = space_id, .definition_id = .{1} ** 33, .generation = pin.snapshot.generation, .manifest_id = .{1} ** 33 },
        .metric = switch (metric) {
            inline else => |m| @field(se.Metric, @tagName(m)),
        },
        .query = q,
        .k = k,
        .segments = segs,
        .authorised = parts.items[0..n],
        .tail = tail,
    };
    const sz = try se.sizes(input);
    const hits = try a.alloc(se.Hit, sz.keep);
    const res = try se.search(input, .{}, .{
        .u_codes = try a.alloc(i16, sz.dims),
        .rows4 = try a.alloc(f32, 4 * sz.dims),
        .candidates = try a.alloc(se.Candidate, sz.candidates),
        .scored = try a.alloc(se.Scored, sz.keep),
        .heap = try a.alloc(u32, sz.keep),
        .q8_off = try a.alloc(bool, sz.segments),
    }, hits);
    const out = try a.alloc(Answer, res.count);
    for (hits[0..res.count], out) |h, *o| o.* = .{ .id = try a.dupe(u8, h.id), .label = @bitCast(h.label) };
    return .{ .hits = out, .complete = res.complete, .stage_q_rows = res.stage_q_rows, .derived_ignored = res.derived_ignored, .derived_corrupt = res.derived_corrupt };
}

fn expectSameAnswers(want: Answers, got: Answers) !void {
    try t.expect(want.complete and got.complete);
    try t.expectEqual(want.hits.len, got.hits.len);
    for (want.hits, got.hits) |x, y| {
        try t.expectEqualStrings(x.id, y.id);
        try t.expectEqual(x.label, y.label);
    }
}

/// Answers with the store's tables equal the answers from truth alone, for seeded queries; no table is
/// ignored or found lying by the search.
fn checkAnswers(store: *st.Store, metric: dv.q8.Metric, seed: u64) !void {
    var arena = std.heap.ArenaAllocator.init(t.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var prng = std.Random.DefaultPrng.init(seed);
    const q = try a.alloc(f32, store.dims);
    for (0..4) |i| {
        for (q) |*x| x.* = prng.random().float(f32) * 2 - 1;
        const k: usize = if (i == 0) 1000 else i;
        const truth = try answers(a, store, metric, q, k, false);
        const tables = try answers(a, store, metric, q, k, true);
        try t.expectEqual(@as(usize, 0), truth.stage_q_rows);
        try t.expectEqual(@as(usize, 0), tables.derived_ignored);
        try t.expectEqual(@as(usize, 0), tables.derived_corrupt);
        try expectSameAnswers(truth, tables);
    }
}

/// Every segment has a table, and it is byte for byte the one a fresh build gives.
fn checkTables(store: *st.Store, metric: dv.q8.Metric) !void {
    var pin = try store.pin(null);
    defer pin.release();
    for (pin.segments) |x| {
        const fresh = try dv.build(t.allocator, x.segment, metric, 1);
        defer fresh.deinit(t.allocator);
        try t.expectEqualSlices(u8, fresh.bytes, (x.q8 orelse return error.NoTable).bytes);
    }
}

/// After a kill: every committed catalogue record names a blob that is there, whole, and of a segment
/// with that truth digest; answers are equal with the tables found, and again after the rebuild.
fn verifyDerived(dir: std.Io.Dir, store: *st.Store, blob: ports.BlobPort) !void {
    var fc = try FileCatalog.open(t.allocator, dir);
    defer fc.close();
    try store.attachDerived(.{ .metric = .dot, .threads = 1, .blob = blob, .catalog = fc.port() });
    const s = store.derived_stats;
    if (s.missing + s.damaged + s.foreign + s.unreadable != 0) return error.CatalogBeforeBlob;
    try t.expectEqual(@as(u64, 0), s.records_ignored + s.catalog_failed);
    try t.expectEqual(@as(u64, fc.next), s.restored);
    try checkAnswers(store, .dot, 0xa11);
    buildAll(store);
    try t.expectEqual(@as(u64, store.segmentCount()), s.restored + store.derived_stats.built);
    try checkTables(store, .dot);
    try checkAnswers(store, .dot, 0xa12);
}

/// A store with `n_segs` sealed segments of `rows` seeded rows over `parts` partitions, all bytes
/// owned by `a`.
fn seedStore(a: Allocator, store: *st.Store, n_segs: usize, rows: usize, parts: u32, seed: u64) !void {
    var prng = std.Random.DefaultPrng.init(seed);
    const r = prng.random();
    for (0..n_segs) |s| {
        const batch = try a.alloc(st.Put, rows);
        for (batch, 0..) |*b, i| {
            const v = try a.alloc(f32, store.dims);
            for (v) |*x| x.* = r.float(f32) * 2 - 1;
            b.* = row(try std.fmt.allocPrint(a, "s{d}r{d}", .{ s, i }), 1, @intCast(i % parts), v);
        }
        _ = try store.put(batch);
        _ = (try store.sealIfDue()).?;
    }
}

/// One store with an arena on disk, an in-memory log and an in-memory catalogue that outlive reopens.
const Rig = struct {
    tmp: t.TmpDir,
    blob: pa.ArenaBlob,
    mem: MemPublish,
    cat: MemCatalog,
    dims: u32,
    rows: u32,

    fn init(self: *Rig, dims: u32, rows: u32) void {
        self.* = .{ .tmp = t.tmpDir(.{}), .blob = undefined, .mem = .{ .allocator = t.allocator }, .cat = .{ .allocator = t.allocator }, .dims = dims, .rows = rows };
        self.blob = pa.ArenaBlob.init(t.allocator, io, self.tmp.dir, "arena", .{ .store_id = store_uuid, .sync = false });
    }
    fn deinit(self: *Rig) void {
        self.blob.deinit();
        self.mem.deinit();
        self.cat.deinit();
        self.tmp.cleanup();
    }
    fn open(self: *Rig) !st.Store {
        return st.Store.open(t.allocator, q8Space(self.dims), .{ .tail_seal_rows = self.rows, .tail_seal_bytes = 1 << 40 }, self.blob.port(), self.mem.port());
    }
    fn config(self: *Rig, metric: dv.q8.Metric, threads: usize) dv.Config {
        return .{ .metric = metric, .threads = threads, .blob = self.blob.port(), .catalog = self.cat.port() };
    }
    fn record(self: *Rig, i: usize) !dc.Record {
        return dc.decode(self.cat.records.items[i]);
    }
    fn setRecord(self: *Rig, i: usize, rec: dc.Record) !void {
        _ = try dc.encode(rec, self.cat.records.items[i]);
    }
};

/// Path of a blob of at most 64 KiB below the arena, and of the first group of a larger one.
fn blobFile(buf: []u8, addr: ports.Addr, chunked: bool) ![]const u8 {
    const hex = arena_mod.hexName(ports.hash34FromAddr(addr).?);
    return if (chunked) std.fmt.bufPrint(buf, "arena/{s}.chunked/00000000", .{&hex}) else std.fmt.bufPrint(buf, "arena/{s}/{s}", .{ hex[4..6], &hex });
}

test "derived q8: built after a seal, found again after a reopen, equal answers in every metric" {
    for ([_]dv.q8.Metric{ .dot, .cosine, .squared_l2 }) |metric| {
        var arena = std.heap.ArenaAllocator.init(t.allocator);
        defer arena.deinit();
        var rig: Rig = undefined;
        rig.init(16, 40);
        defer rig.deinit();
        {
            var store = try rig.open();
            defer store.deinit();
            try store.attachDerived(rig.config(metric, 2));
            try seedStore(arena.allocator(), &store, 3, 40, 3, 0x51);
            {
                var pin = try store.pin(null);
                defer pin.release();
                for (pin.segments) |x| try t.expect(x.q8 == null);
                // a table that arrives later does not appear in an older pin.
                buildAll(&store);
                for (pin.segments) |x| try t.expect(x.q8 == null);
            }
            try t.expectEqual(@as(u64, 3), store.derived_stats.built);
            try t.expectEqual(@as(usize, 3), rig.cat.records.items.len);
            try checkTables(&store, metric);
            try checkAnswers(&store, metric, 0x52);
        }
        var store = try rig.open();
        defer store.deinit();
        try store.attachDerived(rig.config(metric, 2));
        try t.expectEqual(@as(u64, 3), store.derived_stats.restored);
        try t.expect(store.takeDerivedJob() == null);
        try checkTables(&store, metric);
        try checkAnswers(&store, metric, 0x53);
        // the tables are used: every segment row went through Stage Q.
        const res = try answers(arena.allocator(), &store, metric, &(.{0.5} ** 16), 3, true);
        try t.expectEqual(@as(usize, 120), res.stage_q_rows);
        // a pin outlives the store together with its table.
        var last = try rig.open();
        try last.attachDerived(rig.config(metric, 1));
        var pin = try last.pin(null);
        defer pin.release();
        last.deinit();
        try t.expect(dv.matches(pin.segments[2].q8.?, pin.segments[2].segment, metric));
        const again = try dv.q8.decode(pin.segments[2].q8.?.bytes);
        try t.expectEqualSlices(u8, &again.digest, &pin.segments[2].q8.?.digest);
    }
}

test "derived q8: blob removed, damaged, swapped with that of another segment: ignored, counted, rebuilt to the same digest" {
    const Harm = enum { removed, damaged, swapped_files, swapped_records, record_garbage, other_definition };
    // 40 rows x 16 dims: a small arena blob. 700 rows x 128 dims: above 64 KiB, a chunked one.
    for ([_]bool{ false, true }) |chunked| for (std.enums.values(Harm)) |harm| {
        errdefer std.debug.print("harm {s}, chunked {}\n", .{ @tagName(harm), chunked });
        var arena = std.heap.ArenaAllocator.init(t.allocator);
        defer arena.deinit();
        const a = arena.allocator();
        var rig: Rig = undefined;
        rig.init(if (chunked) 128 else 16, if (chunked) 700 else 40);
        defer rig.deinit();
        const q = try a.alloc(f32, rig.dims);
        for (q, 0..) |*x, i| x.* = @as(f32, @floatFromInt(i % 7)) - 2.5;
        var want: Answers = undefined;
        {
            var store = try rig.open();
            defer store.deinit();
            try store.attachDerived(rig.config(.dot, 1));
            try seedStore(a, &store, 2, rig.rows, 2, 0x61);
            buildAll(&store);
            want = try answers(a, &store, .dot, q, 9, true);
            try t.expect(want.stage_q_rows > 0);
        }
        const r0 = try rig.record(0);
        const r1 = try rig.record(1);
        var b0: [200]u8 = undefined;
        var b1: [200]u8 = undefined;
        const f0 = try blobFile(&b0, r0.blob_addr, chunked);
        const f1 = try blobFile(&b1, r1.blob_addr, chunked);
        const dir = rig.tmp.dir;
        switch (harm) {
            .removed => if (chunked) try dir.deleteTree(io, std.fs.path.dirname(f0).?) else try dir.deleteFile(io, f0),
            .damaged => {
                const bytes = try dir.readFileAlloc(io, f0, a, .limited(1 << 24));
                bytes[bytes.len / 2] ^= 1;
                try dir.writeFile(io, .{ .sub_path = f0, .data = bytes });
            },
            .swapped_files => {
                const x = try dir.readFileAlloc(io, f0, a, .limited(1 << 24));
                const y = try dir.readFileAlloc(io, f1, a, .limited(1 << 24));
                try dir.writeFile(io, .{ .sub_path = f0, .data = y });
                try dir.writeFile(io, .{ .sub_path = f1, .data = x });
            },
            .swapped_records => {
                var x = r0;
                x.blob_addr = r1.blob_addr;
                x.blob_digest = r1.blob_digest;
                try rig.setRecord(0, x);
            },
            .record_garbage => rig.cat.records.items[0][0] ^= 0xff,
            .other_definition => {
                var x = r0;
                x.definition_id[5] ^= 1;
                try rig.setRecord(0, x);
            },
        }
        const bad: u64 = if (harm == .swapped_files) 2 else 1;
        // The arena cannot replace a published chunked blob whose bytes are damaged.
        const stuck = chunked and (harm == .damaged or harm == .swapped_files);
        for (0..2) |round| {
            var store = try rig.open();
            defer store.deinit();
            try store.attachDerived(rig.config(.dot, 1));
            const healed = round == 1 and !stuck;
            const s = store.derived_stats;
            try t.expectEqual(if (healed) @as(u64, 2) else 2 - bad, s.restored);
            if (!healed) {
                try t.expectEqual(if (harm == .removed) bad else 0, s.missing);
                try t.expectEqual(if (harm == .damaged or harm == .swapped_files) bad else 0, s.damaged);
                try t.expectEqual(if (harm == .swapped_records) bad else 0, s.foreign);
                try t.expectEqual(if (harm == .record_garbage or harm == .other_definition) bad else 0, s.records_ignored);
            }
            try expectSameAnswers(want, try answers(a, &store, .dot, q, 9, true));
            buildAll(&store);
            try t.expectEqual(if (stuck) bad else 0, store.derived_stats.built_memory_only);
            try t.expectEqual(if (healed or stuck) 0 else bad, store.derived_stats.built);
            try checkTables(&store, .dot);
            var pin = try store.pin(null);
            defer pin.release();
            try t.expectEqualSlices(u8, &r0.blob_digest, &pin.segments[0].q8.?.digest);
            try t.expectEqualSlices(u8, &r1.blob_digest, &pin.segments[1].q8.?.digest);
            const after = try answers(a, &store, .dot, q, 9, true);
            try expectSameAnswers(want, after);
            try t.expectEqual(want.stage_q_rows, after.stage_q_rows);
        }
        // every acknowledged row is still there.
        var store = try rig.open();
        defer store.deinit();
        try t.expectEqual(2 * @as(usize, rig.rows), store.idCount());
    };
}

test "derived q8: a table of another metric is foreign, and one build thread or eight give the same bytes" {
    var arena = std.heap.ArenaAllocator.init(t.allocator);
    defer arena.deinit();
    var rig: Rig = undefined;
    rig.init(24, 300);
    defer rig.deinit();
    var store = try rig.open();
    defer store.deinit();
    try store.attachDerived(rig.config(.dot, 8));
    try seedStore(arena.allocator(), &store, 1, 300, 12, 0x71);
    for ([_]dv.q8.Metric{ .dot, .cosine, .squared_l2 }) |metric| {
        const one = try dv.build(t.allocator, store.segmentView(0), metric, 1);
        defer one.deinit(t.allocator);
        const eight = try dv.build(t.allocator, store.segmentView(0), metric, 8);
        defer eight.deinit(t.allocator);
        try t.expectEqualSlices(u8, one.bytes, eight.bytes);
        // the size stated in derived_builder.zig.
        const per_row: usize = if (metric == .squared_l2) 24 + 16 else 24 + 8;
        try t.expectEqual(300 * per_row + 12 * 2 + 109, one.bytes.len);
    }
    buildAll(&store);
    try checkTables(&store, .dot); // built with 8, compared with 1

    var other = try rig.open();
    defer other.deinit();
    try other.attachDerived(rig.config(.cosine, 1));
    try t.expectEqual(@as(u64, 1), other.derived_stats.foreign);
    buildAll(&other);
    try checkTables(&other, .cosine);
    try checkAnswers(&other, .cosine, 0x72);
}

/// A blob port that stops inside `put` until it is released.
const GateBlob = struct {
    inner: ports.BlobPort,
    entered: std.atomic.Value(bool) = .init(false),
    release: std.atomic.Value(bool) = .init(false),

    fn port(self: *GateBlob) ports.BlobPort {
        return .{ .ctx = self, .vtable = &.{ .put = put, .get = get, .has = has } };
    }
    fn put(ctx: *anyopaque, bytes: []const u8) ports.BlobError!ports.Addr {
        const self: *GateBlob = @ptrCast(@alignCast(ctx));
        self.entered.store(true, .release);
        while (!self.release.load(.acquire)) std.Thread.yield() catch {};
        return self.inner.put(bytes);
    }
    fn get(ctx: *anyopaque, a: Allocator, addr: ports.Addr, range: ?ports.Range) ports.BlobError![]u8 {
        const self: *GateBlob = @ptrCast(@alignCast(ctx));
        return self.inner.get(a, addr, range);
    }
    fn has(ctx: *anyopaque, addr: ports.Addr) ports.BlobError!bool {
        const self: *GateBlob = @ptrCast(@alignCast(ctx));
        return self.inner.has(addr);
    }
};

test "derived q8: puts, seals and searches go on while a build is held up on another thread" {
    var arena = std.heap.ArenaAllocator.init(t.allocator);
    defer arena.deinit();
    var rig: Rig = undefined;
    rig.init(8, 20);
    defer rig.deinit();
    var store = try rig.open();
    defer store.deinit();
    // the builder has its own handle on the arena directory (port_arena.zig is not thread-safe).
    var own = pa.ArenaBlob.init(t.allocator, io, rig.tmp.dir, "arena", .{ .store_id = store_uuid, .sync = false });
    defer own.deinit();
    var gate: GateBlob = .{ .inner = own.port() };
    var config = rig.config(.dot, 1);
    config.blob = gate.port();
    try store.attachDerived(config);
    try seedStore(arena.allocator(), &store, 1, 20, 2, 0x81);
    var job = store.takeDerivedJob().?;
    const thread = try std.Thread.spawn(.{}, st.DerivedJob.run, .{&job});
    while (!gate.entered.load(.acquire)) std.Thread.yield() catch {};
    // the build is inside its blob write now and stays there until all of this is done.
    {
        errdefer {
            gate.release.store(true, .release);
            thread.join();
            job.abandon();
        }
        for (0..20) |i| {
            var id: [8]u8 = undefined;
            _ = try store.put(&.{row(try std.fmt.bufPrint(&id, "live{d}", .{i}), 1, 0, &(.{1} ** 8))});
        }
        try t.expectEqual(@as(u64, 2), (try store.sealIfDue()).?.generation);
        try checkAnswers(&store, .dot, 0x82);
        try t.expectEqual(@as(usize, 0), rig.cat.records.items.len);
        try t.expect(!gate.release.load(.acquire));
    }
    gate.release.store(true, .release);
    thread.join();
    store.adoptDerived(&job);
    buildAll(&store);
    try t.expectEqual(@as(u64, 2), store.derived_stats.built);
    try checkTables(&store, .dot);

    // a job outlives its store; an abandoned one gives its segment back.
    var brief = try rig.open();
    rig.cat.fail = true;
    try brief.attachDerived(rig.config(.cosine, 1));
    var first = brief.takeDerivedJob().?;
    first.abandon();
    var second = brief.takeDerivedJob().?;
    brief.deinit();
    second.run();
    second.abandon();
}

test "derived q8: a failing build or catalogue never fails a put or a seal, and is tried again" {
    var arena = std.heap.ArenaAllocator.init(t.allocator);
    defer arena.deinit();
    var rig: Rig = undefined;
    rig.init(8, 20);
    defer rig.deinit();
    var store = try rig.open();
    defer store.deinit();
    try t.expectError(error.InvalidConfig, store.attachDerived(rig.config(.dot, 0)));
    try store.attachDerived(rig.config(.dot, 1));
    try t.expectError(error.InvalidConfig, store.attachDerived(rig.config(.dot, 1)));
    rig.cat.fail = true;
    try seedStore(arena.allocator(), &store, 1, 20, 2, 0x91);
    buildAll(&store); // ends: a failed segment is not offered again at once
    try t.expectEqual(@as(u64, 1), store.derived_stats.failed);
    try checkAnswers(&store, .dot, 0x92);
    store.retryDerived();
    buildAll(&store);
    try t.expectEqual(@as(u64, 2), store.derived_stats.failed);
    {
        // a catalogue that cannot be read: the store opens, answers and builds again.
        var blind = try rig.open();
        defer blind.deinit();
        try blind.attachDerived(rig.config(.dot, 1));
        try t.expectEqual(@as(u64, 1), blind.derived_stats.catalog_failed);
        try checkAnswers(&blind, .dot, 0x93);
    }
    rig.cat.fail = false;
    // the next seal offers the failed segment again, beside the new one.
    const batch = try arena.allocator().alloc(st.Put, 20);
    for (batch, 0..) |*b, i| b.* = row(try std.fmt.allocPrint(arena.allocator(), "n{d}", .{i}), 1, 0, &(.{2} ** 8));
    _ = try store.put(batch);
    _ = (try store.sealIfDue()).?;
    buildAll(&store);
    try t.expectEqual(@as(u64, 2), store.derived_stats.built);
    try checkTables(&store, .dot);

    // a zero row has no cosine table: refused once, never tried again, truth unharmed.
    var zero: Rig = undefined;
    zero.init(8, 1);
    defer zero.deinit();
    var z = try zero.open();
    defer z.deinit();
    try z.attachDerived(zero.config(.cosine, 1));
    _ = try z.put(&.{row("zero", 1, 0, &(.{0} ** 8))});
    _ = (try z.sealIfDue()).?;
    buildAll(&z);
    z.retryDerived();
    try t.expect(z.takeDerivedJob() == null);
    try t.expectEqual(@as(u64, 1), z.derived_stats.refused);
    try t.expectEqual(@as(usize, 0), zero.cat.records.items.len);
    try t.expect(z.lookup("zero", null) != null);
}

test "derived q8: the truth log is the same bytes with and without tables, and opens without them" {
    var arena = std.heap.ArenaAllocator.init(t.allocator);
    defer arena.deinit();
    var digests: [2][32]u8 = undefined;
    for (&digests, 0..) |*d, i| {
        var rig: Rig = undefined;
        rig.init(8, 20);
        defer rig.deinit();
        {
            var store = try rig.open();
            defer store.deinit();
            if (i == 1) try store.attachDerived(rig.config(.dot, 1));
            try seedStore(arena.allocator(), &store, 1, 20, 2, 0xa0);
            buildAll(&store);
            // rows of the sealed segment superseded in the tail, after its table was built.
            const batch = try arena.allocator().alloc(st.Put, 10);
            for (batch, 0..) |*b, k| b.* = tomb(try std.fmt.allocPrint(arena.allocator(), "s0r{d}", .{k}), 2);
            _ = try store.put(batch);
            try t.expectEqual(@as(u64, if (i == 1) 1 else 0), store.derived_stats.built);
        }
        d.* = rig.mem.digest();
        // no attachDerived: exactly the calls the code before the tables made.
        var plain = try rig.open();
        defer plain.deinit();
        try t.expectEqual(@as(usize, 20), plain.idCount());
        try t.expect(plain.takeDerivedJob() == null);
        var pin = try plain.pin(null);
        defer pin.release();
        try t.expect(pin.segments[0].q8 == null);
    }
    try t.expectEqualSlices(u8, &digests[0], &digests[1]);
}

test "derived q8: zero cost: an empty store or a definition without q8 reads no catalogue and builds nothing" {
    var tmp = t.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();
    var counting: CountingAllocator = .{ .child = t.allocator };
    var mem: MemPublish = .{ .allocator = t.allocator };
    defer mem.deinit();
    var cat: MemCatalog = .{ .allocator = t.allocator, .fail = true }; // a replay would be counted
    defer cat.deinit();
    var blob = pa.ArenaBlob.init(counting.allocator(), io, tmp.dir, "arena", .{ .store_id = store_uuid, .sync = false });
    defer blob.deinit();
    const lim: st.Limits = .{ .tail_seal_rows = 1, .tail_seal_bytes = 1 << 20 };
    const config: dv.Config = .{ .metric = .dot, .threads = 1, .blob = blob.port(), .catalog = cat.port() };
    {
        var store = try st.Store.open(counting.allocator(), q8Space(2), lim, blob.port(), mem.port());
        defer store.deinit();
        try store.attachDerived(config);
        try t.expect(store.takeDerivedJob() == null);
        try t.expectEqual(@as(u64, 0), store.derived_stats.catalog_failed);
        try t.expectEqual(@as(usize, 0), try fileCount(tmp.dir));
        try t.expectEqual(@as(usize, 0), counting.allocs);
    }
    var off = try st.Store.open(t.allocator, spaceOf(2), lim, blob.port(), mem.port());
    defer off.deinit();
    _ = try off.put(&.{row("a", 1, 0, &.{ 1, 2 })});
    _ = (try off.sealIfDue()).?;
    try off.attachDerived(config);
    try t.expect(off.takeDerivedJob() == null);
    try t.expectEqual(@as(u64, 0), off.derived_stats.catalog_failed);
}

// ---- (h) codecs: frozen fixtures, refusals, seeded fuzz, registry ------------------------------

test "fixtures: frozen bytes of one sealed segment, its manifest, one dead bitmap and tail records" {
    var tmp = t.tmpDir(.{});
    defer tmp.cleanup();
    var blob = pa.ArenaBlob.init(t.allocator, io, tmp.dir, "arena", .{ .store_id = store_uuid, .sync = false });
    defer blob.deinit();
    var mem: MemPublish = .{ .allocator = t.allocator };
    defer mem.deinit();
    var store = try st.Store.open(t.allocator, spaceOf(2), .{ .tail_seal_rows = 2, .tail_seal_bytes = 1 << 20 }, blob.port(), mem.port());
    defer store.deinit();
    _ = try store.put(&.{ row("b", 1, 1, &.{ 3, -0.5 }), row("a", 1, 0, &.{ 1, 2 }) });
    _ = (try store.sealIfDue()).?;
    _ = try store.put(&.{ row("a", 2, 0, &.{ 5, 6 }), tomb("b", 2) });
    _ = (try store.sealIfDue()).?;
    // tail records of the first publication (rows in put order) and the tombstone of the second
    expectHex("fx_tail_row", fx_tail_row, mem.pubs.items[0].tail[0]);
    expectHex("fx_tail_tomb", fx_tail_tomb, mem.pubs.items[2].tail[1]);
    expectHex("fx_segment", fx_segment, store.segmentView(0).bytes);
    expectHex("fx_manifest", fx_manifest, mem.currentManifest().?);
    const dead_bytes = try blob.port().get(t.allocator, store.segmentEntry(0).dead_addr, null);
    defer t.allocator.free(dead_bytes);
    expectHex("fx_dead", fx_dead, dead_bytes);
    if (fixture_mismatch) return error.FixtureMismatch;
    // the frozen bytes decode strictly and re-encode identically
    const v = try st.dead.decodeFor(dead_bytes, store.segmentEntry(0));
    try t.expectEqual(@as(u32, 2), v.dead_count);
    var words: [1]u64 = undefined;
    var again: [st.dead.encodedLen(2)]u8 = undefined;
    try t.expectEqualSlices(u8, dead_bytes, try st.dead.encode(v.truth_digest, v.rows, v.copyWords(&words), &again));
    const tv = try st.tail.decode(mem.pubs.items[0].tail[0]);
    try t.expectEqualStrings("b", tv.id);
    try t.expectEqual(@as(u32, 1), tv.partition);
    // addresses in the manifest are the BLAKE3 multihash slots of the frozen blobs
    const m = try mf.decode(mem.currentManifest().?);
    try t.expectEqualSlices(u8, &arena_mod.blake3Multihash(store.segmentView(0).bytes), m.segmentAt(0).truth_addr[0..34]);
    try t.expectEqualSlices(u8, &arena_mod.blake3Multihash(dead_bytes), m.segmentAt(0).dead_addr[0..34]);
}

const fx_tail_row = "1a727572616c2e63616e6f70792e766563746f722d7461696c2f3101011111111111111111111111111111111111111111111111111111111111111111010100000000000000010062010000000200000000004040000000bf";
const fx_tail_tomb = "1a727572616c2e63616e6f70792e766563746f722d7461696c2f3101011111111111111111111111111111111111111111111111111111111111111111020200000000000000010062";
const fx_segment = "1b727572616c2e63616e6f70792e766563746f722d74727574682f3101011111111111111111111111111111111111111111111111111111111111111111020000000102000000000000000200000000000000000000000100000001ce8f2decfc32aa564e60a7f55c4dca8446f72b45881adcefb9957cd6869b626501000000010000000100000001f5bb5db009eae78ed7b578addef7c4aa74933d936700ef82ecf8f2953488dc390000000001000000020000000100000000000000010000000000000061620000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000803f0000004000004040000000bf014542f877b57b1aa5018143f24f085763a21dfaf7c603ad66569104f217842f20";
const fx_manifest = "1e727572616c2e63616e6f70792e766563746f722d6d616e69666573742f3101011111111111111111111111111111111111111111111111111111111111111111018f707ab9c89ee91895419090734130598e46a6a8d07508a68d2373d29c51549602000000000000000300000000000000020000001e202b56fcb5e728d3e0950afcfb935763f885e98645316984d38ccc90da8cfa4e990000014542f877b57b1aa5018143f24f085763a21dfaf7c603ad66569104f217842f20010000000000000001000000000000000200000000000000020000001e209b8a5676f7025bb989c7323200b88ffdebfbb3beee5508ca26154a5d830a267a00001e2035963411eeda8ec3140b2aaf4fc071c413a119fb26e6e88d2b5e0d6729dc5150000001bad582910b00cacb781a3e3255530c820e474253ff8d0b7ab033c32a08a2485b03000000000000000300000000000000010000000100000000000000000000000000000000000000000000000000000000000000000000000000000000000000";
const fx_dead = "1a727572616c2e63616e6f70792e766563746f722d646561642f3101014542f877b57b1aa5018143f24f085763a21dfaf7c603ad66569104f217842f200200000002000000030000000000000001a7a9f4c9e646f2ec2bf093b8355923d7d9ba069168b8b4f819b4ffb33e6c6917";

test "tail record: refusals are typed" {
    var buf: [256]u8 = undefined;
    const rec: st.tail.Record = .{ .space_id = space_id, .kind = .row, .revision = 7, .id = "id", .partition = 3, .vector = &.{ 1, 2 } };
    const good = try st.tail.encode(rec, &buf);
    var b: [256]u8 = undefined;
    const g = good.len;
    const T = st.tail;
    try t.expectError(error.Truncated, T.decode(good[0 .. g - 1]));
    @memcpy(b[0..g], good);
    b[g] = 0;
    try t.expectError(error.TrailingByte, T.decode(b[0 .. g + 1]));
    @memcpy(b[0..g], good);
    b[0] = 25;
    try t.expectError(error.WrongDomain, T.decode(b[0..g]));
    @memcpy(b[0..g], good);
    b[5] ^= 1;
    try t.expectError(error.WrongDomain, T.decode(b[0..g]));
    @memcpy(b[0..g], good);
    b[27] = 2;
    try t.expectError(error.WrongAlg, T.decode(b[0..g]));
    @memcpy(b[0..g], good);
    b[28] = 0;
    try t.expectError(error.WrongAlg, T.decode(b[0..g]));
    @memcpy(b[0..g], good);
    b[61] = 3;
    try t.expectError(error.UnknownCode, T.decode(b[0..g]));
    @memcpy(b[0..g], good);
    @memset(b[62..70], 0);
    try t.expectError(error.InvalidRevision, T.decode(b[0..g]));
    @memcpy(b[0..g], good);
    b[70] = 0;
    b[71] = 0;
    try t.expectError(error.InvalidId, T.decode(b[0..g]));
    @memcpy(b[0..g], good);
    b[72] = 0xff;
    try t.expectError(error.InvalidId, T.decode(b[0..g]));
    @memcpy(b[0..g], good);
    @memset(b[78..82], 0);
    try t.expectError(error.InvalidDims, T.decode(b[0..g]));
    @memcpy(b[0..g], good);
    std.mem.writeInt(u32, b[82..86], 0x7fc00000, .little);
    try t.expectError(error.NonFinite, T.decode(b[0..g]));
    // a tombstone has nothing after its id
    const tb = try st.tail.encode(.{ .space_id = space_id, .kind = .tombstone, .revision = 1, .id = "x" }, &b);
    try t.expectEqual(@as(usize, 73), tb.len);
    var tb2: [80]u8 = undefined;
    @memcpy(tb2[0..73], tb);
    tb2[73] = 0;
    try t.expectError(error.TrailingByte, T.decode(tb2[0..74]));
    _ = try T.decode(tb2[0..73]);
    // encoder refusals
    try t.expectError(error.InvalidRevision, T.encode(.{ .space_id = space_id, .kind = .row, .revision = 0, .id = "a", .vector = &.{1} }, &b));
    try t.expectError(error.InvalidId, T.encode(.{ .space_id = space_id, .kind = .row, .revision = 1, .id = "", .vector = &.{1} }, &b));
    try t.expectError(error.InvalidDims, T.encode(.{ .space_id = space_id, .kind = .row, .revision = 1, .id = "a", .vector = &.{} }, &b));
    try t.expectError(error.InvalidDims, T.encode(.{ .space_id = space_id, .kind = .tombstone, .revision = 1, .id = "a", .partition = 1 }, &b));
    try t.expectError(error.NonFinite, T.encode(.{ .space_id = space_id, .kind = .row, .revision = 1, .id = "a", .vector = &.{-std.math.inf(f32)} }, &b));
    try t.expectError(error.Truncated, T.encode(rec, b[0..10]));
}

test "dead bitmap: refusals are typed" {
    const D = st.dead;
    const digest: st.Digest = [_]u8{1} ++ [_]u8{0x22} ** 32;
    var buf: [D.encodedLen(70)]u8 = undefined;
    const words = [_]u64{ 0x8000_0000_0000_0001, 0b10 };
    const good = try D.encode(digest, 70, &words, &buf);
    var b: [D.encodedLen(70) + 1]u8 = undefined;
    const g = good.len;
    try t.expectEqual(@as(usize, 69 + 16 + 33), g);
    try t.expectError(error.Truncated, D.decode(good[0 .. g - 1]));
    @memcpy(b[0..g], good);
    b[g] = 0;
    try t.expectError(error.TrailingByte, D.decode(b[0 .. g + 1]));
    @memcpy(b[0..g], good);
    b[3] ^= 1;
    try t.expectError(error.WrongDomain, D.decode(b[0..g]));
    @memcpy(b[0..g], good);
    b[27] = 0;
    try t.expectError(error.WrongAlg, D.decode(b[0..g]));
    @memcpy(b[0..g], good);
    b[28] = 2;
    try t.expectError(error.WrongAlg, D.decode(b[0..g]));
    @memcpy(b[0..g], good);
    b[70] ^= 1; // a word bit flipped: digest
    try t.expectError(error.BadDigest, D.decode(b[0..g]));
    try t.expectError(error.NonZeroPadding, D.encode(digest, 70, &.{ 1, 1 << 6 }, &buf));
    try t.expectError(error.NoDeadRow, D.encode(digest, 70, &.{ 0, 0 }, &buf));
    try t.expectError(error.EmptyBitmap, D.encode(digest, 0, &.{}, &buf));
    try t.expectError(error.CountMismatch, D.encode(digest, 70, &.{1}, &buf));
    try t.expectError(error.Truncated, D.encode(digest, 70, &words, buf[0..10]));
    // recompute the digest after editing count / padding, so the semantic checks are reached
    const Sha256 = std.crypto.hash.sha2.Sha256;
    const reseal = struct {
        fn f(x: []u8) void {
            Sha256.hash(x[0 .. x.len - 32 - 1], x[x.len - 32 ..][0..32], .{});
        }
    }.f;
    @memcpy(b[0..g], good);
    std.mem.writeInt(u32, b[65..69], 4, .little);
    reseal(b[0..g]);
    try t.expectError(error.CountMismatch, D.decode(b[0..g]));
    @memcpy(b[0..g], good);
    b[69 + 8 + 7] = 0x80; // bit 127 of row space (rows = 70): padding
    std.mem.writeInt(u32, b[65..69], 4, .little);
    reseal(b[0..g]);
    try t.expectError(error.NonZeroPadding, D.decode(b[0..g]));
    @memcpy(b[0..g], good);
    std.mem.writeInt(u32, b[65..69], 0, .little);
    reseal(b[0..g]);
    try t.expectError(error.NoDeadRow, D.decode(b[0..g]));
    @memcpy(b[0..g], good);
    std.mem.writeInt(u32, b[61..65], 0, .little);
    try t.expectError(error.EmptyBitmap, D.decode(b[0..g]));
    // manifest cross-check
    const entry: mf.SegmentEntry = .{ .truth_addr = undefined, .truth_digest = digest, .seq_lo = 1, .seq_hi = 1, .rows = 70, .tombs = 0, .dead_count = 3, .dead_addr = undefined };
    _ = try D.decodeFor(good, entry);
    var e2 = entry;
    e2.rows = 71;
    try t.expectError(error.ManifestMismatch, D.decodeFor(good, e2));
    e2 = entry;
    e2.dead_count = 2;
    try t.expectError(error.ManifestMismatch, D.decodeFor(good, e2));
    e2 = entry;
    e2.truth_digest[9] ^= 1;
    try t.expectError(error.ManifestMismatch, D.decodeFor(good, e2));
}

fn mutate(r: std.Random, src: []const u8, out: []u8) []u8 {
    var len = src.len;
    @memcpy(out[0..len], src);
    switch (r.uintLessThan(u8, 6)) {
        0 => len = r.uintAtMost(usize, src.len), // truncate
        1 => {
            const extra = r.intRangeAtMost(usize, 1, 8);
            r.bytes(out[len..][0..extra]);
            len += extra;
        },
        2 => r.bytes(out[0..len]), // random bytes
        else => {
            const flips = r.intRangeAtMost(usize, 1, 3);
            for (0..flips) |_| {
                if (len == 0) break;
                const at = r.uintLessThan(usize, len);
                out[at] = if (r.boolean()) out[at] ^ (@as(u8, 1) << r.int(u3)) else r.int(u8);
            }
        },
    }
    return out[0..len];
}

test "tail record: seeded fuzz, 10^5 inputs: decode refuses or round-trips exactly" {
    var prng = std.Random.DefaultPrng.init(0x7a11);
    const r = prng.random();
    var seeds: [4][512]u8 = undefined;
    var lens: [4]usize = undefined;
    lens[0] = (try st.tail.encode(.{ .space_id = space_id, .kind = .row, .revision = 3, .id = "alpha", .partition = 9, .vector = &.{ 1, -2, 0.5, -0.0 } }, &seeds[0])).len;
    lens[1] = (try st.tail.encode(.{ .space_id = space_id, .kind = .tombstone, .revision = 1 << 40, .id = "β-id" }, &seeds[1])).len;
    lens[2] = (try st.tail.encode(.{ .space_id = space_id, .kind = .row, .revision = 1, .id = "x", .partition = 0, .vector = &.{1e30} }, &seeds[2])).len;
    lens[3] = (try st.tail.encode(.{ .space_id = space_id, .kind = .row, .revision = 2, .id = "y" ** 40, .partition = 1, .vector = &([_]f32{3} ** 64) }, &seeds[3])).len;
    var out: [600]u8 = undefined;
    var re: [600]u8 = undefined;
    var vec: [128]f32 = undefined;
    var accepted: usize = 0;
    for (0..100_000) |i| {
        const s = i % 4;
        const input = if (i % 50 == 0) seeds[s][0..lens[s]] else mutate(r, seeds[s][0..lens[s]], &out);
        const v = st.tail.decode(input) catch continue;
        accepted += 1;
        const again = try st.tail.encode(.{ .space_id = v.space_id, .kind = v.kind, .revision = v.revision, .id = v.id, .partition = v.partition, .vector = if (v.kind == .row) v.readVector(&vec) else &.{} }, &re);
        try t.expectEqualSlices(u8, input, again);
    }
    try t.expect(accepted >= 2000);
}

test "dead bitmap: seeded fuzz, 10^5 inputs: decode refuses or round-trips exactly" {
    var prng = std.Random.DefaultPrng.init(0xdead);
    const r = prng.random();
    const digest: st.Digest = [_]u8{1} ++ [_]u8{0x33} ** 32;
    var seeds: [3][st.dead.encodedLen(200)]u8 = undefined;
    var lens: [3]usize = undefined;
    lens[0] = (try st.dead.encode(digest, 1, &.{1}, &seeds[0])).len;
    lens[1] = (try st.dead.encode(digest, 64, &.{0xffff_0000_0000_0001}, &seeds[1])).len;
    lens[2] = (try st.dead.encode(digest, 200, &.{ 5, 0, 1 << 63, 0xff }, &seeds[2])).len;
    var out: [st.dead.encodedLen(200) + 16]u8 = undefined;
    var re: [st.dead.encodedLen(200)]u8 = undefined;
    var words: [4]u64 = undefined;
    var accepted: usize = 0;
    for (0..100_000) |i| {
        const s = i % 3;
        const input = if (i % 50 == 0) seeds[s][0..lens[s]] else mutate(r, seeds[s][0..lens[s]], &out);
        const v = st.dead.decode(input) catch continue;
        accepted += 1;
        try t.expectEqualSlices(u8, input, try st.dead.encode(v.truth_digest, v.rows, v.copyWords(&words), &re));
    }
    try t.expect(accepted >= 2000);
}

test "registry: canopy.vector-dead and canopy.vector-tail accepted and cross-checked against store.zig" {
    const rows = [_]struct { key: []const u8, domain: []const u8, digest: bool }{
        .{ .key = "canopy.vector-dead", .domain = st.dead.domain, .digest = true },
        .{ .key = "canopy.vector-tail", .domain = st.tail.domain, .digest = false },
    };
    try t.expectEqualStrings("rural.canopy.vector-dead/1", st.dead.domain);
    try t.expectEqualStrings("rural.canopy.vector-tail/1", st.tail.domain);
    for (rows) |x| {
        const f = vf.find(x.key) orelse return error.MissingFormat;
        try t.expectEqualStrings(x.domain, f.domain.?);
        try t.expect(f.status == .accepted and f.area == .canopy);
        try t.expectEqual(x.digest, f.kind == .digest);
        try t.expectEqual(@as(u32, 1), f.version);
        if (x.digest) try t.expectEqual(st.alg_sha256, f.alg_id.?) else try t.expect(f.alg_id == null);
        try t.expectEqualStrings("src/modalities/canopy/vector/store.zig", f.file);
        try t.expect(std.mem.startsWith(u8, f.source, f.file));
        try t.expectEqualStrings(x.key, vf.byDomain(x.domain).?.key);
        var needle: [96]u8 = undefined;
        try t.expect(std.mem.indexOf(u8, store_source, try std.fmt.bufPrint(&needle, "pub const domain = \"{s}\";", .{x.domain})) != null);
    }
    try t.expect(std.mem.indexOf(u8, store_source, "pub const alg_sha256: u8 = 1;") != null);
}
