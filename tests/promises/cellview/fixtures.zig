const std = @import("std");
const cell = @import("cell");
const native = @import("native_grove");
const grove = @import("grove");
const t = std.testing;
const a = t.allocator;
const EnginePointer = @typeInfo(@TypeOf(grove.retainReadView)).@"fn".params[0].type.?;
var observed: ?EnginePointer = null;
// Compile-time test-only observer; never available in a production consumer.
pub fn cellviewObserveCapture(owner: EnginePointer) void {
    observed = owner;
}
const Buffers = struct {
    work: [65536]u8 = undefined,
    listing: [65536]u8 = undefined,
    output: [4096]u8 = undefined,
    fn scratch(self: *@This()) native.Scratch {
        return .{ .work = &self.work, .listing = &self.listing, .output = &self.output };
    }
};
fn request(owner: *cell.Cell, id: u8, expected: ?cell.Hash, op: cell.Operation, mutations: []const cell.Mutation) !cell.Request {
    var r = cell.Request{ .branch = "main", .principal = @splat(1), .epoch = 1, .id = @splat(id), .expected = expected, .operation = op, .intent_hash = undefined };
    r.intent_hash = try cell.intentHash(a, owner.identity(), r, mutations);
    return r;
}
fn commit(owner: *cell.Cell, id: u8, expected: ?cell.Hash, op: cell.Operation, mutations: []const cell.Mutation) !void {
    var outcome = try owner.commit(try request(owner, id, expected, op, mutations), mutations);
    defer outcome.deinit();
    try t.expect(outcome == .committed);
}
fn populate(owner: *cell.Cell) !void {
    try commit(owner, 1, null, .{ .bootstrap = null }, &.{});
    var snap = try owner.snapshot("main");
    defer snap.release() catch unreachable;
    try commit(owner, 2, snap.descriptor, .write, &.{
        .{ .key = "a", .value = "old" },             .{ .key = "b", .value = "" },
        .{ .key = &.{ 0, 255 }, .value = "binary" }, .{ .key = "gone", .value = null },
    });
}
fn open(tmp: *t.TmpDir, allocator: std.mem.Allocator, limits: cell.Limits) !cell.Cell {
    native.setFixtureObserver(cellviewObserveCapture);
    var path: [4096]u8 = undefined;
    const n = try tmp.dir.realPath(t.io, &path);
    return cell.Cell.open(allocator, path[0..n], "cellview", limits);
}
fn expectOld(view: *const native.View, buffers: *Buffers) !void {
    const value = (try view.read("a", &buffers.work)).?;
    try t.expectEqualStrings("old", value.bytes);
    try t.expectEqual(@as(u64, 2), value.revision);
    try t.expectEqualStrings("", (try view.read("b", &buffers.work)).?.bytes);
    try t.expectEqual(null, try view.read("gone", &buffers.work));
    try t.expectEqualStrings("binary", (try view.read(&.{ 0, 255 }, &buffers.work)).?.bytes);
    const page = try view.scan("", null, 8, buffers.scratch(), .{}, .{});
    try t.expectEqual(@as(usize, 3), page.rows.len);
    try t.expectEqual(@as(u64, 3), page.work_entries);
    try t.expect(!page.more);
    try t.expectEqualSlices(u8, &.{ 0, 255 }, page.rows[0].key);
    try t.expectEqualStrings("old", page.rows[1].value.bytes);
}

test "cellview independent ownership and real writer-sync interleaving" {
    var tmp = t.tmpDir(.{});
    defer tmp.cleanup();
    var owner = try open(&tmp, a, .{});
    defer owner.close() catch unreachable;
    try populate(&owner);
    var snap = try owner.snapshot("main");
    var buffers: Buffers = .{};
    var view = try native.capture(&owner, snap, &buffers.work);
    defer view.release();
    try t.expectEqual(snap.descriptor, view.descriptor());
    try t.expectEqual(snap.data_root, view.data_root());
    try snap.release();
    try t.expectError(error.SnapshotsActive, owner.close());
    const e = observed.?;
    const Fault = @TypeOf(e.arena.fault);
    const Callback = @typeInfo(@typeInfo(@TypeOf(@as(Fault, .{}).callback)).optional.child).pointer.child;
    const Point = @typeInfo(Callback).@"fn".params[1].type.?;
    const Action = @typeInfo(Callback).@"fn".return_type.?;
    const Gate = struct {
        io: std.Io,
        owner: *cell.Cell,
        r: cell.Request,
        entered: std.Io.Event = .unset,
        release_sync: std.Io.Event = .unset,
        done: std.Io.Event = .unset,
        failed: bool = false,
        const changes = [_]cell.Mutation{ .{ .key = "a", .value = "new" }, .{ .key = "c", .value = "later" } };
        fn visit(ctx: *const anyopaque, point: Point, ordinal: u64) Action {
            const self: *@This() = @ptrCast(@alignCast(@constCast(ctx)));
            if (point == .file_sync and ordinal == 1) {
                self.entered.set(self.io);
                self.release_sync.waitUncancelable(self.io);
            }
            return .proceed;
        }
        fn write(self: *@This()) void {
            var result = self.owner.commit(self.r, &changes) catch {
                self.failed = true;
                self.done.set(self.io);
                return;
            };
            self.failed = result != .committed;
            result.deinit();
            self.done.set(self.io);
        }
    };
    var gate = Gate{ .io = e.threaded.io(), .owner = &owner, .r = try request(&owner, 3, view.descriptor(), .write, &Gate.changes) };
    e.arena.fault = .{ .context = &gate, .callback = Gate.visit };
    defer e.arena.fault = .{};
    const writer = try std.Thread.spawn(.{}, Gate.write, .{&gate});
    var joined = false;
    defer if (!joined) {
        gate.release_sync.set(gate.io);
        writer.join();
    };
    gate.entered.waitUncancelable(gate.io);
    try t.expect(!e.mutex.tryLock());
    // Readers start only after the actual CELL writer entered Root file-sync.
    const Reader = struct {
        fn run(v: *const native.View, failed: *bool) void {
            var local: Buffers = .{};
            expectOld(v, &local) catch {
                failed.* = true;
            };
        }
    };
    var failures = [_]bool{false} ** 2;
    const first = try std.Thread.spawn(.{}, Reader.run, .{ &view, &failures[0] });
    const second = std.Thread.spawn(.{}, Reader.run, .{ &view, &failures[1] }) catch |err| {
        first.join();
        return err;
    };
    first.join();
    second.join();
    try t.expect(!failures[0] and !failures[1]);
    try expectOld(&view, &buffers);
    try t.expect(!gate.release_sync.isSet() and !gate.done.isSet());
    gate.release_sync.set(gate.io);
    writer.join();
    joined = true;
    try t.expect(!gate.failed);
    try expectOld(&view, &buffers);
    var newer = try owner.snapshot("main");
    defer newer.release() catch unreachable;
    var fresh = try native.capture(&owner, newer, &buffers.work);
    defer fresh.release();
    try t.expectEqualStrings("new", (try fresh.read("a", &buffers.work)).?.bytes);
    try t.expectEqualStrings("later", (try fresh.read("c", &buffers.work)).?.bytes);
    try t.expectEqual(@as(u64, 3), fresh.sequence());
    try t.expectEqual(owner.identity(), fresh.identity());
    try t.expectEqual(@as(u64, 1), fresh.epoch());
    try t.expectEqual(@as(u64, 1), fresh.floor());
    try commit(&owner, 4, newer.descriptor, .write, &.{
        .{ .key = "a", .value = "" }, .{ .key = "b", .value = null },
    });
    try expectOld(&view, &buffers);
    try t.expectEqualStrings("new", (try fresh.read("a", &buffers.work)).?.bytes);
    var latest = try owner.snapshot("main");
    defer latest.release() catch unreachable;
    var final_view = try native.capture(&owner, latest, &buffers.work);
    defer final_view.release();
    try t.expectEqualStrings("", (try final_view.read("a", &buffers.work)).?.bytes);
    try t.expectEqual(null, try final_view.read("b", &buffers.work));
    try t.expectEqual(@as(u64, 4), final_view.sequence());
}

test "cellview snapshot validation and preparation unwind" {
    var tmp = t.tmpDir(.{});
    defer tmp.cleanup();
    var other_tmp = t.tmpDir(.{});
    defer other_tmp.cleanup();
    var owner = try open(&tmp, a, .{ .snapshots = 2 });
    defer owner.close() catch unreachable;
    var other = try open(&other_tmp, a, .{});
    defer other.close() catch unreachable;
    try populate(&owner);
    var snap = try owner.snapshot("main");
    const stale = snap;
    var buffers: Buffers = .{};
    try t.expectError(error.InvalidSnapshot, native.capture(&other, snap, &buffers.work));
    var wrong = snap;
    wrong.store[0] ^= 1;
    try t.expectError(error.InvalidSnapshot, native.capture(&owner, wrong, &buffers.work));
    wrong = snap;
    wrong.token += 99;
    try t.expectError(error.InvalidSnapshot, native.capture(&owner, wrong, &buffers.work));
    wrong = snap;
    wrong.sequence += 1;
    try t.expectError(error.InvalidSnapshot, native.capture(&owner, wrong, &buffers.work));
    wrong = snap;
    wrong.descriptor[2] ^= 1;
    try t.expectError(error.InvalidSnapshot, native.capture(&owner, wrong, &buffers.work));
    try t.expectError(error.OutOfMemory, native.capture(&owner, snap, &.{}));
    try t.expectEqual(@as(u64, 0), observed.?.arena.read_pins);
    var view = try native.capture(&owner, snap, &buffers.work);
    try t.expectError(error.SnapshotBudget, native.capture(&owner, snap, &buffers.work));
    try snap.release();
    try t.expectError(error.InvalidSnapshot, native.capture(&owner, stale, &buffers.work));
    try expectOld(&view, &buffers);
    view.release();
    try t.expectEqual(@as(u64, 0), observed.?.arena.read_pins);
}

test "cellview complete scan accounting cancellation and scratch limits" {
    var tmp = t.tmpDir(.{});
    defer tmp.cleanup();
    var owner = try open(&tmp, a, .{});
    defer owner.close() catch unreachable;
    try populate(&owner);
    var snap = try owner.snapshot("main");
    defer snap.release() catch unreachable;
    var buffers: Buffers = .{};
    var view = try native.capture(&owner, snap, &buffers.work);
    defer view.release();
    const full = try view.scan("", null, 8, buffers.scratch(), .{}, .{});
    const charge = full.charged_bytes;
    const exact = try view.scan("", null, 8, buffers.scratch(), .{ .entries = 3, .bytes = charge }, .{});
    try t.expectEqual(@as(usize, 3), exact.rows.len);
    try t.expectError(error.Budget, view.scan("", null, 8, buffers.scratch(), .{ .bytes = charge - 1 }, .{}));
    try t.expectError(error.Budget, view.scan("absent", null, 1, buffers.scratch(), .{ .entries = 2 }, .{}));
    const page = try view.scan("", null, 1, buffers.scratch(), .{}, .{});
    try t.expect(page.more and page.work_entries == 3 and page.rows.len == 1);
    const tail = try view.scan("", "b", 1, buffers.scratch(), .{}, .{});
    try t.expect(!tail.more and tail.work_entries == 3 and tail.rows.len == 0);
    try t.expectEqual(@as(u64, 164), tail.list_bytes);
    try t.expectError(error.OutOfMemory, view.read("a", &.{}));
    var small = buffers.scratch();
    small.output = &.{};
    try t.expectError(error.OutOfMemory, view.scan("", null, 8, small, .{}, .{}));
    small = buffers.scratch();
    small.listing = &.{};
    try t.expectError(error.OutOfMemory, view.scan("", null, 8, small, .{}, .{}));
    var cancel = std.atomic.Value(bool).init(true);
    try t.expectError(error.Cancelled, view.scan("", null, 8, buffers.scratch(), .{}, .{ .flag = &cancel }));
    cancel.store(false, .release);
    try expectOld(&view, &buffers);
}

test "cellview capture allocator failure points release every ownership" {
    var tmp = t.tmpDir(.{});
    defer tmp.cleanup();
    var allocator = std.testing.FailingAllocator.init(a, .{});
    var owner = try open(&tmp, allocator.allocator(), .{ .snapshots = 2 });
    var closed = false;
    defer if (!closed) owner.close() catch unreachable;
    try populate(&owner);
    var snap = try owner.snapshot("main");
    var buffers: Buffers = .{};
    for (0..2) |offset| {
        const live = allocator.allocated_bytes - allocator.freed_bytes;
        allocator.fail_index = allocator.alloc_index + offset;
        try t.expectError(error.OutOfMemory, native.capture(&owner, snap, &buffers.work));
        try t.expectEqual(live, allocator.allocated_bytes - allocator.freed_bytes);
        allocator.fail_index = std.math.maxInt(usize);
        var good = try native.capture(&owner, snap, &buffers.work);
        try t.expectEqual(@as(usize, 1), observed.?.arena.read_pins);
        good.release();
        try t.expectEqual(@as(usize, 0), observed.?.arena.read_pins);
    }
    var view = try native.capture(&owner, snap, &buffers.work);
    try snap.release();
    // Prepared operations/release must not allocate from the owner's allocator.
    allocator.fail_index = allocator.alloc_index;
    try expectOld(&view, &buffers);
    view.release();
    try owner.close();
    closed = true;
    try t.expectEqual(allocator.allocated_bytes, allocator.freed_bytes);
}

test "cellview native identity and Root redaction policy" {
    var tmp = t.tmpDir(.{});
    defer tmp.cleanup();
    var owner = try open(&tmp, a, .{});
    defer owner.close() catch unreachable;
    try populate(&owner);
    var snap = try owner.snapshot("main");
    defer snap.release() catch unreachable;
    var buffers: Buffers = .{};
    var view = try native.capture(&owner, snap, &buffers.work);
    defer view.release();
    const e = observed.?;
    var wrong = e.arena.options.store_id.?;
    wrong[0] ^= 1;
    try t.expectError(error.IdentityMismatch, grove.retainReadView(e, wrong, snap.data_root, &buffers.work));
    var root = try grove.retainReadView(e, e.arena.options.store_id.?, snap.data_root, &buffers.work);
    const leaf = (try root.get(&buffers.work, "61")).?;
    root.release();
    const cipher = try e.arena.putSealed("ciphertext", .{ .key_id = "k", .bucketed_size = 4096 });
    try e.arena.redact(leaf[1..35].*, cipher);
    try t.expectError(error.Redacted, view.read("a", &buffers.work));
    try t.expectError(error.Redacted, view.scan("", null, 8, buffers.scratch(), .{}, .{}));
    try t.expectEqualStrings("", (try view.read("b", &buffers.work)).?.bytes);
    try t.expectEqual(@as(usize, 1), e.arena.read_pins);
}

const c = @cImport({
    @cInclude("rural_grove.h");
});
// Test corruption is published through the actual source-backed engine. No
// unchecked snapshot is admitted and no second engine/directory owner is opened.
fn publishBad(owner: *cell.Cell, bytes: []const u8, declared_size: u64) !void {
    var snap = try owner.snapshot("main");
    defer snap.release() catch unreachable;
    const e: *c.rural_grove_engine = @ptrCast(observed.?);
    var hash: cell.Hash = undefined;
    try t.expectEqual(@as(i32, 0), c.rural_grove_arena_put(e, bytes.ptr, bytes.len, &hash));
    var leaf: [48]u8 = @splat(0);
    leaf[1..35].* = hash;
    std.mem.writeInt(u32, leaf[35..39], 0o100644, .little);
    std.mem.writeInt(u64, leaf[40..48], declared_size, .little);
    var fork: u64 = 0;
    try t.expectEqual(@as(i32, 0), c.rural_grove_map_fork(e, &snap.data_root, &fork));
    defer _ = c.rural_grove_map_drop(e, fork);
    try t.expectEqual(@as(i32, 0), c.rural_grove_map_set(e, fork, "61", 2, &leaf));
    var data: cell.Hash = undefined;
    try t.expectEqual(@as(i32, 0), c.rural_grove_map_seal(e, fork, &data));
    const descriptor = try a.dupe(u8, snap.backing);
    defer a.free(descriptor);
    const offset = 8 + 32 + 8 + snap.branch.len;
    @memcpy(descriptor[offset..][0..34], &data);
    var next: cell.Hash = undefined;
    try t.expectEqual(@as(i32, 0), c.rural_grove_arena_put(e, descriptor.ptr, descriptor.len, &next));
    const key = "cell/v1/branch/6d61696e";
    var found: i32 = 0;
    var current: cell.Hash = undefined;
    try t.expectEqual(@as(i32, 0), c.rural_grove_cas(e, key.ptr, key.len, &snap.descriptor, &next, &found, &current));
}

test "cellview authenticated CELLVAL1 corruption and length ceilings" {
    var tmp = t.tmpDir(.{});
    defer tmp.cleanup();
    var owner = try open(&tmp, a, .{});
    defer owner.close() catch unreachable;
    try populate(&owner);
    var snap = try owner.snapshot("main");
    var buffers: Buffers = .{};
    var old = try native.capture(&owner, snap, &buffers.work);
    defer old.release();
    try snap.release();
    const cases = [_]struct { bytes: []const u8, size: u64 }{
        .{ .bytes = "NOTAVAL1abcdefghbad", .size = 19 },
        .{ .bytes = "CELLVAL1abcdefghbad", .size = 20 },
        .{ .bytes = "short", .size = 5 },
        .{ .bytes = "CELLVAL1abcdefgh", .size = 65536 + 17 },
    };
    for (cases) |bad| {
        try publishBad(&owner, bad.bytes, bad.size);
        var corrupt = try owner.snapshot("main");
        defer corrupt.release() catch unreachable;
        var view = try native.capture(&owner, corrupt, &buffers.work);
        defer view.release();
        try t.expectError(error.Corrupt, view.read("a", &buffers.work));
        try t.expectError(error.Corrupt, view.scan("", null, 8, buffers.scratch(), .{}, .{}));
        try expectOld(&old, &buffers);
    }
}
