const std = @import("std");
const rural = @import("rural");
const Allocator = std.mem.Allocator;
const BarrierAllocator = struct {
    parent: Allocator,
    io: std.Io, entered: std.Io.Event = .unset, released: std.Io.Event = .unset,
    target: ?[*]u8 = null,
    fn allocator(self: *@This()) Allocator {
        return .{ .ptr = self, .vtable = &.{ .alloc = alloc, .resize = resize, .remap = Allocator.noRemap, .free = free } };
    }
    fn alloc(raw: *anyopaque, len: usize, alignment: std.mem.Alignment, ret: usize) ?[*]u8 {
        const self: *@This() = @ptrCast(@alignCast(raw)); return self.parent.rawAlloc(len, alignment, ret);
    }
    fn resize(raw: *anyopaque, bytes: []u8, alignment: std.mem.Alignment, len: usize, ret: usize) bool {
        const self: *@This() = @ptrCast(@alignCast(raw)); return self.parent.rawResize(bytes, alignment, len, ret);
    }
    fn free(raw: *anyopaque, bytes: []u8, alignment: std.mem.Alignment, ret: usize) void {
        const self: *@This() = @ptrCast(@alignCast(raw));
        if (self.target != null and bytes.ptr == self.target.?) {
            self.entered.set(self.io);
            self.released.waitUncancelable(self.io);
        }
        self.parent.rawFree(bytes, alignment, ret);
    }
    fn unblock(self: *@This()) void {
        self.released.set(self.io);
    }
};
const Release = struct {
    allocator: Allocator, bytes: []u8,
    fn run(self: *@This()) void { self.allocator.free(self.bytes); }
};
const Close = struct {
    db: *rural.database.Database,
    started: std.atomic.Value(bool) = .init(false), finished: std.atomic.Value(bool) = .init(false),
    failure: ?anyerror = null,
    fn run(self: *@This()) void {
        self.started.store(true, .release);
        self.db.closeChecked() catch |err| { self.failure = err; };
        self.finished.store(true, .release);
    }
};
test "one blocked upstream result free prevents budget disposal during repeated close" {
    const io = std.testing.io;
    var tmp = std.testing.tmpDir(.{}); defer tmp.cleanup();
    try tmp.dir.createDir(io, "budget", .fromMode(0o700));
    var barrier: BarrierAllocator = .{ .parent = std.testing.allocator, .io = io };
    var db = try rural.database.Database.openNative(barrier.allocator(), io, tmp.dir, "budget", .{
        .mode = .create, .store_id = .{1} ** 16, .incarnation = .{2} ** 16, .receipt_cap = 64,
        .max_total_read_bytes = 64 * 1024 * 1024, .max_total_write_bytes = 32 * 1024 * 1024,
    });
    defer db.closeChecked() catch {};
    const owned_allocator = db.allocator;
    const result = try owned_allocator.alloc(u8, 32);
    var result_live = true; defer if (result_live) owned_allocator.free(result);
    try std.testing.expectError(error.Busy, db.closeChecked());
    try std.testing.expectError(error.Closed, db.status());
    try std.testing.expectError(error.Closed, db.nativeRead(1));
    const budget = db.native_budget.?;
    barrier.target = result.ptr;
    defer barrier.unblock();
    var release: Release = .{ .allocator = owned_allocator, .bytes = result };
    const freeing = try std.Thread.spawn(.{}, Release.run, .{&release});
    var freeing_live = true;
    defer if (freeing_live) { barrier.unblock(); freeing.join(); };
    result_live = false;
    barrier.entered.waitUncancelable(io);
    try std.testing.expectEqual(@as(usize, 1), budget.operations.load(.acquire));
    var closer: Close = .{ .db = &db };
    const closing = try std.Thread.spawn(.{}, Close.run, .{&closer});
    var closing_live = true;
    defer if (closing_live) { barrier.unblock(); closing.join(); };
    while (!closer.started.load(.acquire)) std.atomic.spinLoopHint();
    // The upstream free still owns the budget mutex; close cannot dispose it.
    try std.testing.expect(!closer.finished.load(.acquire));
    barrier.unblock(); freeing.join(); freeing_live = false;
    closing.join(); closing_live = false;
    if (closer.failure) |err| {
        try std.testing.expectEqual(error.Busy, err);
        try std.testing.expectEqual(@as(usize, 0), db.native_budget.?.operations.load(.acquire));
        try std.testing.expectEqual(@as(usize, 0), db.native_budget.?.dynamic);
    }
    try db.closeChecked();
    try std.testing.expect(db.native_budget == null);
    try db.closeChecked();
}

test "zero-byte admitted native handler prevents close before its first allocation" {
    const io = std.testing.io;
    var tmp = std.testing.tmpDir(.{}); defer tmp.cleanup();
    try tmp.dir.createDir(io, "zero-byte", .fromMode(0o700));
    var db = try rural.database.Database.openNative(std.testing.allocator, io, tmp.dir, "zero-byte", .{
        .mode = .create, .store_id = .{1} ** 16, .incarnation = .{2} ** 16, .receipt_cap = 64,
        .max_total_read_bytes = 64 * 1024 * 1024, .max_total_write_bytes = 32 * 1024 * 1024,
    });
    defer db.closeChecked() catch {};
    const lease = try db.beginNativeRequest();
    var lease_live = true; defer if (lease_live) lease.leave();
    const allocation_calls = lease.allocation_calls;
    try std.testing.expectEqual(@as(usize, 1), lease.owner_leases);
    try std.testing.expectError(error.Busy, db.closeChecked());
    try std.testing.expect(!db.native_owner_closed);
    try std.testing.expect(db.native_budget.? == lease);
    try std.testing.expectEqual(allocation_calls, lease.allocation_calls);
    try std.testing.expectError(error.Closed, db.beginNativeRequest());
    try std.testing.expectError(error.OutOfMemory, lease.allocator().alloc(u8, 1));
    try std.testing.expectEqual(allocation_calls, lease.allocation_calls);
    lease.leave(); lease_live = false;
    try db.closeChecked();
    try std.testing.expect(db.native_budget == null);
    try db.closeChecked();
}

test "two paused handlers charge additional stack and drain in reverse handler order" {
    const io = std.testing.io;
    var tmp = std.testing.tmpDir(.{}); defer tmp.cleanup();
    try tmp.dir.createDir(io, "two-handlers", .fromMode(0o700));
    var db = try rural.database.Database.openNative(std.testing.allocator, io, tmp.dir, "two-handlers", .{
        .mode = .create, .store_id = .{1} ** 16, .incarnation = .{2} ** 16, .receipt_cap = 64,
        .max_total_read_bytes = 64 * 1024 * 1024, .max_total_write_bytes = 32 * 1024 * 1024,
    });
    defer db.closeChecked() catch {};
    const first = try db.beginNativeRequest();
    var first_live = true; defer if (first_live) first.leave();
    const baseline_scratch = first.scratch;
    const second = try db.beginNativeRequest();
    var second_live = true; defer if (second_live) second.leave();
    try std.testing.expect(first == second);
    try std.testing.expectEqual(@as(usize, 2), first.owner_leases);
    try std.testing.expectEqual(baseline_scratch + first.stack_allowance, first.scratch);
    const room = first.cap - first.fixed - first.dynamic - first.scratch;
    try rural.database.NativeBudget.reserve(first, room);
    var room_live = true; defer if (room_live) rural.database.NativeBudget.release(first, room);
    const charged = first.scratch;
    try std.testing.expectError(error.WorkingCapacity, db.beginNativeRequest());
    try std.testing.expectEqual(@as(usize, 2), first.owner_leases);
    try std.testing.expectEqual(charged, first.scratch);
    rural.database.NativeBudget.release(first, room); room_live = false;
    // The first-admitted caller completes while the second remains paused.
    first.leave(); first_live = false;
    try std.testing.expectEqual(@as(usize, 1), second.owner_leases);
    try std.testing.expectEqual(baseline_scratch, second.scratch);
    try std.testing.expectError(error.Busy, db.closeChecked());
    try std.testing.expect(!db.native_owner_closed);
    try std.testing.expectError(error.Closed, db.beginNativeRequest());
    second.leave(); second_live = false;
    try std.testing.expectEqual(@as(usize, 0), second.owner_leases);
    try std.testing.expectEqual(baseline_scratch, second.scratch);
    try db.closeChecked();
    try std.testing.expect(db.native_budget == null);
}
