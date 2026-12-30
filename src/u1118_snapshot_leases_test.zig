const std = @import("std");
const state = @import("engine/state.zig");
const leases = @import("service/snapshot_leases.zig");

const testing = std.testing;
const branch = state.main_branch;
const owner = 7;
const other = 8;

fn putValue(engine: *state.Engine, value: []const u8) !void {
    const head = try engine.branchHead(branch);
    const command: state.Command = .{ .batch = .{
        .branch_id = branch,
        .expected_head = head,
        .mutations = &.{.{ .put = .{ .key = "key", .value = value } }},
    } };
    var id: [16]u8 = @splat(0);
    std.mem.writeInt(u64, id[0..8], head + 1, .little);
    var prepared = try engine.prepare(.{
        .receipt_epoch = engine.receipt_epochs.active,
        .context = engine.currentContext(),
        .request_id = id,
        .request_hash = state.Engine.hashCommand(command),
        .command = command,
    });
    defer prepared.deinit();
    _ = try engine.commit(&prepared);
}

test "snapshot leases: a full store refuses another pin without changing counts" {
    var engine = try state.Engine.init(testing.allocator, .{});
    defer engine.deinit();
    var store = leases.Store.init(testing.allocator, 3);
    defer store.deinit();

    _ = try store.pin(try engine.snapshot(branch), owner, 0);
    _ = try store.pin(try engine.snapshot(branch), other, 0);
    _ = try store.pin(try engine.snapshot(branch), owner, 0);
    try testing.expectEqual(store.max_live, store.count());
    try testing.expectError(error.LeaseLimit, store.pin(try engine.snapshot(branch), other, 0));
    try testing.expectEqual(store.max_live, store.count());
    try testing.expectEqual(@as(usize, 2), store.countForConnection(owner));
    try testing.expectEqual(@as(usize, 1), store.countForConnection(other));
}

test "snapshot leases: zero capacity refuses even the first pin" {
    var engine = try state.Engine.init(testing.allocator, .{});
    defer engine.deinit();
    var store = leases.Store.init(testing.allocator, 0);
    defer store.deinit();

    try testing.expectError(error.LeaseLimit, store.pin(try engine.snapshot(branch), owner, 0));
    try testing.expectEqual(@as(usize, 0), store.count());
    try testing.expectEqual(@as(usize, 0), store.countForConnection(owner));
}

test "snapshot leases: a single slot is reusable after release and double release is unknown" {
    var engine = try state.Engine.init(testing.allocator, .{});
    defer engine.deinit();
    var store = leases.Store.init(testing.allocator, 1);
    defer store.deinit();

    const first = try store.pin(try engine.snapshot(branch), owner, 0);
    try testing.expectError(error.LeaseLimit, store.pin(try engine.snapshot(branch), other, 0));
    try testing.expectEqual(@as(usize, 1), store.count());
    try store.release(first, owner, 0);
    try testing.expectError(error.UnknownLease, store.release(first, owner, 0));
    try testing.expectEqual(@as(usize, 0), store.count());
    try testing.expectEqual(@as(usize, 0), store.countForConnection(owner));

    const next = try store.pin(try engine.snapshot(branch), other, 0);
    try testing.expect(first != next);
    _ = try store.borrow(next, other, 0);
    try testing.expectError(error.UnknownLease, store.release(first, owner, 0));
    try testing.expectEqual(@as(usize, 1), store.countForConnection(other));
}

test "snapshot leases: a wrong connection cannot borrow or extend the deadline" {
    var engine = try state.Engine.init(testing.allocator, .{});
    defer engine.deinit();
    var store = leases.Store.init(testing.allocator, 1);
    defer store.deinit();

    const start = 50;
    const deadline = start + leases.ttl_ms;
    const token = try store.pin(try engine.snapshot(branch), owner, start);
    try testing.expectError(error.UnknownLease, store.borrow(token, other, deadline - 1));
    try testing.expectEqual(@as(usize, 1), store.countForConnection(owner));
    try testing.expectEqual(@as(usize, 0), store.countForConnection(other));
    _ = try store.borrow(token, owner, deadline);
    try testing.expectError(error.LeaseExpired, store.borrow(token, owner, deadline + 1));
    try testing.expectEqual(@as(usize, 0), store.count());
    try testing.expectError(error.LeaseExpired, store.borrow(token, owner, start));
}

test "snapshot leases: expire removes exactly the past-deadline entries once" {
    var engine = try state.Engine.init(testing.allocator, .{});
    defer engine.deinit();
    var store = leases.Store.init(testing.allocator, 3);
    defer store.deinit();

    const first = try store.pin(try engine.snapshot(branch), owner, 0);
    const later = try store.pin(try engine.snapshot(branch), other, 1);
    _ = try store.pin(try engine.snapshot(branch), owner, 0);
    try testing.expectEqual(@as(usize, 0), store.expire(leases.ttl_ms));
    try testing.expectEqual(@as(usize, 2), store.expire(leases.ttl_ms + 1));
    try testing.expectEqual(@as(usize, 0), store.expire(leases.ttl_ms + 1));
    try testing.expectEqual(@as(usize, 1), store.count());
    try testing.expectEqual(@as(usize, 0), store.countForConnection(owner));
    try testing.expectEqual(@as(usize, 1), store.countForConnection(other));
    try testing.expectError(error.LeaseExpired, store.borrow(first, owner, 0));
    _ = try store.borrow(later, other, leases.ttl_ms + 1);
    try testing.expectEqual(@as(usize, 1), store.expire(leases.ttl_ms + 2));
    try testing.expectEqual(@as(usize, 0), store.count());
}

test "snapshot leases: max clock saturates and rolling back does not revive expired tokens" {
    var engine = try state.Engine.init(testing.allocator, .{});
    defer engine.deinit();
    var store = leases.Store.init(testing.allocator, 2);
    defer store.deinit();

    const latest = std.math.maxInt(u64);
    const old = try store.pin(try engine.snapshot(branch), owner, latest - leases.ttl_ms - 1);
    const near_max = try store.pin(try engine.snapshot(branch), owner, latest - 1);
    try testing.expectEqual(@as(usize, 1), store.expire(latest));
    const at_max = try store.pin(try engine.snapshot(branch), other, latest);
    _ = try store.borrow(near_max, owner, latest);
    _ = try store.borrow(at_max, other, latest);
    try testing.expectEqual(@as(usize, 0), store.expire(latest));
    try testing.expectError(error.LeaseExpired, store.borrow(old, owner, latest - leases.ttl_ms));
    try testing.expectError(error.UnknownLease, store.release(old, owner, 0));
    try testing.expectEqual(@as(usize, 2), store.count());
}

test "snapshot leases: a borrowed pointer keeps its head and contents through writes and pins" {
    var engine = try state.Engine.init(testing.allocator, .{});
    defer engine.deinit();
    var moving = testing.FailingAllocator.init(testing.allocator, .{ .resize_fail_index = 0 });
    var store = leases.Store.init(moving.allocator(), 32);
    defer store.deinit();

    const prefix = try store.pin(try engine.snapshot(branch), owner, 0);
    try putValue(&engine, "original");
    const token = try store.pin(try engine.snapshot(branch), owner, 0);
    const held = try store.borrow(token, owner, 0);
    const original_head = held.head;

    try putValue(&engine, "updated");
    for (0..29) |_| _ = try store.pin(try engine.snapshot(branch), owner, 0);
    try putValue(&engine, "latest");
    const latest = try store.pin(try engine.snapshot(branch), owner, 0);
    try store.release(prefix, owner, 0);

    const current = try store.borrow(latest, owner, 0);
    try testing.expect(current.head > original_head);
    try testing.expectEqualStrings("latest", current.get("key").?);
    try testing.expect(held == try store.borrow(token, owner, 0));
    try testing.expectEqual(original_head, held.head);
    try testing.expectEqualStrings("original", held.get("key").?);
}

test "snapshot leases: connection quota and token exhaustion release rejected roots" {
    var engine = try state.Engine.init(testing.allocator, .{});
    defer engine.deinit();
    var store = leases.Store.init(testing.allocator, 2);
    defer store.deinit();
    store.max_connection = 1;
    store.next_token = std.math.maxInt(leases.Token);

    const final = try store.pin(try engine.snapshot(branch), owner, 0);
    try testing.expectError(error.LeaseLimit, store.pin(try engine.snapshot(branch), other, 0));
    try testing.expectEqual(@as(usize, 1), store.count());
    try store.release(final, owner, 0);

    var limited = leases.Store.init(testing.allocator, 2);
    defer limited.deinit();
    limited.max_connection = 1;
    _ = try limited.pin(try engine.snapshot(branch), owner, 0);
    try testing.expectError(error.LeaseLimit, limited.pin(try engine.snapshot(branch), owner, 0));
    try testing.expectEqual(@as(usize, 1), limited.countForConnection(owner));
    _ = try limited.pin(try engine.snapshot(branch), other, 0);
    try testing.expectEqual(@as(usize, 2), limited.count());
}

test "snapshot leases: failed entry and list allocations release the rejected root" {
    var engine = try state.Engine.init(testing.allocator, .{});
    defer engine.deinit();

    for (0..2) |fail_index| {
        var failing = testing.FailingAllocator.init(testing.allocator, .{ .fail_index = fail_index });
        var store = leases.Store.init(failing.allocator(), 1);
        defer store.deinit();
        try testing.expectError(error.OutOfMemory, store.pin(try engine.snapshot(branch), owner, 0));
        try testing.expectEqual(@as(usize, 0), store.count());
        try testing.expectEqual(@as(usize, 0), engine.store.readerCount());

        failing.fail_index = std.math.maxInt(usize);
        try testing.expectEqual(@as(leases.Token, 1), try store.pin(try engine.snapshot(branch), owner, 0));
    }
}
