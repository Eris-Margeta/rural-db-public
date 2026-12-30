const std = @import("std");
const rural = @import("rural");
const branches = rural.client_branches;
const mutation = rural.client_mutation;
const pending = rural.client_pending;
const a = std.testing.allocator;
const io = std.testing.io;
const store = [_]u8{1} ** 16;
const identity = [_]u8{2} ** 16;
const stamp: rural.product_contracts.ViewStamp = .{ .store_id = store, .branch_id = 1, .snapshot = 5, .schema_version = 1, .metric_version = 0, .authority_epoch = 2, .coverage_position = 9 };
const rows = "[{\"id\":\"1\",\"parent_id\":null,\"base_head\":\"0\",\"created_sequence\":\"0\",\"head\":\"5\",\"deleted\":false,\"record_count\":\"2\"},{\"id\":\"3\",\"parent_id\":\"1\",\"base_head\":\"5\",\"created_sequence\":\"6\",\"head\":\"8\",\"deleted\":true,\"record_count\":\"0\"},{\"id\":\"4\",\"parent_id\":\"3\",\"base_head\":\"6\",\"created_sequence\":\"7\",\"head\":\"9\",\"deleted\":false,\"record_count\":\"2\"}]";
fn response(allocator: std.mem.Allocator, entries: []const u8) !rural.client.Response {
    const raw = try std.fmt.allocPrint(allocator, "{{\"protocol\":\"rural.prototype/2\",\"request_id\":\"02020202020202020202020202020202\",\"ok\":true,\"result\":{{\"branches\":{s},\"observed_sequence\":\"9\"}},\"delivery_authority_epoch\":\"2\",\"view\":{{\"store_id\":\"01010101010101010101010101010101\",\"branch_id\":\"1\",\"snapshot\":\"5\",\"schema_version\":\"1\",\"metric_version\":\"0\",\"authority_epoch\":\"2\",\"coverage_position\":\"9\"}}}}", .{entries});
    defer allocator.free(raw);
    return rural.client.decode(allocator, raw, "02020202020202020202020202020202");
}
test "branch lineage owns sorted DTOs including deleted ancestors" {
    var reply = try response(a, rows);
    var snapshot = try branches.decode(a, &reply, store);
    defer snapshot.deinit();
    reply.deinit();
    try std.testing.expectEqual(@as(usize, 3), snapshot.entries.len);
    try std.testing.expect(snapshot.entries[1].deleted);
    try std.testing.expectEqual(@as(?u64, 3), snapshot.entries[2].parent_id);
    try std.testing.expectEqual(@as(u64, 9), snapshot.observed_sequence);
}
test "branch lineage rejects malformed orphan protected ordering and positions" {
    for ([_]struct { old: []const u8, new: []const u8 }{
        .{ .old = "\"id\":\"3\"", .new = "\"id\":\"2\"" },
        .{ .old = "\"id\":\"4\"", .new = "\"id\":\"3\"" },
        .{ .old = "\"parent_id\":\"3\"", .new = "\"parent_id\":\"99\"" },
        .{ .old = "\"base_head\":\"6\"", .new = "\"base_head\":\"9\"" },
        .{ .old = "\"created_sequence\":\"7\"", .new = "\"created_sequence\":\"10\"" },
        .{ .old = "\"head\":\"9\"", .new = "\"head\":\"10\"" },
        .{ .old = "\"head\":\"5\"", .new = "\"head\":\"4\"" },
        .{ .old = "\"record_count\":\"2\"", .new = "\"record_count\":\"02\"" },
        .{ .old = "\"deleted\":false", .new = "\"deleted\":\"false\"" },
        .{ .old = "\"parent_id\":null", .new = "\"parent_id\":\"4\"" },
        .{ .old = "\"record_count\":", .new = "\"extra\":false,\"record_count\":" },
    }) |change| {
        const raw = try std.mem.replaceOwned(u8, a, rows, change.old, change.new);
        defer a.free(raw);
        var reply = try response(a, raw);
        defer reply.deinit();
        if (branches.decode(a, &reply, store)) |value| {
            var unexpected = value;
            unexpected.deinit();
            return error.AcceptedCorruption;
        } else |_| {}
    }
    var reply = try response(a, rows);
    defer reply.deinit();
    try std.testing.expectError(error.StoreIdentityMismatch, branches.decode(a, &reply, @splat(3)));
    const values = reply.parsed.value.object.getPtr("result").?.object.getPtr("branches").?;
    std.mem.swap(std.json.Value, &values.array.items[1], &values.array.items[2]);
    try std.testing.expectError(error.InvalidBranches, branches.decode(a, &reply, store));
}
test "branch lineage rejects cycles even with locally plausible positions" {
    const raw = "[{\"id\":\"1\",\"parent_id\":null,\"base_head\":\"0\",\"created_sequence\":\"0\",\"head\":\"5\",\"deleted\":false,\"record_count\":\"0\"},{\"id\":\"3\",\"parent_id\":\"4\",\"base_head\":\"2\",\"created_sequence\":\"3\",\"head\":\"9\",\"deleted\":false,\"record_count\":\"0\"},{\"id\":\"4\",\"parent_id\":\"3\",\"base_head\":\"2\",\"created_sequence\":\"3\",\"head\":\"9\",\"deleted\":false,\"record_count\":\"0\"}]";
    var reply = try response(a, raw);
    defer reply.deinit();
    try std.testing.expectError(error.CyclicBranches, branches.decode(a, &reply, store));
}
const spaced_document = " { \"protocol\":\"rural.prototype/2\",\"store_id\":\"01010101010101010101010101010101\",\"receipt_epoch\":\"1\",\"request_id\":\"02020202020202020202020202020202\",\"branch_id\":\"3\",\"expected_head\":\"9\",\"operation\":\"create\",\"arguments\":{\"collection\":\"notes\",\"id\":\"a\",\"body\":{\"title\":\"original\"}} } ";
test "pending two retains exact whitespace while three persists fork and drop" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const path = try tmp.parent_dir.realPathFileAlloc(io, &tmp.sub_path, a);
    defer a.free(path);
    try std.testing.expectError(error.InvalidPending, pending.fromBodyVersion(a, store, spaced_document, 1));
    for ([_]u8{2}) |version| {
        var command = try pending.fromBodyVersion(a, store, spaced_document, version);
        defer command.deinit(a);
        try pending.save(a, io, path, &command);
        var recovered = (try pending.load(a, io, path)).?;
        defer recovered.deinit(a);
        try std.testing.expectEqual(version, recovered.pending_version);
        try std.testing.expectEqualSlices(u8, &command.store_id, &recovered.store_id);
        try std.testing.expectEqualSlices(u8, &command.request_id, &recovered.request_id);
        try std.testing.expectEqual(command.branch_id, recovered.branch_id);
        try std.testing.expectEqualStrings(spaced_document, recovered.body);
        try pending.clear(a, io, path, &command);
    }
    var fork = try mutation.prepareFork(a, stamp, .{ .receipt_epoch = 1, .request_id = identity }, 3);
    defer fork.deinit(a);
    try pending.save(a, io, path, &fork);
    try pending.save(a, io, path, &fork);
    var recovered = (try pending.load(a, io, path)).?;
    defer recovered.deinit(a);
    try std.testing.expectEqual(@as(u8, 3), recovered.pending_version);
    try std.testing.expectEqualStrings(fork.body, recovered.body);
    try std.testing.expectEqual(@as(u64, 1), recovered.branch_id);
    try std.testing.expectEqual(@as(u64, 3), try mutation.receiptBranch(&recovered));
    try pending.clear(a, io, path, &fork);
    var child = stamp;
    child.branch_id = 3;
    var drop = try mutation.prepareDrop(a, child, .{ .receipt_epoch = 1, .request_id = identity });
    defer drop.deinit(a);
    try pending.save(a, io, path, &drop);
    var deleted = (try pending.load(a, io, path)).?;
    defer deleted.deinit(a);
    try std.testing.expectEqualStrings(drop.body, deleted.body);
    try std.testing.expectEqual(@as(u64, 3), try mutation.receiptBranch(&deleted));
}
test "branch intent versions and protected targets remain strict" {
    try std.testing.expectError(error.InvalidBranch, mutation.prepareFork(a, stamp, .{ .receipt_epoch = 1, .request_id = identity }, 2));
    try std.testing.expectError(error.InvalidBranch, mutation.prepareFork(a, stamp, .{ .receipt_epoch = 1, .request_id = identity }, 1));
    try std.testing.expectError(error.InvalidBranch, mutation.prepareDrop(a, stamp, .{ .receipt_epoch = 1, .request_id = identity }));
    var command = try mutation.prepareFork(a, stamp, .{ .receipt_epoch = 1, .request_id = identity }, 3);
    defer command.deinit(a);
    try std.testing.expectError(error.InvalidPending, pending.fromBodyVersion(a, store, command.body, 2));
    try std.testing.expectError(error.InvalidPending, pending.fromBodyVersion(a, store, spaced_document, 3));
    try std.testing.expectError(error.InvalidPending, pending.fromBodyVersion(a, store, command.body, 4));
    const extra = try std.mem.replaceOwned(u8, a, command.body, "\"target_branch_id\":", "\"extra\":true,\"target_branch_id\":");
    defer a.free(extra);
    try std.testing.expectError(error.InvalidPending, pending.fromBodyVersion(a, store, extra, 3));
}
fn receiptReply(allocator: std.mem.Allocator, branch: u64) !rural.client.Response {
    const raw = try std.fmt.allocPrint(allocator, "{{\"protocol\":\"rural.prototype/2\",\"request_id\":\"02020202020202020202020202020202\",\"ok\":true,\"result\":{{\"replayed\":true}},\"receipt\":{{\"receipt_epoch\":\"1\",\"store_id\":\"01010101010101010101010101010101\",\"branch_id\":\"{d}\",\"request_id\":\"02020202020202020202020202020202\",\"committed_head\":\"6\",\"durable_position\":\"6\",\"logical_request_hash\":\"{s}\",\"engine_command_hash\":\"{s}\"}}}}", .{ branch, [_]u8{'0'} ** 64, [_]u8{'1'} ** 64 });
    defer allocator.free(raw);
    return rural.client.decode(allocator, raw, "02020202020202020202020202020202");
}
test "fork receipt validates target derived from saved bytes never source or forged target" {
    var command = try mutation.prepareFork(a, stamp, .{ .receipt_epoch = 1, .request_id = identity }, 3);
    defer command.deinit(a);
    var good = try receiptReply(a, 3);
    defer good.deinit();
    try std.testing.expectEqual(@as(u64, 3), (try mutation.receipt(&command, &good)).branch_id);
    for ([_]u64{ 1, 4 }) |target| {
        var bad = try receiptReply(a, target);
        defer bad.deinit();
        try std.testing.expectError(error.BranchIdentityMismatch, mutation.receipt(&command, &bad));
    }
    command.branch_id = 3;
    try std.testing.expectError(error.InvalidBranchCommand, mutation.receipt(&command, &good));
}
fn oom(allocator: std.mem.Allocator) !void {
    var reply = try response(allocator, rows);
    defer reply.deinit();
    var snapshot = try branches.decode(allocator, &reply, store);
    defer snapshot.deinit();
    var command = try mutation.prepareFork(allocator, stamp, .{ .receipt_epoch = 1, .request_id = identity }, 3);
    defer command.deinit(allocator);
    var recovered = try pending.fromBodyVersion(allocator, store, command.body, 3);
    defer recovered.deinit(allocator);
    var receipt = try receiptReply(allocator, 3);
    defer receipt.deinit();
    _ = try mutation.receipt(&recovered, &receipt);
}
test "branch snapshots and commands release all allocation failures" {
    try std.testing.checkAllAllocationFailures(a, oom, .{});
}
test "branch lineage rejects impossible root and pre-parent fork positions" {
    for ([_]struct { old: []const u8, new: []const u8 }{
        .{ .old = "\"base_head\":\"0\"", .new = "\"base_head\":\"1\"" },
        .{ .old = "\"created_sequence\":\"0\"", .new = "\"created_sequence\":\"1\"" },
        .{ .old = "\"base_head\":\"6\"", .new = "\"base_head\":\"4\"" },
    }) |change| {
        const raw = try std.mem.replaceOwned(u8, a, rows, change.old, change.new);
        defer a.free(raw);
        var reply = try response(a, raw);
        defer reply.deinit();
        if (branches.decode(a, &reply, store)) |value| {
            var unexpected = value;
            unexpected.deinit();
            return error.AcceptedImpossibleLineage;
        } else |_| {}
    }
}
test "branch response entry cap is checked before DTO allocation" {
    var reply = try response(a, rows);
    defer reply.deinit();
    const values = &reply.parsed.value.object.getPtr("result").?.object.getPtr("branches").?.array;
    while (values.items.len <= 1024) try values.append(values.items[0]);
    try std.testing.expectError(error.InvalidBranches, branches.decode(a, &reply, store));
}
test "unknown fork outcome and forged receipt leave durable original intent unchanged" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const path = try tmp.parent_dir.realPathFileAlloc(io, &tmp.sub_path, a);
    defer a.free(path);
    var command = try mutation.prepareFork(a, stamp, .{ .receipt_epoch = 1, .request_id = identity }, 3);
    defer command.deinit(a);
    try pending.save(a, io, path, &command);
    var unknown = try rural.client.decode(a, "{\"protocol\":\"rural.prototype/2\",\"request_id\":\"02020202020202020202020202020202\",\"ok\":false,\"error\":{\"code\":\"outcome_unknown\",\"rejection_proven\":true}}", "02020202020202020202020202020202");
    defer unknown.deinit();
    try std.testing.expect(!pending.definitiveRejection(&unknown));
    var wrong = try receiptReply(a, 4);
    defer wrong.deinit();
    try std.testing.expectError(error.BranchIdentityMismatch, mutation.receipt(&command, &wrong));
    var recovered = (try pending.load(a, io, path)).?;
    defer recovered.deinit(a);
    try std.testing.expectEqualStrings(command.body, recovered.body);
    try std.testing.expectEqual(command.request_id, recovered.request_id);
    try std.testing.expectEqual(@as(u64, 1), recovered.branch_id);
}
test "branch inventory authority cannot exceed coherently captured sequence" {
    var reply = try response(a, rows);
    defer reply.deinit();
    reply.parsed.value.object.getPtr("delivery_authority_epoch").?.* = .{ .string = "10" };
    reply.parsed.value.object.getPtr("view").?.object.getPtr("authority_epoch").?.* = .{ .string = "10" };
    if (branches.decode(a, &reply, store)) |value| {
        var unexpected = value;
        unexpected.deinit();
        return error.AcceptedImpossibleAuthority;
    } else |_| {}
}
