const std = @import("std");
const rural = @import("rural");
const ram = rural.ram;
const a = std.testing.allocator;
const receipt_epoch: u64 = 1;
const schema: rural.document_schema.Definition = .{ .id = "branch_note", .version = 1, .fields = &.{.{ .name = "n", .primitive = .integer, .required = true }} };

fn write(branch: u64, head: u64, body: []const u8, revision: ?u64) rural.documents.Write {
    return .{ .request_id = .{1} ** 16, .branch_id = branch, .expected_head = head, .expected_revision = revision, .collection = "notes", .id = "a", .schema = schema, .owner_id = "notebook", .scope_id = "local", .body_json = body };
}
fn seed(session: *ram.Session) !void {
    _ = try session.batch(.{1} ** 16, &.{.{ .mode = .create, .write = write(1, 0, "{\"n\":7}", null) }}, .{ .receipt_epoch = receipt_epoch });
}
fn expectNote(root: *const rural.state_engine.Snapshot, n: i64, revision: i64) !void {
    const bytes = root.get("document/notes/a") orelse return error.ExpectedNoteMissing;
    var parsed = try std.json.parseFromSlice(std.json.Value, a, bytes, .{});
    defer parsed.deinit();
    try std.testing.expectEqual(revision, parsed.value.object.get("revision").?.integer);
    try std.testing.expectEqual(n, parsed.value.object.get("body").?.object.get("n").?.integer);
}

test "recursive typed forks isolate edits and retain lineage after parent deletion and image transfer" {
    var source = try ram.Session.init(a, .{});
    defer source.deinit();
    try seed(&source);
    _ = try source.fork(receipt_epoch, .{2} ** 16, .{ .source_branch_id = 1, .target_branch_id = 3, .expected_source_head = 1 });
    _ = try source.batch(.{3} ** 16, &.{.{ .mode = .replace, .write = write(3, 2, "{\"n\":8}", 1) }}, .{ .receipt_epoch = receipt_epoch });
    _ = try source.fork(receipt_epoch, .{4} ** 16, .{ .source_branch_id = 3, .target_branch_id = 4, .expected_source_head = 3 });
    var pinned_parent = try source.snapshot(3);
    defer pinned_parent.deinit();
    _ = try source.batch(.{5} ** 16, &.{.{ .mode = .replace, .write = write(1, 1, "{\"n\":9}", 1) }}, .{ .receipt_epoch = receipt_epoch });
    _ = try source.batch(.{6} ** 16, &.{.{ .mode = .replace, .write = write(3, 3, "{\"n\":10}", 2) }}, .{ .receipt_epoch = receipt_epoch });
    _ = try source.drop(receipt_epoch, .{7} ** 16, .{ .branch_id = 3, .expected_head = 6 });
    try std.testing.expectError(error.BranchDeleted, source.snapshot(3));
    var main = try source.snapshot(1);
    defer main.deinit();
    var grandchild = try source.snapshot(4);
    defer grandchild.deinit();
    try expectNote(&main, 9, 2);
    try expectNote(&grandchild, 8, 2);
    try expectNote(&pinned_parent, 8, 2);
    var image = try source.exportImage(a);
    var restored = ram.Session.importImage(a, .{}, &image.image) catch |err| {
        image.deinit();
        return err;
    };
    defer restored.deinit();
    var saw_tombstone = false;
    for (image.image.branches) |branch| if (branch.id == 3) {
        saw_tombstone = true;
        try std.testing.expect(branch.deleted);
        try std.testing.expectEqual(@as(usize, 0), branch.records.len);
        try std.testing.expectEqual(@as(?u64, 1), branch.parent_id);
        try std.testing.expectEqual(@as(u64, 1), branch.base_head);
        try std.testing.expectEqual(@as(u64, 2), branch.created_sequence);
        try std.testing.expectEqual(@as(u64, 7), branch.head);
    };
    try std.testing.expect(saw_tombstone);
    image.deinit();
    source.close();
    try std.testing.expectError(error.BranchDeleted, restored.snapshot(3));
    const lineage = try restored.engine.branchInfo(4);
    try std.testing.expectEqual(@as(?u64, 3), lineage.parent_id);
    try std.testing.expectEqual(@as(u64, 3), lineage.base_head);
    try std.testing.expectEqual(@as(u64, 4), lineage.created_sequence);
    try std.testing.expectEqual(@as(u64, 4), lineage.head);
    var recovered = try restored.snapshot(4);
    defer recovered.deinit();
    restored.close();
    try expectNote(&recovered, 8, 2);
    try expectNote(&pinned_parent, 8, 2);
}

test "fork and drop receipts replay after transfer while changed identity stale heads and reused targets refuse" {
    var source = try ram.Session.init(a, .{});
    defer source.deinit();
    try seed(&source);
    const fork_command: rural.state_engine.Fork = .{ .source_branch_id = 1, .target_branch_id = 3, .expected_source_head = 1 };
    const drop_command: rural.state_engine.Drop = .{ .branch_id = 3, .expected_head = 2 };
    const forked = try source.fork(receipt_epoch, .{2} ** 16, fork_command);
    const dropped = try source.drop(receipt_epoch, .{3} ** 16, drop_command);
    var image = try source.exportImage(a);
    defer image.deinit();
    var restored = try ram.Session.importImage(a, .{}, &image.image);
    defer restored.deinit();
    source.close();
    const fork_retry = try restored.fork(receipt_epoch, .{2} ** 16, fork_command);
    const drop_retry = try restored.drop(receipt_epoch, .{3} ** 16, drop_command);
    try std.testing.expect(fork_retry.replayed and drop_retry.replayed);
    try std.testing.expectEqualDeep(forked.receipt, fork_retry.receipt);
    try std.testing.expectEqualDeep(dropped.receipt, drop_retry.receipt);
    try std.testing.expectError(error.FutureEpoch, restored.fork(receipt_epoch + 1, .{2} ** 16, fork_command));
    try std.testing.expectError(error.FutureEpoch, restored.drop(receipt_epoch + 1, .{3} ** 16, drop_command));
    try std.testing.expectError(error.IdempotencyConflict, restored.fork(receipt_epoch, .{2} ** 16, .{ .source_branch_id = 1, .target_branch_id = 3, .expected_source_head = 0 }));
    try std.testing.expectError(error.IdempotencyConflict, restored.drop(receipt_epoch, .{3} ** 16, .{ .branch_id = 3, .expected_head = 0 }));
    try std.testing.expectError(error.BranchExists, restored.fork(receipt_epoch, .{4} ** 16, fork_command));
    try std.testing.expectError(error.HeadConflict, restored.fork(receipt_epoch, .{5} ** 16, .{ .source_branch_id = 1, .target_branch_id = 4, .expected_source_head = 0 }));
    try std.testing.expectError(error.HeadConflict, restored.drop(receipt_epoch, .{6} ** 16, .{ .branch_id = 1, .expected_head = 0 }));
    try std.testing.expectError(error.BranchDeleted, restored.drop(receipt_epoch, .{7} ** 16, drop_command));
    try std.testing.expectEqual(@as(u64, 3), restored.engine.lastSequence());
    try std.testing.expectEqual(@as(usize, 3), restored.engine.receiptCount());
    try std.testing.expectEqual(@as(usize, 2), restored.engine.branchSlots());
    try std.testing.expectEqual(@as(u64, 1), try restored.head(1));
    try std.testing.expect((try restored.engine.receipt(receipt_epoch, .{4} ** 16)) == null);
    try std.testing.expect((try restored.engine.receipt(receipt_epoch, .{5} ** 16)) == null);
    try std.testing.expect((try restored.engine.receipt(receipt_epoch, .{6} ** 16)) == null);
    try std.testing.expect((try restored.engine.receipt(receipt_epoch, .{7} ** 16)) == null);
}

fn allocationConsumer(allocator: std.mem.Allocator) !void {
    const options: ram.Options = .{ .state_limits = .{ .max_branches = 2, .max_receipts = 3 } };
    var source = try ram.Session.init(allocator, options);
    defer source.deinit();
    try seed(&source);
    _ = source.fork(receipt_epoch, .{2} ** 16, .{ .source_branch_id = 1, .target_branch_id = 3, .expected_source_head = 1 }) catch |err| {
        try std.testing.expectEqual(@as(u64, 1), source.engine.lastSequence());
        try std.testing.expectEqual(@as(usize, 1), source.engine.branchSlots());
        try std.testing.expect((try source.engine.receipt(receipt_epoch, .{2} ** 16)) == null);
        return err;
    };
    var pinned = try source.snapshot(3);
    defer pinned.deinit();
    _ = source.drop(receipt_epoch, .{3} ** 16, .{ .branch_id = 3, .expected_head = 2 }) catch |err| {
        try std.testing.expectEqual(@as(u64, 2), source.engine.lastSequence());
        try std.testing.expectEqual(@as(u64, 2), try source.head(3));
        try std.testing.expect((try source.engine.receipt(receipt_epoch, .{3} ** 16)) == null);
        return err;
    };
    var image = try source.exportImage(allocator);
    defer image.deinit();
    var restored = try ram.Session.importImage(allocator, options, &image.image);
    defer restored.deinit();
    source.close();
    try std.testing.expectError(error.BranchDeleted, restored.snapshot(3));
    try std.testing.expect(pinned.get("document/notes/a") != null);
}
test "branch tombstones keep admission slots and allocation failures unwind fork drop export import" {
    var source = try ram.Session.init(a, .{ .state_limits = .{ .max_branches = 2 } });
    defer source.deinit();
    try seed(&source);
    _ = try source.fork(receipt_epoch, .{2} ** 16, .{ .source_branch_id = 1, .target_branch_id = 3, .expected_source_head = 1 });
    _ = try source.drop(receipt_epoch, .{3} ** 16, .{ .branch_id = 3, .expected_head = 2 });
    try std.testing.expectError(error.BranchLimit, source.fork(receipt_epoch, .{4} ** 16, .{ .source_branch_id = 1, .target_branch_id = 4, .expected_source_head = 1 }));
    try std.testing.expectEqual(@as(u64, 3), source.engine.lastSequence());
    try std.testing.expect((try source.engine.receipt(receipt_epoch, .{4} ** 16)) == null);
    var image = try source.exportImage(a);
    defer image.deinit();
    try std.testing.expectError(error.BranchLimit, ram.Session.importImage(a, .{ .state_limits = .{ .max_branches = 1 } }, &image.image));
    var restored = try ram.Session.importImage(a, .{ .state_limits = .{ .max_branches = 2 } }, &image.image);
    defer restored.deinit();
    try std.testing.expectError(error.BranchLimit, restored.fork(receipt_epoch, .{4} ** 16, .{ .source_branch_id = 1, .target_branch_id = 4, .expected_source_head = 1 }));
    try std.testing.expectEqual(@as(usize, 2), restored.engine.branchSlots());
    try std.testing.checkAllAllocationFailures(a, allocationConsumer, .{});
}
