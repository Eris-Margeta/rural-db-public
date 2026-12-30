const std = @import("std");
const r = @import("rural");
const merge = r.document_merge;
const state = r.state_engine;
fn commit(e: *state.Engine, id: u8, command: state.Command) !void {
    var p = try e.prepare(.{ .receipt_epoch = e.receipt_epochs.active, .context = e.currentContext(), .request_id = .{id} ** 16, .request_hash = state.Engine.hashCommand(command), .command = command });
    defer p.deinit();
    _ = try e.commit(&p);
}
fn put(e: *state.Engine, id: u8, branch: u64, key: []const u8, value: []const u8) !void {
    try commit(e, id, .{ .batch = .{ .branch_id = branch, .expected_head = try e.branchHead(branch), .mutations = &.{.{ .put = .{ .key = key, .value = value } }} } });
}
fn record(a: std.mem.Allocator, revision: u64, body: []const u8) ![]u8 {
    return r.document.encode(a, .{ .id = "a", .collection = "notes", .schema_id = "note", .schema_version = 1, .revision = revision, .owner_id = "owner", .scope_id = "notes" }, try r.document.parseBody(a, body));
}
fn exercise(a: std.mem.Allocator) !void {
    var arena = std.heap.ArenaAllocator.init(a);
    defer arena.deinit();
    const owned = arena.allocator();
    var e = try state.Engine.init(a, .{});
    defer e.deinit();
    const schema = try r.schema_catalog.encode(owned, .{ .id = "note", .version = 1, .fields = &.{.{ .name = "x", .primitive = .string }} });
    try commit(&e, 1, .{ .batch = .{ .branch_id = 1, .expected_head = 0, .mutations = &.{ .{ .create = .{ .key = try r.schema_catalog.key(owned, "notes"), .value = schema } }, .{ .create = .{ .key = "document/notes/a", .value = try record(owned, 1, "{\"x\":\"base\",\"nested\":{\"b\":1.234567890123456789,\"a\":1}}") } } } } });
    var base = try e.snapshot(1);
    defer base.deinit();
    try commit(&e, 2, .{ .fork = .{ .source_branch_id = 1, .target_branch_id = 3, .expected_source_head = 1 } });
    try put(&e, 3, 3, "document/notes/a", try record(owned, 2, "{\"nested\":{\"a\":1,\"b\":1.234567890123456789},\"x\":\"base\"}"));
    var identical = try e.snapshot(3);
    defer identical.deinit();
    const noop = try merge.compare(owned, .{1} ** 16, "notes", &base, &identical, &base, null);
    try std.testing.expectEqual(@as(usize, 0), noop.changes.len);
    try std.testing.expectError(error.NoChanges, merge.resolve(owned, &noop, .{1} ** 16, &.{}));
    try put(&e, 4, 3, "document/notes/a", try record(owned, 3, "{\"x\":\"source\"}"));
    try put(&e, 5, 1, "document/notes/a", try record(owned, 2, "{\"x\":\"target\"}"));
    var source = try e.snapshot(3);
    defer source.deinit();
    var target = try e.snapshot(1);
    defer target.deinit();
    const plan = try merge.compare(owned, .{1} ** 16, "notes", &base, &source, &target, null);
    try std.testing.expectEqual(@as(usize, 1), plan.changes.len);
    try std.testing.expectEqual(.conflict, plan.changes[0].kind);
    try std.testing.expectEqualStrings("1.234567890123456789", plan.changes[0].base_body.object.get("nested").?.object.get("b").?.number_string);
    try std.testing.expectError(error.UnresolvedConflict, merge.resolve(owned, &plan, .{9} ** 16, &.{}));
    try std.testing.expectError(error.InvalidResolution, merge.resolve(owned, &plan, .{9} ** 16, &.{.{ .id = "extra", .choice = .source }}));
    try std.testing.expectError(error.InvalidResolution, merge.resolve(owned, &plan, .{9} ** 16, &.{ .{ .id = "a", .choice = .source }, .{ .id = "a", .choice = .target } }));
    try std.testing.expectError(error.NoChanges, merge.resolve(owned, &plan, .{9} ** 16, &.{.{ .id = "a", .choice = .target }}));
    const items = try merge.resolve(owned, &plan, .{9} ** 16, &.{.{ .id = "a", .choice = .source }});
    try std.testing.expectEqual(@as(u64, 2), items[0].write.expected_revision.?);
    try std.testing.expectEqualStrings("{\"x\":\"source\"}", items[0].write.body_json);
}
test "document merge canonical equality conflict resolution and target revisions" {
    try exercise(std.testing.allocator);
}
test "document merge all allocation failures release roots and plans" {
    try std.testing.checkAllAllocationFailures(std.testing.allocator, exercise, .{});
}
test "document merge ancestry uses first fork past a deleted intermediary" {
    const infos = [_]state.BranchInfo{ .{ .id = 1, .parent_id = null, .base_head = 0, .created_sequence = 0, .head = 7, .deleted = false, .record_count = 0 }, .{ .id = 3, .parent_id = 1, .base_head = 2, .created_sequence = 3, .head = 6, .deleted = true, .record_count = 0 }, .{ .id = 4, .parent_id = 3, .base_head = 3, .created_sequence = 4, .head = 5, .deleted = false, .record_count = 0 } };
    try std.testing.expectEqual(@as(u64, 2), try merge.baseHead(&infos, 4, 1));
    try std.testing.expectError(error.UnsupportedMerge, merge.baseHead(&infos, 1, 4));
    try std.testing.expectError(error.UnsupportedMerge, merge.baseHead(&infos, 2, 1));
}
fn replaceValue(snapshot: *state.Snapshot, key: []const u8, value: []const u8) !void {
    const next = try snapshot.data.put(key, value);
    snapshot.data.deinit();
    snapshot.data = next;
}
fn cancel(_: ?*anyopaque) anyerror!void {
    return error.Canceled;
}
test "document merge rejects membership metadata schema unique and edge changes and bounded cancellation" {
    const a = std.testing.allocator;
    var arena = std.heap.ArenaAllocator.init(a);
    defer arena.deinit();
    const owned = arena.allocator();
    var e = try state.Engine.init(a, .{});
    defer e.deinit();
    const key = try r.schema_catalog.key(owned, "notes");
    const schema_bytes = try r.schema_catalog.encode(owned, .{ .id = "note", .version = 1, .fields = &.{.{ .name = "x", .primitive = .string }} });
    try commit(&e, 1, .{ .batch = .{ .branch_id = 1, .expected_head = 0, .mutations = &.{ .{ .create = .{ .key = key, .value = schema_bytes } }, .{ .create = .{ .key = "document/notes/a", .value = try record(owned, 1, "{\"x\":\"base\"}") } } } } });
    var base = try e.snapshot(1);
    defer base.deinit();
    try commit(&e, 2, .{ .fork = .{ .source_branch_id = 1, .target_branch_id = 3, .expected_source_head = 1 } });
    try put(&e, 3, 3, "document/notes/a", try record(owned, 2, "{\"x\":\"source\"}"));
    var source = try e.snapshot(3);
    defer source.deinit();
    try std.testing.expectError(error.Canceled, merge.compare(owned, .{1} ** 16, "notes", &base, &source, &base, .{ .checkpoint = cancel }));
    var changed = source.clone();
    defer changed.deinit();
    try replaceValue(&changed, "relation/edge", "unsupported");
    try std.testing.expectError(error.UnsupportedMerge, merge.compare(owned, .{1} ** 16, "notes", &base, &changed, &base, null));
    changed.deinit();
    changed = source.clone();
    const next = try changed.data.remove("document/notes/a");
    changed.data.deinit();
    changed.data = next;
    try std.testing.expectError(error.UnsupportedMerge, merge.compare(owned, .{1} ** 16, "notes", &base, &changed, &base, null));
    changed.deinit();
    changed = source.clone();
    var d = try r.document.decode(owned, changed.get("document/notes/a").?);
    try d.value.object.put(owned, "owner_id", .{ .string = "other" });
    try replaceValue(&changed, "document/notes/a", try std.json.Stringify.valueAlloc(owned, d.value, .{}));
    try std.testing.expectError(error.UnsupportedMerge, merge.compare(owned, .{1} ** 16, "notes", &base, &changed, &base, null));
    changed.deinit();
    changed = source.clone();
    const unique = try r.schema_catalog.encode(owned, .{ .id = "note", .version = 1, .fields = &.{.{ .name = "x", .primitive = .string, .unique = true }} });
    try replaceValue(&changed, key, unique);
    try std.testing.expectError(error.UnsupportedMerge, merge.compare(owned, .{1} ** 16, "notes", &base, &changed, &base, null));
    var unique_base = base.clone();
    defer unique_base.deinit();
    try replaceValue(&unique_base, key, unique);
    try std.testing.expectError(error.UnsupportedMerge, merge.compare(owned, .{1} ** 16, "notes", &unique_base, &changed, &unique_base, null));
    const oversized = try owned.alloc(u8, 8 * 1024 * 1024);
    @memset(oversized, 'x');
    try replaceValue(&changed, "other", oversized);
    try std.testing.expectError(error.MergeLimit, merge.compare(owned, .{1} ** 16, "notes", &base, &changed, &base, null));
}
