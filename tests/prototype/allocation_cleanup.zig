const std = @import("std");
const rural = @import("rural");
const record = "{\"id\":\"a\",\"collection\":\"tasks\",\"schema_id\":\"task\",\"schema_version\":1,\"revision\":4,\"owner_id\":\"owner\",\"scope_id\":\"island\",\"body\":{\"title\":\"hello\"},\"deleted\":false}";
const second_record = "{\"id\":\"b\",\"collection\":\"tasks\",\"schema_id\":\"task\",\"schema_version\":1,\"revision\":5,\"owner_id\":\"owner\",\"scope_id\":\"island\",\"body\":{\"title\":\"world\"},\"deleted\":false}";
const packet: rural.product_contracts.ViewPacket = .{ .stamp = .{ .store_id = .{1} ** 16, .branch_id = 3, .snapshot = 9, .schema_version = 1, .metric_version = 1, .authority_epoch = 2, .coverage_position = 8 }, .generation = 4, .selected_id = "a", .records = &.{ record, second_record }, .diagnostics = &.{"ready"} };
fn visual(allocator: std.mem.Allocator) !void {
    var owned = try rural.visual_io_worker.OwnedPacket.clone(allocator, packet);
    defer owned.deinit(allocator);
    try std.testing.expectEqualStrings("ready", owned.diagnostics[0]);
    var floor = try rural.visual_render2d.build(allocator, packet, 1200, 800);
    defer floor.deinit(allocator);
    try std.testing.expectEqual(@as(usize, 2), floor.cards.len);
    var lens = try rural.visual_lens3d.build(allocator, packet);
    defer lens.deinit(allocator);
    try std.testing.expectEqual(@as(usize, 2), lens.nodes.len);
    try std.testing.expectEqualStrings("a", lens.nodes[0].id);
    var inspected = try rural.visual_inspector.inspect(allocator, record);
    defer inspected.deinit(allocator);
    try std.testing.expectEqualStrings("\"hello\"", inspected.values[0].rendered);
}
fn outbox(allocator: std.mem.Allocator) !void {
    var box = rural.outbox.Outbox.init(allocator);
    defer box.deinit();
    try box.enqueue("0123456789abcdef0123456789abcdef", "payload");
    try std.testing.expectEqualStrings("payload", box.first().?.payload);
}
fn merge(allocator: std.mem.Allocator) !void {
    const m = rural.branch_merge;
    const base: m.Snapshot = .{ .branch_id = 1, .head = 1, .records = &.{} };
    const source: m.Snapshot = .{ .branch_id = 3, .head = 2, .records = &.{.{ .id = "a", .value = "value" }} };
    const target: m.Snapshot = .{ .branch_id = 4, .head = 1, .records = &.{} };
    var diff = try m.diff(allocator, .{}, base, source, target);
    defer diff.deinit();
    try std.testing.expect(diff.changes[0] == .create);
    var result = try m.resolve(allocator, .{}, &diff, 2, 1, &.{});
    defer result.deinit();
    try std.testing.expectEqualStrings("value", result.records[0].value);
}
test "allocation cleanup visual construction" {
    try std.testing.checkAllAllocationFailures(std.testing.allocator, visual, .{});
}
test "allocation cleanup outbox enqueue" {
    try std.testing.checkAllAllocationFailures(std.testing.allocator, outbox, .{});
}
test "allocation cleanup merge ownership" {
    try std.testing.checkAllAllocationFailures(std.testing.allocator, merge, .{});
}
const entries: []const rural.branch_catalog.Entry = &.{.{ .id = 3, .parent_id = 1, .base_head = 1, .name = "branch", .depth = 1 }};
fn branches(allocator: std.mem.Allocator) !void {
    var model = try rural.visual_branches.build(allocator, entries, 3, &.{.{ .conflict = .{ .id = @constCast("a") } }});
    defer model.deinit();
    try std.testing.expectEqualStrings("branch", model.nodes[0].name);
}
test "allocation cleanup branch model" {
    try std.testing.checkAllAllocationFailures(std.testing.allocator, branches, .{});
}
test "allocation cleanup unknown selected branch" {
    try std.testing.expectError(error.UnknownBranch, rural.visual_branches.build(std.testing.allocator, entries, 99, &.{}));
}
fn snapshotFixture() !rural.state_engine.Engine {
    var engine = try rural.state_engine.Engine.init(std.testing.allocator, .{});
    errdefer engine.deinit();
    const command: rural.state_engine.Command = .{ .batch = .{ .branch_id = 1, .expected_head = 0, .mutations = &.{
        .{ .put = .{ .key = "document/tasks/a", .value = record } },
        .{ .put = .{ .key = "document/tasks/invalid", .value = "malformed" } },
        .{ .put = .{ .key = "relation/invalid", .value = "malformed" } },
        .{ .put = .{ .key = "relation/edge", .value = "{\"from\":\"document/tasks/a\",\"to\":\"document/tasks/b\"}" } },
    } } };
    var prepared = try engine.prepare(.{ .context = engine.currentContext(), .receipt_epoch = engine.receipt_epochs.active, .request_id = .{2} ** 16, .request_hash = rural.state_engine.Engine.hashCommand(command), .command = command });
    defer prepared.deinit();
    _ = try engine.commit(&prepared);
    return engine;
}
fn query(allocator: std.mem.Allocator) !void {
    var engine = try snapshotFixture();
    defer engine.deinit();
    var snapshot = try engine.snapshot(1);
    defer snapshot.deinit();
    var rows = try rural.query_execute.run(allocator, &snapshot, .{ .branch_id = 1, .collection = "tasks", .limit = 1 }, .{});
    defer rural.query_execute.deinitResults(allocator, &rows);
    try std.testing.expectEqual(@as(usize, 1), rows.items.len);
}
fn cursor(allocator: std.mem.Allocator) !void {
    var engine = try snapshotFixture();
    defer engine.deinit();
    var store = rural.query_cursor.Store.init(allocator, 1);
    defer store.deinit();
    var snapshot = try engine.snapshot(1);
    const token = store.retain(snapshot, .{0} ** 32, "reader", "scope", 1, 100) catch |err| {
        snapshot.deinit();
        return err;
    };
    var taken = try store.take(token, .{0} ** 32, "reader", "scope", 1, 1);
    defer taken.deinit();
    try std.testing.expectEqualStrings(record, taken.get("document/tasks/a").?);
}
fn graph(allocator: std.mem.Allocator) !void {
    var engine = try snapshotFixture();
    defer engine.deinit();
    // Exercise successful ownership paths on a complete graph. Corrupt input
    // remains in the shared query/cursor fixture and is asserted separately.
    const command: rural.state_engine.Command = .{ .batch = .{ .branch_id = 1, .expected_head = 1, .mutations = &.{
        .{ .delete = "relation/invalid" },
        .{ .put = .{ .key = "document/tasks/b", .value = second_record } },
        .{ .put = .{ .key = "relation/edge", .value = "{\"id\":\"edge\",\"from\":\"document/tasks/a\",\"to\":\"document/tasks/b\",\"kind\":\"depends\",\"properties\":{}}" } },
    } } };
    var prepared = try engine.prepare(.{ .context = engine.currentContext(), .receipt_epoch = engine.receipt_epochs.active, .request_id = .{3} ** 16, .request_hash = rural.state_engine.Engine.hashCommand(command), .command = command });
    defer prepared.deinit();
    _ = try engine.commit(&prepared);
    var snapshot = try engine.snapshot(1);
    defer snapshot.deinit();
    var lowered = try rural.graph_relations.deleteWithEdgesPlan(allocator, &snapshot, "document/tasks/a");
    defer lowered.deinit();
    try std.testing.expectEqual(@as(usize, 4), lowered.mutations.len);
    var nodes = try rural.graph_relations.traverse(allocator, &snapshot, "document/tasks/a", .{});
    defer {
        for (nodes.items) |id| allocator.free(id);
        nodes.deinit();
    }
    try std.testing.expectEqual(@as(usize, 2), nodes.items.len);
}
test "allocation cleanup query rows" {
    try std.testing.checkAllAllocationFailures(std.testing.allocator, query, .{});
}
test "allocation cleanup cursor ownership" {
    try std.testing.checkAllAllocationFailures(std.testing.allocator, cursor, .{});
}
test "allocation cleanup graph plans and traversal" {
    try std.testing.checkAllAllocationFailures(std.testing.allocator, graph, .{});
}
test "corrupt graph fixture is refused before traversal or endpoint deletion" {
    var engine = try snapshotFixture();
    defer engine.deinit();
    var snapshot = try engine.snapshot(1);
    defer snapshot.deinit();
    try std.testing.expectError(error.InvalidRelationRecord, rural.graph_relations.traverse(std.testing.allocator, &snapshot, "document/tasks/a", .{}));
    try std.testing.expectError(error.InvalidRelationRecord, rural.graph_relations.deleteWithEdgesPlan(std.testing.allocator, &snapshot, "document/tasks/a"));
}
fn graphEncoding(allocator: std.mem.Allocator) !void {
    const encoded = try rural.graph_relations.encode(allocator, .{ .id = "edge", .from = "a", .to = "b", .kind = "depends", .properties_json = "{\"weight\":2}" });
    defer allocator.free(encoded);
    var parsed = try std.json.parseFromSlice(std.json.Value, std.testing.allocator, encoded, .{});
    defer parsed.deinit();
    try std.testing.expectEqual(@as(i64, 2), parsed.value.object.get("properties").?.object.get("weight").?.integer);
}
test "allocation cleanup graph encoding temporary values" {
    try std.testing.checkAllAllocationFailures(std.testing.allocator, graphEncoding, .{});
}

test "cursor last token is issued once then exhausts" {
    var engine = try snapshotFixture();
    defer engine.deinit();
    var store = rural.query_cursor.Store.init(std.testing.allocator, 2);
    defer store.deinit();
    store.next_token = std.math.maxInt(u64);
    const token = try store.retain(try engine.snapshot(1), .{0} ** 32, "reader", null, 1, 100);
    try std.testing.expectEqual(std.math.maxInt(u64), token);
    var rejected = try engine.snapshot(1);
    defer rejected.deinit();
    try std.testing.expectError(error.CursorLimit, store.retain(rejected, .{0} ** 32, "reader", null, 1, 100));
}

fn cursorFailedInsert(allocator: std.mem.Allocator) !void {
    var engine = try snapshotFixture();
    defer engine.deinit();
    var store = rural.query_cursor.Store.init(allocator, 1);
    defer store.deinit();
    var snapshot = try engine.snapshot(1);
    _ = store.retain(snapshot, .{0} ** 32, "reader", "scope", 1, 100) catch |err| {
        snapshot.deinit();
        try std.testing.expectEqual(@as(u64, 1), store.next_token);
        return err;
    };
    try std.testing.expectEqual(@as(u64, 2), store.next_token);
}
test "cursor allocation failure does not consume token" {
    try std.testing.checkAllAllocationFailures(std.testing.allocator, cursorFailedInsert, .{});
}

test "cursor expired take releases capacity and keeps live sibling" {
    var engine = try snapshotFixture();
    defer engine.deinit();
    var store = rural.query_cursor.Store.init(std.testing.allocator, 2);
    defer store.deinit();
    const expired = try store.retain(try engine.snapshot(1), .{0} ** 32, "reader", null, 1, 10);
    const live = try store.retain(try engine.snapshot(1), .{0} ** 32, "reader", null, 1, 20);
    try std.testing.expectError(error.StaleCursor, store.take(expired, .{0} ** 32, "reader", null, 1, 11));
    try std.testing.expectEqual(@as(usize, 1), store.entries.items.len);
    _ = try store.retain(try engine.snapshot(1), .{0} ** 32, "reader", null, 1, 30);
    var taken = try store.take(live, .{0} ** 32, "reader", null, 1, 20);
    defer taken.deinit();
    try std.testing.expectEqualStrings(record, taken.get("document/tasks/a").?);
}

test "cursor denied live take preserves legitimate use" {
    var engine = try snapshotFixture();
    defer engine.deinit();
    var store = rural.query_cursor.Store.init(std.testing.allocator, 1);
    defer store.deinit();
    const token = try store.retain(try engine.snapshot(1), .{0} ** 32, "reader", "scope", 1, 20);
    try std.testing.expectError(error.StaleCursor, store.take(token, .{1} ** 32, "reader", "scope", 1, 10));
    try std.testing.expectError(error.StaleCursor, store.take(token, .{0} ** 32, "reader", "scope", 2, 10));
    try std.testing.expectError(error.StaleCursor, store.take(token, .{0} ** 32, "other", "scope", 1, 10));
    var taken = try store.take(token, .{0} ** 32, "reader", "scope", 1, 20);
    defer taken.deinit();
}

test "cursor explicit expiry reports reclaimed roots and exact boundary" {
    var engine = try snapshotFixture();
    defer engine.deinit();
    var store = rural.query_cursor.Store.init(std.testing.allocator, 2);
    defer store.deinit();
    _ = try store.retain(try engine.snapshot(1), .{0} ** 32, "reader", null, 1, 10);
    _ = try store.retain(try engine.snapshot(1), .{0} ** 32, "reader", null, 1, 20);
    try std.testing.expectEqual(@as(usize, 0), store.expire(10));
    try std.testing.expectEqual(@as(usize, 1), store.expire(11));
    try std.testing.expectEqual(@as(usize, 0), store.expire(20));
    try std.testing.expectEqual(@as(usize, 1), store.expire(21));
    try std.testing.expectEqual(@as(usize, 0), store.expire(22));
}

fn frozenCommit(engine: *rural.state_engine.Engine, n: u8, head: u64) !u64 {
    const state = rural.state_engine;
    var key: [48]u8 = undefined;
    const command: state.Command = .{ .batch = .{ .branch_id = 1, .expected_head = head, .mutations = &.{
        .{ .put = .{ .key = "record", .value = &.{n} } },
        .{ .create = .{ .key = try std.fmt.bufPrint(&key, "__rural/intake-request/{d}", .{n}), .value = "result" } },
    } } };
    var prepared = try engine.prepare(.{ .context = engine.currentContext(), .receipt_epoch = engine.receipt_epochs.active, .request_id = .{n} ** 16, .request_hash = state.Engine.hashCommand(command), .command = command });
    defer prepared.deinit();
    return (try engine.commit(&prepared)).sequence;
}

fn frozenCheckpoint(allocator: std.mem.Allocator, later: u8) !void {
    const state = rural.state_engine;
    const max = rural.checkpoint_image.default_max_bytes;
    var engine = try state.Engine.init(allocator, .{ .max_receipts = 256 });
    defer engine.deinit();
    var head = try frozenCommit(&engine, 0, 0);
    head = try frozenCommit(&engine, 1, head);
    var frozen = try engine.freeze(allocator);
    defer frozen.deinit();
    for (2..@as(usize, later) + 2) |n| head = try frozenCommit(&engine, @intCast(n), head);
    var image = try frozen.exportCheckpoint(allocator, max);
    defer image.deinit();
    try std.testing.expectEqual(@as(u64, 2), image.image.sequence);
    try std.testing.expectEqual(@as(usize, 3), image.image.branches[0].records.len);
    var restored = try state.Engine.importCheckpoint(allocator, .{ .max_receipts = 256 }, &image.image, max);
    defer restored.deinit();
    var live = try engine.exportCheckpoint(allocator, max);
    defer live.deinit();
    try std.testing.expectEqual(@as(u64, later) + 2, live.image.sequence);
}

test "allocation cleanup frozen checkpoint view held across commits" {
    try std.testing.checkAllAllocationFailures(std.testing.allocator, frozenCheckpoint, .{@as(u8, 8)});
    // More commits than the 128-slot delta a second writer would allow; once,
    // because every-index injection over 138 commits is quadratic.
    try frozenCheckpoint(std.testing.allocator, 138);
}
