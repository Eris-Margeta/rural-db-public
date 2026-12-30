const std = @import("std");
const rural = @import("rural");
const state = rural.state_engine;
const graph = rural.graph_relations;

fn commit(engine: *state.Engine, id: u8, mutations: []const state.Mutation) !void {
    const command: state.Command = .{ .batch = .{ .branch_id = 1, .expected_head = try engine.branchHead(1), .mutations = mutations } };
    var prepared = try engine.prepare(.{ .receipt_epoch = engine.receipt_epochs.active, .context = engine.currentContext(), .request_id = .{id} ** 16, .request_hash = state.Engine.hashCommand(command), .command = command });
    defer prepared.deinit();
    _ = try engine.commit(&prepared);
}

test "PF04 malformed authoritative relation fails closed instead of disappearing" {
    var engine = try state.Engine.init(std.testing.allocator, .{});
    defer engine.deinit();
    try commit(&engine, 1, &.{.{ .put = .{ .key = "relation/bad", .value = "{}" } }});
    var snapshot = try engine.snapshot(1);
    defer snapshot.deinit();
    try std.testing.expectError(error.InvalidRelationRecord, graph.traverse(std.testing.allocator, &snapshot, "a", .{}));
    try std.testing.expectError(error.InvalidRelationRecord, graph.canDeleteEndpoint(&snapshot, "a"));
}

const TestEdge = struct { id: []const u8, from: []const u8, to: []const u8 };
const fixture_edges = [_]TestEdge{
    .{ .id = "e0", .from = "a", .to = "b" },
    .{ .id = "e1", .from = "a", .to = "c" },
    .{ .id = "e2", .from = "b", .to = "d" },
    .{ .id = "e3", .from = "c", .to = "d" },
    .{ .id = "e4", .from = "c", .to = "e" },
    .{ .id = "e5", .from = "d", .to = "a" },
    .{ .id = "e6", .from = "u", .to = "v" },
};
const unrelated_count = 12;
fn full(a: std.mem.Allocator, short: []const u8) ![]const u8 {
    return std.fmt.allocPrint(a, "document/notes/{s}", .{short});
}
fn populate(engine: *state.Engine) !void {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var mutations = std.array_list.Managed(state.Mutation).init(a);
    for ([_][]const u8{ "a", "b", "c", "d", "e", "u", "v" }) |short| {
        const k = try full(a, short);
        const bytes = try rural.document.encode(a, .{
            .id = short,
            .collection = "notes",
            .schema_id = "note",
            .schema_version = 1,
            .revision = 1,
            .owner_id = "owner",
            .scope_id = "notes",
        }, .{ .object = .{} });
        try mutations.append(.{ .put = .{ .key = k, .value = bytes } });
    }
    for (fixture_edges) |edge| {
        const k = try graph.key(a, edge.id);
        const bytes = try graph.encode(a, .{ .id = edge.id, .from = try full(a, edge.from), .to = try full(a, edge.to), .kind = "link" });
        try mutations.append(.{ .put = .{ .key = k, .value = bytes } });
    }
    for (0..unrelated_count) |index| {
        const id = try std.fmt.allocPrint(a, "z{d}", .{index});
        try mutations.append(.{ .put = .{
            .key = try graph.key(a, id),
            .value = try graph.encode(a, .{ .id = id, .from = "document/notes/u", .to = "document/notes/v", .kind = "link" }),
        } });
    }
    // A legacy stale index and missing index entries may not determine answers.
    try mutations.append(.{ .put = .{ .key = "relation-forward/document/notes/a/ghost", .value = "ghost" } });
    try commit(engine, 2, mutations.items);
}
fn inList(items: []const []const u8, id: []const u8) bool {
    for (items) |item| if (std.mem.eql(u8, item, id)) return true;
    return false;
}
/// Deliberately scans the authoritative fixture on every vertex, independent
/// of the production sorted adjacency and membership implementation.
fn reference(start: []const u8, max_hops: usize) !std.array_list.Managed([]const u8) {
    var output = std.array_list.Managed([]const u8).init(std.testing.allocator);
    errdefer output.deinit();
    var queue = std.array_list.Managed(struct { id: []const u8, depth: usize }).init(std.testing.allocator);
    defer queue.deinit();
    try queue.append(.{ .id = start, .depth = 0 });
    var i: usize = 0;
    while (i < queue.items.len) : (i += 1) {
        const item = queue.items[i];
        if (inList(output.items, item.id)) continue;
        try output.append(item.id);
        if (item.depth == max_hops) continue;
        for (fixture_edges) |edge| {
            if (std.mem.eql(u8, edge.from, item.id) and !inList(output.items, edge.to)) {
                try queue.append(.{ .id = edge.to, .depth = item.depth + 1 });
            }
        }
    }
    return output;
}
fn freeNodes(a: std.mem.Allocator, nodes: *std.array_list.Managed([]u8)) void {
    for (nodes.items) |node| a.free(node);
    nodes.deinit();
}
test "PF04 verified adjacency matches authoritative BFS and stays pinned to its root" {
    var engine = try state.Engine.init(std.testing.allocator, .{});
    defer engine.deinit();
    try populate(&engine);
    var view = view: {
        var old = try engine.snapshot(1);
        defer old.deinit();
        break :view try graph.VerifiedView.init(std.testing.allocator, &old);
    };
    defer view.deinit();
    try std.testing.expectEqual(@as(usize, fixture_edges.len + unrelated_count), view.audit_records);
    for ([_]usize{ 0, 1, 4 }) |hops| {
        var expected = try reference("a", hops);
        defer expected.deinit();
        var expanded: usize = 999;
        var actual = try view.traverse(std.testing.allocator, "document/notes/a", .{ .max_hops = hops }, &expanded);
        defer freeNodes(std.testing.allocator, &actual);
        try std.testing.expectEqual(expected.items.len, actual.items.len);
        for (expected.items, actual.items) |want, got| {
            const wanted = try full(std.testing.allocator, want);
            defer std.testing.allocator.free(wanted);
            try std.testing.expectEqualStrings(wanted, got);
        }
        if (hops == 4) try std.testing.expectEqual(@as(usize, 6), expanded);
    }
    var old_result = try view.traverse(std.testing.allocator, "document/notes/a", .{}, null);
    defer freeNodes(std.testing.allocator, &old_result);
    const traversal_order = [_][]const u8{ "document/notes/a", "document/notes/b", "document/notes/c", "document/notes/d", "document/notes/e" };
    try std.testing.expectEqual(traversal_order.len, old_result.items.len);
    for (traversal_order, old_result.items) |want, got| try std.testing.expectEqualStrings(want, got);
    const new_edge = try graph.encode(std.testing.allocator, .{ .id = "e7", .from = "document/notes/u", .to = "document/notes/a", .kind = "link" });
    defer std.testing.allocator.free(new_edge);
    try commit(&engine, 3, &.{.{ .put = .{ .key = "relation/e7", .value = new_edge } }});
    var current = try engine.snapshot(1);
    defer current.deinit();
    var newer = try graph.VerifiedView.init(std.testing.allocator, &current);
    defer newer.deinit();
    try std.testing.expectEqual(@as(usize, fixture_edges.len + unrelated_count + 1), newer.audit_records);
    var reached = try newer.traverse(std.testing.allocator, "document/notes/u", .{}, null);
    defer freeNodes(std.testing.allocator, &reached);
    try std.testing.expectEqual(@as(usize, 7), reached.items.len);
    var prior = try view.traverse(std.testing.allocator, "document/notes/u", .{}, null);
    defer freeNodes(std.testing.allocator, &prior);
    try std.testing.expectEqual(@as(usize, 2), prior.items.len);
}
test "PF04 boundaries and incident lookup do not trust missing legacy adjacency" {
    var engine = try state.Engine.init(std.testing.allocator, .{});
    defer engine.deinit();
    try populate(&engine);
    var snapshot = try engine.snapshot(1);
    defer snapshot.deinit();
    try std.testing.expectError(error.IncidentEdges, graph.canDeleteEndpoint(&snapshot, "document/notes/d"));
    var plan = try graph.deleteWithEdgesPlan(std.testing.allocator, &snapshot, "document/notes/d");
    defer plan.deinit();
    try std.testing.expectEqual(@as(usize, 10), plan.mutations.len);
    try std.testing.expectError(error.LimitExceeded, graph.traverse(std.testing.allocator, &snapshot, "document/notes/a", .{ .max_nodes = 4 }));
    try std.testing.expectError(error.LimitExceeded, graph.traverse(std.testing.allocator, &snapshot, "document/notes/a", .{ .max_edges = 5 }));
}
test "PF04 versioned tuple separates legacy slash collisions and binary IDs" {
    const a = std.testing.allocator;
    try std.testing.expectError(error.InvalidRelation, graph.forwardKey(a, "a/b", "c"));
    try std.testing.expectError(error.InvalidRelation, graph.forwardKey(a, "a", "b/c"));
    try std.testing.expectError(error.InvalidRelation, graph.decodeForwardKey("relation-forward/a/b/c"));
    const new_a = try graph.forwardKeyV2(a, "a/b", "c");
    defer a.free(new_a);
    const new_b = try graph.forwardKeyV2(a, "a", "b/c");
    defer a.free(new_b);
    try std.testing.expect(!std.mem.eql(u8, new_a, new_b));
    const decoded_a = try graph.decodeForwardKeyV2(new_a);
    try std.testing.expectEqualStrings("a/b", decoded_a.endpoint_id);
    try std.testing.expectEqualStrings("c", decoded_a.edge_id);
    const decoded_b = try graph.decodeForwardKeyV2(new_b);
    try std.testing.expectEqualStrings("a", decoded_b.endpoint_id);
    try std.testing.expectEqualStrings("b/c", decoded_b.edge_id);
    const binary = try graph.reverseKeyV2(a, "a\x00/b", "c\xff");
    defer a.free(binary);
    try std.testing.expect(!std.mem.eql(u8, binary, new_a));
    const decoded_binary = try graph.decodeReverseKeyV2(binary);
    try std.testing.expectEqualSlices(u8, "a\x00/b", decoded_binary.endpoint_id);
    try std.testing.expectEqualSlices(u8, "c\xff", decoded_binary.edge_id);
    try std.testing.expectError(error.InvalidRelation, graph.decodeForwardKeyV2(binary));
    try std.testing.expectError(error.InvalidRelation, graph.decodeForwardKeyV2(new_a[0 .. new_a.len - 1]));
}
fn allocationProbe(a: std.mem.Allocator, snapshot: *const state.Snapshot) !void {
    var view = try graph.VerifiedView.init(a, snapshot);
    defer view.deinit();
    var nodes = try view.traverse(a, "document/notes/a", .{}, null);
    defer freeNodes(a, &nodes);
    try std.testing.expectEqual(@as(usize, 5), nodes.items.len);
}
test "PF04 view and BFS release every allocation on failure" {
    var engine = try state.Engine.init(std.testing.allocator, .{});
    defer engine.deinit();
    try populate(&engine);
    var snapshot = try engine.snapshot(1);
    defer snapshot.deinit();
    try std.testing.checkAllAllocationFailures(std.testing.allocator, allocationProbe, .{&snapshot});
}
