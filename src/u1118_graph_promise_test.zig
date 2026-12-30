const std = @import("std");
const rural = @import("rural");

const testing = std.testing;
const allocator = testing.allocator;
const graph = rural.graph_relations;
const state = rural.state_engine;
const Database = rural.database.Database;
const App = rural.service_application.Application;
const Local = rural.service_wiring.LocalDocumentService;
const branch = state.main_branch;
const state_limits: state.Limits = .{ .max_branches = 2, .max_receipts = rural.store_limits.min_max_receipts };
const database_options: rural.database.Options = .{
    .journal = .{ .max_payload = 256 * 1024, .max_log_bytes = 4 * 1024 * 1024 },
    .state = state_limits,
};
const a = "document/nodes/a";
const b = "document/nodes/b";
const c = "document/nodes/c";
const d = "document/nodes/d";
const e = "document/nodes/e";
const f = "document/nodes/f";

fn namespace(status: rural.database.Status) rural.documents.Namespace {
    return .{ .incarnation = status.store_id, .receipt_epoch = status.receipt_epoch };
}

fn nodeWrite(db: *Database, request_id: u8, id: []const u8) !rural.documents.Write {
    const status = try db.status();
    return .{
        .request_id = @splat(request_id),
        .branch_id = branch,
        .expected_head = (try db.branchInfo(branch, status.context)).head,
        .collection = "nodes",
        .id = id,
        .schema = .{ .id = "node", .version = 1, .fields = &.{} },
        .owner_id = "owner",
        .scope_id = "nodes",
        .body_json = "{}",
    };
}

fn createEdge(local: *Local, request_id: u8, edge: graph.Edge) !void {
    const status = try local.database.status();
    const head = (try local.database.branchInfo(branch, status.context)).head;
    _ = try local.createRelation(namespace(status), @splat(request_id), branch, head, edge);
}

fn snapshot(db: *Database) !state.Snapshot {
    return db.snapshot(branch, (try db.status()).context);
}

fn dispatch(app: *App, request_id: u8, operation: []const u8, args: []const u8, query: bool) !std.json.Parsed(std.json.Value) {
    const status = try app.database.status();
    const expected = if (query) "" else try std.fmt.allocPrint(allocator, ",\"expected_head\":\"{d}\"", .{
        (try app.database.branchInfo(branch, status.context)).head,
    });
    defer if (!query) allocator.free(expected);
    const body = try std.fmt.allocPrint(allocator,
        \\{{"protocol":"rural.prototype/2","store_id":"{s}","session_id":"{s}","receipt_epoch":"{d}","request_id":"{s}","branch_id":"{d}"{s},"operation":"{s}","arguments":{s}}}
    , .{
        std.fmt.bytesToHex(status.store_id, .lower),
        std.fmt.bytesToHex(app.session_id, .lower),
        status.receipt_epoch,
        std.fmt.bytesToHex([_]u8{request_id} ** 16, .lower),
        branch,
        expected,
        operation,
        args,
    });
    defer allocator.free(body);
    var arena = std.heap.ArenaAllocator.init(allocator);
    defer arena.deinit();
    const response = try App.dispatch(app, .{
        .allocator = arena.allocator(),
        .io = testing.io,
        .body = body,
        .deadline = std.Io.Clock.Timestamp.now(testing.io, .awake).addDuration(.{ .clock = .awake, .raw = .fromSeconds(10) }),
        .route = if (query) .query else .command,
        .principal_id = "owner",
        .can_write = true,
    });
    return std.json.parseFromSlice(std.json.Value, allocator, response.body, .{ .allocate = .alloc_always });
}

test "graph commands enforce endpoint integrity and preserve directed type and properties" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var db = try Database.open(allocator, testing.io, tmp.dir, "graph", database_options);
    defer db.close();
    try rural.service_profile.bootstrap(&db);
    var local = Local.init(allocator, &db);
    var app: App = .{ .database = &db, .session_id = @splat(42) };
    const ns = namespace(try db.status());
    _ = try local.create(ns, try nodeWrite(&db, 1, "a"));

    const edge: graph.Edge = .{
        .id = "ab/1",
        .from = a,
        .to = b,
        .kind = "depends-on",
        .properties_json = "{\"weight\":7,\"meta\":{\"active\":true,\"tags\":[\"build\",null]}}",
    };
    var before = (try db.status()).sequence;
    try testing.expectError(error.EndpointMissing, createEdge(&local, 2, edge));
    try testing.expectEqual(before, (try db.status()).sequence);
    _ = try local.create(ns, try nodeWrite(&db, 3, "b"));
    try createEdge(&local, 4, edge);
    before = (try db.status()).sequence;
    try testing.expectError(error.RelationExists, createEdge(&local, 5, .{
        .id = edge.id,
        .from = b,
        .to = a,
        .kind = "replacement",
    }));
    try testing.expectError(error.IncidentEdges, local.delete(ns, try nodeWrite(&db, 6, "a")));
    try testing.expectError(error.IncidentEdges, local.delete(ns, try nodeWrite(&db, 7, "b")));
    try testing.expectEqual(before, (try db.status()).sequence);

    const record_key = "relation/ab/1";
    const forward_key = "relation-forward/document/nodes/a/ab/1";
    const reverse_key = "relation-reverse/document/nodes/b/ab/1";
    {
        var view = try snapshot(&db);
        defer view.deinit();
        const WireEdge = struct {
            id: []const u8,
            from: []const u8,
            to: []const u8,
            kind: []const u8,
            properties: struct {
                weight: u32,
                meta: struct { active: bool, tags: []const ?[]const u8 },
            },
        };
        const stored = try std.json.parseFromSlice(WireEdge, allocator, view.get(record_key).?, .{});
        defer stored.deinit();
        try testing.expectEqualStrings(edge.id, stored.value.id);
        try testing.expectEqualStrings(a, stored.value.from);
        try testing.expectEqualStrings(b, stored.value.to);
        try testing.expectEqualStrings(edge.kind, stored.value.kind);
        try testing.expectEqual(7, stored.value.properties.weight);
        try testing.expect(stored.value.properties.meta.active);
        const tags = stored.value.properties.meta.tags;
        try testing.expectEqual(2, tags.len);
        try testing.expectEqualStrings("build", tags[0].?);
        try testing.expectEqual(null, tags[1]);
        try testing.expectEqualStrings(edge.id, view.get(forward_key).?);
        try testing.expectEqualStrings(edge.id, view.get(reverse_key).?);
    }

    const removed = try dispatch(&app, 8, "delete_relation", "{\"id\":\"ab/1\"}", false);
    defer removed.deinit();
    try testing.expect(removed.value.object.get("ok").?.bool);
    _ = try local.delete(ns, try nodeWrite(&db, 9, "b"));
    before = (try db.status()).sequence;
    try testing.expectError(error.EndpointDeleted, createEdge(&local, 10, edge));
    try testing.expectEqual(before, (try db.status()).sequence);
    var view = try snapshot(&db);
    defer view.deinit();
    for ([_][]const u8{ record_key, forward_key, reverse_key }) |key| {
        try testing.expectEqual(null, view.get(key));
    }
    try testing.expect(view.get(b) != null); // The command retains a tombstone.
}

const Codec = struct {
    encode: *const fn (std.mem.Allocator, []const u8, []const u8) anyerror![]u8,
    decode: *const fn ([]const u8) anyerror!graph.KeyParts,
    opposite: *const fn ([]const u8) anyerror!graph.KeyParts,
};

fn expectKey(codec: Codec, endpoint: []const u8, id: []const u8) ![]u8 {
    const key = try codec.encode(allocator, endpoint, id);
    errdefer allocator.free(key);
    const parts = try codec.decode(key);
    try testing.expectEqualStrings(endpoint, parts.endpoint_id);
    try testing.expectEqualStrings(id, parts.edge_id);
    try testing.expectError(error.InvalidRelation, codec.opposite(key));
    return key;
}

test "forward and reverse v1 and v2 keys preserve bytes and refuse aliasing" {
    const codecs = [_]Codec{
        .{ .encode = graph.forwardKey, .decode = graph.decodeForwardKey, .opposite = graph.decodeReverseKey },
        .{ .encode = graph.reverseKey, .decode = graph.decodeReverseKey, .opposite = graph.decodeForwardKey },
        .{ .encode = graph.forwardKeyV2, .decode = graph.decodeForwardKeyV2, .opposite = graph.decodeReverseKeyV2 },
        .{ .encode = graph.reverseKeyV2, .decode = graph.decodeReverseKeyV2, .opposite = graph.decodeForwardKeyV2 },
    };
    const oversized = "x" ** (64 * 1024);
    for (codecs, 0..) |codec, index| {
        const ordinary = try expectKey(codec, a, "edge");
        defer allocator.free(ordinary);
        const hostile = try expectKey(codec, "document/nodes/a\x00", "/edge\x00/");
        defer allocator.free(hostile);
        const short = try expectKey(codec, "document", "edge");
        defer allocator.free(short);
        const boundary = try expectKey(codec, "x" ** 160, "y" ** 160);
        defer allocator.free(boundary);
        try testing.expect(!std.mem.eql(u8, ordinary, hostile));
        for ([_][]const u8{ "", "x" ** 161, oversized }) |id| {
            try testing.expectError(error.InvalidRelation, codec.encode(allocator, id, "edge"));
            try testing.expectError(error.InvalidRelation, codec.encode(allocator, a, id));
        }
        // These tuples previously made the same v1 key as the ordinary tuple.
        if (index < 2) {
            try testing.expectError(error.InvalidRelation, codec.encode(allocator, "document", "nodes/a/edge"));
            try testing.expectError(error.InvalidRelation, codec.encode(allocator, "document/nodes", "a/edge"));
            try testing.expectError(error.InvalidRelation, codec.encode(allocator, "a/b", "edge"));
        } else {
            const different = try expectKey(codec, "document", "nodes/a/edge");
            defer allocator.free(different);
            try testing.expect(!std.mem.eql(u8, ordinary, different));
            try testing.expectError(error.InvalidRelation, codec.decode(hostile[0 .. hostile.len - 1]));
        }
    }
}

fn expectTraversal(result: anyerror!std.array_list.Managed([]u8), expected: []const []const u8) !void {
    var nodes = try result;
    defer {
        for (nodes.items) |node| allocator.free(node);
        nodes.deinit();
    }
    try testing.expectEqual(expected.len, nodes.items.len);
    for (expected, nodes.items) |want, got| try testing.expectEqualStrings(want, got);
}

test "bounded traversal counts self-loops and cycles once per expansion and retains its old view" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var db = try Database.open(allocator, testing.io, tmp.dir, "graph", database_options);
    defer db.close();
    try rural.service_profile.bootstrap(&db);
    var local = Local.init(allocator, &db);
    var app: App = .{ .database = &db, .session_id = @splat(42) };
    const ns = namespace(try db.status());
    for ([_][]const u8{ "a", "b", "c", "d" }, 1..) |id, request| {
        _ = try local.create(ns, try nodeWrite(&db, @intCast(request), id));
    }
    try createEdge(&local, 5, .{ .id = "aa", .from = a, .to = a, .kind = "link" });
    try createEdge(&local, 6, .{ .id = "ab", .from = a, .to = b, .kind = "link" });
    try createEdge(&local, 7, .{ .id = "ba", .from = b, .to = a, .kind = "link" });
    try createEdge(&local, 8, .{ .id = "bc", .from = b, .to = c, .kind = "link" });
    var held = blk: {
        var root = try snapshot(&db);
        defer root.deinit();
        var atomic_delete = try graph.deleteWithEdgesPlan(allocator, &root, a);
        defer atomic_delete.deinit();
        try testing.expectEqual(10, atomic_delete.mutations.len); // One node and three distinct edges.
        break :blk try graph.VerifiedView.init(allocator, &root);
    };
    defer held.deinit();
    try testing.expectError(error.IncidentEdges, local.delete(ns, try nodeWrite(&db, 9, "a")));

    const exact: graph.Limits = .{ .max_hops = 2, .max_nodes = 3, .max_edges = 4 };
    var expanded: usize = undefined;
    try expectTraversal(held.traverse(allocator, a, .{ .max_hops = 0, .max_nodes = 1, .max_edges = 0 }, &expanded), &.{a});
    try testing.expectEqual(0, expanded);
    try expectTraversal(held.traverse(allocator, a, .{ .max_hops = 1, .max_nodes = 2, .max_edges = 2 }, &expanded), &.{ a, b });
    try testing.expectEqual(2, expanded);
    try expectTraversal(held.traverse(allocator, a, exact, &expanded), &.{ a, b, c });
    try testing.expectEqual(4, expanded);
    var over = exact;
    over.max_nodes -= 1;
    try testing.expectError(error.LimitExceeded, held.traverse(allocator, a, over, null));
    over = exact;
    over.max_edges -= 1;
    try testing.expectError(error.LimitExceeded, held.traverse(allocator, a, over, null));

    try createEdge(&local, 10, .{ .id = "cd", .from = c, .to = d, .kind = "link" });
    const removed = try dispatch(&app, 11, "delete_relation", "{\"id\":\"ab\"}", false);
    defer removed.deinit();
    try testing.expect(removed.value.object.get("ok").?.bool);
    var latest = try snapshot(&db);
    defer latest.deinit();
    try expectTraversal(graph.traverse(allocator, &latest, a, exact), &.{a});
    try expectTraversal(held.traverse(allocator, a, exact, null), &.{ a, b, c });

    _ = try local.create(ns, try nodeWrite(&db, 12, "e"));
    _ = try local.create(ns, try nodeWrite(&db, 13, "f"));
    try createEdge(&local, 14, .{ .id = "de", .from = d, .to = e, .kind = "link" });
    try createEdge(&local, 15, .{ .id = "ef", .from = e, .to = f, .kind = "link" });
    const at_cap = try dispatch(&app, 16, "graph", "{\"start\":\"document/nodes/b\",\"max_hops\":\"4\"}", true);
    defer at_cap.deinit();
    try testing.expect(at_cap.value.object.get("ok").?.bool);
    const nodes = at_cap.value.object.get("result").?.array.items;
    try testing.expectEqual(6, nodes.len);
    for ([_][]const u8{ b, a, c, d, e, f }, nodes) |want, got| try testing.expectEqualStrings(want, got.string);
    const above_cap = try dispatch(&app, 17, "graph", "{\"start\":\"document/nodes/b\",\"max_hops\":\"5\"}", true);
    defer above_cap.deinit();
    try testing.expect(!above_cap.value.object.get("ok").?.bool);
    try testing.expectEqualStrings("limit_exceeded", above_cap.value.object.get("error").?.object.get("code").?.string);
    try testing.expect(above_cap.value.object.get("result") == null);
}

const max_nodes = 8;
const max_edges = 24;
const TrialEdge = struct { from: usize, to: usize };

fn referenceBfs(edges: []const TrialEdge, start: usize, limits: graph.Limits, output: *[max_nodes]usize) ![]const usize {
    var seen: [max_nodes]bool = @splat(false);
    var depth: [max_nodes]usize = undefined;
    var tail: usize = 1;
    var expanded: usize = 0;
    output[0] = start;
    depth[0] = 0;
    seen[start] = true;
    if (limits.max_nodes == 0) return error.LimitExceeded;
    var head: usize = 0;
    while (head < tail) : (head += 1) {
        if (depth[head] >= limits.max_hops) continue;
        for (edges) |edge| {
            if (edge.from != output[head]) continue;
            expanded += 1;
            if (expanded > limits.max_edges) return error.LimitExceeded;
            if (seen[edge.to]) continue;
            if (tail == limits.max_nodes) return error.LimitExceeded;
            output[tail] = edge.to;
            depth[tail] = depth[head] + 1;
            seen[edge.to] = true;
            tail += 1;
        }
    }
    return output[0..tail];
}

fn runTrial(random: std.Random) !void {
    var arena = std.heap.ArenaAllocator.init(allocator);
    defer arena.deinit();
    const scratch = arena.allocator();
    var engine = try state.Engine.init(allocator, state_limits);
    defer engine.deinit();
    const node_count = random.intRangeAtMost(usize, 1, max_nodes);
    const edge_count = random.intRangeAtMost(usize, 0, max_edges);
    var mutations: [max_nodes + max_edges]state.Mutation = undefined;
    var keys: [max_nodes][]const u8 = undefined;
    for (0..node_count) |i| {
        const id = try std.fmt.allocPrint(scratch, "n{d}", .{i});
        keys[i] = try rural.document.key(scratch, "nodes", id);
        const encoded = try rural.document.encode(scratch, .{
            .id = id,
            .collection = "nodes",
            .schema_id = "node",
            .schema_version = 1,
            .revision = 1,
            .owner_id = "owner",
            .scope_id = "nodes",
        }, .{ .object = .{} });
        mutations[i] = .{ .create = .{ .key = keys[i], .value = encoded } };
    }
    var edges: [max_edges]TrialEdge = undefined;
    // The model scans in ascending edge ID order. Submit in reverse order.
    for (edges[0..edge_count], 0..) |*edge, i| {
        edge.* = .{ .from = random.uintLessThan(usize, node_count), .to = random.uintLessThan(usize, node_count) };
        const id = try std.fmt.allocPrint(scratch, "e{d:0>2}", .{i});
        const encoded = try graph.encode(scratch, .{ .id = id, .from = keys[edge.from], .to = keys[edge.to], .kind = "link" });
        mutations[node_count + edge_count - 1 - i] = .{ .create = .{ .key = try graph.key(scratch, id), .value = encoded } };
    }
    const command: state.Command = .{ .batch = .{
        .branch_id = branch,
        .expected_head = 0,
        .mutations = mutations[0 .. node_count + edge_count],
    } };
    var prepared = try engine.prepare(.{
        .receipt_epoch = engine.receipt_epochs.active,
        .context = engine.currentContext(),
        .request_id = @splat(1),
        .request_hash = state.Engine.hashCommand(command),
        .command = command,
    });
    defer prepared.deinit();
    _ = try engine.commit(&prepared);
    var root = try engine.snapshot(branch);
    defer root.deinit();
    var view = try graph.VerifiedView.init(allocator, &root);
    defer view.deinit();
    const start = random.uintLessThan(usize, node_count);
    const bounded: graph.Limits = .{
        .max_hops = random.uintLessThan(usize, node_count + 1),
        .max_nodes = random.uintLessThan(usize, node_count + 1),
        .max_edges = random.uintLessThan(usize, edge_count + 1),
    };
    const budgets = [_]graph.Limits{ .{}, bounded };
    for (budgets) |limits| {
        var model: [max_nodes]usize = undefined;
        const expected = referenceBfs(edges[0..edge_count], start, limits, &model) catch |err| {
            try testing.expectError(err, view.traverse(allocator, keys[start], limits, null));
            continue;
        };
        var expected_keys: [max_nodes][]const u8 = undefined;
        for (expected, 0..) |node, i| expected_keys[i] = keys[node];
        try expectTraversal(view.traverse(allocator, keys[start], limits, null), expected_keys[0..expected.len]);
    }
}

test "320 seeded directed multigraphs agree with a naive bounded BFS" {
    const seed: u64 = 0x1118_4752_4150_4801;
    var prng = std.Random.DefaultPrng.init(seed);
    for (0..320) |trial| {
        runTrial(prng.random()) catch |err| {
            std.debug.print("graph BFS seed=0x{x} trial={d}\n", .{ seed, trial });
            return err;
        };
    }
}
