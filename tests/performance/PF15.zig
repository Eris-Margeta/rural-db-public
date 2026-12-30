const std = @import("std");
const rural = @import("rural");
const experiment = rural.graph_compact_experiment;
const graph = rural.graph_relations;
const state = rural.state_engine;

fn freeNodes(a: std.mem.Allocator, nodes: []const []const u8) void {
    experiment.freeNodes(a, nodes);
}

test "PF15 oracle rejects empty unsorted duplicate and self-loop bases" {
    try std.testing.expectError(error.InvalidRelation, experiment.validateEdge(.{ .id = "", .from = "a", .to = "b" }));
    try std.testing.expectError(error.InvalidRelation, experiment.validateEdge(.{ .id = "e", .from = "a", .to = "a" }));
    const long = "x" ** 161;
    try std.testing.expectError(error.InvalidRelation, experiment.validateEdge(.{ .id = "e", .from = long, .to = "b" }));
    const unsorted = [_]experiment.Edge{
        .{ .id = "e1", .from = "a", .to = "b" },
        .{ .id = "e0", .from = "a", .to = "c" },
    };
    try std.testing.expectError(error.InvalidRelation, experiment.validateBase(&unsorted));
    const dup = [_]experiment.Edge{
        .{ .id = "e0", .from = "a", .to = "b" },
        .{ .id = "e0", .from = "a", .to = "c" },
    };
    try std.testing.expectError(error.InvalidRelation, experiment.validateBase(&dup));
}

test "PF15 oracle hop zero returns only the start" {
    const edges = [_]experiment.Edge{
        .{ .id = "e0", .from = "a", .to = "b" },
        .{ .id = "e1", .from = "b", .to = "c" },
    };
    const nodes = try experiment.bfs(std.testing.allocator, &edges, "a", .{ .max_hops = 0 });
    defer freeNodes(std.testing.allocator, nodes);
    try std.testing.expectEqual(@as(usize, 1), nodes.len);
    try std.testing.expectEqualStrings("a", nodes[0]);
}

test "PF15 oracle FIFO diamond and cycle preserve first enqueue" {
    const diamond = [_]experiment.Edge{
        .{ .id = "e0", .from = "a", .to = "b" },
        .{ .id = "e1", .from = "a", .to = "c" },
        .{ .id = "e2", .from = "b", .to = "d" },
        .{ .id = "e3", .from = "c", .to = "d" },
    };
    const diamond_nodes = try experiment.bfs(std.testing.allocator, &diamond, "a", .{});
    defer freeNodes(std.testing.allocator, diamond_nodes);
    try std.testing.expectEqual(@as(usize, 4), diamond_nodes.len);
    try std.testing.expectEqualStrings("a", diamond_nodes[0]);
    try std.testing.expectEqualStrings("b", diamond_nodes[1]);
    try std.testing.expectEqualStrings("c", diamond_nodes[2]);
    try std.testing.expectEqualStrings("d", diamond_nodes[3]);

    const cycle = [_]experiment.Edge{
        .{ .id = "e0", .from = "a", .to = "b" },
        .{ .id = "e1", .from = "b", .to = "a" },
    };
    const cycle_nodes = try experiment.bfs(std.testing.allocator, &cycle, "a", .{ .max_hops = 4 });
    defer freeNodes(std.testing.allocator, cycle_nodes);
    try std.testing.expectEqual(@as(usize, 2), cycle_nodes.len);
    try std.testing.expectEqualStrings("a", cycle_nodes[0]);
    try std.testing.expectEqualStrings("b", cycle_nodes[1]);
}

test "PF15 oracle isolates skew hub and unrelated component" {
    const edges = [_]experiment.Edge{
        .{ .id = "e0", .from = "hub", .to = "l0" },
        .{ .id = "e1", .from = "hub", .to = "l1" },
        .{ .id = "e2", .from = "hub", .to = "l2" },
        .{ .id = "e3", .from = "x", .to = "y" },
    };
    const from_hub = try experiment.bfs(std.testing.allocator, &edges, "hub", .{});
    defer freeNodes(std.testing.allocator, from_hub);
    try std.testing.expectEqual(@as(usize, 4), from_hub.len);
    try std.testing.expectEqualStrings("hub", from_hub[0]);
    try std.testing.expectEqualStrings("l0", from_hub[1]);
    try std.testing.expectEqualStrings("l1", from_hub[2]);
    try std.testing.expectEqualStrings("l2", from_hub[3]);

    const start_only = try experiment.bfs(std.testing.allocator, &edges, "alone", .{});
    defer freeNodes(std.testing.allocator, start_only);
    try std.testing.expectEqual(@as(usize, 1), start_only.len);
    try std.testing.expectEqualStrings("alone", start_only[0]);
}

test "PF15 oracle enforces node and edge caps without partial success" {
    const edges = [_]experiment.Edge{
        .{ .id = "e0", .from = "a", .to = "b" },
        .{ .id = "e1", .from = "a", .to = "c" },
    };
    try std.testing.expectError(error.LimitExceeded, experiment.bfs(std.testing.allocator, &edges, "a", .{ .max_nodes = 0 }));
    try std.testing.expectError(error.LimitExceeded, experiment.bfs(std.testing.allocator, &edges, "a", .{ .max_nodes = 1, .max_hops = 1 }));
    try std.testing.expectError(error.LimitExceeded, experiment.bfs(std.testing.allocator, &edges, "a", .{ .max_edges = 0, .max_hops = 1 }));
}

test "PF15 oracle accepts slash and binary ids where PF04 allows them" {
    const slash_from = "doc/a";
    const slash_to = "doc/b";
    const binary_id = &[_]u8{ 'e', 0, '1' };
    const edges = [_]experiment.Edge{
        .{ .id = binary_id, .from = slash_from, .to = slash_to },
    };
    const nodes = try experiment.bfs(std.testing.allocator, &edges, slash_from, .{});
    defer freeNodes(std.testing.allocator, nodes);
    try std.testing.expectEqual(@as(usize, 2), nodes.len);
    try std.testing.expectEqualStrings(slash_from, nodes[0]);
    try std.testing.expectEqualStrings(slash_to, nodes[1]);
}

fn commit(engine: *state.Engine, id: u8, mutations: []const state.Mutation) !void {
    const command: state.Command = .{ .batch = .{ .branch_id = 1, .expected_head = try engine.branchHead(1), .mutations = mutations } };
    var prepared = try engine.prepare(.{
        .context = engine.currentContext(),
        .receipt_epoch = engine.receipt_epochs.active,
        .request_id = .{id} ** 16,
        .request_hash = state.Engine.hashCommand(command),
        .command = command,
    });
    defer prepared.deinit();
    _ = try engine.commit(&prepared);
}

test "PF15 oracle matches PF04 VerifiedView on a shared diamond fixture" {
    var engine = try state.Engine.init(std.testing.allocator, .{});
    defer engine.deinit();
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var mutations = std.array_list.Managed(state.Mutation).init(a);
    for ([_][]const u8{ "a", "b", "c", "d" }) |short| {
        const key = try std.fmt.allocPrint(a, "document/notes/{s}", .{short});
        const bytes = try rural.document.encode(a, .{
            .id = short,
            .collection = "notes",
            .schema_id = "note",
            .schema_version = 1,
            .revision = 1,
            .owner_id = "owner",
            .scope_id = "notes",
        }, .{ .object = .{} });
        try mutations.append(.{ .put = .{ .key = key, .value = bytes } });
    }
    const edges = [_]experiment.Edge{
        .{ .id = "e0", .from = "document/notes/a", .to = "document/notes/b" },
        .{ .id = "e1", .from = "document/notes/a", .to = "document/notes/c" },
        .{ .id = "e2", .from = "document/notes/b", .to = "document/notes/d" },
        .{ .id = "e3", .from = "document/notes/c", .to = "document/notes/d" },
    };
    for (edges) |edge| {
        try mutations.append(.{ .put = .{
            .key = try graph.key(a, edge.id),
            .value = try graph.encode(a, .{ .id = edge.id, .from = edge.from, .to = edge.to, .kind = "link" }),
        } });
    }
    try commit(&engine, 1, mutations.items);
    var snapshot = try engine.snapshot(1);
    defer snapshot.deinit();
    var view = try graph.VerifiedView.init(std.testing.allocator, &snapshot);
    defer view.deinit();
    for ([_]usize{ 0, 1, 4 }) |hops| {
        const expected = try experiment.bfs(std.testing.allocator, &edges, "document/notes/a", .{ .max_hops = hops });
        defer freeNodes(std.testing.allocator, expected);
        var actual = try view.traverse(std.testing.allocator, "document/notes/a", .{ .max_hops = hops }, null);
        defer {
            for (actual.items) |id| std.testing.allocator.free(id);
            actual.deinit();
        }
        try std.testing.expectEqual(expected.len, actual.items.len);
        for (expected, actual.items) |want, got| try std.testing.expectEqualStrings(want, got);
    }
}

test "PF15 CSR matches oracle and retains pinned generation across delta" {
    const base = [_]experiment.Edge{
        .{ .id = "e0", .from = "a", .to = "b" },
        .{ .id = "e1", .from = "a", .to = "c" },
        .{ .id = "e2", .from = "b", .to = "d" },
    };
    var store = try experiment.CompactStore.initBase(std.testing.allocator, &base);
    defer store.deinit();
    var pin0 = try store.pin(0);
    defer pin0.release();
    const from_csr = try pin0.traverse(std.testing.allocator, "a", .{});
    defer freeNodes(std.testing.allocator, from_csr);
    const from_oracle = try experiment.bfs(std.testing.allocator, &base, "a", .{});
    defer freeNodes(std.testing.allocator, from_oracle);
    try std.testing.expectEqual(from_oracle.len, from_csr.len);
    for (from_oracle, from_csr) |want, got| try std.testing.expectEqualStrings(want, got);

    const gen1 = try store.applyDelta(.{
        .parent_generation = 0,
        .ops = &.{
            .{ .kind = .delete, .edge = .{ .id = "e1", .from = "a", .to = "c" } },
            .{ .kind = .insert, .edge = .{ .id = "e3", .from = "c", .to = "d" } },
        },
    });
    try std.testing.expectEqual(@as(u64, 1), gen1);

    const pinned_after = try pin0.traverse(std.testing.allocator, "a", .{});
    defer freeNodes(std.testing.allocator, pinned_after);
    try std.testing.expectEqual(from_oracle.len, pinned_after.len);
    for (from_oracle, pinned_after) |want, got| try std.testing.expectEqualStrings(want, got);

    var pin1 = try store.pin(1);
    defer pin1.release();
    const live = try pin1.traverse(std.testing.allocator, "a", .{});
    defer freeNodes(std.testing.allocator, live);
    try std.testing.expectEqual(@as(usize, 3), live.len);
    try std.testing.expectEqualStrings("a", live[0]);
    try std.testing.expectEqualStrings("b", live[1]);
    try std.testing.expectEqualStrings("d", live[2]);
}

test "PF15 CSR refuses wrong parent duplicate insert absent delete and unsorted ops" {
    const base = [_]experiment.Edge{.{ .id = "e0", .from = "a", .to = "b" }};
    var store = try experiment.CompactStore.initBase(std.testing.allocator, &base);
    defer store.deinit();
    try std.testing.expectError(error.GenerationConflict, store.applyDelta(.{
        .parent_generation = 1,
        .ops = &.{.{ .kind = .insert, .edge = .{ .id = "e1", .from = "a", .to = "c" } }},
    }));
    try std.testing.expectError(error.RelationExists, store.applyDelta(.{
        .parent_generation = 0,
        .ops = &.{.{ .kind = .insert, .edge = .{ .id = "e0", .from = "a", .to = "b" } }},
    }));
    try std.testing.expectError(error.InvalidDelta, store.applyDelta(.{
        .parent_generation = 0,
        .ops = &.{.{ .kind = .delete, .edge = .{ .id = "missing", .from = "a", .to = "b" } }},
    }));
    try std.testing.expectError(error.InvalidDelta, experiment.validateDeltaOps(&.{
        .{ .kind = .insert, .edge = .{ .id = "e2", .from = "a", .to = "c" } },
        .{ .kind = .insert, .edge = .{ .id = "e1", .from = "a", .to = "d" } },
    }));
    try std.testing.expectError(error.UnknownGeneration, store.pin(9));
}

test "PF15 compactLive advances generation without mutating retained pin" {
    const base = [_]experiment.Edge{.{ .id = "e0", .from = "a", .to = "b" }};
    var store = try experiment.CompactStore.initBase(std.testing.allocator, &base);
    defer store.deinit();
    var pin0 = try store.pin(0);
    defer pin0.release();
    try store.compactLive();
    try std.testing.expectEqual(@as(u64, 1), store.live_generation);
    const still = try pin0.traverse(std.testing.allocator, "a", .{});
    defer freeNodes(std.testing.allocator, still);
    try std.testing.expectEqual(@as(usize, 2), still.len);
    var pin1 = try store.pin(1);
    defer pin1.release();
    const live = try pin1.traverse(std.testing.allocator, "a", .{});
    defer freeNodes(std.testing.allocator, live);
    try std.testing.expectEqual(@as(usize, 2), live.len);
}

test "PF15 expand prune differs from output filter on mixed kinds" {
    const edges = [_]experiment.Edge{
        .{ .id = "e0", .from = "a", .to = "b", .kind = "keep" },
        .{ .id = "e1", .from = "a", .to = "c", .kind = "skip" },
        .{ .id = "e2", .from = "c", .to = "d", .kind = "keep" },
    };
    const pruned = try experiment.bfsFiltered(std.testing.allocator, &edges, "a", .{}, .{ .expand_kind = "keep" });
    defer freeNodes(std.testing.allocator, pruned);
    try std.testing.expectEqual(@as(usize, 2), pruned.len);
    try std.testing.expectEqualStrings("a", pruned[0]);
    try std.testing.expectEqualStrings("b", pruned[1]);

    const filtered = try experiment.bfsFiltered(std.testing.allocator, &edges, "a", .{}, .{ .output_kind_of_inbound = "keep" });
    defer freeNodes(std.testing.allocator, filtered);
    try std.testing.expectEqual(@as(usize, 3), filtered.len);
    try std.testing.expectEqualStrings("a", filtered[0]);
    try std.testing.expectEqualStrings("b", filtered[1]);
    try std.testing.expectEqualStrings("d", filtered[2]);

    var store = try experiment.CompactStore.initBase(std.testing.allocator, &edges);
    defer store.deinit();
    var pin = try store.pin(0);
    defer pin.release();
    const csr_pruned = try pin.traverseFiltered(std.testing.allocator, "a", .{}, .{ .expand_kind = "keep" });
    defer freeNodes(std.testing.allocator, csr_pruned);
    try std.testing.expectEqual(@as(usize, 2), csr_pruned.len);
}

test "PF15 forkFrom retains parent pin while child deltas diverge" {
    const base = [_]experiment.Edge{.{ .id = "e0", .from = "a", .to = "b" }};
    var store = try experiment.CompactStore.initBase(std.testing.allocator, &base);
    defer store.deinit();
    var parent = try store.pin(0);
    defer parent.release();
    const child = try store.forkFrom(0);
    try std.testing.expectEqual(@as(u64, 1), child);
    _ = try store.applyDelta(.{
        .parent_generation = 1,
        .ops = &.{.{ .kind = .insert, .edge = .{ .id = "e1", .from = "a", .to = "c" } }},
    });
    const parent_nodes = try parent.traverse(std.testing.allocator, "a", .{});
    defer freeNodes(std.testing.allocator, parent_nodes);
    try std.testing.expectEqual(@as(usize, 2), parent_nodes.len);
    var child_pin = try store.pin(2);
    defer child_pin.release();
    const child_nodes = try child_pin.traverse(std.testing.allocator, "a", .{});
    defer freeNodes(std.testing.allocator, child_nodes);
    try std.testing.expectEqual(@as(usize, 3), child_nodes.len);
}

test "PF15 reinsert after delete uses new bytes without changing old pin" {
    const base = [_]experiment.Edge{.{ .id = "e0", .from = "a", .to = "b", .kind = "old" }};
    var store = try experiment.CompactStore.initBase(std.testing.allocator, &base);
    defer store.deinit();
    var pin0 = try store.pin(0);
    defer pin0.release();
    _ = try store.applyDelta(.{
        .parent_generation = 0,
        .ops = &.{.{ .kind = .delete, .edge = .{ .id = "e0", .from = "a", .to = "b", .kind = "old" } }},
    });
    _ = try store.applyDelta(.{
        .parent_generation = 1,
        .ops = &.{.{ .kind = .insert, .edge = .{ .id = "e0", .from = "a", .to = "c", .kind = "new" } }},
    });
    const old = try pin0.traverse(std.testing.allocator, "a", .{});
    defer freeNodes(std.testing.allocator, old);
    try std.testing.expectEqual(@as(usize, 2), old.len);
    try std.testing.expectEqualStrings("b", old[1]);
    var pin2 = try store.pin(2);
    defer pin2.release();
    const fresh = try pin2.traverse(std.testing.allocator, "a", .{});
    defer freeNodes(std.testing.allocator, fresh);
    try std.testing.expectEqualStrings("c", fresh[1]);
}

test "PF15 equal-result CompactStore matches oracle on harness fixtures" {
    const cases = [_]struct {
        edges: []const experiment.Edge,
        start: []const u8,
        limits: experiment.Limits = .{},
        filter: experiment.Filter = .{},
        expected: usize,
    }{
        .{
            .edges = &[_]experiment.Edge{
                .{ .id = "e0", .from = "hub", .to = "l0" },
                .{ .id = "e1", .from = "hub", .to = "l1" },
                .{ .id = "e2", .from = "hub", .to = "l2" },
                .{ .id = "e3", .from = "x", .to = "y" },
            },
            .start = "hub",
            .expected = 4,
        },
        .{
            .edges = &[_]experiment.Edge{
                .{ .id = "e0", .from = "a", .to = "b", .kind = "keep" },
                .{ .id = "e1", .from = "a", .to = "c", .kind = "drop" },
                .{ .id = "e2", .from = "b", .to = "d", .kind = "keep" },
            },
            .start = "a",
            .filter = .{ .expand_kind = "keep" },
            .expected = 3,
        },
    };
    for (cases) |case| {
        const oracle = try experiment.bfsFiltered(std.testing.allocator, case.edges, case.start, case.limits, case.filter);
        defer freeNodes(std.testing.allocator, oracle);
        var store = try experiment.CompactStore.initBase(std.testing.allocator, case.edges);
        defer store.deinit();
        var pin = try store.pin(store.live_generation);
        defer pin.release();
        const compact = try pin.traverseFiltered(std.testing.allocator, case.start, case.limits, case.filter);
        defer freeNodes(std.testing.allocator, compact);
        try std.testing.expectEqual(case.expected, oracle.len);
        try std.testing.expectEqual(oracle.len, compact.len);
        for (oracle, compact) |want, got| try std.testing.expectEqualStrings(want, got);
    }
}
