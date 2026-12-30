const std = @import("std");
const rural = @import("rural");

test "unsorted list retains only requested rows across many large candidates" {
    var engine = try rural.state_engine.Engine.init(std.testing.allocator, .{});
    defer engine.deinit();
    var mutations: [121]rural.state_engine.Mutation = undefined;
    var made: usize = 0;
    defer for (mutations[0..made]) |mutation| switch (mutation) {
        .put => |entry| {
            std.testing.allocator.free(@constCast(entry.key));
            std.testing.allocator.free(@constCast(entry.value));
        },
        else => unreachable,
    };
    for (0..120) |index| {
        const id = try std.fmt.allocPrint(std.testing.allocator, "blob-{d}", .{index});
        defer std.testing.allocator.free(id);
        var body = std.json.ObjectMap{};
        defer body.deinit(std.testing.allocator);
        try body.put(std.testing.allocator, "payload", .{ .string = "x" ** 12000 });
        const key = try rural.document.key(std.testing.allocator, "blobs", id);
        const encoded = rural.document.encode(std.testing.allocator, .{ .id = id, .collection = "blobs", .schema_id = "blob", .schema_version = 1, .revision = 1, .owner_id = "o", .scope_id = "blobs" }, .{ .object = body }) catch |err| {
            std.testing.allocator.free(key);
            return err;
        };
        mutations[made] = .{ .put = .{ .key = key, .value = encoded } };
        made += 1;
    }
    const key = try rural.document.key(std.testing.allocator, "items", "visible");
    const encoded = rural.document.encode(std.testing.allocator, .{ .id = "visible", .collection = "items", .schema_id = "item", .schema_version = 1, .revision = 1, .owner_id = "o", .scope_id = "items" }, .{ .object = .{} }) catch |err| {
        std.testing.allocator.free(key);
        return err;
    };
    mutations[made] = .{ .put = .{ .key = key, .value = encoded } };
    made += 1;
    const command: rural.state_engine.Command = .{ .batch = .{ .branch_id = 1, .expected_head = 0, .mutations = &mutations } };
    var prepared = try engine.prepare(.{ .receipt_epoch = engine.receipt_epochs.active, .context = engine.currentContext(), .request_id = .{7} ** 16, .request_hash = rural.state_engine.Engine.hashCommand(command), .command = command });
    defer prepared.deinit();
    _ = try engine.commit(&prepared);
    var snapshot = try engine.snapshot(1);
    defer snapshot.deinit();
    const storage = try std.testing.allocator.alloc(u8, 1024 * 1024);
    defer std.testing.allocator.free(storage);
    var bounded = std.heap.FixedBufferAllocator.init(storage);
    var rows = try rural.query_execute.run(bounded.allocator(), &snapshot, .{ .branch_id = 1, .collection = "blobs", .limit = 1 }, .{});
    defer rural.query_execute.deinitResults(bounded.allocator(), &rows);
    try std.testing.expectEqual(1, rows.items.len);
    try std.testing.expectEqualStrings("blob-0", rows.items[0].id);
}

test "query graph cursor rejects revoked access and retained snapshots do not advance" {
    var engine = try rural.state_engine.Engine.init(std.testing.allocator, .{});
    defer engine.deinit();
    var snapshot = try engine.snapshot(1);
    var cursors = rural.query_cursor.Store.init(std.testing.allocator, 1);
    defer cursors.deinit();
    const query: rural.query_plan.Plan = .{ .branch_id = 1, .collection = "projects", .limit = 1 };
    const token = cursors.retain(snapshot, rural.query_plan.hash(query), "reader", "island", 7, 100) catch |err| {
        snapshot.deinit();
        return err;
    };
    const command: rural.state_engine.Command = .{ .batch = .{ .branch_id = 1, .expected_head = 0, .mutations = &.{.{ .put = .{ .key = "advance", .value = "1" } }} } };
    var prepared = try engine.prepare(.{ .receipt_epoch = engine.receipt_epochs.active, .context = engine.currentContext(), .request_id = .{1} ** 16, .request_hash = rural.state_engine.Engine.hashCommand(command), .command = command });
    defer prepared.deinit();
    _ = try engine.commit(&prepared);
    try std.testing.expectError(error.StaleCursor, cursors.take(token, rural.query_plan.hash(query), "reader", "island", 8, 1));
}

const itemQuery: rural.query_plan.Plan = .{ .branch_id = 1, .collection = "items", .limit = 1 };

fn retainItemCursor(engine: *rural.state_engine.Engine, cursors: *rural.query_cursor.Store, credential: rural.service_authority.Resolved) !rural.query_cursor.Token {
    var snapshot = try engine.snapshot(itemQuery.branch_id);
    errdefer snapshot.deinit();
    return try cursors.retain(snapshot, rural.query_plan.hash(itemQuery), credential.principal_id, itemQuery.collection, credential.capability.epoch, 100);
}

fn itemPage(cursors: *rural.query_cursor.Store, token: rural.query_cursor.Token, principal: []const u8, current_epoch: u64, after: ?[]const u8) !rural.query_execute.DocumentPage {
    const snapshot = try cursors.borrow(token, rural.query_plan.hash(itemQuery), principal, itemQuery.collection, current_epoch, 1);
    return rural.query_execute.documentPage(std.testing.allocator, snapshot, .{ .branch_id = itemQuery.branch_id, .collection = itemQuery.collection, .after_key = after }, .{ .max_rows = itemQuery.limit });
}

fn expectFirstItem(page: *const rural.query_execute.DocumentPage) !void {
    try std.testing.expectEqual(1, page.rows.items.len);
    try std.testing.expect(std.mem.eql(u8, "document/items/a", page.rows.items[0].key));
    try std.testing.expect(!page.complete and page.continuation != null);
    try std.testing.expect(std.mem.eql(u8, "document/items/a", page.continuation.?));
}

test "revocation between populated pages" {
    var engine = try queryFixture();
    defer engine.deinit();
    var cursors = rural.query_cursor.Store.init(std.testing.allocator, 2);
    defer cursors.deinit();
    var gate = try rural.service_authority.Authority.init(.{
        .token = "owner-token", .principal_id = "owner", .capability = .{ .can_write = true, .epoch = 1 },
    });
    try gate.issueReadOnly(.{
        .token = "reader-token", .principal_id = "reader\n\x1b\"", .capability = .{ .can_write = false, .branch_id = 1, .collection = "items", .epoch = gate.epoch },
    });

    const reader = gate.resolve("reader-token", 1) orelse return error.ReaderNotAdmitted;
    const reader_token = try retainItemCursor(&engine, &cursors, reader);
    var reader_first = try itemPage(&cursors, reader_token, reader.principal_id, gate.epoch, null);
    defer reader_first.deinit();
    try expectFirstItem(&reader_first);

    const owner = gate.resolve("owner-token", 1) orelse return error.OwnerNotAdmitted;
    const owner_token = try retainItemCursor(&engine, &cursors, owner);
    var owner_first = try itemPage(&cursors, owner_token, owner.principal_id, owner.capability.epoch, null);
    defer owner_first.deinit();
    try expectFirstItem(&owner_first);

    gate.revokeAllReaders();
    try std.testing.expect(gate.resolve("reader-token", 1) == null);
    const command: rural.state_engine.Command = .{ .batch = .{
        .branch_id = 1, .expected_head = 1, .mutations = &.{.{ .delete = "document/items/b" }},
    } };
    var prepared = try engine.prepare(.{ .receipt_epoch = engine.receipt_epochs.active, .context = engine.currentContext(), .request_id = .{10} ** 16, .request_hash = rural.state_engine.Engine.hashCommand(command), .command = command });
    defer prepared.deinit();
    _ = try engine.commit(&prepared);

    // Present the original reader binding and continuation at the revoked epoch.
    var reader_refusal: ?anyerror = null;
    var reader_second_records: usize = 0;
    if (itemPage(&cursors, reader_token, reader.principal_id, gate.epoch, reader_first.continuation)) |result| {
        var page = result;
        defer page.deinit();
        reader_second_records = page.rows.items.len;
    } else |err| reader_refusal = err;
    try std.testing.expectEqual(0, reader_second_records);
    try std.testing.expectEqual(@as(?anyerror, error.StaleCursor), reader_refusal);

    const live_owner = gate.resolve("owner-token", 1) orelse return error.OwnerNotAdmitted;
    var owner_second = try itemPage(&cursors, owner_token, live_owner.principal_id, live_owner.capability.epoch, owner_first.continuation);
    defer owner_second.deinit();
    try std.testing.expectEqual(1, owner_second.rows.items.len);
    try std.testing.expect(std.mem.eql(u8, "document/items/b", owner_second.rows.items[0].key));
    try std.testing.expect(owner_second.complete and owner_second.continuation == null);

    var current = try engine.snapshot(itemQuery.branch_id);
    defer current.deinit();
    var fresh = try rural.query_execute.documentPage(std.testing.allocator, &current, .{ .branch_id = itemQuery.branch_id, .collection = itemQuery.collection }, .{ .max_rows = itemQuery.limit });
    defer fresh.deinit();
    try std.testing.expectEqual(1, fresh.rows.items.len);
    try std.testing.expect(std.mem.eql(u8, "document/items/a", fresh.rows.items[0].key));
    try std.testing.expect(fresh.complete and fresh.continuation == null);
}

test "query graph plans reject executable shapes and enforce limits" {
    const query: rural.query_plan.Plan = .{ .branch_id = 1, .collection = "projects", .predicates = &.{.{ .compare = .{ .operator = .eq, .field = "name", .value = .{ .object = .{} } } }}, .limit = 1 };
    try std.testing.expectError(error.InvalidPlan, rural.query_plan.validate(query, .{}));
}

test "query graph endpoint deletion requires its incident edge indexes in one plan" {
    var engine = try rural.state_engine.Engine.init(std.testing.allocator, .{});
    defer engine.deinit();
    const first = rural.state_engine.Command{ .batch = .{ .branch_id = 1, .expected_head = 0, .mutations = &.{
        .{ .put = .{ .key = "document/projects/a", .value = "{\"id\":\"a\",\"collection\":\"projects\",\"schema_id\":\"p\",\"schema_version\":1,\"revision\":1,\"owner_id\":\"o\",\"scope_id\":\"s\",\"body\":{},\"semantics\":null,\"provenance\":null,\"deleted\":false}" } },
        .{ .put = .{ .key = "document/projects/b", .value = "{\"id\":\"b\",\"collection\":\"projects\",\"schema_id\":\"p\",\"schema_version\":1,\"revision\":1,\"owner_id\":\"o\",\"scope_id\":\"s\",\"body\":{},\"semantics\":null,\"provenance\":null,\"deleted\":false}" } },
    } } };
    var prepared = try engine.prepare(.{ .receipt_epoch = engine.receipt_epochs.active, .context = engine.currentContext(), .request_id = .{2} ** 16, .request_hash = rural.state_engine.Engine.hashCommand(first), .command = first });
    defer prepared.deinit();
    _ = try engine.commit(&prepared);
    var edge = edge_plan: {
        var snapshot = try engine.snapshot(1);
        defer snapshot.deinit();
        break :edge_plan try rural.graph_relations.createPlan(std.testing.allocator, &snapshot, .{ .id = "depends", .from = "document/projects/a", .to = "document/projects/b", .kind = "depends" });
    };
    defer edge.deinit();
    try std.testing.expectEqual(@as(usize, 3), edge.mutations.len);
    const second = rural.state_engine.Command{ .batch = .{ .branch_id = 1, .expected_head = 1, .mutations = edge.mutations } };
    var second_prepared = try engine.prepare(.{ .receipt_epoch = engine.receipt_epochs.active, .context = engine.currentContext(), .request_id = .{3} ** 16, .request_hash = rural.state_engine.Engine.hashCommand(second), .command = second });
    defer second_prepared.deinit();
    _ = try engine.commit(&second_prepared);
    var snapshot = try engine.snapshot(1);
    defer snapshot.deinit();
    try std.testing.expectError(error.IncidentEdges, rural.graph_relations.canDeleteEndpoint(&snapshot, "document/projects/a"));
    var deleting = try rural.graph_relations.deleteWithEdgesPlan(std.testing.allocator, &snapshot, "document/projects/a");
    defer deleting.deinit();
    try std.testing.expectEqual(@as(usize, 4), deleting.mutations.len);
    try std.testing.expect(deleting.mutations[0] == .delete);
    try std.testing.expect(deleting.mutations[1] == .delete);
    try std.testing.expect(deleting.mutations[2] == .delete);
    try std.testing.expect(deleting.mutations[3] == .delete);
}

fn queryFixture() !rural.state_engine.Engine {
    var engine = try rural.state_engine.Engine.init(std.testing.allocator, .{});
    errdefer engine.deinit();
    const command: rural.state_engine.Command = .{ .batch = .{ .branch_id = 1, .expected_head = 0, .mutations = &.{
        .{ .put = .{ .key = "document/items/a", .value = "{\"id\":\"a\",\"collection\":\"items\",\"schema_id\":\"s\",\"schema_version\":1,\"revision\":1,\"owner_id\":\"o\",\"scope_id\":\"s\",\"deleted\":false,\"custom\":\"keep\",\"body\":{\"n\":10,\"title\":\"A\"}}" } },
        .{ .put = .{ .key = "document/items/b", .value = "{\"id\":\"b\",\"collection\":\"items\",\"schema_id\":\"s\",\"schema_version\":1,\"revision\":1,\"owner_id\":\"o\",\"scope_id\":\"s\",\"deleted\":false,\"body\":{\"n\":2,\"title\":\"B\"}}" } },
    } } };
    var prepared = try engine.prepare(.{ .receipt_epoch = engine.receipt_epochs.active, .context = engine.currentContext(), .request_id = .{9} ** 16, .request_hash = rural.state_engine.Engine.hashCommand(command), .command = command });
    defer prepared.deinit();
    _ = try engine.commit(&prepared);
    return engine;
}
test "query numeric sorting and body projection retain envelope" {
    var engine = try queryFixture();
    defer engine.deinit();
    var snapshot = try engine.snapshot(1);
    defer snapshot.deinit();
    var rows = try rural.query_execute.run(std.testing.allocator, &snapshot, .{ .branch_id = 1, .collection = "items", .limit = 2, .sort = .{ .field = "n" }, .projection = &.{"title"} }, .{});
    defer rural.query_execute.deinitResults(std.testing.allocator, &rows);
    try std.testing.expectEqualStrings("b", rows.items[0].id);
    var parsed = try std.json.parseFromSlice(std.json.Value, std.testing.allocator, rows.items[1].encoded, .{});
    defer parsed.deinit();
    try std.testing.expectEqualStrings("keep", parsed.value.object.get("custom").?.string);
    try std.testing.expect(parsed.value.object.get("body").?.object.get("n") == null);
}
test "query integer predicates compare stored number strings" {
    var engine = try queryFixture();
    defer engine.deinit();
    var snapshot = try engine.snapshot(1);
    defer snapshot.deinit();
    var rows = try rural.query_execute.run(std.testing.allocator, &snapshot, .{ .branch_id = 1, .collection = "items", .limit = 2, .predicates = &.{.{ .compare = .{ .field = "n", .operator = .eq, .value = .{ .integer = 2 } } }} }, .{});
    defer rural.query_execute.deinitResults(std.testing.allocator, &rows);
    try std.testing.expectEqual(@as(usize, 1), rows.items.len);
    try std.testing.expectEqualStrings("b", rows.items[0].id);
}
test "query invalid numeric predicate rejected before empty scan" {
    var engine = try queryFixture();
    defer engine.deinit();
    var snapshot = try engine.snapshot(1);
    defer snapshot.deinit();
    try std.testing.expectError(error.UnsupportedNumber, rural.query_execute.run(std.testing.allocator, &snapshot, .{ .branch_id = 1, .collection = "empty", .limit = 2, .predicates = &.{.{ .compare = .{ .field = "n", .operator = .eq, .value = .{ .number_string = "1e0" } } }} }, .{}));
}

fn scalarFixture(bodies: []const []const u8) !rural.state_engine.Engine {
    var engine = try rural.state_engine.Engine.init(std.testing.allocator, .{});
    errdefer engine.deinit();
    for (bodies, 0..) |body, index| {
        const id: u8 = @intCast('a' + index);
        const key = try std.fmt.allocPrint(std.testing.allocator, "document/items/{c}", .{id});
        defer std.testing.allocator.free(key);
        const encoded = try std.fmt.allocPrint(std.testing.allocator, "{{\"id\":\"{c}\",\"collection\":\"items\",\"schema_id\":\"s\",\"schema_version\":1,\"revision\":1,\"owner_id\":\"o\",\"scope_id\":\"s\",\"deleted\":false,\"body\":{s}}}", .{ id, body });
        defer std.testing.allocator.free(encoded);
        const command: rural.state_engine.Command = .{ .batch = .{ .branch_id = 1, .expected_head = index, .mutations = &.{.{ .put = .{ .key = key, .value = encoded } }} } };
        var prepared = try engine.prepare(.{ .receipt_epoch = engine.receipt_epochs.active, .context = engine.currentContext(), .request_id = .{id} ** 16, .request_hash = rural.state_engine.Engine.hashCommand(command), .command = command });
        defer prepared.deinit();
        _ = try engine.commit(&prepared);
    }
    return engine;
}
test "query scalar ranks descending keeps ID ties ascending" {
    var engine = try scalarFixture(&.{ "{}", "{\"n\":null}", "{\"n\":false}", "{\"n\":true}", "{\"n\":-2}", "{\"n\":2}", "{\"n\":2}", "{\"n\":\"z\"}" });
    defer engine.deinit();
    var snapshot = try engine.snapshot(1);
    defer snapshot.deinit();
    for ([_]bool{ false, true }) |descending| {
        var rows = try rural.query_execute.run(std.testing.allocator, &snapshot, .{ .branch_id = 1, .collection = "items", .limit = 8, .sort = .{ .field = "n", .descending = descending } }, .{});
        defer rural.query_execute.deinitResults(std.testing.allocator, &rows);
        const expected = if (descending) "hfgedcba" else "abcdefgh";
        for (rows.items, expected) |row, id| try std.testing.expectEqual(id, row.id[0]);
        // No projection must preserve exact stored bytes.
        try std.testing.expectEqualStrings(snapshot.get("document/items/a").?, rows.items[if (descending) 7 else 0].encoded);
    }
}
test "query exact integer domain rejects unsupported representations" {
    try std.testing.expectEqual(std.math.minInt(i64), try rural.query_plan.integerValue(.{ .number_string = "-9223372036854775808" }));
    try std.testing.expectEqual(std.math.maxInt(i64), try rural.query_plan.integerValue(.{ .number_string = "9223372036854775807" }));
    try std.testing.expectEqual(@as(i64, 9007199254740993), try rural.query_plan.integerValue(.{ .number_string = "9007199254740993" }));
    for ([_][]const u8{ "1.0", "1e0", "9223372036854775808", "-9223372036854775809", "+1", "01" }) |text| try std.testing.expectError(error.UnsupportedNumber, rural.query_plan.integerValue(.{ .number_string = text }));
    try std.testing.expectError(error.UnsupportedNumber, rural.query_plan.integerValue(.{ .float = 2 }));
}
test "query sort rejects unsupported values but retrieval preserves them" {
    for ([_][]const u8{ "{\"n\":1.5}", "{\"n\":1e0}", "{\"n\":9223372036854775808}", "{\"n\":[]}", "{\"n\":{}}" }, 0..) |body, index| {
        var engine = try scalarFixture(&.{body});
        defer engine.deinit();
        var snapshot = try engine.snapshot(1);
        defer snapshot.deinit();
        var rows = try rural.query_execute.run(std.testing.allocator, &snapshot, .{ .branch_id = 1, .collection = "items", .limit = 1 }, .{});
        defer rural.query_execute.deinitResults(std.testing.allocator, &rows);
        try std.testing.expectEqual(@as(usize, 1), rows.items.len);
        const expected = if (index < 3) error.UnsupportedNumber else error.UnsupportedSortValue;
        try std.testing.expectError(expected, rural.query_execute.run(std.testing.allocator, &snapshot, .{ .branch_id = 1, .collection = "items", .limit = 1, .sort = .{ .field = "n" } }, .{}));
    }
}
test "query candidate and final byte budgets reject complete answer overflow" {
    var engine = try queryFixture();
    defer engine.deinit();
    var snapshot = try engine.snapshot(1);
    defer snapshot.deinit();
    const query: rural.query_plan.Plan = .{ .branch_id = 1, .collection = "items", .limit = 1 };
    try std.testing.expectError(error.LimitExceeded, rural.query_execute.run(std.testing.allocator, &snapshot, query, .{ .max_candidates = 1 }));
    try std.testing.expectError(error.LimitExceeded, rural.query_execute.run(std.testing.allocator, &snapshot, query, .{ .max_candidate_bytes = 1 }));
    try std.testing.expectError(error.ResponseTooLarge, rural.query_execute.run(std.testing.allocator, &snapshot, query, .{ .max_bytes = 1 }));
}
fn projectedAllocation(allocator: std.mem.Allocator) !void {
    var probe: CheckpointProbe = .{};
    var engine = try queryFixture();
    defer engine.deinit();
    var snapshot = try engine.snapshot(1);
    defer snapshot.deinit();
    var rows = try rural.query_execute.run(allocator, &snapshot, .{ .branch_id = 1, .collection = "items", .limit = 1, .sort = .{ .field = "title", .descending = true }, .projection = &.{ "title", "absent" } }, .{ .budget = probe.budget() });
    defer rural.query_execute.deinitResults(allocator, &rows);
    try std.testing.expectEqualStrings("b", rows.items[0].id);
}
test "query projected sorted rows clean up every allocation failure" {
    try std.testing.checkAllAllocationFailures(std.testing.allocator, projectedAllocation, .{});
}

test "query mixed numeric string predicates do not coerce unsupported storage" {
    var engine = try scalarFixture(&.{ "{\"n\":1.5}", "{}" });
    defer engine.deinit();
    var snapshot = try engine.snapshot(1);
    defer snapshot.deinit();
    for ([_]rural.query_plan.Comparison{ .eq, .ne, .lt, .lte, .gt, .gte }) |operator| {
        var rows = try rural.query_execute.run(std.testing.allocator, &snapshot, .{ .branch_id = 1, .collection = "items", .limit = 2, .predicates = &.{.{ .compare = .{ .field = "n", .operator = operator, .value = .{ .string = "1.5" } } }} }, .{});
        defer rural.query_execute.deinitResults(std.testing.allocator, &rows);
        try std.testing.expectEqual(@as(usize, if (operator == .ne) 1 else 0), rows.items.len);
    }
    try std.testing.expectError(error.UnsupportedNumber, rural.query_execute.run(std.testing.allocator, &snapshot, .{ .branch_id = 1, .collection = "items", .limit = 2, .predicates = &.{.{ .compare = .{ .field = "n", .operator = .eq, .value = .{ .integer = 1 } } }} }, .{}));
}

test "query refuses a snapshot from a different branch" {
    var engine = try queryFixture();
    defer engine.deinit();
    var snapshot = try engine.snapshot(1);
    defer snapshot.deinit();
    if (rural.query_execute.run(std.testing.allocator, &snapshot, .{ .branch_id = 3, .collection = "items", .limit = 1 }, .{})) |result| {
        var rows = result;
        defer rural.query_execute.deinitResults(std.testing.allocator, &rows);
        return error.TestUnexpectedResult;
    } else |err| try std.testing.expectEqual(error.InvalidBranch, err);
}

test "query traversal budget seeks the collection prefix" {
    var engine = try rural.state_engine.Engine.init(std.testing.allocator, .{});
    defer engine.deinit();
    const command: rural.state_engine.Command = .{ .batch = .{ .branch_id = 1, .expected_head = 0, .mutations = &.{
        .{ .put = .{ .key = "index/a", .value = "a" } },
        .{ .put = .{ .key = "index/b", .value = "b" } },
    } } };
    var prepared = try engine.prepare(.{ .receipt_epoch = engine.receipt_epochs.active, .context = engine.currentContext(), .request_id = .{11} ** 16, .request_hash = rural.state_engine.Engine.hashCommand(command), .command = command });
    defer prepared.deinit();
    _ = try engine.commit(&prepared);
    var snapshot = try engine.snapshot(1);
    defer snapshot.deinit();
    // Non-document keys outside document/<collection>/ are not visited.
    var rows = try rural.query_execute.run(std.testing.allocator, &snapshot, .{ .branch_id = 1, .collection = "items", .limit = 1 }, .{ .max_visited = 1 });
    defer rural.query_execute.deinitResults(std.testing.allocator, &rows);
    try std.testing.expectEqual(@as(usize, 0), rows.items.len);
}

test "query exact candidate and response byte boundaries" {
    var engine = try queryFixture();
    defer engine.deinit();
    var snapshot = try engine.snapshot(1);
    defer snapshot.deinit();
    const query: rural.query_plan.Plan = .{ .branch_id = 1, .collection = "items", .limit = 2 };
    const exact_bytes = snapshot.get("document/items/a").?.len + snapshot.get("document/items/b").?.len;
    var rows = try rural.query_execute.run(std.testing.allocator, &snapshot, query, .{ .max_candidates = 2, .max_bytes = exact_bytes });
    defer rural.query_execute.deinitResults(std.testing.allocator, &rows);
    try std.testing.expectEqual(@as(usize, 2), rows.items.len);
    try std.testing.expectError(error.ResponseTooLarge, rural.query_execute.run(std.testing.allocator, &snapshot, query, .{ .max_candidates = 2, .max_bytes = exact_bytes - 1 }));
}

const CheckpointProbe = struct {
    calls: usize = 0,
    fail_at: ?usize = null,
    failure: anyerror = error.QueryCancelled,
    fn check(raw: ?*anyopaque) !void {
        const self: *CheckpointProbe = @ptrCast(@alignCast(raw.?));
        self.calls += 1;
        if (self.fail_at == self.calls) return self.failure;
    }
    fn budget(self: *CheckpointProbe) rural.query_execute.Budget {
        return .{ .context = self, .checkpoint = check };
    }
};
test "query injected budget rejects before returning any rows" {
    var engine = try queryFixture();
    defer engine.deinit();
    var snapshot = try engine.snapshot(1);
    defer snapshot.deinit();
    var probe: CheckpointProbe = .{ .fail_at = 1 };
    if (rural.query_execute.run(std.testing.allocator, &snapshot, .{ .branch_id = 1, .collection = "items", .limit = 2 }, .{ .budget = probe.budget() })) |result| {
        var rows = result;
        defer rural.query_execute.deinitResults(std.testing.allocator, &rows);
        return error.TestUnexpectedResult;
    } else |err| try std.testing.expectEqual(error.QueryCancelled, err);
}

test "query every cooperative checkpoint propagates deadline without partial output" {
    var engine = try scalarFixture(&.{ "{\"n\":9}", "{\"n\":2}", "{\"n\":7}", "{\"n\":1}", "{\"n\":5}" });
    defer engine.deinit();
    var snapshot = try engine.snapshot(1);
    defer snapshot.deinit();
    const query: rural.query_plan.Plan = .{ .branch_id = 1, .collection = "items", .limit = 5, .sort = .{ .field = "n" }, .projection = &.{ "n", "missing" } };
    var complete: CheckpointProbe = .{};
    var result = try rural.query_execute.run(std.testing.allocator, &snapshot, query, .{ .budget = complete.budget() });
    defer rural.query_execute.deinitResults(std.testing.allocator, &result);
    const expected = "dbeca";
    for (result.items, expected) |row, id| try std.testing.expectEqual(id, row.id[0]);
    try std.testing.expect(complete.calls > snapshot.count());
    for (1..complete.calls + 1) |fail_at| {
        var failing: CheckpointProbe = .{ .fail_at = fail_at, .failure = error.DeadlineExceeded };
        try std.testing.expectError(error.DeadlineExceeded, rural.query_execute.run(std.testing.allocator, &snapshot, query, .{ .budget = failing.budget() }));
        try std.testing.expectEqual(fail_at, failing.calls);
    }
}
test "query budget checks empty scans and preserves arbitrary callback error" {
    var engine = try queryFixture();
    defer engine.deinit();
    var snapshot = try engine.snapshot(1);
    defer snapshot.deinit();
    var probe: CheckpointProbe = .{ .fail_at = 3, .failure = error.ClockUnavailable };
    try std.testing.expectError(error.ClockUnavailable, rural.query_execute.run(std.testing.allocator, &snapshot, .{ .branch_id = 1, .collection = "empty", .limit = 1 }, .{ .budget = probe.budget() }));
    try std.testing.expectEqual(@as(usize, 3), probe.calls);
}
test "relation encoder preserves opaque numeric property lexemes" {
    const bytes = try rural.graph_relations.encode(std.testing.allocator, .{ .id = "ab", .from = "document/notes/a", .to = "document/notes/b", .kind = "link", .properties_json = "{\"huge\":1844674407370955161601,\"precise\":0.12345678901234567890123456789}" });
    defer std.testing.allocator.free(bytes);
    const parsed = try std.json.parseFromSlice(std.json.Value, std.testing.allocator, bytes, .{ .parse_numbers = false });
    defer parsed.deinit();
    const properties = parsed.value.object.get("properties").?.object;
    try std.testing.expectEqualStrings("1844674407370955161601", properties.get("huge").?.number_string);
    try std.testing.expectEqualStrings("0.12345678901234567890123456789", properties.get("precise").?.number_string);
}
