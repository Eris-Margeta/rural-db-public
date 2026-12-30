const std = @import("std");
const rural = @import("rural");
const inventory = rural.snapshot_inventory;
const a = std.testing.allocator;
const Fixture = struct {
    map: rural.persistent_map.Map,
    fn init() Fixture { return .{ .map = .init(a) }; }
    fn deinit(self: *Fixture) void { self.map.deinit(); }
    fn put(self: *Fixture, key: []const u8, bytes: []const u8) !void {
        const next = try self.map.put(key, bytes);
        self.map.deinit();
        self.map = next;
    }
    fn doc(self: *Fixture, collection: []const u8, id: []const u8, deleted: bool) !void {
        const key = try rural.document.key(a, collection, id);
        defer a.free(key);
        const encoded = try rural.document.encode(a, .{ .collection = collection, .id = id, .schema_id = "s", .schema_version = 1, .revision = 1, .owner_id = "o", .scope_id = "s", .deleted = deleted }, .{ .object = .{} });
        defer a.free(encoded);
        try self.put(key, encoded);
    }
    fn schema(self: *Fixture, collection: []const u8) !void {
        const key = try rural.schema_catalog.key(a, collection);
        defer a.free(key);
        try self.put(key, "{\"format\":\"3\",\"id\":\"independent-schema-id\",\"version\":\"1\",\"fields\":[]}");
    }
    fn snapshot(self: *Fixture) !rural.state_engine.Snapshot { return .fromMap(a, &self.map, 1); }
    fn endpoints(self: *Fixture) !void { try self.doc("nodes", "a", false); try self.doc("nodes", "b", false); }
    fn edge(self: *Fixture, id: []const u8) !void {
        const key = try std.fmt.allocPrint(a, "relation/{s}", .{id});
        defer a.free(key);
        const bytes = try std.fmt.allocPrint(a, "{{\"id\":\"{s}\",\"from\":\"document/nodes/a\",\"to\":\"document/nodes/b\",\"kind\":\"link\",\"properties\":{{\"number\":9007199254740993}},\"extra\":\"preserve\"}}", .{id});
        defer a.free(bytes);
        try self.put(key, bytes);
    }
};
fn exact(expected: []const []const u8, actual: []const []const u8) bool {
    if (expected.len != actual.len) return false;
    for (expected, actual) |e, v| if (!std.mem.eql(u8, e, v)) return false;
    return true;
}
test "independent membership oracle rejects missing and extra rows" {
    const expected = [_][]const u8{ "schema/a", "schema/b" };
    try std.testing.expect(exact(&expected, &expected));
    try std.testing.expect(!exact(&expected, &.{"schema/a"}));
    try std.testing.expect(!exact(&expected, &.{ "schema/a", "schema/b", "schema/extra" }));
}
test "collection pages union independently expected >200 escaped memberships amid newer writes" {
    var fixture = Fixture.init(); defer fixture.deinit();
    var expected: [205][]u8 = undefined;
    var made: usize = 0;
    defer for (expected[0..made]) |key| a.free(key);
    for (0..205) |i| {
        const name = try std.fmt.allocPrint(a, "group/{d:0>3}", .{i}); defer a.free(name);
        expected[i] = try std.fmt.allocPrint(a, "schema/group%2F{d:0>3}", .{i}); made += 1;
        if (i % 3 == 0) try fixture.schema(name);
        if (i % 3 != 0 or i == 0) try fixture.doc(name, "id/escaped", i % 3 == 2);
    }
    var snapshot = try fixture.snapshot(); defer snapshot.deinit();
    try fixture.doc("unexpected-new", "x", false);
    var after: ?[]u8 = null; defer if (after) |key| a.free(key);
    var seen: usize = 0;
    while (true) {
        var page = try inventory.collectionPage(a, &snapshot, .{ .branch_id = 1, .after_key = after }, .{}); defer page.deinit();
        for (page.rows.items) |row| {
            try std.testing.expect(seen < expected.len);
            try std.testing.expectEqualStrings(expected[seen], row.key);
            try std.testing.expectEqual(seen % 3 == 0, row.schema_present);
            try std.testing.expectEqual(seen % 3 != 0 or seen == 0, row.documents_present);
            seen += 1;
        }
        if (after) |key| a.free(key); after = null;
        if (page.complete) { try std.testing.expect(page.continuation == null); break; }
        try std.testing.expect(page.rows.items.len > 0);
        after = try a.dupe(u8, page.continuation.?);
    }
    try std.testing.expectEqual(expected.len, seen);
    var fresh = try fixture.snapshot(); defer fresh.deinit();
    var extras = try inventory.collectionPage(a, &fresh, .{ .branch_id = 1, .after_key = expected[204] }, .{}); defer extras.deinit();
    try std.testing.expectEqualStrings("schema/unexpected-new", extras.rows.items[0].key);
}
test "collection order deduplicates a a- a/b and owns flags and names after release" {
    var fixture = Fixture.init(); defer fixture.deinit();
    for ([_][]const u8{ "a", "a-", "a/b" }) |name| { try fixture.schema(name); try fixture.doc(name, "id", false); }
    var snapshot = try fixture.snapshot();
    var page = try inventory.collectionPage(a, &snapshot, .{ .branch_id = 1 }, .{}); defer page.deinit();
    snapshot.deinit();
    const expected = [_][]const u8{ "schema/a", "schema/a%2Fb", "schema/a-" };
    try std.testing.expectEqual(expected.len, page.rows.items.len);
    for (page.rows.items, expected) |row, key| { try std.testing.expectEqualStrings(key, row.key); try std.testing.expect(row.schema_present and row.documents_present); }
    try std.testing.expectEqualStrings("a/b", page.rows.items[1].collection);
    try std.testing.expect(page.complete);
}
test "collection exact byte row visit and empty boundaries" {
    var fixture = Fixture.init(); defer fixture.deinit();
    var empty = try fixture.snapshot(); defer empty.deinit();
    var empty_page = try inventory.collectionPage(a, &empty, .{ .branch_id = 1 }, .{ .max_bytes = 0 }); defer empty_page.deinit();
    try std.testing.expect(empty_page.complete and empty_page.rows.items.len == 0);
    try fixture.schema("a"); try fixture.schema("b");
    var snapshot = try fixture.snapshot(); defer snapshot.deinit();
    var first = try inventory.collectionPage(a, &snapshot, .{ .branch_id = 1 }, .{ .max_rows = 1, .max_bytes = 17, .max_visited = 2 }); defer first.deinit();
    try std.testing.expect(!first.complete); try std.testing.expectEqualStrings("schema/a", first.continuation.?);
    var last = try inventory.collectionPage(a, &snapshot, .{ .branch_id = 1, .after_key = first.continuation }, .{ .max_bytes = 9 }); defer last.deinit();
    try std.testing.expect(last.complete and last.continuation == null); try std.testing.expectEqualStrings("schema/b", last.rows.items[0].key);
    try std.testing.expectError(error.ResponseTooLarge, inventory.collectionPage(a, &snapshot, .{ .branch_id = 1 }, .{ .max_bytes = 16 }));
    try std.testing.expectError(error.LimitExceeded, inventory.collectionPage(a, &snapshot, .{ .branch_id = 1 }, .{ .max_visited = 1 }));
}
test "collection malformed protected canonical envelope and schema cases refuse" {
    const cases = [_]struct { key: []const u8, value: []const u8 }{
        .{ .key = "schema/_secret", .value = "{}" }, .{ .key = "schema/a%2fb", .value = "{}" },
        .{ .key = "schema/a", .value = "{}" }, .{ .key = "document/a/id", .value = "{}" },
        .{ .key = "document/_secret/id", .value = "{}" },
    };
    for (cases) |case| {
        var fixture = Fixture.init(); defer fixture.deinit(); try fixture.put(case.key, case.value);
        var snapshot = try fixture.snapshot(); defer snapshot.deinit();
        if (inventory.collectionPage(a, &snapshot, .{ .branch_id = 1 }, .{})) |result| { var page = result; page.deinit(); return error.ExpectedRefusal; } else |_| {}
    }
    var fixture = Fixture.init(); defer fixture.deinit(); try fixture.doc("a", "id", false);
    try fixture.put("document/a/other", fixture.map.get("document/a/id").?);
    var snapshot = try fixture.snapshot(); defer snapshot.deinit();
    try std.testing.expectError(error.DocumentIdentityMismatch, inventory.collectionPage(a, &snapshot, .{ .branch_id = 1 }, .{}));
}
test "relation pages independently enumerate >200 authoritative edges without indexes" {
    var fixture = Fixture.init(); defer fixture.deinit(); try fixture.endpoints();
    for (0..205) |i| { const id = try std.fmt.allocPrint(a, "edge/{d:0>3}", .{i}); defer a.free(id); try fixture.edge(id); }
    var snapshot = try fixture.snapshot(); defer snapshot.deinit(); try fixture.edge("new");
    var after: ?[]u8 = null; defer if (after) |key| a.free(key);
    var seen: usize = 0;
    while (true) {
        var page = try inventory.relationPage(a, &snapshot, .{ .branch_id = 1, .after_key = after }, .{}); defer page.deinit();
        for (page.rows.items) |row| {
            const expected = try std.fmt.allocPrint(a, "relation/edge/{d:0>3}", .{seen}); defer a.free(expected);
            try std.testing.expectEqualStrings(expected, row.key);
            try std.testing.expectEqualStrings(snapshot.get(expected).?, row.encoded); seen += 1;
        }
        if (after) |key| a.free(key); after = null;
        if (page.complete) break;
        try std.testing.expect(page.rows.items.len > 0); after = try a.dupe(u8, page.continuation.?);
    }
    try std.testing.expectEqual(@as(usize, 205), seen);
    var view = try rural.graph_relations.VerifiedView.init(a, &snapshot); defer view.deinit();
    try std.testing.expectEqual(@as(usize, 205), view.edges.items.len);
}
test "relation exact bytes visit and owned continuation survive snapshot release" {
    var fixture = Fixture.init(); defer fixture.deinit(); try fixture.endpoints(); try fixture.edge("a"); try fixture.edge("b");
    var snapshot = try fixture.snapshot();
    const row_bytes = "relation/a".len + snapshot.get("relation/a").?.len;
    var first = try inventory.relationPage(a, &snapshot, .{ .branch_id = 1 }, .{ .max_bytes = row_bytes + "relation/a".len, .max_visited = 2 }); defer first.deinit();
    var last = try inventory.relationPage(a, &snapshot, .{ .branch_id = 1, .after_key = first.continuation }, .{ .max_bytes = row_bytes, .max_visited = 2 }); defer last.deinit();
    try std.testing.expect(last.complete and last.continuation == null);
    try std.testing.expectError(error.LimitExceeded, inventory.relationPage(a, &snapshot, .{ .branch_id = 1 }, .{ .max_rows = 1, .max_visited = 1 }));
    try std.testing.expectError(error.ResponseTooLarge, inventory.relationPage(a, &snapshot, .{ .branch_id = 1 }, .{ .max_bytes = row_bytes - 1 }));
    snapshot.deinit(); try std.testing.expectEqualStrings("relation/a", first.rows.items[0].key); try std.testing.expectEqualStrings("relation/a", first.continuation.?);
}
test "relation pager rejects malformed properties and endpoints without changing old graph properties semantics" {
    var fixture = Fixture.init(); defer fixture.deinit(); try fixture.endpoints();
    const prefix = "{\"id\":\"a\",\"from\":\"document/nodes/a\",\"to\":\"document/nodes/b\",\"kind\":\"link\",\"properties\":";
    try fixture.put("relation/a", prefix ++ "null}");
    var old = try fixture.snapshot(); defer old.deinit();
    var view = try rural.graph_relations.VerifiedView.init(a, &old); defer view.deinit();
    try std.testing.expectError(error.InvalidRelationRecord, inventory.relationPage(a, &old, .{ .branch_id = 1 }, .{}));
    for ([_][]const u8{ "{}", prefix ++ "{},\"properties\":{}}", "{\"id\":\"wrong\",\"from\":\"document/nodes/a\",\"to\":\"document/nodes/b\",\"kind\":\"link\",\"properties\":{}}" }) |value| {
        try fixture.put("relation/a", value); var snapshot = try fixture.snapshot(); defer snapshot.deinit();
        try std.testing.expectError(error.InvalidRelationRecord, inventory.relationPage(a, &snapshot, .{ .branch_id = 1 }, .{}));
    }
    try fixture.edge("a"); try fixture.doc("nodes", "b", true);
    var deleted = try fixture.snapshot(); defer deleted.deinit();
    try std.testing.expectError(error.InvalidRelationRecord, inventory.relationPage(a, &deleted, .{ .branch_id = 1 }, .{}));
    try fixture.put("relation/a", "{\"id\":\"a\",\"from\":\"document/missing/a\",\"to\":\"document/nodes/a\",\"kind\":\"link\",\"properties\":{}}");
    var missing = try fixture.snapshot(); defer missing.deinit();
    try std.testing.expectError(error.InvalidRelationRecord, inventory.relationPage(a, &missing, .{ .branch_id = 1 }, .{}));
}
const Cancel = struct {
    calls: usize = 0, fail_at: usize,
    fn check(context: ?*anyopaque) anyerror!void {
        const self: *Cancel = @ptrCast(@alignCast(context.?)); self.calls += 1;
        if (self.calls == self.fail_at) return error.Canceled;
    }
};
fn allocations(allocator: std.mem.Allocator, snapshot: *const rural.state_engine.Snapshot, relation: bool) !void {
    if (relation) { var page = try inventory.relationPage(allocator, snapshot, .{ .branch_id = 1 }, .{ .max_rows = 1 }); defer page.deinit(); }
    else { var page = try inventory.collectionPage(allocator, snapshot, .{ .branch_id = 1 }, .{ .max_rows = 1 }); defer page.deinit(); }
}
test "inventory branches continuations caps cancellation and all allocation failures" {
    var fixture = Fixture.init(); defer fixture.deinit(); try fixture.endpoints(); try fixture.edge("a"); try fixture.edge("b");
    var snapshot = try fixture.snapshot(); defer snapshot.deinit();
    for ([_]u64{ 0, 2, 3 }) |branch| {
        try std.testing.expectError(error.InvalidBranch, inventory.collectionPage(a, &snapshot, .{ .branch_id = branch }, .{}));
        try std.testing.expectError(error.InvalidBranch, inventory.relationPage(a, &snapshot, .{ .branch_id = branch }, .{}));
    }
    for ([_]inventory.Limits{ .{ .max_rows = 0 }, .{ .max_rows = 201 }, .{ .max_bytes = 65537 }, .{ .max_visited = 0 }, .{ .max_visited = 100001 } }) |limits| {
        try std.testing.expectError(error.LimitExceeded, inventory.collectionPage(a, &snapshot, .{ .branch_id = 1 }, limits));
        try std.testing.expectError(error.LimitExceeded, inventory.relationPage(a, &snapshot, .{ .branch_id = 1 }, limits));
    }
    try std.testing.expectError(error.InvalidContinuation, inventory.collectionPage(a, &snapshot, .{ .branch_id = 1, .after_key = "schema/_private" }, .{}));
    try std.testing.expectError(error.InvalidContinuation, inventory.relationPage(a, &snapshot, .{ .branch_id = 1, .after_key = "relation/" }, .{}));
    for ([_]bool{ false, true }) |relation| {
        var probe = Cancel{ .fail_at = std.math.maxInt(usize) };
        const limits: inventory.Limits = .{ .max_rows = 1, .budget = .{ .context = &probe, .checkpoint = Cancel.check } };
        if (relation) { var page = try inventory.relationPage(a, &snapshot, .{ .branch_id = 1 }, limits); page.deinit(); }
        else { var page = try inventory.collectionPage(a, &snapshot, .{ .branch_id = 1 }, limits); page.deinit(); }
        for (1..probe.calls + 1) |fail_at| {
            var cancel = Cancel{ .fail_at = fail_at }; const canceled: inventory.Limits = .{ .max_rows = 1, .budget = .{ .context = &cancel, .checkpoint = Cancel.check } };
            if (relation) try std.testing.expectError(error.Canceled, inventory.relationPage(a, &snapshot, .{ .branch_id = 1 }, canceled))
            else try std.testing.expectError(error.Canceled, inventory.collectionPage(a, &snapshot, .{ .branch_id = 1 }, canceled));
        }
        try std.testing.checkAllAllocationFailures(a, allocations, .{ &snapshot, relation });
    }
}

test "terminal collection union fits exactly without any intermediate continuation reserve" {
    var fixture = Fixture.init(); defer fixture.deinit();
    try fixture.schema("a" ** 160); try fixture.schema("z");
    var snapshot = try fixture.snapshot(); defer snapshot.deinit();
    // Independent arithmetic: schema/ + 160-byte key name + decoded name = 327;
    // schema/z + z = 9. No continuation exists for this complete two-row union.
    var page = try inventory.collectionPage(a, &snapshot, .{ .branch_id = 1 }, .{ .max_rows = 2, .max_bytes = 336 }); defer page.deinit();
    try std.testing.expect(page.complete and page.continuation == null);
    try std.testing.expectEqual(@as(usize, 2), page.rows.items.len);
    try std.testing.expectEqualStrings("a" ** 160, page.rows.items[0].collection);
    try std.testing.expectEqualStrings("z", page.rows.items[1].collection);
}

test "terminal relation union fits exactly without intermediate continuation reserve" {
    var fixture = Fixture.init(); defer fixture.deinit();
    try fixture.doc("n", "a", false); try fixture.doc("n", "b", false);
    const long_id = "a" ** 160;
    const long_key = "relation/" ++ long_id;
    const long_record = "{\"id\":\"" ++ long_id ++ "\",\"from\":\"document/n/a\",\"to\":\"document/n/b\",\"kind\":\"l\",\"properties\":{}}";
    const short_record = "{\"id\":\"z\",\"from\":\"document/n/a\",\"to\":\"document/n/b\",\"kind\":\"l\",\"properties\":{}}";
    // Literal independent framing arithmetic: 407 + 89 = 496 terminal bytes.
    try std.testing.expectEqual(@as(usize, 407), long_key.len + long_record.len);
    try std.testing.expectEqual(@as(usize, 89), "relation/z".len + short_record.len);
    try fixture.put(long_key, long_record); try fixture.put("relation/z", short_record);
    var snapshot = try fixture.snapshot(); defer snapshot.deinit();
    var page = try inventory.relationPage(a, &snapshot, .{ .branch_id = 1 }, .{ .max_rows = 2, .max_bytes = 496 }); defer page.deinit();
    try std.testing.expect(page.complete and page.continuation == null);
    try std.testing.expectEqual(@as(usize, 2), page.rows.items.len);
    try std.testing.expectEqualStrings(long_key, page.rows.items[0].key);
    try std.testing.expectEqualStrings("relation/z", page.rows.items[1].key);
}

fn trimAndRetry(allocator: std.mem.Allocator, snapshot: *const rural.state_engine.Snapshot) !void {
    var first = try inventory.relationPage(allocator, snapshot, .{ .branch_id = 1 }, .{ .max_rows = 2, .max_bytes = 496 }); defer first.deinit();
    // a (89) + long z (407) fills 496 raw bytes. A third edge makes
    // continuation necessary: drop long z and emit only a with its 10-byte key.
    try std.testing.expectEqual(@as(usize, 1), first.rows.items.len);
    try std.testing.expect(!first.complete);
    try std.testing.expectEqualStrings("relation/a", first.rows.items[0].key);
    try std.testing.expectEqualStrings("relation/a", first.continuation.?);
    try std.testing.expectEqual(@as(usize, 99), first.rows.items[0].key.len + first.rows.items[0].encoded.len + first.continuation.?.len);
    var last = try inventory.relationPage(allocator, snapshot, .{ .branch_id = 1, .after_key = first.continuation }, .{ .max_rows = 2, .max_bytes = 496 }); defer last.deinit();
    try std.testing.expect(last.complete and last.continuation == null);
    try std.testing.expectEqual(@as(usize, 2), last.rows.items.len);
    try std.testing.expectEqualStrings("relation/" ++ "z" ** 160, last.rows.items[0].key);
    try std.testing.expectEqualStrings("relation/~", last.rows.items[1].key);
    try std.testing.expectEqual(@as(usize, 496), last.rows.items[0].key.len + last.rows.items[0].encoded.len + last.rows.items[1].key.len + last.rows.items[1].encoded.len);
    // Exact independent sequence proves the trimmed edge is retried once.
    try std.testing.expectEqual(@as(usize, 3), first.rows.items.len + last.rows.items.len);
}
test "nonterminal relation trim retries exact union and rolls back every allocation failure" {
    var fixture = Fixture.init(); defer fixture.deinit();
    try fixture.doc("n", "a", false); try fixture.doc("n", "b", false);
    const long_id = "z" ** 160;
    const long_record = "{\"id\":\"" ++ long_id ++ "\",\"from\":\"document/n/a\",\"to\":\"document/n/b\",\"kind\":\"l\",\"properties\":{}}";
    try fixture.put("relation/a", "{\"id\":\"a\",\"from\":\"document/n/a\",\"to\":\"document/n/b\",\"kind\":\"l\",\"properties\":{}}");
    try fixture.put("relation/" ++ long_id, long_record);
    try fixture.put("relation/~", "{\"id\":\"~\",\"from\":\"document/n/a\",\"to\":\"document/n/b\",\"kind\":\"l\",\"properties\":{}}");
    var snapshot = try fixture.snapshot(); defer snapshot.deinit();
    try trimAndRetry(a, &snapshot);
    try std.testing.checkAllAllocationFailures(a, trimAndRetry, .{&snapshot});
}

fn boundedPath(allocator: std.mem.Allocator, snapshot: *const rural.state_engine.Snapshot, relation: bool, partial: bool, malformed: bool, budget: ?rural.query_execute.Budget) !void {
    const limits: inventory.Limits = .{ .max_rows = if (partial) 1 else 200, .budget = budget };
    if (relation) {
        if (inventory.relationPage(allocator, snapshot, .{ .branch_id = 1 }, limits)) |result| {
            var page = result; defer page.deinit(); try std.testing.expect(!malformed); try std.testing.expectEqual(!partial, page.complete);
        } else |err| switch (err) { error.OutOfMemory, error.Canceled => return err, else => { if (!malformed) return err; try std.testing.expect(err == error.InvalidRelationRecord); } }
    } else {
        if (inventory.collectionPage(allocator, snapshot, .{ .branch_id = 1 }, limits)) |result| {
            var page = result; defer page.deinit(); try std.testing.expect(!malformed); try std.testing.expectEqual(!partial, page.complete);
        } else |err| switch (err) { error.OutOfMemory, error.Canceled => return err, else => { if (!malformed) return err; try std.testing.expect(err == error.InvalidDefinition); } }
    }
}
test "terminal partial and malformed inventory paths sweep allocation and cancellation ownership" {
    for ([_]bool{ false, true }) |relation| {
        for (0..3) |path| {
            var fixture = Fixture.init(); defer fixture.deinit();
            try fixture.endpoints(); try fixture.schema("empty"); try fixture.edge("a"); try fixture.edge("b");
            const malformed = path == 2;
            if (malformed) {
                if (relation) try fixture.put("relation/a", "{}") else try fixture.put("schema/empty", "{\"format\":\"3\",\"id\":\"s\",\"version\":\"0\",\"fields\":[]}");
            }
            var snapshot = try fixture.snapshot(); defer snapshot.deinit();
            const partial = path == 1;
            try std.testing.checkAllAllocationFailures(a, boundedPath, .{ &snapshot, relation, partial, malformed, @as(?rural.query_execute.Budget, null) });
            var probe = Cancel{ .fail_at = std.math.maxInt(usize) };
            try boundedPath(a, &snapshot, relation, partial, malformed, .{ .context = &probe, .checkpoint = Cancel.check });
            for (1..probe.calls + 1) |fail_at| {
                var cancel = Cancel{ .fail_at = fail_at };
                try std.testing.expectError(error.Canceled, boundedPath(a, &snapshot, relation, partial, malformed, .{ .context = &cancel, .checkpoint = Cancel.check }));
            }
        }
    }
}
fn manyTrim(allocator: std.mem.Allocator, snapshot: *const rural.state_engine.Snapshot, budget: ?rural.query_execute.Budget) !void {
    const expected = [_][]const u8{ "relation/a", "relation/b", "relation/" ++ "z" ** 160, "relation/~", "relation/~~" };
    var after: ?[]u8 = null; defer if (after) |key| allocator.free(key);
    var seen: usize = 0; var pages: usize = 0;
    while (true) {
        var page = try inventory.relationPage(allocator, snapshot, .{ .branch_id = 1, .after_key = after }, .{ .max_rows = 3, .max_bytes = 585, .budget = budget }); defer page.deinit();
        var owned: usize = if (page.continuation) |key| key.len else 0;
        for (page.rows.items) |row| { try std.testing.expect(seen < expected.len); try std.testing.expectEqualStrings(expected[seen], row.key); seen += 1; owned += row.key.len + row.encoded.len; }
        try std.testing.expect(owned <= 585); pages += 1;
        if (after) |key| allocator.free(key); after = null;
        if (page.complete) { try std.testing.expect(page.continuation == null); break; }
        try std.testing.expect(page.rows.items.len > 0);
        try std.testing.expectEqualStrings(page.rows.items[page.rows.items.len - 1].key, page.continuation.?);
        after = try allocator.dupe(u8, page.continuation.?);
        try std.testing.expect(pages < 4);
    }
    try std.testing.expectEqual(expected.len, seen); try std.testing.expectEqual(@as(usize, 3), pages);
}
test "several-key trimmed pages preserve exact union under all allocation and cancellation failures" {
    var fixture = Fixture.init(); defer fixture.deinit(); try fixture.doc("n", "a", false); try fixture.doc("n", "b", false);
    for ([_][]const u8{ "a", "b", "z" ** 160, "~", "~~" }) |id| {
        const key = try std.fmt.allocPrint(a, "relation/{s}", .{id}); defer a.free(key);
        const record = try std.fmt.allocPrint(a, "{{\"id\":\"{s}\",\"from\":\"document/n/a\",\"to\":\"document/n/b\",\"kind\":\"l\",\"properties\":{{}}}}", .{id}); defer a.free(record);
        try fixture.put(key, record);
    }
    var snapshot = try fixture.snapshot(); defer snapshot.deinit();
    try std.testing.checkAllAllocationFailures(a, manyTrim, .{ &snapshot, @as(?rural.query_execute.Budget, null) });
    var probe = Cancel{ .fail_at = std.math.maxInt(usize) }; try manyTrim(a, &snapshot, .{ .context = &probe, .checkpoint = Cancel.check });
    for (1..probe.calls + 1) |fail_at| { var cancel = Cancel{ .fail_at = fail_at }; try std.testing.expectError(error.Canceled, manyTrim(a, &snapshot, .{ .context = &cancel, .checkpoint = Cancel.check })); }
}
test "cross-identity endpoint refuses while absent indexes remain enumerable" {
    var fixture = Fixture.init(); defer fixture.deinit(); try fixture.endpoints(); try fixture.edge("a");
    var valid = try fixture.snapshot(); defer valid.deinit();
    var page = try inventory.relationPage(a, &valid, .{ .branch_id = 1 }, .{ .max_rows = 200, .max_bytes = 65536, .max_visited = 100000 }); defer page.deinit();
    try std.testing.expect(page.complete and page.rows.items.len == 1);
    try fixture.put("document/nodes/a", fixture.map.get("document/nodes/b").?);
    var corrupt = try fixture.snapshot(); defer corrupt.deinit();
    try std.testing.expectError(error.InvalidRelationRecord, inventory.relationPage(a, &corrupt, .{ .branch_id = 1 }, .{}));
    var empty_fixture = Fixture.init(); defer empty_fixture.deinit(); var empty = try empty_fixture.snapshot(); defer empty.deinit();
    for ([_]usize{ 0, 1, 65536 }) |cap| {
        var ep = try inventory.relationPage(a, &empty, .{ .branch_id = 1 }, .{ .max_bytes = cap, .max_rows = 1, .max_visited = 1 }); defer ep.deinit(); try std.testing.expect(ep.complete);
    }
    for ([_]usize{ 0, 1 }) |cap| try std.testing.expectError(error.ResponseTooLarge, inventory.relationPage(a, &valid, .{ .branch_id = 1 }, .{ .max_bytes = cap }));
}
