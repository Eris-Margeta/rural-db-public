//! Independent finite reference facts. No production key/serialization helpers.
const std = @import("std");
const rural = @import("rural");
const a = std.testing.allocator;
const Snapshot = rural.state_engine.Snapshot;
const Fact = struct { key: []const u8, encoded: []const u8 };
const Model = struct {
    facts: [256]Fact = undefined,
    len: usize = 0,
    fn put(self: *Model, fact: Fact) void {
        var i: usize = 0;
        while (i < self.len and std.mem.order(u8, self.facts[i].key, fact.key) == .lt) : (i += 1) {}
        if (i < self.len and std.mem.eql(u8, self.facts[i].key, fact.key)) { self.facts[i] = fact; return; }
        std.debug.assert(self.len < self.facts.len);
        var j = self.len;
        while (j > i) : (j -= 1) self.facts[j] = self.facts[j - 1];
        self.facts[i] = fact; self.len += 1;
    }
    fn remove(self: *Model, key: []const u8) void {
        for (self.facts[0..self.len], 0..) |fact, i| if (std.mem.eql(u8, fact.key, key)) {
            for (i..self.len - 1) |j| self.facts[j] = self.facts[j + 1]; self.len -= 1; return;
        };
    }
};
const schema = "{\"format\":\"3\",\"id\":\"s\",\"version\":\"1\",\"fields\":[]}";
const doc_a = "{\"id\":\"p\",\"collection\":\"a\",\"schema_id\":\"s\",\"schema_version\":1,\"revision\":1,\"owner_id\":\"o\",\"scope_id\":\"s\",\"deleted\":false,\"body\":{\"exact\":9007199254740993}}";
const doc_a2 = "{\"id\":\"p\",\"collection\":\"a\",\"schema_id\":\"s\",\"schema_version\":1,\"revision\":2,\"owner_id\":\"o\",\"scope_id\":\"s\",\"deleted\":false,\"body\":{\"exact\":1.2300e+2}}";
const doc_b = "{\"id\":\"q\",\"collection\":\"b\",\"schema_id\":\"s\",\"schema_version\":1,\"revision\":1,\"owner_id\":\"o\",\"scope_id\":\"s\",\"deleted\":false,\"body\":{}}";
const dead_b = "{\"id\":\"q\",\"collection\":\"b\",\"schema_id\":\"s\",\"schema_version\":1,\"revision\":2,\"owner_id\":\"o\",\"scope_id\":\"s\",\"deleted\":true,\"body\":{}}";
const edge = "{\"id\":\"e\",\"from\":\"document/a/p\",\"to\":\"document/b/q\",\"kind\":\"link\",\"properties\":{\"exact\":9007199254740993},\"extra\":\"kept\"}";
fn commit(engine: *rural.state_engine.Engine, nonce: u64, command: rural.state_engine.Command) !void {
    var id: [16]u8 = .{0} ** 16; std.mem.writeInt(u64, id[0..8], nonce, .little);
    var prepared = try engine.prepare(.{
        .receipt_epoch = engine.receipt_epochs.active,
        .context = engine.currentContext(),
        .request_id = id,
        .request_hash = rural.state_engine.Engine.hashCommand(command),
        .command = command,
    });
    defer prepared.deinit();
    _ = try engine.commit(&prepared);
}
fn put(engine: *rural.state_engine.Engine, model: *Model, branch: u64, nonce: u64, fact: Fact) !void {
    try commit(engine, nonce, .{ .batch = .{ .branch_id = branch, .expected_head = try engine.branchHead(branch), .mutations = &.{.{ .put = .{ .key = fact.key, .value = fact.encoded } }} } }); model.put(fact);
}
fn oracle(expected: []const Fact, actual: []const Fact) bool {
    if (expected.len != actual.len) return false;
    for (expected, actual) |e, v| if (!std.mem.eql(u8, e.key, v.key) or !std.mem.eql(u8, e.encoded, v.encoded)) return false;
    return true;
}
fn compare(snapshot: *const Snapshot, model: *const Model, limit: usize) !void {
    // Independent schema membership model: document-only collections use the
    // literal document tuple's first component; no production codec is used.
    var collections: [256]struct { key: [487]u8, len: usize, schema_present: bool, documents_present: bool } = undefined;
    var count: usize = 0;
    for (model.facts[0..model.len]) |fact| {
        const is_schema = std.mem.startsWith(u8, fact.key, "schema/");
        const is_document = std.mem.startsWith(u8, fact.key, "document/");
        if (!is_schema and !is_document) continue;
        const suffix = if (is_schema) fact.key[7..] else fact.key[9..std.mem.indexOfScalarPos(u8, fact.key, 9, '/').?];
        var key: [487]u8 = undefined; @memcpy(key[0..7], "schema/"); @memcpy(key[7..][0..suffix.len], suffix);
        const len = 7 + suffix.len;
        var at: usize = 0;
        while (at < count and std.mem.order(u8, collections[at].key[0..collections[at].len], key[0..len]) == .lt) : (at += 1) {}
        if (at < count and std.mem.eql(u8, collections[at].key[0..collections[at].len], key[0..len])) {
            if (is_schema) collections[at].schema_present = true else collections[at].documents_present = true;
        } else {
            var j = count; while (j > at) : (j -= 1) collections[j] = collections[j - 1];
            collections[at] = .{ .key = key, .len = len, .schema_present = is_schema, .documents_present = is_document }; count += 1;
        }
    }
    var after: ?[]u8 = null; defer if (after) |key| a.free(key);
    var seen: usize = 0;
    while (true) {
        var page = try rural.snapshot_inventory.collectionPage(a, snapshot, .{ .branch_id = snapshot.branch_id, .after_key = after }, .{ .max_rows = limit }); defer page.deinit();
        for (page.rows.items) |row| {
            try std.testing.expect(seen < count); const expected = collections[seen];
            try std.testing.expectEqualStrings(expected.key[0..expected.len], row.key);
            try std.testing.expectEqual(expected.schema_present, row.schema_present); try std.testing.expectEqual(expected.documents_present, row.documents_present); seen += 1;
        }
        if (after) |key| a.free(key); after = null;
        if (page.complete) break;
        try std.testing.expect(page.rows.items.len > 0); after = try a.dupe(u8, page.continuation.?);
    }
    try std.testing.expectEqual(count, seen);
    // Raw records use the model's independently authored preserved byte values.
    var actual: [256]Fact = undefined; var actual_len: usize = 0;
    var arena = std.heap.ArenaAllocator.init(a);
    defer arena.deinit();
    const rows = arena.allocator();
    for (collections[0..count]) |collection| {
        // Fixed model names have no escapes. Boundary fixture uses literal items.
        const name = collection.key[7..collection.len];
        while (true) {
            var page = try rural.query_execute.documentPage(a, snapshot, .{ .branch_id = snapshot.branch_id, .collection = name, .after_key = after }, .{ .max_rows = limit }); defer page.deinit();
            for (page.rows.items) |row| {
                const key = try rows.dupe(u8, row.key);
                const encoded = try rows.dupe(u8, row.encoded);
                actual[actual_len] = .{ .key = key, .encoded = encoded }; actual_len += 1;
            }
            if (after) |key| a.free(key); after = null;
            if (page.complete) break;
            try std.testing.expect(page.rows.items.len > 0); after = try a.dupe(u8, page.continuation.?);
        }
    }
    while (true) {
        var page = try rural.snapshot_inventory.relationPage(a, snapshot, .{ .branch_id = snapshot.branch_id, .after_key = after }, .{ .max_rows = limit }); defer page.deinit();
        for (page.rows.items) |row| {
            const key = try rows.dupe(u8, row.key);
            const encoded = try rows.dupe(u8, row.encoded);
            actual[actual_len] = .{ .key = key, .encoded = encoded }; actual_len += 1;
        }
        if (after) |key| a.free(key); after = null;
        if (page.complete) break;
        try std.testing.expect(page.rows.items.len > 0); after = try a.dupe(u8, page.continuation.?);
    }
    var expected: [256]Fact = undefined; var expected_len: usize = 0;
    for (model.facts[0..model.len]) |fact| if (!std.mem.startsWith(u8, fact.key, "schema/")) { expected[expected_len] = fact; expected_len += 1; };
    try std.testing.expect(oracle(expected[0..expected_len], actual[0..actual_len]));
}
test "independent finite raw-byte oracle rejects missing extra duplicate reordered state" {
    const expected = [_]Fact{ .{ .key = "a", .encoded = "1" }, .{ .key = "b", .encoded = "2" } };
    try std.testing.expect(oracle(&expected, &expected));
    try std.testing.expect(!oracle(&expected, expected[0..1]));
    try std.testing.expect(!oracle(&expected, &.{ expected[0], expected[1], .{ .key = "extra", .encoded = "3" } }));
    try std.testing.expect(!oracle(&expected, &.{ expected[0], expected[0] }));
    try std.testing.expect(!oracle(&expected, &.{ expected[1], expected[0] }));
}
test "eight finite committed traces preserve independent model across tombstone relation deletion fork and old snapshots" {
    for (0..8) |trace| {
        var engine = try rural.state_engine.Engine.init(a, .{}); defer engine.deinit(); var model: Model = .{};
        const facts = [_]Fact{ .{ .key = "schema/a", .encoded = schema }, .{ .key = "schema/b", .encoded = schema }, .{ .key = "document/a/p", .encoded = doc_a }, .{ .key = "document/b/q", .encoded = doc_b }, .{ .key = "relation/e", .encoded = edge } };
        for (facts, 0..) |fact, i| try put(&engine, &model, 1, 1 + i, fact);
        var old = try engine.snapshot(1); defer old.deinit(); const old_model = model;
        try commit(&engine, 6, .{ .fork = .{ .source_branch_id = 1, .target_branch_id = 3, .expected_source_head = try engine.branchHead(1) } }); var child_model = model;
        if (trace & 1 != 0) try put(&engine, &model, 1, 7, .{ .key = "document/a/p", .encoded = doc_a2 });
        if (trace & 2 != 0) {
            try commit(&engine, 8, .{ .batch = .{ .branch_id = 1, .expected_head = try engine.branchHead(1), .mutations = &.{ .{ .delete = "relation/e" }, .{ .put = .{ .key = "document/b/q", .value = dead_b } } } } }); model.remove("relation/e"); model.put(.{ .key = "document/b/q", .encoded = dead_b });
        }
        if (trace & 4 != 0) try put(&engine, &child_model, 3, 9, .{ .key = "schema/c", .encoded = schema });
        var fresh = try engine.snapshot(1); defer fresh.deinit(); var child = try engine.snapshot(3); defer child.deinit();
        for ([_]usize{ 1, 2, 199, 200 }) |limit| { try compare(&old, &old_model, limit); try compare(&fresh, &model, limit); try compare(&child, &child_model, limit); }
    }
}
test "finite model >200 boundary fixture equals exact raw membership across partial pages" {
    var engine = try rural.state_engine.Engine.init(a, .{}); defer engine.deinit(); var model: Model = .{};
    var arena = std.heap.ArenaAllocator.init(a);
    defer arena.deinit();
    const fixture = arena.allocator();
    for (0..205) |i| {
        const key = try std.fmt.allocPrint(fixture, "document/items/id{d:0>3}", .{i});
        const bytes = try std.fmt.allocPrint(fixture, "{{\"id\":\"id{d:0>3}\",\"collection\":\"items\",\"schema_id\":\"s\",\"schema_version\":1,\"revision\":1,\"owner_id\":\"o\",\"scope_id\":\"s\",\"deleted\":false,\"body\":{{\"exact\":9007199254740993}}}}", .{i});
        try put(&engine, &model, 1, i + 1, .{ .key = key, .encoded = bytes });
    }
    var snapshot = try engine.snapshot(1); defer snapshot.deinit(); for ([_]usize{ 1, 2, 199, 200 }) |limit| try compare(&snapshot, &model, limit);
}
