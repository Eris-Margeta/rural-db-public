const std = @import("std");
const rural = @import("rural");
const catalog = rural.schema_catalog;
const definition: rural.document_schema.Definition = .{ .id = "item", .version = 1, .fields = &.{.{ .name = "n", .primitive = .integer, .required = true, .unique = true, .min = std.math.minInt(i64), .max = std.math.maxInt(i64) }} };

fn roundtrip(allocator: std.mem.Allocator) !void {
    const bytes = try catalog.encode(allocator, definition);
    defer allocator.free(bytes);
    var arena = std.heap.ArenaAllocator.init(allocator);
    defer arena.deinit();
    const loaded = try catalog.decode(arena.allocator(), bytes);
    try std.testing.expectEqualDeep(definition, loaded);
}
test "catalog roundtrip exact signed limits and every allocation failure" {
    try roundtrip(std.testing.allocator);
    try std.testing.checkAllAllocationFailures(std.testing.allocator, roundtrip, .{});
}
test "catalog keys validate collections and escape slash injectively" {
    const address = try catalog.key(std.testing.allocator, "a/b");
    defer std.testing.allocator.free(address);
    try std.testing.expectEqualStrings("schema/a%2Fb", address);
    try std.testing.expectError(error.InvalidIdentifier, catalog.key(std.testing.allocator, "a%2Fb"));
    try std.testing.expectError(error.ReservedNamespace, catalog.key(std.testing.allocator, "schemas"));
}
test "catalog rejects unknown duplicate malformed and contradictory definitions" {
    const cases = [_][]const u8{
        "{\"format\":\"3\",\"id\":\"s\",\"version\":\"1\",\"fields\":[],\"extra\":true}",
        "{\"format\":\"3\",\"id\":\"s\",\"id\":\"s\",\"version\":\"1\",\"fields\":[]}",
        "{\"format\":\"3\",\"id\":\"s\",\"version\":1,\"fields\":[]}",
        "{\"format\":\"3\",\"id\":\"s\",\"version\":\"0\",\"fields\":[]}",
        "{\"format\":\"3\",\"id\":\"s\",\"version\":\"02\",\"fields\":[]}",
        "{\"format\":\"3\",\"id\":\"s\",\"version\":\"1\",\"fields\":[{\"name\":\"n\",\"primitive\":\"integer\",\"min\":\"2\",\"max\":\"1\"}]}",
        "{\"format\":\"3\",\"id\":\"s\",\"version\":\"1\",\"fields\":[{\"name\":\"n\",\"primitive\":\"string\",\"max_len\":\"01\"}]}",
        "{\"format\":\"3\",\"id\":\"s\",\"version\":\"1\",\"fields\":[{\"name\":\"n\",\"primitive\":\"integer\",\"min\":\"9223372036854775808\"}]}",
        "{\"format\":\"3\",\"id\":\"s\",\"version\":\"1\",\"fields\":[{\"name\":\"n\",\"primitive\":\"integer\"},{\"name\":\"n\",\"primitive\":\"integer\"}]}",
    };
    for (cases) |bytes| {
        var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
        defer arena.deinit();
        if (catalog.decode(arena.allocator(), bytes)) |_| return error.AcceptedInvalidDefinition else |_| {}
    }
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const oversized = try arena.allocator().alloc(u8, catalog.max_bytes + 1);
    try std.testing.expectError(error.SchemaTooLarge, catalog.decode(arena.allocator(), oversized));
    const fields = [_]rural.document_schema.Field{.{ .name = "a", .primitive = .string }} ** 257;
    try std.testing.expectError(error.InvalidDefinition, catalog.encode(arena.allocator(), .{ .id = "s", .version = 1, .fields = &fields }));
}
test "catalog persists in data snapshot and decoded arena survives snapshot release" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const options: rural.database.Options = .{ .journal = .{ .max_payload = 128 * 1024, .max_log_bytes = 1024 * 1024 } };
    var db = try rural.database.Database.open(std.testing.allocator, std.testing.io, tmp.dir, "catalog", options);
    defer db.close();
    const bytes = try catalog.encode(std.testing.allocator, definition);
    defer std.testing.allocator.free(bytes);
    const command: rural.state_engine.Command = .{ .batch = .{ .branch_id = 1, .expected_head = 0, .mutations = &.{.{ .create = .{ .key = "schema/items", .value = bytes } }} } };
    _ = try db.transact(db.store_id, .{ .receipt_epoch = (try db.status()).receipt_epoch, .context = (try db.status()).context, .request_id = .{91} ** 16, .request_hash = rural.state_engine.Engine.hashCommand(command), .command = command });
    db.close();
    var reopened = try rural.database.Database.open(std.testing.allocator, std.testing.io, tmp.dir, "catalog", options);
    defer reopened.close();
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const loaded = loaded: {
        var snapshot = try reopened.snapshot(1, (try reopened.status()).context);
        defer snapshot.deinit();
        try std.testing.expectError(error.SchemaNotFound, catalog.load(arena.allocator(), &snapshot, "missing"));
        break :loaded try catalog.load(arena.allocator(), &snapshot, "items");
    };
    reopened.close();
    try std.testing.expectEqualDeep(definition, loaded);
}
test "catalog decoder enforces field count and optional string length bounds" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const allocator = arena.allocator();
    const field = "{\"name\":\"n\",\"primitive\":\"string\"}";
    var list: std.Io.Writer.Allocating = .init(allocator);
    defer list.deinit();
    try list.writer.writeAll("{\"format\":\"3\",\"id\":\"s\",\"version\":\"1\",\"fields\":[");
    for (0..257) |i| {
        if (i != 0) try list.writer.writeAll(",");
        try list.writer.writeAll(field);
    }
    try list.writer.writeAll("]}");
    try std.testing.expectError(error.ValidationLimitExceeded, catalog.decode(allocator, list.written()));
    const loaded = try catalog.decode(allocator, "{\"format\":\"3\",\"id\":\"s\",\"version\":\"1\",\"fields\":[{\"name\":\"n\",\"primitive\":\"string\",\"max_len\":\"0\"}]}");
    try std.testing.expectEqual(@as(?usize, 0), loaded.fields[0].max_len);
    try std.testing.expect(!loaded.fields[0].required and !loaded.fields[0].nullable and !loaded.fields[0].unique);
}
test "catalog canonical format retains unknown critical descriptors" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const loaded = try catalog.decode(arena.allocator(), "{\"format\":\"3\",\"id\":\"item\",\"version\":\"1\",\"fields\":[{\"name\":\"n\",\"primitive\":\"integer\",\"semantic\":{\"role\":\"future\",\"critical\":true}}]}");
    try std.testing.expectEqualStrings("item", loaded.id);
}
test "catalog canonical golden bytes and invalid edition rejection" {
    var known_arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer known_arena.deinit();
    const known = try catalog.decode(known_arena.allocator(), "{\"format\":\"3\",\"id\":\"x\",\"version\":\"1\",\"fields\":[]}");
    try std.testing.expectEqualStrings("x", known.id);
    try std.testing.expectEqual(@as(u64, 1), known.version);
    try std.testing.expectEqual(@as(usize, 0), known.fields.len);
    const bytes = try catalog.encode(std.testing.allocator, .{ .id = "x", .version = 1, .fields = &.{.{ .name = "title", .primitive = .string }} });
    defer std.testing.allocator.free(bytes);
    try std.testing.expectEqualStrings("{\"format\":\"3\",\"id\":\"x\",\"version\":\"1\",\"fields\":[{\"name\":\"title\",\"primitive\":\"string\",\"required\":false,\"nullable\":false,\"unique\":false}]}", bytes);
    for ([_][]const u8{
        "{\"id\":\"x\",\"version\":\"1\",\"fields\":[{\"name\":\"title\",\"primitive\":\"string\",\"semantic\":null}]}",
        "{\"format\":\"4\",\"id\":\"x\",\"version\":\"1\",\"fields\":[]}",
        "{\"format\":null,\"id\":\"x\",\"version\":\"1\",\"fields\":[]}",
    }) |raw| {
        var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
        defer arena.deinit();
        if (catalog.decode(arena.allocator(), raw)) |_| return error.AcceptedInvalidDefinition else |_| {}
    }
}
fn semanticRoundtrip(a: std.mem.Allocator) !void {
    const semantic_definition: rural.document_schema.Definition = .{ .id = "x", .version = 1, .fields = &.{.{ .name = "n", .primitive = .integer, .semantic = .{ .role = "Čarolija", .critical = true } }} };
    const bytes = try catalog.encode(a, semantic_definition);
    defer a.free(bytes);
    var arena = std.heap.ArenaAllocator.init(a);
    defer arena.deinit();
    const loaded = try catalog.decode(arena.allocator(), bytes);
    try std.testing.expectEqualDeep(semantic_definition, loaded);
    try std.testing.expectError(error.UnsupportedCriticalSemantics, rural.document_schema.requireWritable(loaded));
}
test "catalog semantics roundtrip with allocation failures" {
    try semanticRoundtrip(std.testing.allocator);
    try std.testing.checkAllAllocationFailures(std.testing.allocator, semanticRoundtrip, .{});
}


test "canonical catalog edition three covers shallow and semantic definitions" {
    for ([_]rural.document_schema.Definition{
        .{ .id = "plain", .version = 1, .fields = &.{.{ .name = "value", .primitive = .object }} },
        .{ .id = "semantic", .version = 1, .fields = &.{.{ .name = "value", .primitive = .integer, .semantic = .{ .role = "quantity", .critical = true } }} },
    }) |input| {
        const encoded = try catalog.encode(std.testing.allocator, input);
        defer std.testing.allocator.free(encoded);
        var parsed = try std.json.parseFromSlice(std.json.Value, std.testing.allocator, encoded, .{});
        defer parsed.deinit();
        try std.testing.expectEqualStrings("3", (parsed.value.object.get("format") orelse return error.MissingCanonicalFormat).string);
        var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
        defer arena.deinit();
        try std.testing.expectEqualDeep(input, try catalog.decode(arena.allocator(), encoded));
    }
}

test "obsolete catalog editions refuse without changing retained snapshot bytes" {
    const old = [_][]const u8{
        "{\"id\":\"s\",\"version\":\"1\",\"fields\":[]}",
        "{\"format\":\"2\",\"id\":\"s\",\"version\":\"1\",\"fields\":[]}",
    };
    for (old) |encoded| {
        var tmp = std.testing.tmpDir(.{});
        defer tmp.cleanup();
        const options: rural.database.Options = .{ .journal = .{ .max_payload = 128 * 1024, .max_log_bytes = 1024 * 1024 } };
        var db = try rural.database.Database.open(std.testing.allocator, std.testing.io, tmp.dir, "old-catalog", options);
        defer db.close();
        const command: rural.state_engine.Command = .{ .batch = .{ .branch_id = 1, .expected_head = 0, .mutations = &.{.{ .create = .{ .key = "schema/items", .value = encoded } }} } };
        const request_id: rural.state_engine.RequestId = .{92} ** 16;
        _ = try db.transact(db.store_id, .{ .receipt_epoch = (try db.status()).receipt_epoch, .context = (try db.status()).context, .request_id = request_id, .request_hash = rural.state_engine.Engine.hashCommand(command), .command = command });
        db.close();
        db = try rural.database.Database.open(std.testing.allocator, std.testing.io, tmp.dir, "old-catalog", options);
        const before = try db.status();
        const receipt_before = (try db.receipt(db.store_id, (try db.status()).receipt_epoch, request_id, before.context)).?;
        const journal_before = try tmp.dir.readFileAlloc(std.testing.io, "old-catalog/journal.log", std.testing.allocator, .limited(1024 * 1024));
        defer std.testing.allocator.free(journal_before);
        var snapshot = try db.snapshot(1, before.context);
        defer snapshot.deinit();
        var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
        defer arena.deinit();
        try std.testing.expectError(error.InvalidDefinition, catalog.load(arena.allocator(), &snapshot, "items"));
        try std.testing.expectEqualStrings(encoded, snapshot.get("schema/items").?);
        try std.testing.expectEqual(before.sequence, (try db.status()).sequence);
        try std.testing.expectEqualDeep(receipt_before, (try db.receipt(db.store_id, (try db.status()).receipt_epoch, request_id, before.context)).?);
        const journal_after = try tmp.dir.readFileAlloc(std.testing.io, "old-catalog/journal.log", std.testing.allocator, .limited(1024 * 1024));
        defer std.testing.allocator.free(journal_after);
        try std.testing.expectEqualSlices(u8, journal_before, journal_after);
    }
}
