const std = @import("std");
const rural = @import("rural");
const definition: rural.document_schema.Definition = .{ .id = "item", .version = 1, .fields = &.{.{ .name = "n", .primitive = .integer, .min = -2, .max = 10, .unique = true }} };

test "integer schema accepts JSON integer tokens and enforces exact range" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    for ([_][]const u8{ "{\"n\":-2}", "{\"n\":0}", "{\"n\":10}" }) |bytes| {
        const body = try rural.document.parseBody(arena.allocator(), bytes);
        try rural.document_schema.validate(definition, body);
    }
    const outside = try rural.document.parseBody(arena.allocator(), "{\"n\":11}");
    try std.testing.expectError(error.RangeOutOfRange, rural.document_schema.validate(definition, outside));
    for ([_][]const u8{ "{\"n\":1.0}", "{\"n\":1e0}", "{\"n\":9223372036854775808}" }) |bytes| {
        const body = try rural.document.parseBody(arena.allocator(), bytes);
        try std.testing.expectError(error.TypeMismatch, rural.document_schema.validate(definition, body));
    }
}

test "schema rejects contradictory and duplicate field definitions" {
    const body: std.json.Value = .{ .object = .{} };
    const cases = [_][]const rural.document_schema.Field{
        &.{ .{ .name = "n", .primitive = .integer }, .{ .name = "n", .primitive = .string } },
        &.{.{ .name = "n", .primitive = .integer, .min = 5, .max = 1 }},
        &.{.{ .name = "n", .primitive = .object, .unique = true }},
        &.{.{ .name = "n", .primitive = .string, .min = 1 }},
    };
    for (cases) |fields| try std.testing.expectError(error.InvalidDefinition, rural.document_schema.validate(.{ .id = "item", .version = 1, .fields = fields }, body));
}

fn fixture() !rural.state_engine.Engine {
    var engine = try rural.state_engine.Engine.init(std.testing.allocator, .{});
    errdefer engine.deinit();
    const command: rural.state_engine.Command = .{ .batch = .{ .branch_id = 1, .expected_head = 0, .mutations = &.{.{ .put = .{
        .key = "document/items/a",
        .value = "{\"id\":\"a\",\"collection\":\"items\",\"schema_id\":\"item\",\"schema_version\":1,\"revision\":1,\"owner_id\":\"owner\",\"scope_id\":\"island\",\"deleted\":false,\"body\":{\"n\":0}}",
    } }} } };
    var prepared = try engine.prepare(.{ .receipt_epoch = engine.receipt_epochs.active, .context = engine.currentContext(), .request_id = .{17} ** 16, .request_hash = rural.state_engine.Engine.hashCommand(command), .command = command });
    defer prepared.deinit();
    _ = try engine.commit(&prepared);
    return engine;
}

test "integer unique constraint treats JSON zero and minus zero as equal" {
    var engine = try fixture();
    defer engine.deinit();
    var snapshot = try engine.snapshot(1);
    defer snapshot.deinit();
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const body = try rural.document.parseBody(arena.allocator(), "{\"n\":-0}");
    try std.testing.expectError(error.UniqueViolation, rural.document_index.validateUnique(std.testing.allocator, &snapshot, definition, "items", "b", body));
}

test "unique constraint propagates allocation failure instead of admitting a collision" {
    var engine = try fixture();
    defer engine.deinit();
    var snapshot = try engine.snapshot(1);
    defer snapshot.deinit();
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const body = try rural.document.parseBody(arena.allocator(), "{\"n\":0}");
    var failing = std.testing.FailingAllocator.init(std.testing.allocator, .{ .fail_index = 0 });
    try std.testing.expectError(error.OutOfMemory, rural.document_index.validateUnique(failing.allocator(), &snapshot, definition, "items", "b", body));
}

test "schema field names remain addressable as literal query keys" {
    const dotted: rural.document_schema.Definition = .{ .id = "item", .version = 1, .fields = &.{.{ .name = "user.name", .primitive = .string }} };
    try rural.document_schema.validateDefinition(dotted);
    try rural.query_plan.validate(.{ .branch_id = 1, .collection = "items", .limit = 1, .projection = &.{"user.name"}, .sort = .{ .field = "user.name" }, .predicates = &.{.{ .exists = "user.name" }} }, .{});
}

test "bounded schema lengths apply to strings arrays and objects" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const cases = [_]struct { primitive: rural.document_schema.Primitive, exact: []const u8, over: []const u8 }{
        .{ .primitive = .string, .exact = "{\"v\":\"a\"}", .over = "{\"v\":\"ab\"}" },
        .{ .primitive = .array, .exact = "{\"v\":[1]}", .over = "{\"v\":[1,2]}" },
        .{ .primitive = .object, .exact = "{\"v\":{\"a\":1}}", .over = "{\"v\":{\"a\":1,\"b\":2}}" },
    };
    for (cases) |case| {
        const fields = [_]rural.document_schema.Field{.{ .name = "v", .primitive = case.primitive, .max_len = 1 }};
        const def: rural.document_schema.Definition = .{ .id = "item", .version = 1, .fields = &fields };
        try rural.document_schema.validate(def, try rural.document.parseBody(arena.allocator(), case.exact));
        try std.testing.expectError(error.LengthOutOfRange, rural.document_schema.validate(def, try rural.document.parseBody(arena.allocator(), case.over)));
    }
}

test "schemas without unique fields do not allocate or scan other documents" {
    var engine = try fixture();
    defer engine.deinit();
    var snapshot = try engine.snapshot(1);
    defer snapshot.deinit();
    const plain: rural.document_schema.Definition = .{ .id = "plain", .version = 1, .fields = &.{} };
    var failing = std.testing.FailingAllocator.init(std.testing.allocator, .{ .fail_index = 0 });
    try rural.document_index.validateUnique(failing.allocator(), &snapshot, plain, "items", "b", .{ .object = .{} });
}

test "uniqueness scan has an inclusive work limit" {
    var engine = try fixture();
    defer engine.deinit();
    var snapshot = try engine.snapshot(1);
    defer snapshot.deinit();
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const body = try rural.document.parseBody(arena.allocator(), "{\"n\":1}");
    try std.testing.expectError(error.LimitExceeded, rural.document_index.validateUniqueBounded(std.testing.allocator, &snapshot, definition, "items", "b", body, .{ .max_visited = 0 }));
    try rural.document_index.validateUniqueBounded(std.testing.allocator, &snapshot, definition, "items", "b", body, .{ .max_visited = 1 });
}
test "semantic definition typing and mutation permission are separate" {
    const schema = rural.document_schema;
    for ([_][]const u8{ "label", "title", "description", "quantity", "flag" }) |role| {
        const primitive = schema.semanticPrimitive(role).?;
        try schema.requireWritable(.{ .id = "s", .version = 1, .fields = &.{.{ .name = "x", .primitive = primitive, .semantic = .{ .role = role, .critical = true } }} });
        try std.testing.expectError(error.InvalidDefinition, schema.validateDefinition(.{ .id = "s", .version = 1, .fields = &.{.{ .name = "x", .primitive = .array, .semantic = .{ .role = role } }} }));
    }
    for ([_][]const u8{ "", "bad role", "bad\nrole", "\xff", "x" ** 65 }) |role| {
        try std.testing.expectError(error.InvalidDefinition, schema.validateDefinition(.{ .id = "s", .version = 1, .fields = &.{.{ .name = "x", .primitive = .string, .semantic = .{ .role = role } }} }));
    }
    const unknown: schema.Definition = .{ .id = "s", .version = 1, .fields = &.{.{ .name = "x", .primitive = .string, .semantic = .{ .role = "future", .critical = true } }} };
    try schema.validateDefinition(unknown);
    try std.testing.expectError(error.UnsupportedCriticalSemantics, schema.requireWritable(unknown));
    try schema.requireWritable(.{ .id = "s", .version = 1, .fields = &.{.{ .name = "x", .primitive = .string, .semantic = .{ .role = "future" } }} });
}

fn documentNamespace(db: *rural.database.Database) !rural.documents.Namespace {
    const status = try db.status();
    return .{ .incarnation = status.store_id, .receipt_epoch = status.receipt_epoch };
}

fn generationOptions(namespace: rural.documents.Namespace, generation: u64) rural.documents.BatchOptions {
    return .{ .incarnation = namespace.incarnation, .receipt_epoch = namespace.receipt_epoch, .index_generation = generation };
}

fn write(id: u8, head: u64, record_id: []const u8, body: []const u8, revision: ?u64) rural.documents.Write {
    return .{ .request_id = .{id} ** 16, .branch_id = 1, .expected_head = head, .expected_revision = revision, .collection = "items", .id = record_id, .schema = definition, .owner_id = "o", .scope_id = "i", .body_json = body };
}

test "batch delete releases unique value and raw writes remain authoritative" {
    const a = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var db = try rural.database.Database.open(a, std.testing.io, tmp.dir, "db", .{ .journal = .{ .max_payload = 1024 * 1024, .max_log_bytes = 4 * 1024 * 1024 } });
    defer db.close();
    const namespace = try documentNamespace(&db);
    _ = try rural.documents.create(a, &db, namespace, write(1, 0, "a", "{\"n\":1}", null));
    _ = try rural.documents.batch(a, &db, namespace, .{2} ** 16, &.{
        .{ .write = write(2, 1, "a", "ignored", 1), .mode = .delete },
        .{ .write = write(2, 1, "b", "{\"n\":1}", null), .mode = .create },
    });
    try std.testing.expect((try rural.documents.get(a, &db, 1, "items", "a")) == null);
    const b = (try rural.documents.get(a, &db, 1, "items", "b")).?;
    defer a.free(b);

    // A direct engine route has no index certificate. The next document batch
    // must audit current authoritative bytes, including this raw mutation.
    var parsed = try std.json.parseFromSlice(std.json.Value, a, "{\"n\":2}", .{});
    defer parsed.deinit();
    const encoded = try rural.document.encode(a, .{ .id = "c", .collection = "items", .schema_id = "item", .schema_version = 1, .revision = 1, .owner_id = "o", .scope_id = "i" }, parsed.value);
    defer a.free(encoded);
    const command: rural.state_engine.Command = .{ .batch = .{ .branch_id = 1, .expected_head = 2, .mutations = &.{.{ .put = .{ .key = "document/items/c", .value = encoded } }} } };
    _ = try db.transact(namespace.incarnation, .{ .receipt_epoch = namespace.receipt_epoch, .context = (try db.status()).context, .request_id = .{3} ** 16, .request_hash = rural.state_engine.Engine.hashCommand(command), .command = command });
    const create_d = write(4, 3, "d", "{\"n\":2}", null);
    const create_e = write(4, 3, "e", "{\"n\":3}", null);
    try std.testing.expectError(error.UniqueViolation, rural.documents.batch(a, &db, namespace, .{4} ** 16, &.{
        .{ .write = create_d, .mode = .create },
        .{ .write = create_e, .mode = .create },
    }));
    try std.testing.expectEqual(@as(u64, 3), (try db.status()).sequence);
    try std.testing.expect((try rural.documents.get(a, &db, 1, "items", "d")) == null);
}

test "legacy nonintegral number falls back to uniqueness oracle" {
    const a = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var db = try rural.database.Database.open(a, std.testing.io, tmp.dir, "db", .{ .journal = .{ .max_payload = 1024 * 1024, .max_log_bytes = 4 * 1024 * 1024 } });
    defer db.close();
    const namespace = try documentNamespace(&db);
    const legacy = "{\"id\":\"legacy\",\"collection\":\"items\",\"schema_id\":\"item\",\"schema_version\":1,\"revision\":1,\"owner_id\":\"o\",\"scope_id\":\"i\",\"deleted\":false,\"body\":{\"n\":1.0}}";
    const raw: rural.state_engine.Command = .{ .batch = .{ .branch_id = 1, .expected_head = 0, .mutations = &.{.{ .put = .{ .key = "document/items/legacy", .value = legacy } }} } };
    _ = try db.transact(namespace.incarnation, .{ .receipt_epoch = namespace.receipt_epoch, .context = (try db.status()).context, .request_id = .{1} ** 16, .request_hash = rural.state_engine.Engine.hashCommand(raw), .command = raw });
    _ = try rural.documents.batch(a, &db, namespace, .{2} ** 16, &.{
        .{ .write = write(2, 1, "a", "{\"n\":2}", null), .mode = .create },
        .{ .write = write(2, 1, "b", "{\"n\":3}", null), .mode = .create },
    });
    try std.testing.expectEqual(@as(u64, 2), (try db.status()).sequence);
}

test "large valid legacy record falls back when view parse scratch is full" {
    const a = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var db = try rural.database.Database.open(a, std.testing.io, tmp.dir, "db", .{ .journal = .{ .max_payload = 1024 * 1024, .max_log_bytes = 4 * 1024 * 1024 } });
    defer db.close();
    const namespace = try documentNamespace(&db);
    var raw = std.array_list.Managed(u8).init(a);
    defer raw.deinit();
    try raw.appendSlice("{\"id\":\"legacy\",\"collection\":\"items\",\"schema_id\":\"item\",\"schema_version\":1,\"revision\":1,\"owner_id\":\"o\",\"scope_id\":\"i\",\"deleted\":false,\"body\":{");
    for (0..2500) |i| {
        if (i != 0) try raw.append(',');
        var field: [24]u8 = undefined;
        try raw.appendSlice(try std.fmt.bufPrint(&field, "\"x{d}\":0", .{i}));
    }
    try raw.appendSlice("}}");
    try std.testing.expect(raw.items.len < rural.document.max_document_bytes);
    const command: rural.state_engine.Command = .{ .batch = .{ .branch_id = 1, .expected_head = 0, .mutations = &.{.{ .put = .{ .key = "document/items/legacy", .value = raw.items } }} } };
    _ = try db.transact(namespace.incarnation, .{ .receipt_epoch = namespace.receipt_epoch, .context = (try db.status()).context, .request_id = .{1} ** 16, .request_hash = rural.state_engine.Engine.hashCommand(command), .command = command });
    var snapshot = try db.snapshot(1, (try db.status()).context);
    defer snapshot.deinit();
    try std.testing.expectError(error.ViewScratchLimit, rural.document_index.secondary.View.init(a, &snapshot, definition, "items", .{}));
    _ = try rural.documents.batch(a, &db, namespace, .{2} ** 16, &.{
        .{ .write = write(2, 1, "a", "{\"n\":2}", null), .mode = .create },
        .{ .write = write(2, 1, "b", "{\"n\":3}", null), .mode = .create },
    });
    try std.testing.expectEqual(@as(u64, 2), (try db.status()).sequence);
}

test "opt-in generation repairs legacy replace and remains atomic across batch overlay" {
    const a = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var db = try rural.database.Database.open(a, std.testing.io, tmp.dir, "db", .{ .journal = .{ .max_payload = 1024 * 1024, .max_log_bytes = 4 * 1024 * 1024 } });
    defer db.close();
    const namespace = try documentNamespace(&db);
    const encoded = try rural.schema_catalog.encode(a, definition);
    defer a.free(encoded);
    const schema_command: rural.state_engine.Command = .{ .batch = .{ .branch_id = 1, .expected_head = 0, .mutations = &.{.{ .create = .{ .key = "schema/items", .value = encoded } }} } };
    _ = try db.transact(namespace.incarnation, .{ .receipt_epoch = namespace.receipt_epoch, .context = (try db.status()).context, .request_id = .{50} ** 16, .request_hash = rural.state_engine.Engine.hashCommand(schema_command), .command = schema_command });
    _ = try rural.documents.create(a, &db, namespace, write(51, 1, "a", "{\"n\":1}", null));
    const changes = [_]rural.documents.BatchItem{
        .{ .write = write(52, 2, "a", "{\"n\":2}", 1), .mode = .replace },
        .{ .write = write(52, 2, "b", "{\"n\":1}", null), .mode = .create },
    };
    var options = generationOptions(namespace, 9);
    options.logical_request_hash = .{52} ** 32;
    const original = try rural.documents.batchWithOptions(a, &db, .{52} ** 16, &changes, options);
    var snapshot = try db.snapshot(1, (try db.status()).context);
    defer snapshot.deinit();
    var verified = try rural.document_index.secondary.verifyGeneration(a, &snapshot, "items", 9, .{});
    defer verified.deinit();
    try std.testing.expect(try verified.contains(a, "n", .{ .integer = 2 }, "a"));
    try std.testing.expect(try verified.contains(a, "n", .{ .integer = 1 }, "b"));
    try std.testing.expectError(error.UniqueViolation, rural.documents.batchWithOptions(a, &db, .{53} ** 16, &.{
        .{ .write = write(53, 3, "c", "{\"n\":3}", null), .mode = .create },
        .{ .write = write(53, 3, "d", "{\"n\":1}", null), .mode = .create },
    }, generationOptions(namespace, 9)));
    try std.testing.expectEqual(@as(u64, 3), (try db.status()).sequence);
    try std.testing.expect((try rural.documents.get(a, &db, 1, "items", "c")) == null);
    db.close();
    var reopened = try rural.database.Database.open(a, std.testing.io, tmp.dir, "db", .{ .journal = .{ .max_payload = 1024 * 1024, .max_log_bytes = 4 * 1024 * 1024 } });
    defer reopened.close();
    const stored = (try reopened.receipt(namespace.incarnation, namespace.receipt_epoch, original.receipt.request_id, (try reopened.status()).context)).?;
    try std.testing.expectEqual(original.receipt, stored);
    const retried = try rural.documents.batchWithOptions(a, &reopened, .{52} ** 16, &changes, options);
    try std.testing.expect(retried.replayed);
    try std.testing.expectEqual(stored, retried.receipt);
    var reopened_root = try reopened.snapshot(1, (try reopened.status()).context);
    defer reopened_root.deinit();
    var recovered = try rural.document_index.secondary.verifyGeneration(a, &reopened_root, "items", 9, .{});
    defer recovered.deinit();
    try std.testing.expect(try recovered.contains(a, "n", .{ .integer = 2 }, "a"));
}

test "opt-in repairs unchanged scalar and deletes legacy absent and present keys" {
    const a = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var db = try rural.database.Database.open(a, std.testing.io, tmp.dir, "db", .{ .journal = .{ .max_payload = 1024 * 1024, .max_log_bytes = 4 * 1024 * 1024 } });
    defer db.close();
    const namespace = try documentNamespace(&db);
    const encoded = try rural.schema_catalog.encode(a, definition);
    defer a.free(encoded);
    const setup: rural.state_engine.Command = .{ .batch = .{ .branch_id = 1, .expected_head = 0, .mutations = &.{.{ .create = .{ .key = "schema/items", .value = encoded } }} } };
    _ = try db.transact(namespace.incarnation, .{ .receipt_epoch = namespace.receipt_epoch, .context = (try db.status()).context, .request_id = .{70} ** 16, .request_hash = rural.state_engine.Engine.hashCommand(setup), .command = setup });
    _ = try rural.documents.create(a, &db, namespace, write(71, 1, "a", "{\"n\":1}", null));
    _ = try rural.documents.create(a, &db, namespace, write(72, 2, "b", "{\"n\":2}", null));
    _ = try rural.documents.batchWithOptions(a, &db, .{73} ** 16, &.{.{ .write = write(73, 3, "a", "{\"n\":1}", 1), .mode = .replace }}, generationOptions(namespace, 11));
    var repaired = try db.snapshot(1, (try db.status()).context);
    defer repaired.deinit();
    const a_key = try rural.document_index.secondary.generationEntryKey(a, 11, "items", "n", .{ .integer = 1 }, "a");
    defer a.free(a_key);
    try std.testing.expectEqualStrings("", repaired.get(a_key).?);
    try std.testing.expectError(error.MissingDerivedEntry, rural.document_index.secondary.verifyGeneration(a, &repaired, "items", 11, .{}));
    _ = try rural.documents.batchWithOptions(a, &db, .{74} ** 16, &.{.{ .write = write(74, 4, "b", "ignored", 1), .mode = .delete }}, generationOptions(namespace, 11));
    try std.testing.expect((try rural.documents.get(a, &db, 1, "items", "b")) == null);
    var after_legacy_delete = try db.snapshot(1, (try db.status()).context);
    defer after_legacy_delete.deinit();
    var checked = try rural.document_index.secondary.verifyGeneration(a, &after_legacy_delete, "items", 11, .{});
    defer checked.deinit();
    try std.testing.expect(try checked.contains(a, "n", .{ .integer = 1 }, "a"));
    _ = try rural.documents.batchWithOptions(a, &db, .{75} ** 16, &.{.{ .write = write(75, 5, "a", "ignored", 2), .mode = .delete }}, generationOptions(namespace, 11));
    var deleted = try db.snapshot(1, (try db.status()).context);
    defer deleted.deinit();
    var empty = try rural.document_index.secondary.verifyGeneration(a, &deleted, "items", 11, .{});
    defer empty.deinit();
    try std.testing.expect(!(try empty.contains(a, "n", .{ .integer = 1 }, "a")));
    try std.testing.expect(try checked.contains(a, "n", .{ .integer = 1 }, "a"));
}

test "opt-in requires stored canonical schema and reserves derived mutation capacity" {
    const a = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var db = try rural.database.Database.open(a, std.testing.io, tmp.dir, "db", .{ .state = .{ .max_mutations = 1 }, .journal = .{ .max_payload = 1024 * 1024, .max_log_bytes = 4 * 1024 * 1024 } });
    defer db.close();
    const namespace = try documentNamespace(&db);
    try std.testing.expectError(error.SchemaNotFound, rural.documents.batchWithOptions(a, &db, .{60} ** 16, &.{.{ .write = write(60, 0, "a", "{\"n\":1}", null), .mode = .create }}, generationOptions(namespace, 1)));
    const altered: rural.document_schema.Definition = .{ .id = "item", .version = 1, .fields = &.{.{ .name = "n", .primitive = .integer, .unique = true }} };
    const encoded = try rural.schema_catalog.encode(a, altered);
    defer a.free(encoded);
    const command: rural.state_engine.Command = .{ .batch = .{ .branch_id = 1, .expected_head = 0, .mutations = &.{.{ .create = .{ .key = "schema/items", .value = encoded } }} } };
    _ = try db.transact(namespace.incarnation, .{ .receipt_epoch = namespace.receipt_epoch, .context = (try db.status()).context, .request_id = .{61} ** 16, .request_hash = rural.state_engine.Engine.hashCommand(command), .command = command });
    try std.testing.expectError(error.SchemaMismatch, rural.documents.batchWithOptions(a, &db, .{62} ** 16, &.{.{ .write = write(62, 1, "a", "{\"n\":1}", null), .mode = .create }}, generationOptions(namespace, 1)));
    var matching = write(63, 1, "a", "{\"n\":1}", null);
    matching.schema = altered;
    try std.testing.expectError(error.MutationLimit, rural.documents.batchWithOptions(a, &db, .{63} ** 16, &.{.{ .write = matching, .mode = .create }}, generationOptions(namespace, 1)));
    try std.testing.expectEqual(@as(u64, 1), (try db.status()).sequence);
}
