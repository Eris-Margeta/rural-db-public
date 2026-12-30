const std = @import("std");
const rural = @import("rural");
const schema = rural.document_schema;
const a = std.testing.allocator;
const element: schema.Field = .{ .name = "element", .primitive = .integer, .min = 0, .max = 100 };
const definition: schema.Definition = .{ .id = "profile", .version = 1, .fields = &.{
    .{ .name = "profile", .primitive = .object, .required = true, .object_fields = &.{
        .{ .name = "name", .primitive = .string, .required = true, .max_len = 20 },
        .{ .name = "scores", .primitive = .array, .max_len = 4, .array_element = &element },
    } },
} };
const valid = "{\"profile\":{\"name\":\"Ada\",\"scores\":[0,100]}}";
fn body(arena: *std.heap.ArenaAllocator, bytes: []const u8) !std.json.Value {
    return rural.document.parseBody(arena.allocator(), bytes);
}

test "nested objects and homogeneous arrays enforce precise failures" {
    var arena = std.heap.ArenaAllocator.init(a);
    defer arena.deinit();
    try schema.validate(definition, try body(&arena, valid));
    const cases = [_]struct { bytes: []const u8, err: anyerror }{
        .{ .bytes = "{\"profile\":{}}", .err = error.MissingRequired },
        .{ .bytes = "{\"profile\":{\"name\":\"Ada\",\"extra\":0}}", .err = error.UnknownField },
        .{ .bytes = "{\"profile\":{\"name\":null}}", .err = error.NullNotAllowed },
        .{ .bytes = "{\"profile\":{\"name\":\"Ada\",\"scores\":[101]}}", .err = error.RangeOutOfRange },
        .{ .bytes = "{\"profile\":{\"name\":\"Ada\",\"scores\":[\"1\"]}}", .err = error.TypeMismatch },
        .{ .bytes = "{\"profile\":{\"name\":\"Ada\",\"scores\":[1,2,3,4,5]}}", .err = error.LengthOutOfRange },
    };
    for (cases) |case| try std.testing.expectError(case.err, schema.validate(definition, try body(&arena, case.bytes)));
}

test "format three owns decoded nested rules and preserves schema version one" {
    const bytes = try rural.schema_catalog.encode(a, definition);
    defer a.free(bytes);
    try std.testing.expect(std.mem.indexOf(u8, bytes, "\"format\":\"3\"") != null);
    var arena = std.heap.ArenaAllocator.init(a);
    defer arena.deinit();
    const decoded = try rural.schema_catalog.decode(arena.allocator(), bytes);
    try std.testing.expectEqual(@as(u64, 1), decoded.version);
    try schema.validate(decoded, try body(&arena, valid));
    const again = try rural.schema_catalog.encode(a, decoded);
    defer a.free(again);
    try std.testing.expectEqualStrings(bytes, again);
}

test "canonical shallow and semantic catalogs preserve opaque nested content" {
    var arena = std.heap.ArenaAllocator.init(a);
    defer arena.deinit();
    for ([_]schema.Definition{
        .{ .id = "s", .version = 1, .fields = &.{.{ .name = "v", .primitive = .object }} },
        .{ .id = "s", .version = 1, .fields = &.{.{ .name = "v", .primitive = .object, .semantic = .{ .role = "opaque", .critical = false } }} },
    }) |input| {
        const encoded = try rural.schema_catalog.encode(a, input);
        defer a.free(encoded);
        const decoded = try rural.schema_catalog.decode(arena.allocator(), encoded);
        try std.testing.expectEqualDeep(input, decoded);
        const again = try rural.schema_catalog.encode(a, decoded);
        defer a.free(again);
        try std.testing.expectEqualStrings(encoded, again);
        try schema.validate(decoded, try body(&arena, "{\"v\":{\"any\":[1,null,true]}}"));
    }
}

test "nested critical semantics and index constraints cannot be bypassed" {
    const unknown: schema.Definition = .{ .id = "s", .version = 1, .fields = &.{.{ .name = "v", .primitive = .array, .array_element = &.{ .name = "element", .primitive = .string, .semantic = .{ .role = "future", .critical = true } } }} };
    try schema.validateDefinition(unknown);
    try std.testing.expectError(error.UnsupportedCriticalSemantics, schema.requireWritable(unknown));
    const invalid: schema.Definition = .{ .id = "s", .version = 1, .fields = &.{.{ .name = "v", .primitive = .object, .object_fields = &.{.{ .name = "id", .primitive = .integer, .unique = true }} }} };
    try std.testing.expectError(error.InvalidDefinition, schema.validateDefinition(invalid));
    const wrong: schema.Definition = .{ .id = "s", .version = 1, .fields = &.{.{ .name = "v", .primitive = .string, .object_fields = &.{} }} };
    try std.testing.expectError(error.InvalidDefinition, schema.validateDefinition(wrong));
}

test "cyclic rules and excessive rule count refuse before recursion or allocation" {
    var cyclic: schema.Field = .{ .name = "element", .primitive = .array };
    cyclic.array_element = &cyclic;
    try std.testing.expectError(error.ValidationLimitExceeded, schema.validateDefinition(.{ .id = "s", .version = 1, .fields = &.{cyclic} }));
    var fields: [256]schema.Field = undefined;
    var names: [256][4]u8 = undefined;
    for (&fields, &names, 0..) |*field, *name, i| field.* = .{ .name = try std.fmt.bufPrint(name, "x{d}", .{i}), .primitive = .object, .object_fields = &.{.{ .name = "leaf", .primitive = .string }} };
    const exactly: schema.Definition = .{ .id = "s", .version = 1, .fields = &fields };
    try schema.validateDefinition(exactly);
    fields[255].object_fields = &.{ .{ .name = "leaf", .primitive = .string }, .{ .name = "extra", .primitive = .string } };
    try std.testing.expectError(error.ValidationLimitExceeded, schema.validateDefinition(exactly));
}

test "nested opt-in bounds all opaque body values too" {
    const def: schema.Definition = .{ .id = "s", .version = 1, .fields = &.{.{ .name = "v", .primitive = .array, .array_element = &.{ .name = "element", .primitive = .object } }} };
    var arena = std.heap.ArenaAllocator.init(a);
    defer arena.deinit();
    var current: std.json.Value = .null;
    for (0..17) |_| {
        var object: std.json.ObjectMap = .{};
        try object.put(arena.allocator(), "x", current);
        current = .{ .object = object };
    }
    var array: std.json.Array = .init(arena.allocator());
    try array.append(current);
    var object: std.json.ObjectMap = .{};
    try object.put(arena.allocator(), "v", .{ .array = array });
    try std.testing.expectError(error.ValidationLimitExceeded, schema.validate(def, .{ .object = object }));
}

fn allocationRoundtrip(allocator: std.mem.Allocator) !void {
    const encoded = try rural.schema_catalog.encode(allocator, definition);
    defer allocator.free(encoded);
    var arena = std.heap.ArenaAllocator.init(allocator);
    defer arena.deinit();
    const decoded = try rural.schema_catalog.decode(arena.allocator(), encoded);
    try schema.validateDefinition(decoded);
}
test "nested encode decode allocation rollback" {
    try std.testing.checkAllAllocationFailures(a, allocationRoundtrip, .{});
}

const options: rural.database.Options = .{ .journal = .{ .max_payload = 1024 * 1024, .max_log_bytes = 4 * 1024 * 1024 } };
fn documentNamespace(db: *rural.database.Database) !rural.documents.Namespace {
    const status = try db.status();
    return .{ .incarnation = status.store_id, .receipt_epoch = status.receipt_epoch };
}
fn write(id: u8, head: u64, record: []const u8, bytes: []const u8, revision: ?u64) rural.documents.Write {
    return .{ .request_id = .{id} ** 16, .logical_request_hash = .{id} ** 32, .branch_id = 1, .expected_head = head, .expected_revision = revision, .collection = "profiles", .id = record, .schema = definition, .owner_id = "owner", .scope_id = "local", .body_json = bytes };
}
test "durable nested create replace patch and atomic batch refuse invalid data and reopen exactly" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var db = try rural.database.Database.open(a, std.testing.io, tmp.dir, "store", options);
    var live = true;
    defer if (live) db.close();
    const namespace = try documentNamespace(&db);
    const created = try rural.documents.create(a, &db, namespace, write(1, 0, "a", valid, null));
    try std.testing.expectEqual(@as(u64, 1), created.receipt.head);
    try std.testing.expectError(error.RangeOutOfRange, rural.documents.replace(a, &db, namespace, write(2, 1, "a", "{\"profile\":{\"name\":\"Ada\",\"scores\":[101]}}", 1)));
    try std.testing.expectError(error.MissingRequired, rural.documents.mergePatch(a, &db, namespace, write(3, 1, "a", "unused", 1), "{\"profile\":{\"name\":null,\"scores\":[1]}}", &.{}));
    const items = [_]rural.documents.BatchItem{
        .{ .mode = .create, .write = write(4, 1, "b", valid, null) },
        .{ .mode = .create, .write = write(4, 1, "c", "{\"profile\":{\"name\":false}}", null) },
    };
    try std.testing.expectError(error.TypeMismatch, rural.documents.batch(a, &db, namespace, .{4} ** 16, &items));
    try std.testing.expectEqual(@as(u64, 1), (try db.status()).sequence);
    try std.testing.expect((try rural.documents.get(a, &db, 1, "profiles", "b")) == null);
    const encoded_schema = try rural.schema_catalog.encode(a, definition);
    defer a.free(encoded_schema);
    const command: rural.state_engine.Command = .{ .batch = .{ .branch_id = 1, .expected_head = 1, .mutations = &.{.{ .create = .{ .key = "schema/profiles", .value = encoded_schema } }} } };
    _ = try db.transact(namespace.incarnation, .{ .receipt_epoch = namespace.receipt_epoch, .context = (try db.status()).context, .request_id = .{5} ** 16, .request_hash = rural.state_engine.Engine.hashCommand(command), .command = command });
    const before = (try rural.documents.get(a, &db, 1, "profiles", "a")).?;
    defer a.free(before);
    db.close();
    live = false;
    var reopened = try rural.database.Database.open(a, std.testing.io, tmp.dir, "store", options);
    defer reopened.close();
    const after = (try rural.documents.get(a, &reopened, 1, "profiles", "a")).?;
    defer a.free(after);
    try std.testing.expectEqualStrings(before, after);
    var snapshot = try reopened.snapshot(1, (try reopened.status()).context);
    defer snapshot.deinit();
    var arena = std.heap.ArenaAllocator.init(a);
    defer arena.deinit();
    const restored_schema = try rural.schema_catalog.load(arena.allocator(), &snapshot, "profiles");
    try schema.validate(restored_schema, try body(&arena, valid));
    try std.testing.expectError(error.TypeMismatch, schema.validate(restored_schema, try body(&arena, "{\"profile\":{\"name\":7}}")));
    const retry = try rural.documents.create(a, &reopened, namespace, write(1, 0, "a", valid, null));
    try std.testing.expect(retry.replayed);
    try std.testing.expectEqual(created.receipt, retry.receipt);
}

test "format three rejects unknown rules future formats and duplicate fields" {
    var arena = std.heap.ArenaAllocator.init(a);
    defer arena.deinit();
    for ([_][]const u8{
        "{\"format\":\"4\",\"id\":\"s\",\"version\":\"1\",\"fields\":[]}",
        "{\"format\":\"3\",\"id\":\"s\",\"version\":\"1\",\"fields\":[{\"name\":\"x\",\"primitive\":\"object\",\"execute\":true}]}",
        "{\"format\":\"3\",\"id\":\"s\",\"version\":\"0\",\"fields\":[]}",
        "{\"format\":\"3\",\"id\":\"s\",\"version\":\"02\",\"fields\":[]}",
    }) |bytes| try std.testing.expectError(error.InvalidDefinition, rural.schema_catalog.decode(arena.allocator(), bytes));
    try std.testing.expectError(error.DuplicateField, rural.schema_catalog.decode(arena.allocator(), "{\"format\":\"3\",\"id\":\"s\",\"id\":\"other\",\"version\":\"1\",\"fields\":[]}"));
}

test "nested complete-body value budget is inclusive at 8192" {
    var arena = std.heap.ArenaAllocator.init(a);
    defer arena.deinit();
    const def: schema.Definition = .{ .id = "s", .version = 1, .fields = &.{.{ .name = "v", .primitive = .array, .array_element = &element }} };
    var array: std.json.Array = .init(arena.allocator());
    for (0..schema.max_values - 2) |_| try array.append(.{ .integer = 0 });
    var object: std.json.ObjectMap = .{};
    try object.put(arena.allocator(), "v", .{ .array = array });
    try schema.validate(def, .{ .object = object });
    try object.getPtr("v").?.array.append(.{ .integer = 0 });
    try std.testing.expectError(error.ValidationLimitExceeded, schema.validate(def, .{ .object = object }));
}

test "decoded nested rules refuse excessive depth and invalid element declarations" {
    var arena = std.heap.ArenaAllocator.init(a);
    defer arena.deinit();
    var field: []const u8 = "{\"name\":\"element\",\"primitive\":\"integer\"}";
    for (0..10) |_| field = try std.fmt.allocPrint(arena.allocator(), "{{\"name\":\"element\",\"primitive\":\"array\",\"array_element\":{s}}}", .{field});
    const bytes = try std.fmt.allocPrint(arena.allocator(), "{{\"format\":\"3\",\"id\":\"s\",\"version\":\"1\",\"fields\":[{s}]}}", .{field});
    try std.testing.expectError(error.ValidationLimitExceeded, rural.schema_catalog.decode(arena.allocator(), bytes));
    for ([_][]const u8{
        "{\"format\":\"3\",\"id\":\"s\",\"version\":\"1\",\"fields\":[{\"name\":\"a\",\"primitive\":\"array\",\"array_element\":{\"name\":\"wrong\",\"primitive\":\"integer\"}}]}",
        "{\"format\":\"3\",\"id\":\"s\",\"version\":\"1\",\"fields\":[{\"name\":\"a\",\"primitive\":\"array\",\"array_element\":{\"name\":\"element\",\"primitive\":\"integer\",\"required\":true}}]}",
    }) |invalid| try std.testing.expectError(error.InvalidDefinition, rural.schema_catalog.decode(arena.allocator(), invalid));
}

const App = rural.service_application.Application;
const Reply = std.json.Parsed(std.json.Value);
fn application(app: *App, namespace: rural.documents.Namespace, id: u8, head: ?u64, op: []const u8, arguments: []const u8) !Reply {
    const expected = if (head) |h| try std.fmt.allocPrint(a, ",\"expected_head\":\"{d}\",\"receipt_epoch\":\"{d}\"", .{ h, namespace.receipt_epoch }) else try a.dupe(u8, "");
    defer a.free(expected);
    const envelope = try std.fmt.allocPrint(a, "{{\"protocol\":\"{s}\",\"store_id\":\"{s}\",\"session_id\":\"{s}\",\"request_id\":\"{s}\",\"branch_id\":\"1\"{s},\"operation\":\"{s}\",\"arguments\":{s}}}", .{ rural.product_contracts.protocol, std.fmt.bytesToHex(namespace.incarnation, .lower), std.fmt.bytesToHex(app.session_id, .lower), std.fmt.bytesToHex([_]u8{id} ** 16, .lower), expected, op, arguments });
    defer a.free(envelope);
    var arena = std.heap.ArenaAllocator.init(a);
    defer arena.deinit();
    const response = try App.dispatch(app, .{ .allocator = arena.allocator(), .io = std.testing.io, .body = envelope, .deadline = std.Io.Clock.Timestamp.now(std.testing.io, .awake).addDuration(.{ .clock = .awake, .raw = .fromSeconds(10) }), .route = if (head == null) .query else .command, .principal_id = "owner", .can_write = true });
    return std.json.parseFromSlice(std.json.Value, a, response.body, .{ .allocate = .alloc_always });
}
fn appOk(reply: Reply) !void {
    if (!reply.value.object.get("ok").?.bool) {
        const bytes = try std.json.Stringify.valueAlloc(a, reply.value, .{});
        defer a.free(bytes);
        std.debug.print("Unexpected Application refusal: {s}\n", .{bytes});
    }
    try std.testing.expect(reply.value.object.get("ok").?.bool);
}
fn appFail(reply: Reply, code: []const u8) !void {
    try std.testing.expect(!reply.value.object.get("ok").?.bool);
    try std.testing.expectEqualStrings(code, reply.value.object.get("error").?.object.get("code").?.string);
}

test "Application exposes format three writes reads refusal and reopened canonical retry" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var db = try rural.database.Database.open(a, std.testing.io, tmp.dir, "store", options);
    var live = true;
    defer if (live) db.close();
    try rural.service_profile.bootstrap(&db);
    var app: App = .{ .database = &db, .session_id = .{7} ** 16 };
    const bytes = try rural.schema_catalog.encode(a, definition);
    defer a.free(bytes);
    const define_args = try std.fmt.allocPrint(a, "{{\"collection\":\"profiles\",\"schema\":{s}}}", .{bytes});
    defer a.free(define_args);
    const namespace = try documentNamespace(&db);
    const defined = try application(&app, namespace, 40, 0, "define_schema", define_args);
    defer defined.deinit();
    try appOk(defined);
    const head = (try db.branchInfo(1, (try db.status()).context)).head;
    const create_args = "{\"collection\":\"profiles\",\"id\":\"a\",\"body\":{\"profile\":{\"name\":\"Ada\",\"scores\":[0,100]}}}";
    const created = try application(&app, namespace, 41, head, "create", create_args);
    defer created.deinit();
    try appOk(created);
    const saved_head = (try db.branchInfo(1, (try db.status()).context)).head;
    const read_schema = try application(&app, namespace, 42, null, "get_schema", "{\"collection\":\"profiles\"}");
    defer read_schema.deinit();
    try appOk(read_schema);
    try std.testing.expectEqualStrings("3", read_schema.value.object.get("result").?.object.get("format").?.string);
    const before = try application(&app, namespace, 43, null, "get", "{\"collection\":\"profiles\",\"id\":\"a\"}");
    defer before.deinit();
    try appOk(before);
    const invalid_replace = try application(&app, namespace, 44, saved_head, "replace", "{\"collection\":\"profiles\",\"id\":\"a\",\"expected_revision\":\"1\",\"body\":{\"profile\":{\"name\":\"Ada\",\"scores\":[101]}}}");
    defer invalid_replace.deinit();
    try appFail(invalid_replace, "invalid_request");
    const invalid_batch = try application(&app, namespace, 45, saved_head, "batch", "{\"items\":[{\"operation\":\"create\",\"arguments\":{\"collection\":\"profiles\",\"id\":\"b\",\"body\":{\"profile\":{\"name\":\"valid\"}}}},{\"operation\":\"create\",\"arguments\":{\"collection\":\"profiles\",\"id\":\"c\",\"body\":{\"profile\":{\"name\":false}}}}]}");
    defer invalid_batch.deinit();
    try appFail(invalid_batch, "invalid_request");
    try std.testing.expectEqual(saved_head, (try db.branchInfo(1, (try db.status()).context)).head);
    const missing = try application(&app, namespace, 46, null, "get", "{\"collection\":\"profiles\",\"id\":\"b\"}");
    defer missing.deinit();
    try appOk(missing);
    try std.testing.expect(missing.value.object.get("result").? == .null);
    const receipt = try std.json.Stringify.valueAlloc(a, created.value.object.get("receipt").?, .{});
    defer a.free(receipt);
    db.close();
    live = false;
    var reopened = try rural.database.Database.open(a, std.testing.io, tmp.dir, "store", options);
    defer reopened.close();
    app.database = &reopened;
    const retried = try application(&app, namespace, 41, head, "create", create_args);
    defer retried.deinit();
    try appOk(retried);
    const same = try std.json.Stringify.valueAlloc(a, retried.value.object.get("receipt").?, .{});
    defer a.free(same);
    try std.testing.expectEqualStrings(receipt, same);
    const after = try application(&app, namespace, 47, null, "get", "{\"collection\":\"profiles\",\"id\":\"a\"}");
    defer after.deinit();
    try appOk(after);
    const before_bytes = try std.json.Stringify.valueAlloc(a, before.value.object.get("result").?, .{});
    defer a.free(before_bytes);
    const after_bytes = try std.json.Stringify.valueAlloc(a, after.value.object.get("result").?, .{});
    defer a.free(after_bytes);
    try std.testing.expectEqualStrings(before_bytes, after_bytes);
}


test "canonical shallow rules preserve opaque subtree validation" {
    const shallow: schema.Definition = .{ .id = "opaque", .version = 1, .fields = &.{.{ .name = "v", .primitive = .object }} };
    const encoded = try rural.schema_catalog.encode(a, shallow);
    defer a.free(encoded);
    var arena = std.heap.ArenaAllocator.init(a);
    defer arena.deinit();
    var parsed = try std.json.parseFromSlice(std.json.Value, a, encoded, .{});
    defer parsed.deinit();
    try std.testing.expectEqualStrings("3", (parsed.value.object.get("format") orelse return error.MissingCanonicalFormat).string);
    const decoded = try rural.schema_catalog.decode(arena.allocator(), encoded);
    try schema.validate(decoded, try body(&arena, "{\"v\":{\"any\":[1,null,true]}}"));
    try std.testing.expectError(error.TypeMismatch, schema.validate(decoded, try body(&arena, "{\"v\":1}")));
}
