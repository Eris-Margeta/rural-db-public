const std = @import("std");
const rural = @import("rural");
const a = std.testing.allocator;
const state = rural.state_engine;
const options: rural.database.Options = .{
    .journal = .{ .max_payload = 1024 * 1024, .max_log_bytes = 4 * 1024 * 1024 },
    .state = .{ .max_receipts = 1024, .max_records_per_branch = 32, .max_branches = 4 },
};
const definition: rural.document_schema.Definition = .{ .id = "block", .version = 1, .fields = &.{
    .{ .name = "quantity", .primitive = .integer, .required = true },
    .{ .name = "meta.tag", .primitive = .string, .required = true },
    .{ .name = "meta", .primitive = .object, .required = true, .object_fields = &.{.{ .name = "tag", .primitive = .string, .required = true }} },
} };
fn item(id: u8, head: u64, record: []const u8, body: []const u8) rural.documents.BatchItem {
    return .{ .mode = .create, .write = .{ .request_id = .{id} ** 16, .branch_id = 1, .expected_head = head,
        .collection = "blocks", .id = record, .schema = definition, .owner_id = "owner", .scope_id = "blocks", .body_json = body } };
}
fn logical(bytes: []const u8) !state.Hash {
    var parsed = try std.json.parseFromSlice(std.json.Value, a, bytes, .{ .parse_numbers = false });
    defer parsed.deinit();
    return rural.request_hash.logicalHash(a, "owner", parsed.value);
}
fn durableRows(db: *rural.database.Database, plan: rural.query_plan.Plan) !std.array_list.Managed(rural.query_execute.Result) {
    var root = try db.snapshot(plan.branch_id, (try db.status()).context);
    defer root.deinit();
    return rural.query_execute.run(a, &root, plan, .{});
}

test "independent notebook model matches durable and RAM rows receipts replay and reopened bytes" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var db = try rural.database.Database.open(a, std.testing.io, tmp.dir, "store", options);
    var open = true;
    defer if (open) db.close();
    var ram = try rural.ram.Session.init(a, .{ .state_limits = options.state });
    defer ram.deinit();
    const items = [_]rural.documents.BatchItem{
        item(1, 0, "a", "{\"quantity\":7,\"meta.tag\":\"literal\",\"meta\":{\"tag\":\"nested\"}}"),
        item(1, 0, "b", "{\"quantity\":9,\"meta.tag\":\"literal\",\"meta\":{\"tag\":\"other\"}}"),
    };
    const hash = try logical("{\"operation\":\"notebook_fixture\",\"expected_head\":\"0\",\"ids\":[\"a\",\"b\"],\"quantities\":[7,9],\"literal\":\"literal\",\"nested\":[\"nested\",\"other\"]}");
    const original = try db.status();
    const durable_options: rural.documents.BatchOptions = .{
        .incarnation = original.store_id,
        .receipt_epoch = original.receipt_epoch,
        .logical_request_hash = hash,
    };
    const ram_options: rural.ram.BatchOptions = .{
        .receipt_epoch = ram.engine.receipt_epochs.active,
        .logical_request_hash = hash,
    };
    const durable = try rural.documents.batchWithOptions(a, &db, .{1} ** 16, &items, durable_options);
    const ephemeral = try ram.batch(.{1} ** 16, &items, ram_options);
    try std.testing.expectEqualDeep(durable.receipt, ephemeral.receipt);
    try std.testing.expectEqual(@as(u64, 1), durable.receipt.head);
    try std.testing.expectEqual(rural.ram.Storage.ephemeral, ephemeral.storage);
    const replay_d = try rural.documents.batchWithOptions(a, &db, .{1} ** 16, &items, durable_options);
    const replay_r = try ram.batch(.{1} ** 16, &items, ram_options);
    try std.testing.expect(replay_d.replayed and replay_r.replayed);
    try std.testing.expectEqualDeep(durable.receipt, replay_r.receipt);
    const plan: rural.query_plan.Plan = .{ .branch_id = 1, .collection = "blocks", .limit = 10,
        .sort = .{ .field = "quantity", .descending = true }, .projection = &.{ "quantity", "meta.tag" } };
    var durable_rows = try durableRows(&db, plan);
    defer rural.query_execute.deinitResults(a, &durable_rows);
    var ram_rows = try ram.query(a, plan);
    defer rural.ram.deinitResults(a, &ram_rows);
    const expected = [_][]const u8{ "b", "a" };
    try std.testing.expectEqual(expected.len, durable_rows.items.len);
    try std.testing.expectEqual(expected.len, ram_rows.items.len);
    for (expected, durable_rows.items, ram_rows.items, 0..) |id, d, r, index| {
        try std.testing.expectEqualStrings(id, d.id);
        try std.testing.expectEqualStrings(id, r.id);
        try std.testing.expectEqualStrings(d.encoded, r.encoded);
        for ([_][]const u8{ d.encoded, r.encoded }) |encoded| {
            var parsed = try std.json.parseFromSlice(std.json.Value, a, encoded, .{});
            defer parsed.deinit();
            const body = parsed.value.object.get("body").?.object;
            try std.testing.expectEqual(@as(i64, if (index == 0) 9 else 7), body.get("quantity").?.integer);
            try std.testing.expectEqualStrings("literal", body.get("meta.tag").?.string);
            try std.testing.expect(body.get("meta") == null);
            try std.testing.expectEqual(@as(usize, 2), body.count());
        }
    }
    const before = (try rural.documents.get(a, &db, 1, "blocks", "a")).?;
    defer a.free(before);
    db.close();
    open = false;
    var reopened = try rural.database.Database.open(a, std.testing.io, tmp.dir, "store", options);
    defer reopened.close();
    const after = (try rural.documents.get(a, &reopened, 1, "blocks", "a")).?;
    defer a.free(after);
    try std.testing.expectEqualStrings(before, after);
    try std.testing.expectEqualDeep(durable.receipt, (try reopened.receipt(original.store_id, original.receipt_epoch, .{1} ** 16, (try reopened.status()).context)).?);
    ram.close();
    try std.testing.expectEqualStrings("b", ram_rows.items[0].id);
    try std.testing.expectError(error.SessionClosed, ram.query(a, plan));
}

test "nested typing and literal query refusal preserve both adapters exact prior state" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var db = try rural.database.Database.open(a, std.testing.io, tmp.dir, "store", options);
    defer db.close();
    var ram = try rural.ram.Session.init(a, .{ .state_limits = options.state });
    defer ram.deinit();
    const original = try db.status();
    const namespace: rural.documents.Namespace = .{ .incarnation = original.store_id, .receipt_epoch = original.receipt_epoch };
    const ram_options: rural.ram.BatchOptions = .{ .receipt_epoch = ram.engine.receipt_epochs.active };
    const initial = [_]rural.documents.BatchItem{item(1, 0, "a", "{\"quantity\":7,\"meta.tag\":\"literal\",\"meta\":{\"tag\":\"nested\"}}")};
    _ = try rural.documents.batch(a, &db, namespace, .{1} ** 16, &initial);
    _ = try ram.batch(.{1} ** 16, &initial, ram_options);
    const invalid = [_]rural.documents.BatchItem{
        item(2, 1, "b", "{\"quantity\":8,\"meta.tag\":\"literal\",\"meta\":{\"tag\":\"nested\"}}"),
        item(2, 1, "c", "{\"quantity\":9,\"meta.tag\":\"literal\",\"meta\":{\"tag\":false}}"),
    };
    try std.testing.expectError(error.TypeMismatch, rural.documents.batch(a, &db, namespace, .{2} ** 16, &invalid));
    try std.testing.expectError(error.TypeMismatch, ram.batch(.{2} ** 16, &invalid, ram_options));
    try std.testing.expectEqual(@as(u64, 1), (try db.status()).sequence);
    try std.testing.expectEqual(@as(u64, 1), try ram.head(1));
    try std.testing.expect((try rural.documents.get(a, &db, 1, "blocks", "b")) == null);
    try std.testing.expect((try ram.get(a, 1, "blocks", "b")) == null);
    const plan: rural.query_plan.Plan = .{ .branch_id = 1, .collection = "blocks", .limit = 10,
        .predicates = &.{.{ .compare = .{ .operator = .eq, .field = "meta.tag", .value = .{ .string = "nested" } } }} };
    var dr = try durableRows(&db, plan);
    defer rural.query_execute.deinitResults(a, &dr);
    var rr = try ram.query(a, plan);
    defer rural.ram.deinitResults(a, &rr);
    try std.testing.expectEqual(@as(usize, 0), dr.items.len);
    try std.testing.expectEqual(@as(usize, 0), rr.items.len);
    try std.testing.expect((try db.receipt(namespace.incarnation, namespace.receipt_epoch, .{2} ** 16, (try db.status()).context)) == null);
    try std.testing.expect((try ram.engine.receipt(ram_options.receipt_epoch, .{2} ** 16)) == null);
}
