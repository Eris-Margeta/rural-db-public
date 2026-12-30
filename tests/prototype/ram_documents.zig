const std = @import("std");
const rural = @import("rural");
const ram = rural.ram;
const a = std.testing.allocator;
const schema: rural.document_schema.Definition = .{ .id = "block", .version = 1, .fields = &.{ .{ .name = "n", .primitive = .integer }, .{ .name = "meta.tag", .primitive = .string } } };
fn write(head: u64, id: []const u8, body: []const u8, revision: ?u64) rural.documents.Write {
    return .{ .request_id = .{1} ** 16, .branch_id = 1, .expected_head = head, .expected_revision = revision, .collection = "blocks", .id = id, .schema = schema, .owner_id = "notebook", .scope_id = "local", .body_json = body };
}
fn create(session: *ram.Session) !ram.Result {
    return session.batch(.{1} ** 16, &.{.{ .mode = .create, .write = write(0, "a", "{\"n\":7,\"meta.tag\":\"field\"}", null) }}, .{ .receipt_epoch = 1, .logical_request_hash = .{9} ** 32 });
}

test "notebook consumer typed write literal query stable retry and changed identity refusal" {
    var session = try ram.Session.init(a, .{});
    defer session.deinit();
    const first = try create(&session);
    try std.testing.expectEqual(ram.Storage.ephemeral, first.storage);
    const retry = try create(&session);
    try std.testing.expect(retry.replayed);
    try std.testing.expectEqualDeep(first.receipt, retry.receipt);
    try std.testing.expectError(error.IdempotencyConflict, session.batch(.{1} ** 16, &.{.{ .mode = .create, .write = write(0, "a", "{}", null) }}, .{ .receipt_epoch = 1, .logical_request_hash = .{8} ** 32 }));
    var rows = try session.query(a, .{ .branch_id = 1, .collection = "blocks", .limit = 10, .predicates = &.{.{ .compare = .{ .operator = .eq, .field = "meta.tag", .value = .{ .string = "field" } } }} });
    defer ram.deinitResults(a, &rows);
    try std.testing.expectEqual(@as(usize, 1), rows.items.len);
    try std.testing.expectEqualStrings("a", rows.items[0].id);
    try std.testing.expectError(error.TypeMismatch, session.batch(.{2} ** 16, &.{.{ .mode = .create, .write = write(1, "bad", "{\"n\":\"wrong\",\"meta.tag\":\"x\"}", null) }}, .{ .receipt_epoch = 1 }));
    try std.testing.expectEqual(@as(u64, 1), try session.head(1));
}

test "atomic failing batch conflict and old snapshot survive replace delete fork close" {
    var session = try ram.Session.init(a, .{});
    defer session.deinit();
    _ = try create(&session);
    var old = try session.snapshot(1);
    defer old.deinit();
    try std.testing.expectError(error.TypeMismatch, session.batch(.{2} ** 16, &.{
        .{ .mode = .create, .write = write(1, "b", "{\"n\":8,\"meta.tag\":\"x\"}", null) },
        .{ .mode = .create, .write = write(1, "c", "{\"n\":false,\"meta.tag\":\"x\"}", null) },
    }, .{ .receipt_epoch = 1 }));
    try std.testing.expect((try session.get(a, 1, "blocks", "b")) == null);
    try std.testing.expectEqual(@as(u64, 1), try session.head(1));
    try std.testing.expectError(error.HeadConflict, session.batch(.{3} ** 16, &.{.{ .mode = .replace, .write = write(0, "a", "{\"n\":8,\"meta.tag\":\"x\"}", 1) }}, .{ .receipt_epoch = 1 }));
    _ = try session.fork(1, .{4} ** 16, .{ .source_branch_id = 1, .target_branch_id = 3, .expected_source_head = 1 });
    _ = try session.batch(.{5} ** 16, &.{.{ .mode = .replace, .write = write(1, "a", "{\"n\":8,\"meta.tag\":\"x\"}", 1) }}, .{ .receipt_epoch = 1 });
    _ = try session.batch(.{6} ** 16, &.{.{ .mode = .delete, .write = write(3, "a", "ignored", 2) }}, .{ .receipt_epoch = 1 });
    try std.testing.expect((try session.get(a, 1, "blocks", "a")) == null);
    const forked = (try session.get(a, 3, "blocks", "a")).?;
    defer a.free(forked);
    try std.testing.expect(std.mem.indexOf(u8, forked, "\"n\":7") != null);
    session.close();
    session.close();
    try std.testing.expectError(error.SessionClosed, session.snapshot(1));
    try std.testing.expectError(error.SessionClosed, session.get(a, 1, "blocks", "a"));
    try std.testing.expect(std.mem.indexOf(u8, old.get("document/blocks/a").?, "\"n\":7") != null);
}

test "bounded logical image transfer keeps receipts and independently owned outputs" {
    var session = try ram.Session.init(a, .{});
    defer session.deinit();
    const original = try create(&session);
    const owned = (try session.get(a, 1, "blocks", "a")).?;
    defer a.free(owned);
    var image = try session.exportImage(a);
    defer image.deinit();
    var restored = try ram.Session.importImage(a, .{}, &image.image);
    defer restored.deinit();
    const replay = try create(&restored);
    try std.testing.expect(replay.replayed);
    try std.testing.expectEqualDeep(original.receipt, replay.receipt);
    session.close();
    try std.testing.expect(std.mem.indexOf(u8, owned, "\"n\":7") != null);
    var tight = try ram.Session.init(a, .{ .max_image_bytes = 1 });
    defer tight.deinit();
    try std.testing.expectError(error.RequestTooLarge, tight.exportImage(a));
}

test "admission caps protected document branch and query limits refuse without effects" {
    var session = try ram.Session.init(a, .{ .state_limits = .{ .max_mutations = 1 } });
    defer session.deinit();
    try std.testing.expectError(error.MutationLimit, session.batch(.{1} ** 16, &.{
        .{ .mode = .create, .write = write(0, "a", "{\"n\":1,\"meta.tag\":\"x\"}", null) },
        .{ .mode = .create, .write = write(0, "b", "{\"n\":2,\"meta.tag\":\"x\"}", null) },
    }, .{ .receipt_epoch = 1 }));
    try std.testing.expectEqual(@as(u64, 0), try session.head(1));
    var protected = write(0, "a", "{}", null);
    protected.branch_id = 2;
    try std.testing.expectError(error.ForbiddenBranch, session.batch(.{2} ** 16, &.{.{ .mode = .create, .write = protected }}, .{ .receipt_epoch = 1 }));
    try std.testing.expectError(error.LimitExceeded, session.query(a, .{ .branch_id = 1, .collection = "blocks", .limit = 201 }));
}

fn allocationConsumer(allocator: std.mem.Allocator) !void {
    var session = try ram.Session.init(allocator, .{ .state_limits = .{ .max_receipts = 16, .max_records_per_branch = 16, .max_branches = 4 } });
    defer session.deinit();
    _ = create(&session) catch |err| {
        try std.testing.expectEqual(@as(u64, 0), try session.head(1));
        try std.testing.expect((try session.engine.receipt(1, .{1} ** 16)) == null);
        return err;
    };
    const bytes = try session.get(allocator, 1, "blocks", "a");
    defer if (bytes) |owned| allocator.free(owned);
    var rows = try session.query(allocator, .{ .branch_id = 1, .collection = "blocks", .limit = 10 });
    defer ram.deinitResults(allocator, &rows);
    var retained = try session.snapshot(1);
    defer retained.deinit();
    session.close();
    try std.testing.expect(retained.get("document/blocks/a") != null);
}
test "all allocation failures unwind consumer outputs and failed writes publish no receipt" {
    try std.testing.checkAllAllocationFailures(a, allocationConsumer, .{});
}

test "nested metadata is typed while query names remain literal keys" {
    var session = try ram.Session.init(a, .{});
    defer session.deinit();
    var nested = write(0, "nested", "{\"meta\":{\"tag\":\"object\"},\"meta.tag\":\"literal\"}", null);
    nested.schema = .{ .id = "nested", .version = 1, .fields = &.{
        .{ .name = "meta", .primitive = .object, .required = true, .object_fields = &.{.{ .name = "tag", .primitive = .string, .required = true }} },
        .{ .name = "meta.tag", .primitive = .string },
    } };
    _ = try session.batch(.{20} ** 16, &.{.{ .write = nested, .mode = .create }}, .{ .receipt_epoch = 1 });
    var rows = try session.query(a, .{ .branch_id = 1, .collection = "blocks", .limit = 10, .predicates = &.{.{ .compare = .{ .operator = .eq, .field = "meta.tag", .value = .{ .string = "object" } } }} });
    defer ram.deinitResults(a, &rows);
    try std.testing.expectEqual(@as(usize, 0), rows.items.len);
    nested.id = "bad";
    nested.expected_head = 1;
    nested.body_json = "{\"meta\":{\"tag\":7},\"meta.tag\":\"literal\"}";
    try std.testing.expectError(error.TypeMismatch, session.batch(.{21} ** 16, &.{.{ .write = nested, .mode = .create }}, .{ .receipt_epoch = 1 }));
    try std.testing.expectEqual(@as(u64, 1), try session.head(1));
}

test "corrupt logical image refuses and source still reads unchanged" {
    var session = try ram.Session.init(a, .{});
    defer session.deinit();
    _ = try create(&session);
    var owned = try session.exportImage(a);
    defer owned.deinit();
    var malformed = owned.image;
    malformed.sequence += 1;
    try std.testing.expectError(error.InvalidCheckpoint, ram.Session.importImage(a, .{}, &malformed));
    malformed = owned.image;
    malformed.context.catalog_version = 0;
    try std.testing.expectError(error.InvalidCheckpoint, ram.Session.importImage(a, .{}, &malformed));
    try std.testing.expectEqual(@as(u64, 1), try session.head(1));
}

test "low level command retry changed bytes refusal and dropped branch retains snapshot" {
    var session = try ram.Session.init(a, .{});
    defer session.deinit();
    const command: rural.state_engine.Command = .{ .batch = .{ .branch_id = 1, .expected_head = 0, .mutations = &.{.{ .create = .{ .key = "local/value", .value = "first" } }} } };
    const first = try session.transact(1, .{30} ** 16, command, null);
    const replay = try session.transact(1, .{30} ** 16, command, null);
    try std.testing.expect(replay.replayed);
    try std.testing.expectEqualDeep(first.receipt, replay.receipt);
    const changed: rural.state_engine.Command = .{ .batch = .{ .branch_id = 1, .expected_head = 0, .mutations = &.{.{ .create = .{ .key = "local/value", .value = "changed" } }} } };
    try std.testing.expectError(error.IdempotencyConflict, session.transact(1, .{30} ** 16, changed, null));
    _ = try session.fork(1, .{31} ** 16, .{ .source_branch_id = 1, .target_branch_id = 3, .expected_source_head = 1 });
    var retained = try session.snapshot(3);
    defer retained.deinit();
    _ = try session.drop(1, .{32} ** 16, .{ .branch_id = 3, .expected_head = 2 });
    try std.testing.expectError(error.BranchDeleted, session.snapshot(3));
    try std.testing.expectEqualStrings("first", retained.get("local/value").?);
    session.close();
    try std.testing.expectError(error.SessionClosed, session.transact(1, .{33} ** 16, command, null));
    try std.testing.expectError(error.SessionClosed, session.exportImage(a));
}


test "session construction refuses cap increases zero caps and protected query" {
    try std.testing.expectError(error.InvalidLimits, ram.Session.init(a, .{ .state_limits = .{ .max_mutations = 1001 } }));
    try std.testing.expectError(error.InvalidLimits, ram.Session.init(a, .{ .query_limits = .{ .max_rows = 201 } }));
    try std.testing.expectError(error.InvalidLimits, ram.Session.init(a, .{ .max_image_bytes = rural.checkpoint_image.default_max_bytes + 1 }));
    try std.testing.expectError(error.InvalidLimits, ram.Session.init(a, .{ .state_limits = .{ .max_key_bytes = 0 } }));
    var session = try ram.Session.init(a, .{});
    defer session.deinit();
    try std.testing.expectError(error.InvalidBranch, session.query(a, .{ .branch_id = 2, .collection = "blocks", .limit = 10 }));
    var image = try session.exportImage(a);
    defer image.deinit();
    try std.testing.expectError(error.InvalidLimits, ram.Session.importImage(a, .{ .query_limits = .{ .max_bytes = 65537 } }, &image.image));
}
