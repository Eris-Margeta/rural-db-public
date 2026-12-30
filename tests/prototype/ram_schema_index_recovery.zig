const std = @import("std");
const rural = @import("rural");
const a = std.testing.allocator;
const ram = rural.ram;
const original_epoch: u64 = 1;
const secondary = rural.document_index.secondary;
const definition: rural.document_schema.Definition = .{ .id = "indexed_block", .version = 1, .fields = &.{
    .{ .name = "slug", .primitive = .string, .required = true, .unique = true },
    .{ .name = "meta", .primitive = .object, .required = true, .object_fields = &.{.{ .name = "score", .primitive = .integer, .required = true, .min = 0, .max = 10 }} },
    .{ .name = "meta.tag", .primitive = .string, .required = true },
} };
const alpha = "{\"slug\":\"alpha\",\"meta\":{\"score\":7},\"meta.tag\":\"literal\"}";
const beta = "{\"slug\":\"beta\",\"meta\":{\"score\":8},\"meta.tag\":\"literal\"}";

fn register(session: *ram.Session, allocator: std.mem.Allocator) !void {
    var arena = std.heap.ArenaAllocator.init(allocator);
    defer arena.deinit();
    const bytes = try rural.schema_catalog.encode(arena.allocator(), definition);
    _ = try session.transact(original_epoch, .{1} ** 16, .{ .batch = .{ .branch_id = 1, .expected_head = 0, .mutations = &.{.{ .create = .{ .key = "schema/blocks", .value = bytes } }} } }, null);
}
fn write(head: u64, id: []const u8, body: []const u8, revision: ?u64) rural.documents.Write {
    return .{ .request_id = .{2} ** 16, .branch_id = 1, .expected_head = head, .expected_revision = revision, .collection = "blocks", .id = id, .schema = definition, .owner_id = "notebook", .scope_id = "local", .body_json = body };
}
fn create(session: *ram.Session) !ram.Result {
    return session.batch(.{2} ** 16, &.{.{ .mode = .create, .write = write(1, "a", alpha, null) }}, .{ .receipt_epoch = original_epoch, .index_generation = 9, .logical_request_hash = .{9} ** 32 });
}
fn membership(snapshot: *const rural.state_engine.Snapshot, value: []const u8, expected: bool) !void {
    var verified = try secondary.verifyGeneration(a, snapshot, "blocks", 9, .{});
    defer verified.deinit();
    try std.testing.expectEqual(expected, try verified.contains(a, "slug", .{ .string = value }, "a"));
}

test "stored nested catalog and unique generation track replace delete while pinned roots remain valid" {
    var session = try ram.Session.init(a, .{});
    defer session.deinit();
    try register(&session, a);
    _ = try create(&session);
    var old = try session.snapshot(1);
    defer old.deinit();
    try std.testing.expect(std.mem.indexOf(u8, old.get("schema/blocks").?, "\"format\":\"3\"") != null);
    try membership(&old, "alpha", true);
    _ = try session.batch(.{3} ** 16, &.{.{ .mode = .replace, .write = write(2, "a", beta, 1) }}, .{ .receipt_epoch = original_epoch, .index_generation = 9 });
    var replaced = try session.snapshot(1);
    defer replaced.deinit();
    try membership(&replaced, "alpha", false);
    try membership(&replaced, "beta", true);
    try std.testing.expect(std.mem.indexOf(u8, replaced.get("document/blocks/a").?, "\"revision\":2") != null);
    _ = try session.batch(.{4} ** 16, &.{.{ .mode = .delete, .write = write(3, "a", "ignored", 2) }}, .{ .receipt_epoch = original_epoch, .index_generation = 9 });
    var deleted = try session.snapshot(1);
    defer deleted.deinit();
    try membership(&deleted, "beta", false);
    try std.testing.expect((try session.get(a, 1, "blocks", "a")) == null);
    session.close();
    try membership(&old, "alpha", true);
    try membership(&replaced, "beta", true);
}

test "unique nested and derived mutation refusals publish no partial documents index or receipts" {
    var session = try ram.Session.init(a, .{});
    defer session.deinit();
    try register(&session, a);
    try std.testing.expectError(error.UniqueViolation, session.batch(.{5} ** 16, &.{
        .{ .mode = .create, .write = write(1, "a", alpha, null) },
        .{ .mode = .create, .write = write(1, "b", alpha, null) },
    }, .{ .receipt_epoch = original_epoch, .index_generation = 9 }));
    try std.testing.expectError(error.RangeOutOfRange, session.batch(.{6} ** 16, &.{.{ .mode = .create, .write = write(1, "a", "{\"slug\":\"alpha\",\"meta\":{\"score\":11},\"meta.tag\":\"literal\"}", null) }}, .{ .receipt_epoch = original_epoch, .index_generation = 9 }));
    try std.testing.expectEqual(@as(u64, 1), try session.head(1));
    try std.testing.expect((try session.engine.receipt(original_epoch, .{5} ** 16)) == null);
    try std.testing.expect((try session.engine.receipt(original_epoch, .{6} ** 16)) == null);
    try std.testing.expect((try session.get(a, 1, "blocks", "a")) == null);
    try std.testing.expect((try session.get(a, 1, "blocks", "b")) == null);
    var empty = try session.snapshot(1);
    defer empty.deinit();
    try membership(&empty, "alpha", false);
    var tight = try ram.Session.init(a, .{ .state_limits = .{ .max_mutations = 1 } });
    defer tight.deinit();
    try register(&tight, a);
    try std.testing.expectError(error.MutationLimit, create(&tight));
    try std.testing.expectEqual(@as(u64, 1), try tight.head(1));
    try std.testing.expect((try tight.engine.receipt(original_epoch, .{2} ** 16)) == null);
    var tight_root = try tight.snapshot(1);
    defer tight_root.deinit();
    try membership(&tight_root, "alpha", false);
}

test "logical image owns stored catalog index and retry receipt independently of closed source" {
    var source = try ram.Session.init(a, .{});
    defer source.deinit();
    try register(&source, a);
    const first = try create(&source);
    var pinned = try source.snapshot(1);
    defer pinned.deinit();
    var image = try source.exportImage(a);
    var restored = ram.Session.importImage(a, .{}, &image.image) catch |err| {
        image.deinit();
        return err;
    };
    defer restored.deinit();
    image.deinit();
    source.close();
    var root = try restored.snapshot(1);
    defer root.deinit();
    try std.testing.expectEqualStrings(pinned.get("schema/blocks").?, root.get("schema/blocks").?);
    try membership(&root, "alpha", true);
    const retry = try create(&restored);
    try std.testing.expect(retry.replayed);
    try std.testing.expectEqualDeep(first.receipt, retry.receipt);
    try std.testing.expectError(error.IdempotencyConflict, restored.batch(.{2} ** 16, &.{.{ .mode = .create, .write = write(1, "a", alpha, null) }}, .{ .receipt_epoch = original_epoch, .index_generation = 9, .logical_request_hash = .{8} ** 32 }));
    try std.testing.expectEqual(@as(u64, 2), try restored.head(1));
    restored.close();
    try membership(&root, "alpha", true);
}

test "opaque image payload corruption is refused by typed catalog and derived generation owners" {
    var source = try ram.Session.init(a, .{});
    defer source.deinit();
    try register(&source, a);
    _ = try create(&source);
    var image = try source.exportImage(a);
    defer image.deinit();
    const branches = try a.dupe(rural.checkpoint_image.Branch, image.image.branches);
    defer a.free(branches);
    var branch_index: usize = 0;
    for (branches, 0..) |branch, i| if (branch.id == 1) { branch_index = i; };
    const records = try a.dupe(rural.checkpoint_image.Entry, branches[branch_index].records);
    defer a.free(records);
    branches[branch_index].records = records;
    var edited = image.image;
    edited.branches = branches;
    const key = try secondary.generationEntryKey(a, 9, "blocks", "slug", .{ .string = "alpha" }, "a");
    defer a.free(key);
    var derived_index: ?usize = null;
    var catalog_index: ?usize = null;
    for (records, 0..) |entry, i| {
        if (std.mem.eql(u8, entry.key, key)) derived_index = i;
        if (std.mem.eql(u8, entry.key, "schema/blocks")) catalog_index = i;
    }
    try std.testing.expect(derived_index != null and catalog_index != null);
    records[derived_index.?].value = "corrupt";
    var corrupt = try ram.Session.importImage(a, .{}, &edited);
    defer corrupt.deinit();
    var corrupt_root = try corrupt.snapshot(1);
    defer corrupt_root.deinit();
    try std.testing.expectError(error.InvalidDerivedEntry, secondary.verifyGeneration(a, &corrupt_root, "blocks", 9, .{}));
    records[derived_index.?] = image.image.branches[branch_index].records[derived_index.?];
    records[catalog_index.?].value = "{\"format\":999}";
    var bad_catalog = try ram.Session.importImage(a, .{}, &edited);
    defer bad_catalog.deinit();
    try std.testing.expectError(error.InvalidDefinition, bad_catalog.batch(.{7} ** 16, &.{.{ .mode = .create, .write = write(2, "b", beta, null) }}, .{ .receipt_epoch = original_epoch, .index_generation = 9 }));
    try std.testing.expectEqual(@as(u64, 2), try bad_catalog.head(1));
    try std.testing.expect((try bad_catalog.engine.receipt(original_epoch, .{7} ** 16)) == null);
    var original = try source.snapshot(1);
    defer original.deinit();
    try membership(&original, "alpha", true);
}

fn allocationConsumer(allocator: std.mem.Allocator) !void {
    var source = try ram.Session.init(allocator, .{});
    defer source.deinit();
    try register(&source, allocator);
    _ = create(&source) catch |err| {
        try std.testing.expectEqual(@as(u64, 1), try source.head(1));
        try std.testing.expect((try source.engine.receipt(original_epoch, .{2} ** 16)) == null);
        return err;
    };
    var image = try source.exportImage(allocator);
    defer image.deinit();
    var restored = try ram.Session.importImage(allocator, .{}, &image.image);
    defer restored.deinit();
    var root = try restored.snapshot(1);
    defer root.deinit();
    source.close();
    try std.testing.expect(root.get("schema/blocks") != null);
    try std.testing.expect(root.get("document/blocks/a") != null);
}
test "allocation failures unwind catalog indexed write export and import without publishing failed write" {
    try std.testing.checkAllAllocationFailures(a, allocationConsumer, .{});
}
