const std = @import("std");
const commands = @import("commands/documents.zig");
const Database = @import("engine/database.zig").Database;
const document = @import("model/document.zig");
const request_hash = @import("product/request_hash.zig");

const testing = std.testing;
const allocator = testing.allocator;
const branch = 1;
const collection = "projects";
const id = "river";
const initial = "{\"title\":\"River\"}";
const updated = "{\"title\":\"Updated\"}";

fn open(tmp: *const testing.TmpDir) !Database {
    return Database.open(allocator, testing.io, tmp.dir, "store", .{
        .journal = .{ .max_payload = 64 * 1024, .max_log_bytes = 1024 * 1024 },
    });
}

fn namespace(db: *Database) !commands.Namespace {
    const status = try db.status();
    return .{ .incarnation = status.store_id, .receipt_epoch = status.receipt_epoch };
}

fn write(request: u8, head: u64, revision: ?u64, body: []const u8) commands.Write {
    return .{
        .request_id = @splat(request),
        .branch_id = branch,
        .expected_head = head,
        .expected_revision = revision,
        .collection = collection,
        .id = id,
        .schema = .{ .id = "project", .version = 1, .fields = &.{
            .{ .name = "title", .primitive = .string, .required = true },
            .{ .name = "note", .primitive = .string, .nullable = true },
            .{ .name = "details", .primitive = .object },
            .{ .name = "tags", .primitive = .array },
        } },
        .owner_id = "owner",
        .scope_id = "island",
        .body_json = body,
    };
}

const View = struct {
    record: ?[]u8,
    rows: std.array_list.Managed([]u8),
    sequence: u64,
    receipts: usize,

    fn capture(db: *Database) !View {
        const status = try db.status();
        var view: View = .{
            .record = try commands.get(allocator, db, branch, collection, id),
            .rows = .init(allocator),
            .sequence = status.sequence,
            .receipts = status.receipts,
        };
        errdefer view.deinit();
        try commands.list(allocator, db, branch, collection, &view.rows);
        return view;
    }

    fn deinit(self: *View) void {
        if (self.record) |bytes| allocator.free(bytes);
        for (self.rows.items) |bytes| allocator.free(bytes);
        self.rows.deinit();
    }

    fn expectUnchanged(self: *const View, db: *Database) !void {
        var after = try capture(db);
        defer after.deinit();
        try testing.expectEqualDeep(self.record, after.record);
        try testing.expectEqualDeep(self.rows.items, after.rows.items);
        try testing.expectEqual(self.sequence, after.sequence);
        try testing.expectEqual(self.receipts, after.receipts);
    }
};

fn expectDocument(db: *Database, revision: u64, expected_body: []const u8) !void {
    var view = try View.capture(db);
    defer view.deinit();
    const bytes = view.record orelse return error.TestExpectedDocument;
    try testing.expectEqual(@as(usize, 1), view.rows.items.len);
    try testing.expectEqualStrings(bytes, view.rows.items[0]);

    var arena = std.heap.ArenaAllocator.init(allocator);
    defer arena.deinit();
    const record = try document.decode(arena.allocator(), bytes);
    const body = try std.json.Stringify.valueAlloc(arena.allocator(), record.body, .{});
    try testing.expectEqualStrings(id, record.header.id);
    try testing.expectEqualStrings(collection, record.header.collection);
    try testing.expectEqual(revision, record.header.revision);
    try testing.expectEqualStrings(expected_body, body);
}

fn expectMissing(db: *Database, missing_id: []const u8) !void {
    const record = try commands.get(allocator, db, branch, collection, missing_id);
    defer if (record) |bytes| allocator.free(bytes);
    try testing.expect(record == null);
}

test "document CRUD creates, reads, replaces and deletes with missing and duplicate refusals" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var db = try open(&tmp);
    defer db.close();
    const ns = try namespace(&db);

    try testing.expectError(error.NotFound, commands.replace(allocator, &db, ns, write(1, 0, 1, initial)));
    try testing.expectError(error.NotFound, commands.delete(allocator, &db, ns, write(2, 0, 1, "")));
    const created = try commands.create(allocator, &db, ns, write(3, 0, null, initial));
    try testing.expectEqual(@as(u64, 1), created.receipt.head);
    try testing.expectError(error.RevisionConflict, commands.create(allocator, &db, ns, write(4, 1, null, updated)));
    try expectDocument(&db, 1, initial);

    const replaced = try commands.replace(allocator, &db, ns, write(5, 1, 1, updated));
    try testing.expectEqual(@as(u64, 2), replaced.receipt.head);
    try expectDocument(&db, 2, updated);

    const deleted = try commands.delete(allocator, &db, ns, write(6, 2, 2, ""));
    try testing.expectEqual(@as(u64, 3), deleted.receipt.head);
    var after = try View.capture(&db);
    defer after.deinit();
    try testing.expect(after.record == null);
    try testing.expectEqual(@as(usize, 0), after.rows.items.len);
}

test "document CRUD refuses stale head and stale revision without changing get or list" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var db = try open(&tmp);
    defer db.close();
    const ns = try namespace(&db);

    _ = try commands.create(allocator, &db, ns, write(1, 0, null, initial));
    _ = try commands.replace(allocator, &db, ns, write(2, 1, 1, updated));
    var before = try View.capture(&db);
    defer before.deinit();

    try testing.expectError(error.HeadConflict, commands.replace(allocator, &db, ns, write(3, 1, 2, initial)));
    try before.expectUnchanged(&db);
    try testing.expectError(error.RevisionConflict, commands.replace(allocator, &db, ns, write(4, 2, 1, initial)));
    try before.expectUnchanged(&db);
    try testing.expectError(error.RevisionConflict, commands.delete(allocator, &db, ns, write(5, 2, 1, "")));
    try before.expectUnchanged(&db);
}

test "document CRUD upsert creates then replaces the full body" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var db = try open(&tmp);
    defer db.close();
    const ns = try namespace(&db);

    const first_body = "{\"title\":\"River\",\"note\":\"remove on replacement\"}";
    const created = try commands.upsert(allocator, &db, ns, write(1, 0, null, first_body));
    try testing.expectEqual(@as(u64, 1), created.receipt.head);
    try expectDocument(&db, 1, first_body);
    const replaced = try commands.upsert(allocator, &db, ns, write(2, 1, 1, updated));
    try testing.expectEqual(@as(u64, 2), replaced.receipt.head);
    try expectDocument(&db, 2, updated);
}

test "document CRUD merge patch removes null members, merges objects and replaces arrays" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var db = try open(&tmp);
    defer db.close();
    const ns = try namespace(&db);

    const original =
        \\{"title":"River","note":null,"details":{"keep":true,"drop":1,"nested":{"left":2},"scalar":3},"tags":["old","tail"]}
    ;
    const set =
        \\{"title":"Updated","note":"discard","details":{"drop":null,"nested":{"right":4},"scalar":{"value":5},"absent":null},"tags":[null,{"literal":null}]}
    ;
    const merged =
        \\{"title":"Updated","details":{"keep":true,"nested":{"left":2,"right":4},"scalar":{"value":5}},"tags":[null,{"literal":null}]}
    ;
    _ = try commands.create(allocator, &db, ns, write(1, 0, null, original));
    _ = try commands.mergePatch(allocator, &db, ns, write(2, 1, 1, ""), set, &.{"note"});
    try expectDocument(&db, 2, merged);
    _ = try commands.mergePatch(allocator, &db, ns, write(3, 2, 2, ""), "{}", &.{"absent"});
    try expectDocument(&db, 3, merged);
}

test "document CRUD schema violations leave body, revision, list and receipts unchanged" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var db = try open(&tmp);
    defer db.close();
    const ns = try namespace(&db);

    try testing.expectError(error.MissingRequired, commands.create(allocator, &db, ns, write(1, 0, null, "{}")));
    _ = try commands.create(allocator, &db, ns, write(2, 0, null, initial));
    var before = try View.capture(&db);
    defer before.deinit();

    try testing.expectError(error.TypeMismatch, commands.replace(allocator, &db, ns, write(3, 1, 1, "{\"title\":5}")));
    try before.expectUnchanged(&db);
    try testing.expectError(error.MissingRequired, commands.mergePatch(allocator, &db, ns, write(4, 1, 1, ""), "{\"title\":null,\"note\":\"would change\"}", &.{}));
    try before.expectUnchanged(&db);
    try testing.expectError(error.MissingRequired, commands.mergePatch(allocator, &db, ns, write(5, 1, 1, ""), "{\"note\":\"would change\"}", &.{"title"}));
    try before.expectUnchanged(&db);
}

test "document CRUD batch publishes none of the items around a failure" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var db = try open(&tmp);
    defer db.close();
    const ns = try namespace(&db);

    _ = try commands.create(allocator, &db, ns, write(1, 0, null, initial));
    var before = try View.capture(&db);
    defer before.deinit();
    var first = write(2, 1, null, updated);
    first.id = "before-failure";
    var invalid = write(2, 1, null, "{\"title\":false}");
    invalid.id = "invalid";
    var last = first;
    last.id = "after-failure";
    const items: []const commands.BatchItem = &.{
        .{ .write = first, .mode = .create },
        .{ .write = write(2, 1, 1, updated), .mode = .replace },
        .{ .write = invalid, .mode = .create },
        .{ .write = last, .mode = .create },
    };

    try testing.expectError(error.TypeMismatch, commands.batch(allocator, &db, ns, first.request_id, items));
    try before.expectUnchanged(&db);
    try expectMissing(&db, first.id);
    try expectMissing(&db, invalid.id);
    try expectMissing(&db, last.id);
}

test "document CRUD retries return the original payload-bound receipt after reopen" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var arena = std.heap.ArenaAllocator.init(allocator);
    defer arena.deinit();
    var retry = write(2, 1, 1, updated);
    const request = try document.parseBody(arena.allocator(),
        \\{"operation":"replace","branch_id":"1","expected_head":"1","arguments":{"collection":"projects","id":"river","expected_revision":"1","body":{"title":"Updated"}}}
    );
    retry.logical_request_hash = try request_hash.logicalHash(allocator, "owner", request);
    const original = original: {
        var db = try open(&tmp);
        defer db.close();
        const ns = try namespace(&db);
        _ = try commands.create(allocator, &db, ns, write(1, 0, null, initial));
        const result = try commands.replace(allocator, &db, ns, retry);
        try testing.expect(!result.replayed);
        _ = try commands.replace(allocator, &db, ns, write(3, 2, 2, initial));
        break :original result.receipt;
    };

    var db = try open(&tmp);
    defer db.close();
    const ns = try namespace(&db);
    try expectDocument(&db, 3, initial);
    var before = try View.capture(&db);
    defer before.deinit();
    const replay = try commands.replace(allocator, &db, ns, retry);
    try testing.expect(replay.replayed);
    try testing.expectEqualDeep(original, replay.receipt);
    try before.expectUnchanged(&db);

    var different = request;
    var changed_args = different.object.getPtr("arguments").?;
    try changed_args.object.put(arena.allocator(), "body", try document.parseBody(arena.allocator(), initial));
    retry.body_json = initial;
    retry.logical_request_hash = try request_hash.logicalHash(allocator, "owner", different);
    try testing.expectError(error.IdempotencyConflict, commands.replace(allocator, &db, ns, retry));
    try before.expectUnchanged(&db);
}

test "document CRUD rejects malformed collection and document identifiers" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var db = try open(&tmp);
    defer db.close();
    const ns = try namespace(&db);
    var before = try View.capture(&db);
    defer before.deinit();
    const oversized = [_]u8{'x'} ** (64 * 1024);
    const malformed: []const []const u8 = &.{ "", &oversized, "a\x00b", "a\xffb" };
    var rows = std.array_list.Managed([]u8).init(allocator);
    defer {
        for (rows.items) |bytes| allocator.free(bytes);
        rows.deinit();
    }
    for (malformed, 0..) |bad, index| {
        var invalid = write(@intCast(index + 1), 0, null, initial);
        invalid.id = bad;
        try testing.expectError(error.InvalidIdentifier, commands.create(allocator, &db, ns, invalid));
        try testing.expectError(error.InvalidIdentifier, commands.get(allocator, &db, branch, collection, bad));
        invalid.id = id;
        invalid.collection = bad;
        try testing.expectError(error.InvalidIdentifier, commands.create(allocator, &db, ns, invalid));
        try testing.expectError(error.InvalidIdentifier, commands.get(allocator, &db, branch, bad, id));
        try testing.expectError(error.InvalidIdentifier, commands.list(allocator, &db, branch, bad, &rows));
        try testing.expectEqual(@as(usize, 0), rows.items.len);
    }
    try before.expectUnchanged(&db);
}
