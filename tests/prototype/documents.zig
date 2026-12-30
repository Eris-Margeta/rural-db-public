const std = @import("std");
const rural = @import("rural");
const Database = rural.database.Database;
const commands = rural.documents;
const schema = rural.document_schema;

fn write(id: u8, head: u64, revision: ?u64, body: []const u8) commands.Write {
    return .{ .request_id = .{id} ** 16, .branch_id = 1, .expected_head = head, .expected_revision = revision, .collection = "projects", .id = "river", .schema = .{ .id = "project", .version = 1, .fields = &.{ .{ .name = "title", .primitive = .string, .required = true, .unique = true, .max_len = 40 }, .{ .name = "note", .primitive = .string, .nullable = true } } }, .owner_id = "owner", .scope_id = "island", .body_json = body };
}

test "documents commit atomically, preserve null and survive reopen" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var db = try Database.open(std.testing.allocator, std.testing.io, tmp.dir, "db", .{ .state = .{ .max_receipts = 1024 }, .journal = .{ .max_payload = 1024 * 1024, .max_log_bytes = 4 * 1024 * 1024 } });
    const first = try commands.create(std.testing.allocator, &db, .{ .incarnation = db.store_id, .receipt_epoch = (try db.status()).receipt_epoch }, write(1, 0, null, "{\"title\":\"River\",\"note\":null}"));
    try std.testing.expectEqual(@as(u64, 1), first.receipt.head);
    try std.testing.expectError(error.RevisionConflict, commands.create(std.testing.allocator, &db, .{ .incarnation = db.store_id, .receipt_epoch = (try db.status()).receipt_epoch }, write(2, 1, null, "{\"title\":\"River\"}")));
    const second = try commands.mergePatch(std.testing.allocator, &db, .{ .incarnation = db.store_id, .receipt_epoch = (try db.status()).receipt_epoch }, write(3, 1, 1, "{\"title\":\"ignored\"}"), "{\"title\":\"River two\"}", &.{});
    try std.testing.expectEqual(@as(u64, 2), second.receipt.head);
    db.close();
    var reopened = try Database.open(std.testing.allocator, std.testing.io, tmp.dir, "db", .{ .state = .{ .max_receipts = 1024 }, .journal = .{ .max_payload = 1024 * 1024, .max_log_bytes = 4 * 1024 * 1024 } });
    defer reopened.close();
    const stored = (try commands.get(std.testing.allocator, &reopened, 1, "projects", "river")).?;
    defer std.testing.allocator.free(stored);
    try std.testing.expect(std.mem.indexOf(u8, stored, "River two") != null);
    try std.testing.expect(std.mem.indexOf(u8, stored, "\"note\":null") != null);
}

test "unique failure leaves document state unchanged" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var db = try Database.open(std.testing.allocator, std.testing.io, tmp.dir, "db", .{ .state = .{ .max_receipts = 1024 }, .journal = .{ .max_payload = 1024 * 1024, .max_log_bytes = 4 * 1024 * 1024 } });
    defer db.close();
    _ = try commands.create(std.testing.allocator, &db, .{ .incarnation = db.store_id, .receipt_epoch = (try db.status()).receipt_epoch }, write(1, 0, null, "{\"title\":\"River\"}"));
    var duplicate = write(2, 1, null, "{\"title\":\"River\"}");
    duplicate.id = "other";
    try std.testing.expectError(error.UniqueViolation, commands.create(std.testing.allocator, &db, .{ .incarnation = db.store_id, .receipt_epoch = (try db.status()).receipt_epoch }, duplicate));
    try std.testing.expectEqual(@as(u64, 1), (try db.status()).sequence);
}

test "atomic document batch rolls back an earlier valid create" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var db = try Database.open(std.testing.allocator, std.testing.io, tmp.dir, "db", .{ .state = .{ .max_receipts = 1024 }, .journal = .{ .max_payload = 1024 * 1024, .max_log_bytes = 4 * 1024 * 1024 } });
    defer db.close();
    const valid = write(1, 0, null, "{\"title\":\"River\"}");
    var invalid = write(2, 0, null, "{\"title\":42}");
    invalid.id = "invalid";
    try std.testing.expectError(error.TypeMismatch, commands.batch(std.testing.allocator, &db, .{ .incarnation = db.store_id, .receipt_epoch = (try db.status()).receipt_epoch }, .{9} ** 16, &.{ .{ .write = valid, .mode = .create }, .{ .write = invalid, .mode = .create } }));
    try std.testing.expect((try commands.get(std.testing.allocator, &db, 1, "projects", "river")) == null);
    try std.testing.expectEqual(@as(u64, 0), (try db.status()).sequence);
}

test "document envelope accepts exact byte cap and frees rejected encoding" {
    const document = rural.document;
    // Independent wire fixture: the limit includes header and JSON punctuation.
    const empty_envelope = "{\"id\":\"d\",\"collection\":\"c\",\"schema_id\":\"s\",\"schema_version\":1,\"revision\":1,\"owner_id\":\"o\",\"scope_id\":\"p\",\"body\":{\"text\":\"\"},\"semantics\":null,\"provenance\":null,\"deleted\":false}";
    const header: document.Header = .{ .id = "d", .collection = "c", .schema_id = "s", .schema_version = 1, .revision = 1, .owner_id = "o", .scope_id = "p" };
    var text: [document.max_document_bytes]u8 = @splat('x');
    const exact_text_len = document.max_document_bytes - empty_envelope.len;
    var object: std.json.ObjectMap = .{};
    defer object.deinit(std.testing.allocator);
    try object.put(std.testing.allocator, "text", .{ .string = text[0..exact_text_len] });
    const exact = try document.encode(std.testing.allocator, header, .{ .object = object });
    defer std.testing.allocator.free(exact);
    try std.testing.expectEqual(document.max_document_bytes, exact.len);
    object.getPtr("text").?.string = text[0 .. exact_text_len + 1];
    // Body alone still fits; only the complete envelope exceeds the cap.
    try std.testing.expect(exact_text_len + 1 + "{\"text\":\"\"}".len < document.max_document_bytes);
    try std.testing.expectError(error.DocumentTooLarge, document.encode(std.testing.allocator, header, .{ .object = object }));
}

const options: rural.database.Options = .{ .state = .{ .max_receipts = 1024 }, .journal = .{ .max_payload = 1024 * 1024, .max_log_bytes = 4 * 1024 * 1024 } };
test "delete ignores replacement body and get hides tombstone" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var db = try Database.open(std.testing.allocator, std.testing.io, tmp.dir, "db", options);
    defer db.close();
    _ = try commands.create(std.testing.allocator, &db, .{ .incarnation = db.store_id, .receipt_epoch = (try db.status()).receipt_epoch }, write(1, 0, null, "{\"title\":\"River\"}"));
    _ = try commands.delete(std.testing.allocator, &db, .{ .incarnation = db.store_id, .receipt_epoch = (try db.status()).receipt_epoch }, write(2, 1, 1, "not JSON"));
    const found = try commands.get(std.testing.allocator, &db, 1, "projects", "river");
    defer if (found) |bytes| std.testing.allocator.free(bytes);
    try std.testing.expect(found == null);
    _ = try commands.create(std.testing.allocator, &db, .{ .incarnation = db.store_id, .receipt_epoch = (try db.status()).receipt_epoch }, write(3, 2, null, "{\"title\":\"Alive\"}"));
    const live = (try commands.get(std.testing.allocator, &db, 1, "projects", "river")).?;
    defer std.testing.allocator.free(live);
    try std.testing.expect(std.mem.indexOf(u8, live, "Alive") != null);
}
test "patch preserves unknown envelope and ignores replacement input" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var db = try Database.open(std.testing.allocator, std.testing.io, tmp.dir, "db", options);
    defer db.close();
    const stored = "{\"id\":\"river\",\"collection\":\"projects\",\"schema_id\":\"project\",\"schema_version\":1,\"revision\":1,\"owner_id\":\"owner\",\"scope_id\":\"island\",\"body\":{\"title\":\"River\",\"note\":null},\"deleted\":false,\"extra\":{\"kept\":true}}";
    const command: rural.state_engine.Command = .{ .batch = .{ .branch_id = 1, .expected_head = 0, .mutations = &.{.{ .put = .{ .key = "document/projects/river", .value = stored } }} } };
    _ = try db.transact(db.store_id, .{ .receipt_epoch = (try db.status()).receipt_epoch, .context = (try db.status()).context, .request_id = .{1} ** 16, .request_hash = rural.state_engine.Engine.hashCommand(command), .command = command });
    _ = try commands.mergePatch(std.testing.allocator, &db, .{ .incarnation = db.store_id, .receipt_epoch = (try db.status()).receipt_epoch }, write(2, 1, 1, "invalid"), "{\"title\":\"Changed\"}", &.{});
    const bytes = (try commands.get(std.testing.allocator, &db, 1, "projects", "river")).?;
    defer std.testing.allocator.free(bytes);
    var parsed = try std.json.parseFromSlice(std.json.Value, std.testing.allocator, bytes, .{});
    defer parsed.deinit();
    try std.testing.expect(parsed.value.object.get("extra").?.object.get("kept").?.bool);
    try std.testing.expect(parsed.value.object.get("body").?.object.get("note").? == .null);
}
test "batch unique conflicts see earlier planned creates and publish nothing" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var db = try Database.open(std.testing.allocator, std.testing.io, tmp.dir, "db", options);
    defer db.close();
    const first = write(1, 0, null, "{\"title\":\"Same\"}");
    var second = first;
    second.id = "other";
    try std.testing.expectError(error.UniqueViolation, commands.batch(std.testing.allocator, &db, .{ .incarnation = db.store_id, .receipt_epoch = (try db.status()).receipt_epoch }, .{9} ** 16, &.{ .{ .write = first, .mode = .create }, .{ .write = second, .mode = .create } }));
    try std.testing.expectEqual(@as(u64, 0), (try db.status()).sequence);
}
fn listFailures(allocator: std.mem.Allocator, db: *Database) !void {
    var output = std.array_list.Managed([]u8).init(allocator);
    defer {
        for (output.items) |bytes| allocator.free(bytes);
        output.deinit();
    }
    const prefix = try allocator.dupe(u8, "prefix");
    output.append(prefix) catch |err| {
        allocator.free(prefix);
        return err;
    };
    commands.list(allocator, db, 1, "projects", &output) catch |err| {
        try std.testing.expectEqual(@as(usize, 1), output.items.len);
        try std.testing.expectEqualStrings("prefix", output.items[0]);
        return err;
    };
    try std.testing.expectEqual(@as(usize, 3), output.items.len);
}
test "list propagates allocation failure and preserves caller prefix" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var db = try Database.open(std.testing.allocator, std.testing.io, tmp.dir, "db", options);
    defer db.close();
    _ = try commands.create(std.testing.allocator, &db, .{ .incarnation = db.store_id, .receipt_epoch = (try db.status()).receipt_epoch }, write(1, 0, null, "{\"title\":\"River\"}"));
    var another = write(2, 1, null, "{\"title\":\"Other\"}");
    another.id = "other";
    _ = try commands.create(std.testing.allocator, &db, .{ .incarnation = db.store_id, .receipt_epoch = (try db.status()).receipt_epoch }, another);
    try std.testing.checkAllAllocationFailures(std.testing.allocator, listFailures, .{&db});
}

test "logical create retry survives intervening edit and restart" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var db = try Database.open(std.testing.allocator, std.testing.io, tmp.dir, "db", options);
    defer db.close();
    var original = write(1, 0, null, "{\"title\":\"River\"}");
    original.logical_request_hash = .{7} ** 32;
    const first = try commands.create(std.testing.allocator, &db, .{ .incarnation = db.store_id, .receipt_epoch = (try db.status()).receipt_epoch }, original);
    const retry = try commands.create(std.testing.allocator, &db, .{ .incarnation = db.store_id, .receipt_epoch = (try db.status()).receipt_epoch }, original);
    try std.testing.expect(retry.replayed);
    try std.testing.expectEqual(first.receipt, retry.receipt);
    _ = try commands.replace(std.testing.allocator, &db, .{ .incarnation = db.store_id, .receipt_epoch = (try db.status()).receipt_epoch }, write(2, 1, 1, "{\"title\":\"Later\"}"));
    db.close();
    var reopened = try Database.open(std.testing.allocator, std.testing.io, tmp.dir, "db", options);
    defer reopened.close();
    const replayed = try commands.create(std.testing.allocator, &reopened, .{ .incarnation = reopened.store_id, .receipt_epoch = (try reopened.status()).receipt_epoch }, original);
    try std.testing.expect(replayed.replayed);
    try std.testing.expectEqual(first.receipt, replayed.receipt);
    try std.testing.expectEqual(@as(u64, 2), (try reopened.status()).sequence);
    const bytes = (try commands.get(std.testing.allocator, &reopened, 1, "projects", "river")).?;
    defer std.testing.allocator.free(bytes);
    try std.testing.expect(std.mem.indexOf(u8, bytes, "Later") != null);
    original.logical_request_hash = .{8} ** 32;
    try std.testing.expectError(error.IdempotencyConflict, commands.create(std.testing.allocator, &reopened, .{ .incarnation = reopened.store_id, .receipt_epoch = (try reopened.status()).receipt_epoch }, original));
}
test "batch observes same document revisions and duplicate creates atomically" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var db = try Database.open(std.testing.allocator, std.testing.io, tmp.dir, "db", options);
    defer db.close();
    const first = write(1, 0, null, "{\"title\":\"River\"}");
    try std.testing.expectError(error.RevisionConflict, commands.batch(std.testing.allocator, &db, .{ .incarnation = db.store_id, .receipt_epoch = (try db.status()).receipt_epoch }, .{8} ** 16, &.{ .{ .write = first, .mode = .create }, .{ .write = first, .mode = .create } }));
    try std.testing.expectEqual(@as(u64, 0), (try db.status()).sequence);
    const replacement = write(1, 0, 1, "{\"title\":\"Replaced\"}");
    const items = [_]commands.BatchItem{ .{ .write = first, .mode = .create }, .{ .write = replacement, .mode = .replace } };
    const receipt = try commands.batchWithOptions(std.testing.allocator, &db, .{9} ** 16, &items, .{ .incarnation = db.store_id, .receipt_epoch = (try db.status()).receipt_epoch, .logical_request_hash = .{9} ** 32 });
    try std.testing.expectEqual(@as(u64, 1), receipt.receipt.head);
    const bytes = (try commands.get(std.testing.allocator, &db, 1, "projects", "river")).?;
    defer std.testing.allocator.free(bytes);
    var parsed = try std.json.parseFromSlice(std.json.Value, std.testing.allocator, bytes, .{});
    defer parsed.deinit();
    try std.testing.expectEqual(@as(i64, 2), parsed.value.object.get("revision").?.integer);
    try std.testing.expectEqualStrings("Replaced", parsed.value.object.get("body").?.object.get("title").?.string);
    const retry = try commands.batchWithOptions(std.testing.allocator, &db, .{9} ** 16, &items, .{ .incarnation = db.store_id, .receipt_epoch = (try db.status()).receipt_epoch, .logical_request_hash = .{9} ** 32 });
    try std.testing.expect(retry.replayed);
}
test "document revisions are local checked and resurrection preserves metadata" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var db = try Database.open(std.testing.allocator, std.testing.io, tmp.dir, "db", options);
    defer db.close();
    _ = try commands.create(std.testing.allocator, &db, .{ .incarnation = db.store_id, .receipt_epoch = (try db.status()).receipt_epoch }, write(1, 0, null, "{\"title\":\"River\"}"));
    var another = write(2, 1, null, "{\"title\":\"Other\"}");
    another.id = "other";
    _ = try commands.create(std.testing.allocator, &db, .{ .incarnation = db.store_id, .receipt_epoch = (try db.status()).receipt_epoch }, another);
    _ = try commands.delete(std.testing.allocator, &db, .{ .incarnation = db.store_id, .receipt_epoch = (try db.status()).receipt_epoch }, write(3, 2, 1, ""));
    try std.testing.expectError(error.NotFound, commands.replace(std.testing.allocator, &db, .{ .incarnation = db.store_id, .receipt_epoch = (try db.status()).receipt_epoch }, write(4, 3, 2, "{\"title\":\"Return\"}")));
    var resurrect = write(4, 3, 2, "{\"title\":\"Return\"}");
    resurrect.owner_id = "changed-owner";
    resurrect.schema.version = 2;
    _ = try commands.upsert(std.testing.allocator, &db, .{ .incarnation = db.store_id, .receipt_epoch = (try db.status()).receipt_epoch }, resurrect);
    const bytes = (try commands.get(std.testing.allocator, &db, 1, "projects", "river")).?;
    defer std.testing.allocator.free(bytes);
    var parsed = try std.json.parseFromSlice(std.json.Value, std.testing.allocator, bytes, .{});
    defer parsed.deinit();
    try std.testing.expectEqual(@as(i64, 3), parsed.value.object.get("revision").?.integer);
    try std.testing.expectEqual(@as(i64, 2), parsed.value.object.get("schema_version").?.integer);
    try std.testing.expectEqualStrings("owner", parsed.value.object.get("owner_id").?.string);
    try std.testing.expect(!parsed.value.object.get("deleted").?.bool);
    try std.testing.expectError(error.RevisionConflict, commands.replace(std.testing.allocator, &db, .{ .incarnation = db.store_id, .receipt_epoch = (try db.status()).receipt_epoch }, write(5, 4, 2, "{\"title\":\"Rejected\"}")));
    const overflow = try std.mem.replaceOwned(u8, std.testing.allocator, bytes, "\"revision\":3", "\"revision\":18446744073709551615");
    defer std.testing.allocator.free(overflow);
    const command: rural.state_engine.Command = .{ .batch = .{ .branch_id = 1, .expected_head = 4, .mutations = &.{.{ .put = .{ .key = "document/projects/river", .value = overflow } }} } };
    _ = try db.transact(db.store_id, .{ .receipt_epoch = (try db.status()).receipt_epoch, .context = (try db.status()).context, .request_id = .{6} ** 16, .request_hash = rural.state_engine.Engine.hashCommand(command), .command = command });
    try std.testing.expectError(error.RevisionOverflow, commands.delete(std.testing.allocator, &db, .{ .incarnation = db.store_id, .receipt_epoch = (try db.status()).receipt_epoch }, write(7, 5, std.math.maxInt(u64), "")));
    try std.testing.expectEqual(@as(u64, 5), (try db.status()).sequence);
}
fn loweringFailures(allocator: std.mem.Allocator) !void {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var db = try Database.open(std.testing.allocator, std.testing.io, tmp.dir, "db", options);
    defer db.close();
    const first = write(1, 0, null, "{\"title\":\"One\"}");
    var second = first;
    second.id = "other";
    second.body_json = "{\"title\":\"Two\"}";
    _ = commands.batch(allocator, &db, .{ .incarnation = db.store_id, .receipt_epoch = (try db.status()).receipt_epoch }, .{1} ** 16, &.{ .{ .write = first, .mode = .create }, .{ .write = second, .mode = .create } }) catch |err| {
        try std.testing.expectEqual(@as(u64, 0), (try db.status()).sequence);
        return err;
    };
    try std.testing.expectEqual(@as(u64, 1), (try db.status()).sequence);
}
test "document batch lowering releases every failed allocation without publishing" {
    try std.testing.checkAllAllocationFailures(std.testing.allocator, loweringFailures, .{});
}

test "replace requires explicit expected revision in single and batch" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var db = try Database.open(std.testing.allocator, std.testing.io, tmp.dir, "db", options);
    defer db.close();
    _ = try commands.create(std.testing.allocator, &db, .{ .incarnation = db.store_id, .receipt_epoch = (try db.status()).receipt_epoch }, write(1, 0, null, "{\"title\":\"River\"}"));
    const missing = write(2, 1, null, "{\"title\":\"Changed\"}");
    try std.testing.expectError(error.MissingExpectedRevision, commands.replace(std.testing.allocator, &db, .{ .incarnation = db.store_id, .receipt_epoch = (try db.status()).receipt_epoch }, missing));
    try std.testing.expectError(error.MissingExpectedRevision, commands.batch(std.testing.allocator, &db, .{ .incarnation = db.store_id, .receipt_epoch = (try db.status()).receipt_epoch }, .{3} ** 16, &.{.{ .write = missing, .mode = .replace }}));
    try std.testing.expectEqual(@as(u64, 1), (try db.status()).sequence);
    try std.testing.expectEqual(@as(usize, 1), (try db.status()).receipts);
}
test "document delete rejects incident edges without publishing single or batch" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var db = try Database.open(std.testing.allocator, std.testing.io, tmp.dir, "db", options);
    defer db.close();
    _ = try commands.create(std.testing.allocator, &db, .{ .incarnation = db.store_id, .receipt_epoch = (try db.status()).receipt_epoch }, write(1, 0, null, "{\"title\":\"River\"}"));
    var other = write(2, 1, null, "{\"title\":\"Other\"}");
    other.id = "other";
    _ = try commands.create(std.testing.allocator, &db, .{ .incarnation = db.store_id, .receipt_epoch = (try db.status()).receipt_epoch }, other);
    const context = (try db.status()).context;
    var snapshot = try db.snapshot(1, context);
    defer snapshot.deinit();
    var edge = try rural.graph_relations.createPlan(std.testing.allocator, &snapshot, .{ .id = "edge", .from = "document/projects/river", .to = "document/projects/other", .kind = "link", .properties_json = "{}" });
    defer edge.deinit();
    const command: rural.state_engine.Command = .{ .batch = .{ .branch_id = 1, .expected_head = 2, .mutations = edge.mutations } };
    _ = try db.transact(db.store_id, .{ .receipt_epoch = (try db.status()).receipt_epoch, .context = context, .request_id = .{3} ** 16, .request_hash = rural.state_engine.Engine.hashCommand(command), .command = command });
    const before = try db.status();
    const deletion = write(4, 3, 1, "");
    try std.testing.expectError(error.IncidentEdges, commands.delete(std.testing.allocator, &db, .{ .incarnation = db.store_id, .receipt_epoch = (try db.status()).receipt_epoch }, deletion));
    var prior_edit = other;
    prior_edit.expected_head = 3;
    prior_edit.expected_revision = 1;
    prior_edit.body_json = "{\"title\":\"Changed before deletion\"}";
    try std.testing.expectError(error.IncidentEdges, commands.batch(std.testing.allocator, &db, .{ .incarnation = db.store_id, .receipt_epoch = (try db.status()).receipt_epoch }, .{5} ** 16, &.{ .{ .write = prior_edit, .mode = .replace }, .{ .write = deletion, .mode = .delete } }));
    try std.testing.expectEqual(@as(u64, 3), (try db.branchInfo(1, context)).head);
    const unchanged_other = (try commands.get(std.testing.allocator, &db, 1, "projects", "other")).?;
    defer std.testing.allocator.free(unchanged_other);
    try std.testing.expect(std.mem.indexOf(u8, unchanged_other, "Changed before deletion") == null);
    try std.testing.expectEqual(before.sequence, (try db.status()).sequence);
    try std.testing.expectEqual(before.receipts, (try db.status()).receipts);
    const stored = (try commands.get(std.testing.allocator, &db, 1, "projects", "river")).?;
    defer std.testing.allocator.free(stored);
    try std.testing.expect(std.mem.indexOf(u8, stored, "River") != null);
}
test "unknown critical semantics deny every mutation and batch but preserve reads and receipts" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var db = try Database.open(std.testing.allocator, std.testing.io, tmp.dir, "db", .{ .state = .{ .max_receipts = 1024 }, .journal = .{ .max_payload = 1024 * 1024, .max_log_bytes = 4 * 1024 * 1024 } });
    defer db.close();
    var initial = write(1, 0, null, "{\"title\":\"River\"}");
    initial.logical_request_hash = .{7} ** 32;
    _ = try commands.create(std.testing.allocator, &db, .{ .incarnation = db.store_id, .receipt_epoch = (try db.status()).receipt_epoch }, initial);
    const unsupported: schema.Definition = .{ .id = "project", .version = 1, .fields = &.{ .{ .name = "title", .primitive = .string }, .{ .name = "optional", .primitive = .boolean, .semantic = .{ .role = "future", .critical = true } } } };
    var blocked = write(2, 1, 1, "{\"title\":\"Changed\"}");
    blocked.schema = unsupported;
    for ([_]commands.Mode{ .create, .replace, .upsert, .delete, .patch }) |mode| {
        try std.testing.expectError(error.UnsupportedCriticalSemantics, commands.batch(std.testing.allocator, &db, .{ .incarnation = db.store_id, .receipt_epoch = (try db.status()).receipt_epoch }, .{2} ** 16, &.{.{ .write = blocked, .mode = mode, .patch = if (mode == .patch) .{ .set_json = "{}", .unset = &.{} } else null }}));
    }
    var valid = write(3, 1, null, "{\"title\":\"Other\"}");
    valid.id = "other";
    try std.testing.expectError(error.UnsupportedCriticalSemantics, commands.batch(std.testing.allocator, &db, .{ .incarnation = db.store_id, .receipt_epoch = (try db.status()).receipt_epoch }, .{3} ** 16, &.{ .{ .write = valid, .mode = .create }, .{ .write = blocked, .mode = .delete } }));
    try std.testing.expect((try commands.get(std.testing.allocator, &db, 1, "projects", "other")) == null);
    const record = (try commands.get(std.testing.allocator, &db, 1, "projects", "river")).?;
    defer std.testing.allocator.free(record);
    try std.testing.expect(std.mem.indexOf(u8, record, "River") != null);
    initial.schema = unsupported;
    const replayed = try commands.create(std.testing.allocator, &db, .{ .incarnation = db.store_id, .receipt_epoch = (try db.status()).receipt_epoch }, initial);
    try std.testing.expect(replayed.replayed);
    try std.testing.expectEqual(1, (try db.status()).sequence);
}
