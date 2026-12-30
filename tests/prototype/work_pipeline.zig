const std = @import("std");
const rural = @import("rural");
const pipeline = rural.work_pipeline;
const a = std.testing.allocator;
const quantity_schema: rural.document_schema.Definition = .{ .id = "quantity", .version = 1, .fields = &.{.{ .name = "quantity", .primitive = .integer, .required = true }} };
const selectors = [_]pipeline.Selector{ .{ .collection = "notes", .id = "a", .expected_revision = 1, .field = "quantity" }, .{ .collection = "notes", .id = "b", .expected_revision = 1, .field = "quantity" } };
fn write(id: u8, head: u64, record: []const u8, body: []const u8) rural.documents.Write {
    return .{ .request_id = .{id} ** 16, .branch_id = 1, .expected_head = head, .collection = "notes", .id = record, .schema = quantity_schema, .owner_id = "owner", .scope_id = "local", .body_json = body };
}
fn seed(engine: *rural.state_engine.Engine, record: []const u8, body: []const u8, revision: u64, deleted: bool) !void {
    var arena = std.heap.ArenaAllocator.init(a); defer arena.deinit();
    const allocator = arena.allocator();
    const encoded = try rural.document.encode(allocator, .{ .id = record, .collection = "notes", .schema_id = "quantity", .schema_version = 1, .revision = revision, .owner_id = "owner", .scope_id = "local", .deleted = deleted }, try rural.document.parseBody(allocator, body));
    const command: rural.state_engine.Command = .{ .batch = .{ .branch_id = 1, .expected_head = try engine.branchHead(1), .mutations = &.{.{ .put = .{ .key = try rural.document.key(allocator, "notes", record), .value = encoded } }} } };
    const serial: u8 = @intCast(try engine.branchHead(1) + 1);
    var prepared = try engine.prepare(.{ .context = engine.currentContext(), .receipt_epoch = engine.receipt_epochs.active, .request_id = .{serial} ** 16, .request_hash = rural.state_engine.Engine.hashCommand(command), .command = command }); defer prepared.deinit();
    _ = try engine.commit(&prepared);
}
test "owner-local quantity consumer emits exact sum and revision-bound provenance" {
    var engine = try rural.state_engine.Engine.init(a, .{}); defer engine.deinit();
    try seed(&engine, "a", "{\"quantity\":12}", 1, false); try seed(&engine, "b", "{\"quantity\":-2}", 1, false);
    var snapshot = try engine.snapshot(1); defer snapshot.deinit();
    var summary = try pipeline.compute(a, &snapshot, &selectors, .{}); defer summary.deinit();
    try std.testing.expectEqual(@as(i64, 10), summary.value);
    const body = try std.json.parseFromSlice(std.json.Value, a, summary.body_json, .{}); defer body.deinit();
    try rural.document_schema.validate(pipeline.summary_schema, body.value);
    const object = body.value.object;
    try std.testing.expectEqualStrings("owner_sum_i64/1", object.get("operator").?.string);
    try std.testing.expectEqualStrings("2", object.get("source_head").?.string);
    try std.testing.expectEqualStrings("1", object.get("source_branch").?.string);
    try std.testing.expectEqual(@as(usize, 2), object.get("sources").?.array.items.len);
    try std.testing.expectEqualStrings("a", object.get("sources").?.array.items[0].object.get("id").?.string);
    try std.testing.expectEqualStrings("1", object.get("sources").?.array.items[0].object.get("revision").?.string);
    try std.testing.expectEqual(@as(usize, 64), object.get("sources").?.array.items[0].object.get("document_digest").?.string.len);
    try std.testing.expectEqualStrings(&std.fmt.bytesToHex(summary.input_digest, .lower), object.get("input_digest").?.string);
}
test "missing stale duplicate noninteger and tombstoned quantity sources refuse" {
    var engine = try rural.state_engine.Engine.init(a, .{}); defer engine.deinit();
    try seed(&engine, "a", "{\"quantity\":12}", 1, false); try seed(&engine, "b", "{\"quantity\":\"2\"}", 1, false); try seed(&engine, "gone", "{\"quantity\":1}", 2, true);
    var snapshot = try engine.snapshot(1); defer snapshot.deinit();
    try std.testing.expectError(error.TypeMismatch, pipeline.compute(a, &snapshot, &selectors, .{}));
    var stale = selectors[0]; stale.expected_revision = 2;
    try std.testing.expectError(error.RevisionConflict, pipeline.compute(a, &snapshot, &.{stale}, .{}));
    var missing = selectors[0]; missing.id = "missing";
    try std.testing.expectError(error.NotFound, pipeline.compute(a, &snapshot, &.{missing}, .{}));
    var gone = selectors[0]; gone.id = "gone"; gone.expected_revision = 2;
    try std.testing.expectError(error.NotFound, pipeline.compute(a, &snapshot, &.{gone}, .{}));
    try std.testing.expectError(error.DuplicateSelector, pipeline.compute(a, &snapshot, &.{ selectors[0], selectors[0] }, .{}));
    var absent_field = selectors[0]; absent_field.field = "other";
    try std.testing.expectError(error.MissingRequired, pipeline.compute(a, &snapshot, &.{absent_field}, .{}));
    try std.testing.expectEqual(@as(u64, 3), try engine.branchHead(1));
}
test "checked ordered sum and downward caller resource ceilings refuse atomically" {
    var engine = try rural.state_engine.Engine.init(a, .{}); defer engine.deinit();
    try seed(&engine, "a", "{\"quantity\":9223372036854775807}", 1, false); try seed(&engine, "b", "{\"quantity\":1}", 1, false);
    var snapshot = try engine.snapshot(1); defer snapshot.deinit();
    try std.testing.expectError(error.Overflow, pipeline.compute(a, &snapshot, &selectors, .{}));
    try std.testing.expectError(error.InputLimit, pipeline.compute(a, &snapshot, &selectors, .{ .max_sources = 1 }));
    try std.testing.expectError(error.InputLimit, pipeline.compute(a, &snapshot, selectors[0..1], .{ .max_input_bytes = 1 }));
    try std.testing.expectError(error.OutputLimit, pipeline.compute(a, &snapshot, selectors[0..1], .{ .max_output_bytes = 1 }));
    try std.testing.expectError(error.InputLimit, pipeline.compute(a, &snapshot, &.{}, .{}));
    try std.testing.expectEqual(@as(u64, 2), try engine.branchHead(1));
}
test "retained snapshot summary never silently switches to current source revisions" {
    var engine = try rural.state_engine.Engine.init(a, .{}); defer engine.deinit();
    try seed(&engine, "a", "{\"quantity\":12}", 1, false); try seed(&engine, "b", "{\"quantity\":-2}", 1, false);
    var old = try engine.snapshot(1); defer old.deinit();
    var before = try pipeline.compute(a, &old, &selectors, .{}); defer before.deinit();
    try seed(&engine, "a", "{\"quantity\":13}", 2, false);
    var retained = try pipeline.compute(a, &old, &selectors, .{}); defer retained.deinit();
    try std.testing.expectEqualStrings(before.body_json, retained.body_json);
    var current = try engine.snapshot(1); defer current.deinit();
    try std.testing.expectError(error.RevisionConflict, pipeline.compute(a, &current, &selectors, .{}));
    var updated = selectors; updated[0].expected_revision = 2;
    var next = try pipeline.compute(a, &current, &updated, .{}); defer next.deinit();
    try std.testing.expectEqual(@as(i64, 11), next.value);
    try std.testing.expect(!std.mem.eql(u8, &before.input_digest, &next.input_digest));
}
fn allocationCompute(allocator: std.mem.Allocator, snapshot: *const rural.state_engine.Snapshot) !void { var summary = try pipeline.compute(allocator, snapshot, &selectors, .{}); defer summary.deinit(); }
test "compute allocation failures release output and leave retained root untouched" {
    var engine = try rural.state_engine.Engine.init(a, .{}); defer engine.deinit();
    try seed(&engine, "a", "{\"quantity\":12}", 1, false); try seed(&engine, "b", "{\"quantity\":-2}", 1, false);
    var snapshot = try engine.snapshot(1); defer snapshot.deinit();
    try std.testing.checkAllAllocationFailures(a, allocationCompute, .{&snapshot});
    try std.testing.expectEqual(@as(u64, 2), try engine.branchHead(1));
}
const options: rural.database.Options = .{ .journal = .{ .max_payload = 1024 * 1024, .max_log_bytes = 4 * 1024 * 1024 } };
test "combined near-cap input and output refuses even when each component fits" {
    var arena = std.heap.ArenaAllocator.init(a); defer arena.deinit(); const scratch = arena.allocator();
    const header: rural.document.Header = .{ .id = "a", .collection = "notes", .schema_id = "quantity", .schema_version = 1, .revision = 1, .owner_id = "owner", .scope_id = "local" };
    const empty = try rural.document.encode(scratch, header, try rural.document.parseBody(scratch, "{\"quantity\":7,\"padding\":\"\"}"));
    const padding = try scratch.alloc(u8, 65400 - empty.len); @memset(padding, 'x');
    const body = try std.fmt.allocPrint(scratch, "{{\"quantity\":7,\"padding\":\"{s}\"}}", .{padding});
    var engine = try rural.state_engine.Engine.init(a, .{}); defer engine.deinit(); try seed(&engine, "a", body, 1, false);
    var snapshot = try engine.snapshot(1); defer snapshot.deinit();
    try std.testing.expectEqual(@as(usize, 65400), snapshot.get("document/notes/a").?.len);
    try std.testing.expectError(error.OutputLimit, pipeline.compute(a, &snapshot, selectors[0..1], .{}));
    try std.testing.expectEqual(@as(u64, 1), try engine.branchHead(1));
}
test "ordinary summary batch retains exact canonical receipt and provenance after reopen" {
    var tmp = std.testing.tmpDir(.{}); defer tmp.cleanup();
    var db = try rural.database.Database.open(a, std.testing.io, tmp.dir, "store", options); var live = true; defer if (live) db.close();
    const original = try db.status();
    const namespace: rural.documents.Namespace = .{ .incarnation = original.store_id, .receipt_epoch = original.receipt_epoch };
    _ = try rural.documents.create(a, &db, namespace, write(1, 0, "a", "{\"quantity\":12}"));
    _ = try rural.documents.create(a, &db, namespace, write(2, 1, "b", "{\"quantity\":-2}"));
    var summary: pipeline.Summary = blk: { var snapshot = try db.snapshot(1, (try db.status()).context); defer snapshot.deinit(); break :blk try pipeline.compute(a, &snapshot, &selectors, .{}); }; defer summary.deinit();
    var arena = std.heap.ArenaAllocator.init(a); defer arena.deinit();
    const envelope = try rural.document.parseBody(arena.allocator(), "{\"protocol\":\"rural.prototype/1\",\"operation\":\"owner_sum\",\"expected_head\":\"2\",\"arguments\":{\"source_head\":\"2\",\"target_collection\":\"summaries\",\"target_id\":\"total\",\"operator\":\"owner_sum_i64/1\",\"sources\":[{\"collection\":\"notes\",\"id\":\"a\",\"expected_revision\":\"1\",\"field\":\"quantity\"},{\"collection\":\"notes\",\"id\":\"b\",\"expected_revision\":\"1\",\"field\":\"quantity\"}]}}");
    const logical = try rural.service_application.logicalHash(arena.allocator(), "owner", envelope);
    var target = write(3, 2, "total", summary.body_json); target.collection = "summaries"; target.schema = pipeline.summary_schema;
    const item: rural.documents.BatchItem = .{ .write = target, .mode = .create };
    const batch_options: rural.documents.BatchOptions = .{ .incarnation = namespace.incarnation, .receipt_epoch = namespace.receipt_epoch, .logical_request_hash = logical };
    const created = try rural.documents.batchWithOptions(a, &db, .{3} ** 16, &.{item}, batch_options);
    try std.testing.expectEqual(@as(u64, 3), created.receipt.head);
    const before = (try rural.documents.get(a, &db, 1, "summaries", "total")).?; defer a.free(before);
    db.close(); live = false;
    var reopened = try rural.database.Database.open(a, std.testing.io, tmp.dir, "store", options); defer reopened.close();
    const replay = try rural.documents.batchWithOptions(a, &reopened, .{3} ** 16, &.{item}, batch_options);
    try std.testing.expect(replay.replayed); try std.testing.expectEqual(created.receipt, replay.receipt);
    var changed = logical; changed[0] ^= 1;
    var conflicting_options = batch_options;
    conflicting_options.logical_request_hash = changed;
    try std.testing.expectError(error.IdempotencyConflict, rural.documents.batchWithOptions(a, &reopened, .{3} ** 16, &.{item}, conflicting_options));
    const after = (try rural.documents.get(a, &reopened, 1, "summaries", "total")).?; defer a.free(after); try std.testing.expectEqualStrings(before, after);
    try std.testing.expectEqual(@as(u64, 3), (try reopened.status()).sequence);
}
test "exact source count boundary and literal dotted fields" {
    var engine = try rural.state_engine.Engine.init(a, .{}); defer engine.deinit();
    var arena = std.heap.ArenaAllocator.init(a); defer arena.deinit();
    var many: [33]pipeline.Selector = undefined;
    for (&many, 0..) |*selector, i| {
        const id = try std.fmt.allocPrint(arena.allocator(), "row{d}", .{i});
        try seed(&engine, id, "{\"quantity.total\":1,\"quantity\":{\"total\":99}}", 1, false);
        selector.* = .{ .collection = "notes", .id = id, .expected_revision = 1, .field = "quantity.total" };
    }
    var snapshot = try engine.snapshot(1); defer snapshot.deinit();
    var summary = try pipeline.compute(a, &snapshot, many[0..32], .{ .max_sources = 100 }); defer summary.deinit();
    try std.testing.expectEqual(@as(i64, 32), summary.value);
    try std.testing.expectError(error.InputLimit, pipeline.compute(a, &snapshot, &many, .{ .max_sources = 100 }));
    try std.testing.expectEqual(@as(u64, 33), try engine.branchHead(1));
}
test "failed ordinary summary batch leaves no partial target or receipt" {
    var tmp = std.testing.tmpDir(.{}); defer tmp.cleanup();
    var db = try rural.database.Database.open(a, std.testing.io, tmp.dir, "store", options); defer db.close();
    const original = try db.status();
    const namespace: rural.documents.Namespace = .{ .incarnation = original.store_id, .receipt_epoch = original.receipt_epoch };
    _ = try rural.documents.create(a, &db, namespace, write(1, 0, "a", "{\"quantity\":7}"));
    var snapshot = try db.snapshot(1, (try db.status()).context); defer snapshot.deinit();
    var summary = try pipeline.compute(a, &snapshot, selectors[0..1], .{}); defer summary.deinit();
    var target = write(2, 1, "total", summary.body_json); target.collection = "summaries"; target.schema = pipeline.summary_schema;
    const first: rural.documents.BatchItem = .{ .write = target, .mode = .create };
    const conflicting: rural.documents.BatchItem = .{ .write = write(2, 1, "a", "{\"quantity\":8}"), .mode = .create };
    try std.testing.expectError(error.RevisionConflict, rural.documents.batch(a, &db, namespace, .{2} ** 16, &.{ first, conflicting }));
    try std.testing.expect((try rural.documents.get(a, &db, 1, "summaries", "total")) == null);
    const status = try db.status(); try std.testing.expectEqual(@as(u64, 1), status.sequence);
    try std.testing.expect((try db.receipt(namespace.incarnation, namespace.receipt_epoch, .{2} ** 16, status.context)) == null);
}
test "forged source envelope address refuses without mutation" {
    var engine = try rural.state_engine.Engine.init(a, .{}); defer engine.deinit();
    var arena = std.heap.ArenaAllocator.init(a); defer arena.deinit(); const scratch = arena.allocator();
    const encoded = try rural.document.encode(scratch, .{ .id = "different", .collection = "notes", .schema_id = "quantity", .schema_version = 1, .revision = 1, .owner_id = "owner", .scope_id = "local" }, try rural.document.parseBody(scratch, "{\"quantity\":7}"));
    const command: rural.state_engine.Command = .{ .batch = .{ .branch_id = 1, .expected_head = 0, .mutations = &.{.{ .put = .{ .key = "document/notes/a", .value = encoded } }} } };
    var prepared = try engine.prepare(.{ .context = engine.currentContext(), .receipt_epoch = engine.receipt_epochs.active, .request_id = .{1} ** 16, .request_hash = rural.state_engine.Engine.hashCommand(command), .command = command }); defer prepared.deinit();
    _ = try engine.commit(&prepared);
    var snapshot = try engine.snapshot(1); defer snapshot.deinit();
    try std.testing.expectError(error.DocumentIdentityMismatch, pipeline.compute(a, &snapshot, selectors[0..1], .{}));
    try std.testing.expectEqual(@as(u64, 1), try engine.branchHead(1));
}
