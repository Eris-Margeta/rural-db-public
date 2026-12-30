const std = @import("std");
const r = @import("rural");
const App = r.service_application.Application;
const Value = std.json.Value;
const reference = @import("work_reference.zig");

const job_id = "22" ** 16;
const grant_id = "11" ** 16;
const chunk_ids = [_][]const u8{ "31" ** 16, "32" ** 16, "33" ** 16, "34" ** 16 };
const entitlement_ids = [_][]const u8{ "41" ** 16, "42" ** 16, "43" ** 16, "44" ** 16 };
const options: r.database.Options = .{ .journal = .{ .max_payload = 1024 * 1024, .max_log_bytes = 16 * 1024 * 1024 } };
fn rawRecord(db: *r.database.Database, a: std.mem.Allocator) ![]u8 {
    var snapshot = try db.snapshot(2, (try db.status()).context);
    defer snapshot.deinit();
    return a.dupe(u8, snapshot.get("control/work-test") orelse return error.MissingWork);
}
fn assertReceipt(db: *r.database.Database, a: std.mem.Allocator, original: std.json.Value, request_id: u8) !void {
    const status = try db.status();
    const stored = (try db.receipt(status.store_id, status.receipt_epoch, .{request_id} ** 16, status.context)).?;
    try std.testing.expectEqual(@as(usize, 8), original.object.count());
    const fields = [_][]const u8{ "receipt_epoch", "store_id", "branch_id", "request_id", "committed_head", "durable_position", "logical_request_hash", "engine_command_hash" };
    const expected = [_][]const u8{
        try std.fmt.allocPrint(a, "{d}", .{stored.receipt_epoch}),
        try std.fmt.allocPrint(a, "{s}", .{std.fmt.bytesToHex(status.store_id, .lower)}),
        try std.fmt.allocPrint(a, "{d}", .{stored.branch_id}),
        try std.fmt.allocPrint(a, "{s}", .{std.fmt.bytesToHex(stored.request_id, .lower)}),
        try std.fmt.allocPrint(a, "{d}", .{stored.head}),
        try std.fmt.allocPrint(a, "{d}", .{stored.sequence}),
        try std.fmt.allocPrint(a, "{s}", .{std.fmt.bytesToHex(stored.logical_request_hash.?, .lower)}),
        try std.fmt.allocPrint(a, "{s}", .{std.fmt.bytesToHex(stored.request_hash, .lower)}),
    };
    for (fields, expected) |field, value| try std.testing.expectEqualStrings(original.object.get(field).?.string, value);
}
fn now(_: std.Io) !u64 {
    return 1000;
}

fn controlHead(app: *App) !u64 {
    return (try app.database.branchInfo(2, (try app.database.status()).context)).head;
}

// Keep the epoch, head and arguments of each intent independent of the session
// that delivers it. The arena owns both the wire body and the parsed response.
fn call(a: std.mem.Allocator, app: *App, principal: []const u8, id: u8, branch: u64, epoch: u64, head: ?u64, operation: []const u8, args: anytype) !Value {
    const body = try std.json.Stringify.valueAlloc(a, .{
        .protocol = r.client.protocol,
        .store_id = &std.fmt.bytesToHex(app.database.store_id, .lower),
        .session_id = &std.fmt.bytesToHex(app.session_id, .lower),
        .request_id = &std.fmt.bytesToHex([_]u8{id} ** 16, .lower),
        .branch_id = try std.fmt.allocPrint(a, "{d}", .{branch}),
        .receipt_epoch = if (head != null) try std.fmt.allocPrint(a, "{d}", .{epoch}) else null,
        .expected_head = if (head) |h| try std.fmt.allocPrint(a, "{d}", .{h}) else null,
        .operation = operation,
        .arguments = args,
    }, .{ .emit_null_optional_fields = false });
    const io = std.testing.io;
    const reply = try App.dispatch(app, .{ .allocator = a, .io = io, .body = body, .route = if (head != null) .command else .query, .principal_id = principal, .can_write = true, .deadline = std.Io.Clock.Timestamp.now(io, .awake).addDuration(.{ .clock = .awake, .raw = .fromSeconds(10) }) });
    return std.json.parseFromSliceLeaky(Value, a, reply.body, .{});
}

fn submit(a: std.mem.Allocator, app: *App, principal: []const u8, id: u8, operation: []const u8, args: anytype) !Value {
    const reply = try call(a, app, principal, id, 2, (try app.database.status()).receipt_epoch, try controlHead(app), operation, args);
    try std.testing.expect(reply.object.get("ok").?.bool);
    return reply;
}

fn refusal(reply: Value, code: []const u8) !void {
    try std.testing.expect(!reply.object.get("ok").?.bool);
    try std.testing.expectEqualStrings(code, reply.object.get("error").?.object.get("code").?.string);
}

fn request(status: r.database.Status, id: u8, command: r.state_engine.Command) r.state_engine.Request {
    return .{ .receipt_epoch = status.receipt_epoch, .context = status.context, .request_id = .{id} ** 16, .request_hash = r.state_engine.Engine.hashCommand(command), .command = command };
}

fn assertCopiedWork(db: *r.database.Database, a: std.mem.Allocator, original: []const u8, model: reference.Model) !void {
    const bytes = try rawRecord(db, a);
    try std.testing.expectEqualStrings(original, bytes);
    const record = try r.work_records.decode(a, bytes);
    const totals = record.contributions.totals;
    try std.testing.expectEqual(model.pool, totals.pool);
    try std.testing.expectEqual(model.provider, totals.provider);
    try std.testing.expectEqual(model.held, totals.held);
    try std.testing.expectEqual(model.postings, totals.postings);
    try std.testing.expectEqual(@as(usize, 1), record.workflow.job_count);
    const job = &record.workflow.jobs[0];
    try std.testing.expectEqual(.unknown, job.summary());
    try std.testing.expectEqual(model.status.len, job.chunk_count);
    for (job.chunks[0..job.chunk_count], model.status) |chunk, expected| {
        try std.testing.expectEqualStrings(@tagName(expected), @tagName(chunk.status));
        if (chunk.status == .cancelled) {
            try std.testing.expectEqual(@as(usize, 0), chunk.attempt_count);
        } else {
            try std.testing.expectEqual(@as(usize, 1), chunk.attempt_count);
            try std.testing.expectEqualStrings(@tagName(expected), @tagName(chunk.attempts[0].outbox.status));
        }
    }
}

test "work journal reopen and fresh backup restore retain exact receipt and unknown holds without activation" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var db = try r.database.Database.open(std.testing.allocator, std.testing.io, tmp.dir, "source", options);
    defer db.close();
    try r.service_profile.bootstrap(&db);
    var app: App = .{ .database = &db, .session_id = .{8} ** 16, .clock_fn = now };
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    for ([_][]const u8{ "enable_intent", "enable_wallet", "enable_proposals", "enable_work_test" }, 1..) |op, id| {
        _ = try submit(a, &app, "owner", @intCast(id), op, struct {}{});
    }
    _ = try submit(a, &app, "fixture-a", 10, "work_grant", .{ .expected_revision = "1", .grant_id = grant_id, .source_revision = "1", .source_digest = reference.vector_digest, .purpose = "synthetic-sum", .endpoint_id = "45" ** 16, .values = "64", .quote_units = "100", .not_before_ms = "100", .expires_ms = "10000" });
    var values: [64][]const u8 = undefined;
    for (&values, reference.values()) |*text, value| text.* = try std.fmt.allocPrint(a, "{d}", .{value});
    _ = try submit(a, &app, "fixture-a", 11, "work_admit", .{ .expected_revision = "2", .job_id = job_id, .grant_id = grant_id, .expected_grant_revision = "1", .values = values, .chunk_ids = chunk_ids, .entitlement_ids = entitlement_ids, .quote_units = "100" });
    _ = try submit(a, &app, "fixture-a", 80, "work_lease", .{ .expected_revision = "3", .job_id = job_id, .chunk_id = chunk_ids[0], .attempt_id = "51" ** 16, .deadline_ms = "5000" });
    const complete_head = try controlHead(&app);
    const complete_args = .{ .expected_revision = "4", .job_id = job_id, .chunk_id = chunk_ids[0], .attempt_id = "51" ** 16, .generation = "1", .source_digest = reference.vector_digest, .input_digest = reference.chunk_digests[0], .value = "136" };
    const source = try db.status();
    const original = try call(a, &app, "fixture-b", 81, 2, source.receipt_epoch, complete_head, "work_complete", complete_args);
    try std.testing.expect(original.object.get("ok").?.bool);
    try std.testing.expect(!original.object.get("result").?.object.get("replayed").?.bool);
    const receipt = original.object.get("receipt").?;
    const engine_receipt = (try db.receipt(source.store_id, source.receipt_epoch, .{81} ** 16, source.context)).?;
    _ = try submit(a, &app, "fixture-a", 82, "work_lease", .{ .expected_revision = "5", .job_id = job_id, .chunk_id = chunk_ids[1], .attempt_id = "52" ** 16, .deadline_ms = "5000" });
    _ = try submit(a, &app, "fixture-a", 83, "work_cancel", .{ .expected_revision = "6", .job_id = job_id });
    var model: reference.Model = .{};
    try model.apply(.admit);
    try model.apply(.{ .lease = 0 });
    try model.apply(.{ .accept = 0 });
    try model.apply(.{ .lease = 1 });
    try model.apply(.{ .unknown = 1 });
    try model.apply(.{ .cancel = 2 });
    try model.apply(.{ .cancel = 3 });
    const get_job = .{ .job_id = job_id };
    const live = try call(a, &app, "fixture-a", 90, 2, 0, null, "work_get", get_job);
    try std.testing.expect(live.object.get("ok").?.bool);
    const live_result = live.object.get("result").?.object;
    try std.testing.expectEqual(@as(usize, 4), live_result.count());
    try std.testing.expect(!live_result.get("quarantined").?.bool);
    const job = live_result.get("job").?.object;
    try std.testing.expectEqual(@as(usize, 7), job.count());
    try std.testing.expectEqualStrings(job_id, job.get("job_id").?.string);
    try std.testing.expectEqualStrings(grant_id, job.get("grant_id").?.string);
    try std.testing.expectEqualStrings("unknown", job.get("status").?.string);
    try std.testing.expectEqualStrings("4", job.get("total_chunks").?.string);
    try std.testing.expectEqualStrings("1", job.get("accepted_chunks").?.string);
    const rows = job.get("chunks").?.array.items;
    try std.testing.expectEqual(model.status.len, rows.len);
    for (rows, model.status, chunk_ids, entitlement_ids) |row, expected, chunk, entitlement| {
        try std.testing.expectEqual(@as(usize, 5), row.object.count());
        try std.testing.expectEqualStrings(@tagName(expected), row.object.get("status").?.string);
        try std.testing.expectEqualStrings(chunk, row.object.get("chunk_id").?.string);
        try std.testing.expectEqualStrings(entitlement, row.object.get("entitlement_id").?.string);
        try std.testing.expectEqualStrings("100", row.object.get("quote_units").?.string);
        try std.testing.expectEqualStrings(if (expected == .cancelled) "0" else "1", row.object.get("generation").?.string);
    }
    const totals = job.get("totals").?.object;
    try std.testing.expectEqual(@as(usize, 4), totals.count());
    try std.testing.expectEqualStrings("9900", totals.get("pool").?.string);
    try std.testing.expectEqualStrings("100", totals.get("provider").?.string);
    try std.testing.expectEqualStrings("100", totals.get("held").?.string);
    try std.testing.expectEqualStrings("1", totals.get("postings").?.string);
    const job_metadata = try std.json.Stringify.valueAlloc(a, live_result.get("job").?, .{});
    const original_bytes = try rawRecord(&db, a);
    try assertCopiedWork(&db, a, original_bytes, model);
    try assertReceipt(&db, a, receipt, 81);
    // A raw copy to a data branch must leave the work API protected.
    const data_head = (try db.branchInfo(1, (try db.status()).context)).head;
    const fork: r.state_engine.Command = .{ .fork = .{ .source_branch_id = 1, .target_branch_id = 3, .expected_source_head = data_head } };
    _ = try db.transact(source.store_id, request(source, 110, fork));
    const branch_head = (try db.branchInfo(3, (try db.status()).context)).head;
    const copied: r.state_engine.Command = .{ .batch = .{ .branch_id = 3, .expected_head = branch_head, .mutations = &.{.{ .put = .{ .key = "control/work-test", .value = original_bytes } }} } };
    _ = try db.transact(source.store_id, request(try db.status(), 111, copied));
    const protected = try call(a, &app, "fixture-a", 112, 3, 0, null, "work_get", get_job);
    try refusal(protected, "forbidden");
    const before = try db.status();
    const journal = try tmp.dir.readFileAlloc(std.testing.io, "source/journal.log", a, .limited(options.journal.max_log_bytes));
    const manifest = try r.backup.create(std.testing.allocator, std.testing.io, &db, tmp.dir, "work.rural", .{ .max_backup_bytes = 16 * 1024 * 1024 });
    try std.testing.expectEqual(before.store_id, manifest.store_id);
    try std.testing.expectEqual(before.sequence, manifest.last_sequence);
    var restored = try r.restore.intoNewDirectory(std.testing.allocator, std.testing.io, tmp.dir, "work.rural", "restored-work", options, 16 * 1024 * 1024);
    defer restored.database.close();
    var restored_app: App = .{ .database = &restored.database, .session_id = .{10} ** 16, .clock_fn = now };
    const status = try restored.database.status();
    try std.testing.expect(!std.mem.eql(u8, &before.store_id, &status.store_id));
    try std.testing.expectEqual(before.sequence, status.sequence);
    try std.testing.expectEqual(before.sequence + 1, status.receipt_sequence_floor);
    try std.testing.expectEqual(@as(usize, 0), status.receipts);
    try std.testing.expectError(error.WrongStore, restored.database.receipt(before.store_id, engine_receipt.receipt_epoch, engine_receipt.request_id, status.context));
    try std.testing.expect((try restored.database.receipt(status.store_id, status.receipt_epoch, engine_receipt.request_id, status.context)) == null);
    try assertCopiedWork(&restored.database, a, original_bytes, model);
    const meta = try call(a, &restored_app, "fixture-a", 120, 2, 0, null, "work_get", get_job);
    try refusal(meta, "wrong_store");
    const denied_cancel = try call(a, &restored_app, "fixture-a", 113, 2, status.receipt_epoch, try controlHead(&restored_app), "work_cancel", .{ .expected_revision = "7", .job_id = job_id });
    try refusal(denied_cancel, "wrong_store");
    try std.testing.expectEqual(before.sequence, (try restored.database.status()).sequence);
    try std.testing.expectError(error.PathAlreadyExists, r.restore.intoNewDirectory(std.testing.allocator, std.testing.io, tmp.dir, "work.rural", "restored-work", options, 16 * 1024 * 1024));

    const main = try restored.database.branchInfo(1, status.context);
    const fresh = request(status, 114, .{ .batch = .{ .branch_id = 1, .expected_head = main.head, .mutations = &.{.{ .create = .{ .key = "target-only", .value = "new" } }} } });
    const first = try restored.database.transact(status.store_id, fresh);
    try std.testing.expect(!first.replayed);
    try std.testing.expectEqual(before.sequence + 1, first.receipt.sequence);
    restored.database.close();
    var reopened = try r.database.Database.open(std.testing.allocator, std.testing.io, tmp.dir, "restored-work", options);
    defer reopened.close();
    const replay = try reopened.transact(status.store_id, fresh);
    try std.testing.expect(replay.replayed);
    try std.testing.expectEqual(first.receipt, replay.receipt);
    try std.testing.expectEqual(first.receipt.sequence, (try reopened.status()).sequence);
    try assertCopiedWork(&reopened, a, original_bytes, model);

    // The original session may still replay the work completion on its source.
    const repeat = try call(a, &app, "fixture-b", 81, 2, source.receipt_epoch, complete_head, "work_complete", complete_args);
    try std.testing.expect(repeat.object.get("ok").?.bool);
    try std.testing.expect(repeat.object.get("result").?.object.get("replayed").?.bool);
    try assertReceipt(&db, a, repeat.object.get("receipt").?, 81);
    try std.testing.expectEqual(before.sequence, (try db.status()).sequence);
    db.close();
    db = try r.database.Database.open(std.testing.allocator, std.testing.io, tmp.dir, "source", options);
    app = .{ .database = &db, .session_id = .{9} ** 16, .clock_fn = now };
    try std.testing.expectEqual(before.sequence, (try db.status()).sequence);
    try std.testing.expectEqual(engine_receipt, (try db.receipt(before.store_id, engine_receipt.receipt_epoch, .{81} ** 16, (try db.status()).context)).?);
    try assertReceipt(&db, a, receipt, 81);
    const quarantined = try call(a, &app, "fixture-a", 120, 2, 0, null, "work_get", get_job);
    try std.testing.expect(quarantined.object.get("ok").?.bool);
    const result = quarantined.object.get("result").?.object;
    try std.testing.expect(result.get("quarantined").?.bool);
    try std.testing.expectEqualStrings(job_metadata, try std.json.Stringify.valueAlloc(a, result.get("job").?, .{}));
    const denied_replay = try call(a, &app, "fixture-b", 81, 2, source.receipt_epoch, complete_head, "work_complete", complete_args);
    try refusal(denied_replay, "reconciliation_required");
    try std.testing.expectEqualStrings(original_bytes, try rawRecord(&db, a));
    try std.testing.expectEqual(before.sequence, (try db.status()).sequence);
    try std.testing.expectEqualSlices(u8, journal, try tmp.dir.readFileAlloc(std.testing.io, "source/journal.log", a, .limited(options.journal.max_log_bytes)));
}

test "work strict codec rejects duplicate unknown keys and over-budget framing without producing authority" {
    var arena=std.heap.ArenaAllocator.init(std.testing.allocator);defer arena.deinit();const a=arena.allocator();
    const record=try r.work_records.init(.{2}**16,.{8}**16,1000);
    const raw=try r.work_records.encode(a,&record);
    const decoded=try r.work_records.decode(a,raw);try decoded.validate();
    // One field added to an otherwise valid record cannot be an extension permit.
    const extra=try std.fmt.allocPrint(a,"{s},\"verified\":true}}",.{raw[0..raw.len-1]});
    if(r.work_records.decode(a,extra))|_|return error.AcceptedUnknownField else |_|{}
    const duplicate=try std.fmt.allocPrint(a,"{s},\"revision\":\"1\"}}",.{raw[0..raw.len-1]});
    if(r.work_records.decode(a,duplicate))|_|return error.AcceptedDuplicateField else |_|{}
    const huge=try a.alloc(u8,128*1024+1);@memset(huge,' ');
    if(r.work_records.decode(a,huge))|_|return error.AcceptedOverBudgetRecord else |_|{}
    const reread=try r.work_records.encode(a,&record);try std.testing.expectEqualStrings(raw,reread);
}
