const std = @import("std");
const rural = @import("rural");
const pending = rural.client_pending;
const mutation = rural.client_mutation;
const a = std.testing.allocator;
const io = std.testing.io;
fn titleDocument(allocator: std.mem.Allocator, view: rural.product_contracts.ViewStamp, identity: [16]u8, operation: mutation.Operation, collection: []const u8, id: []const u8, title: ?[]const u8, revision: ?u64) !mutation.Command {
    var value: std.json.Value = .null;
    var object: std.json.ObjectMap = .empty;
    defer object.deinit(allocator);
    if (title) |text| { try object.put(allocator, "title", .{ .string = text }); value = .{ .object = object }; }
    return mutation.prepareDocument(allocator, view, .{ .receipt_epoch = 1, .request_id = identity }, operation, collection, id, value, &.{}, revision);
}
const stamp: rural.product_contracts.ViewStamp = .{ .store_id = @splat(3), .branch_id = 1, .snapshot = 7, .schema_version = 1, .metric_version = 1, .authority_epoch = 1, .coverage_position = 1 };
fn command(allocator: std.mem.Allocator) !mutation.Command {
    return titleDocument(allocator, stamp, @splat(4), .create, "projects", "a", "Title", null);
}

test "pending persists original command privately and only exact clear removes it" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const path = try tmp.parent_dir.realPathFileAlloc(io, &tmp.sub_path, a);
    defer a.free(path);
    var cmd = try command(a);
    defer cmd.deinit(a);
    try std.testing.expect((try pending.load(a, io, path)) == null);
    try pending.save(a, io, path, &cmd);
    try pending.save(a, io, path, &cmd);
    var reopened = (try pending.load(a, io, path)).?;
    defer reopened.deinit(a);
    try std.testing.expectEqualStrings(cmd.body, reopened.body);
    const file = try tmp.dir.openFile(io, pending.name, .{});
    defer file.close(io);
    try std.testing.expectEqual(@as(u32, 0o600), (try file.stat(io)).permissions.toMode() & 0o777);
    var other = try titleDocument(a, stamp, @splat(5), .create, "projects", "a", "Other", null);
    defer other.deinit(a);
    try std.testing.expectError(error.PendingConflict, pending.save(a, io, path, &other));
    try std.testing.expectError(error.PendingConflict, pending.clear(a, io, path, &other));
    try pending.clear(a, io, path, &cmd);
    try pending.clear(a, io, path, &cmd);
    try std.testing.expect((try pending.load(a, io, path)) == null);
    const guard = try tmp.dir.openFile(io, pending.lock_name, .{});
    defer guard.close(io);
}

test "pending lock contention does not modify intent" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const path = try tmp.parent_dir.realPathFileAlloc(io, &tmp.sub_path, a);
    defer a.free(path);
    var cmd = try command(a);
    defer cmd.deinit(a);
    try pending.save(a, io, path, &cmd);
    const guard = try tmp.dir.openFile(io, pending.lock_name, .{ .mode = .read_write });
    defer guard.close(io);
    try std.testing.expect(try guard.tryLock(io, .exclusive));
    defer guard.unlock(io);
    try std.testing.expectError(error.PendingBusy, pending.load(a, io, path));
    try std.testing.expectError(error.PendingBusy, pending.save(a, io, path, &cmd));
    try std.testing.expectError(error.PendingBusy, pending.clear(a, io, path, &cmd));
}

fn oom(allocator: std.mem.Allocator) !void {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const path = try tmp.parent_dir.realPathFileAlloc(io, &tmp.sub_path, allocator);
    defer allocator.free(path);
    var cmd = try command(allocator);
    defer cmd.deinit(allocator);
    try pending.save(allocator, io, path, &cmd);
    try pending.save(allocator, io, path, &cmd);
    var read = (try pending.load(allocator, io, path)).?;
    defer read.deinit(allocator);
    try pending.clear(allocator, io, path, &cmd);
}
test "pending allocation failures release commands descriptors and locks" {
    try std.testing.checkAllAllocationFailures(a, oom, .{});
}

test "pending rejects metadata tampering arbitrary operations and crashed partial bytes" {
    var cmd = try command(a);
    defer cmd.deinit(a);
    try std.testing.expectError(error.InvalidPending, pending.fromBodyVersion(a, @splat(9), cmd.body, 2));
    const altered = try std.mem.replaceOwned(u8, a, cmd.body, "create", "import");
    defer a.free(altered);
    try std.testing.expectError(error.InvalidPending, pending.fromBodyVersion(a, stamp.store_id, altered, 2));
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const path = try tmp.parent_dir.realPathFileAlloc(io, &tmp.sub_path, a);
    defer a.free(path);
    try tmp.dir.writeFile(io, .{ .sub_path = pending.name, .data = "{" });
    try std.testing.expectError(error.UnexpectedEndOfInput, pending.load(a, io, path));
    try std.testing.expectError(error.UnexpectedEndOfInput, pending.save(a, io, path, &cmd));
    try std.testing.expectError(error.UnexpectedEndOfInput, pending.clear(a, io, path, &cmd));
    const retained = try tmp.dir.readFileAlloc(io, pending.name, a, .limited(10));
    defer a.free(retained);
    try std.testing.expectEqualStrings("{", retained);
}

test "pending validates wrapper branch request and unknown fields without deleting bytes" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const path = try tmp.parent_dir.realPathFileAlloc(io, &tmp.sub_path, a);
    defer a.free(path);
    var cmd = try command(a);
    defer cmd.deinit(a);
    try pending.save(a, io, path, &cmd);
    const original = try tmp.dir.readFileAlloc(io, pending.name, a, .limited(pending.max_bytes));
    defer a.free(original);
    const changed = try std.mem.replaceOwned(u8, a, original, "\"branch_id\":\"1\"", "\"branch_id\":\"2\"");
    defer a.free(changed);
    try tmp.dir.writeFile(io, .{ .sub_path = pending.name, .data = changed });
    try std.testing.expectError(error.InvalidPending, pending.load(a, io, path));
    try std.testing.expectError(error.InvalidPending, pending.clear(a, io, path, &cmd));
    const changed_id = try std.mem.replaceOwned(u8, a, original, "\"request_id\":\"04040404040404040404040404040404\"", "\"request_id\":\"05050505050505050505050505050505\"");
    defer a.free(changed_id);
    try tmp.dir.writeFile(io, .{ .sub_path = pending.name, .data = changed_id });
    try std.testing.expectError(error.InvalidPending, pending.load(a, io, path));
    const unknown = try std.mem.replaceOwned(u8, a, original, "\"version\":2", "\"version\":2,\"token\":\"secret\"");
    defer a.free(unknown);
    try tmp.dir.writeFile(io, .{ .sub_path = pending.name, .data = unknown });
    try std.testing.expectError(error.UnknownField, pending.load(a, io, path));
}

test "pending rejection allowlist excludes unknown and successful responses" {
    for ([_][]const u8{ "conflict", "idempotency_conflict", "schema_violation", "unique_violation", "invalid_relation", "unsupported_critical_semantics", "internal", "unauthorized", "unavailable" }, 0..) |code, index| {
        const raw = try std.json.Stringify.valueAlloc(a, .{ .protocol = rural.client.protocol, .request_id = "04040404040404040404040404040404", .ok = false, .@"error" = .{ .code = code } }, .{});
        defer a.free(raw);
        var response = try rural.client.decode(a, raw, "04040404040404040404040404040404");
        defer response.deinit();
        _ = index;
        try std.testing.expect(!pending.definitiveRejection(&response));
        response.ok = true;
        try std.testing.expect(!pending.definitiveRejection(&response));
    }
}

test "pending bounds stored input and accepts only validated native command shapes" {
    for ([_]mutation.Operation{ .create, .replace, .delete }) |op| {
        var cmd = try titleDocument(a, stamp, @splat(4), op, "projects", "a", if (op == .delete) null else "Title", if (op == .create) null else 2);
        defer cmd.deinit(a);
        var recovered = try pending.fromBodyVersion(a, stamp.store_id, cmd.body, 2);
        defer recovered.deinit(a);
        try std.testing.expectEqualStrings(cmd.body, recovered.body);
    }
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const path = try tmp.parent_dir.realPathFileAlloc(io, &tmp.sub_path, a);
    defer a.free(path);
    var cmd = try command(a);
    defer cmd.deinit(a);
    cmd.request_id = @splat(9);
    try std.testing.expectError(error.InvalidPending, pending.save(a, io, path, &cmd));
    try std.testing.expect((try pending.load(a, io, path)) == null);
    const oversized = try a.alloc(u8, pending.max_bytes + 1);
    defer a.free(oversized);
    @memset(oversized, ' ');
    try tmp.dir.writeFile(io, .{ .sub_path = pending.name, .data = oversized });
    try std.testing.expectError(error.InvalidPending, pending.load(a, io, path));
}

fn versionTwo(allocator: std.mem.Allocator) !void {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const path = try tmp.parent_dir.realPathFileAlloc(io, &tmp.sub_path, allocator);
    defer allocator.free(path);
    var parsed = try std.json.parseFromSlice(std.json.Value, allocator, "{\"count\":9007199254740993}", .{ .parse_numbers = false });
    defer parsed.deinit();
    var cmd = try mutation.prepareDocument(allocator, stamp, .{ .receipt_epoch = 1, .request_id = @splat(8) }, .replace, "custom", "one", parsed.value, &.{"old"}, 3);
    defer cmd.deinit(allocator);
    try pending.save(allocator, io, path, &cmd);
    var loaded = (try pending.load(allocator, io, path)).?;
    defer loaded.deinit(allocator);
    try std.testing.expectEqual(@as(u8, 2), loaded.pending_version);
    try std.testing.expectEqualStrings(cmd.body, loaded.body);
    try std.testing.expectEqualSlices(u8, &cmd.request_id, &loaded.request_id);
    try pending.save(allocator, io, path, &loaded);
    try pending.clear(allocator, io, path, &loaded);
}
test "pending version two exact recovery and all allocation rollback" {
    try versionTwo(a);
    try std.testing.checkAllAllocationFailures(a, versionTwo, .{});
}
test "pending versions reject future operations wrong store and version substitution" {
    var cmd = try mutation.prepareDocument(a, stamp, .{ .receipt_epoch = 1, .request_id = @splat(8) }, .create, "custom", "one", .{ .object = .{} }, &.{}, null);
    defer cmd.deinit(a);
    try std.testing.expectError(error.InvalidPending, pending.fromBodyVersion(a, stamp.store_id, cmd.body, 3));
    try std.testing.expectError(error.InvalidPending, pending.fromBodyVersion(a, @splat(9), cmd.body, 2));
    const batch = try std.mem.replaceOwned(u8, a, cmd.body, "\"operation\":\"create\"", "\"operation\":\"batch\"");
    defer a.free(batch);
    try std.testing.expectError(error.InvalidPending, pending.fromBodyVersion(a, stamp.store_id, batch, 2));
    try std.testing.expectError(error.InvalidPending, pending.fromBodyVersion(a, stamp.store_id, cmd.body, 1));
}
test "pending version two schema and relation command shapes are allowlisted" {
    var schema_json = try std.json.parseFromSlice(std.json.Value, a, "{\"format\":\"3\",\"id\":\"custom\",\"version\":\"1\",\"fields\":[]}", .{});
    defer schema_json.deinit();
    var schema_command = try mutation.prepareSchema(a, stamp, .{ .receipt_epoch = 1, .request_id = @splat(8) }, "custom", schema_json.value);
    defer schema_command.deinit(a);
    var checked_schema = try pending.fromBodyVersion(a, stamp.store_id, schema_command.body, 2);
    defer checked_schema.deinit(a);
    for ([_]mutation.RelationOperation{ .create, .delete }) |op| {
        var relation = try mutation.prepareRelation(a, stamp, .{ .receipt_epoch = 1, .request_id = @splat(8) }, op, "edge", if (op == .create) "document/custom/a" else null, if (op == .create) "document/custom/b" else null, if (op == .create) "relates" else null, if (op == .create) .{ .object = .{} } else .null);
        defer relation.deinit(a);
        var checked = try pending.fromBodyVersion(a, stamp.store_id, relation.body, 2);
        defer checked.deinit(a);
        try std.testing.expectEqualStrings(relation.body, checked.body);
    }
}

test "pending clears authenticated explicit no-effect proof but never uncertain codes" {
    for ([_][]const u8{ "limit_exceeded", "invalid_request", "outcome_unknown", "receipt_expired_unknown_outcome", "internal", "unavailable", "storage_unavailable", "corrupt_store", "deadline_exceeded", "stale_session" }, 0..) |code, index| {
        const raw = try std.json.Stringify.valueAlloc(a, .{ .protocol = rural.client.protocol, .request_id = "04040404040404040404040404040404", .ok = false, .@"error" = .{ .code = code, .rejection_proven = true } }, .{});
        defer a.free(raw);
        var response = try rural.client.decode(a, raw, "04040404040404040404040404040404");
        defer response.deinit();
        try std.testing.expectEqual(index < 2, pending.definitiveRejection(&response));
    }
}

test "pending retains missing false and malformed proof for nonlegacy rejections" {
    for ([_][]const u8{ "{}", "{\"rejection_proven\":false}", "{\"rejection_proven\":\"true\"}", "{\"rejection_proven\":1}", "{\"rejection_proven\":null}" }) |proof| {
        var parsed = try std.json.parseFromSlice(std.json.Value, a, proof, .{});
        defer parsed.deinit();
        try parsed.value.object.put(parsed.arena.allocator(), "code", .{ .string = "invalid_request" });
        const raw = try std.json.Stringify.valueAlloc(a, .{ .protocol = rural.client.protocol, .request_id = "04040404040404040404040404040404", .ok = false, .@"error" = parsed.value }, .{});
        defer a.free(raw);
        var response = try rural.client.decode(a, raw, "04040404040404040404040404040404");
        defer response.deinit();
        try std.testing.expect(!pending.definitiveRejection(&response));
    }
}

test "proven matching rejection clears saved intent while uncertain proof preserves exact retry" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const path = try tmp.parent_dir.realPathFileAlloc(io, &tmp.sub_path, a);
    defer a.free(path);
    var cmd = try command(a);
    defer cmd.deinit(a);
    for ([_][]const u8{ "outcome_unknown", "limit_exceeded", "invalid_request" }) |code| {
        try pending.save(a, io, path, &cmd);
        const raw = try std.json.Stringify.valueAlloc(a, .{ .protocol = rural.client.protocol, .request_id = "04040404040404040404040404040404", .ok = false, .@"error" = .{ .code = code, .rejection_proven = true } }, .{});
        defer a.free(raw);
        var response = try rural.client.decode(a, raw, "04040404040404040404040404040404");
        defer response.deinit();
        if (pending.definitiveRejection(&response)) try pending.clear(a, io, path, &cmd);
        if (std.mem.eql(u8, code, "outcome_unknown")) {
            var retained = (try pending.load(a, io, path)).?;
            defer retained.deinit(a);
            try std.testing.expectEqualStrings(cmd.body, retained.body);
            try std.testing.expectEqualSlices(u8, &cmd.request_id, &retained.request_id);
        } else try std.testing.expect((try pending.load(a, io, path)) == null);
    }
}

fn dispatchPending(app: *rural.service_application.Application, allocator: std.mem.Allocator, body: []const u8) !rural.service_loopback.Response {
    return rural.service_application.Application.dispatch(app, .{
        .allocator = allocator,
        .io = io,
        .body = body,
        .route = .command,
        .principal_id = "owner",
        .can_write = true,
        .deadline = std.Io.Clock.Timestamp.now(io, .awake).addDuration(.{ .clock = .awake, .raw = .fromSeconds(10) }),
    });
}

test "a committed pending request survives queue refusal until its original receipt is replayed" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var arena = std.heap.ArenaAllocator.init(a);
    defer arena.deinit();
    const scratch = arena.allocator();
    const path = try tmp.parent_dir.realPathFileAlloc(io, &tmp.sub_path, scratch);
    var db = try rural.database.Database.open(a, io, tmp.dir, "store", .{
        .journal = .{ .max_payload = 256 * 1024, .max_log_bytes = 4 * 1024 * 1024 },
    });
    defer db.close();
    try rural.service_profile.bootstrap(&db);
    var app: rural.service_application.Application = .{ .database = &db, .session_id = @splat(1) };
    defer app.deinitLeases();
    const before = try db.status();
    const session: rural.client_session.Session = .{
        .descriptor = .{ .store_id = before.store_id, .session_id = app.session_id, .endpoint_port = 0, .owner_token_file = "" },
        .token = @splat(0),
    };
    var view = stamp;
    view.store_id = before.store_id;
    view.snapshot = (try db.branchInfo(view.branch_id, before.context)).head;
    const schema = try std.json.parseFromSliceLeaky(std.json.Value, scratch,
        \\{"format":"3","id":"note","version":"1","fields":[]}
    , .{});
    var cmd = try mutation.prepareSchema(a, view, .{ .receipt_epoch = before.receipt_epoch, .request_id = @splat(4) }, "notes", schema);
    defer cmd.deinit(a);
    try pending.save(a, io, path, &cmd);
    const saved = try tmp.dir.readFileAlloc(io, pending.name, scratch, .limited(pending.max_bytes));
    const first = try session.prepare(scratch, .command, cmd.body);
    // Drop the first reply before the client sees it. Read the oracle from the store.
    _ = try dispatchPending(&app, scratch, first.body);
    const committed = try db.status();
    try std.testing.expectEqual(before.receipts + 1, committed.receipts);
    const original = (try db.receipt(cmd.store_id, cmd.receipt_epoch, cmd.request_id, committed.context)) orelse return error.MissingReceipt;
    try std.testing.expectEqual(original.head, (try db.branchInfo(cmd.branch_id, committed.context)).head);

    app.commit_queue.setLimits(io, .{ .bytes = 1 });
    const refused = try dispatchPending(&app, scratch, first.body);
    try std.testing.expectEqual(.service_unavailable, refused.status);
    var busy = try rural.client.decode(a, refused.body, &first.request_id);
    defer busy.deinit();
    try std.testing.expect(std.mem.eql(u8, busy.errorCode() orelse return error.MissingErrorCode, "busy"));
    const failure = busy.parsed.value.object.get("error").?.object;
    try std.testing.expect(failure.get("rejection_proven").?.bool);
    try std.testing.expect(std.mem.eql(u8, failure.get("retry").?.string, "same_identity"));
    try std.testing.expectEqual(app.commit_queue.retryAfterMs(io), try std.fmt.parseInt(u64, failure.get("retry_after_ms").?.string, 10));
    if (pending.definitiveRejection(&busy)) try pending.clear(a, io, path, &cmd);
    try std.testing.expect(std.mem.eql(u8, saved, try tmp.dir.readFileAlloc(io, pending.name, scratch, .limited(pending.max_bytes))));
    var retained = (try pending.load(a, io, path)) orelse return error.MissingPending;
    defer retained.deinit(a);
    try std.testing.expectEqual(cmd.request_id, retained.request_id);
    try std.testing.expect(std.mem.eql(u8, cmd.body, retained.body));

    // Neither a different envelope ID nor an ill-typed receipt authorizes clearing.
    try std.testing.expectError(error.ResponseIdentityMismatch, rural.client.decode(a, refused.body, "05050505050505050505050505050505"));
    const malformed = try std.json.Stringify.valueAlloc(scratch, .{ .protocol = rural.client.protocol, .request_id = &first.request_id, .ok = true, .receipt = "bad\n\x1b\"" }, .{});
    var invalid = try rural.client.decode(a, malformed, &first.request_id);
    defer invalid.deinit();
    try std.testing.expectError(error.InvalidReceipt, mutation.receipt(&retained, &invalid));

    app.commit_queue.setLimits(io, .{});
    const retry = try session.prepare(scratch, .command, retained.body);
    try std.testing.expect(std.mem.eql(u8, first.body, retry.body));
    const reply = try dispatchPending(&app, scratch, retry.body);
    var response = try rural.client.decode(a, reply.body, &retry.request_id);
    defer response.deinit();
    const receipt = try mutation.receipt(&retained, &response);
    try std.testing.expect(receipt.replayed);
    try std.testing.expectEqual(original.request_id, receipt.request_id);
    try std.testing.expectEqual(original.branch_id, receipt.branch_id);
    try std.testing.expectEqual(original.head, receipt.committed_head);
    try std.testing.expectEqual(original.sequence, receipt.durable_position);
    const wire_receipt = response.parsed.value.object.get("receipt").?.object;
    try std.testing.expect(std.mem.eql(u8, &std.fmt.bytesToHex(original.request_hash, .lower), wire_receipt.get("engine_command_hash").?.string));
    try std.testing.expect(std.mem.eql(u8, &std.fmt.bytesToHex(original.logical_request_hash.?, .lower), wire_receipt.get("logical_request_hash").?.string));
    const after = try db.status();
    try std.testing.expectEqual(committed.sequence, after.sequence);
    try std.testing.expectEqual(committed.receipts, after.receipts);
    try std.testing.expectEqual(original.head, (try db.branchInfo(cmd.branch_id, after.context)).head);
    try std.testing.expect(std.mem.eql(u8, saved, try tmp.dir.readFileAlloc(io, pending.name, scratch, .limited(pending.max_bytes))));
    try pending.clear(a, io, path, &retained);
    try std.testing.expect((try pending.load(a, io, path)) == null);
}

test "pending preserves historical relation deletion identity through durable reopen" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const path = try tmp.parent_dir.realPathFileAlloc(io, &tmp.sub_path, a);
    defer a.free(path);
    var cmd = try mutation.prepareRelation(a, stamp, .{ .receipt_epoch = 1, .request_id = @splat(8) }, .delete, "legacy / edge!?", null, null, null, .null);
    defer cmd.deinit(a);
    try pending.save(a, io, path, &cmd);
    var recovered = (try pending.load(a, io, path)).?;
    defer recovered.deinit(a);
    try std.testing.expectEqualStrings(cmd.body, recovered.body);
    try std.testing.expectEqualSlices(u8, &cmd.request_id, &recovered.request_id);
    try pending.clear(a, io, path, &recovered);
    try std.testing.expect((try pending.load(a, io, path)) == null);
}
fn mergePendingAllocations(allocator: std.mem.Allocator) !void {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const path = try tmp.parent_dir.realPathFileAlloc(io, &tmp.sub_path, allocator);
    defer allocator.free(path);
    var command_merge = try mutation.prepareMerge(allocator, stamp, .{ .receipt_epoch = 1, .request_id = @splat(8) }, 3, 11, "notes", @splat(0xab), &.{.{ .id = "a", .choice = .base }});
    defer command_merge.deinit(allocator);
    try pending.save(allocator, io, path, &command_merge);
    var recovered = (try pending.load(allocator, io, path)).?;
    defer recovered.deinit(allocator);
    try std.testing.expectEqualStrings(command_merge.body, recovered.body);
    try pending.clear(allocator, io, path, &recovered);
}
test "pending merge exact roundtrip persistence and allocation rollback" {
    try std.testing.checkAllAllocationFailures(a, mergePendingAllocations, .{});
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const path = try tmp.parent_dir.realPathFileAlloc(io, &tmp.sub_path, a);
    defer a.free(path);
    var merge_command = try mutation.prepareMerge(a, stamp, .{ .receipt_epoch = 1, .request_id = @splat(8) }, 3, 11, "notes", @splat(0xab), &.{.{ .id = "a", .choice = .target }});
    defer merge_command.deinit(a);
    const padded = try std.fmt.allocPrint(a, " \n{s}\t ", .{merge_command.body});
    defer a.free(padded);
    var original = try pending.fromBodyVersion(a, stamp.store_id, padded, 4);
    defer original.deinit(a);
    try pending.save(a, io, path, &original);
    try pending.save(a, io, path, &original);
    var reopened = (try pending.load(a, io, path)).?;
    defer reopened.deinit(a);
    try std.testing.expectEqual(@as(u8, 4), reopened.pending_version);
    try std.testing.expectEqualStrings(padded, reopened.body);
    try std.testing.expectEqual(original.request_id, reopened.request_id);
    var changed = try mutation.prepareMerge(a, stamp, .{ .receipt_epoch = 1, .request_id = @splat(8) }, 3, 12, "notes", @splat(0xab), &.{.{ .id = "a", .choice = .target }});
    defer changed.deinit(a);
    try std.testing.expectError(error.PendingConflict, pending.save(a, io, path, &changed));
    try std.testing.expectError(error.PendingConflict, pending.clear(a, io, path, &changed));
    try pending.clear(a, io, path, &original);
}
test "pending merge strict shape hash choices identities version and size" {
    var cmd = try mutation.prepareMerge(a, stamp, .{ .receipt_epoch = 1, .request_id = @splat(8) }, 3, 11, "notes", @splat(0xab), &.{.{ .id = "a", .choice = .source }});
    defer cmd.deinit(a);
    for ([_]struct { old: []const u8, new: []const u8 }{
        .{ .old = "\"merge\"", .new = "\"fork\"" },
        .{ .old = "\"source_branch_id\":\"3\"", .new = "\"source_branch_id\":\"1\"" },
        .{ .old = "\"source_head\":\"11\"", .new = "\"source_head\":\"011\"" },
        .{ .old = "\"choice\":\"source\"", .new = "\"choice\":\"delete\"" },
        .{ .old = "\"choice\":\"source\"", .new = "\"choice\":0" },
        .{ .old = "\"choice\":\"source\"", .new = "\"choice\":\"0\"" },
        .{ .old = "\"choice\":\"source\"", .new = "\"choice\":\"future\"" },
        .{ .old = "\"plan_hash\":\"ab", .new = "\"plan_hash\":\"AB" },
        .{ .old = "\"resolutions\":", .new = "\"unexpected\":true,\"resolutions\":" },
        .{ .old = "\"id\":\"a\"", .new = "\"id\":\"a\",\"extra\":false" },
        .{ .old = "\"expected_head\":\"7\"", .new = "\"expected_head\":\"-1\"" },
    }) |change| {
        const altered = try std.mem.replaceOwned(u8, a, cmd.body, change.old, change.new);
        defer a.free(altered);
        try std.testing.expectError(error.InvalidPending, pending.fromBodyVersion(a, stamp.store_id, altered, 4));
    }
    try std.testing.expectError(error.InvalidPending, pending.fromBodyVersion(a, @splat(9), cmd.body, 4));
    for ([_]u8{ 1, 2, 3, 5 }) |version| {
        if (pending.fromBodyVersion(a, stamp.store_id, cmd.body, version)) |value| {
            var invalid = value;
            invalid.deinit(a);
            return error.AcceptedWrongVersion;
        } else |_| {}
    }
    const oversized = try a.alloc(u8, mutation.max_merge_bytes + 1);
    defer a.free(oversized);
    @memset(oversized, ' ');
    @memcpy(oversized[0..cmd.body.len], cmd.body);
    var boundary = try pending.fromBodyVersion(a, stamp.store_id, oversized[0..mutation.max_merge_bytes], 4);
    defer boundary.deinit(a);
    try std.testing.expectEqual(@as(usize, mutation.max_merge_bytes), boundary.body.len);
    try std.testing.expectError(error.InvalidPending, pending.fromBodyVersion(a, stamp.store_id, oversized, 4));
}

const compass_body = "{\"protocol\":\"rural.prototype/2\",\"store_id\":\"03030303030303030303030303030303\",\"receipt_epoch\":\"1\",\"request_id\":\"04040404040404040404040404040404\",\"branch_id\":\"1\",\"expected_head\":\"7\",\"operation\":\"compass_set_state\",\"arguments\":{\"id\":\"11111111111111111111111111111111\",\"state\":\"paused\",\"expected_revision\":\"1\"}}";

test "pending5 persists exact principal and refuses cross-principal clear or overwrite" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const path = try tmp.parent_dir.realPathFileAlloc(io, &tmp.sub_path, a);
    defer a.free(path);
    var cmd = try pending.fromBodyPrincipal(a, stamp.store_id, compass_body, 5, .fixture_a);
    defer cmd.deinit(a);
    try pending.save(a, io, path, &cmd);
    var restored = (try pending.load(a, io, path)).?;
    defer restored.deinit(a);
    try std.testing.expectEqual(rural.client_session.Principal.fixture_a, restored.principal);
    try std.testing.expectEqualStrings(compass_body, restored.body);
    var other = try pending.fromBodyPrincipal(a, stamp.store_id, compass_body, 5, .fixture_b);
    defer other.deinit(a);
    try std.testing.expectError(error.PendingConflict, pending.save(a, io, path, &other));
    try std.testing.expectError(error.PendingConflict, pending.clear(a, io, path, &other));
    try std.testing.expectError(error.InvalidPending, pending.fromBodyVersion(a, stamp.store_id, compass_body, 5));
    try pending.clear(a, io, path, &restored);
    try std.testing.expect((try pending.load(a, io, path)) == null);
}

test "legacy envelope forbids principal and version5 requires exact principal" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const path = try tmp.parent_dir.realPathFileAlloc(io, &tmp.sub_path, a);
    defer a.free(path);
    var old = try command(a);
    defer old.deinit(a);
    old.principal = .fixture_a;
    try std.testing.expectError(error.InvalidPending, pending.save(a, io, path, &old));
    old.principal = .owner;
    try pending.save(a, io, path, &old);
    const legacy = try tmp.dir.readFileAlloc(io, pending.name, a, .limited(pending.max_bytes));
    defer a.free(legacy);
    try std.testing.expect(std.mem.indexOf(u8, legacy, "principal") == null);
    const injected = try std.mem.concat(a, u8, &.{ "{\"principal\":\"owner\",", legacy[1..] });
    defer a.free(injected);
    try tmp.dir.writeFile(io, .{ .sub_path = pending.name, .data = injected });
    if (pending.load(a, io, path)) |value| {
        if (value) |v| {
            var invalid = v;
            invalid.deinit(a);
        }
        return error.LegacyPrincipalAccepted;
    } else |_| {}
    try tmp.dir.deleteFile(io, pending.name);
    var cmd = try pending.fromBodyPrincipal(a, stamp.store_id, compass_body, 5, .fixture_a);
    defer cmd.deinit(a);
    try pending.save(a, io, path, &cmd);
    const encoded = try tmp.dir.readFileAlloc(io, pending.name, a, .limited(pending.max_bytes));
    defer a.free(encoded);
    const missing = try std.mem.replaceOwned(u8, a, encoded, ",\"principal\":\"fixture-a\"", "");
    defer a.free(missing);
    try tmp.dir.writeFile(io, .{ .sub_path = pending.name, .data = missing });
    if (pending.load(a, io, path)) |value| {
        if (value) |v| {
            var invalid = v;
            invalid.deinit(a);
        }
        return error.MissingPrincipalAccepted;
    } else |_| {}
    for ([_][]const u8{ "fixture_c", "fixture_a", "" }) |bad| {
        const changed = try std.mem.replaceOwned(u8, a, encoded, "fixture-a", bad);
        defer a.free(changed);
        try tmp.dir.writeFile(io, .{ .sub_path = pending.name, .data = changed });
        try std.testing.expectError(error.InvalidPending, pending.load(a, io, path));
    }
}

fn versionFiveAllocations(allocator: std.mem.Allocator) !void {
    var cmd = try pending.fromBodyPrincipal(allocator, stamp.store_id, compass_body, 5, .fixture_b);
    defer cmd.deinit(allocator);
    try std.testing.expectEqual(rural.client_session.Principal.fixture_b, cmd.principal);
}
test "pending5 validation rolls back allocation failure" {
    try std.testing.checkAllAllocationFailures(a, versionFiveAllocations, .{});
}

const mandate_body = "{\"protocol\":\"rural.prototype/2\",\"store_id\":\"03030303030303030303030303030303\",\"receipt_epoch\":\"1\",\"request_id\":\"04040404040404040404040404040404\",\"branch_id\":\"2\",\"expected_head\":\"7\",\"operation\":\"mandate_consent\",\"arguments\":{\"id\":\"11111111111111111111111111111111\",\"expected_revision\":\"1\"}}";

test "pending6 persists exact principal and refuses cross-principal clear or overwrite" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const path = try tmp.parent_dir.realPathFileAlloc(io, &tmp.sub_path, a);
    defer a.free(path);
    var cmd = try pending.fromBodyPrincipal(a, stamp.store_id, mandate_body, 6, .fixture_a);
    defer cmd.deinit(a);
    try pending.save(a, io, path, &cmd);
    var restored = (try pending.load(a, io, path)).?;
    defer restored.deinit(a);
    try std.testing.expectEqual(rural.client_session.Principal.fixture_a, restored.principal);
    try std.testing.expectEqualStrings(mandate_body, restored.body);
    var other = try pending.fromBodyPrincipal(a, stamp.store_id, mandate_body, 6, .fixture_b);
    defer other.deinit(a);
    try std.testing.expectError(error.PendingConflict, pending.save(a, io, path, &other));
    try std.testing.expectError(error.PendingConflict, pending.clear(a, io, path, &other));
    try std.testing.expectError(error.InvalidPending, pending.fromBodyVersion(a, stamp.store_id, mandate_body, 6));
    try pending.clear(a, io, path, &restored);
    try std.testing.expect((try pending.load(a, io, path)) == null);
}

fn versionSixAllocations(allocator: std.mem.Allocator) !void {
    var cmd = try pending.fromBodyPrincipal(allocator, stamp.store_id, mandate_body, 6, .fixture_b);
    defer cmd.deinit(allocator);
    try std.testing.expectEqual(rural.client_session.Principal.fixture_b, cmd.principal);
}
test "pending6 validation rolls back allocation failure" {
    try std.testing.checkAllAllocationFailures(a, versionSixAllocations, .{});
}

test "pending6 receipts require control branch and never widen Compass branch" {
    var cmd = try pending.fromBodyPrincipal(a, stamp.store_id, mandate_body, 6, .fixture_b);
    defer cmd.deinit(a);
    try std.testing.expectEqual(@as(u64, 2), try rural.client_mutation.receiptBranch(&cmd));
    cmd.branch_id = 1;
    try std.testing.expectError(error.InvalidBranchCommand, rural.client_mutation.receiptBranch(&cmd));
    cmd.pending_version = 5;
    cmd.branch_id = 2;
    try std.testing.expectError(error.InvalidBranchCommand, rural.client_mutation.receiptBranch(&cmd));
}

test "pending6 envelope requires exact explicit principal" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const path = try tmp.parent_dir.realPathFileAlloc(io, &tmp.sub_path, a);
    defer a.free(path);
    var cmd = try pending.fromBodyPrincipal(a, stamp.store_id, mandate_body, 6, .fixture_a);
    defer cmd.deinit(a);
    try pending.save(a, io, path, &cmd);
    const encoded = try tmp.dir.readFileAlloc(io, pending.name, a, .limited(pending.max_bytes));
    defer a.free(encoded);
    const missing = try std.mem.replaceOwned(u8, a, encoded, ",\"principal\":\"fixture-a\"", "");
    defer a.free(missing);
    try tmp.dir.writeFile(io, .{ .sub_path = pending.name, .data = missing });
    if (pending.load(a, io, path)) |value| {
        if (value) |v| {
            var invalid = v;
            invalid.deinit(a);
        }
        return error.MissingPrincipalAccepted;
    } else |_| {}
    for ([_][]const u8{ "fixture_c", "fixture_a", "" }) |bad| {
        const changed = try std.mem.replaceOwned(u8, a, encoded, "fixture-a", bad);
        defer a.free(changed);
        try tmp.dir.writeFile(io, .{ .sub_path = pending.name, .data = changed });
        try std.testing.expectError(error.InvalidPending, pending.load(a, io, path));
    }
}

const wallet_body = "{\"protocol\":\"rural.prototype/2\",\"store_id\":\"03030303030303030303030303030303\",\"receipt_epoch\":\"1\",\"request_id\":\"04040404040404040404040404040404\",\"branch_id\":\"2\",\"expected_head\":\"7\",\"operation\":\"wallet_unknown\",\"arguments\":{\"id\":\"11111111111111111111111111111111\",\"expected_revision\":\"1\"}}";

test "pending7 persists exact principal and refuses cross-principal clear or overwrite" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const path = try tmp.parent_dir.realPathFileAlloc(io, &tmp.sub_path, a);
    defer a.free(path);
    var cmd = try pending.fromBodyPrincipal(a, stamp.store_id, wallet_body, 7, .fixture_a);
    defer cmd.deinit(a);
    try pending.save(a, io, path, &cmd);
    var restored = (try pending.load(a, io, path)).?;
    defer restored.deinit(a);
    try std.testing.expectEqual(rural.client_session.Principal.fixture_a, restored.principal);
    try std.testing.expectEqualStrings(wallet_body, restored.body);
    var other = try pending.fromBodyPrincipal(a, stamp.store_id, wallet_body, 7, .fixture_b);
    defer other.deinit(a);
    try std.testing.expectError(error.PendingConflict, pending.save(a, io, path, &other));
    try std.testing.expectError(error.PendingConflict, pending.clear(a, io, path, &other));
    try std.testing.expectError(error.InvalidPending, pending.fromBodyVersion(a, stamp.store_id, wallet_body, 7));
    try pending.clear(a, io, path, &restored);
    try std.testing.expect((try pending.load(a, io, path)) == null);
}

fn versionSevenAllocations(allocator: std.mem.Allocator) !void {
    var cmd = try pending.fromBodyPrincipal(allocator, stamp.store_id, wallet_body, 7, .fixture_b);
    defer cmd.deinit(allocator);
    try std.testing.expectEqual(rural.client_session.Principal.fixture_b, cmd.principal);
}
test "pending7 validation rolls back allocation failure" {
    try std.testing.checkAllAllocationFailures(a, versionSevenAllocations, .{});
}

test "pending7 receipts require control branch and never widen Compass branch" {
    var cmd = try pending.fromBodyPrincipal(a, stamp.store_id, wallet_body, 7, .fixture_b);
    defer cmd.deinit(a);
    try std.testing.expectEqual(@as(u64, 2), try rural.client_mutation.receiptBranch(&cmd));
    cmd.branch_id = 1;
    try std.testing.expectError(error.InvalidBranchCommand, rural.client_mutation.receiptBranch(&cmd));
    cmd.pending_version = 5;
    cmd.branch_id = 2;
    try std.testing.expectError(error.InvalidBranchCommand, rural.client_mutation.receiptBranch(&cmd));
}

test "pending7 envelope requires exact explicit principal" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const path = try tmp.parent_dir.realPathFileAlloc(io, &tmp.sub_path, a);
    defer a.free(path);
    var cmd = try pending.fromBodyPrincipal(a, stamp.store_id, wallet_body, 7, .fixture_a);
    defer cmd.deinit(a);
    try pending.save(a, io, path, &cmd);
    const encoded = try tmp.dir.readFileAlloc(io, pending.name, a, .limited(pending.max_bytes));
    defer a.free(encoded);
    const missing = try std.mem.replaceOwned(u8, a, encoded, ",\"principal\":\"fixture-a\"", "");
    defer a.free(missing);
    try tmp.dir.writeFile(io, .{ .sub_path = pending.name, .data = missing });
    if (pending.load(a, io, path)) |value| {
        if (value) |v| {
            var invalid = v;
            invalid.deinit(a);
        }
        return error.MissingPrincipalAccepted;
    } else |_| {}
    for ([_][]const u8{ "fixture_c", "fixture_a", "" }) |bad| {
        const changed = try std.mem.replaceOwned(u8, a, encoded, "fixture-a", bad);
        defer a.free(changed);
        try tmp.dir.writeFile(io, .{ .sub_path = pending.name, .data = changed });
        try std.testing.expectError(error.InvalidPending, pending.load(a, io, path));
    }
}

test "pending7 rejects wrong branch owner and foreign operation" {
    const wrong_branch = try std.mem.replaceOwned(u8, a, wallet_body, "\"branch_id\":\"2\"", "\"branch_id\":\"1\"");
    defer a.free(wrong_branch);
    const wrong_operation = try std.mem.replaceOwned(u8, a, wallet_body, "wallet_unknown", "mandate_consent");
    defer a.free(wrong_operation);
    for ([_][]const u8{ wrong_branch, wrong_operation }) |raw| {
        if (pending.fromBodyPrincipal(a, stamp.store_id, raw, 7, .fixture_a)) |value| {
            var invalid = value;
            invalid.deinit(a);
            return error.ForeignWalletCommandAccepted;
        } else |_| {}
    }
    if (pending.fromBodyPrincipal(a, stamp.store_id, wallet_body, 7, .owner)) |value| {
        var invalid = value;
        invalid.deinit(a);
        return error.OwnerWalletCommandAccepted;
    } else |_| {}
}

const proposal_body = "{\"protocol\":\"rural.prototype/2\",\"store_id\":\"03030303030303030303030303030303\",\"receipt_epoch\":\"1\",\"request_id\":\"04040404040404040404040404040404\",\"branch_id\":\"2\",\"expected_head\":\"7\",\"operation\":\"proposal_apply\",\"arguments\":{\"id\":\"11111111111111111111111111111111\",\"expected_revision\":\"1\"}}";

test "pending8 persists exact principal and refuses cross-principal clear or overwrite" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const path = try tmp.parent_dir.realPathFileAlloc(io, &tmp.sub_path, a);
    defer a.free(path);
    var cmd = try pending.fromBodyPrincipal(a, stamp.store_id, proposal_body, 8, .fixture_a);
    defer cmd.deinit(a);
    try pending.save(a, io, path, &cmd);
    var restored = (try pending.load(a, io, path)).?;
    defer restored.deinit(a);
    try std.testing.expectEqual(rural.client_session.Principal.fixture_a, restored.principal);
    try std.testing.expectEqualStrings(proposal_body, restored.body);
    var other = try pending.fromBodyPrincipal(a, stamp.store_id, proposal_body, 8, .fixture_b);
    defer other.deinit(a);
    try std.testing.expectError(error.PendingConflict, pending.save(a, io, path, &other));
    try std.testing.expectError(error.PendingConflict, pending.clear(a, io, path, &other));
    try std.testing.expectError(error.InvalidPending, pending.fromBodyVersion(a, stamp.store_id, proposal_body, 8));
    try pending.clear(a, io, path, &restored);
    try std.testing.expect((try pending.load(a, io, path)) == null);
}

fn versionEightAllocations(allocator: std.mem.Allocator) !void {
    var cmd = try pending.fromBodyPrincipal(allocator, stamp.store_id, proposal_body, 8, .fixture_b);
    defer cmd.deinit(allocator);
    try std.testing.expectEqual(rural.client_session.Principal.fixture_b, cmd.principal);
}
test "pending8 validation rolls back allocation failure" {
    try std.testing.checkAllAllocationFailures(a, versionEightAllocations, .{});
}

test "pending8 receipts require control branch and never widen Compass branch" {
    var cmd = try pending.fromBodyPrincipal(a, stamp.store_id, proposal_body, 8, .fixture_b);
    defer cmd.deinit(a);
    try std.testing.expectEqual(@as(u64, 2), try rural.client_mutation.receiptBranch(&cmd));
    cmd.branch_id = 1;
    try std.testing.expectError(error.InvalidBranchCommand, rural.client_mutation.receiptBranch(&cmd));
    cmd.pending_version = 5;
    cmd.branch_id = 2;
    try std.testing.expectError(error.InvalidBranchCommand, rural.client_mutation.receiptBranch(&cmd));
}

test "pending8 envelope requires exact explicit principal" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const path = try tmp.parent_dir.realPathFileAlloc(io, &tmp.sub_path, a);
    defer a.free(path);
    var cmd = try pending.fromBodyPrincipal(a, stamp.store_id, proposal_body, 8, .fixture_a);
    defer cmd.deinit(a);
    try pending.save(a, io, path, &cmd);
    const encoded = try tmp.dir.readFileAlloc(io, pending.name, a, .limited(pending.max_bytes));
    defer a.free(encoded);
    const missing = try std.mem.replaceOwned(u8, a, encoded, ",\"principal\":\"fixture-a\"", "");
    defer a.free(missing);
    try tmp.dir.writeFile(io, .{ .sub_path = pending.name, .data = missing });
    if (pending.load(a, io, path)) |value| {
        if (value) |v| {
            var invalid = v;
            invalid.deinit(a);
        }
        return error.MissingPrincipalAccepted;
    } else |_| {}
    for ([_][]const u8{ "fixture_c", "fixture_a", "" }) |bad| {
        const changed = try std.mem.replaceOwned(u8, a, encoded, "fixture-a", bad);
        defer a.free(changed);
        try tmp.dir.writeFile(io, .{ .sub_path = pending.name, .data = changed });
        try std.testing.expectError(error.InvalidPending, pending.load(a, io, path));
    }
}

test "pending8 rejects wrong branch owner and foreign operation" {
    const wrong_branch = try std.mem.replaceOwned(u8, a, proposal_body, "\"branch_id\":\"2\"", "\"branch_id\":\"1\"");
    defer a.free(wrong_branch);
    const wrong_operation = try std.mem.replaceOwned(u8, a, proposal_body, "proposal_apply", "mandate_consent");
    defer a.free(wrong_operation);
    for ([_][]const u8{ wrong_branch, wrong_operation }) |raw| {
        if (pending.fromBodyPrincipal(a, stamp.store_id, raw, 8, .fixture_a)) |value| {
            var invalid = value;
            invalid.deinit(a);
            return error.ForeignProposalCommandAccepted;
        } else |_| {}
    }
    if (pending.fromBodyPrincipal(a, stamp.store_id, proposal_body, 8, .owner)) |value| {
        var invalid = value;
        invalid.deinit(a);
        return error.OwnerProposalCommandAccepted;
    } else |_| {}
}


test "known rejection codes require an explicit boolean true proof" {
    for ([_][]const u8{ "conflict", "idempotency_conflict", "schema_violation", "unique_violation", "invalid_relation", "unsupported_critical_semantics" }) |code| {
        for ([_][]const u8{ "", ",\"rejection_proven\":false", ",\"rejection_proven\":null", ",\"rejection_proven\":\"true\"" }) |marker| {
            const raw = try std.fmt.allocPrint(a, "{{\"protocol\":\"rural.prototype/2\",\"request_id\":\"04040404040404040404040404040404\",\"ok\":false,\"error\":{{\"code\":\"{s}\"{s}}}}}", .{ code, marker });
            defer a.free(raw);
            var response = try rural.client.decode(a, raw, "04040404040404040404040404040404");
            defer response.deinit();
            try std.testing.expect(!pending.definitiveRejection(&response));
        }
    }
}

test "obsolete title-only pending edition refuses without changing saved bytes" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const path = try tmp.parent_dir.realPathFileAlloc(io, &tmp.sub_path, a);
    defer a.free(path);
    var cmd = try command(a);
    defer cmd.deinit(a);
    const old = try std.json.Stringify.valueAlloc(a, .{ .version = @as(u8, 1), .store_id = std.fmt.bytesToHex(cmd.store_id, .lower), .branch_id = "1", .request_id = std.fmt.bytesToHex(cmd.request_id, .lower), .body = cmd.body }, .{});
    defer a.free(old);
    try tmp.dir.writeFile(io, .{ .sub_path = pending.name, .data = old });
    const before = try tmp.dir.readFileAlloc(io, pending.name, a, .limited(pending.max_bytes));
    defer a.free(before);
    if (pending.load(a, io, path)) |loaded| {
        if (loaded) |value| { var unexpected = value; unexpected.deinit(a); }
        return error.ExpectedObsoletePendingRefusal;
    } else |err| try std.testing.expectEqual(error.InvalidPending, err);
    const after = try tmp.dir.readFileAlloc(io, pending.name, a, .limited(pending.max_bytes));
    defer a.free(after);
    try std.testing.expectEqualSlices(u8, before, after);
}


test "pending epoch mismatch cannot save or clear original immutable intent" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const path = try tmp.parent_dir.realPathFileAlloc(io, &tmp.sub_path, a);
    defer a.free(path);
    var original = try command(a);
    defer original.deinit(a);
    try pending.save(a, io, path, &original);
    var altered = original;
    altered.receipt_epoch = 2;
    try std.testing.expectError(error.InvalidPending, pending.save(a, io, path, &altered));
    try std.testing.expectError(error.PendingConflict, pending.clear(a, io, path, &altered));
    var retained = (try pending.load(a, io, path)).?;
    defer retained.deinit(a);
    try std.testing.expectEqual(@as(u64, 1), retained.receipt_epoch);
    try std.testing.expectEqualStrings(original.body, retained.body);
    try pending.clear(a, io, path, &original);
}
