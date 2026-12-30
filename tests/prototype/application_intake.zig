const std = @import("std");
const rural = @import("rural");
const App = rural.service_application.Application;
const Database = rural.database.Database;
const Value = std.json.Value;
const Reply = std.json.Parsed(Value);
const options: rural.database.Options = .{ .journal = .{ .max_payload = 256 * 1024, .max_log_bytes = 4 * 1024 * 1024 } };

fn raw(app: *App, body: []const u8, query: bool, can_write: bool) !Reply {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const response = try App.dispatch(app, .{ .allocator = arena.allocator(), .io = std.testing.io, .body = body, .deadline = std.Io.Clock.Timestamp.now(std.testing.io, .awake).addDuration(.{ .clock = .awake, .raw = .fromSeconds(10) }), .route = if (query) .query else .command, .principal_id = "owner", .can_write = can_write });
    return std.json.parseFromSlice(Value, std.testing.allocator, response.body, .{ .allocate = .alloc_always });
}
fn envelope(app: *App, id: u8, branch: u64, head: ?u64, operation: []const u8, args: []const u8) ![]u8 {
    const expected = if (head) |h| try std.fmt.allocPrint(std.testing.allocator, ",\"expected_head\":\"{d}\"", .{h}) else try std.testing.allocator.dupe(u8, "");
    defer std.testing.allocator.free(expected);
    return std.fmt.allocPrint(std.testing.allocator, "{{\"protocol\":\"rural.prototype/2\",\"store_id\":\"{s}\",\"session_id\":\"{s}\",\"receipt_epoch\":\"{d}\",\"request_id\":\"{s}\",\"branch_id\":\"{d}\"{s},\"operation\":\"{s}\",\"arguments\":{s}}}", .{ std.fmt.bytesToHex((try app.database.status()).store_id, .lower), std.fmt.bytesToHex(app.session_id, .lower), (try app.database.status()).receipt_epoch, std.fmt.bytesToHex([_]u8{id} ** 16, .lower), branch, expected, operation, args });
}
fn send(app: *App, id: u8, branch: u64, head: ?u64, operation: []const u8, args: []const u8) !Reply {
    const bytes = try envelope(app, id, branch, head, operation, args);
    defer std.testing.allocator.free(bytes);
    return raw(app, bytes, head == null, true);
}
fn ok(reply: Reply) !void {
    try std.testing.expect(reply.value.object.get("ok").?.bool);
}
fn failure(reply: Reply, code: []const u8) !void {
    try std.testing.expect(!reply.value.object.get("ok").?.bool);
    try std.testing.expectEqualStrings(code, reply.value.object.get("error").?.object.get("code").?.string);
}
fn change(app: *App, id: u8, branch: u64, head: u64, operation: []const u8, args: []const u8) !void {
    const reply = try send(app, id, branch, head, operation, args);
    defer reply.deinit();
    try ok(reply);
}
const source = "{\"source_id\":\"one\",\"island_id\":\"island\"}";
const metric = "{\"id\":\"count\",\"version\":\"1\",\"source_metric\":\"hits\",\"aggregation\":\"count\"}";
const events = "{\"source_id\":\"one\",\"events\":[{\"event_id\":\"e1\",\"metric_id\":\"count\",\"metric_version\":\"1\",\"units\":\"1\",\"event_time_ms\":\"10\",\"kind\":\"raw\"}]}";
const analytics = "{\"metric_id\":\"count\",\"metric_version\":\"1\",\"island_id\":\"island\",\"required_sources\":[\"one\"],\"as_of_ms\":\"100\",\"start_ms\":\"0\",\"end_ms\":\"100\"}";
fn counts(reply: Reply, accepted: []const u8, duplicates: []const u8) !void {
    try ok(reply);
    const result = reply.value.object.get("result").?.object;
    try std.testing.expectEqualStrings(accepted, result.get("accepted").?.string);
    try std.testing.expectEqualStrings(duplicates, result.get("duplicates").?.string);
}
test "intake configuration atomic upgrade original counts replay and exact analytics after restart" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var db = try Database.open(std.testing.allocator, std.testing.io, tmp.dir, "store", options);
    defer db.close();
    try rural.service_profile.bootstrap(&db);
    var app: App = .{ .database = &db, .session_id = .{1} ** 16 };
    try change(&app, 1, 2, 2, "register_source", source);
    try change(&app, 2, 2, 3, "define_metric", metric);
    const first = try send(&app, 3, 1, 0, "ingest_events", events);
    defer first.deinit();
    try counts(first, "1", "0");
    const duplicate = try send(&app, 4, 1, 5, "ingest_events", events);
    defer duplicate.deinit();
    try counts(duplicate, "0", "1");
    const replay = try send(&app, 3, 1, 0, "ingest_events", events);
    defer replay.deinit();
    try counts(replay, "1", "0");
    try std.testing.expect(replay.value.object.get("result").?.object.get("replayed").?.bool);
    db.close();
    db = try Database.open(std.testing.allocator, std.testing.io, tmp.dir, "store", options);
    try rural.service_profile.bootstrap(&db);
    const q = try send(&app, 8, 1, null, "analytics", analytics);
    defer q.deinit();
    try ok(q);
    const result = q.value.object.get("result").?.object;
    try std.testing.expectEqualStrings("1", result.get("value").?.string);
    try std.testing.expectEqualStrings("unknown", result.get("coverage").?.object.get("external_completeness").?.string);
    const stale = try send(&app, 9, 1, 0, "ingest_events", events);
    defer stale.deinit();
    try failure(stale, "stale_head");
    try std.testing.expect(stale.value.object.get("error").?.object.get("rejection_proven").?.bool);
    const forbidden = try send(&app, 10, 2, null, "list", "{\"collection\":\"control\"}");
    defer forbidden.deinit();
    try failure(forbidden, "forbidden");
}

const SyncFault = struct {
    threadlocal var target: ?std.Io.File.Handle = null;
    fn sync(userdata: ?*anyopaque, file: std.Io.File) std.Io.File.SyncError!void {
        if (target == file.handle) return error.InputOutput;
        return std.testing.io.vtable.fileSync(userdata, file);
    }
};
test "intake uncertain sync reopens and returns original acceptance counts" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var vtable = std.testing.io.vtable.*;
    vtable.fileSync = SyncFault.sync;
    const io: std.Io = .{ .userdata = std.testing.io.userdata, .vtable = &vtable };
    var db = try Database.open(std.testing.allocator, io, tmp.dir, "store", options);
    defer db.close();
    defer SyncFault.target = null;
    try rural.service_profile.bootstrap(&db);
    var app: App = .{ .database = &db, .session_id = .{1} ** 16 };
    try change(&app, 1, 2, 2, "register_source", source);
    try change(&app, 2, 2, 3, "define_metric", metric);
    SyncFault.target = db.backend.wal.journal.file.handle;
    const response = try send(&app, 3, 1, 0, "ingest_events", events);
    defer response.deinit();
    try failure(response, "outcome_unknown");
    try std.testing.expect(!response.value.object.get("error").?.object.get("rejection_proven").?.bool);
    try std.testing.expectEqual(4, (try db.status()).sequence);
    SyncFault.target = null;
    db.close();
    db = try Database.open(std.testing.allocator, io, tmp.dir, "store", options);
    try rural.service_profile.bootstrap(&db);
    const replay = try send(&app, 3, 1, 0, "ingest_events", events);
    defer replay.deinit();
    try counts(replay, "1", "0");
    try std.testing.expect(replay.value.object.get("result").?.object.get("replayed").?.bool);
    try std.testing.expectEqual(5, (try db.status()).sequence);
}

fn allocatedQuery(a: std.mem.Allocator, app: *App, body: []const u8) !void {
    var arena = std.heap.ArenaAllocator.init(a);
    defer arena.deinit();
    const response = try App.dispatch(app, .{ .allocator = arena.allocator(), .io = std.testing.io, .body = body, .deadline = std.Io.Clock.Timestamp.now(std.testing.io, .awake).addDuration(.{ .clock = .awake, .raw = .fromSeconds(10) }), .route = .query, .principal_id = "owner", .can_write = true });
    const parsed = try std.json.parseFromSlice(Value, arena.allocator(), response.body, .{});
    try std.testing.expect(parsed.value.object.get("ok").?.bool);
}
test "intake query allocation failures release gate and retained snapshots" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var db = try Database.open(std.testing.allocator, std.testing.io, tmp.dir, "store", options);
    defer db.close();
    try rural.service_profile.bootstrap(&db);
    var app: App = .{ .database = &db, .session_id = .{1} ** 16 };
    try change(&app, 1, 2, 2, "register_source", source);
    try change(&app, 2, 2, 3, "define_metric", metric);
    try change(&app, 3, 1, 0, "ingest_events", events);
    const body = try envelope(&app, 20, 1, null, "analytics", analytics);
    defer std.testing.allocator.free(body);
    try std.testing.checkAllAllocationFailures(std.testing.allocator, allocatedQuery, .{ &app, body });
    const q = try send(&app, 21, 1, null, "analytics", analytics);
    defer q.deinit();
    try ok(q);
    try std.testing.expectEqual(5, (try db.status()).sequence);
}

test "intake rejects changed event and malformed raw batch atomically while control access stays narrow" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var db = try Database.open(std.testing.allocator, std.testing.io, tmp.dir, "store", options);
    defer db.close();
    try rural.service_profile.bootstrap(&db);
    var app: App = .{ .database = &db, .session_id = .{1} ** 16 };
    try change(&app, 1, 2, 2, "register_source", source);
    try change(&app, 2, 2, 3, "define_metric", metric);
    try change(&app, 3, 1, 0, "ingest_events", events);
    const changed = "{\"source_id\":\"one\",\"events\":[{\"event_id\":\"new\",\"metric_id\":\"count\",\"metric_version\":\"1\",\"units\":\"1\",\"event_time_ms\":\"10\",\"kind\":\"raw\"},{\"event_id\":\"e1\",\"metric_id\":\"count\",\"metric_version\":\"1\",\"units\":\"2\",\"event_time_ms\":\"10\",\"kind\":\"raw\"}]}";
    const rejected = try send(&app, 4, 1, 5, "ingest_events", changed);
    defer rejected.deinit();
    try failure(rejected, "idempotency_conflict");
    try std.testing.expect(rejected.value.object.get("error").?.object.get("rejection_proven").?.bool);
    const empty = try send(&app, 5, 1, 5, "ingest_events", "{\"source_id\":\"one\",\"events\":[]}");
    defer empty.deinit();
    try failure(empty, "invalid_request");
    const wrong = try send(&app, 6, 1, 5, "register_source", source);
    defer wrong.deinit();
    try failure(wrong, "forbidden");
    const control = try send(&app, 7, 2, null, "intake_catalog", "{}");
    defer control.deinit();
    try ok(control);
    try std.testing.expectEqual(1, control.value.object.get("result").?.object.get("sources").?.array.items.len);
    const q = try send(&app, 8, 1, null, "analytics", analytics);
    defer q.deinit();
    try ok(q);
    try std.testing.expectEqualStrings("1", q.value.object.get("result").?.object.get("value").?.string);
    try std.testing.expectEqualStrings("1", q.value.object.get("view").?.object.get("metric_version").?.string);
    try std.testing.expectEqual(5, (try db.status()).sequence);
}

test "first configuration sync failure preserves atomic profile upgrade on recovery" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var vtable = std.testing.io.vtable.*;
    vtable.fileSync = SyncFault.sync;
    const io: std.Io = .{ .userdata = std.testing.io.userdata, .vtable = &vtable };
    var db = try Database.open(std.testing.allocator, io, tmp.dir, "store", options);
    defer db.close();
    defer SyncFault.target = null;
    try rural.service_profile.bootstrap(&db);
    var app: App = .{ .database = &db, .session_id = .{1} ** 16 };
    SyncFault.target = db.backend.wal.journal.file.handle;
    const failed = try send(&app, 1, 2, 2, "register_source", source);
    defer failed.deinit();
    try failure(failed, "outcome_unknown");
    {
        var control = try db.snapshot(2, (try db.status()).context);
        defer control.deinit();
        try std.testing.expectEqualStrings("rural.service-profile/7", control.get("control/profile").?);
        try std.testing.expect(control.get("control/source/one") == null);
    }
    SyncFault.target = null;
    db.close();
    db = try Database.open(std.testing.allocator, io, tmp.dir, "store", options);
    try rural.service_profile.bootstrap(&db);
    const replay = try send(&app, 1, 2, 2, "register_source", source);
    defer replay.deinit();
    try ok(replay);
    try std.testing.expect(replay.value.object.get("result").?.object.get("replayed").?.bool);
    var control = try db.snapshot(2, (try db.status()).context);
    defer control.deinit();
    try std.testing.expectEqualStrings("rural.service-profile/2", control.get("control/profile").?);
    try std.testing.expect(control.get("control/source/one") != null);
}

test "legal full catalog pages enumerate exact identities within response cap and pin control head" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var db = try Database.open(std.testing.allocator, std.testing.io, tmp.dir, "store", options);
    defer db.close();
    try rural.service_profile.bootstrap(&db);
    var app: App = .{ .database = &db, .session_id = .{1} ** 16 };
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const island = "i" ** 160;
    const asset = "\x01" ** 160;
    const source_metric = "m" ** 160;
    var source_ids: [64][]const u8 = undefined;
    var metric_ids: [64][]const u8 = undefined;
    for (0..64) |i| {
        source_ids[i] = try std.fmt.allocPrint(a, "s{d:0>3}{s}", .{ i, "s" ** 156 });
        metric_ids[i] = try std.fmt.allocPrint(a, "m{d:0>3}{s}", .{ i, "m" ** 156 });
        const source_args = try std.json.Stringify.valueAlloc(a, .{ .source_id = source_ids[i], .island_id = island }, .{});
        try change(&app, @intCast(i + 1), 2, (try db.branchInfo(2, (try db.status()).context)).head, "register_source", source_args);
        const metric_args = try std.json.Stringify.valueAlloc(a, .{ .id = metric_ids[i], .version = "1", .source_metric = source_metric, .aggregation = "sum", .unit = .{ .asset = asset, .scale = "2" } }, .{});
        try change(&app, @intCast(i + 65), 2, (try db.branchInfo(2, (try db.status()).context)).head, "define_metric", metric_args);
    }
    const head = (try db.branchInfo(2, (try db.status()).context)).head;
    var seen_sources: [64]bool = .{false} ** 64;
    var seen_metrics: [64]bool = .{false} ** 64;
    var offset: u64 = 0;
    var pages: usize = 0;
    while (true) {
        const args = if (offset == 0) "{}" else try std.fmt.allocPrint(a, "{{\"offset\":\"{d}\",\"control_head\":\"{d}\"}}", .{ offset, head });
        const response = try send(&app, 200, 2, null, "intake_catalog", args);
        defer response.deinit();
        try ok(response);
        try std.testing.expect((try std.json.Stringify.valueAlloc(a, response.value, .{})).len <= 64 * 1024);
        const result = response.value.object.get("result").?.object;
        try std.testing.expectEqualStrings("128", result.get("total").?.string);
        try std.testing.expectEqual(head, try std.fmt.parseInt(u64, result.get("control_snapshot").?.string, 10));
        const sources = result.get("sources").?.array.items;
        const metrics = result.get("metrics").?.array.items;
        try std.testing.expectEqual(8, sources.len + metrics.len);
        for (sources) |entry| {
            const id = entry.object.get("source_id").?.string;
            var found = false;
            for (source_ids, 0..) |expected, i| if (std.mem.eql(u8, id, expected)) {
                try std.testing.expect(!seen_sources[i]);
                seen_sources[i] = true;
                found = true;
                break;
            };
            try std.testing.expect(found);
        }
        for (metrics) |entry| {
            const id = entry.object.get("id").?.string;
            try std.testing.expectEqualStrings(asset, entry.object.get("unit").?.object.get("asset").?.string);
            var found = false;
            for (metric_ids, 0..) |expected, i| if (std.mem.eql(u8, id, expected)) {
                try std.testing.expect(!seen_metrics[i]);
                seen_metrics[i] = true;
                found = true;
                break;
            };
            try std.testing.expect(found);
        }
        pages += 1;
        const next = result.get("next_offset").?;
        if (next == .null) break;
        offset = try std.fmt.parseInt(u64, next.string, 10);
    }
    try std.testing.expectEqual(16, pages);
    for (seen_sources) |seen| try std.testing.expect(seen);
    for (seen_metrics) |seen| try std.testing.expect(seen);
    const stale = try send(&app, 201, 2, null, "intake_catalog", "{\"offset\":\"8\",\"control_head\":\"2\"}");
    defer stale.deinit();
    try failure(stale, "conflict");
    const missing = try send(&app, 202, 2, null, "intake_catalog", "{\"offset\":\"8\"}");
    defer missing.deinit();
    try failure(missing, "invalid_request");
    const excessive = try send(&app, 203, 2, null, "intake_catalog", "{\"limit\":\"9\"}");
    defer excessive.deinit();
    try failure(excessive, "limit_exceeded");
    const crossing_args = try std.fmt.allocPrint(a, "{{\"offset\":\"63\",\"limit\":\"2\",\"control_head\":\"{d}\"}}", .{head});
    const crossing = try send(&app, 204, 2, null, "intake_catalog", crossing_args);
    defer crossing.deinit();
    try ok(crossing);
    const cross_result = crossing.value.object.get("result").?.object;
    try std.testing.expectEqual(1, cross_result.get("sources").?.array.items.len);
    try std.testing.expectEqual(1, cross_result.get("metrics").?.array.items.len);
    const terminal_args = try std.fmt.allocPrint(a, "{{\"offset\":\"128\",\"control_head\":\"{d}\"}}", .{head});
    const terminal = try send(&app, 205, 2, null, "intake_catalog", terminal_args);
    defer terminal.deinit();
    try ok(terminal);
    const terminal_result = terminal.value.object.get("result").?.object;
    try std.testing.expectEqual(0, terminal_result.get("sources").?.array.items.len + terminal_result.get("metrics").?.array.items.len);
    try std.testing.expect(terminal_result.get("next_offset").? == .null);
    const beyond_args = try std.fmt.allocPrint(a, "{{\"offset\":\"129\",\"control_head\":\"{d}\"}}", .{head});
    const beyond = try send(&app, 206, 2, null, "intake_catalog", beyond_args);
    defer beyond.deinit();
    try failure(beyond, "invalid_request");
}

test "intake accounting reuses only exact committed roots and invalidates writes catalogs and reopen" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var db = try Database.open(std.testing.allocator, std.testing.io, tmp.dir, "accounting-cache", options);
    defer db.close();
    try rural.service_profile.bootstrap(&db);
    var app: App = .{ .database = &db, .session_id = .{1} ** 16 };
    try change(&app, 1, 2, 2, "register_source", source);
    try change(&app, 2, 2, 3, "define_metric", metric);
    const first = try send(&app, 3, 1, 0, "ingest_events", events);
    defer first.deinit();
    try counts(first, "1", "0");
    try std.testing.expectEqual(@as(u64, 1), app.intake_history_audits);
    const duplicate = try send(&app, 4, 1, 5, "ingest_events", events);
    defer duplicate.deinit();
    try counts(duplicate, "0", "1");
    try std.testing.expectEqual(@as(u64, 1), app.intake_history_audits);
    const raw_command: rural.state_engine.Command = .{ .batch = .{ .branch_id = 1, .expected_head = 6, .mutations = &.{.{ .put = .{ .key = "unrelated", .value = "external edit" } }} } };
    _ = try db.transact(db.store_id, .{ .receipt_epoch = (try db.status()).receipt_epoch, .context = (try db.status()).context, .request_id = .{90} ** 16, .request_hash = rural.state_engine.Engine.hashCommand(raw_command), .command = raw_command });
    const after_raw = try send(&app, 5, 1, 7, "ingest_events", events);
    defer after_raw.deinit();
    try counts(after_raw, "0", "1");
    try std.testing.expectEqual(@as(u64, 2), app.intake_history_audits);
    try change(&app, 6, 2, 4, "register_source", "{\"source_id\":\"two\",\"island_id\":\"island\"}");
    const after_catalog = try send(&app, 7, 1, 8, "ingest_events", events);
    defer after_catalog.deinit();
    try counts(after_catalog, "0", "1");
    try std.testing.expectEqual(@as(u64, 3), app.intake_history_audits);
    const before = try db.status();
    db.close();
    db = try Database.open(std.testing.allocator, std.testing.io, tmp.dir, "accounting-cache", options);
    try std.testing.expectEqual(before.store_id, (try db.status()).store_id);
    try std.testing.expectEqual(before.sequence, (try db.status()).sequence);
    const after_reopen = try send(&app, 8, 1, 10, "ingest_events", events);
    defer after_reopen.deinit();
    try counts(after_reopen, "0", "1");
    try std.testing.expectEqual(@as(u64, 4), app.intake_history_audits);
    const corrupt: rural.state_engine.Command = .{ .batch = .{ .branch_id = 1, .expected_head = 11, .mutations = &.{.{ .put = .{ .key = "__rural/event/one/e1", .value = "not an event" } }} } };
    _ = try db.transact(db.store_id, .{ .receipt_epoch = (try db.status()).receipt_epoch, .context = (try db.status()).context, .request_id = .{91} ** 16, .request_hash = rural.state_engine.Engine.hashCommand(corrupt), .command = corrupt });
    const refused = try send(&app, 9, 1, 12, "ingest_events", events);
    defer refused.deinit();
    try std.testing.expect(!refused.value.object.get("ok").?.bool);
    try std.testing.expectEqual(@as(u64, 5), app.intake_history_audits);
    try std.testing.expectEqual(@as(u64, 12), (try db.status()).sequence);
}

fn ingestFree(app: *App, id: u8, args: []const u8) !Reply {
    const bytes = try envelope(app, id, 1, null, "ingest_events", args);
    defer std.testing.allocator.free(bytes);
    return raw(app, bytes, false, true);
}
fn mainHead(db: *Database) !u64 {
    var snapshot = try db.snapshot(1, (try db.status()).context);
    defer snapshot.deinit();
    return snapshot.head;
}

test "head-free intake and service document commits keep the intake proof warm and exact" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var db = try Database.open(std.testing.allocator, std.testing.io, tmp.dir, "accounting-carry", options);
    defer db.close();
    try rural.service_profile.bootstrap(&db);
    var app: App = .{ .database = &db, .session_id = .{1} ** 16 };
    try change(&app, 1, 2, 2, "register_source", source);
    try change(&app, 2, 2, 3, "define_metric", metric);
    const first = try ingestFree(&app, 3, events);
    defer first.deinit();
    try counts(first, "1", "0");
    try std.testing.expectEqual(@as(u64, 1), app.intake_history_audits);
    try change(&app, 4, 1, try mainHead(&db), "define_schema", "{\"collection\":\"notes\",\"schema\":{\"format\":\"3\",\"id\":\"note\",\"version\":\"1\",\"fields\":[{\"name\":\"title\",\"primitive\":\"string\",\"required\":true}]}}");
    try change(&app, 5, 1, try mainHead(&db), "create", "{\"collection\":\"notes\",\"id\":\"n1\",\"body\":{\"title\":\"t\"}}");
    const duplicate = try ingestFree(&app, 6, events);
    defer duplicate.deinit();
    try counts(duplicate, "0", "1");
    const second = "{\"source_id\":\"one\",\"events\":[{\"event_id\":\"e2\",\"metric_id\":\"count\",\"metric_version\":\"1\",\"units\":\"1\",\"event_time_ms\":\"11\",\"kind\":\"raw\"}]}";
    const novel = try ingestFree(&app, 7, second);
    defer novel.deinit();
    try counts(novel, "1", "0");
    try change(&app, 8, 1, try mainHead(&db), "delete", "{\"collection\":\"notes\",\"id\":\"n1\"}");
    // Documents never touch event keys, so no rescan happened after them.
    try std.testing.expectEqual(@as(u64, 1), app.intake_history_audits);
    // A supplied stale head still conflicts for ingest.
    const stale = try send(&app, 9, 1, 1, "ingest_events", second);
    defer stale.deinit();
    try failure(stale, "stale_head");
    // A full audit after reopen agrees with the carried totals.
    db.close();
    db = try Database.open(std.testing.allocator, std.testing.io, tmp.dir, "accounting-carry", options);
    const audited = try ingestFree(&app, 10, second);
    defer audited.deinit();
    try counts(audited, "0", "1");
    try std.testing.expectEqual(@as(u64, 2), app.intake_history_audits);
}

test "uncertain intake discards warm accounting and replay preserves original counts" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var vtable = std.testing.io.vtable.*;
    vtable.fileSync = SyncFault.sync;
    const io: std.Io = .{ .userdata = std.testing.io.userdata, .vtable = &vtable };
    var db = try Database.open(std.testing.allocator, io, tmp.dir, "cached-uncertain", options);
    defer db.close();
    defer SyncFault.target = null;
    try rural.service_profile.bootstrap(&db);
    var app: App = .{ .database = &db, .session_id = .{1} ** 16 };
    try change(&app, 1, 2, 2, "register_source", source);
    try change(&app, 2, 2, 3, "define_metric", metric);
    try change(&app, 3, 1, 0, "ingest_events", events);
    try std.testing.expect(app.intake_accounting != null);
    const another = "{\"source_id\":\"one\",\"events\":[{\"event_id\":\"e2\",\"metric_id\":\"count\",\"metric_version\":\"1\",\"units\":\"1\",\"event_time_ms\":\"10\",\"kind\":\"raw\"}]}";
    SyncFault.target = db.backend.wal.journal.file.handle;
    const failed = try send(&app, 4, 1, 5, "ingest_events", another);
    defer failed.deinit();
    try failure(failed, "outcome_unknown");
    try std.testing.expect(app.intake_accounting == null);
    try std.testing.expectEqual(@as(u64, 5), (try db.status()).sequence);
    SyncFault.target = null;
    db.close();
    db = try Database.open(std.testing.allocator, io, tmp.dir, "cached-uncertain", options);
    const replay = try send(&app, 4, 1, 5, "ingest_events", another);
    defer replay.deinit();
    try counts(replay, "1", "0");
    try std.testing.expect(replay.value.object.get("result").?.object.get("replayed").?.bool);
    try std.testing.expectEqual(@as(u64, 6), (try db.status()).sequence);
    const duplicate = try send(&app, 5, 1, 6, "ingest_events", another);
    defer duplicate.deinit();
    try counts(duplicate, "0", "1");
    try std.testing.expectEqual(@as(u64, 2), app.intake_history_audits);
}
