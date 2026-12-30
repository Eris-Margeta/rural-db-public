const std = @import("std");
const rural = @import("rural");
const App = rural.service_application.Application;
const Database = rural.database.Database;
const Value = std.json.Value;
const Io = std.Io;
const state = rural.state_engine;
const options: rural.database.Options = .{ .journal = .{ .max_payload = 1024 * 1024, .max_log_bytes = 16 * 1024 * 1024 } };

fn witness(condition: bool, comptime diagnostic: []const u8) !void {
    if (!condition) {
        std.debug.print("INTAKE DIAGNOSTIC {s}\n", .{diagnostic});
        return error.TestUnexpectedResult;
    }
}
fn text(v: Value, key: []const u8) []const u8 {
    return v.object.get(key).?.string;
}
fn success(v: Value) !void {
    if (!v.object.get("ok").?.bool) std.debug.print("unexpected protocol error: {s}\n", .{text(v.object.get("error").?, "code")});
    try std.testing.expect(v.object.get("ok").?.bool);
}
fn failed(v: Value, code: []const u8, proven: ?bool) !void {
    try std.testing.expect(!v.object.get("ok").?.bool);
    const err = v.object.get("error").?;
    try std.testing.expectEqualStrings(code, text(err, "code"));
    if (proven) |p| try std.testing.expectEqual(p, err.object.get("rejection_proven").?.bool);
}
fn counts(v: Value, accepted: []const u8, duplicates: []const u8, replayed: bool) !void {
    try success(v);
    const r = v.object.get("result").?;
    try witness(r.object.contains("accepted") and r.object.contains("duplicates"), "stored-counts-present");
    try witness(std.mem.eql(u8, accepted, text(r, "accepted")) and std.mem.eql(u8, duplicates, text(r, "duplicates")), "stored-original-counts");
    try std.testing.expectEqual(replayed, r.object.get("replayed").?.bool);
}

const Fixture = struct {
    tmp: std.testing.TmpDir,
    arena: std.heap.ArenaAllocator,
    db: Database,
    app: App,
    next: u64 = 100,

    fn init(self: *Fixture, io: Io) !void {
        self.tmp = std.testing.tmpDir(.{});
        errdefer self.tmp.cleanup();
        self.arena = .init(std.testing.allocator);
        errdefer self.arena.deinit();
        self.next = 100;
        self.db = try Database.open(std.testing.allocator, io, self.tmp.dir, "store", options);
        errdefer self.db.close();
        try rural.service_profile.bootstrap(&self.db);
        self.app = .{ .database = &self.db, .session_id = .{1} ** 16 };
        _ = try self.change(2, "register_source", "{\"source_id\":\"site\",\"island_id\":\"a\"}");
        _ = try self.change(2, "register_source", "{\"source_id\":\"missing\",\"island_id\":\"a\"}");
        _ = try self.change(2, "register_source", "{\"source_id\":\"other\",\"island_id\":\"b\"}");
        _ = try self.change(2, "define_metric", "{\"id\":\"m\",\"version\":\"1\",\"source_metric\":\"revenue\",\"aggregation\":\"sum\",\"unit\":{\"asset\":\"EUR\",\"scale\":\"2\"}}");
        _ = try self.change(2, "define_metric", "{\"id\":\"m\",\"version\":\"2\",\"source_metric\":\"revenue\",\"aggregation\":\"count\"}");
        _ = try self.change(2, "define_metric", "{\"id\":\"n\",\"version\":\"1\",\"source_metric\":\"cost\",\"aggregation\":\"sum\",\"unit\":{\"asset\":\"USD\",\"scale\":\"0\"}}");
    }
    fn deinit(self: *Fixture) void {
        self.app.deinitLeases();
        self.db.close();
        self.arena.deinit();
        self.tmp.cleanup();
    }
    fn a(self: *Fixture) std.mem.Allocator {
        return self.arena.allocator();
    }
    fn head(self: *Fixture, branch: u64) !u64 {
        return (try self.db.branchInfo(branch, (try self.db.status()).context)).head;
    }
    fn body(self: *Fixture, branch: u64, head_value: ?u64, op: []const u8, arguments: []const u8) ![]const u8 {
        self.next += 1;
        const status = try self.db.status();
        const expected = if (head_value) |h| try std.fmt.allocPrint(self.a(), ",\"expected_head\":\"{d}\"", .{h}) else "";
        return std.fmt.allocPrint(self.a(), "{{\"protocol\":\"rural.prototype/2\",\"store_id\":\"{s}\",\"session_id\":\"{s}\",\"receipt_epoch\":\"{d}\",\"request_id\":\"{x:0>32}\",\"branch_id\":\"{d}\"{s},\"operation\":\"{s}\",\"arguments\":{s}}}", .{std.fmt.bytesToHex(status.store_id, .lower), std.fmt.bytesToHex(self.app.session_id, .lower), status.receipt_epoch, self.next, branch, expected, op, arguments});
    }
    fn callAccess(self: *Fixture, body_bytes: []const u8, is_query: bool, principal: []const u8, can_write: bool) !Value {
        var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
        defer arena.deinit();
        const response = try App.dispatch(&self.app, .{ .allocator = arena.allocator(), .io = self.db.io, .body = body_bytes, .deadline = Io.Clock.Timestamp.now(self.db.io, .awake).addDuration(.{ .clock = .awake, .raw = .fromSeconds(10) }), .route = if (is_query) .query else .command, .principal_id = principal, .can_write = can_write, .can_control_receipts = true });
        return std.json.parseFromSliceLeaky(Value, self.a(), response.body, .{ .allocate = .alloc_always });
    }
    fn call(self: *Fixture, bytes: []const u8, is_query: bool) !Value {
        return self.callAccess(bytes, is_query, "owner", true);
    }
    fn change(self: *Fixture, branch: u64, op: []const u8, arguments: []const u8) !Value {
        const v = try self.call(try self.body(branch, try self.head(branch), op, arguments), false);
        try success(v);
        return v;
    }
    fn row(self: *Fixture, id: []const u8, metric: []const u8, version: []const u8, units: []const u8, time: []const u8, kind: []const u8, revision: ?[]const u8) ![]const u8 {
        const rev = if (revision) |r| try std.fmt.allocPrint(self.a(), ",\"revision\":\"{s}\"", .{r}) else "";
        return std.fmt.allocPrint(self.a(), "{{\"event_id\":\"{s}\",\"metric_id\":\"{s}\",\"metric_version\":\"{s}\",\"units\":\"{s}\",\"event_time_ms\":\"{s}\",\"kind\":\"{s}\"{s}}}", .{id, metric, version, units, time, kind, rev});
    }
    fn args(self: *Fixture, source: []const u8, rows: []const []const u8, revision: bool) ![]const u8 {
        return std.fmt.allocPrint(self.a(), "{{\"source_id\":\"{s}\",\"{s}\":[{s}]}}", .{source, if (revision) "revisions" else "events", try std.mem.join(self.a(), ",", rows)});
    }
    fn raw(self: *Fixture, id: []const u8, units: []const u8) !Value {
        return self.change(1, "ingest_events", try self.args("site", &.{try self.row(id, "m", "1", units, "10", "raw", null)}, false));
    }
    fn revise(self: *Fixture, id: []const u8, units: []const u8, revision: []const u8, kind: []const u8) !Value {
        return self.change(1, "revise_events", try self.args("site", &.{try self.row(id, "m", "1", units, "10", kind, revision)}, true));
    }
    fn queryArgs(self: *Fixture, metric: []const u8, version: []const u8, island: []const u8, required: []const u8, start: []const u8, end: []const u8, lease: ?[]const u8) ![]const u8 {
        const suffix = if (lease) |s| try std.fmt.allocPrint(self.a(), ",\"lease_id\":\"{s}\"", .{s}) else "";
        return std.fmt.allocPrint(self.a(), "{{\"metric_id\":\"{s}\",\"metric_version\":\"{s}\",\"island_id\":\"{s}\",\"required_sources\":{s},\"as_of_ms\":\"-1\",\"start_ms\":\"{s}\",\"end_ms\":\"{s}\"{s}}}", .{metric, version, island, required, start, end, suffix});
    }
    fn query(self: *Fixture, args_bytes: []const u8) !Value {
        return self.call(try self.body(1, null, "analytics", args_bytes), true);
    }
    fn sum(self: *Fixture, expected: []const u8, lease: ?[]const u8, comptime diagnostic: []const u8) !Value {
        const v = try self.query(try self.queryArgs("m", "1", "a", "[\"site\"]", "0", "100", lease));
        try success(v);
        try witness(std.mem.eql(u8, expected, text(v.object.get("result").?, "value")), diagnostic);
        return v;
    }
    fn reopen(self: *Fixture) !void {
        self.app.deinitLeases();
        const io = self.db.io;
        self.db.close();
        self.db = try Database.open(std.testing.allocator, io, self.tmp.dir, "store", options);
        try rural.service_profile.bootstrap(&self.db);
        self.app = .{ .database = &self.db, .session_id = .{1} ** 16 };
    }
    fn reject(self: *Fixture, args_bytes: []const u8, code: []const u8) !void {
        const before = (try self.db.status()).sequence;
        const response = try self.call(try self.body(1, try self.head(1), "revise_events", args_bytes), false);
        try failed(response, code, true);
        try std.testing.expectEqual(before, (try self.db.status()).sequence);
    }
};

test "revision retained N scalar names N inside and outside after M and current control" {
    var f: Fixture = undefined;
    try f.init(std.testing.io);
    defer f.deinit();
    _ = try f.raw("original", "100");
    const pinned = try f.call(try f.body(1, null, "pin_snapshot", "{}"), true);
    try success(pinned);
    const lease = text(pinned.object.get("result").?, "lease_id");
    const old_head = text(pinned.object.get("result").?, "head");
    const old_position = text(pinned.object.get("view").?, "coverage_position");
    _ = try f.raw("later", "7");
    _ = try f.change(2, "register_source", "{\"source_id\":\"later\",\"island_id\":\"a\"}");
    const q = try f.sum("100", lease, "retained-value-100");
    const result = q.object.get("result").?;
    const view = q.object.get("view").?;
    try std.testing.expectEqualStrings(old_head, text(result, "main_snapshot"));
    try witness(std.mem.eql(u8, old_head, text(view, "snapshot")), "retained-N-outer-head");
    try witness(std.mem.eql(u8, old_position, text(view, "coverage_position")), "retained-N-outer-coverage");
    try std.testing.expectEqualStrings(old_position, text(result, "processed_position"));
    try std.testing.expectEqualStrings(old_position, text(result, "observed_sequence"));
    const current_control = try std.fmt.allocPrint(f.a(), "{d}", .{try f.head(2)});
    try std.testing.expectEqualStrings(current_control, text(result, "control_snapshot"));
    try std.testing.expectEqualStrings(current_control, text(view, "authority_epoch"));
    try std.testing.expectEqualStrings(current_control, text(q, "delivery_authority_epoch"));
}

test "revision ordinary Application lifecycle replacement reversal delete and held raw snapshot" {
    var f: Fixture = undefined;
    try f.init(std.testing.io);
    defer f.deinit();
    try counts(try f.raw("report", "100"), "1", "0", false);
    var before = try f.db.snapshot(1, (try f.db.status()).context);
    defer before.deinit();
    const original_bytes = before.get("__rural/event/site/report").?;
    const pinned = try f.call(try f.body(1, null, "pin_snapshot", "{}"), true);
    try success(pinned);
    const lease = text(pinned.object.get("result").?, "lease_id");
    try counts(try f.revise("report", "103", "3", "replacement"), "1", "0", false);
    _ = try f.sum("103", null, "replacement-is-103");
    try counts(try f.revise("refund", "-5", "7", "reversal"), "1", "0", false);
    _ = try f.sum("98", null, "independent-reversal-is-98");
    try counts(try f.revise("report", "0", "9", "delete"), "1", "0", false);
    _ = try f.sum("-5", null, "delete-leaves-minus-5");
    _ = try f.sum("100", lease, "held-raw-remains-100");
    var after = try f.db.snapshot(1, (try f.db.status()).context);
    defer after.deinit();
    try witness(std.mem.eql(u8, original_bytes, after.get("__rural/event-revision/site/report/0").?), "borrowed-archive-bytes-exact");
    const archived = try std.json.parseFromSliceLeaky(Value, f.a(), original_bytes, .{});
    try std.testing.expect((try std.fmt.parseInt(i64, text(archived, "ingested_at_ms"), 10)) > 0);
    try std.testing.expectEqualStrings("10", text(archived, "event_time_ms"));
    try std.testing.expect(after.get("__rural/event-revision/site/refund/0") == null);
    try counts(try f.raw("report", "100"), "0", "1", false);
    _ = try f.sum("-5", null, "raw-retry-never-restores");
    try f.reopen();
    try counts(try f.raw("report", "100"), "0", "1", false);
    try counts(try f.revise("report", "103", "3", "replacement"), "0", "1", false);
    _ = try f.sum("-5", null, "archive-not-counted-after-reopen");
}

test "revision initial replacement reversal delete fences and known tombstone version rules" {
    var f: Fixture = undefined;
    try f.init(std.testing.io);
    defer f.deinit();
    _ = try f.revise("initial", "103", "3", "replacement");
    _ = try f.revise("negative", "-5", "4", "reversal");
    _ = try f.revise("fence", "0", "6", "delete");
    var snap = try f.db.snapshot(1, (try f.db.status()).context);
    defer snap.deinit();
    try std.testing.expect(snap.get("__rural/event-revision/site/initial/0") == null);
    try std.testing.expect(snap.get("__rural/event-revision/site/fence/0") == null);
    const raw_args = try f.args("site", &.{try f.row("fence", "m", "1", "0", "10", "raw", null)}, false);
    try failed(try f.call(try f.body(1, try f.head(1), "ingest_events", raw_args), false), "idempotency_conflict", true);
    const false_raw = try f.args("site", &.{try f.row("initial", "m", "1", "103", "10", "raw", null)}, false);
    try failed(try f.call(try f.body(1, try f.head(1), "ingest_events", false_raw), false), "idempotency_conflict", true);
    _ = try f.revise("initial", "0", "9", "delete");
    try counts(try f.revise("initial", "103", "3", "replacement"), "0", "1", false);
    try counts(try f.revise("initial", "0", "9", "delete"), "0", "1", false);
    try f.reject(try f.args("site", &.{try f.row("initial", "m", "1", "104", "10", "replacement", "3")}, true), "idempotency_conflict");
    try f.reject(try f.args("site", &.{try f.row("initial", "m", "1", "1", "10", "delete", "9")}, true), "invalid_request");
    try f.reject(try f.args("site", &.{try f.row("initial", "m", "1", "0", "11", "delete", "9")}, true), "idempotency_conflict");
    try f.reject(try f.args("site", &.{try f.row("initial", "m", "1", "4", "10", "replacement", "4")}, true), "stale_revision");
    try f.reject(try f.args("site", &.{try f.row("initial", "m", "1", "5", "10", "replacement", "10")}, true), "deleted_event");
    try f.reject(try f.args("site", &.{try f.row("initial", "m", "1", "0", "10", "delete", "10")}, true), "deleted_event");
    _ = try f.sum("-5", null, "terminal-initial-delete");
}

test "revision active count includes negative reversal and moves metric version and units" {
    var f: Fixture = undefined;
    try f.init(std.testing.io);
    defer f.deinit();
    const rows = [_][]const u8{
        try f.row("purchase", "m", "2", "100", "10", "replacement", "1"),
        try f.row("refund", "m", "2", "-5", "10", "reversal", "2"),
    };
    try counts(try f.change(1, "revise_events", try f.args("site", &rows, true)), "2", "0", false);
    const q = try f.query(try f.queryArgs("m", "2", "a", "[\"site\"]", "0", "100", null));
    try success(q);
    try witness(std.mem.eql(u8, "2", text(q.object.get("result").?, "value")), "reversal-counts-one-active-identity");
    _ = try f.change(1, "revise_events", try f.args("site", &.{try f.row("purchase", "n", "1", "8", "10", "replacement", "5")}, true));
    const count_after = try f.query(try f.queryArgs("m", "2", "a", "[\"site\"]", "0", "100", null));
    try success(count_after);
    try std.testing.expectEqualStrings("1", text(count_after.object.get("result").?, "value"));
    const usd = try f.query(try f.queryArgs("n", "1", "a", "[\"site\"]", "0", "100", null));
    try success(usd);
    const result = usd.object.get("result").?;
    try std.testing.expectEqualStrings("8", text(result, "value"));
    try std.testing.expectEqualStrings("USD", text(result.object.get("metric").?.object.get("unit").?, "asset"));
    _ = try f.sum("0", null, "metric-unit-version-separation");
    _ = try f.change(1, "revise_events", try f.args("other", &.{try f.row("purchase", "m", "1", "77", "10", "replacement", "2")}, true));
    _ = try f.sum("0", null, "island-separation");
}

test "revision late half open moves required sources metadata and as of provenance" {
    var f: Fixture = undefined;
    try f.init(std.testing.io);
    defer f.deinit();
    _ = try f.raw("late", "100");
    const pinned = try f.call(try f.body(1, null, "pin_snapshot", "{}"), true);
    try success(pinned);
    const lease = text(pinned.object.get("result").?, "lease_id");
    _ = try f.change(1, "revise_events", try f.args("site", &.{try f.row("late", "m", "1", "103", "100", "replacement", "2")}, true));
    const old = try f.query(try f.queryArgs("m", "1", "a", "[\"missing\"]", "0", "100", lease));
    try success(old);
    try std.testing.expectEqualStrings("100", text(old.object.get("result").?, "value"));
    const zero = try f.sum("0", null, "half-open-end-excluded");
    try std.testing.expectEqualStrings("0", text(zero.object.get("result").?.object.get("coverage").?, "covered_sources"));
    const moved = try f.query(try f.queryArgs("m", "1", "a", "[\"missing\"]", "100", "101", null));
    try success(moved);
    const result = moved.object.get("result").?;
    try std.testing.expectEqualStrings("103", text(result, "value"));
    try std.testing.expectEqualStrings("-1", text(result, "as_of_ms"));
    try std.testing.expectEqualStrings("0", text(result.object.get("coverage").?, "covered_sources"));
    try std.testing.expectEqualStrings("1", text(result.object.get("coverage").?, "expected_sources"));
    try std.testing.expectEqualStrings("unknown", text(result.object.get("coverage").?, "external_completeness"));
    const empty = try f.query(try f.queryArgs("m", "1", "empty", "[]", "0", "1000", null));
    try success(empty);
    try std.testing.expectEqualStrings("0", text(empty.object.get("result").?, "value"));
    try std.testing.expectEqualStrings("unknown", text(empty.object.get("result").?.object.get("coverage").?, "external_completeness"));
}

test "revision atomic multiversion refusal repeated entries and no prefix publication" {
    var f: Fixture = undefined;
    try f.init(std.testing.io);
    defer f.deinit();
    _ = try f.raw("report", "100");
    const a = try f.row("report", "m", "1", "103", "10", "replacement", "3");
    const b = try f.row("new", "m", "1", "7", "10", "replacement", "1");
    const conflict = try f.row("report", "m", "1", "104", "10", "replacement", "4");
    try f.reject(try f.args("site", &.{b, a, conflict}, true), "invalid_request");
    _ = try f.sum("100", null, "atomic-rejected-prefix-absent");
    const response = try f.change(1, "revise_events", try f.args("site", &.{b, a, a}, true));
    try counts(response, "2", "1", false);
    _ = try f.sum("110", null, "atomic-two-identities-exact");
    var snap = try f.db.snapshot(1, (try f.db.status()).context);
    defer snap.deinit();
    try std.testing.expect(snap.get("__rural/event-revision/site/report/0") != null);
    try std.testing.expect(snap.get("__rural/event-revision/site/new/0") == null);
    try std.testing.expect(snap.get(rural.sky_events.accounting_key) == null);
}

fn edit(f: *Fixture, bytes: []const u8, key: []const u8, value: []const u8) ![]const u8 {
    var object = (try std.json.parseFromSliceLeaky(Value, f.a(), bytes, .{})).object;
    _ = object.swapRemove(key);
    try object.put(f.a(), key, .{ .string = value });
    return std.json.Stringify.valueAlloc(f.a(), Value{ .object = object }, .{ .whitespace = .indent_2 });
}

test "revision exact receipt replay retains head epoch order payload and refreshes only session" {
    var f: Fixture = undefined;
    try f.init(std.testing.io);
    defer f.deinit();
    _ = try f.raw("report", "100");
    const a = try f.row("report", "m", "1", "103", "10", "replacement", "3");
    const body = try f.body(1, try f.head(1), "revise_events", try f.args("site", &.{a, a}, true));
    const first = try f.call(body, false);
    try counts(first, "1", "1", false);
    _ = try f.revise("report", "0", "9", "delete");
    _ = try f.change(2, "register_source", "{\"source_id\":\"extra\",\"island_id\":\"a\"}");
    const replay = try f.call(body, false);
    try witness(replay.object.get("ok").?.bool, "stored-original-counts");
    try counts(replay, "1", "1", true);
    try witness(std.mem.eql(u8, try std.json.Stringify.valueAlloc(f.a(), first.object.get("receipt").?, .{}), try std.json.Stringify.valueAlloc(f.a(), replay.object.get("receipt").?, .{})), "same-durable-receipt");
    try failed(try f.call(try edit(&f, body, "expected_head", "0"), false), "idempotency_conflict", null);
    try failed(try f.call(try edit(&f, body, "receipt_epoch", "2"), false), "future_receipt_epoch", null);
    try failed(try f.callAccess(body, false, "fixture-a", true), "forbidden", null);
    try failed(try f.callAccess(body, false, "owner", false), "forbidden", null);
    try f.reopen();
    f.app.session_id = .{2} ** 16;
    try failed(try f.call(body, false), "stale_session", null);
    const refreshed = try edit(&f, body, "session_id", &std.fmt.bytesToHex(f.app.session_id, .lower));
    try counts(try f.call(refreshed, false), "1", "1", true);
    _ = try f.sum("0", null, "replay-cannot-restore-deleted-report");
    const ordered = try f.body(1, try f.head(1), "revise_events", try f.args("site", &.{
        try f.row("x", "m", "1", "1", "10", "replacement", "1"),
        try f.row("y", "m", "1", "2", "10", "replacement", "1"),
    }, true));
    try counts(try f.call(ordered, false), "2", "0", false);
    var changed = try std.json.parseFromSliceLeaky(Value, f.a(), ordered, .{});
    const rows = &changed.object.getPtr("arguments").?.object.getPtr("revisions").?.array.items;
    std.mem.swap(Value, &rows.*[0], &rows.*[1]);
    try failed(try f.call(try std.json.Stringify.valueAlloc(f.a(), changed, .{}), false), "idempotency_conflict", null);
}

test "revision warmed accounting invalidates correction duplicate replay and requires authoritative audit" {
    var f: Fixture = undefined;
    try f.init(std.testing.io);
    defer f.deinit();
    _ = try f.raw("report", "100");
    const initial_audits = f.app.intake_history_audits;
    try std.testing.expect(f.app.intake_accounting != null);
    const body = try f.body(1, try f.head(1), "revise_events", try f.args("site", &.{try f.row("report", "m", "1", "103", "10", "replacement", "3")}, true));
    try counts(try f.call(body, false), "1", "0", false);
    try witness(f.app.intake_accounting == null, "correction-clears-verified-cache");
    _ = try f.raw("extra", "1");
    try witness(f.app.intake_history_audits == initial_audits + 1, "correction-forces-authoritative-audit");
    _ = try f.sum("104", null, "archive-not-double-counted");
    try counts(try f.revise("report", "103", "3", "replacement"), "0", "1", false);
    try witness(f.app.intake_accounting == null, "duplicate-only-clears-verified-cache");
    _ = try f.raw("extra", "1");
    try std.testing.expectEqual(initial_audits + 2, f.app.intake_history_audits);
    try counts(try f.call(body, false), "1", "0", true);
    try witness(f.app.intake_accounting == null, "correction-replay-clears-verified-cache");
    _ = try f.raw("extra", "1");
    try std.testing.expectEqual(initial_audits + 3, f.app.intake_history_audits);
}

test "revision stale head source cardinality canonical numbers units and overflow bounds" {
    var f: Fixture = undefined;
    try f.init(std.testing.io);
    defer f.deinit();
    _ = try f.raw("report", "100");
    const r = try f.row("report", "m", "1", "103", "10", "replacement", "3");
    const args = try f.args("site", &.{r}, true);
    try failed(try f.call(try f.body(1, 0, "revise_events", args), false), "stale_head", true);
    try failed(try f.call(try f.body(1, null, "revise_events", args), false), "invalid_request", null);
    try failed(try f.call(try f.body(2, try f.head(2), "revise_events", args), false), "forbidden", null);
    try f.reject(try f.args("unknown", &.{r}, true), "invalid_request");
    try f.reject(try f.args("site", &.{}, true), "invalid_request");
    for ([_][]const u8{ "0", "01", "-1", "18446744073709551616" }) |revision| {
        try f.reject(try f.args("site", &.{try f.row("invalid", "m", "1", "1", "10", "replacement", revision)}, true), "invalid_request");
    }
    for ([_][]const u8{ "0", "1" }) |units| try f.reject(try f.args("site", &.{try f.row("invalid", "m", "1", units, "10", "reversal", "1")}, true), "invalid_request");
    try f.reject(try f.args("site", &.{try f.row("invalid", "m", "1", "-1", "10", "delete", "1")}, true), "invalid_request");
    try f.reject(try f.args("site", &.{try f.row("invalid", "m", "1", "1", "10", "raw", "1")}, true), "invalid_request");
    var rows: [65][]const u8 = undefined;
    for (&rows, 0..) |*row, i| row.* = try f.row(try std.fmt.allocPrint(f.a(), "bound-{d}", .{i}), "m", "2", "1", "10", "replacement", "1");
    try f.reject(try f.args("site", &rows, true), "limit_exceeded");
    try counts(try f.change(1, "revise_events", try f.args("site", rows[0..64], true)), "64", "0", false);
    const maximal = try f.row("report", "m", "1", "9223372036854775807", "10", "replacement", "18446744073709551615");
    _ = try f.change(1, "revise_events", try f.args("site", &.{maximal}, true));
    _ = try f.raw("overflow", "1");
    const overflow = try f.query(try f.queryArgs("m", "1", "a", "[\"site\"]", "0", "100", null));
    try failed(overflow, "invalid_request", null);
    for (0..61) |i| _ = try f.change(2, "register_source", try std.fmt.allocPrint(f.a(), "{{\"source_id\":\"s{d}\",\"island_id\":\"a\"}}", .{i}));
    const before = (try f.db.status()).sequence;
    try failed(try f.call(try f.body(2, try f.head(2), "register_source", "{\"source_id\":\"too-many\",\"island_id\":\"a\"}"), false), "limit_exceeded", true);
    try std.testing.expectEqual(before, (try f.db.status()).sequence);
}

const Fault = struct {
    const Mode = enum { none, sync, partial_append };
    threadlocal var mode: Mode = .none;
    threadlocal var target: ?Io.File.Handle = null;
    threadlocal var fired: bool = false;
    threadlocal var db: ?*Database = null;
    threadlocal var observed_head: u64 = 0;
    fn sync(userdata: ?*anyopaque, file: Io.File) Io.File.SyncError!void {
        try std.testing.io.vtable.fileSync(userdata, file);
        if (target == file.handle and mode == .sync) {
            fired = true;
            observed_head = (db.?.branchInfo(1, (db.?.status() catch return error.InputOutput).context) catch return error.InputOutput).head;
            return error.InputOutput;
        }
    }
    fn write(userdata: ?*anyopaque, file: Io.File, header: []const u8, data: []const []const u8, splat: usize, offset: u64) Io.File.WritePositionalError!usize {
        if (target == file.handle and mode == .partial_append) {
            fired = true;
            mode = .none;
            const prefix = data[0][0..@min(13, data[0].len)];
            _ = try std.testing.io.vtable.fileWritePositional(userdata, file, &.{}, &.{prefix}, 1, offset);
            return error.InputOutput;
        }
        return std.testing.io.vtable.fileWritePositional(userdata, file, header, data, splat, offset);
    }
    fn reset() void {
        mode = .none;
        target = null;
        db = null;
        fired = false;
    }
};

test "revision real journal sync uncertain outcome invalidates cache and reopens exact counts" {
    var vtable = std.testing.io.vtable.*;
    vtable.fileSync = Fault.sync;
    const io: Io = .{ .userdata = std.testing.io.userdata, .vtable = &vtable };
    var f: Fixture = undefined;
    try f.init(io);
    defer f.deinit();
    defer Fault.reset();
    _ = try f.raw("report", "100");
    const old_head = try f.head(1);
    const before = (try f.db.status()).sequence;
    const r = try f.row("report", "m", "1", "103", "10", "replacement", "3");
    const body = try f.body(1, old_head, "revise_events", try f.args("site", &.{r, r}, true));
    Fault.target = f.db.backend.wal.journal.file.handle;
    Fault.mode = .sync;
    Fault.db = &f.db;
    const response = try f.call(body, false);
    try witness(!response.object.get("ok").?.bool, "durable-writer-before-ack");
    try failed(response, "outcome_unknown", false);
    try std.testing.expect(Fault.fired);
    try std.testing.expectEqual(old_head, Fault.observed_head);
    try std.testing.expectEqual(before, (try f.db.status()).sequence);
    try witness(f.app.intake_accounting == null, "uncertain-clears-verified-cache");
    Fault.reset();
    try f.reopen();
    try counts(try f.call(body, false), "1", "1", true);
    _ = try f.sum("103", null, "uncertain-recovery-whole-batch");
    _ = try f.raw("after", "1");
    try std.testing.expectEqual(@as(u64, 1), f.app.intake_history_audits);
}

test "revision real partial journal append is uncertain preserves old root and refuses damaged reopen" {
    var vtable = std.testing.io.vtable.*;
    vtable.fileWritePositional = Fault.write;
    const io: Io = .{ .userdata = std.testing.io.userdata, .vtable = &vtable };
    var f: Fixture = undefined;
    try f.init(io);
    defer f.deinit();
    defer Fault.reset();
    _ = try f.raw("report", "100");
    const old_head = try f.head(1);
    Fault.target = f.db.backend.wal.journal.file.handle;
    Fault.mode = .partial_append;
    const args = try f.args("site", &.{try f.row("report", "m", "1", "103", "10", "replacement", "3"), try f.row("other", "m", "1", "7", "10", "replacement", "2")}, true);
    const response = try f.call(try f.body(1, old_head, "revise_events", args), false);
    try failed(response, "outcome_unknown", false);
    try std.testing.expect(Fault.fired);
    try std.testing.expectEqual(old_head, try f.head(1));
    try witness(f.app.intake_accounting == null, "partial-append-clears-cache");
    var root = try f.db.snapshot(1, (try f.db.status()).context);
    defer root.deinit();
    try std.testing.expect(root.get("__rural/event/site/other") == null);
    try std.testing.expect(root.get("__rural/event-revision/site/report/0") == null);
    Fault.reset();
    f.db.close();
    // Restore the live owner only after proving reopen cannot serve the torn suffix.
    try std.testing.expectError(error.RecoveryRequired, Database.open(std.testing.allocator, io, f.tmp.dir, "store", options));
}

fn allocationExercise(allocator: std.mem.Allocator) !void {
    var f: Fixture = undefined;
    try f.init(std.testing.io);
    defer f.deinit();
    _ = try f.raw("report", "100");
    const before = (try f.db.status()).sequence;
    const body = try f.body(1, try f.head(1), "revise_events", try f.args("site", &.{try f.row("report", "m", "1", "103", "10", "replacement", "3"), try f.row("new", "m", "1", "7", "10", "replacement", "1")}, true));
    var arena = std.heap.ArenaAllocator.init(allocator);
    defer arena.deinit();
    const response = App.dispatch(&f.app, .{ .allocator = arena.allocator(), .io = f.db.io, .body = body, .deadline = Io.Clock.Timestamp.now(f.db.io, .awake).addDuration(.{ .clock = .awake, .raw = .fromSeconds(10) }), .route = .command, .principal_id = "owner", .can_write = true });
    const after = (try f.db.status()).sequence;
    try std.testing.expect(after == before or after == before + 1);
    _ = try f.sum(if (after == before) "100" else "110", null, "allocation-whole-or-absent");
    if (response) |value| {
        const parsed = try std.json.parseFromSliceLeaky(Value, f.a(), value.body, .{});
        try counts(parsed, "2", "0", false);
    } else |err| {
        try std.testing.expectEqual(error.OutOfMemory, err);
        const replay = try f.call(body, false);
        try counts(replay, "2", "0", after != before);
        return err;
    }
}

test "revision request allocation failures release snapshots and never acknowledge a prefix" {
    try std.testing.checkAllAllocationFailures(std.testing.allocator, allocationExercise, .{});
}

const Cancellation = struct {
    threadlocal var calls: usize = 0;
    threadlocal var fail_at: usize = std.math.maxInt(usize);
    threadlocal var fired: bool = false;
    fn check(userdata: ?*anyopaque) Io.Cancelable!void {
        calls += 1;
        if (calls == fail_at) {
            fired = true;
            return error.Canceled;
        }
        return std.testing.io.vtable.checkCancel(userdata);
    }
};

test "revision deterministic cancellation checkpoints publish whole batch or nothing" {
    var vtable = std.testing.io.vtable.*;
    vtable.checkCancel = Cancellation.check;
    const io: Io = .{ .userdata = std.testing.io.userdata, .vtable = &vtable };
    var checkpoints: usize = 0;
    var observed_cancellations: usize = 0;
    var index: usize = 0;
    while (index <= checkpoints) : (index += 1) {
        var f: Fixture = undefined;
        Cancellation.fail_at = std.math.maxInt(usize);
        try f.init(io);
        defer f.deinit();
        _ = try f.raw("report", "100");
        const before = (try f.db.status()).sequence;
        const body = try f.body(1, try f.head(1), "revise_events", try f.args("site", &.{try f.row("report", "m", "1", "103", "10", "replacement", "3"), try f.row("new", "m", "1", "7", "10", "replacement", "1")}, true));
        Cancellation.calls = 0;
        Cancellation.fired = false;
        Cancellation.fail_at = if (index == 0) std.math.maxInt(usize) else index;
        const outcome = f.call(body, false);
        if (index == 0) checkpoints = Cancellation.calls;
        Cancellation.fail_at = std.math.maxInt(usize);
        if (Cancellation.fired) observed_cancellations += 1;
        const after = (try f.db.status()).sequence;
        try std.testing.expect(after == before or after == before + 1);
        if (outcome) |response| {
            try counts(response, "2", "0", false);
            try std.testing.expectEqual(before + 1, after);
        } else |err| try std.testing.expectEqual(error.Canceled, err);
        _ = try f.sum(if (after == before) "100" else "110", null, "cancellation-whole-or-absent");
        try counts(try f.call(body, false), "2", "0", after != before);
    }
    try witness(checkpoints > 10 and observed_cancellations == checkpoints, "cancellation-checkpoints-exercised");
}

const Worker = struct {
    app: *App,
    bytes: []const u8,
    response: ?std.json.Parsed(Value) = null,
    err: ?anyerror = null,
    done: std.atomic.Value(bool) = .init(false),
    fn run(self: *Worker) void {
        defer self.done.store(true, .release);
        self.execute() catch |err| { self.err = err; };
    }
    fn execute(self: *Worker) !void {
        var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
        defer arena.deinit();
        const io = self.app.database.io;
        const response = try App.dispatch(self.app, .{ .allocator = arena.allocator(), .io = io, .body = self.bytes, .deadline = Io.Clock.Timestamp.now(io, .awake).addDuration(.{ .clock = .awake, .raw = .fromSeconds(15) }), .route = .command, .principal_id = "owner", .can_write = true });
        self.response = try std.json.parseFromSlice(Value, std.testing.allocator, response.body, .{ .allocate = .alloc_always });
    }
    fn result(self: *Worker) !Value {
        if (self.err) |err| return err;
        return self.response.?.value;
    }
    fn deinit(self: *Worker) void {
        if (self.response) |r| r.deinit();
    }
};
const Barrier = struct {
    var active: ?*Barrier = null;
    target: Io.File.Handle,
    entered: Io.Event = .unset,
    release: Io.Event = .unset,
    used: std.atomic.Value(bool) = .init(false),
    fn sync(userdata: ?*anyopaque, file: Io.File) Io.File.SyncError!void {
        try std.testing.io.vtable.fileSync(userdata, file);
        const self = active orelse return;
        if (file.handle != self.target or self.used.swap(true, .acq_rel)) return;
        self.entered.set(std.testing.io);
        self.release.wait(std.testing.io) catch return error.InputOutput;
    }
};
fn awaitEvent(event: *Io.Event) !void {
    const deadline = Io.Clock.Timestamp.now(std.testing.io, .awake).addDuration(.{ .clock = .awake, .raw = .fromSeconds(10) });
    while (!event.isSet()) event.waitTimeout(std.testing.io, .{ .deadline = deadline }) catch |err| switch (err) {
        error.Timeout => if (Io.Clock.Timestamp.compare(.now(std.testing.io, .awake), .gte, deadline)) return error.BarrierTimeout,
        else => return err,
    };
}
fn queued(app: *App) !void {
    const deadline = Io.Clock.Timestamp.now(std.testing.io, .awake).addDuration(.{ .clock = .awake, .raw = .fromSeconds(10) });
    while (app.commit_queue.status(std.testing.io).pending_jobs != 1) {
        if (Io.Clock.Timestamp.compare(.now(std.testing.io, .awake), .gte, deadline)) return error.QueueBarrierTimeout;
        std.Thread.yield() catch {};
    }
}

test "revision serialized admission observes committed config and changed head behind durable barrier" {
    for ([_]bool{ true, false }) |configuration| {
        var vtable = std.testing.io.vtable.*;
        vtable.fileSync = Barrier.sync;
        const io: Io = .{ .userdata = std.testing.io.userdata, .vtable = &vtable };
        var f: Fixture = undefined;
        try f.init(io);
        defer f.deinit();
        _ = try f.raw("report", "100");
        const prior = try f.head(1);
        const first_body = if (configuration)
            try f.body(2, try f.head(2), "define_metric", "{\"id\":\"newmetric\",\"version\":\"1\",\"source_metric\":\"newfact\",\"aggregation\":\"sum\",\"unit\":{\"asset\":\"EUR\",\"scale\":\"2\"}}")
        else
            try f.body(1, prior, "ingest_events", try f.args("site", &.{try f.row("first", "m", "1", "1", "10", "raw", null)}, false));
        const second_body = try f.body(1, prior, "revise_events", try f.args("site", &.{try f.row("report", if (configuration) "newmetric" else "m", "1", "103", "10", "replacement", "3")}, true));
        var barrier: Barrier = .{ .target = f.db.backend.wal.journal.file.handle };
        Barrier.active = &barrier;
        defer Barrier.active = null;
        var first: Worker = .{ .app = &f.app, .bytes = first_body };
        defer first.deinit();
        const one = try std.Thread.spawn(.{}, Worker.run, .{&first});
        var one_joined = false;
        defer { barrier.release.set(std.testing.io); if (!one_joined) one.join(); }
        try awaitEvent(&barrier.entered);
        try witness(!first.done.load(.acquire), "durable-barrier-no-early-response");
        var second: Worker = .{ .app = &f.app, .bytes = second_body };
        defer second.deinit();
        const two = try std.Thread.spawn(.{}, Worker.run, .{&second});
        var two_joined = false;
        defer { barrier.release.set(std.testing.io); if (!two_joined) two.join(); }
        try queued(&f.app);
        try witness(!second.done.load(.acquire), "queued-correction-no-early-response");
        try std.testing.expectEqual(prior, try f.head(1));
        barrier.release.set(std.testing.io);
        one.join(); one_joined = true;
        two.join(); two_joined = true;
        try success(try first.result());
        if (configuration) {
            try counts(try second.result(), "1", "0", false);
            const q = try f.query(try f.queryArgs("newmetric", "1", "a", "[\"site\"]", "0", "100", null));
            try success(q);
            try std.testing.expectEqualStrings("103", text(q.object.get("result").?, "value"));
        } else {
            try failed(try second.result(), "stale_head", true);
            _ = try f.sum("101", null, "queued-stale-correction-no-prefix");
        }
    }
}

test "revision incompatible current control identity refuses retained data and fixed lease expiry" {
    var f: Fixture = undefined;
    try f.init(std.testing.io);
    defer f.deinit();
    _ = try f.raw("report", "100");
    const pinned = try f.call(try f.body(1, null, "pin_snapshot", "{}"), true);
    try success(pinned);
    const lease = text(pinned.object.get("result").?, "lease_id");
    const tampered = try rural.sky_catalog.encodeMetric(f.a(), .{ .id = "m", .version = 1, .source_metric = "different", .aggregation = .sum, .unit = .{ .asset = "USD", .scale = 0 } });
    const command: state.Command = .{ .batch = .{ .branch_id = 2, .expected_head = try f.head(2), .mutations = &.{.{ .put = .{ .key = "control/metric/m/1", .value = tampered } }} } };
    _ = try f.db.transact(f.db.store_id, .{ .receipt_epoch = (try f.db.status()).receipt_epoch, .context = (try f.db.status()).context, .request_id = .{250} ** 16, .request_hash = state.Engine.hashCommand(command), .command = command });
    const q = try f.query(try f.queryArgs("m", "1", "a", "[\"site\"]", "0", "100", lease));
    try failed(q, "corrupt_store", null);
    try std.testing.expectEqual(@as(u64, 30_000), rural.service_snapshot_leases.ttl_ms);
}

test "revision receipt namespace preserves sealed floor zero and wrong store rules" {
    var f: Fixture = undefined;
    try f.init(std.testing.io);
    defer f.deinit();
    const r = try f.row("first", "m", "1", "103", "10", "replacement", "3");
    const body = try f.body(1, try f.head(1), "revise_events", try f.args("site", &.{r}, true));
    try counts(try f.call(body, false), "1", "0", false);
    try failed(try f.call(try edit(&f, body, "receipt_epoch", "0"), false), "invalid_request", null);
    try failed(try f.call(try edit(&f, body, "store_id", "00000000000000000000000000000000"), false), "wrong_store", null);
    const rotation = try f.call(try f.body(1, null, "receipt_rotate", "{\"expected_active\":\"1\",\"new_floor\":\"1\"}"), false);
    try success(rotation);
    try counts(try f.call(body, false), "1", "0", true);
    try failed(try f.call(try edit(&f, body, "receipt_epoch", "2"), false), "idempotency_conflict", true);
    const absent = try f.body(1, try f.head(1), "revise_events", try f.args("site", &.{try f.row("absent", "m", "1", "1", "10", "replacement", "1")}, true));
    try failed(try f.call(try edit(&f, absent, "receipt_epoch", "1"), false), "sealed_receipt_epoch", null);
    try success(try f.call(try f.body(1, null, "receipt_rotate", "{\"expected_active\":\"2\",\"new_floor\":\"2\"}"), false));
    try failed(try f.call(body, false), "receipt_expired_unknown_outcome", false);
}

const FixedClock = struct {
    var now_ms: u64 = 1000;
    fn now(_: Io) anyerror!u64 { return now_ms; }
};

test "revision main lease expires at fixed deadline without retaining configuration" {
    var f: Fixture = undefined;
    try f.init(std.testing.io);
    defer f.deinit();
    FixedClock.now_ms = 1000;
    f.app.clock_fn = FixedClock.now;
    _ = try f.raw("report", "100");
    const pinned = try f.call(try f.body(1, null, "pin_snapshot", "{}"), true);
    try success(pinned);
    const lease = text(pinned.object.get("result").?, "lease_id");
    _ = try f.revise("report", "103", "3", "replacement");
    FixedClock.now_ms = 31000;
    _ = try f.sum("100", lease, "lease-at-deadline-still-retained");
    FixedClock.now_ms = 31001;
    try failed(try f.query(try f.queryArgs("m", "1", "a", "[\"site\"]", "0", "100", lease)), "lease_expired", null);
    try std.testing.expectEqual(@as(usize, 0), f.app.leases.?.count());
}
