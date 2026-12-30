//! Independent tiny maintained-index consumer oracle; no scale claim.
const std = @import("std");
const rural = @import("rural");
const App = rural.service_application.Application;
const Database = rural.database.Database;
const a = std.testing.allocator;
const Reply = std.json.Parsed(std.json.Value);
const secondary = rural.document_index.secondary;
const options: rural.database.Options = .{
    .journal = .{ .max_payload = 8192, .max_log_bytes = 65536 },
    .state = .{ .max_receipts = 1024, .max_mutations = 16, .max_records_per_branch = 32,
        .max_branches = 2, .max_key_bytes = 1024, .max_value_bytes = 4096, .max_request_bytes = 8192 },
};
const schema = "{\"collection\":\"notes\",\"schema\":{\"format\":\"3\",\"id\":\"note\",\"version\":\"1\",\"fields\":[{\"name\":\"title\",\"primitive\":\"string\",\"required\":true,\"unique\":true}]}}";
const create = "{\"collection\":\"notes\",\"id\":\"a\",\"body\":{\"title\":\"first\"}}";

fn configure(app: *App) void {
    // Without maintenance the Application still compiles, and a check below fails.
    if (comptime @hasField(App, "maintained_index")) app.maintained_index = .{
        .collection = "notes", .generation = 7,
        .audit_limits = .{ .max_visited = 16, .max_entries = 128, .max_key_bytes = 65536 },
    };
}
fn request(app: *App, id: u8, head: ?u64, operation: []const u8, args: []const u8) !Reply {
    return requestAccess(app, id, head, operation, args, "owner", true);
}
fn requestAccess(app: *App, id: u8, head: ?u64, operation: []const u8, args: []const u8, principal: []const u8, can_write: bool) !Reply {
    const expected = if (head) |value| try std.fmt.allocPrint(a, ",\"expected_head\":\"{d}\"", .{value}) else try a.dupe(u8, "");
    defer a.free(expected);
    const body = try std.fmt.allocPrint(a, "{{\"protocol\":\"rural.prototype/2\",\"store_id\":\"{s}\",\"session_id\":\"{s}\",\"receipt_epoch\":\"{d}\",\"request_id\":\"{s}\",\"branch_id\":\"1\"{s},\"operation\":\"{s}\",\"arguments\":{s}}}", .{
        std.fmt.bytesToHex((try app.database.status()).store_id, .lower), std.fmt.bytesToHex(app.session_id, .lower), (try app.database.status()).receipt_epoch, std.fmt.bytesToHex([_]u8{id} ** 16, .lower), expected, operation, args,
    });
    defer a.free(body);
    var arena = std.heap.ArenaAllocator.init(a);
    defer arena.deinit();
    const io = app.database.io;
    const response = try App.dispatch(app, .{ .allocator = arena.allocator(), .io = io, .body = body,
        .deadline = std.Io.Clock.Timestamp.now(io, .awake).addDuration(.{ .clock = .awake, .raw = .fromSeconds(10) }),
        .route = if (head == null) .query else .command, .principal_id = principal, .can_write = can_write });
    return std.json.parseFromSlice(std.json.Value, a, response.body, .{ .allocate = .alloc_always });
}
fn ok(reply: *const Reply) !void {
    if (!reply.value.object.get("ok").?.bool) std.debug.print("Application indexed error: {s}\n", .{reply.value.object.get("error").?.object.get("code").?.string});
    try std.testing.expect(reply.value.object.get("ok").?.bool);
}
fn failure(reply: *const Reply, code: []const u8) !void {
    try std.testing.expect(!reply.value.object.get("ok").?.bool);
    try std.testing.expectEqualStrings(code, reply.value.object.get("error").?.object.get("code").?.string);
}
fn change(app: *App, id: u8, head: u64, operation: []const u8, args: []const u8) !void {
    const reply = try request(app, id, head, operation, args);
    defer reply.deinit();
    try ok(&reply);
}
fn setup(app: *App) !void {
    try rural.service_profile.bootstrap(app.database);
    try change(app, 1, 0, "define_schema", schema);
    configure(app);
}
fn audit(db: *Database) !void {
    var root = try db.snapshot(1, (try db.status()).context);
    defer root.deinit();
    var verified = try secondary.verifyGeneration(a, &root, "notes", 7,
        .{ .max_visited = 16, .max_entries = 128, .max_key_bytes = 65536 });
    defer verified.deinit();
}
fn queryLiteral(app: *App, title: []const u8, expected_id: ?[]const u8, revision: ?[]const u8) !void {
    const args = try std.fmt.allocPrint(a, "{{\"collection\":\"notes\",\"predicates\":[{{\"field\":\"title\",\"operator\":\"eq\",\"value\":\"{s}\"}}]}}", .{title});
    defer a.free(args);
    const reply = try request(app, 200, null, "query", args);
    defer reply.deinit();
    try ok(&reply);
    const rows = reply.value.object.get("result").?.array.items;
    try std.testing.expectEqual(@as(usize, if (expected_id != null) 1 else 0), rows.len);
    if (expected_id) |id| {
        try std.testing.expectEqualStrings(id, rows[0].object.get("id").?.string);
        try std.testing.expectEqualStrings(title, rows[0].object.get("body").?.object.get("title").?.string);
        try std.testing.expectEqualStrings(revision.?, rows[0].object.get("revision").?.string);
    }
}
fn rawMutation(db: *Database, mutation: rural.state_engine.Mutation) !void {
    const command: rural.state_engine.Command = .{ .batch = .{ .branch_id = 1,
        .expected_head = (try db.branchInfo(1, (try db.status()).context)).head, .mutations = &.{mutation} } };
    _ = try db.transact(db.store_id, .{ .receipt_epoch = (try db.status()).receipt_epoch, .context = (try db.status()).context, .request_id = .{90} ** 16,
        .request_hash = rural.state_engine.Engine.hashCommand(command), .command = command });
}

test "maintained Application serial literal lifecycle retries reopen and bypass refusal" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var db = try Database.open(a, std.testing.io, tmp.dir, "serial", options);
    var opened = true;
    defer if (opened) db.close();
    var app: App = .{ .database = &db, .session_id = .{1} ** 16 };
    defer app.deinitLeases();
    try setup(&app);
    try change(&app, 2, 3, "create", create);
    // Fails when the literal generation entries are absent.
    try audit(&db);
    try queryLiteral(&app, "first", "a", "1");
    const read_only = try requestAccess(&app, 51, 4, "create", create, "owner", false);
    defer read_only.deinit(); try failure(&read_only, "forbidden");
    const private = try requestAccess(&app, 52, null, "query", "{\"collection\":\"notes\"}", "stranger", false);
    defer private.deinit(); try failure(&private, "forbidden");
    try std.testing.expectEqual(@as(u64, 4), (try db.status()).sequence);

    const replay = try request(&app, 2, 3, "create", create);
    defer replay.deinit();
    try ok(&replay);
    try std.testing.expect(replay.value.object.get("result").?.object.get("replayed").?.bool);
    try std.testing.expectEqual(@as(u64, 4), (try db.status()).sequence);
    const conflict = try request(&app, 2, 3, "create", "{\"collection\":\"notes\",\"id\":\"b\",\"body\":{\"title\":\"other\"}}");
    defer conflict.deinit();
    try failure(&conflict, "idempotency_conflict");
    try change(&app, 3, 4, "replace", "{\"collection\":\"notes\",\"id\":\"a\",\"expected_revision\":\"1\",\"body\":{\"title\":\"second\"}}");
    try audit(&db);
    try queryLiteral(&app, "first", null, null);
    try queryLiteral(&app, "second", "a", "2");
    try change(&app, 4, 5, "merge_patch", "{\"collection\":\"notes\",\"id\":\"a\",\"expected_revision\":\"2\",\"set\":{\"title\":\"third\"}}");
    try audit(&db);
    try queryLiteral(&app, "third", "a", "3");
    db.close(); opened = false;
    db = try Database.open(a, std.testing.io, tmp.dir, "serial", options); opened = true;
    try rural.service_profile.bootstrap(&db);
    try audit(&db);
    try queryLiteral(&app, "third", "a", "3");
    try change(&app, 5, 6, "delete", "{\"collection\":\"notes\",\"id\":\"a\"}");
    try audit(&db);
    try queryLiteral(&app, "third", null, null);
    const extra = try secondary.generationEntryKey(a, 7, "notes", "title", .{ .string = "ghost" }, "missing");
    defer a.free(extra);
    try rawMutation(&db, .{ .put = .{ .key = extra, .value = "" } });
    const denied = try request(&app, 201, null, "query", "{\"collection\":\"notes\"}");
    defer denied.deinit();
    try failure(&denied, "index_not_ready");
    try std.testing.expectEqual(@as(u64, 8), (try db.status()).sequence);
}

test "maintained Application missing derived entry refuses new work but preserves historical retry" {
    var tmp = std.testing.tmpDir(.{}); defer tmp.cleanup();
    var db = try Database.open(a, std.testing.io, tmp.dir, "missing", options); defer db.close();
    var app: App = .{ .database = &db, .session_id = .{2} ** 16 };
    defer app.deinitLeases();
    try setup(&app);
    try change(&app, 2, 3, "create", create);
    try audit(&db);
    const entry = try secondary.generationEntryKey(a, 7, "notes", "title", .{ .string = "first" }, "a"); defer a.free(entry);
    try rawMutation(&db, .{ .delete = entry });
    const denied = try request(&app, 3, 5, "replace", "{\"collection\":\"notes\",\"id\":\"a\",\"expected_revision\":\"1\",\"body\":{\"title\":\"second\"}}"); defer denied.deinit();
    try failure(&denied, "index_not_ready");
    const replay = try request(&app, 2, 3, "create", create); defer replay.deinit(); try ok(&replay);
    try std.testing.expect(replay.value.object.get("result").?.object.get("replayed").?.bool);
    try std.testing.expectEqual(@as(u64, 5), (try db.status()).sequence);
    var root = try db.snapshot(1, (try db.status()).context); defer root.deinit();
    try std.testing.expectError(error.MissingDerivedEntry, secondary.verifyGeneration(a, &root, "notes", 7,
        .{ .max_visited = 16, .max_entries = 128, .max_key_bytes = 65536 }));
}

const Sync = struct {
    var active: ?*Sync = null;
    target: std.Io.File.Handle,
    entered: std.atomic.Value(bool) = .init(false),
    release: std.atomic.Value(bool) = .init(false),
    fn callback(userdata: ?*anyopaque, file: std.Io.File) std.Io.File.SyncError!void {
        try std.testing.io.vtable.fileSync(userdata, file);
        const self = active orelse return;
        if (file.handle != self.target or self.entered.swap(true, .acq_rel)) return;
        for (0..5000) |_| {
            if (self.release.load(.acquire)) return;
            try std.Io.sleep(std.testing.io, .fromMilliseconds(1), .awake);
        }
        return error.InputOutput;
    }
};
const Work = struct {
    app: *App, id: u8, head: u64, args: []const u8,
    reply: ?Reply = null, issue: ?anyerror = null,
    fn run(self: *Work) void {
        self.reply = request(self.app, self.id, self.head, "create", self.args) catch |err| { self.issue = err; return; };
    }
    fn deinit(self: *Work) void { if (self.reply) |*reply| reply.deinit(); }
};
fn waitQueued(app: *App, count: usize) !void {
    for (0..5000) |_| {
        if (app.commit_queue.status(app.database.io).pending_jobs == count) return;
        try std.Io.sleep(std.testing.io, .fromMilliseconds(1), .awake);
    }
    return error.TestQueueTimeout;
}

test "maintained Application actual grouped publication retains both literal indexed documents" {
    var tmp = std.testing.tmpDir(.{}); defer tmp.cleanup();
    var vtable = std.testing.io.vtable.*; vtable.fileSync = Sync.callback;
    const io: std.Io = .{ .userdata = std.testing.io.userdata, .vtable = &vtable };
    var db = try Database.open(a, io, tmp.dir, "group", options); defer db.close();
    var app: App = .{ .database = &db, .session_id = .{3} ** 16 };
    defer app.deinitLeases();
    try setup(&app);
    var sync: Sync = .{ .target = db.backend.wal.journal.file.handle };
    Sync.active = &sync; defer Sync.active = null;
    var work = [_]Work{
        .{ .app = &app, .id = 10, .head = 3, .args = "{\"collection\":\"notes\",\"id\":\"anchor\",\"body\":{\"title\":\"anchor\"}}" },
        .{ .app = &app, .id = 11, .head = 4, .args = "{\"collection\":\"notes\",\"id\":\"b\",\"body\":{\"title\":\"blue\"}}" },
        .{ .app = &app, .id = 12, .head = 5, .args = "{\"collection\":\"notes\",\"id\":\"c\",\"body\":{\"title\":\"cyan\"}}" },
    };
    defer for (&work) |*item| item.deinit();
    var threads: [3]std.Thread = undefined;
    var spawned: usize = 0;
    defer { sync.release.store(true, .release); for (threads[0..spawned]) |thread| thread.join(); }
    threads[0] = try std.Thread.spawn(.{}, Work.run, .{&work[0]}); spawned = 1;
    var entered = false;
    for (0..5000) |_| {
        if (sync.entered.load(.acquire)) { entered = true; break; }
        try std.Io.sleep(std.testing.io, .fromMilliseconds(1), .awake);
    }
    try std.testing.expect(entered);
    for (1..3) |i| {
        threads[i] = try std.Thread.spawn(.{}, Work.run, .{&work[i]}); spawned = i + 1;
        try waitQueued(&app, i);
    }
    sync.release.store(true, .release);
    for (threads[0..spawned]) |thread| thread.join(); spawned = 0;
    for (&work) |*item| { if (item.issue) |err| return err; try ok(&item.reply.?); }
    try std.testing.expect(app.document_groups.members >= 2);
    try std.testing.expectEqual(@as(u64, 6), (try db.status()).sequence);
    try audit(&db);
    try queryLiteral(&app, "anchor", "anchor", "1");
    try queryLiteral(&app, "blue", "b", "1");
    try queryLiteral(&app, "cyan", "c", "1");
}


test "maintained Application refuses mixed declared collection batch without publication" {
    var tmp = std.testing.tmpDir(.{}); defer tmp.cleanup();
    var db = try Database.open(a, std.testing.io, tmp.dir, "mixed", options); defer db.close();
    var app: App = .{ .database = &db, .session_id = .{4} ** 16 };
    defer app.deinitLeases();
    try setup(&app);
    try change(&app, 2, 3, "define_schema", "{\"collection\":\"other\",\"schema\":{\"format\":\"3\",\"id\":\"other-note\",\"version\":\"1\",\"fields\":[{\"name\":\"title\",\"primitive\":\"string\",\"required\":true,\"unique\":true}]}}");
    const mixed = try request(&app, 50, 4, "batch", "{\"items\":[{\"operation\":\"create\",\"arguments\":{\"collection\":\"notes\",\"id\":\"b\",\"body\":{\"title\":\"blue\"}}},{\"operation\":\"create\",\"arguments\":{\"collection\":\"other\",\"id\":\"c\",\"body\":{\"title\":\"cyan\"}}}]}");
    defer mixed.deinit(); try failure(&mixed, "invalid_request");
    try std.testing.expectEqual(@as(u64, 4), (try db.status()).sequence);
    try audit(&db);
    try queryLiteral(&app, "blue", null, null);
    var root = try db.snapshot(1, (try db.status()).context); defer root.deinit();
    const key = try rural.document.key(a, "other", "c"); defer a.free(key);
    try std.testing.expect(root.get(key) == null);
}
