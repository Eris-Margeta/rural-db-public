const std = @import("std");
const rural = @import("rural");
const App = rural.service_application.Application;
const Database = rural.database.Database;
const Io = std.Io;
const Reply = std.json.Parsed(std.json.Value);
const a = std.testing.allocator;
const options: rural.database.Options = .{ .journal = .{ .max_payload = 256 * 1024, .max_log_bytes = 4 * 1024 * 1024 } };
const schema = "{\"collection\":\"notes\",\"schema\":{\"format\":\"3\",\"id\":\"note\",\"version\":\"1\",\"fields\":[{\"name\":\"title\",\"primitive\":\"string\",\"required\":true}]}}";

fn request(app: *App, id: u8, branch: u64, head: ?u64, operation: []const u8, args: []const u8) !Reply {
    const expected = if (head) |value| try std.fmt.allocPrint(a, ",\"expected_head\":\"{d}\"", .{value}) else try a.dupe(u8, "");
    defer a.free(expected);
    const status = try app.database.status();
    const body = try std.fmt.allocPrint(a, "{{\"protocol\":\"rural.prototype/2\",\"store_id\":\"{s}\",\"session_id\":\"{s}\",\"receipt_epoch\":\"{d}\",\"request_id\":\"{s}\",\"branch_id\":\"{d}\"{s},\"operation\":\"{s}\",\"arguments\":{s}}}", .{
        std.fmt.bytesToHex(status.store_id, .lower), std.fmt.bytesToHex(app.session_id, .lower), status.receipt_epoch, std.fmt.bytesToHex([_]u8{id} ** 16, .lower), branch, expected, operation, args,
    });
    defer a.free(body);
    var arena = std.heap.ArenaAllocator.init(a);
    defer arena.deinit();
    const response = try App.dispatch(app, .{ .allocator = arena.allocator(), .io = app.database.io, .body = body, .deadline = Io.Clock.Timestamp.now(app.database.io, .awake).addDuration(.{ .clock = .awake, .raw = .fromSeconds(15) }), .route = if (head == null) .query else .command, .principal_id = "owner", .can_write = true });
    return std.json.parseFromSlice(std.json.Value, a, response.body, .{ .allocate = .alloc_always });
}

fn quoted(text: []const u8) std.json.Formatter([]const u8) {
    return std.json.fmt(text, .{ .escape_unicode = true });
}

test "application group diagnostics quote hostile response text" {
    try std.testing.expectFmt("\"line\\n\\u001b\\\"end\"", "{f}", .{quoted("line\n\x1b\"end")});
}

fn expectText(expected: []const u8, actual: []const u8) !void {
    if (!std.mem.eql(u8, expected, actual)) {
        std.debug.print("expected {f}, found {f}\n", .{ quoted(expected), quoted(actual) });
        return error.TestExpectedEqual;
    }
}

fn expectOk(reply: *const Reply) !void {
    if (!reply.value.object.get("ok").?.bool) {
        std.debug.print("unexpected application error: {f}\n", .{quoted(reply.value.object.get("error").?.object.get("code").?.string)});
    }
    try std.testing.expect(reply.value.object.get("ok").?.bool);
}
fn expectFailure(reply: *const Reply, code: []const u8, proven: bool) !void {
    try std.testing.expect(!reply.value.object.get("ok").?.bool);
    const issue = reply.value.object.get("error").?.object;
    try expectText(code, issue.get("code").?.string);
    try std.testing.expectEqual(proven, issue.get("rejection_proven").?.bool);
}
fn position(reply: *const Reply) !u64 {
    return std.fmt.parseInt(u64, reply.value.object.get("receipt").?.object.get("durable_position").?.string, 10);
}
fn createArgs(id: []const u8, title: []const u8) ![]u8 {
    return std.fmt.allocPrint(a, "{{\"collection\":\"notes\",\"id\":\"{s}\",\"body\":{{\"title\":\"{s}\"}}}}", .{ id, title });
}
fn setup(app: *App) !void {
    var initial = try request(app, 1, 1, 0, "define_schema", schema);
    defer initial.deinit();
    try expectOk(&initial);
}

const Work = struct {
    app: *App,
    id: u8,
    branch: u64 = 1,
    head: u64,
    operation: []const u8 = "create",
    args: []const u8,
    reply: ?Reply = null,
    failure: ?anyerror = null,
    done: std.atomic.Value(bool) = .init(false),
    fn run(self: *Work) void {
        defer self.done.store(true, .release);
        self.reply = request(self.app, self.id, self.branch, self.head, self.operation, self.args) catch |err| {
            self.failure = err;
            return;
        };
    }
    fn check(self: *Work) !*Reply {
        if (self.failure) |err| return err;
        return &self.reply.?;
    }
    fn deinit(self: *Work) void {
        if (self.reply) |*reply| reply.deinit();
    }
};

// The real journal file is synced before the barrier stops publication. Each
// wait is bounded, so a failed test cannot strand its writer indefinitely.
const Sync = struct {
    var active: ?*Sync = null;
    target: Io.File.Handle,
    calls: std.atomic.Value(u32) = .init(0),
    release_first: std.atomic.Value(bool) = .init(false),
    release_second: std.atomic.Value(bool) = .init(false),
    hold_second: bool = false,
    fail_second: bool = false,

    fn callback(userdata: ?*anyopaque, file: Io.File) Io.File.SyncError!void {
        try std.testing.io.vtable.fileSync(userdata, file);
        const self = active orelse return;
        if (file.handle != self.target) return;
        const call = self.calls.fetchAdd(1, .acq_rel) + 1;
        if (call == 1) waitFlag(&self.release_first) catch return error.InputOutput;
        if (call == 2) {
            if (self.hold_second) waitFlag(&self.release_second) catch return error.InputOutput;
            if (self.fail_second) return error.InputOutput;
        }
    }
};
fn waitFlag(flag: *std.atomic.Value(bool)) !void {
    for (0..5000) |_| {
        if (flag.load(.acquire)) return;
        try Io.sleep(std.testing.io, .fromMilliseconds(1), .awake);
    }
    return error.TestBarrierTimeout;
}
fn waitCalls(sync: *Sync, count: u32) !void {
    for (0..5000) |_| {
        if (sync.calls.load(.acquire) >= count) return;
        try Io.sleep(std.testing.io, .fromMilliseconds(1), .awake);
    }
    return error.TestBarrierTimeout;
}
fn waitPending(app: *App, count: usize) !void {
    for (0..5000) |_| {
        if (app.commit_queue.status(app.database.io).pending_jobs == count) return;
        try Io.sleep(std.testing.io, .fromMilliseconds(1), .awake);
    }
    return error.TestQueueTimeout;
}
// Sample only while a real sync is held, or after every handler has joined.
// Unlock iff this call acquired the gate; a miss must not unlock the owner.
fn expectGateFree(app: *App) !void {
    const released = app.gate.tryLock();
    if (released) app.gate.unlock(app.database.io);
    try std.testing.expect(released);
}
// Counters are gate-owned. Hold the gate for the zero-before-publication read.
fn expectUnpublished(app: *App) !void {
    try std.testing.expect(app.gate.tryLock());
    defer app.gate.unlock(app.database.io);
    try std.testing.expectEqual(@as(u64, 0), app.document_groups.groups);
}
fn hookedIo(vtable: *Io.VTable) Io {
    vtable.* = std.testing.io.vtable.*;
    vtable.fileSync = Sync.callback;
    return .{ .userdata = std.testing.io.userdata, .vtable = vtable };
}

test "application stages queued predecessors in one sync while reads see old published roots" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var vtable: Io.VTable = undefined;
    const io = hookedIo(&vtable);
    var db = try Database.open(a, io, tmp.dir, "store", options);
    defer db.close();
    try rural.service_profile.bootstrap(&db);
    var app: App = .{ .database = &db, .session_id = .{1} ** 16 };
    try setup(&app);
    var sync: Sync = .{ .target = db.backend.wal.journal.file.handle, .hold_second = true };
    Sync.active = &sync;
    defer Sync.active = null;
    const one = try createArgs("a", "first");
    defer a.free(one);
    const two = try createArgs("b", "second");
    defer a.free(two);
    const three = try createArgs("c", "third");
    defer a.free(three);
    var first: Work = .{ .app = &app, .id = 10, .head = 3, .args = one };
    var second: Work = .{ .app = &app, .id = 11, .head = 4, .args = two };
    var third: Work = .{ .app = &app, .id = 12, .head = 5, .args = three };
    defer {
        first.deinit();
        second.deinit();
        third.deinit();
    }
    const t1 = try std.Thread.spawn(.{}, Work.run, .{&first});
    var j1 = false;
    defer if (!j1) {
        sync.release_first.store(true, .release);
        sync.release_second.store(true, .release);
        t1.join();
    };
    try waitCalls(&sync, 1);
    try std.testing.expectEqual(@as(u32, 1), sync.calls.load(.acquire));
    try expectGateFree(&app);
    try std.testing.expect(!first.done.load(.acquire));
    try std.testing.expectEqual(@as(u64, 3), (try db.status()).sequence);
    var old_a = try request(&app, 199, 1, null, "get", "{\"collection\":\"notes\",\"id\":\"a\"}");
    defer old_a.deinit();
    try expectOk(&old_a);
    try std.testing.expect(old_a.value.object.get("result").? == .null);
    const t2 = try std.Thread.spawn(.{}, Work.run, .{&second});
    var j2 = false;
    defer if (!j2) {
        sync.release_first.store(true, .release);
        sync.release_second.store(true, .release);
        t2.join();
    };
    try waitPending(&app, 1);
    const t3 = try std.Thread.spawn(.{}, Work.run, .{&third});
    var j3 = false;
    defer if (!j3) {
        sync.release_first.store(true, .release);
        sync.release_second.store(true, .release);
        t3.join();
    };
    try waitPending(&app, 2);
    sync.release_first.store(true, .release);
    try waitCalls(&sync, 2);
    try std.testing.expectEqual(@as(u32, 2), sync.calls.load(.acquire));
    try expectUnpublished(&app);
    try std.testing.expect(!second.done.load(.acquire));
    try std.testing.expect(!third.done.load(.acquire));
    var old_b = try request(&app, 200, 1, null, "get", "{\"collection\":\"notes\",\"id\":\"b\"}");
    defer old_b.deinit();
    try expectOk(&old_b);
    try std.testing.expect(old_b.value.object.get("result").? == .null);
    var catalog = try request(&app, 201, 2, null, "intake_catalog", "{}");
    defer catalog.deinit();
    try expectOk(&catalog);
    try std.testing.expectEqual(@as(u64, 4), (try db.status()).sequence);
    sync.release_second.store(true, .release);
    t1.join();
    j1 = true;
    t2.join();
    j2 = true;
    t3.join();
    j3 = true;
    try expectOk(try first.check());
    try expectOk(try second.check());
    try expectOk(try third.check());
    try std.testing.expectEqual(@as(u32, 2), sync.calls.load(.acquire));
    try std.testing.expectEqual(@as(u64, 1), app.document_groups.groups);
    try std.testing.expectEqual(@as(u64, 2), app.document_groups.frames);
    try std.testing.expectEqual(@as(u64, 1), app.document_groups.syncs);
    const second_position = try position(try second.check());
    Sync.active = null;
    db.close();
    db = try Database.open(a, io, tmp.dir, "store", options);
    var retry = try request(&app, 11, 1, 4, "create", two);
    defer retry.deinit();
    try expectOk(&retry);
    try std.testing.expect(retry.value.object.get("result").?.object.get("replayed").?.bool);
    try std.testing.expectEqual(second_position, try position(&retry));
    var final = try request(&app, 202, 1, null, "get", "{\"collection\":\"notes\",\"id\":\"c\"}");
    defer final.deinit();
    try expectOk(&final);
    try expectText("third", final.value.object.get("result").?.object.get("body").?.object.get("title").?.string);
}

test "application group replays same logical id and rejects conflict or stale head with correct proof" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var vtable: Io.VTable = undefined;
    const io = hookedIo(&vtable);
    var db = try Database.open(a, io, tmp.dir, "store", options);
    defer db.close();
    try rural.service_profile.bootstrap(&db);
    var app: App = .{ .database = &db, .session_id = .{1} ** 16 };
    try setup(&app);
    var sync: Sync = .{ .target = db.backend.wal.journal.file.handle };
    Sync.active = &sync;
    defer Sync.active = null;
    const anchor = try createArgs("anchor", "anchor");
    defer a.free(anchor);
    const original = try createArgs("b", "same");
    defer a.free(original);
    const conflict = try createArgs("c", "other");
    defer a.free(conflict);
    const stale = try createArgs("d", "late");
    defer a.free(stale);
    var work = [_]Work{
        .{ .app = &app, .id = 10, .head = 3, .args = anchor },
        .{ .app = &app, .id = 20, .head = 4, .args = original },
        .{ .app = &app, .id = 20, .head = 4, .args = original },
        .{ .app = &app, .id = 20, .head = 4, .args = conflict },
        .{ .app = &app, .id = 21, .head = 4, .args = stale },
    };
    defer for (&work) |*item| item.deinit();
    var threads: [5]std.Thread = undefined;
    var spawned: usize = 0;
    defer {
        sync.release_first.store(true, .release);
        for (threads[0..spawned]) |thread| thread.join();
    }
    threads[0] = try std.Thread.spawn(.{}, Work.run, .{&work[0]});
    spawned = 1;
    try waitCalls(&sync, 1);
    for (1..work.len) |index| {
        threads[index] = try std.Thread.spawn(.{}, Work.run, .{&work[index]});
        spawned = index + 1;
        try waitPending(&app, index);
    }
    sync.release_first.store(true, .release);
    for (threads[0..spawned]) |thread| thread.join();
    spawned = 0;
    try expectOk(try work[0].check());
    try expectOk(try work[1].check());
    try expectOk(try work[2].check());
    try std.testing.expect(!(try work[1].check()).value.object.get("result").?.object.get("replayed").?.bool);
    try std.testing.expect((try work[2].check()).value.object.get("result").?.object.get("replayed").?.bool);
    try std.testing.expectEqual(try position(try work[1].check()), try position(try work[2].check()));
    try expectFailure(try work[3].check(), "idempotency_conflict", false);
    try expectFailure(try work[4].check(), "conflict", true);
    try std.testing.expectEqual(@as(u64, 1), app.document_groups.frames);
    try std.testing.expectEqual(@as(u64, 1), app.document_groups.syncs);
}

const FailGroupScratch = struct {
    backing: std.mem.Allocator,
    armed: std.atomic.Value(bool) = .init(false),
    failures: std.atomic.Value(u32) = .init(0),

    fn allocator(self: *FailGroupScratch) std.mem.Allocator {
        return .{ .ptr = self, .vtable = &.{ .alloc = alloc, .resize = resize, .remap = remap, .free = free } };
    }
    fn selfOf(raw: *anyopaque) *FailGroupScratch {
        return @ptrCast(@alignCast(raw));
    }
    fn alloc(raw: *anyopaque, len: usize, alignment: std.mem.Alignment, ret_addr: usize) ?[*]u8 {
        const self = selfOf(raw);
        if (len == rural.database.commit_group.max_scratch_bytes and self.armed.swap(false, .acq_rel)) {
            _ = self.failures.fetchAdd(1, .acq_rel);
            return null;
        }
        return self.backing.rawAlloc(len, alignment, ret_addr);
    }
    fn resize(raw: *anyopaque, memory: []u8, alignment: std.mem.Alignment, new_len: usize, ret_addr: usize) bool {
        return selfOf(raw).backing.rawResize(memory, alignment, new_len, ret_addr);
    }
    fn remap(raw: *anyopaque, memory: []u8, alignment: std.mem.Alignment, new_len: usize, ret_addr: usize) ?[*]u8 {
        return selfOf(raw).backing.rawRemap(memory, alignment, new_len, ret_addr);
    }
    fn free(raw: *anyopaque, memory: []u8, alignment: std.mem.Alignment, ret_addr: usize) void {
        selfOf(raw).backing.rawFree(memory, alignment, ret_addr);
    }
};

test "proven preappend group scratch OOM falls back to serial valid writes" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var vtable: Io.VTable = undefined;
    const io = hookedIo(&vtable);
    var db = try Database.open(a, io, tmp.dir, "store", options);
    defer db.close();
    try rural.service_profile.bootstrap(&db);
    var app: App = .{ .database = &db, .session_id = .{1} ** 16 };
    try setup(&app);
    var sync: Sync = .{ .target = db.backend.wal.journal.file.handle };
    Sync.active = &sync;
    defer Sync.active = null;
    const one = try createArgs("a", "first");
    defer a.free(one);
    const two = try createArgs("b", "second");
    defer a.free(two);
    const three = try createArgs("c", "third");
    defer a.free(three);
    var work = [_]Work{
        .{ .app = &app, .id = 10, .head = 3, .args = one },
        .{ .app = &app, .id = 11, .head = 4, .args = two },
        .{ .app = &app, .id = 12, .head = 5, .args = three },
    };
    defer for (&work) |*item| item.deinit();
    var threads: [3]std.Thread = undefined;
    var spawned: usize = 0;
    defer {
        sync.release_first.store(true, .release);
        for (threads[0..spawned]) |thread| thread.join();
    }
    threads[0] = try std.Thread.spawn(.{}, Work.run, .{&work[0]});
    spawned = 1;
    try waitCalls(&sync, 1);
    for (1..work.len) |index| {
        threads[index] = try std.Thread.spawn(.{}, Work.run, .{&work[index]});
        spawned = index + 1;
        try waitPending(&app, index);
    }
    var failing: FailGroupScratch = .{ .backing = a };
    db.allocator = failing.allocator();
    defer db.allocator = a;
    failing.armed.store(true, .release);
    sync.release_first.store(true, .release);
    for (threads[0..spawned]) |thread| thread.join();
    spawned = 0;
    try std.testing.expectEqual(@as(u32, 1), failing.failures.load(.acquire));
    for (&work) |*item| try expectOk(try item.check());
    try std.testing.expectEqual(@as(u64, 0), app.document_groups.groups);
    try std.testing.expectEqual(@as(u64, 0), app.document_groups.members);
    try std.testing.expectEqual(@as(u64, 0), app.document_groups.frames);
    try std.testing.expectEqual(@as(u64, 0), app.document_groups.syncs);
    try std.testing.expectEqual(@as(u32, 3), sync.calls.load(.acquire));
    try std.testing.expectEqual(@as(u64, 6), (try db.status()).sequence);
    try expectGateFree(&app);
}

// Forwards to the journal's original allocator. One armed alloc returns null.
// The fault probe only samples the admission gate; it does not reenter Database.
const FailPostHookJournal = struct {
    backing: std.mem.Allocator,
    app: *App,
    armed: std.atomic.Value(bool) = .init(false),
    failures: std.atomic.Value(u32) = .init(0),
    gate_available: std.atomic.Value(bool) = .init(false),

    fn allocator(self: *FailPostHookJournal) std.mem.Allocator {
        return .{ .ptr = self, .vtable = &.{ .alloc = alloc, .resize = resize, .remap = remap, .free = free } };
    }
    fn selfOf(raw: *anyopaque) *FailPostHookJournal {
        return @ptrCast(@alignCast(raw));
    }
    fn alloc(raw: *anyopaque, len: usize, alignment: std.mem.Alignment, ret_addr: usize) ?[*]u8 {
        const self = selfOf(raw);
        if (self.armed.swap(false, .acq_rel)) {
            _ = self.failures.fetchAdd(1, .acq_rel);
            const available = self.app.gate.tryLock();
            if (available) self.app.gate.unlock(self.app.database.io);
            self.gate_available.store(available, .release);
            return null;
        }
        return self.backing.rawAlloc(len, alignment, ret_addr);
    }
    fn resize(raw: *anyopaque, memory: []u8, alignment: std.mem.Alignment, new_len: usize, ret_addr: usize) bool {
        return selfOf(raw).backing.rawResize(memory, alignment, new_len, ret_addr);
    }
    fn remap(raw: *anyopaque, memory: []u8, alignment: std.mem.Alignment, new_len: usize, ret_addr: usize) ?[*]u8 {
        return selfOf(raw).backing.rawRemap(memory, alignment, new_len, ret_addr);
    }
    fn free(raw: *anyopaque, memory: []u8, alignment: std.mem.Alignment, ret_addr: usize) void {
        selfOf(raw).backing.rawFree(memory, alignment, ret_addr);
    }
};

test "post-hook journal OOM before group write falls back to serial commits" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var vtable: Io.VTable = undefined;
    const io = hookedIo(&vtable);
    var db = try Database.open(a, io, tmp.dir, "store", options);
    defer db.close();
    try rural.service_profile.bootstrap(&db);
    var app: App = .{ .database = &db, .session_id = .{1} ** 16 };
    try setup(&app);
    var sync: Sync = .{ .target = db.backend.wal.journal.file.handle };
    Sync.active = &sync;
    defer Sync.active = null;
    const one = try createArgs("a", "first");
    defer a.free(one);
    const two = try createArgs("b", "second");
    defer a.free(two);
    const three = try createArgs("c", "third");
    defer a.free(three);
    var work = [_]Work{
        .{ .app = &app, .id = 10, .head = 3, .args = one },
        .{ .app = &app, .id = 11, .head = 4, .args = two },
        .{ .app = &app, .id = 12, .head = 5, .args = three },
    };
    defer for (&work) |*item| item.deinit();
    const original_journal = db.backend.wal.journal.allocator;
    var failing: FailPostHookJournal = .{ .backing = original_journal, .app = &app };
    db.backend.wal.journal.allocator = failing.allocator();
    var threads: [3]std.Thread = undefined;
    var spawned: usize = 0;
    defer {
        sync.release_first.store(true, .release);
        for (threads[0..spawned]) |thread| thread.join();
        db.backend.wal.journal.allocator = original_journal;
    }
    threads[0] = try std.Thread.spawn(.{}, Work.run, .{&work[0]});
    spawned = 1;
    try waitCalls(&sync, 1);
    for (1..work.len) |index| {
        threads[index] = try std.Thread.spawn(.{}, Work.run, .{&work[index]});
        spawned = index + 1;
        try waitPending(&app, index);
    }
    try std.testing.expect(db.backend.wal.journal.allocator.ptr != db.allocator.ptr);
    try std.testing.expect(db.allocator.ptr == a.ptr and db.allocator.vtable == a.vtable);
    failing.armed.store(true, .release);
    sync.release_first.store(true, .release);
    for (threads[0..spawned]) |thread| thread.join();
    spawned = 0;
    db.backend.wal.journal.allocator = original_journal;
    try std.testing.expectEqual(@as(u32, 1), failing.failures.load(.acquire));
    try std.testing.expect(failing.gate_available.load(.acquire));
    for (&work) |*item| {
        try expectOk(try item.check());
        try std.testing.expect(!(try item.check()).value.object.get("result").?.object.get("replayed").?.bool);
    }
    try std.testing.expectEqual(@as(u64, 4), try position(try work[0].check()));
    try std.testing.expectEqual(@as(u64, 5), try position(try work[1].check()));
    try std.testing.expectEqual(@as(u64, 6), try position(try work[2].check()));
    try std.testing.expectEqual(@as(u64, 0), app.document_groups.groups);
    try std.testing.expectEqual(@as(u64, 0), app.document_groups.members);
    try std.testing.expectEqual(@as(u64, 0), app.document_groups.frames);
    try std.testing.expectEqual(@as(u64, 0), app.document_groups.syncs);
    try std.testing.expectEqual(@as(u32, 3), sync.calls.load(.acquire));
    try std.testing.expectEqual(@as(u64, 6), (try db.status()).sequence);
    try std.testing.expect(!(try db.status()).recovery_required);
    try expectGateFree(&app);
    const replay_position = try position(try work[1].check());
    Sync.active = null;
    db.close();
    db = try Database.open(a, io, tmp.dir, "store", options);
    var retry = try request(&app, 11, 1, 4, "create", two);
    defer retry.deinit();
    try expectOk(&retry);
    try std.testing.expect(retry.value.object.get("result").?.object.get("replayed").?.bool);
    try std.testing.expectEqual(replay_position, try position(&retry));
    var found_a = try request(&app, 201, 1, null, "get", "{\"collection\":\"notes\",\"id\":\"a\"}");
    defer found_a.deinit();
    try expectOk(&found_a);
    try expectText("first", found_a.value.object.get("result").?.object.get("body").?.object.get("title").?.string);
    var found_b = try request(&app, 202, 1, null, "get", "{\"collection\":\"notes\",\"id\":\"b\"}");
    defer found_b.deinit();
    try expectOk(&found_b);
    try expectText("second", found_b.value.object.get("result").?.object.get("body").?.object.get("title").?.string);
    var found_c = try request(&app, 203, 1, null, "get", "{\"collection\":\"notes\",\"id\":\"c\"}");
    defer found_c.deinit();
    try expectOk(&found_c);
    try expectText("third", found_c.value.object.get("result").?.object.get("body").?.object.get("title").?.string);
}

test "schema and fork barriers keep FIFO position before dependent document" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var vtable: Io.VTable = undefined;
    const io = hookedIo(&vtable);
    var db = try Database.open(a, io, tmp.dir, "store", options);
    defer db.close();
    try rural.service_profile.bootstrap(&db);
    var app: App = .{ .database = &db, .session_id = .{1} ** 16 };
    try setup(&app);
    var sync: Sync = .{ .target = db.backend.wal.journal.file.handle };
    Sync.active = &sync;
    defer Sync.active = null;
    const anchor = try createArgs("a", "anchor");
    defer a.free(anchor);
    const next_schema = "{\"collection\":\"extras\",\"schema\":{\"format\":\"3\",\"id\":\"extra\",\"version\":\"1\",\"fields\":[{\"name\":\"title\",\"primitive\":\"string\",\"required\":true}]}}";
    const extra = "{\"collection\":\"extras\",\"id\":\"e\",\"body\":{\"title\":\"child\"}}";
    var work = [_]Work{
        .{ .app = &app, .id = 10, .head = 3, .args = anchor },
        .{ .app = &app, .id = 11, .head = 4, .operation = "define_schema", .args = next_schema },
        .{ .app = &app, .id = 12, .head = 5, .operation = "fork", .args = "{\"target_branch_id\":\"3\"}" },
        .{ .app = &app, .id = 13, .branch = 3, .head = 6, .args = extra },
    };
    defer for (&work) |*item| item.deinit();
    var threads: [4]std.Thread = undefined;
    var spawned: usize = 0;
    defer {
        sync.release_first.store(true, .release);
        for (threads[0..spawned]) |thread| thread.join();
    }
    threads[0] = try std.Thread.spawn(.{}, Work.run, .{&work[0]});
    spawned = 1;
    try waitCalls(&sync, 1);
    for (1..work.len) |index| {
        threads[index] = try std.Thread.spawn(.{}, Work.run, .{&work[index]});
        spawned = index + 1;
        try waitPending(&app, index);
    }
    try std.testing.expectEqual(@as(u32, 1), sync.calls.load(.acquire));
    try std.testing.expectEqual(@as(u64, 3), (try db.status()).sequence);
    for (work[1..]) |*item| try std.testing.expect(!item.done.load(.acquire));
    var missing_schema = try request(&app, 199, 1, null, "get_schema", "{\"collection\":\"extras\"}");
    defer missing_schema.deinit();
    try expectFailure(&missing_schema, "not_found", false);
    sync.release_first.store(true, .release);
    for (threads[0..spawned]) |thread| thread.join();
    spawned = 0;
    for (&work) |*item| try expectOk(try item.check());
    try std.testing.expectEqual(@as(u64, 4), try position(try work[0].check()));
    try std.testing.expectEqual(@as(u64, 5), try position(try work[1].check()));
    try std.testing.expectEqual(@as(u64, 6), try position(try work[2].check()));
    try std.testing.expectEqual(@as(u64, 7), try position(try work[3].check()));
    try std.testing.expectEqual(@as(u64, 0), app.document_groups.groups);
    var child = try request(&app, 200, 3, null, "get", "{\"collection\":\"extras\",\"id\":\"e\"}");
    defer child.deinit();
    try expectOk(&child);
    try expectText("child", child.value.object.get("result").?.object.get("body").?.object.get("title").?.string);
}

test "group sync unknown does not publish early and retained frames replay after reopen" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var vtable: Io.VTable = undefined;
    const io = hookedIo(&vtable);
    var db = try Database.open(a, io, tmp.dir, "store", options);
    defer db.close();
    try rural.service_profile.bootstrap(&db);
    var app: App = .{ .database = &db, .session_id = .{1} ** 16 };
    try setup(&app);
    var sync: Sync = .{ .target = db.backend.wal.journal.file.handle, .hold_second = true, .fail_second = true };
    Sync.active = &sync;
    defer Sync.active = null;
    const one = try createArgs("a", "first");
    defer a.free(one);
    const two = try createArgs("b", "second");
    defer a.free(two);
    const three = try createArgs("c", "third");
    defer a.free(three);
    var work = [_]Work{
        .{ .app = &app, .id = 10, .head = 3, .args = one },
        .{ .app = &app, .id = 11, .head = 4, .args = two },
        .{ .app = &app, .id = 12, .head = 5, .args = three },
    };
    defer for (&work) |*item| item.deinit();
    var threads: [3]std.Thread = undefined;
    var spawned: usize = 0;
    defer {
        sync.release_first.store(true, .release);
        sync.release_second.store(true, .release);
        for (threads[0..spawned]) |thread| thread.join();
    }
    threads[0] = try std.Thread.spawn(.{}, Work.run, .{&work[0]});
    spawned = 1;
    try waitCalls(&sync, 1);
    for (1..work.len) |index| {
        threads[index] = try std.Thread.spawn(.{}, Work.run, .{&work[index]});
        spawned = index + 1;
        try waitPending(&app, index);
    }
    sync.release_first.store(true, .release);
    try waitCalls(&sync, 2);
    try std.testing.expectEqual(@as(u32, 2), sync.calls.load(.acquire));
    try expectUnpublished(&app);
    try std.testing.expect(!work[1].done.load(.acquire));
    try std.testing.expect(!work[2].done.load(.acquire));
    try std.testing.expectEqual(@as(u64, 4), (try db.status()).sequence);
    try std.testing.expect(!(try db.status()).recovery_required);
    sync.release_second.store(true, .release);
    for (threads[0..spawned]) |thread| thread.join();
    spawned = 0;
    try expectOk(try work[0].check());
    try expectFailure(try work[1].check(), "outcome_unknown", false);
    try expectFailure(try work[2].check(), "outcome_unknown", false);
    try std.testing.expectEqual(@as(u32, 2), sync.calls.load(.acquire));
    try std.testing.expectEqual(@as(u64, 4), (try db.status()).sequence);
    try std.testing.expect((try db.status()).recovery_required);
    Sync.active = null;
    db.close();
    db = try Database.open(a, io, tmp.dir, "store", options);
    var retry = try request(&app, 11, 1, 4, "create", two);
    defer retry.deinit();
    try expectOk(&retry);
    try std.testing.expect(retry.value.object.get("result").?.object.get("replayed").?.bool);
    var retry_third = try request(&app, 12, 1, 5, "create", three);
    defer retry_third.deinit();
    try expectOk(&retry_third);
    try std.testing.expect(retry_third.value.object.get("result").?.object.get("replayed").?.bool);
    try std.testing.expectEqual(@as(u64, 6), (try db.status()).sequence);
}

test "fork preserves warm intake accounting but document group invalidates its main root" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var vtable: Io.VTable = undefined;
    const io = hookedIo(&vtable);
    var db = try Database.open(a, io, tmp.dir, "store", options);
    defer db.close();
    try rural.service_profile.bootstrap(&db);
    var app: App = .{ .database = &db, .session_id = .{1} ** 16 };
    var source = try request(&app, 7, 2, 2, "register_source", "{\"source_id\":\"one\",\"island_id\":\"island\"}");
    defer source.deinit();
    try expectOk(&source);
    var metric = try request(&app, 2, 2, 3, "define_metric", "{\"id\":\"count\",\"version\":\"1\",\"source_metric\":\"hits\",\"aggregation\":\"count\"}");
    defer metric.deinit();
    try expectOk(&metric);
    try setup(&app);
    const events = "{\"source_id\":\"one\",\"events\":[{\"event_id\":\"e1\",\"metric_id\":\"count\",\"metric_version\":\"1\",\"units\":\"1\",\"event_time_ms\":\"10\",\"kind\":\"raw\"}]}";
    var initial = try request(&app, 3, 1, 5, "ingest_events", events);
    defer initial.deinit();
    try expectOk(&initial);
    try std.testing.expectEqual(@as(u64, 1), app.intake_history_audits);
    var fork = try request(&app, 4, 1, 6, "fork", "{\"target_branch_id\":\"3\"}");
    defer fork.deinit();
    try expectOk(&fork);
    var duplicate = try request(&app, 5, 1, 6, "ingest_events", events);
    defer duplicate.deinit();
    try expectOk(&duplicate);
    try expectText("0", duplicate.value.object.get("result").?.object.get("accepted").?.string);
    try std.testing.expectEqual(@as(u64, 1), app.intake_history_audits);
    var sync: Sync = .{ .target = db.backend.wal.journal.file.handle };
    Sync.active = &sync;
    defer Sync.active = null;
    const one = try createArgs("a", "first");
    defer a.free(one);
    const two = try createArgs("b", "second");
    defer a.free(two);
    const three = try createArgs("c", "third");
    defer a.free(three);
    var work = [_]Work{
        .{ .app = &app, .id = 10, .head = 8, .args = one },
        .{ .app = &app, .id = 11, .head = 9, .args = two },
        .{ .app = &app, .id = 12, .head = 10, .args = three },
    };
    defer for (&work) |*item| item.deinit();
    var threads: [3]std.Thread = undefined;
    var spawned: usize = 0;
    defer {
        sync.release_first.store(true, .release);
        for (threads[0..spawned]) |thread| thread.join();
    }
    threads[0] = try std.Thread.spawn(.{}, Work.run, .{&work[0]});
    spawned = 1;
    try waitCalls(&sync, 1);
    for (1..work.len) |index| {
        threads[index] = try std.Thread.spawn(.{}, Work.run, .{&work[index]});
        spawned = index + 1;
        try waitPending(&app, index);
    }
    sync.release_first.store(true, .release);
    for (threads[0..spawned]) |thread| thread.join();
    spawned = 0;
    for (&work) |*item| try expectOk(try item.check());
    try std.testing.expectEqual(@as(u64, 1), app.document_groups.groups);
    try std.testing.expect(app.intake_accounting == null);
    var after_group = try request(&app, 6, 1, 11, "ingest_events", events);
    defer after_group.deinit();
    try expectOk(&after_group);
    try expectText("0", after_group.value.object.get("result").?.object.get("accepted").?.string);
    try expectText("1", after_group.value.object.get("result").?.object.get("duplicates").?.string);
    try std.testing.expectEqual(@as(u64, 2), app.intake_history_audits);
}

test "serial define_schema barrier releases the admission gate during sync and stays ahead of its document" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var vtable: Io.VTable = undefined;
    const io = hookedIo(&vtable);
    var db = try Database.open(a, io, tmp.dir, "store", options);
    defer db.close();
    try rural.service_profile.bootstrap(&db);
    var app: App = .{ .database = &db, .session_id = .{1} ** 16 };
    try setup(&app);
    var sync: Sync = .{ .target = db.backend.wal.journal.file.handle };
    Sync.active = &sync;
    defer Sync.active = null;
    const next_schema = "{\"collection\":\"extras\",\"schema\":{\"format\":\"3\",\"id\":\"extra\",\"version\":\"1\",\"fields\":[{\"name\":\"title\",\"primitive\":\"string\",\"required\":true}]}}";
    const extra = "{\"collection\":\"extras\",\"id\":\"e\",\"body\":{\"title\":\"child\"}}";
    var schema_work: Work = .{ .app = &app, .id = 10, .head = 3, .operation = "define_schema", .args = next_schema };
    var child: Work = .{ .app = &app, .id = 11, .head = 4, .args = extra };
    defer schema_work.deinit();
    defer child.deinit();
    const schema_thread = try std.Thread.spawn(.{}, Work.run, .{&schema_work});
    var joined_schema = false;
    defer if (!joined_schema) {
        sync.release_first.store(true, .release);
        schema_thread.join();
    };
    try waitCalls(&sync, 1);
    try std.testing.expectEqual(@as(u32, 1), sync.calls.load(.acquire));
    try expectGateFree(&app);
    try std.testing.expect(!schema_work.done.load(.acquire));
    try std.testing.expectEqual(@as(u64, 3), (try db.status()).sequence);
    var missing = try request(&app, 200, 1, null, "get_schema", "{\"collection\":\"extras\"}");
    defer missing.deinit();
    try expectFailure(&missing, "not_found", false);
    const child_thread = try std.Thread.spawn(.{}, Work.run, .{&child});
    var joined_child = false;
    defer if (!joined_child) {
        sync.release_first.store(true, .release);
        child_thread.join();
    };
    try waitPending(&app, 1);
    try std.testing.expect(!child.done.load(.acquire));
    sync.release_first.store(true, .release);
    schema_thread.join();
    joined_schema = true;
    child_thread.join();
    joined_child = true;
    try expectOk(try schema_work.check());
    try expectOk(try child.check());
    try std.testing.expectEqual(@as(u64, 4), try position(try schema_work.check()));
    try std.testing.expectEqual(@as(u64, 5), try position(try child.check()));
    try std.testing.expectEqual(@as(u64, 0), app.document_groups.groups);
    try std.testing.expectEqual(@as(u64, 0), app.document_groups.frames);
    try std.testing.expectEqual(@as(u64, 0), app.document_groups.syncs);
    try std.testing.expectEqual(@as(u32, 2), sync.calls.load(.acquire));
    var found = try request(&app, 201, 1, null, "get", "{\"collection\":\"extras\",\"id\":\"e\"}");
    defer found.deinit();
    try expectOk(&found);
    try expectText("child", found.value.object.get("result").?.object.get("body").?.object.get("title").?.string);
}
