const std = @import("std");
const entry = @import("entry.zig");
const connection = @import("../client/connection.zig");
const t = std.testing;

fn expectWired(verb: entry.ShortVerb, route: connection.Route) !void {
    const raw =
        \\{"protocol":"rural.prototype/2","receipt_epoch":"7","request_id":"0123456789abcdef0123456789abcdef","branch_id":"3","expected_head":"12","arguments":{"collection":"notes","id":"a","body":{"title":"saved"}}}
    ;
    const prepared = try entry.prepareShortRequest(t.allocator, verb, raw);
    defer t.allocator.free(prepared);
    var parsed = try std.json.parseFromSlice(std.json.Value, t.allocator, prepared, .{});
    defer parsed.deinit();
    const object = parsed.value.object;
    try t.expectEqual(route, verb.route());
    try t.expectEqualStrings(@tagName(verb), object.get("operation").?.string);
    try t.expectEqualStrings("rural.prototype/2", object.get("protocol").?.string);
    try t.expectEqualStrings("7", object.get("receipt_epoch").?.string);
    try t.expectEqualStrings("0123456789abcdef0123456789abcdef", object.get("request_id").?.string);
    try t.expectEqualStrings("3", object.get("branch_id").?.string);
    try t.expectEqualStrings("12", object.get("expected_head").?.string);
    try t.expectEqualStrings("saved", object.get("arguments").?.object.get("body").?.object.get("title").?.string);
}

test "CLI short create uses the existing command and preserves intent" {
    try expectWired(.create, .command);
}
test "CLI short get uses the existing query" {
    try expectWired(.get, .query);
}
test "CLI short query uses the existing query operation" {
    try expectWired(.query, .query);
}
test "CLI short delete uses the existing command" {
    try expectWired(.delete, .command);
}
test "CLI short batch uses the existing command" {
    try expectWired(.batch, .command);
}
test "CLI short fork uses the existing command" {
    try expectWired(.fork, .command);
}
test "CLI short patch refuses the removed service operation with a reason" {
    try t.expectError(error.FeatureUnavailable, entry.prepareShortRequest(t.allocator, .patch, "{}"));
    const reason = entry.ShortVerb.patch.refusalReason().?;
    try t.expect(std.mem.indexOf(u8, reason, "service refuses the removed patch operation") != null);
    try t.expect(std.mem.indexOf(u8, reason, "merge_patch") != null);
}
test "CLI short verbs refuse protocol downgrade and conflicting operations" {
    try t.expectError(error.InvalidProtocol, entry.prepareShortRequest(t.allocator, .create,
        \\{"protocol":"rural.prototype/1"}
    ));
    try t.expectError(error.InvalidOperation, entry.prepareShortRequest(t.allocator, .create,
        \\{"protocol":"rural.prototype/2","operation":"delete"}
    ));
    try t.expectError(error.InvalidRequest, entry.prepareShortRequest(t.allocator, .get, "[]"));
    try t.expectError(error.InvalidRequest, entry.prepareShortRequest(t.allocator, .get, "{}"));
    const explicit = try entry.prepareShortRequest(t.allocator, .get,
        \\{"protocol":"rural.prototype/2","operation":"get"}
    );
    defer t.allocator.free(explicit);
}
test "CLI backup requires explicit nonzero epoch and protocol 2" {
    const identity = "0123456789abcdef0123456789abcdef";
    try t.expectError(error.InvalidReceiptEpoch, entry.prepareBackupRequest(t.allocator, identity, 0));
    try t.expectError(error.InvalidRequestId, entry.prepareBackupRequest(t.allocator, "bad", 1));
    const raw = try entry.prepareBackupRequest(t.allocator, identity, 19);
    defer t.allocator.free(raw);
    var parsed = try std.json.parseFromSlice(std.json.Value, t.allocator, raw, .{});
    defer parsed.deinit();
    const object = parsed.value.object;
    try t.expectEqualStrings("rural.prototype/2", object.get("protocol").?.string);
    try t.expectEqualStrings("19", object.get("receipt_epoch").?.string);
    try t.expectEqualStrings(identity, object.get("request_id").?.string);
    try t.expectEqualStrings("backup", object.get("operation").?.string);
    try t.expectEqualStrings("1", object.get("branch_id").?.string);
    try t.expect(!object.contains("expected_head"));
    try t.expectEqual(@as(usize, 0), object.get("arguments").?.object.count());
}

test "CLI serve accepts --port and loopback bind while refusing non-loopback and invalid ports" {
    const def = try entry.parseServeArgs(&.{ "rural", "serve", "/tmp/p", "store" });
    try t.expectEqualStrings("/tmp/p", def.parent);
    try t.expectEqualStrings("store", def.store);
    try t.expectEqual(@as(u16, 0), def.port);
    try t.expectEqualStrings("127.0.0.1", def.bind_host);

    const pos = try entry.parseServeArgs(&.{ "rural", "serve", "/tmp/p", "store", "8080" });
    try t.expectEqual(@as(u16, 8080), pos.port);

    const flag_space = try entry.parseServeArgs(&.{ "rural", "serve", "/tmp/p", "store", "--port", "9090" });
    try t.expectEqual(@as(u16, 9090), flag_space.port);

    const flag_eq = try entry.parseServeArgs(&.{ "rural", "serve", "--port=9091", "/tmp/p", "store" });
    try t.expectEqual(@as(u16, 9091), flag_eq.port);

    const loop_bind = try entry.parseServeArgs(&.{ "rural", "serve", "/tmp/p", "store", "--bind", "localhost", "--port", "9092" });
    try t.expectEqualStrings("localhost", loop_bind.bind_host);
    try t.expectEqual(@as(u16, 9092), loop_bind.port);

    try t.expectError(error.NonLoopbackRefused, entry.parseServeArgs(&.{ "rural", "serve", "/tmp/p", "store", "--bind", "0.0.0.0" }));
    try t.expectError(error.NonLoopbackRefused, entry.parseServeArgs(&.{ "rural", "serve", "/tmp/p", "store", "--host=::" }));
    try t.expectError(error.NonLoopbackRefused, entry.parseServeArgs(&.{ "rural", "serve", "/tmp/p", "store", "--listen", "192.0.2.5" }));
    try t.expectError(error.NonLoopbackRefused, entry.parseServeArgs(&.{ "rural", "serve", "/tmp/p", "store", "--port", "0.0.0.0:8080" }));
    try t.expectError(error.NonLoopbackRefused, entry.parseServeArgs(&.{ "rural", "serve", "/tmp/p", "store", "--bind", "[::1]" }));

    try t.expectError(error.InvalidPort, entry.parseServeArgs(&.{ "rural", "serve", "/tmp/p", "store", "--port", "65536" }));
    try t.expectError(error.InvalidPort, entry.parseServeArgs(&.{ "rural", "serve", "/tmp/p", "store", "--port", "080" }));
    try t.expectError(error.InvalidPort, entry.parseServeArgs(&.{ "rural", "serve", "/tmp/p", "store", "--port=abc" }));
    try t.expectError(error.InvalidArguments, entry.parseServeArgs(&.{ "rural", "serve", "/tmp/p", "store", "--port" }));
    try t.expectError(error.InvalidArguments, entry.parseServeArgs(&.{ "rural", "serve", "/tmp/p", "store", "8080", "--port", "8080" }));
    try t.expectError(error.InvalidArguments, entry.parseServeArgs(&.{ "rural", "serve", "/tmp/p", "store", "--unknown" }));
}

// `rural serve` stopped accepting writes at `max_receipts`. The
// served Application must rotate receipt epochs itself: 10x the (minimum) cap
// succeed, retention stays bounded, a retried write inside the retained window
// replays without a second apply (also after restart), an expired one gets a
// named refusal, and every acknowledged write survives a reopen.
const application = @import("application.zig");
const engine_database = @import("../engine/database.zig");
const service_profile = @import("profile.zig");
const loopback = @import("../transport/loopback.zig");
const rotation = struct {
    const cap = engine_database.min_max_receipts;
    const writes = 10 * cap;
    const options: engine_database.Options = .{
        .state = .{ .max_mutations = 128, .max_receipts = cap },
        .journal = .{ .max_payload = 256 * 1024, .max_log_bytes = 64 * 1024 * 1024 },
    };

    const Sent = struct { epoch: u64, request: u64, head: u64, key: u64 };
    const Reply = struct { ok: bool, code: []const u8 = "", replayed: bool = false, head: u64 = 0, epoch: u64 = 0, body_title: []const u8 = "" };

    fn call(app: *application.Application, a: std.mem.Allocator, route: loopback.Route, body: []const u8) !Reply {
        const response = try application.Application.dispatch(app, .{
            .allocator = a,
            .io = t.io,
            .body = body,
            .route = route,
            .principal_id = "owner",
            .can_write = true,
            .deadline = std.Io.Clock.Timestamp.now(t.io, .awake).addDuration(.{ .clock = .awake, .raw = .fromSeconds(30) }),
        });
        const reply = try std.json.parseFromSliceLeaky(std.json.Value, a, response.body, .{});
        if (!reply.object.get("ok").?.bool) return .{ .ok = false, .code = reply.object.get("error").?.object.get("code").?.string };
        if (route == .query) {
            const result = reply.object.get("result").?;
            if (result == .null) return .{ .ok = true };
            return .{ .ok = true, .body_title = result.object.get("body").?.object.get("title").?.string };
        }
        const receipt = reply.object.get("receipt").?.object;
        return .{ .ok = true, .replayed = reply.object.get("result").?.object.get("replayed").?.bool, .head = try std.fmt.parseInt(u64, receipt.get("committed_head").?.string, 10), .epoch = try std.fmt.parseInt(u64, receipt.get("receipt_epoch").?.string, 10) };
    }

    fn command(app: *application.Application, a: std.mem.Allocator, epoch: u64, request: u64, head: u64, operation: []const u8, arguments: []const u8) !Reply {
        const status = try app.database.status();
        const body = try std.fmt.allocPrint(a, "{{\"protocol\":\"rural.prototype/2\",\"store_id\":\"{s}\",\"session_id\":\"{s}\",\"receipt_epoch\":\"{d}\",\"request_id\":\"{x:0>32}\",\"branch_id\":\"1\",\"expected_head\":\"{d}\",\"operation\":\"{s}\",\"arguments\":{s}}}", .{ std.fmt.bytesToHex(status.store_id, .lower), std.fmt.bytesToHex(app.session_id, .lower), epoch, request, head, operation, arguments });
        return call(app, a, .command, body);
    }

    fn get(app: *application.Application, a: std.mem.Allocator, request: u64, key: u64) !Reply {
        const status = try app.database.status();
        const body = try std.fmt.allocPrint(a, "{{\"protocol\":\"rural.prototype/2\",\"store_id\":\"{s}\",\"session_id\":\"{s}\",\"request_id\":\"{x:0>32}\",\"branch_id\":\"1\",\"operation\":\"get\",\"arguments\":{{\"collection\":\"notes\",\"id\":\"k-{d}\"}}}}", .{ std.fmt.bytesToHex(status.store_id, .lower), std.fmt.bytesToHex(app.session_id, .lower), request, key });
        return call(app, a, .query, body);
    }

    fn createArguments(a: std.mem.Allocator, key: u64) ![]u8 {
        return std.fmt.allocPrint(a, "{{\"collection\":\"notes\",\"id\":\"k-{d}\",\"body\":{{\"title\":\"v-{d}\"}}}}", .{ key, key });
    }
};

test "served database keeps accepting writes past max_receipts by rotating receipt epochs" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var arena = std.heap.ArenaAllocator.init(t.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var request: u64 = 1;
    var head: u64 = 0;
    var epoch: u64 = 0;
    var acked: usize = 0;
    var rotations_seen: usize = 0;
    var window_retries: usize = 0;
    var last_sent_head: u64 = 0;
    // The first acknowledged write; its epoch is dropped long before the end.
    var expired: ?rotation.Sent = null;
    {
        var db = try engine_database.Database.open(t.allocator, t.io, tmp.dir, "store", rotation.options);
        defer db.close();
        try service_profile.bootstrap(&db);
        var app: application.Application = .{ .database = &db, .session_id = .{7} ** 16, .receipt_rotation = entry.serve_receipt_rotation };
        defer app.deinitLeases();
        defer app.awaitPeriodicCheckpoint();
        const start = try db.status();
        epoch = start.receipt_epoch;
        head = (try db.branchInfo(1, start.context)).head;
        const schema = try rotation.command(&app, a, epoch, request, head, "define_schema", "{\"collection\":\"notes\",\"schema\":{\"format\":\"3\",\"id\":\"note\",\"version\":\"1\",\"fields\":[{\"name\":\"title\",\"primitive\":\"string\",\"required\":true}]}}");
        request += 1;
        try t.expect(schema.ok);
        head = schema.head;
        var key: u64 = 1;
        while (key <= rotation.writes) : (key += 1) {
            const arguments = try rotation.createArguments(a, key);
            const sent_head = head;
            var reply = try rotation.command(&app, a, epoch, request, head, "create", arguments);
            if (!reply.ok and std.mem.eql(u8, reply.code, "sealed_receipt_epoch")) {
                // The service rotated: this write was refused before any
                // effect. Refresh the active epoch and send it again.
                const refreshed = (try db.status()).receipt_epoch;
                try t.expect(refreshed > epoch);
                epoch = refreshed;
                rotations_seen += 1;
                request += 1;
                reply = try rotation.command(&app, a, epoch, request, head, "create", arguments);
            }
            if (!reply.ok) {
                std.debug.print("write {d} refused: {s}\n", .{ key, reply.code });
                return error.TestUnexpectedResult;
            }
            try t.expect(!reply.replayed);
            try t.expectEqual(epoch, reply.epoch);
            if (expired == null) expired = .{ .epoch = epoch, .request = request, .head = sent_head, .key = key };
            head = reply.head;
            last_sent_head = sent_head;
            acked += 1;
            // Retry the write just acknowledged with its original identity:
            // inside the window it replays and applies nothing.
            if (key % 97 == 0) {
                const before = try db.status();
                const retry = try rotation.command(&app, a, epoch, request, sent_head, "create", arguments);
                try t.expect(retry.ok and retry.replayed);
                try t.expectEqual(before.sequence, (try db.status()).sequence);
                window_retries += 1;
            }
            request += 1;
            const status = try db.status();
            try t.expect(status.receipts <= rotation.cap + 3);
        }
        try t.expectEqual(@as(usize, rotation.writes), acked);
        try t.expect(window_retries > 0);
        try t.expect(rotations_seen >= rotation.writes / rotation.cap);
        try t.expect(app.receipt_rotations >= rotations_seen);
        try t.expectEqual(@as(u64, 0), app.receipt_rotation_failures);
        // A retry from a dropped epoch is refused by name and applies nothing.
        const old = expired orelse return error.TestUnexpectedResult;
        const before = try db.status();
        try t.expect(before.receipt_floor > old.epoch);
        const late = try rotation.command(&app, a, old.epoch, old.request, old.head, "create", try rotation.createArguments(a, old.key));
        try t.expect(!late.ok);
        try t.expectEqualStrings("receipt_expired_unknown_outcome", late.code);
        try t.expectEqual(before.sequence, (try db.status()).sequence);
    }
    // Restart: journal replay rebuilds identical data, epochs and the window.
    var db = try engine_database.Database.open(t.allocator, t.io, tmp.dir, "store", rotation.options);
    defer db.close();
    var app: application.Application = .{ .database = &db, .session_id = .{8} ** 16, .receipt_rotation = entry.serve_receipt_rotation };
    defer app.deinitLeases();
    defer app.awaitPeriodicCheckpoint();
    const reopened = try db.status();
    try t.expectEqual(epoch, reopened.receipt_epoch);
    try t.expectEqual(head, (try db.branchInfo(1, reopened.context)).head);
    var lost: usize = 0;
    var key: u64 = 1;
    while (key <= rotation.writes) : (key += 1) {
        const found = try rotation.get(&app, a, request + key, key);
        if (!found.ok or !std.mem.eql(u8, found.body_title, try std.fmt.allocPrint(a, "v-{d}", .{key}))) lost += 1;
    }
    try t.expectEqual(@as(usize, 0), lost);
    // The newest acknowledged write still replays after restart.
    const last_arguments = try rotation.createArguments(a, rotation.writes);
    const replay = try rotation.command(&app, a, epoch, request - 1, last_sent_head, "create", last_arguments);
    try t.expect(replay.ok and replay.replayed);
    try t.expectEqual(reopened.sequence, (try db.status()).sequence);
    // Writes continue after restart.
    request += rotation.writes + 1;
    const next = try rotation.command(&app, a, epoch, request, head, "create", try rotation.createArguments(a, rotation.writes + 1));
    try t.expect(next.ok and !next.replayed);
}

test "receipt rotation policy rotates at half the cap or when full" {
    const due = application.receiptRotationDue;
    try t.expect(!due(.{ .active = 1, .floor = 1, .retained = 31, .active_epoch = 31, .limit = 64 }));
    try t.expect(due(.{ .active = 1, .floor = 1, .retained = 32, .active_epoch = 32, .limit = 64 }));
    try t.expect(!due(.{ .active = 3, .floor = 2, .retained = 63, .active_epoch = 31, .limit = 64 }));
    try t.expect(due(.{ .active = 3, .floor = 2, .retained = 64, .active_epoch = 10, .limit = 64 }));
    try t.expect(!due(.{ .active = 1, .floor = 1, .retained = 0, .active_epoch = 0, .limit = 0 }));
}

test "served database rolls and retires journal segments past max_log_bytes" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var arena = std.heap.ArenaAllocator.init(t.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var opts = entry.serve_database_options;
    opts.state.max_receipts = rotation.cap;
    opts.journal.max_log_bytes = 64 * 1024;
    if (opts.journal.segment_bytes != null) opts.journal.segment_bytes = 16 * 1024;
    const total_writes: u64 = 600;
    var request: u64 = 1;
    var head: u64 = 0;
    var epoch: u64 = 0;
    {
        var db = try engine_database.Database.open(t.allocator, t.io, tmp.dir, "store", opts);
        defer db.close();
        try service_profile.bootstrap(&db);
        var app: application.Application = .{
            .database = &db,
            .session_id = .{9} ** 16,
            .receipt_rotation = entry.serve_receipt_rotation,
            // High commit threshold so only segment rolls / journal bytes trigger checkpoints.
            .checkpoint_options = .{ .min_commits = 10_000, .min_journal_bytes = 16 * 1024, .min_interval_ns = 0, .synchronous = true },
        };
        defer app.deinitLeases();
        defer app.awaitPeriodicCheckpoint();
        app.adoptCheckpointBaseline();
        const start = try db.status();
        epoch = start.receipt_epoch;
        head = (try db.branchInfo(1, start.context)).head;
        const schema = try rotation.command(&app, a, epoch, request, head, "define_schema", "{\"collection\":\"notes\",\"schema\":{\"format\":\"3\",\"id\":\"note\",\"version\":\"1\",\"fields\":[{\"name\":\"title\",\"primitive\":\"string\",\"required\":true}]}}");
        request += 1;
        try t.expect(schema.ok);
        head = schema.head;
        var key: u64 = 1;
        while (key <= total_writes) : (key += 1) {
            const arguments = try rotation.createArguments(a, key);
            var reply = try rotation.command(&app, a, epoch, request, head, "create", arguments);
            if (!reply.ok and std.mem.eql(u8, reply.code, "sealed_receipt_epoch")) {
                epoch = (try db.status()).receipt_epoch;
                request += 1;
                reply = try rotation.command(&app, a, epoch, request, head, "create", arguments);
            }
            if (!reply.ok) {
                std.debug.print("segment test write {d} refused: {s}\n", .{ key, reply.code });
                return error.TestUnexpectedResult;
            }
            head = reply.head;
            request += 1;
        }
        try t.expect(entry.serve_database_options.journal.segment_bytes != null);
        try t.expect(entry.serve_database_options.journal.segment_bytes.? <= entry.serve_database_options.journal.max_log_bytes);
        try t.expect(db.backend.wal.journal.segment > 4);
        try t.expect(db.backend.wal.journal.first_segment > 1);
        try t.expect(app.checkpoint_last_generation >= 2);
        try t.expectEqual(@as(u64, 0), app.checkpoint_publish_failures);
        var retired = try db.backend.wal.journal.dir.openDir(t.io, "retired", .{});
        defer retired.close(t.io);
        try retired.access(t.io, "journal.log", .{});
        try t.expectError(error.FileNotFound, db.backend.wal.journal.dir.access(t.io, "journal.log", .{}));
    }
    var db = try engine_database.Database.open(t.allocator, t.io, tmp.dir, "store", opts);
    defer db.close();
    var app: application.Application = .{
        .database = &db,
        .session_id = .{10} ** 16,
        .receipt_rotation = entry.serve_receipt_rotation,
        .checkpoint_options = .{ .min_commits = 10_000, .min_journal_bytes = 16 * 1024, .min_interval_ns = 0, .synchronous = true },
    };
    defer app.deinitLeases();
    defer app.awaitPeriodicCheckpoint();
    app.adoptCheckpointBaseline();
    const reopened_gen = app.checkpoint_last_generation;
    const reopened_first = db.backend.wal.journal.first_segment;
    try t.expectEqual(reopened_first, app.checkpoint_base_segment);
    var lost: usize = 0;
    var key: u64 = 1;
    while (key <= total_writes) : (key += 1) {
        const found = try rotation.get(&app, a, request + key, key);
        if (!found.ok or !std.mem.eql(u8, found.body_title, try std.fmt.allocPrint(a, "v-{d}", .{key}))) lost += 1;
    }
    try t.expectEqual(@as(usize, 0), lost);
    request += total_writes + 1;
    // Continue past another segment roll after reopen; baseline tracks the new segment.
    var extra: u64 = 1;
    while (extra <= 120) : (extra += 1) {
        const next_key = total_writes + extra;
        const arguments = try rotation.createArguments(a, next_key);
        var reply = try rotation.command(&app, a, epoch, request, head, "create", arguments);
        if (!reply.ok and std.mem.eql(u8, reply.code, "sealed_receipt_epoch")) {
            epoch = (try db.status()).receipt_epoch;
            request += 1;
            reply = try rotation.command(&app, a, epoch, request, head, "create", arguments);
        }
        try t.expect(reply.ok and !reply.replayed);
        head = reply.head;
        request += 1;
    }
    try t.expect(app.checkpoint_last_generation > reopened_gen);
    try t.expect(db.backend.wal.journal.first_segment > reopened_first);
    try t.expectEqual(@as(u64, 0), app.checkpoint_publish_failures);
}

// A due rotation must not hold the write path
// for a whole in-flight periodic checkpoint publish. A real background publish
// is held open inside its file I/O (receipt pin live) through the checkpoint
// fault seam while writes cross the rotation threshold.
const HeldPublish = struct {
    entered: std.atomic.Value(bool) = .init(false),
    release: std.atomic.Value(bool) = .init(false),
    /// Safety bound so the pre-fix behaviour fails the latency check instead of hanging.
    max_hold_ms: u64 = 15_000,

    fn visit(raw: *const anyopaque, _: engine_database.CheckpointFaultPoint, _: u64) engine_database.CheckpointFaultAction {
        const self: *HeldPublish = @ptrCast(@alignCast(@constCast(raw)));
        if (self.entered.swap(true, .acq_rel)) return .proceed;
        var waited: u64 = 0;
        while (!self.release.load(.acquire) and waited < self.max_hold_ms) : (waited += 1) {
            std.Io.sleep(t.io, .fromMilliseconds(1), .awake) catch {};
        }
        return .proceed;
    }
};

test "a due receipt rotation does not block writes behind an in-flight periodic checkpoint" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var arena = std.heap.ArenaAllocator.init(t.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var db = try engine_database.Database.open(t.allocator, t.io, tmp.dir, "store", rotation.options);
    defer db.close();
    try service_profile.bootstrap(&db);
    var held: HeldPublish = .{};
    db.checkpoint_fault = .{ .context = &held, .callback = HeldPublish.visit };
    defer db.checkpoint_fault = .{};
    var app: application.Application = .{
        .database = &db,
        .session_id = .{10} ** 16,
        .receipt_rotation = entry.serve_receipt_rotation,
        // Background (io.concurrent) publishes, armed early, no interval gap.
        .checkpoint_options = .{ .min_commits = 64, .min_journal_bytes = 64 * 1024 * 1024, .min_interval_ns = 0 },
    };
    defer app.deinitLeases();
    defer {
        held.release.store(true, .release);
        app.awaitPeriodicCheckpoint();
    }
    app.adoptCheckpointBaseline();
    const start = try db.status();
    var epoch = start.receipt_epoch;
    var head = (try db.branchInfo(1, start.context)).head;
    var request: u64 = 1;
    const schema = try rotation.command(&app, a, epoch, request, head, "define_schema", "{\"collection\":\"notes\",\"schema\":{\"format\":\"3\",\"id\":\"note\",\"version\":\"1\",\"fields\":[{\"name\":\"title\",\"primitive\":\"string\",\"required\":true}]}}");
    request += 1;
    try t.expect(schema.ok);
    head = schema.head;

    var key: u64 = 1;
    var max_held_write_ns: u64 = 0;
    var held_writes_after_due: usize = 0;
    var rotated_after_release = false;
    const total: u64 = 3 * rotation.cap;
    while (key <= total) : (key += 1) {
        // Hold the publish until 64 writes after the rotation became due.
        if (held_writes_after_due == 64 and !held.release.load(.acquire)) held.release.store(true, .release);
        const arguments = try rotation.createArguments(a, key);
        const began = std.Io.Clock.Timestamp.now(t.io, .awake);
        var reply = try rotation.command(&app, a, epoch, request, head, "create", arguments);
        if (!reply.ok and std.mem.eql(u8, reply.code, "sealed_receipt_epoch")) {
            epoch = (try db.status()).receipt_epoch;
            request += 1;
            reply = try rotation.command(&app, a, epoch, request, head, "create", arguments);
            if (held.release.load(.acquire)) rotated_after_release = true;
        }
        const took: u64 = @intCast(@max(began.untilNow(t.io).raw.nanoseconds, 0));
        if (!reply.ok) {
            std.debug.print("write {d} refused: {s}\n", .{ key, reply.code });
            return error.TestUnexpectedResult;
        }
        head = reply.head;
        request += 1;
        if (held.entered.load(.acquire) and !held.release.load(.acquire)) {
            max_held_write_ns = @max(max_held_write_ns, took);
            if (application.receiptRotationDue(try db.receiptRetention())) held_writes_after_due += 1;
        }
    }
    try t.expect(held.entered.load(.acquire));
    // Bounded: no write waited for the held publish (pre-fix: ~max_hold_ms).
    if (max_held_write_ns >= 3 * std.time.ns_per_s) {
        std.debug.print("write blocked {d} ms behind the held checkpoint\n", .{max_held_write_ns / std.time.ns_per_ms});
        return error.TestUnexpectedResult;
    }
    // The publish really was held across the due point, and writes went on.
    try t.expectEqual(@as(usize, 64), held_writes_after_due);
    try t.expect(app.receipt_rotation_deferrals >= 1);
    // Once the publish ended, the deferred rotation ran and rotation kept up.
    try t.expect(rotated_after_release);
    try t.expect(app.receipt_rotations >= 2);
    try t.expectEqual(@as(u64, 0), app.receipt_rotation_failures);
    const status = try db.status();
    try t.expect(status.receipts <= rotation.cap);
    try t.expect(app.checkpoint_last_generation >= 1);
}
