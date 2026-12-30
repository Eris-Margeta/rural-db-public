//! The service publishes checkpoints on its trigger.
const std = @import("std");
const rural = @import("rural");
const App = rural.service_application.Application;
const Database = rural.database.Database;
const Value = std.json.Value;
const Reply = std.json.Parsed(Value);
const options: rural.database.Options = .{ .state = .{ .max_receipts = 1024 }, .journal = .{ .max_payload = 256 * 1024, .max_log_bytes = 4 * 1024 * 1024 } };
const schema_args = "{\"collection\":\"notes\",\"schema\":{\"format\":\"3\",\"id\":\"note\",\"version\":\"1\",\"fields\":[{\"name\":\"title\",\"primitive\":\"string\",\"required\":true}]}}";

fn envelope(app: *App, id: u8, branch: u64, head: ?u64, operation: []const u8, args: []const u8) ![]u8 {
    const expected = if (head) |h| try std.fmt.allocPrint(std.testing.allocator, ",\"expected_head\":\"{d}\"", .{h}) else try std.testing.allocator.dupe(u8, "");
    defer std.testing.allocator.free(expected);
    // Command route requires receipt_epoch (application.zig:461-462); query route ignores it.
    const epoch = if (head != null) ",\"receipt_epoch\":\"1\"" else "";
    return std.fmt.allocPrint(std.testing.allocator, "{{\"protocol\":\"{s}\",\"store_id\":\"{s}\"{s},\"session_id\":\"{s}\",\"request_id\":\"{s}\",\"branch_id\":\"{d}\"{s},\"operation\":\"{s}\",\"arguments\":{s}}}", .{ rural.product_contracts.protocol, std.fmt.bytesToHex((try app.database.status()).store_id, .lower), epoch, std.fmt.bytesToHex(app.session_id, .lower), std.fmt.bytesToHex([_]u8{id} ** 16, .lower), branch, expected, operation, args });
}

fn send(app: *App, id: u8, branch: u64, head: ?u64, operation: []const u8, args: []const u8) !Reply {
    const bytes = try envelope(app, id, branch, head, operation, args);
    defer std.testing.allocator.free(bytes);
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const response = try App.dispatch(app, .{
        .allocator = arena.allocator(),
        .io = std.testing.io,
        .body = bytes,
        .deadline = std.Io.Clock.Timestamp.now(std.testing.io, .awake).addDuration(.{ .clock = .awake, .raw = .fromSeconds(10) }),
        .route = if (head == null) .query else .command,
        .principal_id = "owner",
        .can_write = true,
    });
    return std.json.parseFromSlice(Value, std.testing.allocator, response.body, .{ .allocate = .alloc_always });
}

fn ok(reply: Reply) !void {
    try std.testing.expect(reply.value.object.get("ok").?.bool);
}

fn change(app: *App, id: u8, branch: u64, head: u64, operation: []const u8, args: []const u8) !void {
    const reply = try send(app, id, branch, head, operation, args);
    defer reply.deinit();
    try ok(reply);
}

fn createNote(app: *App, req: u8, head: u64, note: u8) !u64 {
    const args = try std.fmt.allocPrint(std.testing.allocator, "{{\"collection\":\"notes\",\"id\":\"n{d}\",\"body\":{{\"title\":\"t{d}\"}}}}", .{ note, note });
    defer std.testing.allocator.free(args);
    try change(app, req, 1, head, "create", args);
    return (try app.database.status()).sequence;
}

fn statusJson(app: *App) !Reply {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const body = try std.fmt.allocPrint(arena.allocator(), "{{\"protocol\":\"{s}\",\"store_id\":\"{s}\",\"session_id\":\"{s}\",\"request_id\":\"{s}\",\"branch_id\":\"1\",\"operation\":\"status\",\"arguments\":{{}}}}", .{
        rural.product_contracts.protocol,
        std.fmt.bytesToHex((try app.database.status()).store_id, .lower),
        std.fmt.bytesToHex(app.session_id, .lower),
        std.fmt.bytesToHex([_]u8{0xee} ** 16, .lower),
    });
    const response = try App.dispatch(app, .{
        .allocator = arena.allocator(),
        .io = std.testing.io,
        .body = body,
        .deadline = std.Io.Clock.Timestamp.now(std.testing.io, .awake).addDuration(.{ .clock = .awake, .raw = .fromSeconds(10) }),
        .route = .status,
        .principal_id = "owner",
        .can_write = true,
    });
    return std.json.parseFromSlice(Value, std.testing.allocator, response.body, .{ .allocate = .alloc_always });
}

test "periodic trigger publishes CURRENT and reopen suffix stays below threshold" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var db = try Database.open(std.testing.allocator, std.testing.io, tmp.dir, "store", options);
    defer db.close();
    try rural.service_profile.bootstrap(&db);
    var app: App = .{
        .database = &db,
        .session_id = .{1} ** 16,
        .checkpoint_options = .{
            .min_commits = 3,
            .min_journal_bytes = 16 * 1024 * 1024,
            .min_interval_ns = 0,
            .synchronous = true,
        },
    };
    defer app.deinitLeases();
    try change(&app, 1, 1, 0, "define_schema", schema_args);
    var head = (try db.status()).sequence;
    head = try createNote(&app, 2, head, 1);
    try std.testing.expect((try db.backend.wal.journal.dir.statFile(std.testing.io, "CURRENT", .{})).size > 0);
    const published_seq = app.checkpoint_last_sequence;
    try std.testing.expect(published_seq > 0);
    try std.testing.expectEqual(@as(u64, 1), app.checkpoint_last_generation);

    head = try createNote(&app, 3, head, 2);
    const live_seq = (try db.status()).sequence;
    try std.testing.expect(live_seq > published_seq);
    try std.testing.expect(live_seq - published_seq < 3);

    db.close();
    db = try Database.open(std.testing.allocator, std.testing.io, tmp.dir, "store", options);
    app.database = &db;
    try std.testing.expectEqual(live_seq, (try db.status()).sequence);
    var snap = try db.snapshot(1, (try db.status()).context);
    defer snap.deinit();
    try std.testing.expect(snap.get("document/notes/n1") != null);
    try std.testing.expect(snap.get("document/notes/n2") != null);

    const reply = try statusJson(&app);
    defer reply.deinit();
    try ok(reply);
    const cp = reply.value.object.get("result").?.object.get("checkpoint").?.object;
    try std.testing.expectEqualStrings("1", cp.get("last_generation").?.string);
    var seq_buf: [32]u8 = undefined;
    const seq_text = try std.fmt.bufPrint(&seq_buf, "{d}", .{published_seq});
    try std.testing.expectEqualStrings(seq_text, cp.get("last_sequence").?.string);
    try std.testing.expect(cp.get("last_duration_ms") != null);
    try std.testing.expect(cp.get("publish_failures") != null);
}

test "periodic publish skips while backup gate is held" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var db = try Database.open(std.testing.allocator, std.testing.io, tmp.dir, "store", options);
    defer db.close();
    try rural.service_profile.bootstrap(&db);
    const profile = try tmp.dir.openDir(std.testing.io, "store", .{});
    defer profile.close(std.testing.io);
    var recovery = try rural.service_recovery.Recovery.init(std.testing.allocator, std.testing.io, profile);
    defer recovery.deinit();
    var app: App = .{
        .database = &db,
        .session_id = .{1} ** 16,
        .recovery = &recovery,
        .checkpoint_options = .{
            .min_commits = 100,
            .min_journal_bytes = 16 * 1024 * 1024,
            .min_interval_ns = 0,
            .synchronous = true,
        },
    };
    defer app.deinitLeases();
    try change(&app, 1, 1, 0, "define_schema", schema_args);
    try std.testing.expect(recovery.gate.tryLock());
    defer recovery.gate.unlock(std.testing.io);
    app.checkpoint_options.min_commits = 1;
    const head = (try db.status()).sequence;
    _ = try createNote(&app, 2, head, 1);
    try std.testing.expectError(error.FileNotFound, db.backend.wal.journal.dir.statFile(std.testing.io, "CURRENT", .{}));
    try std.testing.expectEqual(@as(u64, 0), app.checkpoint_last_generation);
}

fn checkpointImage(db: *Database) !rural.checkpoint_image.Owned {
    var capture = try db.captureCheckpoint();
    defer capture.deinit();
    return capture.engine.exportCheckpoint(std.testing.allocator, rural.checkpoint_image.default_max_bytes);
}

test "periodic publish fault then reopen equals full replay" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var db = try Database.open(std.testing.allocator, std.testing.io, tmp.dir, "store", options);
    defer db.close();
    try rural.service_profile.bootstrap(&db);
    var app: App = .{
        .database = &db,
        .session_id = .{1} ** 16,
        .checkpoint_options = .{
            .min_commits = 100,
            .min_journal_bytes = 16 * 1024 * 1024,
            .min_interval_ns = 0,
            .synchronous = true,
        },
    };
    defer app.deinitLeases();
    try change(&app, 1, 1, 0, "define_schema", schema_args);
    const schema_head = (try db.status()).sequence;
    const head = try createNote(&app, 2, schema_head, 1);
    try std.testing.expectError(error.FileNotFound, db.backend.wal.journal.dir.statFile(std.testing.io, "CURRENT", .{}));

    const Fault = struct {
        threadlocal var failures: usize = 0;

        fn rename(userdata: ?*anyopaque, old_dir: std.Io.Dir, old_path: []const u8, new_dir: std.Io.Dir, new_path: []const u8) std.Io.Dir.RenameError!void {
            if (std.mem.eql(u8, new_path, "CURRENT")) {
                failures += 1;
                return error.HardwareFailure;
            }
            return std.testing.io.vtable.dirRename(userdata, old_dir, old_path, new_dir, new_path);
        }
    };

    const title = "t2\n\x1b\"";
    const args = try std.json.Stringify.valueAlloc(std.testing.allocator, .{ .collection = "notes", .id = "n2", .body = .{ .title = title } }, .{});
    defer std.testing.allocator.free(args);
    {
        // publishReporting replaces CURRENT through Database.io after the data commit.
        const saved = db.io;
        var table = saved.vtable.*;
        table.dirRename = Fault.rename;
        Fault.failures = 0;
        db.io.vtable = &table;
        defer db.io = saved;
        app.checkpoint_options.min_commits = 1;
        try change(&app, 3, 1, head, "create", args);
    }
    try std.testing.expectEqual(@as(usize, 1), Fault.failures);
    try std.testing.expectEqual(@as(u64, 1), app.checkpoint_publish_failures);
    try std.testing.expect(std.mem.eql(u8, "CheckpointPublicationUnknown", app.checkpoint_publish_last_error[0..app.checkpoint_publish_last_error_len]));
    try std.testing.expectError(error.FileNotFound, db.backend.wal.journal.dir.statFile(std.testing.io, "CURRENT", .{}));

    const expected_seq = head + 1;
    try std.testing.expectEqual(expected_seq, (try db.status()).sequence);
    var expected = try checkpointImage(&db);
    defer expected.deinit();
    db.close();

    var reopened = try Database.open(std.testing.allocator, std.testing.io, tmp.dir, "store", options);
    defer reopened.close();
    const status = try reopened.status();
    try std.testing.expectEqual(expected_seq, status.sequence);
    var actual = try checkpointImage(&reopened);
    defer actual.deinit();
    try std.testing.expectEqualDeep(expected.image, actual.image);

    var snapshot = try reopened.snapshot(1, status.context);
    defer snapshot.deinit();
    const bytes = snapshot.get("document/notes/n2") orelse return error.MissingNote;
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const note = try rural.document.decode(arena.allocator(), bytes);
    const stored_title = note.body.object.get("title") orelse return error.MissingTitle;
    try std.testing.expect(stored_title == .string and std.mem.eql(u8, title, stored_title.string));
}

test "finishPeriodicCheckpoints publishes on clean shutdown when trigger met" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var db = try Database.open(std.testing.allocator, std.testing.io, tmp.dir, "store", options);
    defer db.close();
    try rural.service_profile.bootstrap(&db);
    var app: App = .{
        .database = &db,
        .session_id = .{1} ** 16,
        .checkpoint_options = .{
            .min_commits = 100,
            .min_journal_bytes = 16 * 1024 * 1024,
            .min_interval_ns = 0,
            .enabled = true,
            .synchronous = true,
        },
    };
    defer app.deinitLeases();
    try change(&app, 1, 1, 0, "define_schema", schema_args);
    const head = (try db.status()).sequence;
    _ = try createNote(&app, 2, head, 1);
    try std.testing.expectError(error.FileNotFound, db.backend.wal.journal.dir.statFile(std.testing.io, "CURRENT", .{}));
    app.checkpoint_options.min_commits = 1;
    app.finishPeriodicCheckpoints();
    try std.testing.expectEqual(@as(u64, 1), app.checkpoint_last_generation);
    _ = try db.backend.wal.journal.dir.statFile(std.testing.io, "CURRENT", .{});
}

fn compactedCheckpointFixture(parent: std.Io.Dir) !Database {
    var db = try Database.open(std.testing.allocator, std.testing.io, parent, "source", options);
    var open = true;
    defer if (open) db.close();
    try rural.service_profile.bootstrap(&db);
    var app: App = .{ .database = &db, .session_id = .{1} ** 16, .checkpoint_options = .{ .enabled = false } };
    defer app.deinitLeases();
    try change(&app, 1, 1, 0, "define_schema", schema_args);
    const head = (try db.status()).sequence;
    _ = try createNote(&app, 2, head, 1);
    _ = try db.publishCheckpoint("compactbase");
    db.close();
    open = false;
    _ = try rural.compact.intoNewDirectory(std.testing.allocator, std.testing.io, parent, "source", parent, "compacted", .{ .max_payload = options.journal.max_payload, .max_log_bytes = options.journal.max_log_bytes });
    return Database.open(std.testing.allocator, std.testing.io, parent, "compacted", options);
}
fn expectOriginalReplay(app: *App, original: Value) !void {
    const reply = try send(app, 1, 1, 0, "define_schema", schema_args);
    defer reply.deinit();
    try ok(reply);
    try std.testing.expect(reply.value.object.get("result").?.object.get("replayed").?.bool);
    const expected = try std.json.Stringify.valueAlloc(std.testing.allocator, original, .{});
    defer std.testing.allocator.free(expected);
    const actual = try std.json.Stringify.valueAlloc(std.testing.allocator, reply.value.object.get("receipt").?, .{});
    defer std.testing.allocator.free(actual);
    try std.testing.expectEqualStrings(expected, actual);
}

test "compacted direct checkpoint after later write preserves reopen and original receipt" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var db = try compactedCheckpointFixture(tmp.dir);
    defer db.close();
    var app: App = .{ .database = &db, .session_id = .{3} ** 16, .checkpoint_options = .{ .enabled = false } };
    defer app.deinitLeases();
    const head = (try db.status()).sequence;
    const original = try send(&app, 1, 1, 0, "define_schema", schema_args);
    defer original.deinit();
    try ok(original);
    const later = try createNote(&app, 3, head, 2);
    var refused = false;
    if (db.publishCheckpoint("mustrefuse")) |_| {} else |err| {
        if (err != error.CompactedCheckpointPublicationUnsupported) return err;
        refused = true;
    }
    db.close();
    // On the original implementation this real reopen fails RecoveryRequired:
    // publication replaced CURRENT with a head above the compacted base.
    db = try Database.open(std.testing.allocator, std.testing.io, tmp.dir, "compacted", options);
    try std.testing.expectEqual(later, (try db.status()).sequence);
    try std.testing.expect(refused);
    var snapshot = try db.snapshot(1, (try db.status()).context);
    defer snapshot.deinit();
    try std.testing.expect(snapshot.get("document/notes/n2") != null);
    try expectOriginalReplay(&app, original.value.object.get("receipt").?);
}

test "compacted normal and shutdown periodic attempts preserve selected checkpoint files" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var db = try compactedCheckpointFixture(tmp.dir);
    defer db.close();
    const current_bytes = try db.backend.wal.journal.dir.readFileAlloc(std.testing.io, "CURRENT", std.testing.allocator, .limited(rural.checkpoint.current_size + 1));
    defer std.testing.allocator.free(current_bytes);
    try std.testing.expectEqual(rural.checkpoint.current_size, current_bytes.len);
    const current = try rural.checkpoint.decodeCurrent(current_bytes);
    const image_name = rural.checkpoint.generationName("checkpoint-", current.generation);
    const manifest_name = rural.checkpoint.generationName("manifest-", current.generation);
    const image = try db.backend.wal.journal.dir.readFileAlloc(std.testing.io, &image_name, std.testing.allocator, .limited(4 * 1024 * 1024));
    defer std.testing.allocator.free(image);
    const manifest = try db.backend.wal.journal.dir.readFileAlloc(std.testing.io, &manifest_name, std.testing.allocator, .limited(rural.checkpoint.manifest_size + 1));
    defer std.testing.allocator.free(manifest);
    try std.testing.expectEqual(rural.checkpoint.manifest_size, manifest.len);
    var app: App = .{ .database = &db, .session_id = .{3} ** 16, .checkpoint_options = .{ .min_commits = 1, .min_journal_bytes = 16 * 1024 * 1024, .min_interval_ns = 0, .enabled = true, .synchronous = true } };
    defer app.deinitLeases();
    app.adoptCheckpointBaseline();
    const head = (try db.status()).sequence;
    const original = try send(&app, 1, 1, 0, "define_schema", schema_args);
    defer original.deinit();
    try ok(original);
    const later = try createNote(&app, 3, head, 2);
    try std.testing.expectEqual(@as(u64, 1), app.checkpoint_publish_failures);
    try std.testing.expectEqualStrings("CompactedCheckpointPublicationUnsupported", app.checkpoint_publish_last_error[0..app.checkpoint_publish_last_error_len]);
    app.finishPeriodicCheckpoints();
    try std.testing.expectEqual(@as(u64, 2), app.checkpoint_publish_failures);
    try std.testing.expectEqual(current.generation, app.checkpoint_last_generation);
    for ([_][]const u8{ "CURRENT", &image_name, &manifest_name }, [_][]const u8{ current_bytes, image, manifest }) |name, expected| {
        const bytes = try db.backend.wal.journal.dir.readFileAlloc(std.testing.io, name, std.testing.allocator, .limited(4 * 1024 * 1024));
        defer std.testing.allocator.free(bytes);
        try std.testing.expectEqualSlices(u8, expected, bytes);
    }
    db.close();
    db = try Database.open(std.testing.allocator, std.testing.io, tmp.dir, "compacted", options);
    try std.testing.expectEqual(later, (try db.status()).sequence);
    try expectOriginalReplay(&app, original.value.object.get("receipt").?);
}
