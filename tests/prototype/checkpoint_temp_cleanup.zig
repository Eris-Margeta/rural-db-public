//! Checkpoint temporary-file cleanup tests CT-1..CT-10.
//! CT-1/CT-2: the always-on nonce fix: leftover `.rural-cp-*` temporaries never
//! fail a later publish and are never touched by publish.
//! CT-3..CT-6: the default-off stale-temporary cleanup at open.
const std = @import("std");
const rural = @import("rural");
const checkpoint = rural.checkpoint;
const state = rural.state_engine;
const Database = rural.database.Database;
const io = std.testing.io;
const a = std.testing.allocator;
const options: rural.database.Options = .{ .journal = .{ .max_payload = 64 * 1024, .max_log_bytes = 1024 * 1024 } };
const opt_in: rural.database.Options = .{ .journal = options.journal, .checkpoint_temp_cleanup_on_open = true };
const two_hours_ns: i96 = 2 * std.time.ns_per_hour;

fn storeDir(db: *Database) std.Io.Dir {
    return db.backend.wal.journal.dir;
}

fn edit(db: *Database, id: u8) !void {
    const head = (try db.status()).sequence;
    const command: state.Command = .{ .batch = .{ .branch_id = 1, .expected_head = head, .mutations = &.{.{ .put = .{ .key = "record", .value = "v" } }} } };
    _ = try db.transact(db.store_id, .{ .receipt_epoch = 1, .context = (try db.status()).context, .request_id = .{id} ** 16, .request_hash = state.Engine.hashCommand(command), .command = command });
}

fn digest(dir: std.Io.Dir, name: []const u8) ![32]u8 {
    const bytes = try dir.readFileAlloc(io, name, a, .limited(8 * 1024 * 1024));
    defer a.free(bytes);
    var out: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash(bytes, &out, .{});
    return out;
}

fn exists(dir: std.Io.Dir, name: []const u8) !bool {
    _ = dir.statFile(io, name, .{ .follow_symlinks = false }) catch |err| switch (err) {
        error.FileNotFound => return false,
        else => return err,
    };
    return true;
}

fn plant(dir: std.Io.Dir, name: []const u8, bytes: []const u8) !void {
    const file = try dir.createFile(io, name, .{ .exclusive = true, .permissions = .fromMode(0o600) });
    defer file.close(io);
    try file.writePositionalAll(io, bytes, 0);
    try file.sync(io);
}

fn age(dir: std.Io.Dir, name: []const u8) !void {
    const past: std.Io.Timestamp = .fromNanoseconds(std.Io.Clock.real.now(io).toNanoseconds() - two_hours_ns);
    try dir.setTimestamps(io, name, .{ .modify_timestamp = .{ .new = past } });
}

fn freshName(buffer: []u8, nonce: []const u8, generation: u64, attempt: u32, kind: []const u8) ![]const u8 {
    return std.fmt.bufPrint(buffer, checkpoint.temp_prefix ++ "{s}-{x:0>16}-{d}-{s}", .{ nonce, generation, attempt, kind });
}

fn logLines(dir: std.Io.Dir) !usize {
    const log = dir.readFileAlloc(io, checkpoint.temp_cleanup_log_name, a, .limited(64 * 1024)) catch |err| switch (err) {
        error.FileNotFound => return 0,
        else => return err,
    };
    defer a.free(log);
    return std.mem.count(u8, log, "\n");
}

// CT-1: a periodic nonce 'p1' reused after a restart, with leftovers from a
// crashed attempt at the same generation (legacy HEAD names and every attempt-0
// name of the new scheme) present, publishes successfully and leaves them intact.
test "CT-1 leftover temporaries with the same nonce and generation never fail a publish" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var names: [5][96]u8 = undefined;
    var lens: [5]usize = undefined;
    var sums: [5][32]u8 = undefined;
    {
        var db = try Database.open(a, io, tmp.dir, "store", options);
        defer db.close();
        try edit(&db, 1);
        try std.testing.expectEqual(@as(u64, 1), (try db.publishCheckpoint("p1")).identity.generation);
        const legacy = [_][]const u8{ ".rural-cp-p1-image", ".rural-cp-p1-current" };
        for (legacy, 0..) |name, i| {
            @memcpy(names[i][0..name.len], name);
            lens[i] = name.len;
        }
        const kinds = [_][]const u8{ "image", "manifest", "current" };
        for (kinds, 2..) |kind, i| lens[i] = (try freshName(&names[i], "p1", 2, 0, kind)).len;
        for (0..5) |i| {
            try plant(storeDir(&db), names[i][0..lens[i]], "leftover from a crashed publish");
            sums[i] = try digest(storeDir(&db), names[i][0..lens[i]]);
        }
    }
    var db = try Database.open(a, io, tmp.dir, "store", options); // restart: periodic nonce counter restarts at p1
    defer db.close();
    try edit(&db, 2);
    const published = try db.publishCheckpoint("p1");
    try std.testing.expectEqual(@as(u64, 2), published.identity.generation);
    const now = (try checkpoint.tryReadCurrent(a, io, storeDir(&db))).?;
    try std.testing.expectEqual(@as(u64, 2), now.generation);
    for (0..5) |i| try std.testing.expect(std.meta.eql(sums[i], try digest(storeDir(&db), names[i][0..lens[i]])));
    // The publish used attempt 1 for every kind and left no temporary of its own.
    var buffer: [96]u8 = undefined;
    for ([_][]const u8{ "image", "manifest", "current" }) |kind| try std.testing.expect(!(try exists(storeDir(&db), try freshName(&buffer, "p1", 2, 1, kind))));
}

// CT-2: a stale marker temporary from a crashed R-STUCK publish with
// the same nonce does not block a publish and is not touched by it.
test "CT-2 stale orphan-marker temporary does not block a publish reusing the nonce" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var db = try Database.open(a, io, tmp.dir, "store", options);
    defer db.close();
    const marker_temp = ".rural-cp-p1-orphan-2";
    try plant(storeDir(&db), marker_temp, "stale marker temp");
    const before = try digest(storeDir(&db), marker_temp);
    try edit(&db, 1);
    try std.testing.expectEqual(@as(u64, 1), (try db.publishCheckpoint("p1")).identity.generation);
    try edit(&db, 2);
    try std.testing.expectEqual(@as(u64, 2), (try db.publishCheckpoint("p1")).identity.generation);
    try std.testing.expect(std.meta.eql(before, try digest(storeDir(&db), marker_temp)));
}

// CT-3: default open is a no-op: aged temporaries stay, no log, no anomaly.
test "CT-3 default open leaves aged temporaries and writes no log" {
    try std.testing.expect(!(rural.database.Options{ .journal = options.journal }).checkpoint_temp_cleanup_on_open);
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const name = ".rural-cp-p1-0000000000000002-0-image";
    var sum: [32]u8 = undefined;
    {
        var db = try Database.open(a, io, tmp.dir, "store", options);
        defer db.close();
        try plant(storeDir(&db), name, "aged");
        try age(storeDir(&db), name);
        sum = try digest(storeDir(&db), name);
    }
    var db = try Database.open(a, io, tmp.dir, "store", .{ .journal = options.journal });
    defer db.close();
    try std.testing.expect(!db.open_temp_cleanup.ran);
    try std.testing.expect(db.open_temp_cleanup.disabled);
    try std.testing.expect(db.open_temp_cleanup.anomaly == null);
    try std.testing.expect(std.meta.eql(sum, try digest(storeDir(&db), name)));
    try std.testing.expect(!(try exists(storeDir(&db), checkpoint.temp_cleanup_log_name)));
}

// CT-4: opted in, only provably stale temporaries go: an aged temporary is
// deleted and logged with its sha256; a recent temporary, an aged non-temporary
// and an aged lookalike name are kept. Generation files and CURRENT are untouched.
test "CT-4 opt-in removes only aged checkpoint temporaries and logs each one" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const stale = ".rural-cp-p1-0000000000000002-0-manifest";
    const recent = ".rural-cp-p2-0000000000000002-0-image";
    const lookalike = ".rural-cp-p1-notes.txt";
    const other = "operator-notes";
    var stale_sum: [32]u8 = undefined;
    var current_sum: [32]u8 = undefined;
    {
        var db = try Database.open(a, io, tmp.dir, "store", options);
        defer db.close();
        try edit(&db, 1);
        _ = try db.publishCheckpoint("seed1");
        for ([_][]const u8{ stale, recent, lookalike, other }) |name| try plant(storeDir(&db), name, name);
        for ([_][]const u8{ stale, lookalike, other }) |name| try age(storeDir(&db), name);
        stale_sum = try digest(storeDir(&db), stale);
        current_sum = try digest(storeDir(&db), "CURRENT");
    }
    var db = try Database.open(a, io, tmp.dir, "store", opt_in);
    defer db.close();
    try std.testing.expect(db.open_temp_cleanup.ran);
    try std.testing.expect(db.open_temp_cleanup.anomaly == null);
    try std.testing.expectEqual(@as(usize, 1), db.open_temp_cleanup.report.deleted);
    try std.testing.expectEqual(@as(usize, 1), db.open_temp_cleanup.report.deferred);
    try std.testing.expect(!(try exists(storeDir(&db), stale)));
    for ([_][]const u8{ recent, lookalike, other }) |name| try std.testing.expect(try exists(storeDir(&db), name));
    try std.testing.expect(std.meta.eql(current_sum, try digest(storeDir(&db), "CURRENT")));
    try std.testing.expect(try exists(storeDir(&db), &checkpoint.generationName("checkpoint-", 1)));
    const log = try storeDir(&db).readFileAlloc(io, checkpoint.temp_cleanup_log_name, a, .limited(64 * 1024));
    defer a.free(log);
    try std.testing.expectEqual(@as(usize, 1), std.mem.count(u8, log, "\n"));
    var parsed = try std.json.parseFromSlice(std.json.Value, a, log[0 .. log.len - 1], .{});
    defer parsed.deinit();
    try std.testing.expectEqualStrings(stale, parsed.value.object.get("path").?.string);
    try std.testing.expectEqualStrings(&std.fmt.bytesToHex(stale_sum, .lower), parsed.value.object.get("sha256").?.string);
    try std.testing.expectEqualStrings("stale_checkpoint_temp", parsed.value.object.get("reason").?.string);
    try edit(&db, 2); // the handle is usable
}

// CT-5: an anomaly (a directory carrying a temporary name) is recorded, nothing
// is deleted in that pass (not even an aged temporary), and the open continues.
test "CT-5 cleanup anomaly is recorded, deletes nothing, open continues" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const aged_name = ".rural-cp-p1-0000000000000002-0-image";
    const odd = ".rural-cp-p1-0000000000000002-0-current";
    {
        var db = try Database.open(a, io, tmp.dir, "store", options);
        defer db.close();
        try plant(storeDir(&db), aged_name, "aged");
        try age(storeDir(&db), aged_name);
        try storeDir(&db).createDir(io, odd, .fromMode(0o700));
    }
    var db = try Database.open(a, io, tmp.dir, "store", opt_in);
    defer db.close();
    try std.testing.expect(db.open_temp_cleanup.ran);
    try std.testing.expectEqual(@as(?anyerror, error.UnsafeCheckpointTemp), db.open_temp_cleanup.anomaly);
    try std.testing.expectEqual(@as(usize, 0), db.open_temp_cleanup.report.deleted);
    try std.testing.expect(try exists(storeDir(&db), aged_name));
    try std.testing.expect(!(try exists(storeDir(&db), checkpoint.temp_cleanup_log_name)));
    try edit(&db, 1);
}

// CT-6: a log ending mid-line (torn earlier append) gets a newline before the
// next record, so every record line parses and the fragment stays on its own line.
test "CT-6 torn cleanup log tail is newline-terminated before the next record" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const aged_name = ".rural-cp-p1-0000000000000002-0-image";
    const torn = "{\"path\":\".rural-cp-p9-00000000000000";
    {
        var db = try Database.open(a, io, tmp.dir, "store", options);
        defer db.close();
        try plant(storeDir(&db), aged_name, "aged");
        try age(storeDir(&db), aged_name);
        try plant(storeDir(&db), checkpoint.temp_cleanup_log_name, torn);
    }
    var db = try Database.open(a, io, tmp.dir, "store", opt_in);
    defer db.close();
    try std.testing.expect(db.open_temp_cleanup.anomaly == null);
    try std.testing.expectEqual(@as(usize, 1), db.open_temp_cleanup.report.deleted);
    try std.testing.expectEqual(@as(usize, 2), try logLines(storeDir(&db)));
    const log = try storeDir(&db).readFileAlloc(io, checkpoint.temp_cleanup_log_name, a, .limited(64 * 1024));
    defer a.free(log);
    var lines = std.mem.splitScalar(u8, log[0 .. log.len - 1], '\n');
    try std.testing.expectEqualStrings(torn, lines.first());
    var parsed = try std.json.parseFromSlice(std.json.Value, a, lines.next().?, .{});
    defer parsed.deinit();
    try std.testing.expectEqualStrings(aged_name, parsed.value.object.get("path").?.string);
    try std.testing.expect(lines.next() == null);
}

fn aged(dir: std.Io.Dir, name: []const u8) !void {
    try plant(dir, name, name);
    try age(dir, name);
}

// CT-7: a symlink carrying a temporary
// name, and separately a temporary with a second hard link, are anomalies:
// UnsafeCheckpointTemp, nothing deleted (not even an aged regular temporary),
// link, target and every name byte-identical, no log. The open continues.
test "CT-7 symlinked or hard-linked temporaries are refused and nothing is deleted" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const temp = ".rural-cp-p1-0000000000000002-0-image";
    const other = ".rural-cp-p1-0000000000000002-0-manifest";
    // (a) symlink whose target is outside the store directory.
    try plant(tmp.dir, "outside-target", "outside the store");
    const outside = try digest(tmp.dir, "outside-target");
    var other_sum: [32]u8 = undefined;
    {
        var db = try Database.open(a, io, tmp.dir, "sym", options);
        defer db.close();
        try storeDir(&db).symLink(io, "../outside-target", temp, .{});
        try aged(storeDir(&db), other);
        other_sum = try digest(storeDir(&db), other);
    }
    {
        var db = try Database.open(a, io, tmp.dir, "sym", opt_in);
        defer db.close();
        try std.testing.expectEqual(@as(?anyerror, error.UnsafeCheckpointTemp), db.open_temp_cleanup.anomaly);
        try std.testing.expectEqual(@as(usize, 0), db.open_temp_cleanup.report.deleted);
        const st = try storeDir(&db).statFile(io, temp, .{ .follow_symlinks = false });
        try std.testing.expectEqual(std.Io.File.Kind.sym_link, st.kind);
        try std.testing.expect(std.meta.eql(outside, try digest(tmp.dir, "outside-target")));
        try std.testing.expect(std.meta.eql(other_sum, try digest(storeDir(&db), other)));
        try std.testing.expect(!(try exists(storeDir(&db), checkpoint.temp_cleanup_log_name)));
        try edit(&db, 1);
    }
    // (b) aged temporary with a second hard link (non-temporary name).
    var temp_sum: [32]u8 = undefined;
    {
        var db = try Database.open(a, io, tmp.dir, "hard", options);
        defer db.close();
        try aged(storeDir(&db), temp);
        try std.Io.Dir.hardLink(storeDir(&db), temp, storeDir(&db), "operator-link", io, .{});
        temp_sum = try digest(storeDir(&db), temp);
    }
    var db = try Database.open(a, io, tmp.dir, "hard", opt_in);
    defer db.close();
    try std.testing.expectEqual(@as(?anyerror, error.UnsafeCheckpointTemp), db.open_temp_cleanup.anomaly);
    try std.testing.expectEqual(@as(usize, 0), db.open_temp_cleanup.report.deleted);
    try std.testing.expect(std.meta.eql(temp_sum, try digest(storeDir(&db), temp)));
    try std.testing.expect(std.meta.eql(temp_sum, try digest(storeDir(&db), "operator-link")));
    try std.testing.expect(!(try exists(storeDir(&db), checkpoint.temp_cleanup_log_name)));
    try edit(&db, 1);
}

// CT-8: with max_temp_cleanup_batch + 1 aged
// temporaries one pass deletes exactly the batch, defers one, logs one line each.
test "CT-8 one pass deletes at most max_temp_cleanup_batch temporaries and defers the rest" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const total = checkpoint.max_temp_cleanup_batch + 1;
    var name_buffer: [96]u8 = undefined;
    {
        var db = try Database.open(a, io, tmp.dir, "store", options);
        defer db.close();
        for (0..total) |i| try aged(storeDir(&db), try std.fmt.bufPrint(&name_buffer, ".rural-cp-b{d}-0000000000000002-0-image", .{i}));
    }
    var db = try Database.open(a, io, tmp.dir, "store", opt_in);
    defer db.close();
    try std.testing.expect(db.open_temp_cleanup.anomaly == null);
    try std.testing.expectEqual(checkpoint.max_temp_cleanup_batch, db.open_temp_cleanup.report.deleted);
    try std.testing.expectEqual(@as(usize, 1), db.open_temp_cleanup.report.deferred);
    var remaining: usize = 0;
    for (0..total) |i| {
        if (try exists(storeDir(&db), try std.fmt.bufPrint(&name_buffer, ".rural-cp-b{d}-0000000000000002-0-image", .{i}))) remaining += 1;
    }
    try std.testing.expectEqual(@as(usize, 1), remaining);
    try std.testing.expectEqual(checkpoint.max_temp_cleanup_batch, try logLines(storeDir(&db)));
}

// CT-9: more than max_temp_scan_entries directory
// entries is an anomaly (CheckpointInventoryLimit) and nothing is deleted.
test "CT-9 scan limit is an anomaly and deletes nothing" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const temp = ".rural-cp-p1-0000000000000002-0-image";
    var name_buffer: [32]u8 = undefined;
    {
        var db = try Database.open(a, io, tmp.dir, "store", options);
        defer db.close();
        try aged(storeDir(&db), temp);
        for (0..checkpoint.max_temp_scan_entries + 1) |i| try plant(storeDir(&db), try std.fmt.bufPrint(&name_buffer, "filler-{d}", .{i}), "x");
    }
    var db = try Database.open(a, io, tmp.dir, "store", opt_in);
    defer db.close();
    try std.testing.expectEqual(@as(?anyerror, error.CheckpointInventoryLimit), db.open_temp_cleanup.anomaly);
    try std.testing.expectEqual(@as(usize, 0), db.open_temp_cleanup.report.deleted);
    try std.testing.expect(try exists(storeDir(&db), temp));
    try std.testing.expect(!(try exists(storeDir(&db), checkpoint.temp_cleanup_log_name)));
}

// CT-10: an existing log with a second hard
// link is refused (UnsafeCheckpointFile) before the first delete; the aged
// temporary stays and the log bytes are unchanged.
test "CT-10 unsafe cleanup log is refused before any delete" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const temp = ".rural-cp-p1-0000000000000002-0-image";
    var log_sum: [32]u8 = undefined;
    {
        var db = try Database.open(a, io, tmp.dir, "store", options);
        defer db.close();
        try aged(storeDir(&db), temp);
        try plant(storeDir(&db), checkpoint.temp_cleanup_log_name, "{\"path\":\"earlier\"}\n");
        try std.Io.Dir.hardLink(storeDir(&db), checkpoint.temp_cleanup_log_name, storeDir(&db), "log-link", io, .{});
        log_sum = try digest(storeDir(&db), checkpoint.temp_cleanup_log_name);
    }
    var db = try Database.open(a, io, tmp.dir, "store", opt_in);
    defer db.close();
    try std.testing.expectEqual(@as(?anyerror, error.UnsafeCheckpointFile), db.open_temp_cleanup.anomaly);
    try std.testing.expectEqual(@as(usize, 0), db.open_temp_cleanup.report.deleted);
    try std.testing.expect(try exists(storeDir(&db), temp));
    try std.testing.expect(std.meta.eql(log_sum, try digest(storeDir(&db), checkpoint.temp_cleanup_log_name)));
    try edit(&db, 1);
}
