//! Bot08 RDL-1/RDL-2 (+RDL-3) R-DEADLINE Application oracles (ROOT-20261010T1640 follow-up).
//! NOT compiled or run. Static authoring only.
//! Rule (Bot01 overseer ruling relayed by message 2026-10-10, no root file yet): count once per
//! publication attempt using the strongest known outcome. A definite failure recorded before the
//! deadline counts as failed; an outcome that is only unknown counts as unknown; never both.
//! Target: Bot02 v3 candidate application.zig 69e7547c (accounting of captured.checkpoint_publish
//! moved BEFORE context.check(); fence unknowns only via the deferred drainCheckpointUnknown).
//! Expectations: RDL-1 and RDL-2 from TEST-PLAN-v3.md "Step 7 addendum"; RDL-3 is Bot08-derived
//! from the same rule (definite success before the deadline is noted, never counted as failure).
//! Helpers are copied from o9_app_checkpoint_counter_oracles_v2.zig (73f86a2d) with two changes:
//! callUntil(deadline) and a busy-wait hook on the CURRENT rename (Probe.spin_until).
//! Compile/runtime unknowns: see RDL-ORACLES.json (not assumed).
const std = @import("std");
const r = @import("rural");
const App = r.service_application.Application;
const Database = r.database.Database;
const checkpoint = r.checkpoint;
const Reply = std.json.Parsed(std.json.Value);
const io = std.testing.io;
const a = std.testing.allocator;

// ---- fault probe on database.io only (same mechanism as Bot02 C1 / Bot08 O9-N*) ----
const Mode = enum { none, rename_before_effect, rename_effect_then_error, rename_effect_then_corrupt_manifest, syncs_fail_after_rename };
const Probe = struct {
    threadlocal var mode: Mode = .none;
    threadlocal var failing: bool = false;
    threadlocal var renames: usize = 0;
    /// RDL: when set, the CURRENT rename busy-waits until this instant (past the request
    /// deadline) so the post-executeBound context.check() fails. No sleep API assumed.
    threadlocal var spin_until: ?std.Io.Clock.Timestamp = null;
    threadlocal var vtable: std.Io.VTable = undefined;
    fn reset(next: Mode) void { mode = next; failing = false; renames = 0; spin_until = null; }
    fn ioFault() std.Io {
        var table = io.vtable.*;
        table.dirRename = rename;
        table.fileSync = sync;
        vtable = table;
        return .{ .userdata = io.userdata, .vtable = &vtable };
    }
    fn rename(userdata: ?*anyopaque, old_dir: std.Io.Dir, old_path: []const u8, new_dir: std.Io.Dir, new_path: []const u8) std.Io.Dir.RenameError!void {
        if (!std.mem.eql(u8, new_path, "CURRENT") or mode == .none) return io.vtable.dirRename(userdata, old_dir, old_path, new_dir, new_path);
        renames += 1;
        if (spin_until) |until| {
            while (std.Io.Clock.Timestamp.compare(std.Io.Clock.Timestamp.now(io, .awake), .lt, until)) {}
        }
        switch (mode) {
            .none => unreachable,
            .rename_before_effect => return error.NoSpaceLeft,
            .rename_effect_then_error => { try io.vtable.dirRename(userdata, old_dir, old_path, new_dir, new_path); return error.SystemResources; },
            .rename_effect_then_corrupt_manifest => {
                try io.vtable.dirRename(userdata, old_dir, old_path, new_dir, new_path);
                const own = (checkpoint.tryReadCurrent(a, io, new_dir) catch return error.SystemResources) orelse return error.SystemResources;
                const name = checkpoint.generationName("manifest-", own.generation);
                const file = new_dir.openFile(io, &name, .{ .mode = .read_write }) catch return error.SystemResources;
                defer file.close(io);
                file.writePositionalAll(io, &[_]u8{0xff}, 0) catch return error.SystemResources;
                return error.SystemResources;
            },
            .syncs_fail_after_rename => { try io.vtable.dirRename(userdata, old_dir, old_path, new_dir, new_path); failing = true; },
        }
    }
    fn sync(userdata: ?*anyopaque, file: std.Io.File) std.Io.File.SyncError!void {
        if (failing) return error.InputOutput;
        return io.vtable.fileSync(userdata, file);
    }
};

// ---- envelope: copied from run-verified application_work.zig:23-33 (Bot03 P1, 8/8) ----
// v5 (Bot02, ROOT-20261010T2137): one shared named Route type; two anonymous enums are distinct types in Zig.
const Route = enum { command, status };
fn call(app: *App, id: u8, route: Route) !Reply {
    return callUntil(app, id, route, std.Io.Clock.Timestamp.now(io, .awake).addDuration(.{ .clock = .awake, .raw = .fromSeconds(10) }));
}
fn callUntil(app: *App, id: u8, route: Route, deadline: std.Io.Clock.Timestamp) !Reply {
    var arena = std.heap.ArenaAllocator.init(a);
    defer arena.deinit();
    const aa = arena.allocator();
    const body = if (route == .status) "{}" else try std.fmt.allocPrint(aa,
        "{{\"protocol\":\"{s}\",\"store_id\":\"{s}\",\"receipt_epoch\":\"1\",\"session_id\":\"{s}\",\"request_id\":\"{s}\",\"branch_id\":\"1\",\"operation\":\"backup\",\"arguments\":{{}}}}",
        .{ r.product_contracts.protocol, std.fmt.bytesToHex((try app.database.status()).store_id, .lower), std.fmt.bytesToHex(app.session_id, .lower), std.fmt.bytesToHex([_]u8{id} ** 16, .lower) });
    const response = try App.dispatch(app, .{ .allocator = aa, .io = io, .body = body,
        .deadline = deadline,
        .route = if (route == .status) .status else .command, .principal_id = "owner", .can_write = true });
    return std.json.parseFromSlice(std.json.Value, a, response.body, .{ .allocate = .alloc_always });
}

const Counters = struct { failures: u64, last_generation: u64, last_error: []const u8 };
/// Wire status (application.zig:1324-1330) must agree with the struct fields.
fn counters(app: *App) !Counters {
    const reply = try call(app, 0xee, .status);
    defer reply.deinit();
    try std.testing.expect(reply.value.object.get("ok").?.bool);
    const cp = reply.value.object.get("result").?.object.get("checkpoint").?.object;
    const wire_failures = try std.fmt.parseInt(u64, cp.get("publish_failures").?.string, 10);
    const wire_generation = try std.fmt.parseInt(u64, cp.get("last_generation").?.string, 10);
    try std.testing.expectEqual(app.checkpoint_publish_failures, wire_failures);
    try std.testing.expectEqual(app.checkpoint_last_generation, wire_generation);
    try std.testing.expectEqualStrings(app.checkpoint_publish_last_error[0..app.checkpoint_publish_last_error_len], cp.get("last_error").?.string);
    return .{ .failures = wire_failures, .last_generation = wire_generation, .last_error = app.checkpoint_publish_last_error[0..app.checkpoint_publish_last_error_len] };
}

fn digest(dir: std.Io.Dir, name: []const u8) ![32]u8 {
    const file = try dir.openFile(io, name, .{ .follow_symlinks = false });
    defer file.close(io);
    const stat = try file.stat(io);
    var hash = std.crypto.hash.sha2.Sha256.init(.{});
    var offset: u64 = 0; var buffer: [4096]u8 = undefined;
    while (offset < stat.size) {
        const n = try file.readPositionalAll(io, buffer[0..@intCast(@min(buffer.len, stat.size - offset))], offset);
        if (n == 0) return error.ShortRead;
        hash.update(buffer[0..n]); offset += n;
    }
    var out: [32]u8 = undefined; hash.final(&out); return out;
}

const Fixture = struct {
    tmp: std.testing.TmpDir, db: Database, profile: std.Io.Dir, recovery: r.service_recovery.Recovery, app: App,
    fn init(self: *Fixture) !void {
        self.tmp = std.testing.tmpDir(.{});
        errdefer self.tmp.cleanup();
        self.db = try Database.open(a, io, self.tmp.dir, "store", .{ .journal = .{ .max_payload = 1024 * 1024, .max_log_bytes = 16 * 1024 * 1024 } });
        errdefer self.db.close();
        try r.service_profile.bootstrap(&self.db);
        self.profile = try self.tmp.dir.openDir(io, "store", .{ .iterate = true });
        errdefer self.profile.close(io);
        self.recovery = try r.service_recovery.Recovery.init(a, io, self.profile);
        // Periodic publication disabled so only the post-backup publish moves counters.
        self.app = .{ .database = &self.db, .session_id = .{8} ** 16, .recovery = &self.recovery, .checkpoint_options = .{ .enabled = false } };
    }
    fn deinit(self: *Fixture) void {
        self.db.io = io; Probe.reset(.none);
        self.recovery.deinit(); self.profile.close(io); self.db.close(); self.tmp.cleanup();
    }
    fn currentGeneration(self: *Fixture) !?u64 {
        const c = try checkpoint.tryReadCurrent(a, io, self.db.backend.wal.journal.dir) orelse return null;
        return c.generation;
    }
    fn backupOk(self: *Fixture, id: u8, expect_replayed: bool) ![38]u8 {
        const reply = try call(&self.app, id, .command);
        defer reply.deinit();
        try std.testing.expect(reply.value.object.get("ok").?.bool);
        const result = reply.value.object.get("result").?.object;
        try std.testing.expectEqual(expect_replayed, result.get("replayed").?.bool);
        // Wire never reports checkpoint publication on backup (application.zig:1260-1276).
        try std.testing.expect(result.get("checkpoint_publish") == null and result.get("checkpoint") == null);
        const artifact = result.get("manifest").?.object.get("artifact").?.string;
        var name: [38]u8 = undefined;
        if (artifact.len != name.len) return error.UnexpectedArtifactName;
        @memcpy(&name, artifact);
        return name;
    }
    fn backupUnknown(self: *Fixture, id: u8) !void {
        const reply = try call(&self.app, id, .command);
        defer reply.deinit();
        try std.testing.expect(!reply.value.object.get("ok").?.bool);
        const err = reply.value.object.get("error").?.object;
        try std.testing.expectEqualStrings("backup_publication_unknown", err.get("code").?.string);
        try std.testing.expect(!err.get("rejection_proven").?.bool);
        try std.testing.expect(reply.value.object.get("result") == null);
    }
    /// Seed: first backup publishes generation 1 with no fault; counters 0 / 1.
    fn seed(self: *Fixture) !void {
        _ = try self.backupOk(1, false);
        const c = try counters(&self.app);
        try std.testing.expectEqual(@as(u64, 0), c.failures);
        try std.testing.expectEqual(@as(u64, 1), c.last_generation);
        try std.testing.expectEqual(@as(?u64, 1), try self.currentGeneration());
    }
    fn armed(self: *Fixture, mode: Mode) void { Probe.reset(mode); self.db.io = Probe.ioFault(); }
    fn disarm(self: *Fixture) void { self.db.io = io; Probe.reset(.none); }
};


const deadline_budget_ms = 1500;
fn shortDeadline() std.Io.Clock.Timestamp {
    return std.Io.Clock.Timestamp.now(io, .awake).addDuration(.{ .clock = .awake, .raw = .fromMilliseconds(deadline_budget_ms) });
}
/// Arms `mode`, sets the spin to pass the deadline, sends backup `id` with that deadline and
/// requires the unknown wire reply (backup_publication_unknown, rejection_proven=false, no result).
fn backupPastDeadline(f: *Fixture, mode: Mode, id: u8) !void {
    const deadline = shortDeadline();
    f.armed(mode);
    Probe.spin_until = deadline.addDuration(.{ .clock = .awake, .raw = .fromMilliseconds(50) });
    const reply = try callUntil(&f.app, id, .command, deadline);
    defer reply.deinit();
    const fired = Probe.renames;
    f.disarm();
    try std.testing.expectEqual(@as(usize, 1), fired); // the publish really reached CURRENT
    try std.testing.expect(!reply.value.object.get("ok").?.bool);
    const err = reply.value.object.get("error").?.object;
    try std.testing.expectEqualStrings("backup_publication_unknown", err.get("code").?.string);
    try std.testing.expect(!err.get("rejection_proven").?.bool);
    try std.testing.expect(reply.value.object.get("result") == null);
}

// RDL-1: definite publication failure recorded before the deadline -> counted as failed once,
// last_error = the definite name, even though the wire says unknown. Replay never counts.
test "RDL-1 definite failure before deadline counts once as failed under an unknown reply" {
    var f: Fixture = undefined; try f.init(); defer f.deinit();
    try f.seed();
    try backupPastDeadline(&f, .rename_before_effect, 2);
    const after = try counters(&f.app);
    try std.testing.expectEqual(@as(u64, 1), after.failures);
    try std.testing.expectEqualStrings("checkpoint_not_selected_after_fence", after.last_error);
    try std.testing.expectEqual(@as(u64, 1), after.last_generation);
    try std.testing.expectEqual(@as(?u64, 1), try f.currentGeneration());
    const name = try f.backupOk(2, true); // capture was bound before the deadline: replay
    const replayed = try counters(&f.app);
    try std.testing.expectEqual(after.failures, replayed.failures);
    try std.testing.expectEqual(after.last_generation, replayed.last_generation);
    try std.testing.expectEqualStrings(after.last_error, replayed.last_error);
    _ = try digest(f.recovery.directory, &name);
}

// RDL-2 (control): unknown fence outcome with the same deadline setup -> +1 once, never +2.
// executeBound returns BackupPublicationUnknown, so `captured` never exists and only the drain counts.
test "RDL-2 fence unknown with an expired deadline counts exactly once, never twice" {
    var f: Fixture = undefined; try f.init(); defer f.deinit();
    try f.seed();
    try backupPastDeadline(&f, .syncs_fail_after_rename, 2);
    const after = try counters(&f.app);
    try std.testing.expectEqual(@as(u64, 1), after.failures);
    try std.testing.expect(after.last_error.len > 0);
    try std.testing.expect(!std.mem.eql(u8, after.last_error, "checkpoint_not_selected_after_fence"));
    try std.testing.expectEqual(@as(u64, 1), after.last_generation); // success never noted
    _ = try f.backupOk(2, true);
    const replayed = try counters(&f.app);
    try std.testing.expectEqual(after.failures, replayed.failures);
    try std.testing.expectEqualStrings(after.last_error, replayed.last_error);
}

// RDL-3 (Bot08-derived, same rule): definite success (own CURRENT fenced) before the deadline is
// noted as success; nothing is counted as failure although the wire says unknown.
test "RDL-3 definite success before deadline is noted and never counted as failure" {
    var f: Fixture = undefined; try f.init(); defer f.deinit();
    try f.seed();
    try backupPastDeadline(&f, .rename_effect_then_error, 2);
    const after = try counters(&f.app);
    try std.testing.expectEqual(@as(u64, 0), after.failures);
    try std.testing.expectEqualStrings("", after.last_error);
    try std.testing.expectEqual(@as(u64, 2), after.last_generation);
    try std.testing.expectEqual(@as(?u64, 2), try f.currentGeneration());
}
