//! Bot08 independent O9-APP Application-level oracles v2 (ROOT-20261010T1640). NOT compiled or run.
//! Supersedes v1 (o9_app_checkpoint_counter_oracles.zig 4762a44e, left unchanged).
//! Root rule applied (decisions/ROOT-20261010T1640.json sha256 737b5b45..., key "checkpoint"):
//!   "Validation/fence unknown increments checkpoint_publish_failures once for the failed
//!    logical publication, never both inner and outer increments; replay unchanged and
//!    never reports publication." and "Unknown I/O stays unknown; no C2 wire relabel in
//!    this unit."
//! Hence O9-N4 (fence sync unknown) at Application level = APP-3: counter +1 (NOT
//! unchanged), wire backup_publication_unknown, rejection_proven=false. O9-N3
//! (validation unknown) = APP-4: counter +1. O9-N1 = APP-1: +1 with
//! checkpoint_not_selected_after_fence. O9-N2 = APP-2: 0. A replay never increments.
//! The exact last_error label for the unknown case is not fixed by root; Bot02 C1 v2
//! uses "checkpoint_publication_unknown" (application.zig drainCheckpointUnknown). This
//! fixture asserts only that it is non-empty and differs from the success state.
//! Target: Bot02 C1 v2 candidate (reviews/Bot02/next-20261010T1640/candidate,
//! application.zig 02db93be, recovery.zig 7dd3117a) on HEAD fdaf3fe. EXPECTED TO PASS
//! on C1 v2 by static reading; APP-3/APP-4 were expected red on C1 v1 (ea096591).
//! APP-5 v2: success branch accepts the publication's own generation (2 or 3) so an
//! R-STUCK fix (Bot02 R-STUCK.md option A, gen 3) does not turn it red; never success
//! while CURRENT still names generation 1.
//! API provenance: O9-APP-API.json (f8732992); compile_unknowns listed there, not assumed.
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
    threadlocal var vtable: std.Io.VTable = undefined;
    fn reset(next: Mode) void { mode = next; failing = false; renames = 0; }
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
fn call(app: *App, id: u8, route: enum { command, status }) !Reply {
    var arena = std.heap.ArenaAllocator.init(a);
    defer arena.deinit();
    const aa = arena.allocator();
    const body = if (route == .status) "{}" else try std.fmt.allocPrint(aa,
        "{{\"protocol\":\"{s}\",\"store_id\":\"{s}\",\"receipt_epoch\":\"1\",\"session_id\":\"{s}\",\"request_id\":\"{s}\",\"branch_id\":\"1\",\"operation\":\"backup\",\"arguments\":{{}}}}",
        .{ r.product_contracts.protocol, std.fmt.bytesToHex((try app.database.status()).store_id, .lower), std.fmt.bytesToHex(app.session_id, .lower), std.fmt.bytesToHex([_]u8{id} ** 16, .lower) });
    const response = try App.dispatch(app, .{ .allocator = aa, .io = io, .body = body,
        .deadline = std.Io.Clock.Timestamp.now(io, .awake).addDuration(.{ .clock = .awake, .raw = .fromSeconds(10) }),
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

// APP-1: prior generation stays selected -> backup ok, failure counted exactly once.
test "O9-APP-1 prior generation after no-effect rename counts one failure; replay unchanged" {
    var f: Fixture = undefined; try f.init(); defer f.deinit();
    try f.seed();
    f.armed(.rename_before_effect);
    const name = try f.backupOk(2, false);
    const fired = Probe.renames;
    f.disarm();
    try std.testing.expectEqual(@as(usize, 1), fired);
    const after = try counters(&f.app);
    try std.testing.expectEqual(@as(u64, 1), after.failures);
    try std.testing.expectEqualStrings("checkpoint_not_selected_after_fence", after.last_error);
    try std.testing.expectEqual(@as(u64, 1), after.last_generation);
    try std.testing.expectEqual(@as(?u64, 1), try f.currentGeneration());
    const artifact = try digest(f.recovery.directory, &name);
    _ = try f.backupOk(2, true);
    const replayed = try counters(&f.app);
    try std.testing.expectEqual(after.failures, replayed.failures);
    try std.testing.expectEqual(after.last_generation, replayed.last_generation);
    try std.testing.expectEqualStrings("checkpoint_not_selected_after_fence", replayed.last_error);
    try std.testing.expectEqual(artifact, try digest(f.recovery.directory, &name));
}

// APP-2: rename error after effect -> own CURRENT fenced -> success, no failure counted.
test "O9-APP-2 took-effect rename error is success by identity; no failure counted" {
    var f: Fixture = undefined; try f.init(); defer f.deinit();
    try f.seed();
    f.armed(.rename_effect_then_error);
    _ = try f.backupOk(2, false);
    f.disarm();
    const after = try counters(&f.app);
    try std.testing.expectEqual(@as(u64, 0), after.failures);
    try std.testing.expectEqual(@as(u64, 2), after.last_generation);
    try std.testing.expectEqualStrings("", after.last_error);
    try std.testing.expectEqual(@as(?u64, 2), try f.currentGeneration());
}

// APP-3 (= O9-N4 at Application level): fence I/O unknown -> wire unknown, counter +1
// exactly once (root "checkpoint" rule), artifact kept, replay unchanged.
test "O9-APP-3 fence unknown is backup_publication_unknown and counts exactly one failure" {
    var f: Fixture = undefined; try f.init(); defer f.deinit();
    try f.seed();
    f.armed(.syncs_fail_after_rename);
    try f.backupUnknown(2);
    f.disarm();
    const after = try counters(&f.app);
    try std.testing.expectEqual(@as(u64, 1), after.failures); // N4: +1, once, never inner+outer
    try std.testing.expect(after.last_error.len > 0); // label owned by candidate, not root
    try std.testing.expectEqual(@as(u64, 1), after.last_generation); // success never noted
    const name = try f.backupOk(2, true); // artifact preserved: same id replays without recapture
    const replayed = try counters(&f.app);
    try std.testing.expectEqual(after.failures, replayed.failures);
    try std.testing.expectEqual(after.last_generation, replayed.last_generation);
    try std.testing.expectEqualStrings(after.last_error, replayed.last_error);
    _ = try digest(f.recovery.directory, &name);
}

// APP-4 (= O9-N3 at Application level): validation unknown (own CURRENT, corrupt
// manifest) -> same as APP-3 (+1 once); CURRENT not reverted.
test "O9-APP-4 validation unknown counts exactly one failure and keeps CURRENT" {
    var f: Fixture = undefined; try f.init(); defer f.deinit();
    try f.seed();
    f.armed(.rename_effect_then_corrupt_manifest);
    try f.backupUnknown(2);
    f.disarm();
    const after = try counters(&f.app);
    try std.testing.expectEqual(@as(u64, 1), after.failures); // N3: +1, once
    try std.testing.expect(after.last_error.len > 0);
    try std.testing.expectEqual(@as(u64, 1), after.last_generation);
    try std.testing.expectEqual(@as(?u64, 2), try f.currentGeneration());
    _ = try f.backupOk(2, true);
    try std.testing.expectEqual(after.failures, (try counters(&f.app)).failures);
}

// APP-5: old-generation follow-on (R-STUCK is a separate unit; no reclamation asserted).
// Contract-safe only: a later unfaulted backup either is a counted failure with the
// prior CURRENT, or a success for its own generation (2 or 3). Never success with CURRENT 1.
test "O9-APP-5 later backup after an orphaned generation never reports success for old CURRENT" {
    var f: Fixture = undefined; try f.init(); defer f.deinit();
    try f.seed();
    f.armed(.rename_before_effect);
    _ = try f.backupOk(2, false);
    f.disarm();
    const mid = try counters(&f.app);
    _ = try f.backupOk(3, false);
    const after = try counters(&f.app);
    if (after.failures == mid.failures) {
        try std.testing.expect(after.last_generation == 2 or after.last_generation == 3);
        try std.testing.expectEqual(@as(?u64, after.last_generation), try f.currentGeneration());
    } else {
        try std.testing.expectEqual(mid.failures + 1, after.failures);
        try std.testing.expectEqual(@as(u64, 1), after.last_generation);
        try std.testing.expectEqual(@as(?u64, 1), try f.currentGeneration());
    }
}
