//! Checkpoint identity fence tests (C1).
//! Post-backup checkpoint publish: success requires this call's exact
//! intended CURRENT. A valid prior generation is never success.
//! Faults are process-local Io hooks on database.io only; Recovery.io and
//! the backup artifact are unaffected. Not a power cut.
const std = @import("std");
const rural = @import("rural");
const recovery = rural.service_recovery;
const Database = rural.database.Database;
const io = std.testing.io;
const a = std.testing.allocator;
const options: rural.database.Options = .{ .journal = .{ .max_payload = 64 * 1024, .max_log_bytes = 1024 * 1024 } };

const Mode = enum { none, rename_fails_before_effect, rename_effect_then_error, directory_sync_fails_once };
const Probe = struct {
    threadlocal var mode: Mode = .none;
    threadlocal var armed: bool = false;
    threadlocal var fired: usize = 0;
    threadlocal var vtable: std.Io.VTable = undefined;
    fn reset(next: Mode) void { mode = next; armed = false; fired = 0; }
    fn ioFault() std.Io {
        var table = io.vtable.*;
        table.dirRename = rename;
        table.fileSync = sync;
        vtable = table;
        return .{ .userdata = io.userdata, .vtable = &vtable };
    }
    fn rename(userdata: ?*anyopaque, old_dir: std.Io.Dir, old_path: []const u8, new_dir: std.Io.Dir, new_path: []const u8) std.Io.Dir.RenameError!void {
        const current = std.mem.eql(u8, new_path, "CURRENT");
        if (current and mode == .rename_fails_before_effect) { fired += 1; return error.NoSpaceLeft; }
        try io.vtable.dirRename(userdata, old_dir, old_path, new_dir, new_path);
        if (current and mode == .rename_effect_then_error) { fired += 1; return error.SystemResources; }
        if (current and mode == .directory_sync_fails_once) armed = true;
    }
    fn sync(userdata: ?*anyopaque, file: std.Io.File) std.Io.File.SyncError!void {
        if (mode == .directory_sync_fails_once and armed) {
            const stat = file.stat(io) catch return error.InputOutput;
            if (stat.kind == .directory) { armed = false; fired += 1; return error.InputOutput; }
        }
        return io.vtable.fileSync(userdata, file);
    }
};

const Fixture = struct {
    tmp: std.testing.TmpDir, db: Database, profile: std.Io.Dir, owner: recovery.Recovery,
    fn init(self: *Fixture) !void {
        self.tmp = std.testing.tmpDir(.{});
        errdefer self.tmp.cleanup();
        self.db = try Database.open(a, io, self.tmp.dir, "source", options);
        errdefer self.db.close();
        self.profile = try self.tmp.dir.openDir(io, "source", .{ .iterate = true });
        errdefer self.profile.close(io);
        self.owner = try recovery.Recovery.init(a, io, self.profile);
    }
    fn deinit(self: *Fixture) void {
        self.db.io = io; Probe.reset(.none);
        self.owner.deinit(); self.profile.close(io); self.db.close(); self.tmp.cleanup();
    }
    fn generation(self: *Fixture) !?u64 {
        const current = try rural.checkpoint.tryReadCurrent(a, io, self.db.backend.wal.journal.dir) orelse return null;
        return current.generation;
    }
    /// First backup publishes generation 1 with no fault.
    fn seedGeneration1(self: *Fixture) !void {
        const first = try self.owner.execute(&self.db, .{1} ** 16);
        try std.testing.expect(!first.replayed);
        try std.testing.expect((first.checkpoint_publish orelse return error.PublishOutcomeMissing) == .ok);
        try std.testing.expectEqual(@as(?u64, 1), try self.generation());
    }
};

// O9 / C1(a): prior generation stays selected => failed, never ok.
test "C1a CURRENT rename failing before effect with a prior generation is not ok" {
    var f: Fixture = undefined; try f.init(); defer f.deinit();
    try f.seedGeneration1();
    Probe.reset(.rename_fails_before_effect); f.db.io = Probe.ioFault();
    const second = try f.owner.execute(&f.db, .{2} ** 16);
    f.db.io = io;
    try std.testing.expectEqual(@as(usize, 1), Probe.fired);
    try std.testing.expect(!second.replayed);
    const outcome = second.checkpoint_publish orelse return error.PublishOutcomeMissing;
    try std.testing.expect(outcome == .failed);
    try std.testing.expectEqualStrings("checkpoint_not_selected_after_fence", outcome.failed);
    try std.testing.expectEqual(@as(?u64, 1), try f.generation());
    // Backup artifact remains intact; replay keeps checkpoint_publish null.
    _ = try f.owner.directory.statFile(io, &second.name, .{});
    const replay = try f.owner.execute(&f.db, .{2} ** 16);
    try std.testing.expect(replay.replayed);
    try std.testing.expect(replay.checkpoint_publish == null);
}

// C1(b): rename took effect, publish dir-sync failed once, own fence succeeds => ok.
test "C1b own CURRENT after unresolved directory sync is ok only after fence" {
    var f: Fixture = undefined; try f.init(); defer f.deinit();
    try f.seedGeneration1();
    Probe.reset(.directory_sync_fails_once); f.db.io = Probe.ioFault();
    const second = try f.owner.execute(&f.db, .{2} ** 16);
    f.db.io = io;
    try std.testing.expectEqual(@as(usize, 1), Probe.fired);
    try std.testing.expect((second.checkpoint_publish orelse return error.PublishOutcomeMissing) == .ok);
    try std.testing.expectEqual(@as(?u64, 2), try f.generation());
}

// C1(c): rename reports an error but took effect => ok only through identity match.
test "C1c CURRENT rename error after effect is ok by exact identity" {
    var f: Fixture = undefined; try f.init(); defer f.deinit();
    try f.seedGeneration1();
    Probe.reset(.rename_effect_then_error); f.db.io = Probe.ioFault();
    const second = try f.owner.execute(&f.db, .{2} ** 16);
    f.db.io = io;
    try std.testing.expectEqual(@as(usize, 1), Probe.fired);
    try std.testing.expect((second.checkpoint_publish orelse return error.PublishOutcomeMissing) == .ok);
    try std.testing.expectEqual(@as(?u64, 2), try f.generation());
}

// Preserved branch: no prior CURRENT and rename fails before effect => absent.
test "C1d first publish rename failure keeps checkpoint_absent_after_fence" {
    var f: Fixture = undefined; try f.init(); defer f.deinit();
    Probe.reset(.rename_fails_before_effect); f.db.io = Probe.ioFault();
    const first = try f.owner.execute(&f.db, .{1} ** 16);
    f.db.io = io;
    const outcome = first.checkpoint_publish orelse return error.PublishOutcomeMissing;
    try std.testing.expect(outcome == .failed);
    try std.testing.expectEqualStrings("checkpoint_absent_after_fence", outcome.failed);
    try std.testing.expectEqual(@as(?u64, null), try f.generation());
}
