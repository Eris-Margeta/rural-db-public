//! Bot08 independent C1/O9 negative oracles (ROOT-20261010T1303). NOT compiled or run.
//! Target: Bot02 C1 candidate (recovery.zig a62e862c, checkpoint.zig b879f05e,
//! database.zig 082ef025) composed with the retained R1 pin. Recovery-level only.
//! Faults are process-local Io hooks on database.io; Recovery.io and the backup
//! artifact path are unhooked. Not a power cut. Application counters/wire: see
//! C1-O9-ORACLES.json O9-APP (spec only).
//! Contract (decisions ROOT-20261010T1303 "checkpoint"): .ok requires the full
//! intended CURRENT (store_id, generation, manifest_sha256), validation and the
//! sync fence. Prior or foreign CURRENT is never .ok. Unknown I/O stays unknown.
const std = @import("std");
const rural = @import("rural");
const recovery = rural.service_recovery;
const checkpoint = rural.checkpoint;
const Database = rural.database.Database;
const io = std.testing.io;
const a = std.testing.allocator;
const options: rural.database.Options = .{ .journal = .{ .max_payload = 64 * 1024, .max_log_bytes = 1024 * 1024 } };

const Mode = enum {
    none,
    /// CURRENT rename fails with no effect (prior generation stays selected).
    rename_before_effect,
    /// rename takes effect, then CURRENT is replaced by a checksum-valid Current
    /// with the same store and generation but a different manifest_sha256.
    rename_effect_then_foreign_current,
    /// rename takes effect, then the intended generation manifest is corrupted.
    rename_effect_then_corrupt_manifest,
    /// rename takes effect; every later sync on database.io fails (publish
    /// directory sync and the whole recovery fence).
    syncs_fail_after_rename,
};
const Probe = struct {
    threadlocal var mode: Mode = .none;
    threadlocal var failing: bool = false;
    threadlocal var renames: usize = 0;
    threadlocal var sync_failures: usize = 0;
    threadlocal var vtable: std.Io.VTable = undefined;
    fn reset(next: Mode) void { mode = next; failing = false; renames = 0; sync_failures = 0; }
    fn ioFault() std.Io {
        var table = io.vtable.*;
        table.dirRename = rename;
        table.fileSync = sync;
        vtable = table;
        return .{ .userdata = io.userdata, .vtable = &vtable };
    }
    fn rename(userdata: ?*anyopaque, old_dir: std.Io.Dir, old_path: []const u8, new_dir: std.Io.Dir, new_path: []const u8) std.Io.Dir.RenameError!void {
        if (!std.mem.eql(u8, new_path, "CURRENT")) return io.vtable.dirRename(userdata, old_dir, old_path, new_dir, new_path);
        renames += 1;
        switch (mode) {
            .none => return io.vtable.dirRename(userdata, old_dir, old_path, new_dir, new_path),
            .rename_before_effect => return error.NoSpaceLeft,
            .rename_effect_then_foreign_current => {
                try io.vtable.dirRename(userdata, old_dir, old_path, new_dir, new_path);
                const own = (checkpoint.tryReadCurrent(a, io, new_dir) catch return error.SystemResources) orelse return error.SystemResources;
                var foreign = own; foreign.manifest_sha256[0] ^= 0xff;
                const bytes = checkpoint.encodeCurrent(foreign);
                const file = new_dir.createFile(io, "CURRENT", .{ .truncate = true }) catch return error.SystemResources;
                defer file.close(io);
                file.writePositionalAll(io, &bytes, 0) catch return error.SystemResources;
                return error.SystemResources;
            },
            .rename_effect_then_corrupt_manifest => {
                try io.vtable.dirRename(userdata, old_dir, old_path, new_dir, new_path);
                const own = (checkpoint.tryReadCurrent(a, io, new_dir) catch return error.SystemResources) orelse return error.SystemResources;
                const name = checkpoint.generationName("manifest-", own.generation);
                const file = new_dir.openFile(io, &name, .{ .mode = .read_write }) catch return error.SystemResources;
                defer file.close(io);
                file.writePositionalAll(io, &[_]u8{0xff}, 0) catch return error.SystemResources;
                return error.SystemResources;
            },
            .syncs_fail_after_rename => {
                try io.vtable.dirRename(userdata, old_dir, old_path, new_dir, new_path);
                failing = true;
            },
        }
    }
    fn sync(userdata: ?*anyopaque, file: std.Io.File) std.Io.File.SyncError!void {
        if (failing) { sync_failures += 1; return error.InputOutput; }
        return io.vtable.fileSync(userdata, file);
    }
};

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
    fn journalDir(self: *Fixture) std.Io.Dir { return self.db.backend.wal.journal.dir; }
    fn current(self: *Fixture) !?checkpoint.Current { return checkpoint.tryReadCurrent(a, io, self.journalDir()); }
    fn seedGeneration1(self: *Fixture) !checkpoint.Current {
        const first = try self.owner.execute(&self.db, .{1} ** 16);
        try std.testing.expect(!first.replayed);
        try std.testing.expect((first.checkpoint_publish orelse return error.PublishOutcomeMissing) == .ok);
        const selected = (try self.current()) orelse return error.MissingCurrent;
        try std.testing.expectEqual(@as(u64, 1), selected.generation);
        return selected;
    }
    /// Common retention tail: artifact bytes unchanged, replay is null and changes no CURRENT.
    fn expectRetainedAndReplayNull(self: *Fixture, id: [16]u8, name: []const u8, artifact: [32]u8) !void {
        const before = try self.current();
        const replay = try self.owner.execute(&self.db, id);
        try std.testing.expect(replay.replayed);
        try std.testing.expect(replay.checkpoint_publish == null);
        try std.testing.expectEqual(artifact, try digest(self.owner.directory, name));
        try std.testing.expect(std.meta.eql(before, try self.current()));
    }
};

// N1: prior CURRENT stays selected => .failed with the exact prior identity retained.
test "O9-N1 prior generation after no-effect CURRENT rename is failed, never ok" {
    var f: Fixture = undefined; try f.init(); defer f.deinit();
    const prior = try f.seedGeneration1();
    const prior_bytes = try digest(f.journalDir(), "CURRENT");
    Probe.reset(.rename_before_effect); f.db.io = Probe.ioFault();
    const second = try f.owner.execute(&f.db, .{2} ** 16);
    f.db.io = io;
    try std.testing.expectEqual(@as(usize, 1), Probe.renames);
    const outcome = second.checkpoint_publish orelse return error.PublishOutcomeMissing;
    try std.testing.expect(outcome == .failed);
    try std.testing.expectEqualStrings("checkpoint_not_selected_after_fence", outcome.failed);
    // Full identity, not just generation: the prior CURRENT bytes are unchanged.
    try std.testing.expect(std.meta.eql(@as(?checkpoint.Current, prior), try f.current()));
    try std.testing.expectEqual(prior_bytes, try digest(f.journalDir(), "CURRENT"));
    const artifact = try digest(f.owner.directory, &second.name);
    try f.expectRetainedAndReplayNull(.{2} ** 16, &second.name, artifact);
}

// N2: same store and generation, different manifest_sha256 => not this call's CURRENT.
test "O9-N2 foreign CURRENT with matching generation is never ok" {
    var f: Fixture = undefined; try f.init(); defer f.deinit();
    _ = try f.seedGeneration1();
    Probe.reset(.rename_effect_then_foreign_current); f.db.io = Probe.ioFault();
    const result = f.owner.execute(&f.db, .{2} ** 16);
    f.db.io = io;
    try std.testing.expectEqual(@as(usize, 1), Probe.renames);
    if (result) |second| {
        const outcome = second.checkpoint_publish orelse return error.PublishOutcomeMissing;
        try std.testing.expect(outcome == .failed);
        try std.testing.expectEqualStrings("checkpoint_not_selected_after_fence", outcome.failed);
        const artifact = try digest(f.owner.directory, &second.name);
        try f.expectRetainedAndReplayNull(.{2} ** 16, &second.name, artifact);
    } else |err| {
        // Fence sync of a foreign generation's leaves may fail: still unknown, never ok.
        try std.testing.expectEqual(error.BackupPublicationUnknown, err);
    }
    const now = (try f.current()) orelse return error.MissingCurrent;
    try std.testing.expectEqual(@as(u64, 2), now.generation); // foreign CURRENT left in place, not repaired
}

// N3: own CURRENT selected but its manifest fails validation => unknown, not ok, not failed.
test "O9-N3 own CURRENT with invalid manifest stays BackupPublicationUnknown" {
    var f: Fixture = undefined; try f.init(); defer f.deinit();
    _ = try f.seedGeneration1();
    Probe.reset(.rename_effect_then_corrupt_manifest); f.db.io = Probe.ioFault();
    try std.testing.expectError(error.BackupPublicationUnknown, f.owner.execute(&f.db, .{2} ** 16));
    f.db.io = io;
    try std.testing.expectEqual(@as(usize, 1), Probe.renames);
    // Artifact was created before publish and is not undone; same id replays with null.
    const replay = try f.owner.execute(&f.db, .{2} ** 16);
    try std.testing.expect(replay.replayed);
    try std.testing.expect(replay.checkpoint_publish == null);
    const now = (try f.current()) orelse return error.MissingCurrent;
    try std.testing.expectEqual(@as(u64, 2), now.generation); // not reverted
}

// N4: fence I/O error after the own rename => unknown, never ok; artifact retained.
test "O9-N4 recovery fence sync error stays BackupPublicationUnknown" {
    var f: Fixture = undefined; try f.init(); defer f.deinit();
    _ = try f.seedGeneration1();
    Probe.reset(.syncs_fail_after_rename); f.db.io = Probe.ioFault();
    try std.testing.expectError(error.BackupPublicationUnknown, f.owner.execute(&f.db, .{2} ** 16));
    f.db.io = io; Probe.failing = false;
    try std.testing.expect(Probe.sync_failures >= 2); // publish dir sync + first fence sync
    const replay = try f.owner.execute(&f.db, .{2} ** 16);
    try std.testing.expect(replay.replayed);
    try std.testing.expect(replay.checkpoint_publish == null);
}

// N5: after N1, a later unfaulted backup may only report ok for its own durable CURRENT.
// Static prediction (C1-O9-ORACLES.json R-STUCK): generation-2 leaves from N1 make
// renamePreserve fail with PathAlreadyExists, so this is .failed on HEAD and C1.
test "O9-N5 later publish after a failed generation is ok only with its own CURRENT" {
    var f: Fixture = undefined; try f.init(); defer f.deinit();
    const prior = try f.seedGeneration1();
    Probe.reset(.rename_before_effect); f.db.io = Probe.ioFault();
    _ = try f.owner.execute(&f.db, .{2} ** 16);
    f.db.io = io; Probe.reset(.none);
    const third = try f.owner.execute(&f.db, .{3} ** 16);
    const outcome = third.checkpoint_publish orelse return error.PublishOutcomeMissing;
    const now = (try f.current()) orelse return error.MissingCurrent;
    switch (outcome) {
        .ok => {
            try std.testing.expectEqual(@as(u64, 2), now.generation);
            try checkpoint.verifySelectedManifest(a, io, f.journalDir(), now);
        },
        .failed => try std.testing.expect(std.meta.eql(prior, now)),
    }
}
