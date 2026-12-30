//! Chapter 04 probe matrix, refusals, canonical record and measured Linux probe.
const std = @import("std");
const s = @import("subject");
const t = std.testing;
const a = t.allocator;
const options: s.Options = .{ .integrity = .verified };

// All injected operations are deterministic, including the clock. These FAT
// traits are deliberately NOT classification heuristics or extra receipt fields.
const Fake = struct {
    info: s.Facts = .{ .fs = "ext4", .rotational = false, .sector = .{ .logical = 512, .physical = 4096 }, .free_bytes = 123456789 },
    rename_ok: bool = true,
    slot_ok: bool = true,
    directory_ok: bool = true,
    lock_ok: bool = true,
    direct_ok: bool = true,
    dsync_ok: bool = true,
    reflink_ok: bool = true,
    small_ns: u64 = 100_000,
    batch_ns: [16]u64 = .{100_000} ** 16,
    fail_sync: ?usize = null,
    case_sensitive: bool = true,
    max_file_size: u64 = std.math.maxInt(u64),
    timestamp_quantum_ns: u64 = 1,
    queries: usize = 0,
    begins: usize = 0,
    ends: usize = 0,
    syncs: usize = 0,
    written: usize = 0,
    pub fn facts(self: *Fake) !s.Facts {
        self.queries += 1;
        return self.info;
    }
    pub fn begin(self: *Fake) !void {
        self.begins += 1;
    }
    pub fn end(self: *Fake) void {
        self.ends += 1;
    }
    pub fn lockProbe(self: *Fake) !bool {
        return self.lock_ok;
    }
    pub fn renameProbe(self: *Fake) !bool {
        return self.rename_ok;
    }
    pub fn slotProbe(self: *Fake) !bool {
        return self.slot_ok;
    }
    pub fn directorySync(self: *Fake) !bool {
        return self.directory_ok;
    }
    pub fn availability(self: *Fake, kind: enum { direct, dsync }) !bool {
        return if (kind == .direct) self.direct_ok else self.dsync_ok;
    }
    pub fn reflinkProbe(self: *Fake) !bool {
        return self.reflink_ok;
    }
    pub fn timedSync(self: *Fake, bytes: usize) !u64 {
        const i = self.syncs;
        self.syncs += 1;
        self.written += bytes;
        if (self.fail_sync == i) return error.InputOutput;
        return if (i == 0) self.small_ns else self.batch_ns[i - 1];
    }
};

fn expectMode(fake: *Fake, expected: s.Mode) !s.Result {
    const result = try s.probe(fake, options);
    try t.expectEqual(expected, result.mode);
    try t.expectEqual(@as(usize, 17), fake.syncs);
    try t.expectEqual(@as(usize, 64 * 1024 * 1024 + 4096), fake.written);
    try t.expectEqual(@as(usize, 1), fake.begins);
    try t.expectEqual(@as(usize, 1), fake.ends);
    return result;
}

test "normative substrate matrix and explicit removable media" {
    for ([_][]const u8{ "ext4", "xfs", "zfs", "btrfs", "apfs", "f2fs" }) |name| {
        var fake: Fake = .{};
        fake.info.fs = name;
        _ = try expectMode(&fake, .durable);
    }
    for ([_][]const u8{ "vfat", "fat32", "exfat" }) |name| {
        var fake: Fake = .{};
        fake.info.fs = name;
        _ = try expectMode(&fake, .best_effort);
    }
    for ([_]s.Media{ .sd, .usb, .removable }) |media| {
        var fake: Fake = .{};
        fake.info.media = media;
        _ = try expectMode(&fake, .best_effort);
    }
}

test "FAT-like no-case 4 GiB coarse-time fake is best effort" {
    var fake: Fake = .{ .case_sensitive = false, .max_file_size = (1 << 32) - 1, .timestamp_quantum_ns = 2_000_000_000 };
    fake.info.fs = "vfat";
    fake.directory_ok = false;
    _ = try expectMode(&fake, .best_effort);
    try t.expect(!fake.case_sensitive);
    try t.expectEqual(@as(u64, (1 << 32) - 1), fake.max_file_size);
}

test "rotational 50 us and any-device 20 us strict boundaries" {
    const cases = [_]struct { rotation: ?bool, small: u64, batch: u64, expected: s.Mode }{
        .{ .rotation = true, .small = 49_999, .batch = 100_000, .expected = .suspect },
        .{ .rotation = true, .small = 50_000, .batch = 20_000, .expected = .durable },
        .{ .rotation = false, .small = 1, .batch = 20_000, .expected = .durable },
        .{ .rotation = false, .small = 100_000, .batch = 19_999, .expected = .suspect },
        .{ .rotation = null, .small = 100_000, .batch = 19_999, .expected = .suspect },
    };
    for (cases) |c| {
        var fake: Fake = .{ .small_ns = c.small, .batch_ns = .{c.batch} ** 16 };
        fake.info.rotational = c.rotation;
        _ = try expectMode(&fake, c.expected);
    }
    var fat: Fake = .{ .batch_ns = .{19_999} ** 16 };
    fat.info.fs = "vfat";
    _ = try expectMode(&fat, .suspect); // suspicion takes precedence
}

test "p50 uses nearest rank and preserves sub-microsecond threshold evidence" {
    var e: s.Evidence = .{ .facts = .{ .fs = "ext4" }, .fsync_ok = true, .dir_fsync = true };
    e.batch_fsync_ns = .{ 100_000, 1, 100_000, 2, 100_000, 3, 100_000, 4, 100_000, 5, 100_000, 6, 100_000, 7, 100_000, 19_999 };
    try t.expectEqual(@as(u64, 19_999), e.fsyncP50Ns());
    try t.expectEqual(s.Mode.suspect, s.classify(e));
}

test "each refusal is typed and corrupt/read-only preflight has no writes" {
    var corrupt: Fake = .{};
    try t.expectError(error.Corrupt, s.probe(&corrupt, .{ .integrity = .damaged }));
    try t.expectEqual(@as(usize, 0), corrupt.queries);
    try t.expectEqual(@as(usize, 0), corrupt.begins);
    var ro: Fake = .{};
    ro.info.flags = 1;
    try t.expectError(error.ReadOnlyMount, s.probe(&ro, options));
    try t.expectEqual(@as(usize, 0), ro.begins);
    var conflict: Fake = .{ .lock_ok = false };
    try t.expectError(error.WriterConflict, s.probe(&conflict, options));
    try t.expectEqual(@as(usize, 1), conflict.ends);
    var publication: Fake = .{ .rename_ok = false, .slot_ok = false };
    try t.expectError(error.NoPublicationPrimitive, s.probe(&publication, options));
    try t.expectEqual(@as(usize, 1), publication.ends);
    var net_lock: Fake = .{ .lock_ok = false };
    net_lock.info.network = true;
    try t.expectError(error.NetworkLockFailed, s.probe(&net_lock, options));
    var net_sync: Fake = .{ .fail_sync = 1 };
    net_sync.info.network = true;
    try t.expectError(error.NetworkSyncFailed, s.probe(&net_sync, options));
    var net_liar: Fake = .{ .batch_ns = .{1} ** 16 };
    net_liar.info.network = true;
    try t.expectError(error.NetworkSyncFailed, s.probe(&net_liar, options));
}

test "network writes require both probes and read replicas permit failed locks/flush" {
    for ([_][]const u8{ "nfs", "smb", "9p" }) |name| {
        var fake: Fake = .{};
        fake.info.fs = name;
        fake.info.network = true;
        _ = try expectMode(&fake, .durable);
        var reader = fake;
        reader.lock_ok = false;
        reader.fail_sync = 0;
        reader.syncs = 0;
        const result = try s.probe(&reader, .{ .write_cell = false, .integrity = .verified });
        try t.expectEqual(s.Mode.best_effort, result.mode);
    }
}

test "either publication primitive suffices and accelerators are optional" {
    for ([_]bool{ false, true }) |rename| {
        var fake: Fake = .{ .rename_ok = rename, .slot_ok = !rename, .direct_ok = false, .dsync_ok = false, .reflink_ok = false };
        const result = try expectMode(&fake, .durable);
        try t.expect(!result.evidence.o_direct and !result.evidence.o_dsync and !result.evidence.reflink);
    }
}

test "failed file or directory sync cannot inherit durability from ext4 name" {
    for (0..17) |i| {
        var fake: Fake = .{ .fail_sync = i };
        const result = try expectMode(&fake, .best_effort);
        try t.expect(!result.evidence.fsync_ok);
    }
    var directory: Fake = .{ .directory_ok = false };
    _ = try expectMode(&directory, .best_effort);
}

test "suspect serve admission needs two law-receipt holders" {
    for (0..2) |holders| try t.expectError(error.InsufficientLawReceiptHolders, s.requireServe(.suspect, holders));
    try s.requireServe(.suspect, 2);
    try s.requireServe(.suspect, 3);
    try s.requireServe(.durable, 0);
    try s.requireServe(.best_effort, 0);
}

test "canonical bytes independent golden record and explicit unknown rotation" {
    var fake: Fake = .{};
    const result = try s.probe(&fake, options);
    const bytes = try result.encode(a);
    defer a.free(bytes);
    // Independent full byte oracle: aligned sorted-field head and three tails.
    const expected = [_]u8{
        1,    0,    0,    0, 0, 0, 0, 0, 0,  0, 0, 0, 0,  0, 0, 0,
        0x15, 0xcd, 0x5b, 7, 0, 0, 0, 0, 80, 0, 0, 0, 4,  0, 0, 0,
        100,  0,    0,    0, 0, 0, 0, 0, 1,  0, 0, 0, 0,  0, 0, 0,
        84,   0,    0,    0, 7, 0, 0, 0, 0,  1, 1, 1, 0,  0, 0, 0,
        91,   0,    0,    0, 1, 0, 0, 0, 96, 0, 0, 0, 16, 0, 0, 0,
    } ++ "ext4durable".* ++ .{ 0, 0, 0, 0, 0 } ++
        .{ 0, 2, 0, 0, 0, 0, 0, 0, 0, 16, 0, 0, 0, 0, 0, 0 };
    try t.expectEqualSlices(u8, &expected, bytes);
    var unknown = result.evidence;
    unknown.facts.rotational = null;
    const no_rotation = try s.encode(a, unknown);
    defer a.free(no_rotation);
    try t.expectEqualSlices(u8, &(.{0} ** 8), no_rotation[64..72]);
    unknown.facts.fs = "bad\nname";
    try t.expectError(error.InvalidFilesystemName, s.encode(a, unknown));
}

test "probe shape has exactly the normative sorted fields and content address" {
    var i: usize = 4;
    try t.expectEqualSlices(u8, &.{ 1, 11, 13, 0 }, s.shape[0..4]);
    const names = [_][]const u8{ "dir_fsync", "flags", "free_bytes", "fs", "fsync_us_p50", "lock_ok", "mode", "network", "o_direct", "reflink", "rename_atomic", "rotational", "sector" };
    for (names) |name| {
        const len = s.shape[i];
        i += 1;
        try t.expectEqualStrings(name, s.shape[i..][0..len]);
        i += len;
        const code = s.shape[i];
        i += 1;
        if (code == 8) {
            try t.expectEqual(@as(u8, 1), s.shape[i]);
            i += 1;
        }
        if (code == 11) { // two nested u64 fields
            try t.expectEqualSlices(u8, "\x02\x00\x07logical\x02\x08physical\x02", s.shape[i..]);
            i = s.shape.len;
        }
    }
    try t.expectEqual(s.shape.len, i);
    var h = std.crypto.hash.sha2.Sha256.init(.{});
    h.update("RURAL-SHAPE-1");
    h.update(s.shape);
    const address = s.shapeAddress();
    try t.expectEqualSlices(u8, &.{ 0x12, 0x20 }, address[0..2]);
    try t.expectEqualSlices(u8, &h.finalResult(), address[2..34]);
    try t.expectEqualSlices(u8, &.{ 0, 0 }, address[34..36]);
}

test "canonical replay is byte stable and changed observations stay visible" {
    var first: Fake = .{};
    var second = first;
    const r1 = try s.probe(&first, options);
    const r2 = try s.probe(&second, options);
    const b1 = try r1.encode(a);
    defer a.free(b1);
    const b2 = try r2.encode(a);
    defer a.free(b2);
    try t.expectEqualSlices(u8, b1, b2);
    var changed = r1.evidence;
    changed.facts.free_bytes += 1;
    const b3 = try s.encode(a, changed);
    defer a.free(b3);
    try t.expect(!std.mem.eql(u8, b1, b3));
    changed = r1.evidence;
    changed.batch_fsync_ns = .{101_000} ** 16;
    const b4 = try s.encode(a, changed);
    defer a.free(b4);
    try t.expect(!std.mem.eql(u8, b1, b4));
}

test "real build tmp directory twice: observations durations and canonical stability" {
    var tmp = t.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();
    var fs = try s.Filesystem.init(t.io, tmp.dir);
    defer fs.deinit();
    const start1 = std.Io.Clock.awake.now(t.io);
    const r1 = try s.probe(&fs, .{ .integrity = .new_store });
    const duration1 = start1.durationTo(std.Io.Clock.awake.now(t.io)).toNanoseconds();
    const start2 = std.Io.Clock.awake.now(t.io);
    const r2 = try s.probe(&fs, .{ .integrity = .new_store });
    const duration2 = start2.durationTo(std.Io.Clock.awake.now(t.io)).toNanoseconds();
    const b1 = try r1.encode(a);
    defer a.free(b1);
    const b2 = try r2.encode(a);
    defer a.free(b2);
    const replay = try r1.encode(a);
    defer a.free(replay);
    try t.expectEqualSlices(u8, b1, replay);
    try t.expectEqualStrings(r1.evidence.facts.fs, r2.evidence.facts.fs);
    try t.expectEqual(r1.evidence.facts.flags, r2.evidence.facts.flags);
    try t.expectEqual(r1.mode, r2.mode);
    try t.expect(r1.evidence.rename_atomic and r1.evidence.slot_write and r1.evidence.lock_ok);
    std.debug.print("\nreal fs={s} flags={x} sector={d}/{d} rotational={any} mode={s}\n", .{ r1.evidence.facts.fs, r1.evidence.facts.flags, r1.evidence.facts.sector.logical, r1.evidence.facts.sector.physical, r1.evidence.facts.rotational, r1.mode.stamp() });
    std.debug.print("real run1_ns={d} run2_ns={d} p50_1_ns={d} p50_2_ns={d} free1={d} free2={d} byte_equal={any}\n", .{ duration1, duration2, r1.evidence.fsyncP50Ns(), r2.evidence.fsyncP50Ns(), r1.evidence.facts.free_bytes, r2.evidence.facts.free_bytes, std.mem.eql(u8, b1, b2) });
    std.debug.print("datum1={x}\ndatum2={x}\n", .{ b1, b2 });
    // A law receipt preserves observations. Do not replace timings/free space
    // with constants merely to manufacture byte equality on an active device.
    var iterator = tmp.dir.iterate();
    var entries: usize = 0;
    while (try iterator.next(t.io)) |entry| {
        try t.expectEqualStrings("LOCK", entry.name);
        entries += 1;
    }
    try t.expectEqual(@as(usize, 1), entries);
}

test "real held writer lock refuses another adapter without disturbing owner" {
    var tmp = t.tmpDir(.{});
    defer tmp.cleanup();
    var first = try s.Filesystem.init(t.io, tmp.dir);
    defer first.deinit();
    var second = try s.Filesystem.init(t.io, tmp.dir);
    defer second.deinit();
    _ = try s.probe(&first, .{ .integrity = .new_store });
    try t.expectError(error.WriterConflict, s.probe(&second, .{ .integrity = .verified }));
    try t.expect(try first.lockProbe());
}

test "OS mount identity parser handles bind mounts and escaped paths" {
    const line = "91 28 8:1 /some\\040path /mount\\040point rw,nosuid shared:2 - nfs4 host:/export rw";
    try t.expectEqualStrings("nfs4", s.Filesystem.mountInfoType(line, 91).?);
    try t.expect(s.Filesystem.mountInfoType(line, 9) == null);
    try t.expect(s.Filesystem.mountInfoType("91 invalid", 91) == null);
    for ([_][]const u8{ "nfs", "nfs4", "cifs", "smb3", "9p", "fuse.sshfs", "ceph" }) |name| try t.expect(s.Filesystem.networkType(name));
    try t.expect(!s.Filesystem.networkType("ext4"));
    try t.expectEqualStrings("probe@1", s.receipt_kind);
    try t.expectEqual(.law, s.receipt_class);
}

test "real directory fsync handles O_PATH and preserves existing LOCK contents" {
    var tmp = t.tmpDir(.{});
    defer tmp.cleanup();
    const lock = try tmp.dir.createFile(t.io, "LOCK", .{ .read = true });
    defer lock.close(t.io);
    try lock.writePositionalAll(t.io, "existing-owner-metadata", 0);
    var fs = try s.Filesystem.init(t.io, tmp.dir);
    defer fs.deinit();
    try fs.begin();
    defer fs.end();
    try t.expect(try fs.directorySync());
    try t.expect(try fs.lockProbe());
    var bytes: ["existing-owner-metadata".len]u8 = undefined;
    try t.expectEqual(bytes.len, try lock.readPositionalAll(t.io, &bytes, 0));
    try t.expectEqualStrings("existing-owner-metadata", &bytes);
}
