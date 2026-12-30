//! Root test file for the substrate probe's volatile fact and storage tier.
//! It sits at src/ so the probe's module path stays inside src/.
const std = @import("std");
const probe = @import("storage/substrate_probe.zig");
const t = std.testing;

const memory_classes = [_][]const u8{ "tmpfs", "ramfs" };
const disk_classes = [_][]const u8{ "ext4", "xfs", "btrfs", "zfs", "f2fs", "vfat", "fat", "fat32", "exfat", "msdos", "overlay", "nfs", "smb", "9p", "fuse", "unknown" };

fn facts(fs: []const u8) probe.Facts {
    return .{ .fs = fs };
}
/// Evidence of a fully successful probe: only the filesystem class differs.
fn healthy(fs: []const u8) probe.Evidence {
    return .{
        .facts = .{ .fs = fs, .sector = .{ .logical = 512, .physical = 4096 }, .rotational = false, .media = .fixed, .free_bytes = 1 << 30 },
        .rename_atomic = true,
        .slot_write = true,
        .dir_fsync = true,
        .lock_ok = true,
        .fsync_ok = true,
        .small_fsync_ns = 900_000,
        .batch_fsync_ns = .{2_000_000} ** 16,
    };
}

test "volatile: tmpfs and ramfs are memory-only and hot" {
    for (memory_classes) |fs| {
        try t.expect(facts(fs).isVolatile());
        try t.expectEqual(probe.Tier.hot, facts(fs).tier());
        try t.expect(probe.volatileName(fs));
    }
}

test "volatile: every persistent or unidentified class is cold" {
    for (disk_classes) |fs| {
        try t.expect(!facts(fs).isVolatile());
        try t.expectEqual(probe.Tier.cold, facts(fs).tier());
    }
}

test "volatile: names match exactly; near misses are cold" {
    const near = [_][]const u8{ "", "TMPFS", "Tmpfs", "tmpfs ", " tmpfs", "tmpfs\x00", "tmp", "tmpfs2", "ram", "ramfs/", "devtmpfs", "rootfs" };
    for (near) |fs| try t.expect(!probe.volatileName(fs));
}

test "volatile: other facts never change the tier" {
    var f = facts("tmpfs");
    f.flags = 1;
    f.network = true;
    f.media = .usb;
    f.rotational = true;
    try t.expectEqual(probe.Tier.hot, f.tier());
    var d = facts("ext4");
    d.media = .removable;
    d.free_bytes = 0;
    try t.expectEqual(probe.Tier.cold, d.tier());
}

test "volatile: classification of memory classes stays best-effort" {
    for (memory_classes) |fs| try t.expectEqual(probe.Mode.best_effort, probe.classify(healthy(fs)));
    try t.expectEqual(probe.Mode.durable, probe.classify(healthy("ext4")));
    try t.expectEqual(probe.Mode.durable, probe.classify(healthy("xfs")));
}

test "volatile: stamps are byte-identical" {
    try t.expectEqualStrings("durable", probe.Mode.durable.stamp());
    try t.expectEqualStrings("durable-best-effort", probe.Mode.best_effort.stamp());
    try t.expectEqualStrings("durable-suspect", probe.Mode.suspect.stamp());
}

test "volatile: stamp round trip through an encoded datum is unchanged" {
    for ([_][]const u8{ "tmpfs", "ramfs", "ext4", "vfat" }) |fs| {
        const e = healthy(fs);
        const datum = try probe.encode(t.allocator, e);
        defer t.allocator.free(datum);
        try t.expectEqual(probe.classify(e), try probe.readStamp(datum));
    }
}

test "volatile: the encoded datum does not carry the derived fact" {
    // Same evidence, same bytes: the volatile fact is derived, never encoded.
    const a = try probe.encode(t.allocator, healthy("tmpfs"));
    defer t.allocator.free(a);
    const b = try probe.encode(t.allocator, healthy("tmpfs"));
    defer t.allocator.free(b);
    try t.expectEqualSlices(u8, a, b);
    // Golden from the probe before the volatile fact existed.
    var digest: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash(a, &digest, .{});
    try t.expectEqualStrings(golden_tmpfs_sha256, &std.fmt.bytesToHex(digest, .lower));
}
const golden_tmpfs_sha256 = "51dc0731250c3612688eff8debbdf205efdacc0ea00971d4f85145c72c1743cb";

test "volatile: hostile datums are refused by readStamp" {
    try t.expectError(error.Corrupt, probe.readStamp(""));
    try t.expectError(error.Corrupt, probe.readStamp(&([_]u8{0} ** 79)));
    var datum = [_]u8{0} ** 120;
    // Offset below the header.
    std.mem.writeInt(u32, datum[48..52], 79, .little);
    std.mem.writeInt(u32, datum[52..56], 7, .little);
    try t.expectError(error.Corrupt, probe.readStamp(&datum));
    // Offset past the end.
    std.mem.writeInt(u32, datum[48..52], 121, .little);
    try t.expectError(error.Corrupt, probe.readStamp(&datum));
    // Length past the end.
    std.mem.writeInt(u32, datum[48..52], 80, .little);
    std.mem.writeInt(u32, datum[52..56], 41, .little);
    try t.expectError(error.Corrupt, probe.readStamp(&datum));
    // Length overflow.
    std.mem.writeInt(u32, datum[52..56], std.math.maxInt(u32), .little);
    try t.expectError(error.Corrupt, probe.readStamp(&datum));
    // A volatile-sounding stamp is not a mode.
    @memcpy(datum[80..][0..8], "volatile");
    std.mem.writeInt(u32, datum[52..56], 8, .little);
    try t.expectError(error.Corrupt, probe.readStamp(&datum));
    // A stamp prefix is not a mode.
    @memcpy(datum[80..][0..7], "durable");
    std.mem.writeInt(u32, datum[52..56], 6, .little);
    try t.expectError(error.Corrupt, probe.readStamp(&datum));
}

test "volatile: random datums never panic and only valid stamps decode" {
    var prng = std.Random.DefaultPrng.init(0x1113);
    const r = prng.random();
    var buf: [256]u8 = undefined;
    var i: usize = 0;
    while (i < 4096) : (i += 1) {
        const n = r.uintAtMost(usize, buf.len);
        r.bytes(buf[0..n]);
        if (probe.readStamp(buf[0..n])) |mode| {
            const off = std.mem.readInt(u32, buf[48..52], .little);
            const len = std.mem.readInt(u32, buf[52..56], .little);
            try t.expectEqualStrings(mode.stamp(), buf[off..][0..len]);
        } else |err| try t.expectEqual(error.Corrupt, err);
    }
}

test "volatile: encode refuses hostile filesystem names before classifying" {
    for ([_][]const u8{ "", "tmp fs", "tmpfs\x00", "tmpfs\n", "a" ** 65 }) |fs| {
        try t.expectError(error.InvalidFilesystemName, probe.encode(t.allocator, healthy(fs)));
    }
}

test "volatile: the live probe reports a tier for the test directory" {
    if (@import("builtin").os.tag != .linux or @sizeOf(usize) != 8) return error.SkipZigTest;
    var tmp = t.tmpDir(.{});
    defer tmp.cleanup();
    var fs = try probe.Filesystem.init(t.io, tmp.dir);
    defer fs.deinit();
    const f = try fs.facts();
    try t.expectEqual(probe.volatileName(f.fs), f.isVolatile());
    try t.expectEqual(if (f.isVolatile()) probe.Tier.hot else probe.Tier.cold, f.tier());
}

test "volatile: /dev/shm is hot where it exists" {
    if (@import("builtin").os.tag != .linux or @sizeOf(usize) != 8) return error.SkipZigTest;
    var dir = std.Io.Dir.cwd().openDir(t.io, "/dev/shm", .{}) catch return error.SkipZigTest;
    defer dir.close(t.io);
    var fs = try probe.Filesystem.init(t.io, dir);
    defer fs.deinit();
    const f = try fs.facts();
    try t.expectEqualStrings("tmpfs", f.fs);
    try t.expectEqual(probe.Tier.hot, f.tier());
}
