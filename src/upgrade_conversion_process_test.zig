//! RU-18 program-death supplement. The observer retains the acknowledged
//! cut outside either store. SIGKILL leaves the operating-system cache alive.
const std = @import("std");
const builtin = @import("builtin");
const conversion = @import("storage/upgrade_conversion.zig");
const legacy = @import("storage/grove_format.zig");
const fixture = @import("upgrade_conversion_test.zig");
const Io = std.Io;
const e = std.testing;
const a = e.allocator;
const io = e.io;

const child_env = "RURAL_RU18_PROCESS_TRIAL";
const token_env = "RURAL_RU18_PROCESS_NONCE";
const proof_file = "ru18-process-proof";
const target = "published";
const staging_prefix = ".rural-conversion-";
const nonce_len = 32;
const proof_len = nonce_len + 2 + 32 + 2 * @sizeOf(legacy.Hash);

const Mode = enum(u8) {
    migration = 1,
    rollback = 2,

    fn source(self: Mode) []const u8 {
        return switch (self) {
            .migration => "source",
            .rollback => "upgrade",
        };
    }

    fn encoding(self: Mode) conversion.Encoding {
        return switch (self) {
            .migration => .predecessor,
            .rollback => .converted,
        };
    }

    fn run(self: Mode, parent: Io.Dir, cut: conversion.Cut, hook: conversion.Hook) !conversion.Cut {
        return switch (self) {
            .migration => conversion.convert(a, io, parent, self.source(), target, cut, hook),
            .rollback => conversion.rollbackCopy(a, io, parent, self.source(), target, cut, hook),
        };
    }
};

const Acknowledgment = struct {
    nonce: [nonce_len]u8,
    mode: Mode,
    step: conversion.Step,
    cut: conversion.Cut,
    receipt: legacy.Hash,
    object: legacy.Hash,

    fn bytes(self: Acknowledgment) [proof_len]u8 {
        return self.nonce ++ [2]u8{ @intFromEnum(self.mode), @intFromEnum(self.step) } ++
            self.cut.retained ++ self.receipt ++ self.object;
    }

    fn save(self: Acknowledgment, parent: Io.Dir) !void {
        const file = try parent.createFile(io, proof_file, .{ .exclusive = true, .permissions = .fromMode(0o600) });
        defer file.close(io);
        try file.writePositionalAll(io, &self.bytes(), 0);
        try file.sync(io);
        const dir = try parent.openFile(io, ".", .{ .allow_directory = true });
        defer dir.close(io);
        try dir.sync(io);
    }

    fn load(parent: Io.Dir, token: []const u8, mode: Mode, step: conversion.Step) !Acknowledgment {
        const file = try parent.openFile(io, proof_file, .{ .follow_symlinks = false, .allow_directory = false });
        defer file.close(io);
        const status = try file.stat(io);
        if (status.kind != .file or status.nlink != 1 or status.size != proof_len) return error.InvalidTestProof;
        var raw: [proof_len + 1]u8 = undefined;
        if (try file.readPositionalAll(io, &raw, 0) != proof_len) return error.InvalidTestProof;
        if (!std.mem.eql(u8, token, raw[0..nonce_len]) or raw[32] != @intFromEnum(mode) or raw[33] != @intFromEnum(step))
            return error.InvalidTestProof;
        return .{
            .nonce = raw[0..nonce_len].*,
            .mode = mode,
            .step = step,
            .cut = .{ .encoding = mode.encoding(), .retained = raw[34..66].* },
            .receipt = raw[66..100].*,
            .object = raw[100..134].*,
        };
    }
};

const Crash = struct {
    proof: Acknowledgment,
    trial: []const u8,

    fn visit(context: *anyopaque, step: conversion.Step) !void {
        const self: *const Crash = @ptrCast(@alignCast(context));
        if (step != self.proof.step) return;
        try Io.File.stdout().writeStreamingAll(io, self.trial);
        try std.posix.raise(.KILL);
        return error.SigkillDidNotTerminate;
    }
};

fn child(trial: []const u8) !void {
    var parts = std.mem.splitScalar(u8, trial, '/');
    const mode = std.meta.stringToEnum(Mode, parts.next().?) orelse return error.InvalidTestMode;
    const step = std.meta.stringToEnum(conversion.Step, parts.next() orelse return error.InvalidTestCut) orelse return error.InvalidTestCut;
    if (parts.next() != null) return error.InvalidTestCut;
    const token = e.environ.getPosix(token_env) orelse return error.MissingTestNonce;
    const parent = Io.Dir.cwd();
    var crash: Crash = .{ .proof = try Acknowledgment.load(parent, token, mode, step), .trial = trial };
    _ = try mode.run(parent, crash.proof.cut, .{ .context = &crash, .visit = Crash.visit });
    return error.MissedConversionCut;
}

fn killAt(exe: []const u8, parent: Io.Dir, expected: Acknowledgment) !void {
    var trial_buffer: [64]u8 = undefined;
    const trial = try std.fmt.bufPrint(&trial_buffer, "{s}/{s}", .{ @tagName(expected.mode), @tagName(expected.step) });
    var env = std.process.Environ.Map.init(a);
    defer env.deinit();
    try env.put(child_env, trial);
    try env.put(token_env, &expected.nonce);
    const result = try std.process.run(a, io, .{
        .argv = &.{exe},
        .cwd = .{ .dir = parent },
        .environ_map = &env,
        .stdout_limit = .limited(128),
        .stderr_limit = .limited(16 << 10),
        .timeout = .{ .duration = .{ .raw = .fromSeconds(30), .clock = .awake } },
    });
    defer a.free(result.stdout);
    defer a.free(result.stderr);
    errdefer std.debug.print("upgrade process {s}: {s}\n", .{ trial, result.stderr });
    try e.expectEqual(std.process.Child.Term{ .signal = .KILL }, result.term);
    try e.expectEqualStrings(trial, result.stdout);
}

const metadata_paths = [_][]const u8{ "FORMAT", "log/local/COMMIT.A", "log/local/COMMIT.B" };
const Metadata = [metadata_paths.len][]u8;

fn readMetadata(parent: Io.Dir, leaf: []const u8) !Metadata {
    const dir = try parent.openDir(io, leaf, .{ .follow_symlinks = false });
    defer dir.close(io);
    var result: Metadata = undefined;
    var count: usize = 0;
    errdefer for (result[0..count]) |raw| a.free(raw);
    for (metadata_paths, &result) |name, *raw| {
        raw.* = try dir.readFileAlloc(io, name, a, .limited(1024));
        count += 1;
    }
    return result;
}

fn freeMetadata(values: Metadata) void {
    for (values) |raw| a.free(raw);
}

fn expectMetadata(parent: Io.Dir, leaf: []const u8, original: Metadata, encoding: conversion.Encoding, reencoded: bool) !void {
    const current = try readMetadata(parent, leaf);
    defer freeMetadata(current);
    const version: u16 = switch (encoding) {
        .predecessor => 2,
        .converted => 4,
    };
    for (current, original) |raw, old| {
        try e.expectEqual(old.len, raw.len);
        if (raw.len < 48) return error.MalformedMetadata;
        try e.expectEqual(version, std.mem.readInt(u16, raw[8..10], .little));
        if (reencoded) {
            // Derive the promised byte-for-byte transition without using
            // the converter's encoder or accepting a different commit slot.
            const expected = try a.dupe(u8, old);
            defer a.free(expected);
            std.mem.writeInt(u16, expected[8..10], version, .little);
            var digest: [32]u8 = undefined;
            std.crypto.hash.sha2.Sha256.hash(expected[0 .. expected.len - digest.len], &digest, .{});
            @memcpy(expected[expected.len - digest.len ..], &digest);
            try e.expectEqualSlices(u8, expected, raw);
        } else try e.expectEqualSlices(u8, old, raw);
    }
    if (encoding == .converted) {
        try e.expectError(error.UnsupportedVersion, legacy.decodeFormat(a, current[0]));
        for (current[1..]) |slot| try e.expectError(error.UnsupportedVersion, legacy.decodeCommitSlot(a, slot));
    }
}

fn expectStaging(parent: Io.Dir, expected: usize) !void {
    // The test parent may only be a path handle (O_PATH on Linux).
    // Get a fresh directory stream for each independent observation.
    const listing = try parent.openDir(io, ".", .{ .iterate = true, .follow_symlinks = false });
    defer listing.close(io);
    var entries = listing.iterate();
    var count: usize = 0;
    while (try entries.next(io)) |entry| {
        if (!std.mem.startsWith(u8, entry.name, staging_prefix)) continue;
        try e.expectEqual(Io.File.Kind.directory, entry.kind);
        count += 1;
    }
    try e.expectEqual(expected, count);
}

fn expectSource(tmp: *const e.TmpDir, acknowledgment: Acknowledgment, original: Metadata) !void {
    const mode = acknowledgment.mode;
    try e.expectEqual(acknowledgment.cut, try fixture.inspect(tmp.dir, mode.source(), mode.encoding()));
    switch (mode) {
        .migration => try fixture.expectPredecessorTwoReceipts(tmp, mode.source(), acknowledgment.receipt, acknowledgment.object),
        .rollback => {
            try fixture.expectPredecessorRefused(tmp, mode.source());
            try fixture.expectTwoReceipts(tmp.dir, mode.source(), acknowledgment.cut, acknowledgment.receipt, acknowledgment.object);
        },
    }
    try expectMetadata(tmp.dir, mode.source(), original, mode.encoding(), false);
}

fn expectTarget(tmp: *const e.TmpDir, acknowledgment: Acknowledgment, original: Metadata) !conversion.Cut {
    const expected: conversion.Cut = .{ .encoding = .converted, .retained = acknowledgment.cut.retained };
    try e.expectEqual(expected, try fixture.inspect(tmp.dir, target, .converted));
    try fixture.expectPredecessorRefused(tmp, target);
    try fixture.expectTwoReceipts(tmp.dir, target, expected, acknowledgment.receipt, acknowledgment.object);
    try expectMetadata(tmp.dir, target, original, .converted, acknowledgment.mode == .migration);
    return expected;
}

fn runTrial(exe: []const u8, mode: Mode, step: conversion.Step) !void {
    var tmp = e.tmpDir(.{});
    defer tmp.cleanup();
    const object = try fixture.prepare(&tmp);
    const row = switch (mode) {
        .migration => try fixture.acknowledgePredecessorSuffix(&tmp, "source", object),
        .rollback => blk: {
            const predecessor = try fixture.inspect(tmp.dir, "source", .predecessor);
            const first = try conversion.convert(a, io, tmp.dir, "source", mode.source(), predecessor, null);
            break :blk try fixture.acknowledgeConvertedSuffix(tmp.dir, mode.source(), first, object);
        },
    };
    const source = try fixture.inspect(tmp.dir, mode.source(), mode.encoding());
    const original = try readMetadata(tmp.dir, mode.source());
    defer freeMetadata(original);
    var nonce: [nonce_len / 2]u8 = undefined;
    try io.randomSecure(&nonce);
    const acknowledgment: Acknowledgment = .{
        .nonce = std.fmt.bytesToHex(nonce, .lower),
        .mode = mode,
        .step = step,
        .cut = source,
        .receipt = row,
        .object = object,
    };
    try acknowledgment.save(tmp.dir);
    try killAt(exe, tmp.dir, acknowledgment);
    const reopened = try Acknowledgment.load(tmp.dir, &acknowledgment.nonce, mode, step);
    try e.expectEqualDeep(acknowledgment, reopened);

    try expectSource(&tmp, reopened, original);
    const published = step == .installed or step == .parent_synced;
    const abandoned: usize = if (published or step == .source_verified) 0 else 1;
    try expectStaging(tmp.dir, abandoned);
    if (published) {
        _ = try expectTarget(&tmp, reopened, original);
    } else {
        try fixture.expectNoTarget(tmp.dir, target);
        const retried = try mode.run(tmp.dir, reopened.cut, null);
        try e.expectEqual(retried, try expectTarget(&tmp, reopened, original));
    }
    try e.expectError(error.PathAlreadyExists, mode.run(tmp.dir, reopened.cut, null));
    _ = try expectTarget(&tmp, reopened, original);
    try expectSource(&tmp, reopened, original);
    try expectStaging(tmp.dir, abandoned);
}

test "RU-18 process SIGKILL across migration and rollback preserves the acknowledged store" {
    if (comptime !builtin.link_libc or (builtin.os.tag != .linux and builtin.os.tag != .macos)) return error.SkipZigTest;
    if (e.environ.getPosix(child_env)) |tag| return child(tag);
    const exe = try std.process.executablePathAlloc(io, a);
    defer a.free(exe);
    var kills: usize = 0;
    for (std.enums.values(Mode)) |mode| {
        for (std.enums.values(conversion.Step)) |step| {
            errdefer std.debug.print("checking RU-18 process {s}/{s}\n", .{ @tagName(mode), @tagName(step) });
            try runTrial(exe, mode, step);
            kills += 1;
        }
    }
    try e.expectEqual(@as(usize, 14), kills);
}
