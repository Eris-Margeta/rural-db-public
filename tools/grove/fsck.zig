//! Offline GROVE maintenance. JSON is written for success and typed refusal.
const std = @import("std");
const format = @import("grove_format");
const maintenance = @import("grove_maintenance").Codec(format);
const upgrade = @import("grove_maintenance").upgrade;
const Allocator = std.mem.Allocator;
const Io = std.Io;

pub fn main(init: std.process.Init) !void {
    const a = init.gpa;
    const args = try init.minimal.args.toSlice(init.arena.allocator());
    const exit_code = block: {
        const result = try run(a, init.io, args[1..]);
        defer result.deinit(a);
        try std.Io.File.stdout().writeStreamingAll(init.io, result.json);
        try std.Io.File.stdout().writeStreamingAll(init.io, "\n");
        if (result.exit_code == 2) {
            std.Io.File.stderr().writeStreamingAll(init.io, if (upgradeMode(args[1..])) "usage: rural-grove-fsck --store <src> --upgrade-copy --output <dst> [--local-node <node>] [--plan] [--json]\n" else "usage: rural-grove-fsck --store <dir> (--check | --rebuild-index [--apply]) --json\n") catch {};
        }
        break :block result.exit_code;
    };
    if (exit_code != 0) std.process.exit(exit_code);
}

const Progress = struct {
    confirmed_publications: u64 = 0,
    // Cut events carry no node identity. Null explicitly represents unknown.
    current_node: ?[]const u8 = null,
    slot_outcome: enum { prepublication, uncertain } = .prepublication,

    fn visit(context: *anyopaque, cut: maintenance.Cut, after: bool) !void {
        const self: *Progress = @ptrCast(@alignCast(context));
        switch (cut) {
            .commit_create => if (!after) {
                self.slot_outcome = .uncertain;
            },
            .commit_directory_sync => if (after) {
                self.confirmed_publications += 1;
                self.slot_outcome = .prepublication;
            },
            else => {},
        }
    }

    fn refusal(self: Progress, a: Allocator, err: anyerror) !maintenance.Result {
        return .{ .exit_code = maintenance.errorExit(err), .json = try std.json.Stringify.valueAlloc(a, .{
            .schema_version = 1,
            .operation_status = "refused",
            .error_name = @errorName(err),
            .complete = false,
            .clean = false,
            .whole_store_verified = false,
            .progress = self,
        }, .{}) };
    }
};

/// ABI 1.7 RS-09: --store SRC --upgrade-copy --output DST [--local-node N] [--plan] [--json].
/// The report is JSON either way (--json is accepted for symmetry).
const UpgradeArgs = struct { store: []const u8, output: []const u8, node: ?[]const u8 = null, plan: bool = false };
fn upgradeRequested(args: []const []const u8) bool {
    for (args) |arg| if (std.mem.eql(u8, arg, "--upgrade-copy")) return true;
    return false;
}
/// Existing CLI behaviour stays byte-identical (D-R45): the RS-09 mode is entered only
/// when --upgrade-copy comes together with --output. `--upgrade-copy` alone keeps the
/// pre-1.7 path (exit 2, old usage line, old refusal JSON; maintenance removed_upgrade_copy).
fn upgradeMode(args: []const []const u8) bool {
    if (!upgradeRequested(args)) return false;
    for (args) |arg| if (std.mem.eql(u8, arg, "--output")) return true;
    return false;
}
fn parseUpgrade(args: []const []const u8) !?UpgradeArgs {
    if (!upgradeMode(args)) return null;
    var store: ?[]const u8 = null;
    var output: ?[]const u8 = null;
    var node: ?[]const u8 = null;
    var plan = false;
    var json = false;
    var mode = false;
    var i: usize = 0;
    while (i < args.len) : (i += 1) {
        const arg = args[i];
        const slot: ?*?[]const u8 = if (std.mem.eql(u8, arg, "--store")) &store else if (std.mem.eql(u8, arg, "--output")) &output else if (std.mem.eql(u8, arg, "--local-node")) &node else null;
        if (slot) |s| {
            if (s.* != null or i + 1 == args.len) return error.Usage;
            i += 1;
            if (args[i].len == 0 or std.mem.startsWith(u8, args[i], "--")) return error.Usage;
            s.* = args[i];
        } else if (std.mem.eql(u8, arg, "--upgrade-copy")) {
            if (mode) return error.Usage;
            mode = true;
        } else if (std.mem.eql(u8, arg, "--plan")) {
            if (plan) return error.Usage;
            plan = true;
        } else if (std.mem.eql(u8, arg, "--json")) {
            if (json) return error.Usage;
            json = true;
        } else return error.Usage;
    }
    return .{ .store = store orelse return error.Usage, .output = output orelse return error.Usage, .node = node, .plan = plan };
}
fn upgradeRefusal(a: Allocator, err: anyerror) !maintenance.Result {
    const exit_code: u8 = switch (err) {
        error.UnsupportedVersion, error.DestinationNotEmpty, error.LockUnavailable, error.WrongLocalNode, error.FileNotFound => 3,
        else => maintenance.errorExit(err),
    };
    return .{ .exit_code = exit_code, .json = try std.json.Stringify.valueAlloc(a, .{ .schema_version = 1, .operation = "upgrade_copy", .operation_status = "refused", .error_name = @errorName(err) }, .{}) };
}
fn runUpgrade(a: Allocator, io: Io, u: UpgradeArgs) !maintenance.Result {
    const src = try maintenance.openStore(io, u.store);
    defer src.close(io);
    const trimmed = std.mem.trimEnd(u8, u.output, "/");
    if (trimmed.len == 0) return error.Usage;
    const parent = try maintenance.openStore(io, std.fs.path.dirname(trimmed) orelse ".");
    defer parent.close(io);
    const report = try upgrade.Codec(format).copy(a, io, src, parent, std.fs.path.basename(trimmed), .{ .local_node = u.node, .plan = u.plan });
    return .{ .exit_code = 0, .json = try report.json(a) };
}
fn run(a: Allocator, io: Io, args: []const []const u8) !maintenance.Result {
    if (parseUpgrade(args) catch |err| return upgradeRefusal(a, err)) |u|
        return runUpgrade(a, io, u) catch |err| return upgradeRefusal(a, err);
    const parsed = maintenance.parse(args) catch return maintenance.run(a, io, args);
    if (!parsed.apply) return maintenance.run(a, io, args);

    var progress: Progress = .{};
    const store = maintenance.openStore(io, parsed.store) catch |err| return progress.refusal(a, err);
    defer store.close(io);
    const stats = maintenance.rebuild(a, io, store, true, .{
        .hook = .{ .context = &progress, .visit = Progress.visit },
    }) catch |err| return progress.refusal(a, err);
    return .{ .exit_code = 0, .json = std.json.Stringify.valueAlloc(a, .{
        .schema_version = 1,
        .operation = "rebuild_index",
        .operation_status = "rebuilt",
        .whole_store_verified = false,
        .complete = false,
        .clean = false,
        .stats = stats,
    }, .{}) catch |err| return progress.refusal(a, err) };
}

const t = std.testing;
const identity = format.Format{ .store_id = .{1} ** 16, .node = "local" };

fn fixture(dir: Io.Dir) !void {
    const marker = try format.encodeFormat(t.allocator, identity);
    defer t.allocator.free(marker);
    try dir.writeFile(t.io, .{ .sub_path = "FORMAT", .data = marker });
    try dir.writeFile(t.io, .{ .sub_path = "LOCK", .data = "" });
    try dir.createDir(t.io, "log", .default_dir);
    try dir.writeFile(t.io, .{ .sub_path = "log/heads.bin", .data = &format.legacyRefusalSentinel() });
    inline for (.{ "local", "peer" }) |name| {
        const bytes = try format.encodeCommitSlot(t.allocator, .{
            .node = name,
            .store_id = identity.store_id,
            .generation = 1,
            .head = .{},
            .index = .{},
        });
        defer t.allocator.free(bytes);
        try dir.createDir(t.io, "log/" ++ name, .default_dir);
        try dir.writeFile(t.io, .{ .sub_path = "log/" ++ name ++ "/COMMIT.A", .data = bytes });
    }
}

fn expectGenerations(dir: Io.Dir, local: u64, peer: u64) !void {
    inline for (.{ "local", "peer" }, .{ local, peer }) |name, expected| {
        const node = try dir.openDir(t.io, "log/" ++ name, .{});
        defer node.close(t.io);
        const commit = try maintenance.meta.load(t.allocator, t.io, node, .{ .store_id = identity.store_id, .node = name });
        defer commit.deinit(t.allocator);
        try t.expectEqual(expected, commit.generation);
    }
}

fn expectRefusal(dir: Io.Dir, io: Io, code: u8, err: anyerror, confirmed: i64, outcome: []const u8) !void {
    var buf: [std.fs.max_path_bytes]u8 = undefined;
    const path = buf[0..try dir.realPath(t.io, &buf)];
    const result = try run(t.allocator, io, &.{ "--store", path, "--rebuild-index", "--apply", "--json" });
    defer result.deinit(t.allocator);
    try t.expectEqual(code, result.exit_code);
    for (result.json) |byte| try t.expect(!std.ascii.isControl(byte));
    const json = try std.json.parseFromSlice(std.json.Value, t.allocator, result.json, .{});
    defer json.deinit();
    const report = json.value.object;
    try t.expect(std.mem.eql(u8, "refused", report.get("operation_status").?.string));
    try t.expect(std.mem.eql(u8, @errorName(err), report.get("error_name").?.string));
    inline for (.{ "complete", "clean", "whole_store_verified" }) |flag| try t.expect(!report.get(flag).?.bool);
    const progress = report.get("progress").?.object;
    try t.expectEqual(confirmed, progress.get("confirmed_publications").?.integer);
    try t.expect(progress.get("current_node").? == .null);
    try t.expect(std.mem.eql(u8, outcome, progress.get("slot_outcome").?.string));
}

test "preflight refusal reports zero confirmed publications with hostile fixture text" {
    var tmp = t.tmpDir(.{});
    defer tmp.cleanup();
    try fixture(tmp.dir);
    try tmp.dir.writeFile(t.io, .{ .sub_path = "pending\n\x1b\".intent", .data = "" });
    try expectRefusal(tmp.dir, t.io, 6, error.PendingRecovery, 0, "prepublication");
    try expectGenerations(tmp.dir, 1, 1);
}

test "peer index directory refusal reports the confirmed local publication" {
    var tmp = t.tmpDir(.{});
    defer tmp.cleanup();
    try fixture(tmp.dir);
    try tmp.dir.writeFile(t.io, .{ .sub_path = "log/peer/index", .data = "" });
    try expectRefusal(tmp.dir, t.io, 6, error.NotDir, 1, "prepublication");
    try expectGenerations(tmp.dir, 2, 1);
}

test "opening the alternate slot can fail before the create hook returns" {
    var tmp = t.tmpDir(.{});
    defer tmp.cleanup();
    try fixture(tmp.dir);
    try tmp.dir.createDir(t.io, "log/peer/COMMIT.B", .default_dir);
    try expectRefusal(tmp.dir, t.io, 6, error.Corrupt, 1, "uncertain");
    try expectGenerations(tmp.dir, 2, 1);
}

test "visible slot remains uncertain until both syncs return" {
    // Empty nodes write no pages, so the only regular file synced is the slot.
    const Fault = struct {
        var fail_slot: bool = undefined;
        var slot_synced: bool = undefined;

        fn sync(ctx: ?*anyopaque, file: Io.File) Io.File.SyncError!void {
            const kind = (file.stat(t.io) catch return error.Unexpected).kind;
            if ((kind == .file and fail_slot) or (kind == .directory and slot_synced)) return error.InputOutput;
            try t.io.vtable.fileSync(ctx, file);
            if (kind == .file) slot_synced = true;
        }
    };
    var vtable = t.io.vtable.*;
    vtable.fileSync = Fault.sync;
    const faulty_io: Io = .{ .userdata = t.io.userdata, .vtable = &vtable };

    for ([_]bool{ true, false }) |fail_slot| {
        var tmp = t.tmpDir(.{});
        defer tmp.cleanup();
        try fixture(tmp.dir);
        Fault.fail_slot = fail_slot;
        Fault.slot_synced = false;
        try expectRefusal(tmp.dir, faulty_io, 3, error.InputOutput, 0, "uncertain");
        try t.expectEqual(!fail_slot, Fault.slot_synced);
        try expectGenerations(tmp.dir, 2, 1);
    }
}

test "short slot write followed by disk full leaves publication uncertain" {
    const Fault = struct {
        fn write(_: ?*anyopaque, file: Io.File, _: []const u8, data: []const []const u8, _: usize, offset: u64) Io.File.WritePositionalError!usize {
            if (offset != 0) return error.NoSpaceLeft;
            try file.writePositionalAll(t.io, data[0][0..1], 0);
            return 1;
        }
    };
    var tmp = t.tmpDir(.{});
    defer tmp.cleanup();
    try fixture(tmp.dir);
    var vtable = t.io.vtable.*;
    vtable.fileWritePositional = Fault.write;
    try expectRefusal(tmp.dir, .{ .userdata = t.io.userdata, .vtable = &vtable }, 3, error.NoSpaceLeft, 0, "uncertain");
    try t.expectEqual(1, (try tmp.dir.statFile(t.io, "log/local/COMMIT.B", .{})).size);
    try expectGenerations(tmp.dir, 1, 1);
}

test "upgrade-copy CLI: usage, plan, copy, refusal of a non-empty output" {
    try t.expectEqual(@as(?UpgradeArgs, null), try parseUpgrade(&.{ "--store", "s", "--check", "--json" }));
    try t.expect((try parseUpgrade(&.{ "--store", "s", "--upgrade-copy" })) == null);
    try t.expectError(error.Usage, parseUpgrade(&.{ "--store", "s", "--upgrade-copy", "--output", "d", "--apply" }));
    const usage = try run(t.allocator, t.io, &.{ "--upgrade-copy", "--output", "d" });
    defer usage.deinit(t.allocator);
    try t.expectEqual(@as(u8, 2), usage.exit_code);

    var tmp = t.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();
    try tmp.dir.createDir(t.io, "src", .default_dir);
    {
        const src = try tmp.dir.openDir(t.io, "src", .{});
        defer src.close(t.io);
        try fixture(src);
    }
    const base = try tmp.dir.realPathFileAlloc(t.io, ".", t.allocator);
    defer t.allocator.free(base);
    const src = try std.fmt.allocPrint(t.allocator, "{s}/src", .{base});
    defer t.allocator.free(src);
    const dst = try std.fmt.allocPrint(t.allocator, "{s}/dst", .{base});
    defer t.allocator.free(dst);
    const plan = try run(t.allocator, t.io, &.{ "--store", src, "--upgrade-copy", "--output", dst, "--local-node", "local", "--plan", "--json" });
    defer plan.deinit(t.allocator);
    try t.expectEqual(@as(u8, 0), plan.exit_code);
    try t.expect(std.mem.indexOf(u8, plan.json, "\"operation_status\":\"planned\"") != null);
    try t.expectError(error.FileNotFound, tmp.dir.statFile(t.io, "dst", .{}));
    const wrong = try run(t.allocator, t.io, &.{ "--store", src, "--upgrade-copy", "--output", dst, "--local-node", "peer" });
    defer wrong.deinit(t.allocator);
    try t.expectEqual(@as(u8, 3), wrong.exit_code);
    const copied = try run(t.allocator, t.io, &.{ "--store", src, "--upgrade-copy", "--output", dst, "--json" });
    defer copied.deinit(t.allocator);
    try t.expectEqual(@as(u8, 0), copied.exit_code);
    try t.expect(std.mem.indexOf(u8, copied.json, "\"destination_clean\":true") != null);
    const check = try run(t.allocator, t.io, &.{ "--store", dst, "--check", "--json" });
    defer check.deinit(t.allocator);
    try t.expectEqual(@as(u8, 0), check.exit_code);
    const again = try run(t.allocator, t.io, &.{ "--store", src, "--upgrade-copy", "--output", dst });
    defer again.deinit(t.allocator);
    try t.expectEqual(@as(u8, 3), again.exit_code);
    try t.expect(std.mem.indexOf(u8, again.json, "DestinationNotEmpty") != null);
}
