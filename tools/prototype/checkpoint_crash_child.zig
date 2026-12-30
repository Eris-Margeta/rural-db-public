//! Test-only child: publish a real checkpoint while stopping at CURRENT cuts.
//!
//! Cuts (never inside an atomic rename syscall):
//! A — after CURRENT temp sync, before rename to CURRENT
//! B — after rename to CURRENT returns success, before directory sync
//! C — after that directory sync succeeds, before cleanup/reply
//!
//! One bounded event is written to an inherited pipe fd, then the child hangs
//! until the parent SIGKILLs it. Not a power-loss oracle.
const std = @import("std");
const rural = @import("rural");

const Database = rural.database.Database;
const Io = std.Io;

const Phase = enum { A, B, C };

const Arm = struct {
    phase: Phase,
    event_fd: std.posix.fd_t,
    run_id: []const u8,
    expected_generation: u64,
    fired: bool = false,
    current_renamed: bool = false,
    underlying: Io,
};

var arm_state: Arm = undefined;
var hook_vtable: Io.VTable = undefined;

fn hangForever() noreturn {
    while (true) {
        std.Io.sleep(arm_state.underlying, .fromSeconds(1), .awake) catch {};
    }
}

fn reportAndHang(generation: u64) noreturn {
    var buf: [256]u8 = undefined;
    const line = std.fmt.bufPrint(&buf, "{{\"run\":\"{s}\",\"child\":{d},\"phase\":\"{s}\",\"generation\":{d}}}\n", .{
        arm_state.run_id,
        std.c.getpid(),
        @tagName(arm_state.phase),
        generation,
    }) catch hangForever();
    _ = std.c.write(arm_state.event_fd, line.ptr, line.len);
    hangForever();
}

fn isCurrentName(path: []const u8) bool {
    return std.mem.eql(u8, path, "CURRENT");
}

fn renameHook(
    userdata: ?*anyopaque,
    old_dir: Io.Dir,
    old_path: []const u8,
    new_dir: Io.Dir,
    new_path: []const u8,
) Io.Dir.RenameError!void {
    if (!isCurrentName(new_path)) {
        return arm_state.underlying.vtable.dirRename(userdata, old_dir, old_path, new_dir, new_path);
    }
    if (arm_state.fired) {
        return arm_state.underlying.vtable.dirRename(userdata, old_dir, old_path, new_dir, new_path);
    }
    switch (arm_state.phase) {
        .A => {
            arm_state.fired = true;
            reportAndHang(arm_state.expected_generation);
        },
        .B => {
            try arm_state.underlying.vtable.dirRename(userdata, old_dir, old_path, new_dir, new_path);
            arm_state.fired = true;
            arm_state.current_renamed = true;
            reportAndHang(arm_state.expected_generation);
        },
        .C => {
            try arm_state.underlying.vtable.dirRename(userdata, old_dir, old_path, new_dir, new_path);
            arm_state.current_renamed = true;
        },
    }
}

fn syncHook(userdata: ?*anyopaque, file: Io.File) Io.File.SyncError!void {
    try arm_state.underlying.vtable.fileSync(userdata, file);
    if (arm_state.phase == .C and arm_state.current_renamed and !arm_state.fired) {
        arm_state.fired = true;
        reportAndHang(arm_state.expected_generation);
    }
}

fn parsePhase(text: []const u8) !Phase {
    if (std.mem.eql(u8, text, "A")) return .A;
    if (std.mem.eql(u8, text, "B")) return .B;
    if (std.mem.eql(u8, text, "C")) return .C;
    return error.InvalidArguments;
}

fn requireArg(args: []const []const u8, flag: []const u8) ![]const u8 {
    var i: usize = 1;
    while (i + 1 < args.len) : (i += 1) {
        if (std.mem.eql(u8, args[i], flag)) return args[i + 1];
    }
    return error.InvalidArguments;
}

pub fn main(init: std.process.Init) !void {
    const args = try init.minimal.args.toSlice(init.arena.allocator());
    const parent_name = try requireArg(args, "--parent");
    const store_name = try requireArg(args, "--store");
    const phase = try parsePhase(try requireArg(args, "--phase"));
    const event_fd = try std.fmt.parseInt(std.posix.fd_t, try requireArg(args, "--event-fd"), 10);
    const run_id = try requireArg(args, "--run-id");
    const expected_generation = try std.fmt.parseInt(u64, try requireArg(args, "--generation"), 10);
    if (run_id.len == 0 or run_id.len > 64) return error.InvalidArguments;
    if (expected_generation < 2) return error.InvalidArguments;

    arm_state = .{
        .phase = phase,
        .event_fd = event_fd,
        .run_id = run_id,
        .expected_generation = expected_generation,
        .underlying = init.io,
    };
    var table = init.io.vtable.*;
    table.dirRename = renameHook;
    table.fileSync = syncHook;
    hook_vtable = table;
    const io: Io = .{ .userdata = init.io.userdata, .vtable = &hook_vtable };

    const parent = try std.Io.Dir.cwd().openDir(io, parent_name, .{});
    defer parent.close(io);
    var db = try Database.open(init.gpa, io, parent, store_name, .{
        .state = .{ .max_mutations = 128 },
        .journal = .{ .max_payload = 2 * 1024 * 1024, .max_log_bytes = 64 * 1024 * 1024 },
    });
    defer db.close();

    // Bootstrap complete: arm applies only to the publish CURRENT path below.
    var nonce: [16]u8 = undefined;
    try io.randomSecure(&nonce);
    const digits = "0123456789abcdefghijklmnopqrstuvwxyz";
    var printable: [16]u8 = undefined;
    for (&printable, nonce) |*out, byte| out.* = digits[byte % digits.len];
    _ = try db.publishCheckpoint(&printable);
    return error.CheckpointCutMissed;
}
