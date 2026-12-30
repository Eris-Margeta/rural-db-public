//! Test-only child: real Database.transactGroup with Io cuts at group
//! journal/publication boundaries, including mid-batch after the first
//! complete frame. Not packaged. Not a power-loss oracle. Never hangs inside
//! an atomic syscall; cuts are between real write/sync/publication steps.
//!
//! Phases (arm only after open):
//!   before_write                 — hang before first new frame write
//!   after_first_frame            — complete first frame, hang before second
//!   partial_prefix               — write declared prefix of first frame, hang
//!   after_write_before_sync      — complete all frames, hang before journal sync
//!   after_sync_before_publication — complete sync, hang before publication
//!   after_transact_return        — hang after transactGroup returns
const std = @import("std");
const rural = @import("rural");

const Database = rural.database.Database;
const state = rural.state_engine;
const commit_group = rural.database.commit_group;
const journal_mod = rural.journal;
const Io = std.Io;

/// Declared torn-tail length: incomplete frame header (frame header is 64 bytes).
pub const partial_prefix_bytes: usize = 16;
const expected_group_frames: usize = 2;

const Phase = enum {
    before_write,
    after_first_frame,
    partial_prefix,
    after_write_before_sync,
    after_sync_before_publication,
    after_transact_return,
};

const Arm = struct {
    phase: Phase,
    event_fd: std.posix.fd_t,
    run_id: []const u8,
    armed: bool = false,
    fired: bool = false,
    frames_completed: usize = 0,
    all_frames_done: bool = false,
    journal_handle: ?Io.File.Handle = null,
    expected_offset: ?u64 = null,
    frame_bytes_total: ?usize = null,
    frame_bytes_seen: usize = 0,
    underlying: Io,
};

const MemberSpec = struct {
    receipt_epoch: u64,
    request_id: state.RequestId,
    key: []const u8,
    expected_head: u64,
};

var arm_state: Arm = undefined;
var hook_vtable: Io.VTable = undefined;

fn hangForever() noreturn {
    while (true) {
        std.Io.sleep(arm_state.underlying, .fromSeconds(1), .awake) catch {};
    }
}

fn reportAndHang(offset: u64) noreturn {
    var buf: [320]u8 = undefined;
    const line = std.fmt.bufPrint(&buf, "{{\"run\":\"{s}\",\"child\":{d},\"phase\":\"{s}\",\"offset\":{d},\"partial\":{d},\"frames\":{d}}}\n", .{
        arm_state.run_id,
        std.c.getpid(),
        @tagName(arm_state.phase),
        offset,
        partial_prefix_bytes,
        expected_group_frames,
    }) catch hangForever();
    _ = std.c.write(arm_state.event_fd, line.ptr, line.len);
    hangForever();
}

fn isJournalName(path: []const u8) bool {
    return std.mem.eql(u8, path, journal_mod.file_name);
}

fn trackJournal(file: Io.File, path: []const u8) void {
    if (isJournalName(path)) {
        arm_state.journal_handle = file.handle;
    }
}

fn createFileHook(
    userdata: ?*anyopaque,
    dir: Io.Dir,
    sub_path: []const u8,
    options: Io.Dir.CreateFileOptions,
) Io.File.OpenError!Io.File {
    const file = try arm_state.underlying.vtable.dirCreateFile(userdata, dir, sub_path, options);
    trackJournal(file, sub_path);
    return file;
}

fn openFileHook(
    userdata: ?*anyopaque,
    dir: Io.Dir,
    sub_path: []const u8,
    options: Io.Dir.OpenFileOptions,
) Io.File.OpenError!Io.File {
    const file = try arm_state.underlying.vtable.dirOpenFile(userdata, dir, sub_path, options);
    trackJournal(file, sub_path);
    return file;
}

fn writeLen(header: []const u8, data: []const []const u8, splat: usize) usize {
    var total: usize = header.len;
    for (data) |chunk| total += chunk.len;
    if (splat > 1 and data.len != 0) total += data[data.len - 1].len * (splat - 1);
    return total;
}

fn writeHook(
    userdata: ?*anyopaque,
    file: Io.File,
    header: []const u8,
    data: []const []const u8,
    splat: usize,
    offset: u64,
) Io.File.WritePositionalError!usize {
    const journal = arm_state.journal_handle orelse {
        return arm_state.underlying.vtable.fileWritePositional(userdata, file, header, data, splat, offset);
    };
    if (!arm_state.armed or arm_state.fired or file.handle != journal) {
        return arm_state.underlying.vtable.fileWritePositional(userdata, file, header, data, splat, offset);
    }

    const total = writeLen(header, data, splat);
    if (total == 0) {
        return arm_state.underlying.vtable.fileWritePositional(userdata, file, header, data, splat, offset);
    }

    switch (arm_state.phase) {
        .before_write => {
            arm_state.fired = true;
            reportAndHang(offset);
        },
        .partial_prefix => {
            if (arm_state.expected_offset != null) hangForever();
            if (total <= partial_prefix_bytes or header.len != 0 or data.len == 0 or data[0].len < partial_prefix_bytes) {
                hangForever();
            }
            arm_state.expected_offset = offset;
            arm_state.frame_bytes_total = total;
            _ = try arm_state.underlying.vtable.fileWritePositional(
                userdata,
                file,
                &.{},
                &.{data[0][0..partial_prefix_bytes]},
                1,
                offset,
            );
            arm_state.fired = true;
            reportAndHang(offset);
        },
        .after_first_frame => {
            if (arm_state.frames_completed >= 1) {
                arm_state.fired = true;
                reportAndHang(offset);
            }
            if (arm_state.frame_bytes_total == null or arm_state.frame_bytes_seen >= arm_state.frame_bytes_total.?) {
                arm_state.expected_offset = offset;
                arm_state.frame_bytes_total = total;
                arm_state.frame_bytes_seen = 0;
            }
            const written = try arm_state.underlying.vtable.fileWritePositional(userdata, file, header, data, splat, offset);
            arm_state.frame_bytes_seen += written;
            if (arm_state.frame_bytes_seen >= arm_state.frame_bytes_total.?) {
                arm_state.frames_completed += 1;
                if (arm_state.frames_completed >= 1) {
                    arm_state.fired = true;
                    reportAndHang(offset);
                }
            }
            return written;
        },
        .after_write_before_sync, .after_sync_before_publication, .after_transact_return => {
            if (arm_state.frame_bytes_total == null or arm_state.frame_bytes_seen >= arm_state.frame_bytes_total.?) {
                if (arm_state.expected_offset == null) arm_state.expected_offset = offset;
                arm_state.frame_bytes_total = total;
                arm_state.frame_bytes_seen = 0;
            }
            const written = try arm_state.underlying.vtable.fileWritePositional(userdata, file, header, data, splat, offset);
            arm_state.frame_bytes_seen += written;
            if (arm_state.frame_bytes_seen >= arm_state.frame_bytes_total.?) {
                arm_state.frames_completed += 1;
                if (arm_state.frames_completed >= expected_group_frames) {
                    arm_state.all_frames_done = true;
                }
            }
            return written;
        },
    }
}

fn syncHook(userdata: ?*anyopaque, file: Io.File) Io.File.SyncError!void {
    const journal = arm_state.journal_handle orelse {
        return arm_state.underlying.vtable.fileSync(userdata, file);
    };
    if (!arm_state.armed or arm_state.fired or file.handle != journal) {
        return arm_state.underlying.vtable.fileSync(userdata, file);
    }
    switch (arm_state.phase) {
        .after_write_before_sync => {
            if (!arm_state.all_frames_done) {
                return arm_state.underlying.vtable.fileSync(userdata, file);
            }
            arm_state.fired = true;
            reportAndHang(arm_state.expected_offset orelse 0);
        },
        .after_sync_before_publication => {
            if (!arm_state.all_frames_done) {
                return arm_state.underlying.vtable.fileSync(userdata, file);
            }
            try arm_state.underlying.vtable.fileSync(userdata, file);
            arm_state.fired = true;
            reportAndHang(arm_state.expected_offset orelse 0);
        },
        else => return arm_state.underlying.vtable.fileSync(userdata, file),
    }
}

fn parsePhase(text: []const u8) !Phase {
    inline for (std.meta.fields(Phase)) |field| {
        if (std.mem.eql(u8, text, field.name)) return @field(Phase, field.name);
    }
    return error.InvalidArguments;
}

fn requireArg(args: []const []const u8, flag: []const u8) ![]const u8 {
    var i: usize = 1;
    while (i + 1 < args.len) : (i += 1) {
        if (std.mem.eql(u8, args[i], flag)) return args[i + 1];
    }
    return error.InvalidArguments;
}

fn hasFlag(args: []const []const u8, flag: []const u8) bool {
    for (args[1..]) |arg| {
        if (std.mem.eql(u8, arg, flag)) return true;
    }
    return false;
}

fn parseRequestId(text: []const u8) ![16]u8 {
    if (text.len != 32) return error.InvalidArguments;
    var out: [16]u8 = undefined;
    _ = std.fmt.hexToBytes(&out, text) catch return error.InvalidArguments;
    return out;
}

fn hexLower(dst: []u8, src: []const u8) []const u8 {
    const digits = "0123456789abcdef";
    var i: usize = 0;
    while (i < src.len) : (i += 1) {
        dst[i * 2] = digits[src[i] >> 4];
        dst[i * 2 + 1] = digits[src[i] & 0xf];
    }
    return dst[0 .. src.len * 2];
}

const db_options: rural.database.Options = .{
    .state = .{ .max_mutations = 128 },
    .journal = .{ .max_payload = 2 * 1024 * 1024, .max_log_bytes = 64 * 1024 * 1024 },
};

fn prepareMember(context: ?*anyopaque, allocator: std.mem.Allocator, engine: *const state.Engine, payload: []const u8) anyerror!commit_group.Decision {
    const spec: *const MemberSpec = @ptrCast(@alignCast(context.?));
    const mutations = try allocator.alloc(state.Mutation, 1);
    mutations[0] = .{ .create = .{ .key = spec.key, .value = payload } };
    const command: state.Command = .{ .batch = .{
        .branch_id = 1,
        .expected_head = spec.expected_head,
        .mutations = mutations,
    } };
    return .{ .request = .{
        .receipt_epoch = spec.receipt_epoch,
        .context = engine.currentContext(),
        .request_id = spec.request_id,
        .request_hash = state.Engine.hashCommand(command),
        .command = command,
    } };
}

fn jsonOptString(buf: []u8, value: ?[]const u8) ![]const u8 {
    if (value) |v| return std.fmt.bufPrint(buf, "\"{s}\"", .{v});
    return "null";
}

fn runInspect(
    allocator: std.mem.Allocator,
    io: Io,
    parent_name: []const u8,
    store_name: []const u8,
    request_a: state.RequestId,
    request_b: state.RequestId,
) !void {
    const parent = try std.Io.Dir.cwd().openDir(io, parent_name, .{});
    defer parent.close(io);
    var db = Database.open(allocator, io, parent, store_name, db_options) catch |err| {
        if (err == error.RecoveryRequired) {
            try std.Io.File.stdout().writeStreamingAll(io, "{\"status\":\"recovery_required\"}\n");
            return;
        }
        return err;
    };
    defer db.close();

    var snap_before = try db.snapshot(1, (try db.status()).context);
    defer snap_before.deinit();
    const pre_a = snap_before.get("group-a");
    const pre_b = snap_before.get("group-b");

    const status = try db.status();
    var spec_a: MemberSpec = .{ .receipt_epoch = status.receipt_epoch, .request_id = request_a, .key = "group-a", .expected_head = 0 };
    var spec_b: MemberSpec = .{ .receipt_epoch = status.receipt_epoch, .request_id = request_b, .key = "group-b", .expected_head = 1 };
    const members = [_]commit_group.Member{
        .{ .payload = "alpha", .context = &spec_a, .prepare = prepareMember },
        .{ .payload = "beta", .context = &spec_b, .prepare = prepareMember },
    };
    var result = try db.transactGroup(status.store_id, &members);
    defer result.deinit();

    var snap = try db.snapshot(1, (try db.status()).context);
    defer snap.deinit();
    const a = snap.get("group-a");
    const b = snap.get("group-b");

    var a_buf: [64]u8 = undefined;
    var b_buf: [64]u8 = undefined;
    var pre_a_buf: [64]u8 = undefined;
    var pre_b_buf: [64]u8 = undefined;
    const a_json = try jsonOptString(&a_buf, a);
    const b_json = try jsonOptString(&b_buf, b);
    const pre_a_json = try jsonOptString(&pre_a_buf, pre_a);
    const pre_b_json = try jsonOptString(&pre_b_buf, pre_b);

    var id_a: [32]u8 = undefined;
    var id_b: [32]u8 = undefined;
    _ = hexLower(&id_a, &request_a);
    _ = hexLower(&id_b, &request_b);

    const replayed_a = switch (result.outcomes[0]) {
        .replayed => true,
        else => false,
    };
    const replayed_b = switch (result.outcomes[1]) {
        .replayed => true,
        else => false,
    };
    const committed_a = switch (result.outcomes[0]) {
        .committed, .replayed => true,
        else => false,
    };
    const committed_b = switch (result.outcomes[1]) {
        .committed, .replayed => true,
        else => false,
    };

    var out: [1400]u8 = undefined;
    const rendered = try std.fmt.bufPrint(&out,
        "{{\"status\":\"clean\",\"sequence\":{d},\"pre_group_a\":{s},\"pre_group_b\":{s},\"group_a\":{s},\"group_b\":{s},\"replayed_a\":{},\"replayed_b\":{},\"accepted_a\":{},\"accepted_b\":{},\"request_a\":\"{s}\",\"request_b\":\"{s}\"}}\n",
        .{
            (try db.status()).sequence,
            pre_a_json,
            pre_b_json,
            a_json,
            b_json,
            replayed_a,
            replayed_b,
            committed_a,
            committed_b,
            id_a[0..],
            id_b[0..],
        },
    );
    try std.Io.File.stdout().writeStreamingAll(io, rendered);
}

pub fn main(init: std.process.Init) !void {
    const args = try init.minimal.args.toSlice(init.arena.allocator());
    const parent_name = try requireArg(args, "--parent");
    const store_name = try requireArg(args, "--store");
    const request_a = try parseRequestId(try requireArg(args, "--request-a"));
    const request_b = try parseRequestId(try requireArg(args, "--request-b"));

    if (hasFlag(args, "--inspect")) {
        try runInspect(init.gpa, init.io, parent_name, store_name, request_a, request_b);
        return;
    }

    const phase = try parsePhase(try requireArg(args, "--phase"));
    const event_fd = try std.fmt.parseInt(std.posix.fd_t, try requireArg(args, "--event-fd"), 10);
    const run_id = try requireArg(args, "--run-id");
    if (run_id.len == 0 or run_id.len > 64) return error.InvalidArguments;
    const result_path = try requireArg(args, "--result");

    arm_state = .{
        .phase = phase,
        .event_fd = event_fd,
        .run_id = run_id,
        .underlying = init.io,
    };
    var table = init.io.vtable.*;
    table.dirCreateFile = createFileHook;
    table.dirOpenFile = openFileHook;
    table.fileWritePositional = writeHook;
    table.fileSync = syncHook;
    hook_vtable = table;
    const io: Io = .{ .userdata = init.io.userdata, .vtable = &hook_vtable };

    const parent = try std.Io.Dir.cwd().openDir(io, parent_name, .{});
    defer parent.close(io);
    var db = try Database.open(init.gpa, io, parent, store_name, db_options);
    defer db.close();

    arm_state.armed = true;
    if (arm_state.journal_handle == null) return error.JournalHandleMissing;

    const status = try db.status();
    if (status.sequence != 0) return error.UnexpectedBaseline;

    var spec_a: MemberSpec = .{ .receipt_epoch = status.receipt_epoch, .request_id = request_a, .key = "group-a", .expected_head = 0 };
    var spec_b: MemberSpec = .{ .receipt_epoch = status.receipt_epoch, .request_id = request_b, .key = "group-b", .expected_head = 1 };
    const members = [_]commit_group.Member{
        .{ .payload = "alpha", .context = &spec_a, .prepare = prepareMember },
        .{ .payload = "beta", .context = &spec_b, .prepare = prepareMember },
    };
    var committed = try db.transactGroup(status.store_id, &members);
    defer committed.deinit();

    if (phase != .after_transact_return) return error.GroupCutMissed;

    _ = result_path;
    arm_state.fired = true;
    reportAndHang(arm_state.expected_offset orelse 0);
}
