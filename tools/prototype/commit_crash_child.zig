//! Test-only child: real Database.transact with Io cuts at journal/publication
//! boundaries. Not packaged. Not a power-loss oracle. Never hangs inside an
//! atomic syscall; cuts are between real write/sync/publication steps.
//!
//! Phases (arm only after open/bootstrap):
//!   before_write              — hang before first new frame write
//!   partial_prefix            — write declared prefix bytes, then hang
//!   after_write_before_sync   — complete write, hang before journal sync
//!   after_sync_before_publication — complete sync, hang before publication
//!   after_transact_return     — hang after transact returns, before result file
const std = @import("std");
const rural = @import("rural");

const Database = rural.database.Database;
const state = rural.state_engine;
const journal_mod = rural.journal;
const Io = std.Io;

/// Declared torn-tail length: incomplete frame header (frame header is 64 bytes).
pub const partial_prefix_bytes: usize = 16;

const Phase = enum {
    before_write,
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
    frame_write_done: bool = false,
    journal_handle: ?Io.File.Handle = null,
    expected_offset: ?u64 = null,
    frame_bytes_total: ?usize = null,
    frame_bytes_seen: usize = 0,
    underlying: Io,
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
    const line = std.fmt.bufPrint(&buf, "{{\"run\":\"{s}\",\"child\":{d},\"phase\":\"{s}\",\"offset\":{d},\"partial\":{d}}}\n", .{
        arm_state.run_id,
        std.c.getpid(),
        @tagName(arm_state.phase),
        offset,
        partial_prefix_bytes,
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

fn inArmedFrame(offset: u64) bool {
    const start = arm_state.expected_offset orelse return true;
    const total = arm_state.frame_bytes_total orelse return offset == start;
    return offset >= start and offset < start + total;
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
    if (!inArmedFrame(offset)) {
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
        .after_write_before_sync, .after_sync_before_publication => {
            if (arm_state.expected_offset == null) {
                arm_state.expected_offset = offset;
                arm_state.frame_bytes_total = total;
            }
            const written = try arm_state.underlying.vtable.fileWritePositional(userdata, file, header, data, splat, offset);
            arm_state.frame_bytes_seen += written;
            if (arm_state.frame_bytes_seen >= arm_state.frame_bytes_total.?) {
                arm_state.frame_write_done = true;
            }
            return written;
        },
        .after_transact_return => {
            if (arm_state.expected_offset == null) {
                arm_state.expected_offset = offset;
                arm_state.frame_bytes_total = total;
            }
            const written = try arm_state.underlying.vtable.fileWritePositional(userdata, file, header, data, splat, offset);
            arm_state.frame_bytes_seen += written;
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
            if (!arm_state.frame_write_done) {
                return arm_state.underlying.vtable.fileSync(userdata, file);
            }
            arm_state.fired = true;
            reportAndHang(arm_state.expected_offset orelse 0);
        },
        .after_sync_before_publication => {
            if (!arm_state.frame_write_done) {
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

const cut_mutations = [_]state.Mutation{
    .{ .create = .{ .key = "cut-a", .value = "alpha" } },
    .{ .create = .{ .key = "cut-b", .value = "beta" } },
};

fn cutCommand() state.Command {
    return .{ .batch = .{
        .branch_id = 1,
        .expected_head = 0,
        .mutations = &cut_mutations,
    } };
}

fn jsonOptString(buf: []u8, value: ?[]const u8) ![]const u8 {
    if (value) |v| return std.fmt.bufPrint(buf, "\"{s}\"", .{v});
    return "null";
}

fn runInspect(allocator: std.mem.Allocator, io: Io, parent_name: []const u8, store_name: []const u8, request_id: state.RequestId) !void {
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

    const status = try db.status();
    const command = cutCommand();
    const req: state.Request = .{
        .receipt_epoch = status.receipt_epoch,
        .context = status.context,
        .request_id = request_id,
        .request_hash = state.Engine.hashCommand(command),
        .command = command,
    };
    const result = try db.transact(status.store_id, req);

    var snap = try db.snapshot(1, (try db.status()).context);
    defer snap.deinit();
    const a = snap.get("cut-a");
    const b = snap.get("cut-b");

    var id_hex: [32]u8 = undefined;
    var hash_hex: [64]u8 = undefined;
    _ = hexLower(&id_hex, &result.receipt.request_id);
    _ = hexLower(&hash_hex, &result.receipt.request_hash);

    var a_buf: [64]u8 = undefined;
    var b_buf: [64]u8 = undefined;
    const a_json = try jsonOptString(&a_buf, a);
    const b_json = try jsonOptString(&b_buf, b);

    var out: [1024]u8 = undefined;
    const rendered = try std.fmt.bufPrint(&out,
        "{{\"status\":\"clean\",\"sequence\":{d},\"observed_head\":{d},\"cut_a\":{s},\"cut_b\":{s},\"replayed\":{},\"receipt\":{{\"sequence\":{d},\"branch_id\":{d},\"head\":{d},\"request_id\":\"{s}\",\"request_hash\":\"{s}\"}}}}\n",
        .{
            (try db.status()).sequence,
            snap.head,
            a_json,
            b_json,
            result.replayed,
            result.receipt.sequence,
            result.receipt.branch_id,
            result.receipt.head,
            id_hex[0..],
            hash_hex[0..],
        },
    );
    try std.Io.File.stdout().writeStreamingAll(io, rendered);
}

pub fn main(init: std.process.Init) !void {
    const args = try init.minimal.args.toSlice(init.arena.allocator());
    const parent_name = try requireArg(args, "--parent");
    const store_name = try requireArg(args, "--store");
    const request_id = try parseRequestId(try requireArg(args, "--request-id"));

    if (hasFlag(args, "--inspect")) {
        try runInspect(init.gpa, init.io, parent_name, store_name, request_id);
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

    // Bootstrap complete: arm applies only to the following logical request.
    arm_state.armed = true;
    if (arm_state.journal_handle == null) return error.JournalHandleMissing;

    const status = try db.status();
    if (status.sequence != 0) return error.UnexpectedBaseline;
    const command = cutCommand();
    const req: state.Request = .{
        .receipt_epoch = status.receipt_epoch,
        .context = status.context,
        .request_id = request_id,
        .request_hash = state.Engine.hashCommand(command),
        .command = command,
    };
    const committed = try db.transact(status.store_id, req);

    if (phase != .after_transact_return) return error.CommitCutMissed;

    // Barrier: transaction returned; hang before exposing the result file.
    _ = result_path;
    _ = committed;
    arm_state.fired = true;
    reportAndHang(arm_state.expected_offset orelse 0);
}
