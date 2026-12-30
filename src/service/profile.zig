//! Service profile initialization runs before request admission, under the sole
//! database owner. Runtime publication requires that same owner lock.
const std = @import("std");
const Database = @import("../engine/database.zig").Database;
const state = @import("../engine/state.zig");

pub const marker_key = "control/profile";
pub const marker = state.profile_marker;
pub const configured_marker = "rural.service-profile/2";
pub const fork_request_id: [16]u8 = "rural-profile-01".*;
const init_request_id: [16]u8 = "rural-profile-02".*;
pub const fork_command: state.Command = .{ .fork = .{ .source_branch_id = 1, .target_branch_id = 2, .expected_source_head = 0 } };

/// Same initialization policy reads either pinned RAM or fallible native bytes.
const ProfileView = struct {
    ram: ?state.Snapshot = null,
    native: ?@import("../engine/database.zig").NativeReadHandle = null,
    buffer: ?[]u8 = null,
    allocator: ?std.mem.Allocator = null,
    head: u64,
    fn open(db: *Database, branch: u64, context: state.Context) !ProfileView {
        if (db.backend == .paged) {
            var captured = try db.nativeRead(branch);
            errdefer captured.deinit();
            try state.validateOwnerContext(context, captured.context);
            const buffer = try captured.allocator.alloc(u8, 8192);
            return .{ .native = captured, .head = captured.branch.head, .buffer = buffer, .allocator = captured.allocator };
        }
        const snapshot = try db.snapshot(branch, context);
        return .{ .ram = snapshot, .head = snapshot.head };
    }
    fn get(self: *ProfileView, key: []const u8) !?[]const u8 {
        if (self.native) |*captured| {
            const source: @import("../engine/read_view.zig").Source = .{ .disk = &captured.view };
            return if (try source.getInto(key, self.buffer.?, null)) |entry| entry.value else null;
        }
        return self.ram.?.get(key);
    }
    fn count(self: *const ProfileView) usize {
        return if (self.native) |captured| @intCast(captured.branch.records) else self.ram.?.count();
    }
    fn deinit(self: *ProfileView) void {
        if (self.buffer) |buffer| self.allocator.?.free(buffer);
        if (self.native) |*captured| captured.deinit() else self.ram.?.deinit();
    }
};

pub fn bootstrap(db: *Database) !void {
    var status = try db.status();
    if (status.recovery_required) return error.RecoveryRequired;
    if (status.sequence == 0 and status.branch_slots == 1) {
        _ = try transact(db, fork_request_id, fork_command);
        status = try db.status();
    }
    var control = ProfileView.open(db, 2, status.context) catch |err| switch (err) {
        error.UnknownBranch, error.BranchDeleted => return error.UnrecognizedProfile,
        else => return err,
    };
    defer control.deinit();
    if (try control.get(marker_key)) |value| {
        if (std.mem.eql(u8, value, marker) or std.mem.eql(u8, value, configured_marker) or std.mem.eql(u8, value, @import("control_catalog.zig").intent_marker) or std.mem.eql(u8, value, @import("control_catalog.zig").wallet_marker) or std.mem.eql(u8, value, @import("control_catalog.zig").proposal_marker) or std.mem.eql(u8, value, @import("control_catalog.zig").work_marker)) {
            if (std.mem.eql(u8, value, marker)) {
                if (control.count() != 1 or control.head != 2) return error.UnrecognizedProfile;
            } else {
                if (control.count() <= 1 or control.head <= 2) return error.UnrecognizedProfile;
                if (control.native != null) return error.UnsupportedNativeOperation;
                var arena = std.heap.ArenaAllocator.init(db.allocator);
                defer arena.deinit();
                _ = try @import("control_catalog.zig").load(arena.allocator(), &control.ram.?, null);
            }
            db.validateProfileAnchor() catch |err| switch (err) {
                error.InvalidProfileAnchor => return error.UnrecognizedProfile,
                else => return err,
            };
            var main = ProfileView.open(db, 1, status.context) catch |err| switch (err) {
                error.UnknownBranch, error.BranchDeleted => return error.UnrecognizedProfile,
                else => return err,
            };
            defer main.deinit();
            return;
        }
        if (std.mem.startsWith(u8, value, "rural.service-profile/")) return error.UnsupportedProfileVersion;
        return error.UnrecognizedProfile;
    }
    // Only our exact first fork can resume interrupted initialization. Empty
    // user-created branch 2, deleted records and prior writes do not qualify.
    const receipt = (try db.receipt(db.store_id, 1, fork_request_id, status.context)) orelse return error.UnrecognizedProfile;
    if (status.sequence != 1 or status.branch_slots != 2 or status.receipts != 1 or
        control.count() != 0 or control.head != 1 or receipt.sequence != 1 or
        !std.mem.eql(u8, &receipt.request_hash, &state.Engine.hashCommand(fork_command))) return error.UnrecognizedProfile;
    var main = try ProfileView.open(db, 1, status.context);
    defer main.deinit();
    if (main.count() != 0 or main.head != 0) return error.UnrecognizedProfile;
    _ = try transact(db, init_request_id, .{ .complete_profile = db.store_id });
}

fn transact(db: *Database, id: [16]u8, command: state.Command) !void {
    _ = try db.transact(db.store_id, .{ .receipt_epoch = 1, .context = (try db.status()).context, .request_id = id, .request_hash = state.Engine.hashCommand(command), .command = command });
}

pub const Credentials = struct {
    session_id: [16]u8,
    token: [32]u8,

    pub fn generate(io: std.Io) !Credentials {
        var value: Credentials = undefined;
        try io.randomSecure(&value.session_id);
        try io.randomSecure(&value.token);
        return value;
    }
};

/// Caller owns the directory and exclusive database lock throughout. Files are
/// replaced separately, token first; clients must validate the session against
/// the service. A failed publish must prevent listener admission. Stale files
/// remain after shutdown and are excluded from journal-only backups.
pub fn publish(allocator: std.mem.Allocator, io: std.Io, store_dir: std.Io.Dir, port: u16, store_id: [16]u8, creds: Credentials) !void {
    try publishCredentials(io, store_dir, creds);
    try publishDescriptor(allocator, io, store_dir, port, store_id, creds.session_id, true);
}

pub fn publishCredentials(io: std.Io, store_dir: std.Io.Dir, creds: Credentials) !void {
    const token = std.fmt.bytesToHex(creds.token, .lower);
    const session = std.fmt.bytesToHex(creds.session_id, .lower);
    try replace(io, store_dir, "runtime-owner-token", &token, session);
}

pub fn publishDescriptor(allocator: std.mem.Allocator, io: std.Io, store_dir: std.Io.Dir, port: u16, store_id: [16]u8, session_id: [16]u8, ready: bool) !void {
    if (port == 0) return error.InvalidPort;
    const session = std.fmt.bytesToHex(session_id, .lower);
    const store = std.fmt.bytesToHex(store_id, .lower);
    const descriptor = try std.fmt.allocPrint(allocator, "{{\"protocol\":\"rural.prototype/2\",\"endpoint_port\":{d},\"store_id\":\"{s}\",\"session_id\":\"{s}\",\"owner_token_file\":\"runtime-owner-token\",\"ready\":{}}}\n", .{ port, store, session, ready });
    defer allocator.free(descriptor);
    try replace(io, store_dir, "runtime.json", descriptor, session);
}

fn replace(io: std.Io, dir: std.Io.Dir, name: []const u8, bytes: []const u8, session: [32]u8) !void {
    var buffer: [96]u8 = undefined;
    const temporary = try std.fmt.bufPrint(&buffer, ".rural-runtime-{s}-{s}", .{ session, name });
    const file = try dir.createFile(io, temporary, .{ .exclusive = true, .permissions = .fromMode(0o600) });
    defer file.close(io);
    var owns_temporary = true;
    defer if (owns_temporary) {
        dir.deleteFile(io, temporary) catch {};
    };
    try file.writePositionalAll(io, bytes, 0);
    try file.sync(io);
    try std.Io.Dir.rename(dir, temporary, dir, name, io);
    owns_temporary = false;
    const directory = try dir.openFile(io, ".", .{ .allow_directory = true });
    defer directory.close(io);
    try directory.sync(io);
}

/// Publish independently generated fixture credentials before owner descriptor
/// publication. Any failure must prevent listener admission.
pub fn publishFixtureTokens(allocator: std.mem.Allocator, io: std.Io, dir: std.Io.Dir, session_id: [16]u8, tokens: [2][32]u8) !void {
    _ = allocator;
    const session = std.fmt.bytesToHex(session_id, .lower);
    for ([_][]const u8{ "runtime-fixture-a-token", "runtime-fixture-b-token" }, tokens) |name, bytes| {
        const token = std.fmt.bytesToHex(bytes, .lower);
        try replace(io, dir, name, &token, session);
    }
}
