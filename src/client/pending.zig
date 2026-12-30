//! One private, durable native intent per profile; never replays on load.
const std = @import("std");
const mutation = @import("mutation.zig");
const client = @import("client.zig");
const wire = @import("../product/wire.zig");
const framing = @import("../mcp/framing.zig");
const A = std.mem.Allocator;
const Principal = @import("session.zig").Principal;
pub const name = "native-pending.json";
pub const lock_name = ".native-intent.lock";
pub const max_bytes = 2 * 1024 * 1024;
const Envelope = struct { format_version: u8, version: u8, receipt_epoch: []const u8, store_id: []const u8, branch_id: []const u8, request_id: []const u8, body: []const u8 };
const Envelope5 = struct { format_version: u8, version: u8, receipt_epoch: []const u8, store_id: []const u8, branch_id: []const u8, request_id: []const u8, body: []const u8, principal: []const u8 };
/// Only current command-domain envelopes are admitted.
pub fn fromBodyPrincipal(a: A, store: [16]u8, raw: []const u8, version: u8, principal: Principal) !mutation.Command {
    if (version == 8) return @import("proposals.zig").fromBody(a, store, raw, principal);
    if (version == 7) return @import("wallet.zig").fromBody(a, store, raw, principal);
    if (version == 6) return @import("mandates.zig").fromBody(a, store, raw, principal);
    if (version == 5) return @import("compass.zig").fromBody(a, store, raw, principal);
    if (principal != .owner) return error.InvalidPending;
    return fromBodyVersion(a, store, raw, version);
}
fn principalName(principal: Principal) []const u8 {
    return switch (principal) {
        .owner => "owner",
        .fixture_a => "fixture-a",
        .fixture_b => "fixture-b",
    };
}
fn parsePrincipal(value: []const u8) !Principal {
    inline for (.{ Principal.owner, Principal.fixture_a, Principal.fixture_b }) |p| if (std.mem.eql(u8, value, principalName(p))) return p;
    return error.InvalidPending;
}

pub fn fromBodyVersion(a: A, store: [16]u8, raw: []const u8, version: u8) !mutation.Command {
    if (version == 3) return mutation.fromBranchBody(a, store, raw) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return error.InvalidPending,
    };
    if (version == 4) return mutation.fromMergeBody(a, store, raw) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return error.InvalidPending,
    };
    if (version != 2) return error.InvalidPending;
    framing.preflight(a, raw, .{ .max_message_bytes = 1024 * 1024, .max_depth = 16, .max_fields = 4096, .max_values = 8192, .max_value_bytes = 64 * 1024 }) catch |err| switch (err) {
        error.ParseBudgetExceeded => return error.OutOfMemory,
        else => return err,
    };
    const Request = struct { protocol: []const u8, store_id: []const u8, receipt_epoch: []const u8, request_id: []const u8, branch_id: []const u8, expected_head: []const u8, operation: []const u8, arguments: std.json.Value };
    var parsed = try std.json.parseFromSlice(Request, a, raw, .{ .duplicate_field_behavior = .@"error", .parse_numbers = false });
    defer parsed.deinit();
    const r = parsed.value;
    if (!std.mem.eql(u8, r.protocol, client.protocol) or !std.mem.eql(u8, &(try wire.parseRequestId(r.store_id)), &store) or r.arguments != .object) return error.InvalidPending;
    const stamp: @import("../product/contracts.zig").ViewStamp = .{ .store_id = store, .branch_id = try wire.parseDecimal(r.branch_id), .snapshot = try wire.parseDecimal(r.expected_head), .schema_version = 1, .metric_version = 1, .authority_epoch = 1, .coverage_position = 1 };
    const epoch = try wire.parseDecimal(r.receipt_epoch);
    if (epoch == 0) return error.InvalidPending;
    const identity: mutation.ReceiptIdentity = .{ .receipt_epoch = epoch, .request_id = try wire.parseRequestId(r.request_id) };
    const args = r.arguments.object;
    var checked: mutation.Command = undefined;
    if (std.mem.eql(u8, r.operation, "create") or std.mem.eql(u8, r.operation, "merge_patch") or std.mem.eql(u8, r.operation, "delete")) {
        const op: mutation.Operation = if (std.mem.eql(u8, r.operation, "create")) .create else if (std.mem.eql(u8, r.operation, "merge_patch")) .replace else .delete;
        try allowed(args, switch (op) {
            .create => &.{ "collection", "id", "body" },
            .replace => &.{ "collection", "id", "set", "unset", "expected_revision" },
            .delete => &.{ "collection", "id", "expected_revision" },
        });
        var unset: [256][]const u8 = undefined;
        var unset_len: usize = 0;
        if (args.get("unset")) |v| {
            if (v != .array or v.array.items.len > unset.len) return error.InvalidPending;
            for (v.array.items, 0..) |item, index| unset[index] = try valueString(item);
            unset_len = v.array.items.len;
        }
        checked = try mutation.prepareDocument(a, stamp, identity, op, try argString(args, "collection"), try argString(args, "id"), if (op == .delete) .null else args.get(if (op == .create) "body" else "set") orelse return error.InvalidPending, unset[0..unset_len], if (args.get("expected_revision")) |v| try wire.parseDecimal(try valueString(v)) else null);
    } else if (std.mem.eql(u8, r.operation, "define_schema")) {
        try allowed(args, &.{ "collection", "schema" });
        checked = try mutation.prepareSchema(a, stamp, identity, try argString(args, "collection"), args.get("schema") orelse return error.InvalidPending);
    } else if (std.mem.eql(u8, r.operation, "create_relation")) {
        try allowed(args, &.{ "id", "from", "to", "kind", "properties" });
        checked = try mutation.prepareRelation(a, stamp, identity, .create, try argString(args, "id"), try argString(args, "from"), try argString(args, "to"), try argString(args, "kind"), args.get("properties") orelse return error.InvalidPending);
    } else if (std.mem.eql(u8, r.operation, "delete_relation")) {
        try allowed(args, &.{"id"});
        checked = try mutation.prepareRelation(a, stamp, identity, .delete, try argString(args, "id"), null, null, null, .null);
    } else return error.InvalidPending;
    defer checked.deinit(a);
    return .{ .store_id = store, .branch_id = stamp.branch_id, .receipt_epoch = epoch, .request_id = identity.request_id, .body = try a.dupe(u8, raw), .pending_version = version };
}
fn valueString(v: std.json.Value) ![]const u8 {
    return if (v == .string) v.string else error.InvalidPending;
}
fn argString(args: std.json.ObjectMap, key: []const u8) ![]const u8 {
    return valueString(args.get(key) orelse return error.InvalidPending);
}
fn allowed(args: std.json.ObjectMap, keys: []const []const u8) !void {
    for (args.keys()) |key| {
        var found = false;
        for (keys) |candidate| if (std.mem.eql(u8, key, candidate)) {
            found = true;
            break;
        };
        if (!found) return error.InvalidPending;
    }
}

fn equal(x: *const mutation.Command, y: *const mutation.Command) bool {
    return x.receipt_epoch == y.receipt_epoch and x.principal == y.principal and x.pending_version == y.pending_version and x.branch_id == y.branch_id and std.mem.eql(u8, &x.store_id, &y.store_id) and std.mem.eql(u8, &x.request_id, &y.request_id) and std.mem.eql(u8, x.body, y.body);
}
fn lock(io: std.Io, dir: std.Io.Dir) !std.Io.File {
    const file = dir.createFile(io, lock_name, .{ .read = true, .exclusive = true, .permissions = .fromMode(0o600) }) catch |err| switch (err) {
        error.PathAlreadyExists => try dir.openFile(io, lock_name, .{ .mode = .read_write, .follow_symlinks = false }),
        else => return err,
    };
    errdefer file.close(io);
    if ((try file.stat(io)).kind != .file) return error.InvalidPending;
    if (!(try file.tryLock(io, .exclusive))) return error.PendingBusy;
    return file;
}
fn syncDir(io: std.Io, dir: std.Io.Dir) !void {
    const file = try dir.openFile(io, ".", .{ .allow_directory = true });
    defer file.close(io);
    try file.sync(io);
}
fn read(a: A, io: std.Io, dir: std.Io.Dir) !?mutation.Command {
    const file = dir.openFile(io, name, .{ .follow_symlinks = false }) catch |err| switch (err) {
        error.FileNotFound => return null,
        else => return err,
    };
    defer file.close(io);
    const stat = try file.stat(io);
    if (stat.kind != .file or stat.size > max_bytes) return error.InvalidPending;
    const bytes = try a.alloc(u8, @intCast(stat.size));
    defer a.free(bytes);
    if (try file.readPositionalAll(io, bytes, 0) != bytes.len or (try file.stat(io)).size != stat.size) return error.InvalidPending;
    var generic = try std.json.parseFromSlice(std.json.Value, a, bytes, .{ .duplicate_field_behavior = .@"error" });
    defer generic.deinit();
    if (generic.value != .object) return error.InvalidPending;
    const format_version = generic.value.object.get("format_version") orelse return error.InvalidPending;
    if (format_version != .integer or format_version.integer != 2) return error.InvalidPending;
    const version = generic.value.object.get("version") orelse return error.InvalidPending;
    if (version == .integer and (version.integer == 5 or version.integer == 6 or version.integer == 7 or version.integer == 8)) {
        var parsed = try std.json.parseFromSlice(Envelope5, a, bytes, .{ .duplicate_field_behavior = .@"error" });
        defer parsed.deinit();
        const e = parsed.value;
        if (e.format_version != 2) return error.InvalidPending;
        var command = try fromBodyPrincipal(a, try wire.parseRequestId(e.store_id), e.body, e.version, try parsePrincipal(e.principal));
        errdefer command.deinit(a);
        if (command.receipt_epoch != try wire.parseDecimal(e.receipt_epoch) or command.branch_id != try wire.parseDecimal(e.branch_id) or !std.mem.eql(u8, &command.request_id, &(try wire.parseRequestId(e.request_id)))) return error.InvalidPending;
        return command;
    }
    var parsed = try std.json.parseFromSlice(Envelope, a, bytes, .{ .duplicate_field_behavior = .@"error" });
    defer parsed.deinit();
    const e = parsed.value;
    if (e.format_version != 2) return error.InvalidPending;
    var command = try fromBodyVersion(a, try wire.parseRequestId(e.store_id), e.body, e.version);
    errdefer command.deinit(a);
    if (command.receipt_epoch != try wire.parseDecimal(e.receipt_epoch) or command.branch_id != try wire.parseDecimal(e.branch_id) or !std.mem.eql(u8, &command.request_id, &(try wire.parseRequestId(e.request_id)))) return error.InvalidPending;
    return command;
}
pub fn load(a: A, io: std.Io, path: []const u8) !?mutation.Command {
    const dir = try std.Io.Dir.cwd().openDir(io, path, .{});
    defer dir.close(io);
    const guard = try lock(io, dir);
    defer guard.close(io);
    defer guard.unlock(io);
    return read(a, io, dir);
}
pub fn save(a: A, io: std.Io, path: []const u8, command: *const mutation.Command) !void {
    var validated = try fromBodyPrincipal(a, command.store_id, command.body, command.pending_version, command.principal);
    defer validated.deinit(a);
    if (!equal(command, &validated)) return error.InvalidPending;
    const dir = try std.Io.Dir.cwd().openDir(io, path, .{});
    defer dir.close(io);
    const guard = try lock(io, dir);
    defer guard.close(io);
    defer guard.unlock(io);
    if (try read(a, io, dir)) |found| {
        var existing = found;
        defer existing.deinit(a);
        if (!equal(command, &existing)) return error.PendingConflict;
        const retained = try dir.openFile(io, name, .{ .mode = .read_write, .follow_symlinks = false });
        defer retained.close(io);
        try retained.sync(io);
        try syncDir(io, dir);
        return;
    }
    const store = std.fmt.bytesToHex(command.store_id, .lower);
    const request = std.fmt.bytesToHex(command.request_id, .lower);
    if (command.receipt_epoch == 0) return error.InvalidPending;
    var epoch_buf: [20]u8 = undefined;
    var branch_buf: [20]u8 = undefined;
    const bytes = if (command.pending_version == 5 or command.pending_version == 6 or command.pending_version == 7 or command.pending_version == 8) try std.json.Stringify.valueAlloc(a, Envelope5{ .format_version = 2, .receipt_epoch = try std.fmt.bufPrint(&epoch_buf, "{d}", .{command.receipt_epoch}), .version = command.pending_version, .principal = principalName(command.principal), .store_id = &store, .request_id = &request, .branch_id = try std.fmt.bufPrint(&branch_buf, "{d}", .{command.branch_id}), .body = command.body }, .{}) else try std.json.Stringify.valueAlloc(a, Envelope{ .format_version = 2, .receipt_epoch = try std.fmt.bufPrint(&epoch_buf, "{d}", .{command.receipt_epoch}), .version = command.pending_version, .store_id = &store, .request_id = &request, .branch_id = try std.fmt.bufPrint(&branch_buf, "{d}", .{command.branch_id}), .body = command.body }, .{});
    defer a.free(bytes);
    if (bytes.len > max_bytes) return error.InvalidPending;
    const file = try dir.createFile(io, name, .{ .exclusive = true, .permissions = .fromMode(0o600) });
    defer file.close(io);
    errdefer {
        const protection = io.swapCancelProtection(.blocked);
        defer _ = io.swapCancelProtection(protection);
        dir.deleteFile(io, name) catch {};
        syncDir(io, dir) catch {};
    }
    try file.writePositionalAll(io, bytes, 0);
    try file.sync(io);
    try syncDir(io, dir);
}
pub fn clear(a: A, io: std.Io, path: []const u8, command: *const mutation.Command) !void {
    const dir = try std.Io.Dir.cwd().openDir(io, path, .{});
    defer dir.close(io);
    const guard = try lock(io, dir);
    defer guard.close(io);
    defer guard.unlock(io);
    if (try read(a, io, dir)) |found| {
        var existing = found;
        defer existing.deinit(a);
        if (!equal(command, &existing)) return error.PendingConflict;
        try dir.deleteFile(io, name);
        try syncDir(io, dir);
    }
}
pub fn definitiveRejection(response: *const client.Response) bool {
    const code = response.errorCode() orelse return false;
    // Queue admission can refuse an exact retry before looking up its earlier receipt.
    if (std.mem.eql(u8, code, "busy")) return false;
    // An uncertain/storage/identity error can never grant discard authority,
    // even if a faulty peer attaches a contradictory proof marker.
    for ([_][]const u8{ "outcome_unknown", "receipt_expired_unknown_outcome", "storage_unavailable", "corrupt_store", "deadline_exceeded", "stale_session", "internal", "unavailable" }) |uncertain| if (std.mem.eql(u8, code, uncertain)) return false;
    const failure = response.parsed.value.object.get("error").?;
    if (failure.object.get("rejection_proven")) |proof| if (proof == .bool and proof.bool) return true;
    return false;
}
