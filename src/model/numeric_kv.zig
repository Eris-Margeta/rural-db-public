//! Lossless numeric decisions over an existing immutable Engine root. No authority.
const std = @import("std");
const state = @import("../engine/state.zig");
const product = @import("../product/contracts.zig");
pub const namespace = "__rural/numeric-kv/1/";
pub const encoded_len = 10;
pub const max_key_bytes = 256;
pub const max_operations = 32;
pub const max_payload_bytes = 16 * 1024;
pub const Value = union(enum) { signed: i64, unsigned: u64 };
pub const Operation = union(enum) {
    create: struct { key: []const u8, value: Value },
    replace: struct { key: []const u8, expected: Value, value: Value },
    delete: struct { key: []const u8, expected: Value },
    add: struct { key: []const u8, expected: Value, delta: Value },
};
pub const Plan = struct {
    arena: std.heap.ArenaAllocator,
    command: state.Command,
    hash: state.Hash,
    pub fn deinit(self: *Plan) void {
        self.arena.deinit();
        self.* = undefined;
    }
};
pub fn encode(value: Value) [encoded_len]u8 {
    var bytes: [encoded_len]u8 = undefined;
    bytes[0] = 1;
    const bits: u64 = switch (value) {
        .signed => |v| blk: {
            bytes[1] = 1;
            break :blk @bitCast(v);
        },
        .unsigned => |v| blk: {
            bytes[1] = 2;
            break :blk v;
        },
    };
    std.mem.writeInt(u64, bytes[2..10], bits, .little);
    return bytes;
}
pub fn decode(bytes: []const u8) !Value {
    if (bytes.len != encoded_len) return error.InvalidNumericValue;
    if (bytes[0] != 1) return error.UnsupportedVersion;
    const bits = std.mem.readInt(u64, bytes[2..10], .little);
    return switch (bytes[1]) {
        1 => .{ .signed = @bitCast(bits) },
        2 => .{ .unsigned = bits },
        else => error.InvalidNumericValue,
    };
}
pub fn equal(left: Value, right: Value) bool {
    return switch (left) {
        .signed => |v| switch (right) {
            .signed => |r| v == r,
            else => false,
        },
        .unsigned => |v| switch (right) {
            .unsigned => |r| v == r,
            else => false,
        },
    };
}
fn keyOf(op: Operation) []const u8 {
    return switch (op) {
        inline else => |v| v.key,
    };
}
fn address(buffer: *[namespace.len + max_key_bytes]u8, key: []const u8) ![]const u8 {
    if (key.len == 0 or key.len > max_key_bytes) return error.KeyTooLarge;
    @memcpy(buffer[0..namespace.len], namespace);
    @memcpy(buffer[namespace.len..][0..key.len], key);
    return buffer[0 .. namespace.len + key.len];
}
pub fn get(root: *const state.Snapshot, key: []const u8) !?Value {
    if (!product.isDataBranch(root.branch_id)) return error.ForbiddenBranch;
    var buffer: [namespace.len + max_key_bytes]u8 = undefined;
    const bytes = root.get(try address(&buffer, key)) orelse return null;
    return try decode(bytes);
}
fn checkedAdd(value: Value, delta: Value) !Value {
    return switch (value) {
        .signed => |v| switch (delta) {
            .signed => |d| .{ .signed = try std.math.add(i64, v, d) },
            else => error.KindMismatch,
        },
        .unsigned => |v| switch (delta) {
            .unsigned => |d| .{ .unsigned = try std.math.add(u64, v, d) },
            else => error.KindMismatch,
        },
    };
}
/// Owns every command byte. Caller retains this immutable plan and original ID
/// for retries; never re-lower an add after publication. Publisher owns admission.
pub fn lower(allocator: std.mem.Allocator, root: *const state.Snapshot, expected_head: u64, operations: []const Operation, limits: state.Limits) !Plan {
    if (!product.isDataBranch(root.branch_id)) return error.ForbiddenBranch;
    if (root.head != expected_head) return error.HeadConflict;
    if (operations.len == 0 or operations.len > max_operations or operations.len > limits.max_mutations) return error.MutationLimit;
    var arena = std.heap.ArenaAllocator.init(allocator);
    errdefer arena.deinit();
    const a = arena.allocator();
    const mutations = try a.alloc(state.Mutation, operations.len);
    var payload: usize = 0;
    for (operations, 0..) |op, i| {
        const key = keyOf(op);
        for (operations[0..i]) |prior| if (std.mem.eql(u8, key, keyOf(prior))) return error.DuplicateKey;
        var buffer: [namespace.len + max_key_bytes]u8 = undefined;
        const full_key = try address(&buffer, key);
        if (full_key.len > limits.max_key_bytes) return error.KeyTooLarge;
        const existing = if (root.get(full_key)) |bytes| try decode(bytes) else null;
        var next: ?Value = null;
        switch (op) {
            .create => |v| {
                if (existing != null) return error.RecordExists;
                next = v.value;
            },
            .replace => |v| {
                const old = existing orelse return error.NotFound;
                if (!equal(old, v.expected)) return error.CompareConflict;
                next = v.value;
            },
            .delete => |v| {
                const old = existing orelse return error.NotFound;
                if (!equal(old, v.expected)) return error.CompareConflict;
            },
            .add => |v| {
                const old = existing orelse return error.NotFound;
                if (!equal(old, v.expected)) return error.CompareConflict;
                next = try checkedAdd(old, v.delta);
            },
        }
        const value_len: usize = if (next != null) encoded_len else 0;
        if (value_len > limits.max_value_bytes) return error.ValueTooLarge;
        payload = try std.math.add(usize, payload, full_key.len + value_len);
        if (payload > max_payload_bytes or payload > limits.max_request_bytes) return error.RequestTooLarge;
        const owned_key = try a.dupe(u8, full_key);
        if (next) |value| {
            const encoded = encode(value);
            const entry: state.Entry = .{ .key = owned_key, .value = try a.dupe(u8, &encoded) };
            mutations[i] = switch (op) {
                .create => .{ .create = entry },
                else => .{ .put = entry },
            };
        } else mutations[i] = .{ .delete = owned_key };
    }
    const command: state.Command = .{ .batch = .{ .branch_id = root.branch_id, .expected_head = expected_head, .mutations = mutations } };
    return .{ .arena = arena, .command = command, .hash = state.Engine.hashCommand(command) };
}

pub const expiring_namespace = "__rural/numeric-kv-expiring/1/";
pub const expiring_encoded_len = 35;
pub const max_collect_keys = 16;
pub const ClockStamp = struct { domain: [16]u8, now_ms: u64 };
pub const ExpiringRecord = struct { domain: [16]u8, expires_at_ms: u64, value: Value };
pub const ExpiringRead = union(enum) { missing, expired: ExpiringRecord, live: ExpiringRecord };
pub const ExpiringOperation = union(enum) {
    create: struct { key: []const u8, record: ExpiringRecord },
    replace: struct { key: []const u8, expected: ExpiringRecord, record: ExpiringRecord },
    delete: struct { key: []const u8, expected: ExpiringRecord },
    add: struct { key: []const u8, expected: ExpiringRecord, delta: Value },
    collect: struct { key: []const u8, expected: ExpiringRecord },
};
fn nonzeroDomain(domain: [16]u8) bool {
    for (domain) |byte| if (byte != 0) return true;
    return false;
}
/// Caller owns and serializes accepted clock state. This pure decision never
/// reads a host clock or changes admission state on read/lowering failure.
pub fn admitClock(prior: ?ClockStamp, next: ClockStamp) !ClockStamp {
    if (!nonzeroDomain(next.domain)) return error.InvalidClockDomain;
    if (prior) |old| {
        if (!nonzeroDomain(old.domain)) return error.InvalidClockDomain;
        if (!std.mem.eql(u8, &old.domain, &next.domain)) return error.ClockDomainMismatch;
        if (next.now_ms < old.now_ms) return error.ClockRegression;
    }
    return next;
}
pub fn encodeExpiring(record: ExpiringRecord) ![expiring_encoded_len]u8 {
    if (!nonzeroDomain(record.domain)) return error.InvalidClockDomain;
    var bytes: [expiring_encoded_len]u8 = undefined;
    bytes[0] = 1;
    @memcpy(bytes[1..17], &record.domain);
    std.mem.writeInt(u64, bytes[17..25], record.expires_at_ms, .little);
    @memcpy(bytes[25..35], &encode(record.value));
    return bytes;
}
pub fn decodeExpiring(bytes: []const u8) !ExpiringRecord {
    if (bytes.len != expiring_encoded_len) return error.InvalidExpiringValue;
    if (bytes[0] != 1) return error.UnsupportedVersion;
    const domain: [16]u8 = bytes[1..17].*;
    if (!nonzeroDomain(domain)) return error.InvalidClockDomain;
    return .{ .domain = domain, .expires_at_ms = std.mem.readInt(u64, bytes[17..25], .little), .value = try decode(bytes[25..35]) };
}
fn expiringAddress(buffer: *[expiring_namespace.len + max_key_bytes]u8, key: []const u8) ![]const u8 {
    if (key.len == 0 or key.len > max_key_bytes) return error.KeyTooLarge;
    @memcpy(buffer[0..expiring_namespace.len], expiring_namespace);
    @memcpy(buffer[expiring_namespace.len..][0..key.len], key);
    return buffer[0 .. expiring_namespace.len + key.len];
}
fn recordAt(root: *const state.Snapshot, key: []const u8, clock: ClockStamp) !?ExpiringRecord {
    var buffer: [expiring_namespace.len + max_key_bytes]u8 = undefined;
    const bytes = root.get(try expiringAddress(&buffer, key)) orelse return null;
    const record = try decodeExpiring(bytes);
    if (!std.mem.eql(u8, &record.domain, &clock.domain)) return error.ClockDomainMismatch;
    return record;
}
pub fn getExpiring(root: *const state.Snapshot, key: []const u8, prior: ?ClockStamp, next: ClockStamp) !ExpiringRead {
    if (!product.isDataBranch(root.branch_id)) return error.ForbiddenBranch;
    const clock = try admitClock(prior, next);
    const record = (try recordAt(root, key, clock)) orelse return .missing;
    return if (clock.now_ms < record.expires_at_ms) .{ .live = record } else .{ .expired = record };
}
fn equalRecord(left: ExpiringRecord, right: ExpiringRecord) bool {
    return std.mem.eql(u8, &left.domain, &right.domain) and left.expires_at_ms == right.expires_at_ms and equal(left.value, right.value);
}
fn newRecord(record: ExpiringRecord, clock: ClockStamp) !void {
    if (!nonzeroDomain(record.domain)) return error.InvalidClockDomain;
    if (!std.mem.eql(u8, &record.domain, &clock.domain)) return error.ClockDomainMismatch;
    if (record.expires_at_ms <= clock.now_ms) return error.DeadlineElapsed;
}
fn expiringKey(op: ExpiringOperation) []const u8 {
    return switch (op) {
        inline else => |value| value.key,
    };
}
/// Uses the existing owned Plan/Engine publication and receipt namespace.
/// Retry the original plan and ID; never lower again with a later clock.
pub fn lowerExpiring(allocator: std.mem.Allocator, root: *const state.Snapshot, expected_head: u64, prior: ?ClockStamp, next_clock: ClockStamp, operations: []const ExpiringOperation, limits: state.Limits) !Plan {
    if (!product.isDataBranch(root.branch_id)) return error.ForbiddenBranch;
    if (root.head != expected_head) return error.HeadConflict;
    const clock = try admitClock(prior, next_clock);
    if (operations.len == 0 or operations.len > max_operations or operations.len > limits.max_mutations) return error.MutationLimit;
    var collect_count: usize = 0;
    for (operations) |op| if (op == .collect) {
        collect_count += 1;
    };
    if (collect_count > max_collect_keys) return error.CollectionLimit;
    var arena = std.heap.ArenaAllocator.init(allocator);
    errdefer arena.deinit();
    const a = arena.allocator();
    const mutations = try a.alloc(state.Mutation, operations.len);
    var payload: usize = 0;
    for (operations, 0..) |op, i| {
        const key = expiringKey(op);
        for (operations[0..i]) |other| if (std.mem.eql(u8, key, expiringKey(other))) return error.DuplicateKey;
        var buffer: [expiring_namespace.len + max_key_bytes]u8 = undefined;
        const full_key = try expiringAddress(&buffer, key);
        if (full_key.len > limits.max_key_bytes) return error.KeyTooLarge;
        const existing = try recordAt(root, key, clock);
        var next: ?ExpiringRecord = null;
        switch (op) {
            .create => |v| {
                if (existing) |old| return if (clock.now_ms >= old.expires_at_ms) error.ExpiredNotCollected else error.RecordExists;
                try newRecord(v.record, clock);
                next = v.record;
            },
            else => {
                const old = existing orelse return error.NotFound;
                const expected = switch (op) {
                    .create => unreachable,
                    inline else => |v| v.expected,
                };
                if (!equalRecord(old, expected)) return error.CompareConflict;
                switch (op) {
                    .add => |v| {
                        if (clock.now_ms >= old.expires_at_ms) return error.RecordExpired;
                        next = old;
                        next.?.value = try checkedAdd(old.value, v.delta);
                    },
                    .replace => |v| {
                        if (clock.now_ms >= old.expires_at_ms) return error.RecordExpired;
                        try newRecord(v.record, clock);
                        next = v.record;
                    },
                    .collect => if (clock.now_ms < old.expires_at_ms) return error.RecordLive,
                    .delete => {},
                    .create => unreachable,
                }
            },
        }
        const value_len: usize = if (next != null) expiring_encoded_len else 0;
        if (value_len > limits.max_value_bytes) return error.ValueTooLarge;
        payload = try std.math.add(usize, payload, full_key.len + value_len);
        if (payload > max_payload_bytes or payload > limits.max_request_bytes) return error.RequestTooLarge;
        const owned_key = try a.dupe(u8, full_key);
        if (next) |record| {
            const bytes = try encodeExpiring(record);
            const entry: state.Entry = .{ .key = owned_key, .value = try a.dupe(u8, &bytes) };
            mutations[i] = switch (op) {
                .create => .{ .create = entry },
                else => .{ .put = entry },
            };
        } else mutations[i] = .{ .delete = owned_key };
    }
    const command: state.Command = .{ .batch = .{ .branch_id = root.branch_id, .expected_head = expected_head, .mutations = mutations } };
    return .{ .arena = arena, .command = command, .hash = state.Engine.hashCommand(command) };
}
