//! Boundaries shared by the embedded and local-service transaction dispatchers.
//! All arguments are borrowed for one request. The authenticated principal is
//! supplied independently by the host. A client ID alone grants no authority.
const std = @import("std");
pub const grants = @import("grant_envelope.zig");
pub const Scope = grants.Scope;
pub const Id = grants.Id;
pub const Hash = [34]u8;
pub const Digest = [32]u8;
pub const version: u16 = 1;
pub const max_request = 1 << 20;
pub const max_key = 4096;
pub const max_keys = 16;
pub const max_facts = 256;
pub const max_pins = 256;
pub const max_allocations = grants.max_allocations;
pub const max_stream = 255;
pub const max_features = 64;
pub const max_credit = 1 << 20;
pub const max_floors = 256;

/// This limits public snapshots only. Ledger replay, reply retirement and
/// physical retention are deliberately independent of the public window.
pub fn publicFloor(generation: u64, window: u64) u64 {
    return if (window == 0) 0 else generation -| (window - 1);
}

pub const window_prefix = "watch-window-v1/";
pub fn windowFeature(window: u64) [window_prefix.len + 16]u8 {
    var bytes: [8]u8 = undefined;
    std.mem.writeInt(u64, &bytes, window, .big);
    return window_prefix.* ++ std.fmt.bytesToHex(bytes, .lower);
}

pub fn parseWindow(feature: []const u8) !?u64 {
    if (!std.mem.startsWith(u8, feature, window_prefix)) return null;
    if (feature.len != window_prefix.len + 16) return error.Malformed;
    const n = std.fmt.parseInt(u64, feature[window_prefix.len..], 16) catch return error.Malformed;
    if (n == 0 or !std.mem.eql(u8, feature, &windowFeature(n))) return error.Malformed;
    return n;
}

pub const Operation = enum(u16) {
    describe = 0x0100,
    commit = 0x0101,
    resolve = 0x0102,
    retire = 0x0103,
    watch = 0x0104,
    read_at = 0x0105,
    checkpoint = 0x0106,
};
pub const Describe = struct {
    scope: Scope,
    required: []const []const u8 = &.{},
    reader_floor: u16 = version,
    writer_floor: u16 = version,
};
pub const Expected = struct { key: []const u8, generation: u64, address: ?Hash = null };
pub const Write = struct { key: []const u8, address: ?Hash = null };
pub const Fact = struct {
    stream: []const u8,
    sequence: u64,
    kind: u16,
    schema: u16,
    payload: Hash,
};
pub const RootKind = enum(u8) { blob = 1, rlo1 = 2 };
pub const PinOp = enum(u8) { acquire = 1, release = 2 };
pub const Pin = struct { id: Id, kind: RootKind, root: Hash, owner: Id, op: PinOp };
pub const Commit = struct {
    scope: Scope,
    client: Id,
    serial: u64,
    epoch: u64,
    expected: []const Expected = &.{},
    writes: []const Write = &.{},
    facts: []const Fact = &.{},
    pins: []const Pin = &.{},
    allocations: []const grants.Allocation = &.{},
    reply: Hash,
};
pub const Resolve = struct { scope: Scope, client: Id, serial: u64, digest: Digest };
pub const Retire = struct { scope: Scope, client: Id, through: u64, expected_floor: u64 };
pub const Watch = struct { scope: Scope, life: Id, after: u64, interests: []const []const u8 = &.{}, credit: u32 };
pub const ReadAt = struct {
    scope: Scope,
    generation: u64,
    keys: []const []const u8 = &.{},
    prefix: ?[]const u8 = null,
    cursor: ?[]const u8 = null,
    credit: u32,
};
pub const Floor = struct { client: Id, through: u64 };
pub const Checkpoint = struct { scope: Scope, generation: u64, floors: []const Floor = &.{} };
pub const Request = union(Operation) {
    describe: Describe,
    commit: Commit,
    resolve: Resolve,
    retire: Retire,
    watch: Watch,
    read_at: ReadAt,
    checkpoint: Checkpoint,

    pub fn scope(self: Request) Scope {
        return switch (self) {
            inline else => |op| op.scope,
        };
    }
};
