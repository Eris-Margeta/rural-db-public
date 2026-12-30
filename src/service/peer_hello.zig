//! Opt-in RU-08 Hello body revision 1. This is a body codec for the existing
//! authenticated ordered carrier. Bootstrap Hello frames use version 1 and
//! request zero. No field proves authentication, enrollment or durability.
//!
//! Wire order: u16 revision; local and expected remote RU-07 node names;
//! store, local life and expected remote life (16 bytes each); u64 table
//! version and 32-byte digest; u64 enrollment floor; u16 reader and writer
//! floors; 32-byte durable required-feature digest; protocol, readable and
//! writable min/max pairs (u16 each); advertised feature vector (name and
//! protocol pair per entry); mandatory feature-name vector; u64 object mask;
//! u32 outer, control, part and record caps, u8 request cap, u32 decoded cap;
//! u64 wire, decoded and visit credits. Integers are unsigned little-endian.
//! Every string uses a u32 byte length, every vector a u32 count. Both feature
//! vectors are strictly byte-ordered. There is no padding or trailing data.
const std = @import("std");
const peer = @import("peer_session.zig");
const frame = @import("peer_frames.zig");
const ru07 = @import("../storage/replica_codec.zig");
const fields = @import("../storage/store_payload.zig");
const types = @import("../storage/transaction_types.zig");

pub const revision: u16 = 1;
pub const bootstrap_version: u16 = 1;
pub const max_features = types.max_features;
pub const max_feature_name = types.max_stream;
const max_node_name = 32;
const prefix_cost = @sizeOf(u16) + 2 * @sizeOf(u32) + 3 * @sizeOf(peer.Life) +
    2 * @sizeOf(u64) + 2 * @sizeOf(peer.Digest) + 8 * @sizeOf(u16);
const suffix_cost = @sizeOf(u64) + 5 * @sizeOf(u32) + @sizeOf(u8) + 3 * @sizeOf(u64);
const fixed_bytes = prefix_cost + 2 * @sizeOf(u32) + suffix_cost;
pub const max_body_bytes = fixed_bytes + 2 * max_node_name +
    max_features * (2 * (@sizeOf(u32) + max_feature_name) + 2 * @sizeOf(u16));
comptime {
    if (max_body_bytes > frame.max_control_body) @compileError("Hello exceeds the control message bound");
}

/// One caller-owned, bounded decode workspace. The decoded slices borrow the
/// workspace and immutable body and are invalidated when either is reused.
pub const Scratch = struct {
    features: [max_features]peer.Feature = undefined,
    required: [max_features][]const u8 = undefined,
};

pub const DecodeError = error{ Malformed, VersionUnsupported };

pub fn decode(body: []const u8, scratch: *Scratch) DecodeError!peer.Hello {
    if (body.len > max_body_bytes) return error.Malformed;
    var r = fields.Reader.init(body);
    if (try r.int(u16) != revision) return error.VersionUnsupported;
    const local = peer.Name.init(try r.limitedBytes(max_node_name)) catch return error.Malformed;
    const remote = peer.Name.init(try r.limitedBytes(max_node_name)) catch return error.Malformed;
    const store = (try r.id()).*;
    const life = (try r.id()).*;
    const expected_remote_life = (try r.id()).*;
    const policy: peer.PolicyStamp = .{
        .table = .{ .version = try r.int(u64), .digest = try digest(&r) },
        .enrollment_floor = try r.int(u64),
        .formats = .{ .reader = try r.int(u16), .writer = try r.int(u16) },
        .required_features = try digest(&r),
    };
    const protocols = try versions(&r);
    const readable = try versions(&r);
    const writable = try versions(&r);
    const features = scratch.features[0..try featureCount(&r)];
    for (features) |*feature| feature.* = .{ .name = try r.limitedBytes(max_feature_name), .protocols = try versions(&r) };
    const required = scratch.required[0..try featureCount(&r)];
    for (required) |*name| name.* = try r.limitedBytes(max_feature_name);
    const hello: peer.Hello = .{
        .local = local,
        .expected_remote = remote,
        .store = store,
        .life = life,
        .expected_remote_life = expected_remote_life,
        .policy = policy,
        .protocols = protocols,
        .readable = readable,
        .writable = writable,
        .features = features,
        .required = required,
        .objects = try r.int(u64),
        .limits = .{
            .outer_payload = try r.int(u32),
            .control_body = try r.int(u32),
            .part_body = try r.int(u32),
            .records_body = try r.int(u32),
            .requests = try r.int(u8),
            .in_flight_decoded = try r.int(u32),
        },
        .credit = .{ .wire = try r.int(u64), .decoded = try r.int(u64), .visits = try r.int(u64) },
    };
    try r.finish();
    _ = try encodedSize(hello);
    return hello;
}

fn digest(r: *fields.Reader) error{Malformed}!peer.Digest {
    return (try r.take(@sizeOf(peer.Digest)))[0..@sizeOf(peer.Digest)].*;
}

fn versions(r: *fields.Reader) error{Malformed}!peer.Versions {
    return .{ .min = try r.int(u16), .max = try r.int(u16) };
}

fn featureCount(r: *fields.Reader) error{Malformed}!usize {
    const count = try r.int(u32);
    if (count > max_features) return error.Malformed;
    return count;
}

fn verifyVersions(range: peer.Versions) error{Malformed}!void {
    if (range.min == 0 or range.min > range.max) return error.Malformed;
}

fn verifyName(previous: []const u8, name: []const u8) error{Malformed}!void {
    if (name.len > max_feature_name or std.mem.order(u8, previous, name) != .lt) return error.Malformed;
}

pub fn encodedSize(hello: peer.Hello) error{Malformed}!usize {
    _ = peer.Name.decode(&hello.local.raw) catch return error.Malformed;
    _ = peer.Name.decode(&hello.expected_remote.raw) catch return error.Malformed;
    if (hello.local.eql(hello.expected_remote) or std.mem.allEqual(u8, &hello.store, 0) or
        std.mem.allEqual(u8, &hello.life, 0) or std.mem.allEqual(u8, &hello.expected_remote_life, 0) or
        std.meta.eql(hello.life, hello.expected_remote_life)) return error.Malformed;

    const policy = hello.policy;
    if (policy.table.version == 0 or policy.table.version > ru07.max_sequence or
        policy.enrollment_floor == 0 or policy.enrollment_floor > policy.table.version or
        policy.formats.reader == 0 or policy.formats.writer == 0) return error.Malformed;
    try verifyVersions(hello.protocols);
    try verifyVersions(hello.readable);
    try verifyVersions(hello.writable);
    hello.limits.validate() catch return error.Malformed;
    if (hello.features.len > max_features or hello.required.len > max_features) return error.Malformed;

    var size = fixed_bytes + hello.local.slice().len + hello.expected_remote.slice().len;
    var previous: []const u8 = "";
    for (hello.features) |feature| {
        try verifyName(previous, feature.name);
        try verifyVersions(feature.protocols);
        size += @sizeOf(u32) + feature.name.len + 2 * @sizeOf(u16);
        previous = feature.name;
    }
    previous = "";
    var available = hello.features;
    for (hello.required) |required| {
        try verifyName(previous, required);
        while (available.len != 0 and std.mem.order(u8, available[0].name, required) == .lt) available = available[1..];
        if (available.len == 0 or !std.mem.eql(u8, available[0].name, required)) return error.Malformed;
        size += @sizeOf(u32) + required.len;
        previous = required;
    }
    return size;
}

const Writer = struct {
    rest: []u8,

    fn write(w: *Writer, bytes: []const u8) void {
        @memcpy(w.rest[0..bytes.len], bytes);
        w.rest = w.rest[bytes.len..];
    }

    fn int(w: *Writer, comptime T: type, value: T) void {
        std.mem.writeInt(T, w.rest[0..@sizeOf(T)], value, .little);
        w.rest = w.rest[@sizeOf(T)..];
    }

    fn string(w: *Writer, value: []const u8) void {
        w.int(u32, @intCast(value.len));
        w.write(value);
    }

    fn pair(w: *Writer, range: peer.Versions) void {
        w.int(u16, range.min);
        w.int(u16, range.max);
    }
};

/// The caller owns the returned buffer. Validate the entire offer first.
pub fn encode(a: std.mem.Allocator, hello: peer.Hello) ![]u8 {
    const bytes = try a.alloc(u8, try encodedSize(hello));
    encodeSized(bytes, hello);
    return bytes;
}

pub fn encodeInto(out: []u8, hello: peer.Hello) error{ Malformed, BufferTooSmall }![]u8 {
    const size = try encodedSize(hello);
    if (out.len < size) return error.BufferTooSmall;
    const bytes = out[0..size];
    encodeSized(bytes, hello);
    return bytes;
}

fn encodeSized(bytes: []u8, hello: peer.Hello) void {
    var w = Writer{ .rest = bytes };
    w.int(u16, revision);
    w.string(hello.local.slice());
    w.string(hello.expected_remote.slice());
    w.write(&hello.store);
    w.write(&hello.life);
    w.write(&hello.expected_remote_life);
    w.int(u64, hello.policy.table.version);
    w.write(&hello.policy.table.digest);
    w.int(u64, hello.policy.enrollment_floor);
    w.int(u16, hello.policy.formats.reader);
    w.int(u16, hello.policy.formats.writer);
    w.write(&hello.policy.required_features);
    w.pair(hello.protocols);
    w.pair(hello.readable);
    w.pair(hello.writable);
    w.int(u32, @intCast(hello.features.len));
    for (hello.features) |feature| {
        w.string(feature.name);
        w.pair(feature.protocols);
    }
    w.int(u32, @intCast(hello.required.len));
    for (hello.required) |required| w.string(required);
    w.int(u64, hello.objects);
    w.int(u32, hello.limits.outer_payload);
    w.int(u32, hello.limits.control_body);
    w.int(u32, hello.limits.part_body);
    w.int(u32, hello.limits.records_body);
    w.int(u8, hello.limits.requests);
    w.int(u32, hello.limits.in_flight_decoded);
    w.int(u64, hello.credit.wire);
    w.int(u64, hello.credit.decoded);
    w.int(u64, hello.credit.visits);
    std.debug.assert(w.rest.len == 0);
}

/// Bind two already-reassembled Hello bodies to the current authenticated
/// channel before considering their advertised capabilities or limits. A
/// rejected active handshake drains. A stale handle cannot drain its successor.
pub fn negotiate(session: *peer.Session, handle: peer.Handle, local_body: []const u8, remote_body: []const u8) !peer.Agreement {
    try session.authorizeKind(handle, @intFromEnum(frame.Kind.hello));
    errdefer session.drain(handle) catch {};
    var local_scratch: Scratch = undefined;
    var remote_scratch: Scratch = undefined;
    const local = try decode(local_body, &local_scratch);
    const remote = try decode(remote_body, &remote_scratch);
    return session.negotiate(handle, local, remote);
}
