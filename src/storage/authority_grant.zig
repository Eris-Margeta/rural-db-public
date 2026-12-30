//! Chapter 11 grant@1. The codec establishes canonical layout and the
//! addr(key) and signature-size refinements. Authority evaluation and
//! verification of the signature bytes belong to the grant verifier.
const std = @import("std");
const arena = @import("arena.zig");
const format = @import("grove_format.zig");
const codec = @import("grove_shape.zig");
const Allocator = std.mem.Allocator;

pub const Address = [36]u8;
pub const Object = union(enum) {
    shape: Address,
    kind: Address,
    prefix: struct { shape: Address, key_prefix: []const u8 },
};
pub const Hlc = struct { logical: u64, ms: u64 };

const ed_len = format.ed25519_signature_bytes;
const ml_len = format.mldsa65_signature_bytes;
const addr_type: codec.Type = .addr;
const u64_type: codec.Type = .u64;
const object_fields = [_]codec.Field{
    .{ .name = "kind", .type = .addr },
    .{ .name = "prefix", .type = .{ .record = &.{
        .{ .name = "key_prefix", .type = .bytes },
        .{ .name = "shape", .type = .addr },
    } } },
    .{ .name = "shape", .type = .addr },
};
const grant_shape: codec.Type = .{ .record = &.{
    .{ .name = "actions", .type = .u64 },
    .{ .name = "audit", .type = .addr },
    .{ .name = "depth", .type = .u64 },
    .{ .name = "from_ms", .type = .u64 },
    .{ .name = "hlc", .type = .{ .record = &.{
        .{ .name = "logical", .type = .u64 },
        .{ .name = "ms", .type = .u64 },
    } } },
    .{ .name = "issuer", .type = .addr },
    .{ .name = "object", .type = .{ .one_of = &object_fields } },
    .{ .name = "parent", .type = .{ .opt = &addr_type } },
    .{ .name = "sig_ed25519", .type = .bytes },
    .{ .name = "sig_mldsa65", .type = .bytes },
    .{ .name = "subject", .type = .addr },
    .{ .name = "until_ms", .type = .{ .opt = &u64_type } },
    .{ .name = "until_seq", .type = .{ .opt = &u64_type } },
} };

pub const Grant = struct {
    actions: u64,
    audit: Address,
    depth: u64,
    from_ms: u64,
    hlc: Hlc,
    issuer: Address,
    object: Object,
    parent: ?Address = null,
    sig_ed25519: [ed_len]u8,
    sig_mldsa65: [ml_len]u8,
    subject: Address,
    until_ms: ?u64 = null,
    until_seq: ?u64 = null,

    /// The caller owns the complete envelope and frees it with allocator a.
    pub fn encode(self: *const Grant, a: Allocator) ![]u8 {
        const payload = try self.encodePayload(a, false);
        defer a.free(payload);
        return format.encodeEnvelope(a, format.Kind.grant, payload);
    }

    pub fn signingDigest(self: *const Grant, a: Allocator) ![32]u8 {
        const shape = try shapeAddress(a);
        const payload = try self.encodePayload(a, true);
        defer a.free(payload);
        var hash = std.crypto.hash.Blake3.init(.{});
        hash.update("RURAL-SIG-1");
        hash.update(&shape);
        hash.update(payload);
        var out: [32]u8 = undefined;
        hash.final(&out);
        return out;
    }

    fn validate(self: *const Grant) !void {
        try keyAddress(self.issuer);
        try keyAddress(self.subject);
        try checkAddress(self.audit);
        if (self.parent) |parent| try checkAddress(parent);
        const object = switch (self.object) {
            .shape, .kind => |addr| addr,
            .prefix => |prefix| prefix.shape,
        };
        try checkAddress(object);
    }

    fn encodePayload(self: *const Grant, a: Allocator, zero_signatures: bool) ![]u8 {
        try self.validate();
        const hlc_values = [_]codec.Value{ .{ .u64 = self.hlc.logical }, .{ .u64 = self.hlc.ms } };
        var prefix_values: [2]codec.Value = undefined;
        var value: codec.Value = undefined;
        const tag: u16 = switch (self.object) {
            .kind => |addr| tag: {
                value = .{ .addr = addr };
                break :tag 0;
            },
            .prefix => |prefix| tag: {
                prefix_values = .{ .{ .bytes = prefix.key_prefix }, .{ .addr = prefix.shape } };
                value = .{ .record = &prefix_values };
                break :tag 1;
            },
            .shape => |addr| tag: {
                value = .{ .addr = addr };
                break :tag 2;
            },
        };

        const parent: ?codec.Value = if (self.parent) |addr| .{ .addr = addr } else null;
        const until_ms: ?codec.Value = if (self.until_ms) |ms| .{ .u64 = ms } else null;
        const until_seq: ?codec.Value = if (self.until_seq) |seq| .{ .u64 = seq } else null;
        const zero_ed: [ed_len]u8 = @splat(0);
        const zero_ml: [ml_len]u8 = @splat(0);
        const fields = [_]codec.Value{
            .{ .u64 = self.actions },
            .{ .addr = self.audit },
            .{ .u64 = self.depth },
            .{ .u64 = self.from_ms },
            .{ .record = &hlc_values },
            .{ .addr = self.issuer },
            .{ .one_of = .{ .index = tag, .value = &value } },
            .{ .opt = if (parent) |*v| v else null },
            .{ .bytes = if (zero_signatures) &zero_ed else &self.sig_ed25519 },
            .{ .bytes = if (zero_signatures) &zero_ml else &self.sig_mldsa65 },
            .{ .addr = self.subject },
            .{ .opt = if (until_ms) |*v| v else null },
            .{ .opt = if (until_seq) |*v| v else null },
        };
        return codec.encodeRecord(a, grant_shape, .{ .record = &fields });
    }
};

/// No allocation. The prefix variant's key_prefix borrows bytes. All fixed
/// fields are copied. Decoding a grant does not confer authority.
pub fn decode(bytes: []const u8) !Grant {
    const payload = try format.decodeEnvelope(bytes, format.Kind.grant);
    const view = try codec.decodeRecord(grant_shape, payload, .{});
    const hlc = try field(view, "hlc");
    const variant = try (try field(view, "object")).variant();
    const object: Object = switch (variant.index) {
        0 => .{ .kind = try variant.value.address() },
        1 => .{ .prefix = .{
            .key_prefix = try (try field(variant.value, "key_prefix")).raw(),
            .shape = try (try field(variant.value, "shape")).address(),
        } },
        2 => .{ .shape = try variant.value.address() },
        else => return error.InvalidTag,
    };
    const parent = try (try field(view, "parent")).optional();
    const until_ms = try (try field(view, "until_ms")).optional();
    const until_seq = try (try field(view, "until_seq")).optional();
    const grant: Grant = .{
        .actions = try (try field(view, "actions")).unsigned(),
        .audit = try (try field(view, "audit")).address(),
        .depth = try (try field(view, "depth")).unsigned(),
        .from_ms = try (try field(view, "from_ms")).unsigned(),
        .hlc = .{
            .logical = try (try field(hlc, "logical")).unsigned(),
            .ms = try (try field(hlc, "ms")).unsigned(),
        },
        .issuer = try (try field(view, "issuer")).address(),
        .object = object,
        .parent = if (parent) |v| try v.address() else null,
        .sig_ed25519 = try fixedBytes(view, "sig_ed25519", ed_len),
        .sig_mldsa65 = try fixedBytes(view, "sig_mldsa65", ml_len),
        .subject = try (try field(view, "subject")).address(),
        .until_ms = if (until_ms) |v| try v.unsigned() else null,
        .until_seq = if (until_seq) |v| try v.unsigned() else null,
    };
    try grant.validate();
    return grant;
}

pub const encode = Grant.encode;
pub const signingDigest = Grant.signingDigest;

pub fn shapeAddress(a: Allocator) !Address {
    return codec.shapeAddress(a, grant_shape);
}

/// Content address of all envelope bytes, including both signatures.
pub fn address(bytes: []const u8) Address {
    return arena.blake3Multihash(bytes) ++ [_]u8{ 0, 0 };
}

fn checkAddress(addr: Address) !void {
    format.validateAddress(addr) catch return error.InvalidAddress;
}

fn keyAddress(addr: Address) !void {
    try checkAddress(addr);
    if (addr[0] != format.sha256_code or addr[1] != format.digest_length) return error.InvalidAddress;
}

fn field(view: codec.View, name: []const u8) !codec.View {
    return (try view.field(name)) orelse error.TypeMismatch;
}

fn fixedBytes(view: codec.View, name: []const u8, comptime len: usize) ![len]u8 {
    const raw = try (try field(view, name)).raw();
    if (raw.len != len) return error.InvalidLength;
    return raw[0..len].*;
}
