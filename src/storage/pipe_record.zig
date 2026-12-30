//! Canonical kind-18 pipe declaration record. This codec checks structure
//! and refinements. Enrollment and signature verification belong to the host.
const std = @import("std");
const format = @import("grove_format.zig");
const codec = @import("grove_shape.zig");

const kem_len = 1184;
const dh_len = 32;
const ed_len = format.ed25519_signature_bytes;
const ml_len = format.mldsa65_signature_bytes;
const context_len = 32;

const signature_fields = [_]codec.Field{
    .{ .name = "context", .type = .bytes },
    .{ .name = "ed25519", .type = .bytes },
    .{ .name = "mldsa65", .type = .bytes },
};
const record_fields = [_]codec.Field{
    .{ .name = "budget", .type = .u64 },
    .{ .name = "class", .type = .u64 },
    .{ .name = "direction", .type = .u64 },
    .{ .name = "mlkem768_pub", .type = .bytes },
    .{ .name = "peer_key", .type = .addr },
    .{ .name = "shape", .type = .addr },
    .{ .name = "sigs", .type = .{ .record = &signature_fields } },
    .{ .name = "x25519_pub", .type = .bytes },
};
const record_shape: codec.Type = .{ .record = &record_fields };

// The outer head and the KEM bytes end on an 8-byte boundary. The nested
// head starts there, and its three byte fields and the X25519 bytes pack.
const payload_len = 120 + kem_len + 24 + context_len + ed_len + ml_len + dh_len;
pub const encoded_len = 48 + payload_len;

pub const Signatures = struct {
    context: [context_len]u8,
    ed25519: [ed_len]u8,
    mldsa65: [ml_len]u8,
};

pub const Record = struct {
    budget: u64,
    class: u64,
    direction: u64,
    mlkem768_pub: [kem_len]u8,
    peer_key: format.Address,
    shape: format.Address,
    sigs: Signatures,
    x25519_pub: [dh_len]u8,

    pub fn encode(self: *const Record) ![encoded_len]u8 {
        // The record encoder grows an ArrayList before the envelope copies
        // its bytes. All scratch for both operations is fixed and local.
        var scratch: [2 * payload_len + encoded_len]u8 = undefined;
        var fixed = std.heap.FixedBufferAllocator.init(&scratch);
        const a = fixed.allocator();
        const payload = try self.encodePayload(a, false);
        const bytes = try format.encodeEnvelope(a, format.Kind.pipe_decl, payload);
        return bytes[0..encoded_len].*;
    }

    pub fn decode(bytes: []const u8) !Record {
        if (bytes.len != encoded_len) return error.InvalidLength;
        const payload = try format.decodeEnvelope(bytes, format.Kind.pipe_decl);
        const view = try codec.decodeRecord(record_shape, payload, .{});
        const sigs = try field(view, "sigs");
        const record: Record = .{
            .budget = try (try field(view, "budget")).unsigned(),
            .class = try (try field(view, "class")).unsigned(),
            .direction = try (try field(view, "direction")).unsigned(),
            .mlkem768_pub = try bytesField(view, "mlkem768_pub", kem_len),
            .peer_key = try (try field(view, "peer_key")).address(),
            .shape = try (try field(view, "shape")).address(),
            .sigs = .{
                .context = try bytesField(sigs, "context", context_len),
                .ed25519 = try bytesField(sigs, "ed25519", ed_len),
                .mldsa65 = try bytesField(sigs, "mldsa65", ml_len),
            },
            .x25519_pub = try bytesField(view, "x25519_pub", dh_len),
        };
        try record.validate();
        return record;
    }

    /// Chapter 11 signed byte range. The signature slots retain their
    /// lengths and offsets, and their context remains in the payload.
    pub fn signingDigest(self: *const Record) ![32]u8 {
        var scratch: [2 * payload_len]u8 = undefined;
        var fixed = std.heap.FixedBufferAllocator.init(&scratch);
        const payload = try self.encodePayload(fixed.allocator(), true);
        const addr = try shapeAddress();
        var hash = std.crypto.hash.Blake3.init(.{});
        hash.update("RURAL-SIG-1");
        hash.update(&addr);
        hash.update(payload);
        var digest: [32]u8 = undefined;
        hash.final(&digest);
        return digest;
    }

    fn validate(self: *const Record) !void {
        if (self.budget == 0) return error.InvalidBudget;
        if (self.class < 1 or self.class > 3) return error.InvalidClass;
        if (self.direction < 1 or self.direction > 3) return error.InvalidDirection;
        try addressWithCode(self.peer_key, .key);
        try addressWithCode(self.shape, .shape);
    }

    fn encodePayload(self: *const Record, a: std.mem.Allocator, zero_signatures: bool) ![]u8 {
        try self.validate();
        const zero_ed: [ed_len]u8 = @splat(0);
        const zero_ml: [ml_len]u8 = @splat(0);
        const sig_values = [_]codec.Value{
            .{ .bytes = &self.sigs.context },
            .{ .bytes = if (zero_signatures) &zero_ed else &self.sigs.ed25519 },
            .{ .bytes = if (zero_signatures) &zero_ml else &self.sigs.mldsa65 },
        };
        const values = [_]codec.Value{
            .{ .u64 = self.budget },
            .{ .u64 = self.class },
            .{ .u64 = self.direction },
            .{ .bytes = &self.mlkem768_pub },
            .{ .addr = self.peer_key },
            .{ .addr = self.shape },
            .{ .record = &sig_values },
            .{ .bytes = &self.x25519_pub },
        };
        const payload = try codec.encodeRecord(a, record_shape, .{ .record = &values });
        if (payload.len != payload_len) return error.InvalidLength;
        return payload;
    }
};

pub const decode = Record.decode;
pub const encode = Record.encode;
pub const signingDigest = Record.signingDigest;

pub fn shapeAddress() !format.Address {
    var scratch: [512]u8 = undefined;
    var fixed = std.heap.FixedBufferAllocator.init(&scratch);
    return codec.shapeAddress(fixed.allocator(), record_shape);
}

fn addressWithCode(addr: format.Address, kind: enum { key, shape }) !void {
    format.validateAddress(addr) catch return error.InvalidAddress;
    if (addr[1] != format.digest_length or
        (addr[0] != format.sha256_code and (kind == .key or addr[0] != format.blake3_code)))
        return error.InvalidAddress;
}

fn field(view: codec.View, name: []const u8) !codec.View {
    return (try view.field(name)) orelse error.TypeMismatch;
}

fn bytesField(view: codec.View, name: []const u8, comptime len: usize) ![len]u8 {
    const bytes = try (try field(view, name)).raw();
    if (bytes.len != len) return error.InvalidLength;
    return bytes[0..len].*;
}
