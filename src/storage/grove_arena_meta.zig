//! Typed arena metadata for the R-01 format-2 freeze (kinds 7, 8 and 9).
//! Standalone so arena.zig remains directly testable without build-module wiring.
//! Tests compare these envelopes with grove_format and independent golden bytes.
//! Decoded key ids are owned; a checksum detects damage, not a malicious writer.
const std = @import("std");
const A = std.mem.Allocator;
pub const Hash = [34]u8;
pub const max_key_id = 255;
pub const max_sealed_bytes = 48 + 44 + max_key_id;
pub const redaction_bytes = 48 + 68;
pub const max_intent_bytes = 48 + 113 + 44 + max_key_id;

pub const Sealed = struct {
    address: Hash,
    bucketed_size: u64,
    key_id: []const u8,
    pub fn deinit(self: Sealed, a: A) void {
        a.free(self.key_id);
    }
};
pub const Redaction = struct { address: Hash, ciphertext: Hash };
pub const Operation = enum(u8) { sealed_put = 1, redact = 2 };
pub const Intent = struct {
    store_id: [16]u8,
    op: Operation,
    address: Hash,
    ciphertext: Hash = .{0} ** 34,
    stage_id: [16]u8,
    data_len: u64,
    sealed: ?Sealed = null,
    pub fn deinit(self: Intent, a: A) void {
        if (self.sealed) |s| s.deinit(a);
    }
};

fn validateHash(hash: Hash) !void {
    if (hash[0] != 0x1e or hash[1] != 0x20) return error.Corrupt;
}
fn validateSealed(s: Sealed) !void {
    try validateHash(s.address);
    if (s.key_id.len == 0 or s.key_id.len > max_key_id or !std.unicode.utf8ValidateSlice(s.key_id)) return error.Corrupt;
}
fn validateRedaction(r: Redaction) !void {
    try validateHash(r.address);
    try validateHash(r.ciphertext);
    if (std.mem.eql(u8, &r.address, &r.ciphertext)) return error.Corrupt;
}
fn validateIntent(v: Intent) !void {
    if (std.mem.allEqual(u8, &v.store_id, 0) or std.mem.allEqual(u8, &v.stage_id, 0)) return error.Corrupt;
    try validateHash(v.address);
    switch (v.op) {
        .sealed_put => {
            if (!std.mem.allEqual(u8, &v.ciphertext, 0)) return error.Corrupt;
            const sealed = v.sealed orelse return error.Corrupt;
            try validateSealed(sealed);
            if (!std.mem.eql(u8, &sealed.address, &v.address)) return error.Corrupt;
        },
        .redact => {
            if (v.sealed != null) return error.Corrupt;
            try validateRedaction(.{ .address = v.address, .ciphertext = v.ciphertext });
        },
    }
}

// Exact R-01 envelope; no struct bytes, legacy fallback or trailing data.
fn envelope(a: A, kind: u16, payload: []const u8) ![]u8 {
    if (payload.len > 65536) return error.LengthOverflow;
    const bytes = try a.alloc(u8, 48 + payload.len);
    @memcpy(bytes[0..8], "RGRV0002");
    std.mem.writeInt(u16, bytes[8..10], 2, .little);
    std.mem.writeInt(u16, bytes[10..12], kind, .little);
    std.mem.writeInt(u32, bytes[12..16], @intCast(payload.len), .little);
    @memcpy(bytes[16..][0..payload.len], payload);
    std.crypto.hash.sha2.Sha256.hash(bytes[0 .. bytes.len - 32], bytes[bytes.len - 32 ..][0..32], .{});
    return bytes;
}
fn decodeEnvelope(bytes: []const u8, kind: u16) ![]const u8 {
    if (bytes.len < 48 or !std.mem.eql(u8, bytes[0..8], "RGRV0002")) return error.Corrupt;
    if (std.mem.readInt(u16, bytes[8..10], .little) != 2) return error.UnsupportedVersion;
    if (std.mem.readInt(u16, bytes[10..12], .little) != kind) return error.Corrupt;
    const len = std.mem.readInt(u32, bytes[12..16], .little);
    if (len > 65536 or bytes.len - 48 != len) return error.Corrupt;
    var digest: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash(bytes[0 .. bytes.len - 32], &digest, .{});
    if (!std.mem.eql(u8, &digest, bytes[bytes.len - 32 ..])) return error.Corrupt;
    return bytes[16 .. bytes.len - 32];
}
fn writeSealed(out: []u8, s: Sealed) void {
    @memcpy(out[0..34], &s.address);
    std.mem.writeInt(u64, out[34..42], s.bucketed_size, .little);
    std.mem.writeInt(u16, out[42..44], @intCast(s.key_id.len), .little);
    @memcpy(out[44..], s.key_id);
}
fn readSealed(bytes: []const u8, address: Hash) !Sealed {
    if (bytes.len < 45 or bytes.len > 44 + max_key_id) return error.Corrupt;
    const n = std.mem.readInt(u16, bytes[42..44], .little);
    if (n != bytes.len - 44) return error.Corrupt;
    const s: Sealed = .{ .address = bytes[0..34].*, .bucketed_size = std.mem.readInt(u64, bytes[34..42], .little), .key_id = bytes[44..] };
    try validateSealed(s);
    if (!std.mem.eql(u8, &s.address, &address)) return error.IdentityMismatch;
    return s;
}
pub fn encodeSealed(a: A, s: Sealed) ![]u8 {
    try validateSealed(s);
    var buffer: [44 + max_key_id]u8 = undefined;
    const bytes = buffer[0 .. 44 + s.key_id.len];
    writeSealed(bytes, s);
    return envelope(a, 7, bytes);
}
pub fn decodeSealed(a: A, bytes: []const u8, address: Hash) !Sealed {
    var s = try readSealed(try decodeEnvelope(bytes, 7), address);
    s.key_id = try a.dupe(u8, s.key_id);
    return s;
}
pub fn encodeRedaction(a: A, r: Redaction) ![]u8 {
    try validateRedaction(r);
    return envelope(a, 8, &(@as([68]u8, r.address ++ r.ciphertext)));
}
pub fn decodeRedaction(bytes: []const u8, address: Hash) !Redaction {
    const p = try decodeEnvelope(bytes, 8);
    if (p.len != 68) return error.Corrupt;
    const r: Redaction = .{ .address = p[0..34].*, .ciphertext = p[34..68].* };
    try validateRedaction(r);
    if (!std.mem.eql(u8, &r.address, &address)) return error.IdentityMismatch;
    return r;
}
pub fn encodeIntent(a: A, v: Intent) ![]u8 {
    try validateIntent(v);
    var buffer: [113 + 44 + max_key_id]u8 = undefined;
    const n = if (v.sealed) |s| 44 + s.key_id.len else 0;
    @memcpy(buffer[0..16], &v.store_id);
    buffer[16] = @intFromEnum(v.op);
    @memcpy(buffer[17..51], &v.address);
    @memcpy(buffer[51..85], &v.ciphertext);
    @memcpy(buffer[85..101], &v.stage_id);
    std.mem.writeInt(u64, buffer[101..109], v.data_len, .little);
    std.mem.writeInt(u32, buffer[109..113], @intCast(n), .little);
    if (v.sealed) |s| writeSealed(buffer[113..][0..n], s);
    return envelope(a, 9, buffer[0 .. 113 + n]);
}
pub fn decodeIntent(a: A, bytes: []const u8, store_id: [16]u8, stage_id: [16]u8) !Intent {
    const p = try decodeEnvelope(bytes, 9);
    if (p.len < 113 or p.len > 113 + 44 + max_key_id) return error.Corrupt;
    const n = std.mem.readInt(u32, p[109..113], .little);
    if (n != p.len - 113) return error.Corrupt;
    var v: Intent = .{
        .store_id = p[0..16].*,
        .op = std.enums.fromInt(Operation, p[16]) orelse return error.Corrupt,
        .address = p[17..51].*,
        .ciphertext = p[51..85].*,
        .stage_id = p[85..101].*,
        .data_len = std.mem.readInt(u64, p[101..109], .little),
    };
    if (n != 0) v.sealed = try readSealed(p[113..], v.address);
    try validateIntent(v);
    if (!std.mem.eql(u8, &v.store_id, &store_id) or !std.mem.eql(u8, &v.stage_id, &stage_id)) return error.IdentityMismatch;
    if (v.sealed) |*s| s.key_id = try a.dupe(u8, s.key_id);
    return v;
}
