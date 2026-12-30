//! V-SPACE-DESC: the D4 vector-space descriptor and its deterministic space_id (unit V-SPACE-DESC,
//! encoding VS-Q1..Q7 of VECTOR-DECISIONS
//! D4.2, D10). Pure: imports only std, no IO, no allocation (one streaming Sha256).
//!
//! Canonical encoding E (`rural.vector-space/1`), all integers little-endian, fields in D4.2 order:
//!   u8 len(domain) || domain
//!   le16 len || model_id              1..255 bytes, valid UTF-8, no NUL, bytes as given (no
//!   le16 len || model_version         Unicode normalization or case folding)
//!   u8 weights_tag                    0 = unavailable | 1 = present, then u8 alg_id (1) || 32 B
//!   le16 len || preprocessing_version
//!   u8 element_type                   1 = f32 (others are not defined)
//!   le32 dims                         1..65536 (format bound, D1.2; serving limits live elsewhere)
//!   u8 metric                         0 dot, 1 cosine, 2 squared_l2 (as the counted codec, V-DIGEST)
//!   u8 normalization                  0 none declared, 1 unit L2 declared by the producer (D4.4:
//!                                     checkable, never applied)
//!   le32 score_rule                   1 (D1.6)
//! |E| <= max_encoding_bytes = 837. No registry-name field in /1 (VS-Q5); quantizer,
//! budget class, seed and retention are index-definition properties (V-P7, VS-Q6).
//!
//! space_id = u8 alg_id || SHA-256(preimage), 33 bytes; canonical text = 66 lowercase hex chars,
//! alg_id first; equality on the 33-byte form, alg_id included (D10.1, D10.3; as V-DIGEST r2).
//! PD-1: preimage = E with u8 alg_id inserted immediately after the domain
//! (VS-Q2 order "domain || alg_id || fields"), so |preimage| = |E| + 1 <= 838; the 837 bound applies
//! to E itself. (This is the reading under which it is exact.)
//! A descriptor groups scores: scores under different space_ids are never compared (D4.3).
const std = @import("std");
const Sha256 = std.crypto.hash.sha2.Sha256;

/// Versioned domain of the descriptor encoding; u8-length-prefixed (20 bytes, computed).
pub const domain = "rural.vector-space/1";
comptime {
    if (domain.len != 20) @compileError("rural.vector-space/1 is 20 bytes");
}
/// D10 hash-algorithm id. 1 = SHA-256; others are not defined.
pub const alg_sha256: u8 = 1;
pub const max_string_bytes: usize = 255;
pub const max_dims: u32 = 65536;
/// Largest canonical encoding E: 1 + 20 + 3 x (2 + 255) + (1 + 33) + 1 + 4 + 1 + 1 + 4.
pub const max_encoding_bytes: usize = 837;
comptime {
    if (1 + domain.len + 3 * (2 + max_string_bytes) + (1 + 33) + 1 + 4 + 1 + 1 + 4 != max_encoding_bytes) @compileError("max_encoding_bytes");
}
pub const score_rule_v1: u32 = 1;

pub const ElementType = enum(u8) { f32 = 1 };
pub const Metric = enum(u8) { dot = 0, cosine = 1, squared_l2 = 2 };
pub const Normalization = enum(u8) { none = 0, unit_l2 = 1 };
/// Weights digest as published elsewhere: u8 alg_id (must be 1) || 32 bytes.
pub const WeightsDigest = [1 + Sha256.digest_length]u8;
pub const Weights = union(enum) { unavailable, present: WeightsDigest };

pub const Descriptor = struct {
    model_id: []const u8,
    model_version: []const u8,
    weights: Weights,
    preprocessing_version: []const u8,
    element_type: ElementType = .f32,
    dims: u32,
    metric: Metric,
    normalization: Normalization,
    score_rule: u32 = score_rule_v1,
};

pub const Error = error{InvalidDescriptor};
pub const SpaceId = [1 + Sha256.digest_length]u8;
pub const text_len: usize = 2 * @sizeOf(SpaceId);
pub const Text = [text_len]u8;

fn validString(bytes: []const u8) bool {
    return bytes.len >= 1 and bytes.len <= max_string_bytes and std.mem.indexOfScalar(u8, bytes, 0) == null and std.unicode.utf8ValidateSlice(bytes);
}

/// Every rule of the /1 encoding; anything else is InvalidDescriptor.
pub fn validate(d: Descriptor) Error!void {
    if (!validString(d.model_id) or !validString(d.model_version) or !validString(d.preprocessing_version)) return error.InvalidDescriptor;
    switch (d.weights) {
        .unavailable => {},
        .present => |digest| if (digest[0] != alg_sha256) return error.InvalidDescriptor,
    }
    // Enum fields are exhaustive in Zig, but a value may arrive via @enumFromInt on a non-exhaustive
    // path later; keep the byte checks explicit.
    if (@intFromEnum(d.element_type) != 1) return error.InvalidDescriptor;
    if (d.dims == 0 or d.dims > max_dims) return error.InvalidDescriptor;
    if (@intFromEnum(d.metric) > 2 or @intFromEnum(d.normalization) > 1) return error.InvalidDescriptor;
    if (d.score_rule != score_rule_v1) return error.InvalidDescriptor;
}

/// Length of E for a valid descriptor.
pub fn encodedLen(d: Descriptor) Error!usize {
    try validate(d);
    const weights: usize = switch (d.weights) {
        .unavailable => 1,
        .present => 1 + @sizeOf(WeightsDigest),
    };
    return 1 + domain.len + (2 + d.model_id.len) + (2 + d.model_version.len) + weights + (2 + d.preprocessing_version.len) + 1 + 4 + 1 + 1 + 4;
}

/// The single layout definition, shared by encode() and spaceId().
fn emit(sink: anytype, d: Descriptor, alg: ?u8) void {
    sink.byte(@intCast(domain.len));
    sink.bytes(domain);
    if (alg) |id| sink.byte(id);
    sink.string(d.model_id);
    sink.string(d.model_version);
    switch (d.weights) {
        .unavailable => sink.byte(0),
        .present => |digest| {
            sink.byte(1);
            sink.bytes(&digest);
        },
    }
    sink.string(d.preprocessing_version);
    sink.byte(@intFromEnum(d.element_type));
    sink.int(u32, d.dims);
    sink.byte(@intFromEnum(d.metric));
    sink.byte(@intFromEnum(d.normalization));
    sink.int(u32, d.score_rule);
}

fn Sink(comptime Self: type) type {
    return struct {
        fn byte(self: *Self, value: u8) void {
            self.bytes(&[_]u8{value});
        }
        fn string(self: *Self, value: []const u8) void {
            self.int(u16, @intCast(value.len));
            self.bytes(value);
        }
        fn int(self: *Self, comptime T: type, value: T) void {
            var buffer: [@sizeOf(T)]u8 = undefined;
            std.mem.writeInt(T, &buffer, value, .little);
            self.bytes(&buffer);
        }
    };
}

const BufferSink = struct {
    out: []u8,
    at: usize = 0,
    const helpers = Sink(BufferSink);
    pub const byte = helpers.byte;
    pub const string = helpers.string;
    pub const int = helpers.int;
    fn bytes(self: *BufferSink, data: []const u8) void {
        @memcpy(self.out[self.at..][0..data.len], data);
        self.at += data.len;
    }
};

const HashSink = struct {
    hash: Sha256,
    const helpers = Sink(HashSink);
    pub const byte = helpers.byte;
    pub const string = helpers.string;
    pub const int = helpers.int;
    fn bytes(self: *HashSink, data: []const u8) void {
        self.hash.update(data);
    }
};

/// Write the canonical encoding E into `out` and return the written prefix.
/// Invalid descriptor or `out` shorter than encodedLen -> InvalidDescriptor; `out` is then untouched.
pub fn encode(d: Descriptor, out: []u8) Error![]u8 {
    const len = try encodedLen(d);
    if (out.len < len) return error.InvalidDescriptor;
    var sink: BufferSink = .{ .out = out[0..len] };
    emit(&sink, d, null);
    std.debug.assert(sink.at == len);
    return out[0..len];
}

/// space_id = alg_id(1) || SHA-256(domain-prefixed preimage with alg_id after the domain, PD-1).
pub fn spaceId(d: Descriptor) Error!SpaceId {
    try validate(d);
    var sink: HashSink = .{ .hash = Sha256.init(.{}) };
    emit(&sink, d, alg_sha256);
    var out: SpaceId = undefined;
    out[0] = alg_sha256;
    sink.hash.final(out[1..]);
    return out;
}

/// Canonical text: 66 lowercase hex characters, alg_id first.
pub fn toText(id: SpaceId) Text {
    return std.fmt.bytesToHex(id, .lower);
}

/// Exactly 66 chars of [0-9a-f] with alg_id 1; a 64-char raw hash, uppercase or another alg_id
/// -> InvalidDescriptor.
pub fn parseText(text: []const u8) Error!SpaceId {
    if (text.len != text_len) return error.InvalidDescriptor;
    for (text) |ch| if (!((ch >= '0' and ch <= '9') or (ch >= 'a' and ch <= 'f'))) return error.InvalidDescriptor;
    var out: SpaceId = undefined;
    _ = std.fmt.hexToBytes(&out, text) catch return error.InvalidDescriptor;
    if (out[0] != alg_sha256) return error.InvalidDescriptor;
    return out;
}

/// Equality on the 33-byte form, alg_id byte included (D10.3).
pub fn eql(a: SpaceId, b: SpaceId) bool {
    return std.mem.eql(u8, &a, &b);
}
