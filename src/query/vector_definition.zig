//! V-P7-DEF r2: canonical encode / decode / validate of the durable vector-index definition record
//! (unit V-P7-DEF, lease ROOT-20261010T2258; r2 per ROOT-20261010T2312 and ROOT-20261010T2316 DR-VP7-4..6; V-P7 per ROOT-20261010T2114 and ROOT-20261010T2122;
//! space_id per ROOT-20261010T2157 / V-SPACE-DESC; VECTOR-DECISIONS D4.1, D6.2, D6.4, D10).
//! Pure: imports std and vector_space.zig only; no IO, no allocation. Not wired into
//! define_vector_index, vector_binding or vector_search. No budget numbers (V-BUDGET-DIMS).
//!
//! Record `rural.vector-definition/1` (r2 layout), integers little-endian:
//!   u8 len(domain) || domain                      25 bytes, computed
//!   space_id          33 B  u8 alg_id (1) || 32 B (vector_space.SpaceId)
//!   u8 budget_class         0 unspecified | 1 tiny | 2 mid | 3 server     (AD-2)
//!   u8 quantizer            0 unspecified | 1 none | 2 int8               (AD-3)
//!   le32 quant_rule         int8 -> 1 (V-QUANT-INT8 quant_rule=1); otherwise 0
//!   u8 retention            0 unspecified | 1 retained | 2 not_retained   (AD-4, ROOT-2312)
//!   [retained only] le16 len || locator   1..255 B, valid UTF-8, no NUL  (DR-VP7-5)
//!   u8 index_kind           0 flat or exact, nothing follows | 1 hnsw:    (DR-VP7-6)
//!     le16 m (!= 0) || le32 ef_construction (!= 0, >= m) || le64 seed (!= 0, AD-r2-2)
//! |record| = 67 .. max_encoding_bytes = 338. The seed lives only in the hnsw block (D6.2, ROOT-2122).
//! The embedding model id and version are pinned through space_id (D4.2; AD-7, Bot08 note).
//! definition_id = u8 alg_id (1) || SHA-256(record with alg_id inserted right after the domain),
//! the V-SPACE-DESC PD-1 convention (accepted by Bot05). Decode is strict and canonical: exact
//! length, known codes, every validate() rule; the decoded locator borrows from the input bytes.
//!
//! assumed_defaults (E9; also in the MANIFESTs): r1 AD-1..AD-9 (MANIFEST.json), r2 AD-r2-1..AD-r2-5 (MANIFEST-r2.json).
const std = @import("std");
const vs = @import("vector_space.zig");
const Sha256 = std.crypto.hash.sha2.Sha256;

pub const domain = "rural.vector-definition/1";
comptime {
    if (domain.len != 25) @compileError("rural.vector-definition/1 is 25 bytes");
}
pub const alg_sha256: u8 = vs.alg_sha256;
pub const max_locator_bytes: usize = 255;
/// Fixed part: domain, space_id, budget, quantizer, quant_rule, retention, index_kind.
const fixed_bytes: usize = 1 + 25 + 33 + 1 + 1 + 4 + 1 + 1;
const hnsw_bytes: usize = 2 + 4 + 8;
pub const min_encoding_bytes: usize = fixed_bytes; // 67
/// 67 + (2 + 255) + 14.
pub const max_encoding_bytes: usize = 338;
comptime {
    if (fixed_bytes + 2 + max_locator_bytes + hnsw_bytes != max_encoding_bytes or fixed_bytes != 67) @compileError("encoding bounds");
}
/// The only defined int8 quantizer rule (V-QUANT-INT8, ROOT-2228).
pub const quant_rule_int8_v1: u32 = 1;

pub const BudgetClass = enum(u8) { unspecified = 0, tiny = 1, mid = 2, server = 3 };
pub const Quantizer = enum(u8) { unspecified = 0, none = 1, int8 = 2 };
pub const Retention = enum(u8) { unspecified = 0, retained = 1, not_retained = 2 };
pub const IndexKind = enum(u8) { flat = 0, hnsw = 1 };
/// Graph parameters: explicit, no implicit defaults (ROOT-2312 HNSW_params, DR-VP7-6).
pub const Hnsw = struct { m: u16, ef_construction: u32, seed: u64 };
/// Absent block = flat or exact; present = graph-backed with its persisted seed.
pub const Index = union(IndexKind) { flat, hnsw: Hnsw };

pub const Definition = struct {
    space_id: vs.SpaceId,
    budget_class: BudgetClass,
    quantizer: Quantizer,
    quant_rule: u32,
    retention: Retention,
    /// Source-retention link (AD-4): non-empty iff retention == retained (ROOT-2312, DR-VP7-5).
    locator: []const u8,
    index: Index,
};

pub const Error = error{InvalidDefinition};
pub const DefinitionId = [1 + Sha256.digest_length]u8;

fn validLocator(bytes: []const u8, retained: bool) bool {
    if (!retained) return bytes.len == 0; // DR-VP7-5: no locator unless retained
    return bytes.len >= 1 and bytes.len <= max_locator_bytes and std.mem.indexOfScalar(u8, bytes, 0) == null and std.unicode.utf8ValidateSlice(bytes);
}

fn expectedRule(q: Quantizer) u32 {
    return if (q == .int8) quant_rule_int8_v1 else 0;
}

pub fn validate(d: Definition) Error!void {
    if (d.space_id[0] != vs.alg_sha256) return error.InvalidDefinition;
    if (d.quant_rule != expectedRule(d.quantizer)) return error.InvalidDefinition;
    if (!validLocator(d.locator, d.retention == .retained)) return error.InvalidDefinition;
    switch (d.index) {
        .flat => {},
        .hnsw => |g| if (g.m == 0 or g.ef_construction < g.m or g.seed == 0) return error.InvalidDefinition,
    }
}

pub fn encodedLen(d: Definition) Error!usize {
    try validate(d);
    const locator: usize = if (d.retention == .retained) 2 + d.locator.len else 0;
    const block: usize = if (d.index == .hnsw) hnsw_bytes else 0;
    return fixed_bytes + locator + block;
}

/// The single layout definition, shared by encode() and definitionId().
fn emit(sink: anytype, d: Definition, alg: ?u8) void {
    sink.bytes(&[_]u8{@intCast(domain.len)});
    sink.bytes(domain);
    if (alg) |id| sink.bytes(&[_]u8{id});
    sink.bytes(&d.space_id);
    sink.bytes(&[_]u8{ @intFromEnum(d.budget_class), @intFromEnum(d.quantizer) });
    var rule: [4]u8 = undefined;
    std.mem.writeInt(u32, &rule, d.quant_rule, .little);
    sink.bytes(&rule);
    sink.bytes(&[_]u8{@intFromEnum(d.retention)});
    if (d.retention == .retained) {
        var len: [2]u8 = undefined;
        std.mem.writeInt(u16, &len, @intCast(d.locator.len), .little);
        sink.bytes(&len);
        sink.bytes(d.locator);
    }
    sink.bytes(&[_]u8{@intFromEnum(std.meta.activeTag(d.index))});
    switch (d.index) {
        .flat => {},
        .hnsw => |g| {
            var block: [hnsw_bytes]u8 = undefined;
            std.mem.writeInt(u16, block[0..2], g.m, .little);
            std.mem.writeInt(u32, block[2..6], g.ef_construction, .little);
            std.mem.writeInt(u64, block[6..14], g.seed, .little);
            sink.bytes(&block);
        },
    }
}

const BufferSink = struct {
    out: []u8,
    at: usize = 0,
    fn bytes(self: *BufferSink, data: []const u8) void {
        @memcpy(self.out[self.at..][0..data.len], data);
        self.at += data.len;
    }
};

const HashSink = struct {
    hash: Sha256,
    fn bytes(self: *HashSink, data: []const u8) void {
        self.hash.update(data);
    }
};

/// Write the canonical record into `out`; invalid input or a short buffer -> InvalidDefinition,
/// `out` untouched.
pub fn encode(d: Definition, out: []u8) Error![]u8 {
    const len = try encodedLen(d);
    if (out.len < len) return error.InvalidDefinition;
    var sink: BufferSink = .{ .out = out[0..len] };
    emit(&sink, d, null);
    std.debug.assert(sink.at == len);
    return out[0..len];
}

/// The enum value whose code is `raw`, or null for an unknown code.
fn enumCode(comptime E: type, raw: u8) ?E {
    inline for (@typeInfo(E).@"enum".fields) |field| if (raw == field.value) return @enumFromInt(raw);
    return null;
}

/// Strict canonical decode. Exactly one record, no trailing bytes; locator borrows from `bytes`.
/// A non-retained definition followed by locator bytes, an unknown index_kind or trailing bytes is
/// refused (DR-VP7-5, DR-VP7-6).
pub fn decode(bytes: []const u8) Error!Definition {
    if (bytes.len < min_encoding_bytes or bytes.len > max_encoding_bytes) return error.InvalidDefinition;
    if (bytes[0] != domain.len or !std.mem.eql(u8, bytes[1 .. 1 + domain.len], domain)) return error.InvalidDefinition;
    var at: usize = 1 + domain.len;
    var d: Definition = undefined;
    @memcpy(&d.space_id, bytes[at..][0..@sizeOf(vs.SpaceId)]);
    at += @sizeOf(vs.SpaceId);
    d.budget_class = enumCode(BudgetClass, bytes[at]) orelse return error.InvalidDefinition;
    d.quantizer = enumCode(Quantizer, bytes[at + 1]) orelse return error.InvalidDefinition;
    at += 2;
    d.quant_rule = std.mem.readInt(u32, bytes[at..][0..4], .little);
    at += 4;
    d.retention = enumCode(Retention, bytes[at]) orelse return error.InvalidDefinition;
    at += 1;
    d.locator = bytes[at..at];
    if (d.retention == .retained) {
        if (bytes.len < at + 2) return error.InvalidDefinition;
        const len = std.mem.readInt(u16, bytes[at..][0..2], .little);
        at += 2;
        if (bytes.len < at + len) return error.InvalidDefinition;
        d.locator = bytes[at .. at + len];
        at += len;
    }
    if (bytes.len < at + 1) return error.InvalidDefinition;
    const kind = enumCode(IndexKind, bytes[at]) orelse return error.InvalidDefinition;
    at += 1;
    switch (kind) {
        .flat => d.index = .flat,
        .hnsw => {
            if (bytes.len < at + hnsw_bytes) return error.InvalidDefinition;
            d.index = .{ .hnsw = .{
                .m = std.mem.readInt(u16, bytes[at..][0..2], .little),
                .ef_construction = std.mem.readInt(u32, bytes[at + 2 ..][0..4], .little),
                .seed = std.mem.readInt(u64, bytes[at + 6 ..][0..8], .little),
            } };
            at += hnsw_bytes;
        },
    }
    if (at != bytes.len) return error.InvalidDefinition;
    try validate(d);
    return d;
}

/// definition_id = alg_id (1) || SHA-256(domain-prefixed record with alg_id after the domain).
pub fn definitionId(d: Definition) Error!DefinitionId {
    try validate(d);
    var sink: HashSink = .{ .hash = Sha256.init(.{}) };
    emit(&sink, d, alg_sha256);
    var out: DefinitionId = undefined;
    out[0] = alg_sha256;
    sink.hash.final(out[1..]);
    return out;
}

/// Field-wise equality (locator by bytes).
pub fn eql(a: Definition, b: Definition) bool {
    const same_index = switch (a.index) {
        .flat => b.index == .flat,
        .hnsw => |g| b.index == .hnsw and std.meta.eql(g, b.index.hnsw),
    };
    return std.mem.eql(u8, &a.space_id, &b.space_id) and same_index and
        a.budget_class == b.budget_class and a.quantizer == b.quantizer and a.quant_rule == b.quant_rule and
        a.retention == b.retention and std.mem.eql(u8, a.locator, b.locator);
}

test "encode rejects out.len < len at the exact-length boundary" {
    var space_id: vs.SpaceId = undefined;
    @memset(&space_id, 0);
    space_id[0] = vs.alg_sha256;
    const d: Definition = .{
        .space_id = space_id,
        .budget_class = .unspecified,
        .quantizer = .none,
        .quant_rule = 0,
        .retention = .not_retained,
        .locator = "",
        .index = .flat,
    };
    const len = try encodedLen(d);
    try std.testing.expectEqual(min_encoding_bytes, len);
    var exact: [min_encoding_bytes]u8 = undefined;
    const encoded = try encode(d, &exact);
    try std.testing.expectEqual(len, encoded.len);
    var short: [min_encoding_bytes - 1]u8 = undefined;
    try std.testing.expectError(error.InvalidDefinition, encode(d, &short));
}
