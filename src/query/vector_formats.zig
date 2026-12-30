//! V-FORMAT-REGISTRY: the single registry of every vector-related format constant
//! (VECTOR-DECISIONS D10.2, D10.3).
//!
//! D10.2: every format carries a domain/version. D10.1: every digest is published as
//! alg_id || bytes (1 = SHA-256, 32 bytes) with alg_id inside the preimage. D10.3: equality is
//! defined only for equal (domain, alg_id); `eql` refuses every other comparison with an error
//! instead of answering false.
//!
//! Pure and allocation-free. This file imports nothing but std; its test root imports it directly
//! and src/root.zig re-exports it for the Canopy test root. The values are duplicated literals; the tests
//! cross-check every entry against its defining source file, both through the module's pub
//! constant and through the declaration text read with one literal @embedFile per entry
//! (`file` names that source, relative to src/query). r2: the two Merkle domains are defined by
//! V-MERKLE-LEAF r1 in vector_merkle.zig and are
//! cross-checked against it like every other entry. The Canopy rows (area .canopy, VEC-1 section 5) are cross-checked
//! from src/modalities/canopy/vector/definition2_test.zig (the two CV-07 rows also from store_test.zig); the rows of
//! parts that are not in the tree are .leased.
//!
//! Data and pure functions only.
const std = @import("std");

/// D10.1 hash-algorithm ids. 1 = SHA-256 (32-byte digest); other ids are not defined.
pub const alg_sha256: u8 = 1;
pub const sha256_len: usize = 32;

pub const Kind = enum {
    /// A versioned byte encoding with no digest (alg_id null).
    encoding,
    /// A domain-separated digest, published as alg_id || bytes.
    digest,
    /// A numeric rule version carried as an integer field (no domain string).
    rule,
};

pub const Status = enum {
    /// Defined by a source file of this tree; cross-checked by the tests.
    accepted,
    /// The name is reserved; the source is not in the tree.
    leased,
};

pub const Format = struct {
    /// Unique registry key.
    key: []const u8,
    kind: Kind,
    /// The exact domain bytes ("rural.<key>/<version>"); null for a rule.
    domain: ?[]const u8,
    version: u32,
    /// The only alg_id this format is published with today; null when it has no digest.
    alg_id: ?u8,
    /// Defining file (or the lease, when status is .leased) and its public declaration.
    source: []const u8,
    /// The defining source file, relative to src/query; the test root embeds exactly this file
    /// with a literal @embedFile for the entry's declaration-text cross-check.
    file: []const u8,
    status: Status,
    /// Which tree defines the row. `.query` rows keep the original contract (`file` is a bare name
    /// under src/query, embedded literally by its test). `.canopy` rows (VEC-1 section 5)
    /// carry a repo-relative `file`: the defining .zig when accepted, the spec chapter when leased;
    /// they are cross-checked from the Canopy test root through @import("rural"), because that
    /// test root cannot @embedFile outside its own directory.
    area: Area = .query,
};

pub const Area = enum { query, canopy };

pub const formats = [_]Format{
    .{ .key = "vector-literal", .kind = .encoding, .domain = "rural.vector-literal/1", .version = 1, .alg_id = null, .source = "src/query/vector_literal.zig: encoding", .file = "vector_literal.zig", .status = .accepted },
    .{ .key = "vector-graph-digest", .kind = .digest, .domain = "rural.vector-graph-digest/2", .version = 2, .alg_id = alg_sha256, .source = "src/query/hnsw_graph_digest.zig: domain, alg_sha256", .file = "hnsw_graph_digest.zig", .status = .accepted },
    .{ .key = "vector-space", .kind = .digest, .domain = "rural.vector-space/1", .version = 1, .alg_id = alg_sha256, .source = "src/query/vector_space.zig: domain, alg_sha256", .file = "vector_space.zig", .status = .accepted },
    .{ .key = "vector-definition", .kind = .digest, .domain = "rural.vector-definition/1", .version = 1, .alg_id = alg_sha256, .source = "src/query/vector_definition.zig: domain, alg_sha256", .file = "vector_definition.zig", .status = .accepted },
    .{ .key = "quant_rule", .kind = .rule, .domain = null, .version = 1, .alg_id = null, .source = "src/query/vector_quant_int8.zig: quant_rule", .file = "vector_quant_int8.zig", .status = .accepted },
    .{ .key = "score_rule", .kind = .rule, .domain = null, .version = 1, .alg_id = null, .source = "src/query/vector_exact_acc.zig: score_rule", .file = "vector_exact_acc.zig", .status = .accepted },
    .{ .key = "vector-merkle-leaf", .kind = .digest, .domain = "rural.vector-merkle-leaf/1", .version = 1, .alg_id = alg_sha256, .source = "src/query/vector_merkle.zig: leaf_domain, alg_sha256", .file = "vector_merkle.zig", .status = .accepted },
    .{ .key = "vector-merkle-node", .kind = .digest, .domain = "rural.vector-merkle-node/1", .version = 1, .alg_id = alg_sha256, .source = "src/query/vector_merkle.zig: node_domain, alg_sha256", .file = "vector_merkle.zig", .status = .accepted },
    // Canopy (VEC-1, D-R53, D-R54, D-R57). The key of a later version of an existing key carries its own "/n".
    .{ .key = "vector-definition/2", .kind = .digest, .domain = "rural.vector-definition/2", .version = 2, .alg_id = alg_sha256, .source = "src/modalities/canopy/vector/definition2.zig: domain, alg_sha256", .file = "src/modalities/canopy/vector/definition2.zig", .status = .accepted, .area = .canopy },
    .{ .key = "canopy.vector-truth", .kind = .digest, .domain = "rural.canopy.vector-truth/1", .version = 1, .alg_id = alg_sha256, .source = "src/modalities/canopy/vector/truth_segment.zig: domain, alg_sha256", .file = "src/modalities/canopy/vector/truth_segment.zig", .status = .accepted, .area = .canopy },
    .{ .key = "canopy.vector-manifest", .kind = .digest, .domain = "rural.canopy.vector-manifest/1", .version = 1, .alg_id = alg_sha256, .source = "src/modalities/canopy/vector/manifest.zig: domain, alg_sha256", .file = "src/modalities/canopy/vector/manifest.zig", .status = .accepted, .area = .canopy },
    .{ .key = "canopy.vector-derived", .kind = .encoding, .domain = "rural.canopy.vector-derived/1", .version = 1, .alg_id = null, .source = "src/modalities/canopy/vector/derived_catalog.zig: domain, alg_sha256", .file = "src/modalities/canopy/vector/derived_catalog.zig", .status = .accepted, .area = .canopy },
    .{ .key = "canopy.vector-rotation", .kind = .digest, .domain = "rural.canopy.vector-rotation/1", .version = 1, .alg_id = alg_sha256, .source = "src/modalities/canopy/vector/rotation.zig: domain, alg_sha256", .file = "src/modalities/canopy/vector/rotation.zig", .status = .accepted, .area = .canopy },
    .{ .key = "canopy.vector-q8", .kind = .digest, .domain = "rural.canopy.vector-q8/1", .version = 1, .alg_id = alg_sha256, .source = "src/modalities/canopy/vector/q8.zig: domain, alg_sha256", .file = "src/modalities/canopy/vector/q8.zig", .status = .accepted, .area = .canopy },
    .{ .key = "canopy.vector-bits", .kind = .digest, .domain = "rural.canopy.vector-bits/1", .version = 1, .alg_id = alg_sha256, .source = "src/modalities/canopy/vector/bits.zig: domain, alg_sha256", .file = "src/modalities/canopy/vector/bits.zig", .status = .accepted, .area = .canopy },
    .{ .key = "canopy.vector-graph", .kind = .digest, .domain = "rural.canopy.vector-graph/1", .version = 1, .alg_id = alg_sha256, .source = "src/modalities/canopy/vector/graph_build.zig: domain, alg_sha256", .file = "src/modalities/canopy/vector/graph_build.zig", .status = .accepted, .area = .canopy },
    .{ .key = "quant_rule/2", .kind = .rule, .domain = null, .version = 2, .alg_id = null, .source = "src/modalities/canopy/vector/q8.zig: quant_rule", .file = "src/modalities/canopy/vector/q8.zig", .status = .accepted, .area = .canopy },
    // Q3 (VEC-1 sections 5.7, 5.8, 5.9; D-R68, RF-196): defined by CV-07.
    .{ .key = "canopy.vector-dead", .kind = .digest, .domain = "rural.canopy.vector-dead/1", .version = 1, .alg_id = alg_sha256, .source = "src/modalities/canopy/vector/store.zig: dead.domain, dead.alg_sha256", .file = "src/modalities/canopy/vector/store.zig", .status = .accepted, .area = .canopy },
    .{ .key = "canopy.vector-tail", .kind = .encoding, .domain = "rural.canopy.vector-tail/1", .version = 1, .alg_id = null, .source = "src/modalities/canopy/vector/store.zig: tail.domain, tail.alg_sha256", .file = "src/modalities/canopy/vector/store.zig", .status = .accepted, .area = .canopy },
    // Q5 (VEC-1 sections 4.6, 5.9): the keyed SHA-256 stream domain, defined by CV-10.
    .{ .key = "canopy.stream", .kind = .encoding, .domain = "rural.canopy.stream/1", .version = 1, .alg_id = null, .source = "src/modalities/canopy/vector/prng.zig: domain", .file = "src/modalities/canopy/vector/prng.zig", .status = .accepted, .area = .canopy },
};

/// The design chapter that reserves the leased Canopy rows.
const canopy_spec = "VEC-1";

/// The version suffix of "rural.<key>/<version>", or null when the domain is not of that form.
pub fn domainVersion(domain: []const u8) ?u32 {
    const slash = std.mem.lastIndexOfScalar(u8, domain, '/') orelse return null;
    const digits = domain[slash + 1 ..];
    if (digits.len == 0 or digits.len > 9) return null;
    if (digits[0] == '0') return null; // no leading zeros, no version 0
    var v: u32 = 0;
    for (digits) |c| {
        if (c < '0' or c > '9') return null;
        v = v * 10 + (c - '0');
    }
    return v;
}

fn wellFormed(f: Format) bool {
    switch (f.kind) {
        .rule => return f.domain == null and f.alg_id == null and f.version >= 1,
        .encoding, .digest => {
            const d = f.domain orelse return false;
            if ((f.kind == .digest) != (f.alg_id != null)) return false;
            if (d.len > 255) return false; // a length byte must be able to follow it
            const prefix = "rural.";
            if (!std.mem.startsWith(u8, d, prefix)) return false;
            if (std.mem.indexOfScalar(u8, f.key, '/') != null) {
                // A key that carries its own "/<version>": the domain is "rural." ++ key.
                return std.mem.eql(u8, d[prefix.len..], f.key) and domainVersion(d) == f.version;
            }
            if (d.len != prefix.len + f.key.len + 1 + decimalLen(f.version)) return false;
            if (!std.mem.eql(u8, d[prefix.len..][0..f.key.len], f.key)) return false;
            if (d[prefix.len + f.key.len] != '/') return false;
            return domainVersion(d) == f.version;
        },
    }
}

/// An accepted entry's `source` is "src/query/<file>: <declarations>" and `file` is a bare
/// "<name>.zig" (no directory part), so the test root's literal @embedFile stays inside src/query.
fn sourceNamesFile(f: Format) bool {
    if (f.area == .canopy) return canopySourceNamesFile(f);
    if (f.file.len <= ".zig".len or !std.mem.endsWith(u8, f.file, ".zig")) return false;
    if (std.mem.indexOfScalar(u8, f.file, '/') != null) return false;
    if (f.status == .leased) return true;
    const dir = "src/query/";
    if (f.source.len < dir.len + f.file.len + 2) return false;
    if (!std.mem.startsWith(u8, f.source, dir)) return false;
    if (!std.mem.eql(u8, f.source[dir.len..][0..f.file.len], f.file)) return false;
    return std.mem.eql(u8, f.source[dir.len + f.file.len ..][0..2], ": ");
}

/// Canopy rows: `file` is repo-relative. Accepted: a src/ .zig named at the start of `source`
/// followed by ": "; leased: the spec chapter, with `source` starting "VEC-1 section ".
fn canopySourceNamesFile(f: Format) bool {
    if (f.status == .leased) {
        return std.mem.eql(u8, f.file, canopy_spec) and std.mem.startsWith(u8, f.source, "VEC-1 section ");
    }
    if (!std.mem.startsWith(u8, f.file, "src/") or !std.mem.endsWith(u8, f.file, ".zig")) return false;
    if (f.source.len < f.file.len + 2 or !std.mem.startsWith(u8, f.source, f.file)) return false;
    return std.mem.eql(u8, f.source[f.file.len..][0..2], ": ");
}

fn decimalLen(v: u32) usize {
    var n: usize = 1;
    var x = v;
    while (x >= 10) : (x /= 10) n += 1;
    return n;
}

comptime {
    @setEvalBranchQuota(100_000);
    for (formats, 0..) |f, i| {
        if (!wellFormed(f)) @compileError(std.fmt.comptimePrint("vector_formats: malformed entry {s}", .{f.key}));
        if (!sourceNamesFile(f)) @compileError(std.fmt.comptimePrint("vector_formats: source/file mismatch {s}", .{f.key}));
        for (formats[i + 1 ..]) |g| {
            if (std.mem.eql(u8, f.key, g.key)) @compileError(std.fmt.comptimePrint("vector_formats: duplicate key {s}", .{f.key}));
            if (f.domain != null and g.domain != null and std.mem.eql(u8, f.domain.?, g.domain.?))
                @compileError(std.fmt.comptimePrint("vector_formats: duplicate domain {s}", .{f.key}));
        }
    }
}

/// The entry with this key, or null.
pub fn find(key: []const u8) ?Format {
    for (formats) |f| if (std.mem.eql(u8, f.key, key)) return f;
    return null;
}

/// The entry with exactly these domain bytes, or null.
pub fn byDomain(domain: []const u8) ?Format {
    for (formats) |f| {
        if (f.domain) |d| if (std.mem.eql(u8, d, domain)) return f;
    }
    return null;
}

/// Digest length of a registered alg_id, or null for an unknown id.
pub fn digestLen(alg_id: u8) ?usize {
    return if (alg_id == alg_sha256) sha256_len else null;
}

/// A published digest value tagged with its format.
pub const Tagged = struct {
    domain: []const u8,
    alg_id: u8,
    bytes: []const u8,
};

pub const EqlError = error{
    /// Either domain is not a registered digest format.
    UnknownDomain,
    /// Either alg_id is not a registered algorithm.
    UnknownAlg,
    /// The bytes do not have the length of their alg_id's digest.
    InvalidLength,
    /// Different domains: equality is not defined (D10.3).
    DomainMismatch,
    /// Same domain, different alg_id: equality is not defined (D10.3).
    AlgMismatch,
};

fn checkDomain(domain: []const u8) EqlError!void {
    const f = byDomain(domain) orelse return error.UnknownDomain;
    if (f.kind != .digest) return error.UnknownDomain;
}

fn checkValue(t: Tagged) EqlError!void {
    const len = digestLen(t.alg_id) orelse return error.UnknownAlg;
    if (t.bytes.len != len) return error.InvalidLength;
}

/// D10.3 equality, answered only for equal (domain, alg_id). Order of refusal: an unregistered
/// or non-digest domain, then different domains, then different alg_ids (even when one of them
/// is unregistered), then an unknown alg_id or a wrong digest length.
pub fn eql(a: Tagged, b: Tagged) EqlError!bool {
    try checkDomain(a.domain);
    try checkDomain(b.domain);
    if (!std.mem.eql(u8, a.domain, b.domain)) return error.DomainMismatch;
    if (a.alg_id != b.alg_id) return error.AlgMismatch;
    try checkValue(a);
    try checkValue(b);
    return std.mem.eql(u8, a.bytes, b.bytes);
}

/// Splits a published value alg_id || bytes (D10.1) of a registered digest domain.
pub fn fromPublished(domain: []const u8, value: []const u8) EqlError!Tagged {
    try checkDomain(domain);
    if (value.len == 0) return error.InvalidLength;
    const t: Tagged = .{ .domain = domain, .alg_id = value[0], .bytes = value[1..] };
    try checkValue(t);
    return t;
}
