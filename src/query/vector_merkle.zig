//! V-MERKLE-LEAF r1: the D9.1 per-shard Merkle commitment over typed vectors (unit V-MERKLE-LEAF,
//! VECTOR-DECISIONS D9.1, D10.1, D10.2, D10.3). Pure functions only:
//! imports std and vector_space.zig (SpaceId, alg_sha256, ElementType), no IO, no allocation.
//!
//! Encodings, all integers little-endian (assumed defaults AD-M1..AD-M8; the framing
//! follows V-DIGEST /2 and V-SPACE-DESC: u8-length-prefixed domain, then u8 alg_id):
//!   leaf  = H(u8 26 || "rural.vector-merkle-leaf/1" || u8 alg_id || space_id (33 B)
//!             || le16 id_len || id || le64 revision || u8 element_type (1 = f32) || le32 N
//!             || N x le32 IEEE-754 binary32 bit pattern)
//!   node  = H(u8 26 || "rural.vector-merkle-node/1" || u8 alg_id || left (32 B) || right (32 B))
//!   empty = H(u8 26 || "rural.vector-merkle-node/1" || u8 alg_id)   (the empty-shard root, AD-M5)
//! H = SHA-256 for alg_id 1, the only id defined (D10.1); other ids are not defined.
//! Root: leaves in strictly ascending id bytes (D9.1). Each level pairs adjacent nodes left to
//! right; an odd last node is promoted unchanged to the next level. One leaf is its own root.
//! Published root = u8 alg_id || 32 B (D10.1); equality on the 33-byte form (D10.3).
//! Input rules: id 1..160 bytes of valid UTF-8 (the vector_search.zig:60 id rule); 1 <= N <= 2^16
//! (vector_space.max_dims); every value finite (D3: NaN/Inf never reach storage); -0 and +0 are
//! distinct (bit patterns hashed, as V-DIGEST mode 2). space_id must carry alg_id 1.
//! Refusals: InvalidInput (bad space_id, id, vector or short scratch), DuplicateId (an id equal to
//! the previous one), UnsortedInput (an id below the previous one); entries checked in input order.
//! See vector_merkle_test.zig for the expected values.
const std = @import("std");
const vs = @import("vector_space.zig");
const Sha256 = std.crypto.hash.sha2.Sha256;

pub const leaf_domain = "rural.vector-merkle-leaf/1";
pub const node_domain = "rural.vector-merkle-node/1";
comptime {
    if (leaf_domain.len != 26 or node_domain.len != 26) @compileError("merkle domains are 26 bytes");
}
/// D10.1 hash-algorithm id. 1 = SHA-256 (the V-SPACE-DESC / V-DIGEST constant).
pub const alg_sha256: u8 = vs.alg_sha256;
pub const hash_len: usize = Sha256.digest_length;
pub const Hash = [hash_len]u8;
/// Published form: u8 alg_id || 32 B.
pub const Root = [1 + hash_len]u8;
pub const max_id_bytes: usize = 160;
pub const max_dims: usize = vs.max_dims;
pub const max_leaves: usize = std.math.maxInt(u32);

pub const Error = error{ InvalidInput, DuplicateId, UnsortedInput };

pub const Entry = struct { id: []const u8, revision: u64, vector: []const f32 };

fn putInt(h: *Sha256, comptime T: type, value: T) void {
    var buffer: [@sizeOf(T)]u8 = undefined;
    std.mem.writeInt(T, &buffer, value, .little);
    h.update(&buffer);
}

fn begin(comptime domain: []const u8) Sha256 {
    var h = Sha256.init(.{});
    h.update(&[_]u8{@intCast(domain.len)});
    h.update(domain);
    h.update(&[_]u8{alg_sha256});
    return h;
}

fn validId(id: []const u8) bool {
    return id.len != 0 and id.len <= max_id_bytes and std.unicode.utf8ValidateSlice(id);
}

fn checkEntry(e: Entry) Error!void {
    if (!validId(e.id)) return error.InvalidInput;
    if (e.vector.len == 0 or e.vector.len > max_dims) return error.InvalidInput;
    for (e.vector) |x| {
        if (!std.math.isFinite(x)) return error.InvalidInput;
    }
}

/// D9.1 leaf hash of one entry under `space_id`.
pub fn leafHash(space_id: vs.SpaceId, e: Entry) Error!Hash {
    if (space_id[0] != alg_sha256) return error.InvalidInput;
    try checkEntry(e);
    var h = begin(leaf_domain);
    h.update(&space_id);
    putInt(&h, u16, @intCast(e.id.len));
    h.update(e.id);
    putInt(&h, u64, e.revision);
    h.update(&[_]u8{@intFromEnum(vs.ElementType.f32)});
    putInt(&h, u32, @intCast(e.vector.len));
    for (e.vector) |x| putInt(&h, u32, @bitCast(x));
    var out: Hash = undefined;
    h.final(&out);
    return out;
}

/// Interior node over two child hashes (left, right).
pub fn nodeHash(left: Hash, right: Hash) Hash {
    var h = begin(node_domain);
    h.update(&left);
    h.update(&right);
    var out: Hash = undefined;
    h.final(&out);
    return out;
}

/// Root of an empty shard (AD-M5): the node domain and alg_id with no children.
pub fn emptyHash() Hash {
    var h = begin(node_domain);
    var out: Hash = undefined;
    h.final(&out);
    return out;
}

/// Reduces `level` (leaf hashes in committed order) to the root, in place; `level` is clobbered.
pub fn rootOfLeaves(level: []Hash) Hash {
    if (level.len == 0) return emptyHash();
    var n = level.len;
    while (n > 1) {
        var w: usize = 0;
        var i: usize = 0;
        while (i + 1 < n) : (i += 2) {
            level[w] = nodeHash(level[i], level[i + 1]);
            w += 1;
        }
        if (i < n) {
            level[w] = level[i]; // odd last node promoted unchanged
            w += 1;
        }
        n = w;
    }
    return level[0];
}

/// Published form of a root hash.
pub fn publish(h: Hash) Root {
    var out: Root = undefined;
    out[0] = alg_sha256;
    @memcpy(out[1..], &h);
    return out;
}

/// Equality on the 33-byte form, alg_id included (D10.3).
pub fn eql(a: Root, b: Root) bool {
    return std.mem.eql(u8, &a, &b);
}

/// D9.1 shard root over `entries`, which must be in strictly ascending id bytes. `scratch` holds
/// at least entries.len hashes. Entries are checked in input order: id, then order against the
/// previous id, then the vector.
pub fn root(space_id: vs.SpaceId, entries: []const Entry, scratch: []Hash) Error!Root {
    if (space_id[0] != alg_sha256) return error.InvalidInput;
    if (entries.len > max_leaves or scratch.len < entries.len) return error.InvalidInput;
    for (entries, 0..) |e, i| {
        if (!validId(e.id)) return error.InvalidInput;
        if (i > 0) switch (std.mem.order(u8, entries[i - 1].id, e.id)) {
            .lt => {},
            .eq => return error.DuplicateId,
            .gt => return error.UnsortedInput,
        };
        scratch[i] = try leafHash(space_id, e);
    }
    return publish(rootOfLeaves(scratch[0..entries.len]));
}

// ---------------------------------------------------------------------------------------------
// V-MERKLE-PROOF r1 (VECTOR-DECISIONS D9.2, D9.3, D10.1, D10.3).
// Everything above is V-MERKLE-LEAF r1.
//
//
// One proof covers one or more leaves (a single-leaf proof is the k = 1 case). Proved indices are
// strictly ascending. The proof is the list of sibling hashes the verifier cannot compute itself,
// ordered by level (leaves first), then by position. At a level of width w, a known position p
// needs the sibling p ^ 1 unless p ^ 1 >= w (an odd last node, promoted unchanged as in the root)
// or p ^ 1 is itself known. Both sides derive the shape from (leaf_count, indices) alone, so the
// proof carries no direction bits. The verifier hashes each returned row itself (leafHash), so a
// proof binds id, revision and the vector bytes. leaf_count is not committed by the D9.1 root:
// a proof shows membership only. Completeness is NOT claimed (D9.3); it needs an exact scan.
// D9.2: scores are checked by rescoring the proved rows locally with V-EXACT-ACC and V-LABEL.

const vea = @import("vector_exact_acc.zig");
const vl = @import("vector_label.zig");

/// Errors of proof generation and verification. UnsupportedAlg: the root's alg_id is not 1, so
/// D10.3 defines no comparison (a refusal, never false). InvalidProof: the sibling count does not
/// match the shape implied by (leaf_count, indices).
pub const ProofError = Error || error{ InvalidProof, UnsupportedAlg };

/// One returned row with its committed position.
pub const Member = struct { index: usize, entry: Entry };

/// Verifier scratch: one per member.
pub const Slot = struct { pos: usize, hash: Hash };

/// Upper bound on the sibling count of a proof of k leaves out of leaf_count (k times the depth).
pub fn maxProofLen(leaf_count: usize, k: usize) ProofError!usize {
    if (leaf_count == 0 or leaf_count > max_leaves or k == 0 or k > leaf_count) return error.InvalidInput;
    var depth: usize = 0;
    var w = leaf_count;
    while (w > 1) : (depth += 1) w -= w / 2;
    return std.math.mul(usize, k, depth) catch error.InvalidInput;
}

fn checkIndices(leaf_count: usize, indices: []const usize) ProofError!void {
    if (leaf_count == 0 or leaf_count > max_leaves) return error.InvalidInput;
    if (indices.len == 0 or indices.len > leaf_count) return error.InvalidInput;
    for (indices, 0..) |p, i| {
        if (p >= leaf_count) return error.InvalidInput;
        if (i > 0 and indices[i - 1] >= p) return error.InvalidInput;
    }
}

/// One level of the root reduction (as rootOfLeaves): returns the new width.
fn halve(level: []Hash) usize {
    var w: usize = 0;
    var i: usize = 0;
    while (i + 1 < level.len) : (i += 2) {
        level[w] = nodeHash(level[i], level[i + 1]);
        w += 1;
    }
    if (i < level.len) {
        level[w] = level[i];
        w += 1;
    }
    return w;
}

/// Proof for the leaves at `indices` (strictly ascending) of the tree whose leaf hashes, in
/// committed order, are `level`; `level` is clobbered. `pos` holds at least indices.len values.
/// Returns the sibling hashes, written to the front of `out`; a short `out` is InvalidInput.
pub fn proveLeaves(level: []Hash, indices: []const usize, pos: []usize, out: []Hash) ProofError![]Hash {
    try checkIndices(level.len, indices);
    if (pos.len < indices.len) return error.InvalidInput;
    @memcpy(pos[0..indices.len], indices);
    var k = indices.len;
    var w = level.len;
    var m: usize = 0;
    while (w > 1) {
        var j: usize = 0;
        var nk: usize = 0;
        while (j < k) {
            const p = pos[j];
            if (p % 2 == 0) {
                if (p + 1 < w) {
                    if (j + 1 < k and pos[j + 1] == p + 1) {
                        j += 2;
                    } else {
                        if (m == out.len) return error.InvalidInput;
                        out[m] = level[p + 1];
                        m += 1;
                        j += 1;
                    }
                } else {
                    j += 1; // odd last node: promoted, no sibling
                }
            } else {
                if (m == out.len) return error.InvalidInput;
                out[m] = level[p - 1];
                m += 1;
                j += 1;
            }
            pos[nk] = p / 2;
            nk += 1;
        }
        k = nk;
        w = halve(level[0..w]);
    }
    return out[0..m];
}

/// Proof for `indices` over a shard given as entries (strictly ascending ids, checked as in root()).
/// `level` holds at least entries.len hashes and is clobbered.
pub fn prove(space_id: vs.SpaceId, entries: []const Entry, indices: []const usize, level: []Hash, pos: []usize, out: []Hash) ProofError![]Hash {
    if (space_id[0] != alg_sha256) return error.InvalidInput;
    if (entries.len > max_leaves or level.len < entries.len) return error.InvalidInput;
    for (entries, 0..) |e, i| {
        if (!validId(e.id)) return error.InvalidInput;
        if (i > 0) switch (std.mem.order(u8, entries[i - 1].id, e.id)) {
            .lt => {},
            .eq => return error.DuplicateId,
            .gt => return error.UnsortedInput,
        };
        level[i] = try leafHash(space_id, e);
    }
    return proveLeaves(level[0..entries.len], indices, pos, out);
}

/// D9.2 membership check of `members` (strictly ascending index, strictly ascending id) against
/// the published root `committed` of a shard of `leaf_count` leaves. true iff the recomputed root
/// equals `committed`; false for any content or sibling mismatch. Refusals, in order: UnsupportedAlg
/// (committed alg_id), InvalidInput (space_id, leaf_count, member count, short `slots`), then per
/// member in input order: InvalidInput (index out of range, bad id, index not above the previous),
/// DuplicateId / UnsortedInput (id against the previous), InvalidInput (vector, via leafHash);
/// InvalidProof (too few or too many siblings).
pub fn verify(space_id: vs.SpaceId, committed: Root, leaf_count: usize, members: []const Member, siblings: []const Hash, slots: []Slot) ProofError!bool {
    if (committed[0] != alg_sha256) return error.UnsupportedAlg;
    if (space_id[0] != alg_sha256) return error.InvalidInput;
    if (leaf_count == 0 or leaf_count > max_leaves) return error.InvalidInput;
    if (members.len == 0 or members.len > leaf_count or slots.len < members.len) return error.InvalidInput;
    for (members, 0..) |mb, i| {
        if (mb.index >= leaf_count or !validId(mb.entry.id)) return error.InvalidInput;
        if (i > 0) {
            if (members[i - 1].index >= mb.index) return error.InvalidInput;
            switch (std.mem.order(u8, members[i - 1].entry.id, mb.entry.id)) {
                .lt => {},
                .eq => return error.DuplicateId,
                .gt => return error.UnsortedInput,
            }
        }
        slots[i] = .{ .pos = mb.index, .hash = try leafHash(space_id, mb.entry) };
    }
    var k = members.len;
    var w = leaf_count;
    var m: usize = 0;
    while (w > 1) {
        var j: usize = 0;
        var nk: usize = 0;
        while (j < k) {
            const p = slots[j].pos;
            var h = slots[j].hash;
            if (p % 2 == 0) {
                if (p + 1 < w) {
                    if (j + 1 < k and slots[j + 1].pos == p + 1) {
                        h = nodeHash(h, slots[j + 1].hash);
                        j += 2;
                    } else {
                        if (m == siblings.len) return error.InvalidProof;
                        h = nodeHash(h, siblings[m]);
                        m += 1;
                        j += 1;
                    }
                } else {
                    j += 1; // odd last node: promoted unchanged
                }
            } else {
                if (m == siblings.len) return error.InvalidProof;
                h = nodeHash(siblings[m], h);
                m += 1;
                j += 1;
            }
            slots[nk] = .{ .pos = p / 2, .hash = h };
            nk += 1;
        }
        k = nk;
        w -= w / 2;
    }
    if (m != siblings.len) return error.InvalidProof;
    return eql(publish(slots[0].hash), committed);
}

/// Errors of local rescoring: V-EXACT-ACC's and V-LABEL's sets, plus LabelFault for a nonzero
/// cosine whose V-EXACT-ACC candidate is not a normal f64 (V-LABEL's internal precondition; the
/// same release-safe guard as in the vector search).
pub const RescoreError = vea.Error || vl.Error || error{LabelFault};

/// D9.2 local rescoring of one proved row: the D1.5 label RNE64(s) of the exact score.
pub fn rescore(metric: vea.Metric, q: []const f32, v: []const f32) RescoreError!vl.Label {
    const e = try vea.score(metric, q, v);
    if (e.metric == .cosine and !e.value.isZero() and !std.math.isNormal(vea.labelOf(e))) return error.LabelFault;
    return vl.ofExact(e);
}

/// true iff `claimed` equals the D1.5 label of the row (f64 equality, so +0 and -0 both match a
/// zero score and a NaN never matches).
pub fn labelMatches(metric: vea.Metric, q: []const f32, v: []const f32, claimed: f64) RescoreError!bool {
    const lab = try rescore(metric, q, v);
    return lab.value == claimed;
}
