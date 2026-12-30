//! V-GOVERNOR-CORE: pure memory-governor functions (unit V-GOVERNOR-CORE, lease ROOT-20261010T2351;
//! VECTOR-DECISIONS D7.1-D7.4, D8.3, sha256 1ac6571e...; VFA s3-4, sha256 4c440c54...).
//!
//! Pure and allocation-free: imports only std, no IO, no clock, no wiring. The budget is always a
//! PARAMETER (`total_vector_budget`); no default budget is chosen here. W estimates (resident bytes per
//! rung, VBD) are caller inputs.
//!
//! D7.1 ladder (lower is better): 1 f32 graph in RAM, 2 int8 graph + rescore, 3 int8 flat + rescore,
//!   4 exact scan from disk (W = 0 resident).
//! Permitted rungs (AD-G1..G3):
//!   graph rungs (1, 2) only on the server tier (D6.2: graphs are server tier only; D6.1: tiny/mid
//!   default to int8 flat);
//!   f32 graph only with Policy.f32_opt_in, because int8 is the D6 default at any dim (D8.3), and
//!   never when the D8.3 mandate holds: dims >= 1536 under a 16 MiB-class budget, read as
//!   total_vector_budget <= 16 MiB (AD-G2);
//!   int8 flat and exact disk are always permitted, so every index always has a rung.
//! plan() (D7.1 governor, VFA s3; AD-G4..G6):
//!   start: every index at the first permitted rung at or below its current rung (a new index starts
//!     from rung 1);
//!   demote while the total exceeds the budget: the victim is the coldest index (least heat), then the
//!     largest W at its rung, then the lowest index ("coldest and largest first"), one permitted rung
//!     down;
//!   promote with hysteresis: margin = budget * hysteresis_permille / 1000. Each round promotes, by one
//!     permitted rung, the index with the greatest heat (then least W at its rung, then lowest index)
//!     among those for which total - W_cur + W_up + margin <= budget; repeat until none qualifies. A
//!     current rung that fits is kept unless a promotion fits with the margin (the hysteresis band).
//!   Sums are u128, so W values up to 2^64 - 1 never overflow; the final total is <= budget.
//! admitRebuild() (D7.2, VFA s3 "double residency"): admit iff resident + W_new <= budget, otherwise
//!   demote_first with the shortfall in bytes (saturating at 2^64 - 1); the caller then demotes
//!   (exact disk needs no extra residency) and asks again.
//! Capacity advert (D7.3, VFA s4; AD-G7..G9): the canonical byte string a node signs (the signature and
//!   key are outside this pure unit): domain "rural.vector-capacity-advert/1" (30 bytes), u8 tier,
//!   le64 granted vector budget, le64 disk bytes, le64 kernel benchmark, le16 shard count, then per
//!   shard: space_id (33 B: alg_id 1 + SHA-256), le32 partition, le64 range_lo, le64 range_hi, u8 rung,
//!   u8 has_digest, [33 B V-DIGEST /2 value]; then le16 grant count and 32 B per authority grant.
//!   Shards strictly ascending by (space_id, partition, range_lo, range_hi); grants strictly ascending;
//!   index digest present iff the shard's rung is a graph rung; <= 64 shards, <= 16 grants;
//!   max 6203 bytes.
//! D7.4 rungs MUST NOT change exact-mode answers: route(.exact, r) is the same for every rung (the D1
//!   top-k over all authorized rows, i.e. the V-WIRE-FLAT certified path); the rung only selects the
//!   approximate route. The test root checks it against V-WIRE-FLAT search (this unit stacks after it).
//!
//! assumed_defaults (E9, PROPOSED-DEFAULT) are listed in reviews/Bot04/V-GOVERNOR-CORE/MANIFEST.json.
//! Bot04, ROOT-20261010T2351. Patch only; not compiled or run by its author (BUILD-LEASE is Bot03's).

const std = @import("std");

pub const Rung = enum(u8) { f32_graph = 1, int8_graph = 2, int8_flat = 3, exact_disk = 4 };
pub const Tier = enum(u8) { tiny = 0, mid = 1, server = 2 };

pub const mib: u64 = 1 << 20;
/// D8.3: int8 is mandatory for dims >= 1536 under 16 MiB-class budgets (AD-G2: budget <= 16 MiB).
pub const int8_mandate_dims: u32 = 1536;
pub const int8_mandate_budget_max: u64 = 16 * mib;
pub const max_dims: u32 = 1 << 16;
pub const hysteresis_max_permille: u16 = 1000;

pub const Error = error{InvalidInput};

/// Resident bytes per rung for one index (caller estimates). Exact disk is 0.
pub const Weights = struct {
    f32_graph: u64,
    int8_graph: u64,
    int8_flat: u64,

    pub fn of(w: Weights, r: Rung) u64 {
        return switch (r) {
            .f32_graph => w.f32_graph,
            .int8_graph => w.int8_graph,
            .int8_flat => w.int8_flat,
            .exact_disk => 0,
        };
    }
};

pub const Policy = struct {
    tier: Tier,
    /// f32 graph is never chosen unless the caller opts in (D8.3: int8 is the default at any dim).
    f32_opt_in: bool = false,
    /// PROPOSED-DEFAULT (AD-G5): 10 % promotion margin.
    hysteresis_permille: u16 = 100,
};

pub const Index = struct {
    weights: Weights,
    dims: u32,
    /// Larger is hotter (any monotone usage measure; AD-G4).
    heat: u64,
    /// The rung currently held; null for a new index.
    current: ?Rung = null,
};

pub fn int8Mandated(dims: u32, budget: u64) bool {
    return dims >= int8_mandate_dims and budget <= int8_mandate_budget_max;
}

pub fn permitted(r: Rung, policy: Policy, dims: u32, budget: u64) bool {
    return switch (r) {
        .f32_graph => policy.tier == .server and policy.f32_opt_in and !int8Mandated(dims, budget),
        .int8_graph => policy.tier == .server,
        .int8_flat, .exact_disk => true,
    };
}

fn rungAt(v: u8) Rung {
    return @enumFromInt(v);
}

/// The first permitted rung at or below `r` (exact disk is always permitted).
fn firstPermittedFrom(r: Rung, policy: Policy, dims: u32, budget: u64) Rung {
    var v: u8 = @intFromEnum(r);
    while (!permitted(rungAt(v), policy, dims, budget)) v += 1;
    return rungAt(v);
}

/// The next permitted rung above `r`, if any.
fn nextUp(r: Rung, policy: Policy, dims: u32, budget: u64) ?Rung {
    var v: u8 = @intFromEnum(r);
    while (v > 1) {
        v -= 1;
        if (permitted(rungAt(v), policy, dims, budget)) return rungAt(v);
    }
    return null;
}

fn validate(policy: Policy, indexes: []const Index) Error!void {
    if (policy.hysteresis_permille > hysteresis_max_permille) return error.InvalidInput;
    for (indexes) |x| {
        if (x.dims == 0 or x.dims > max_dims) return error.InvalidInput;
    }
}

/// Rungs for every index under `budget` (writes out[i] for indexes[i]); returns the granted total.
pub fn plan(budget: u64, policy: Policy, indexes: []const Index, out: []Rung) Error!u64 {
    if (out.len != indexes.len) return error.InvalidInput;
    try validate(policy, indexes);
    var total: u128 = 0;
    for (indexes, out) |x, *o| {
        o.* = firstPermittedFrom(x.current orelse .f32_graph, policy, x.dims, budget);
        total += x.weights.of(o.*);
    }
    // Demote: coldest, then largest W at its rung, then lowest index.
    while (total > budget) {
        var victim: ?usize = null;
        for (indexes, out, 0..) |x, o, i| {
            if (o == .exact_disk) continue;
            if (victim) |v| {
                const y = indexes[v];
                const colder = x.heat < y.heat or (x.heat == y.heat and x.weights.of(o) > y.weights.of(out[v]));
                if (!colder) continue;
            }
            victim = i;
        }
        // total > budget >= 0, so some index holds W > 0 and is not on exact disk.
        const v = victim orelse unreachable;
        const x = indexes[v];
        const old = out[v];
        out[v] = firstPermittedFrom(rungAt(@intFromEnum(old) + 1), policy, x.dims, budget);
        total = total - x.weights.of(old) + x.weights.of(out[v]);
    }
    // Promote with hysteresis: hottest, then least W at its rung, then lowest index, among those that fit.
    const margin: u128 = @as(u128, budget) * policy.hysteresis_permille / 1000;
    while (true) {
        var best: ?usize = null;
        var best_up: Rung = .exact_disk;
        for (indexes, out, 0..) |x, o, i| {
            const up = nextUp(o, policy, x.dims, budget) orelse continue;
            if (total - x.weights.of(o) + x.weights.of(up) + margin > budget) continue;
            if (best) |b| {
                const y = indexes[b];
                const better = x.heat > y.heat or (x.heat == y.heat and x.weights.of(o) < y.weights.of(out[b]));
                if (!better) continue;
            }
            best = i;
            best_up = up;
        }
        const b = best orelse break;
        total = total - indexes[b].weights.of(out[b]) + indexes[b].weights.of(best_up);
        out[b] = best_up;
    }
    return @intCast(total); // <= budget
}

/// plan() for a single index (the whole budget is available to it).
pub fn selectRung(budget: u64, policy: Policy, index: Index) Error!Rung {
    var out: [1]Rung = undefined;
    _ = try plan(budget, policy, &.{index}, &out);
    return out[0];
}

pub const Admission = union(enum) {
    admit,
    /// Bytes missing; demote first (exact disk needs no extra residency), then ask again.
    demote_first: u64,
};

/// D7.2: a rebuild is admitted only if W_new fits on top of the resident total.
pub fn admitRebuild(budget: u64, resident: u64, w_new: u64) Admission {
    const need = @as(u128, resident) + w_new;
    if (need <= budget) return .admit;
    return .{ .demote_first = @intCast(@min(need - budget, std.math.maxInt(u64))) };
}

pub const Mode = enum { exact, approximate };

pub const Route = enum {
    /// D5.1 exact mode: the D1 top-k over all authorized rows (V-WIRE-FLAT certified path), any rung.
    exact_all_rows,
    f32_graph_beam,
    int8_graph_beam,
    int8_flat_certified,
    exact_disk_scan,
};

/// D7.4: exact mode ignores the rung; the rung only chooses the approximate route.
pub fn route(mode: Mode, rung: Rung) Route {
    if (mode == .exact) return .exact_all_rows;
    return switch (rung) {
        .f32_graph => .f32_graph_beam,
        .int8_graph => .int8_graph_beam,
        .int8_flat => .int8_flat_certified,
        .exact_disk => .exact_disk_scan,
    };
}

/// D5.3: approximate results carry the rung; exact results do not depend on it.
pub fn reportsRung(mode: Mode) bool {
    return mode == .approximate;
}

pub const advert_domain = "rural.vector-capacity-advert/1";
pub const max_shards: usize = 64;
pub const max_grants: usize = 16;
pub const id_bytes: usize = 33; // alg_id 1 (SHA-256) + 32
pub const grant_bytes: usize = 32;
const shard_fixed: usize = id_bytes + 4 + 8 + 8 + 1 + 1;
const head_bytes: usize = advert_domain.len + 1 + 8 + 8 + 8 + 2;
pub const max_advert_bytes: usize = head_bytes + max_shards * (shard_fixed + id_bytes) + 2 + max_grants * grant_bytes;

comptime {
    std.debug.assert(advert_domain.len == 30);
    std.debug.assert(max_advert_bytes == 6203);
}

pub const Shard = struct {
    space_id: [id_bytes]u8,
    partition: u32,
    range_lo: u64,
    range_hi: u64,
    rung: Rung,
    /// V-DIGEST /2 value (01 || 32 B); present iff rung is a graph rung (AD-G8).
    index_digest: ?[id_bytes]u8 = null,
};

pub const Advert = struct {
    tier: Tier,
    granted_vector_budget: u64,
    disk_bytes: u64,
    /// PROPOSED-DEFAULT (AD-G7): one opaque u64 benchmark figure measured by the node.
    kernel_bench: u64,
    shards: []const Shard = &.{},
    grants: []const [grant_bytes]u8 = &.{},
};

fn isGraph(r: Rung) bool {
    return r == .f32_graph or r == .int8_graph;
}

fn shardOrder(a: Shard, b: Shard) std.math.Order {
    const o = std.mem.order(u8, &a.space_id, &b.space_id);
    if (o != .eq) return o;
    if (a.partition != b.partition) return std.math.order(a.partition, b.partition);
    if (a.range_lo != b.range_lo) return std.math.order(a.range_lo, b.range_lo);
    return std.math.order(a.range_hi, b.range_hi);
}

pub fn validateAdvert(a: Advert) Error!void {
    if (a.shards.len > max_shards or a.grants.len > max_grants) return error.InvalidInput;
    for (a.shards, 0..) |s, i| {
        if (s.space_id[0] != 1 or s.range_lo > s.range_hi) return error.InvalidInput;
        if ((s.index_digest != null) != isGraph(s.rung)) return error.InvalidInput;
        if (s.index_digest) |d| {
            if (d[0] != 1) return error.InvalidInput;
        }
        if (i > 0 and shardOrder(a.shards[i - 1], s) != .lt) return error.InvalidInput;
    }
    for (a.grants, 0..) |g, i| {
        if (i > 0 and std.mem.order(u8, &a.grants[i - 1], &g) != .lt) return error.InvalidInput;
    }
}

pub fn advertLen(a: Advert) Error!usize {
    try validateAdvert(a);
    var n: usize = head_bytes + 2 + a.grants.len * grant_bytes;
    for (a.shards) |s| n += shard_fixed + (if (s.index_digest != null) id_bytes else 0);
    return n;
}

/// Writes the canonical advert bytes into `out`; returns the length.
pub fn encodeAdvert(a: Advert, out: []u8) Error!usize {
    const n = try advertLen(a);
    if (out.len < n) return error.InvalidInput;
    var p: usize = 0;
    put(out, &p, advert_domain);
    out[p] = @intFromEnum(a.tier);
    p += 1;
    putInt(u64, out, &p, a.granted_vector_budget);
    putInt(u64, out, &p, a.disk_bytes);
    putInt(u64, out, &p, a.kernel_bench);
    putInt(u16, out, &p, @intCast(a.shards.len));
    for (a.shards) |s| {
        put(out, &p, &s.space_id);
        putInt(u32, out, &p, s.partition);
        putInt(u64, out, &p, s.range_lo);
        putInt(u64, out, &p, s.range_hi);
        out[p] = @intFromEnum(s.rung);
        p += 1;
        if (s.index_digest) |d| {
            out[p] = 1;
            p += 1;
            put(out, &p, &d);
        } else {
            out[p] = 0;
            p += 1;
        }
    }
    putInt(u16, out, &p, @intCast(a.grants.len));
    for (a.grants) |g| put(out, &p, &g);
    std.debug.assert(p == n);
    return n;
}

fn put(out: []u8, p: *usize, bytes: []const u8) void {
    @memcpy(out[p.* .. p.* + bytes.len], bytes);
    p.* += bytes.len;
}

fn putInt(comptime T: type, out: []u8, p: *usize, v: T) void {
    std.mem.writeInt(T, out[p.*..][0..@sizeOf(T)], v, .little);
    p.* += @sizeOf(T);
}
