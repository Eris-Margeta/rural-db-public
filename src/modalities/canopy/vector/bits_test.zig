//! Canopy CV-13 tests: the bits encoder and sidecar and the C-BITS codec
//! `rural.canopy.vector-bits/1` (bits.zig; VEC-1 sections 4.3, 4.4, 4.6 item 6, 5.4, 11.2 items
//! 3, 4; CANOPY-B F2, F6).
//!   a. frozen digests per metric for mixed (2,000 rows x 64 dims, P = 4) and nested (300 rows x
//!      2 declared blocks), plus the full frozen bytes of a 40-row blob;
//!   b. kappa_b <v_b, y_b> reproduces ||x_b||^2 within bits.kappa_rel_slack, >= 10^5 rows;
//!   c. every level's code read from the planes equals the truncation of the stored code;
//!   d. byte-equal at 1, 8 and 36 threads for every fixture and >= 100 parts per metric;
//!   e. >= 500 seeded parts (n 1..300, dims 1..128, P 1..4) equal the scalar reference below,
//!      byte for byte; the centre rounds half to even (2r = n with q odd and even);
//!   f. CANOPY-B F2: n_b = 1 (h_b = 0), x_b = 0 (kappa_b = h_b = 0, not in T), <v_b, y_b> <= 0
//!      (marked uncovered, ||x_b|| rounded up into T); 0 NaN/Inf;
//!   g. CANOPY-B F6: x_norm2_lo <= squaredL2(o, c) <= x_norm2_hi exactly, >= 10^5 rows;
//!   h. typed refusals and a seeded decoder fuzz (>= 10^5 mutations);
//!   i. registry row, float-path review, and an opt-in build datum (RURAL_CANOPY_BITS_BENCH=1).
//! No test touches the file system. The library is reached as @import("rural").
const std = @import("std");
const rural = @import("rural");
const bits = rural.canopy_vector_bits;
const q8 = rural.canopy_vector_q8;
const rot = rural.canopy_vector_rotation;
const d2 = rural.canopy_vector_definition2;
const vf = rural.vector_formats;
const vea = q8.exact_acc;
const Sha256 = std.crypto.hash.sha2.Sha256;
const own_source = @embedFile("bits.zig");
const alloc = std.testing.allocator;
const L = d2.Level;

// ---- seeded data ---------------------------------------------------------------------------

const Mix = struct {
    s: u64,
    fn next(self: *Mix) u64 {
        self.s +%= 0x9E37_79B9_7F4A_7C15;
        var z = self.s;
        z = (z ^ (z >> 30)) *% 0xBF58_476D_1CE4_E5B9;
        z = (z ^ (z >> 27)) *% 0x94D0_49BB_1331_11EB;
        return z ^ (z >> 31);
    }
    fn below(self: *Mix, n: u64) u64 {
        return self.next() % n;
    }
    /// A dyadic value in [-1, 1) (exact in f32).
    fn unit(self: *Mix) f32 {
        const v: i32 = @as(i32, @intCast(self.below(1 << 21))) - (1 << 20);
        return @as(f32, @floatFromInt(v)) * 0x1p-20;
    }
};

const Gen = enum { clustered, uniform, scaled };

const Spec = struct {
    seed: u64,
    metric: q8.Metric,
    dims: u32,
    parts: []const u32,
    layout: d2.Layout = .mixed,
    declared: []const u32 = &.{},
    planes: u8,
    levels: []const L,
    gen: Gen = .clustered,
};

const Fixture = struct {
    flat: []f32,
    rows: [][]const f32,
    ranges: []q8.PartRange,
    qbytes: []u8,
    qb: q8.Blob,
    rbytes: []u8,
    rt: rot.Rotation,
    levels: []L,
    planes: u8,
    truth: bits.Digest,

    fn input(self: *const Fixture) bits.Input {
        return .{ .truth_digest = self.truth, .rows = .{ .slices = .{ .parts = self.ranges, .vectors = self.rows } }, .q8 = &self.qb, .rotation = &self.rt, .planes = self.planes, .levels = self.levels };
    }

    fn destroy(self: *Fixture) void {
        alloc.free(self.flat);
        alloc.free(self.rows);
        alloc.free(self.ranges);
        alloc.free(self.qbytes);
        alloc.free(self.rbytes);
        alloc.free(self.levels);
        alloc.destroy(self);
    }
};

fn genRows(spec: Spec) ![]f32 {
    var total: usize = 0;
    for (spec.parts) |n| total += n;
    const d: usize = spec.dims;
    const flat = try alloc.alloc(f32, total * d);
    errdefer alloc.free(flat);
    var m: Mix = .{ .s = spec.seed };
    const centre = try alloc.alloc(f32, d);
    defer alloc.free(centre);
    var at: usize = 0;
    for (spec.parts) |n| {
        for (centre) |*c| c.* = m.unit();
        const scale: f32 = if (spec.gen == .scaled) std.math.ldexp(@as(f32, 1.0), @as(i32, @intCast(m.below(121))) - 60) else 1.0;
        for (0..n) |_| {
            for (flat[at * d ..][0..d], centre) |*x, c| x.* = switch (spec.gen) {
                .clustered => c + m.unit() * 0.25,
                .uniform => m.unit(),
                .scaled => (c + m.unit() * 0.25) * scale,
            };
            if (spec.metric == .cosine) {
                var zero = true;
                for (flat[at * d ..][0..d]) |x| zero = zero and x == 0;
                if (zero) flat[at * d] = 0.5;
            }
            at += 1;
        }
    }
    return flat;
}

/// A fixture from explicit rows; `rbytes` (optional) is a ready C-ROT blob (ownership taken).
fn fixtureFrom(spec: Spec, flat: []f32, rbytes_in: ?[]u8) !*Fixture {
    const fx = try alloc.create(Fixture);
    errdefer alloc.destroy(fx);
    const d: usize = spec.dims;
    fx.flat = flat;
    var total: usize = 0;
    for (spec.parts) |n| total += n;
    fx.rows = try alloc.alloc([]const f32, total);
    fx.ranges = try alloc.alloc(q8.PartRange, spec.parts.len);
    var at: u32 = 0;
    for (spec.parts, 0..) |n, p| {
        fx.ranges[p] = .{ .first_row = at, .row_count = n };
        at += n;
    }
    for (fx.rows, 0..) |*r, i| r.* = flat[i * d ..][0..d];
    var h: [32]u8 = undefined;
    Sha256.hash(std.mem.sliceAsBytes(flat), &h, .{});
    fx.truth[0] = 1;
    @memcpy(fx.truth[1..], &h);
    fx.qbytes = try alloc.alloc(u8, try q8.encodedLen(spec.metric, spec.dims, @intCast(total), @intCast(spec.parts.len)));
    _ = try q8.build(.{ .truth_digest = fx.truth, .metric = spec.metric, .dims = spec.dims, .parts = fx.ranges, .vectors = fx.rows }, fx.qbytes);
    fx.qb = try q8.decode(fx.qbytes);
    if (rbytes_in) |rb| {
        fx.rbytes = rb;
    } else {
        const rs: rot.Spec = .{ .seed = spec.seed | 1, .dims = spec.dims, .layout = spec.layout, .declared = spec.declared };
        fx.rbytes = try alloc.alloc(u8, try rot.encodedLen(rs));
        const scratch = try alloc.alloc(f64, try rot.scratchLen(rs, 1));
        defer alloc.free(scratch);
        _ = try rot.build(rs, fx.rbytes, scratch);
    }
    fx.rt = try rot.decode(fx.rbytes);
    fx.levels = try alloc.dupe(L, spec.levels);
    fx.planes = spec.planes;
    return fx;
}

fn fixture(spec: Spec) !*Fixture {
    return fixtureFrom(spec, try genRows(spec), null);
}

fn buildBits(fx: *const Fixture, threads: usize) ![]u8 {
    const in = fx.input();
    const out = try alloc.alloc(u8, try bits.encodedLen(&in));
    errdefer alloc.free(out);
    const work = try alloc.alloc(u64, try bits.workLen(&in, threads));
    defer alloc.free(work);
    const got = try bits.build(&in, out, work, threads);
    try std.testing.expectEqual(out.len, got.len);
    return out;
}

fn hex8(b: []const u8) u64 {
    var h: [32]u8 = undefined;
    Sha256.hash(b, &h, .{});
    return std.mem.readInt(u64, h[0..8], .big);
}

fn digestHex(b: []const u8) [64]u8 {
    var h: [32]u8 = undefined;
    Sha256.hash(b, &h, .{});
    return std.fmt.bytesToHex(h, .lower);
}

// ---- scalar reference (independent writer; the section 4.4 operation lists) -----------------

const Ref = struct {
    buf: std.ArrayList(u8) = .empty,
    fn u8_(self: *Ref, v: u8) !void {
        try self.buf.append(alloc, v);
    }
    fn int(self: *Ref, comptime T: type, v: T) !void {
        var b: [@sizeOf(T)]u8 = undefined;
        std.mem.writeInt(T, &b, v, .little);
        try self.buf.appendSlice(alloc, &b);
    }
    fn bytes(self: *Ref, b: []const u8) !void {
        try self.buf.appendSlice(alloc, b);
    }
};

fn refHalfEven(s: i64, n: i64) i64 {
    // nearest integer to s/n, ties to even, from the exact comparison 2|s - q n| vs n
    const fl = @divFloor(s, n);
    const twice_rem = 2 * (s - fl * n);
    if (twice_rem < n) return fl;
    if (twice_rem > n) return fl + 1;
    return if (@mod(fl, 2) == 0) fl else fl + 1;
}

fn refGamma(k: usize) !f64 {
    const ku = @as(f64, @floatFromInt(k)) * 0x1p-53;
    return q8.divUp(ku, q8.addDown(1.0, -ku));
}

const RefStats = struct { kappa: f32, h: f32, tail: bool };

fn refStats(a: vea.Acc, s_hat: f64, v2: u64, len: usize, nb: usize, defect: f64) !RefStats {
    if (a.isZero()) return .{ .kappa = 0, .h = 0, .tail = false };
    if (!(s_hat > 0)) return .{ .kappa = 0, .h = 0, .tail = true };
    const a_rn = a.label();
    const a_lo = q8.roundAccToF64Down(a);
    const a_hi = q8.roundAccToF64Up(a);
    const vf2: f64 = @floatFromInt(v2);
    const err_sum = q8.addUp(try q8.mulUp(try q8.mulUp(2.0, try refGamma(len)), s_hat), @as(f64, @floatFromInt(len)) * 0x1p-1074);
    const xu = try q8.mulUp(try q8.sqrtUp(a_hi), 1.0 + 0x1p-52);
    const opd = q8.addUp(1.0, defect);
    const nf: f64 = @floatFromInt(nb);
    const apply_err = q8.addUp(q8.addUp(try q8.mulUp(try q8.mulUp(try refGamma(nb), try q8.sqrtUp(try q8.mulUp(nf, opd))), xu), nf * 0x1p-1074), try q8.mulUp(try q8.mulUp(try q8.sqrtUp(opd), 0x1p-53), xu));
    const s_lo = q8.addDown(q8.addDown(s_hat, -err_sum), -(try q8.mulUp(try q8.sqrtUp(vf2), apply_err)));
    if (!(s_lo > 0)) return .{ .kappa = 0, .h = 0, .tail = true };
    const kappa: f32 = @floatCast(a_rn / s_hat);
    var hh: f32 = 0;
    if (nb > 1) {
        const ku = try q8.divUp(a_hi, s_lo);
        const h2 = q8.addUp(try q8.mulUp(try q8.mulUp(ku, ku), vf2), -a_lo);
        if (h2 > 0) hh = q8.f64ToF32Up(try q8.sqrtUp(h2));
    }
    return .{ .kappa = kappa, .h = hh, .tail = false };
}

fn refCodes(y: []const f64, nb: usize, P: u8, out: []u8) void {
    var t: f64 = 0;
    for (y) |v| t = t + v * v;
    const maxm: u32 = (@as(u32, 1) << @intCast(P - 1)) - 1;
    const step = (3.0 * @sqrt(t)) / (@sqrt(@as(f64, @floatFromInt(nb))) * @as(f64, @floatFromInt(maxm + 1)));
    for (y, out) |v, *c| {
        var m: u32 = 0;
        if (maxm > 0 and step > 0) {
            const q = @abs(v) / step;
            m = if (q >= @as(f64, @floatFromInt(maxm))) maxm else @intFromFloat(@floor(q));
        }
        c.* = @intCast(m | (if (v < 0) @as(u32, 0x80) else 0));
    }
}

fn refV(code: u8, P: u8, p: u8) i32 {
    const m: i32 = @intCast((code & 0x7f) >> @intCast(P - p));
    return if (code & 0x80 != 0) -(2 * m + 1) else 2 * m + 1;
}

/// The reference build, row by row with rotation.zig `apply` and no batching or threads.
fn refBuild(fx: *const Fixture) ![]u8 {
    const qb = &fx.qb;
    const rt = &fx.rt;
    const d: usize = qb.dims;
    const P = fx.planes;
    const W = (d + 63) / 64;
    const bc: usize = rt.block_count;
    var r: Ref = .{};
    errdefer r.buf.deinit(alloc);
    try r.u8_(26);
    try r.bytes("rural.canopy.vector-bits/1");
    try r.u8_(1);
    try r.bytes(&fx.truth);
    try r.bytes(rt.digest());
    try r.bytes(&qb.digest);
    try r.u8_(@intFromEnum(qb.metric));
    try r.int(u32, qb.dims);
    try r.int(u32, qb.row_count);
    try r.int(u32, qb.part_count);
    try r.u8_(@intFromEnum(rt.layout));
    try r.int(u16, rt.block_count);
    for (0..bc) |b| try r.int(u32, rt.blockSize(b));
    try r.u8_(P);
    try r.u8_(@intCast(fx.levels.len));
    for (fx.levels) |l| {
        try r.int(u32, l.prefix);
        try r.u8_(l.planes);
    }
    for (fx.ranges) |pr| try r.int(u32, pr.row_count);
    const nbl = try alloc.alloc(usize, fx.levels.len);
    defer alloc.free(nbl);
    for (fx.levels, nbl) |l, *c| {
        c.* = 0;
        for (0..bc) |b| {
            if (rt.blockStart(b) < l.prefix) c.* += 1;
        }
    }
    const c64 = try alloc.alloc(f64, d);
    defer alloc.free(c64);
    const rc = try alloc.alloc(f64, d);
    defer alloc.free(rc);
    const x64 = try alloc.alloc(f64, d);
    defer alloc.free(x64);
    const y = try alloc.alloc(f64, d);
    defer alloc.free(y);
    const u = try alloc.alloc(f32, d);
    defer alloc.free(u);
    const codes = try alloc.alloc(u8, d);
    defer alloc.free(codes);
    const accs = try alloc.alloc(vea.Acc, bc);
    defer alloc.free(accs);
    for (fx.ranges, 0..) |pr, p| {
        const n: usize = pr.row_count;
        const e = qb.partExponent(p);
        for (0..d) |i| {
            var s: i64 = 0;
            for (0..n) |k| s += qb.rowCodes(pr.first_row + k)[i];
            const k = refHalfEven(s, @intCast(n));
            try r.int(i32, @intCast(k));
            c64[i] = @as(f64, @floatFromInt(k)) * std.math.ldexp(@as(f64, 1.0), e);
        }
        try rot.apply(rt, c64, rc);
        for (rc) |v| try r.int(u64, @bitCast(v));
        var planes: std.ArrayList(u64) = .empty;
        defer planes.deinit(alloc);
        try planes.appendNTimes(alloc, 0, P * n * W);
        var side: std.ArrayList(u8) = .empty;
        defer side.deinit(alloc);
        var levels_buf = try alloc.alloc(std.ArrayList(u8), fx.levels.len);
        defer {
            for (levels_buf) |*lb| lb.deinit(alloc);
            alloc.free(levels_buf);
        }
        for (levels_buf) |*lb| lb.* = .empty;
        var xn: std.ArrayList(u8) = .empty;
        defer xn.deinit(alloc);
        for (0..n) |k| {
            var o: []const f32 = fx.rows[pr.first_row + k];
            if (qb.metric == .cosine) {
                try q8.normalizeRow(o, u);
                o = u;
            }
            for (0..d) |i| x64[i] = @as(f64, o[i]) - c64[i];
            for (accs) |*a| a.* = .{};
            var row_acc: vea.Acc = .{};
            for (0..bc) |b| {
                const st = rt.blockStart(b);
                for (st..st + rt.blockSize(b)) |i| {
                    const src = rt.perm(i);
                    try accs[b].addSquaredDifference(o[src], @floatCast(c64[src]));
                    try row_acc.addSquaredDifference(o[src], @floatCast(c64[src]));
                }
            }
            try rot.apply(rt, x64, y);
            for (0..bc) |b| {
                const st = rt.blockStart(b);
                const nb = rt.blockSize(b);
                refCodes(y[st .. st + nb], nb, P, codes[st .. st + nb]);
            }
            for (0..d) |i| {
                const bit = @as(u64, 1) << @intCast(i % 64);
                if (codes[i] & 0x80 != 0) planes.items[(0 * n + k) * W + i / 64] |= bit;
                for (1..P) |j| {
                    if ((codes[i] >> @intCast(P - 1 - j)) & 1 != 0) planes.items[(j * n + k) * W + i / 64] |= bit;
                }
            }
            for (fx.levels, 0..) |lv, li| {
                var lb = &levels_buf[li];
                var sumv: i64 = 0;
                var tail: f64 = 0;
                for (0..bc) |b| {
                    const st = rt.blockStart(b);
                    const nb = rt.blockSize(b);
                    if (st < lv.prefix) {
                        const end = @min(st + nb, lv.prefix);
                        var s_hat: f64 = 0;
                        var v2: u64 = 0;
                        for (st..end) |i| {
                            const v = refV(codes[i], P, lv.planes);
                            s_hat = s_hat + @as(f64, @floatFromInt(v)) * y[i];
                            v2 += @intCast(v * v);
                            sumv += v;
                        }
                        const rs = try refStats(accs[b], s_hat, v2, end - st, nb, rt.defect(b));
                        if (rs.tail) tail = q8.addUp(tail, q8.roundAccToF64Up(accs[b]));
                        var tmp: [4]u8 = undefined;
                        std.mem.writeInt(u32, &tmp, @bitCast(rs.kappa), .little);
                        try lb.appendSlice(alloc, &tmp);
                        std.mem.writeInt(u32, &tmp, @bitCast(rs.h), .little);
                        try lb.appendSlice(alloc, &tmp);
                    } else {
                        tail = q8.addUp(tail, q8.roundAccToF64Up(accs[b]));
                    }
                }
                const t: f32 = if (tail == 0) 0 else q8.f64ToF32Up(try q8.sqrtUp(tail));
                var tmp: [4]u8 = undefined;
                std.mem.writeInt(u32, &tmp, @bitCast(t), .little);
                try lb.appendSlice(alloc, &tmp);
                std.mem.writeInt(i32, &tmp, @intCast(sumv), .little);
                try lb.appendSlice(alloc, &tmp);
            }
            if (qb.metric == .squared_l2) {
                var tmp: [4]u8 = undefined;
                std.mem.writeInt(u32, &tmp, @bitCast(q8.f64ToF32Down(q8.roundAccToF64Down(row_acc))), .little);
                try xn.appendSlice(alloc, &tmp);
                std.mem.writeInt(u32, &tmp, @bitCast(q8.f64ToF32Up(q8.roundAccToF64Up(row_acc))), .little);
                try xn.appendSlice(alloc, &tmp);
            }
        }
        for (planes.items) |wd| try r.int(u64, wd);
        for (levels_buf) |lb| try r.bytes(lb.items);
        try r.bytes(xn.items);
    }
    var h: [32]u8 = undefined;
    Sha256.hash(r.buf.items, &h, .{});
    try r.u8_(1);
    try r.bytes(&h);
    return r.buf.toOwnedSlice(alloc);
}

// ---- checks shared by the fixture tests ------------------------------------------------------

/// b, c, f (0 NaN/Inf), g on one fixture; returns the rows checked.
fn checkProperties(fx: *const Fixture, blob_bytes: []const u8) !usize {
    const blob = try bits.decode(blob_bytes, bits.bindingOf(&fx.qb, &fx.rt));
    const s = &blob.shape;
    const d: usize = s.dims;
    const rt = &fx.rt;
    const bc: usize = rt.block_count;
    const c64 = try alloc.alloc(f64, d);
    defer alloc.free(c64);
    const c32 = try alloc.alloc(f32, d);
    defer alloc.free(c32);
    const x64 = try alloc.alloc(f64, d);
    defer alloc.free(x64);
    const y = try alloc.alloc(f64, d);
    defer alloc.free(y);
    const u = try alloc.alloc(f32, d);
    defer alloc.free(u);
    const codes = try alloc.alloc(u8, d);
    defer alloc.free(codes);
    const v = try alloc.alloc(i8, d);
    defer alloc.free(v);
    const v_hi = try alloc.alloc(i8, d);
    defer alloc.free(v_hi);
    var rows: usize = 0;
    for (0..s.part_count) |p| {
        const pt = blob.part(p);
        const e = fx.qb.partExponent(p);
        for (0..d) |i| {
            c64[i] = @as(f64, @floatFromInt(pt.centre(i))) * std.math.ldexp(@as(f64, 1.0), e);
            c32[i] = @floatCast(c64[i]);
        }
        for (0..pt.row_count) |k| {
            rows += 1;
            var o: []const f32 = fx.rows[pt.first_row + k];
            if (s.metric == .cosine) {
                try q8.normalizeRow(o, u);
                o = u;
            }
            for (0..d) |i| x64[i] = @as(f64, o[i]) - c64[i];
            try rot.apply(rt, x64, y);
            for (0..bc) |b| {
                const st = rt.blockStart(b);
                refCodes(y[st .. st + rt.blockSize(b)], rt.blockSize(b), s.planes, codes[st .. st + rt.blockSize(b)]);
            }
            // c: the code of every level equals the truncation of the stored code, and of every
            // higher level that contains it.
            for (0..s.level_count) |li| {
                const lv = s.levels[li];
                try pt.levelCode(k, li, v);
                for (0..d) |i| {
                    const want: i32 = if (i < lv.prefix) refV(codes[i], s.planes, lv.planes) else 0;
                    if (v[i] != want) return error.PrefixMismatch;
                    if (i < lv.prefix and pt.code(k, i) != codes[i]) return error.PrefixMismatch;
                }
                for (li + 1..s.level_count) |lj| {
                    const hv = s.levels[lj];
                    if (hv.planes < lv.planes) continue;
                    try pt.levelCode(k, lj, v_hi);
                    for (0..d) |i| {
                        var t: i32 = 0;
                        if (i < lv.prefix) {
                            const a: i32 = @intCast(@abs(@as(i32, v_hi[i])));
                            const m = @divExact(a - 1, 2) >> @intCast(hv.planes - lv.planes);
                            t = if (v_hi[i] < 0) -(2 * m + 1) else 2 * m + 1;
                        }
                        if (v[i] != t) return error.PrefixMismatch;
                    }
                }
                // b: kappa slack; h bounds the f64 estimate; f: no NaN/Inf, signs
                var at: usize = 0;
                for (0..s.level_blocks[li]) |b| {
                    const nb = rt.blockSize(b);
                    const end = @min(at + nb, lv.prefix);
                    var acc: vea.Acc = .{};
                    for (at..at + nb) |i| try acc.addSquaredDifference(o[rt.perm(i)], c32[rt.perm(i)]);
                    var s_hat: f64 = 0;
                    var v2: f64 = 0;
                    for (at..end) |i| {
                        s_hat = s_hat + @as(f64, @floatFromInt(v[i])) * y[i];
                        v2 += @floatFromInt(@as(i32, v[i]) * v[i]);
                    }
                    const kap = pt.kappa(li, k, b);
                    const hh = pt.h(li, k, b);
                    if (!std.math.isFinite(kap) or !std.math.isFinite(hh) or kap < 0 or hh < 0) return error.BadStat;
                    if (kap > 0) {
                        const a = acc.label();
                        const err = @abs(@as(f64, kap) * s_hat - a);
                        if (err > (bits.kappa_rel_slack + 0x1p-30) * a) return error.KappaSlack;
                        const kk: f64 = kap;
                        const h_est = kk * @sqrt(@max(0.0, v2 - s_hat * s_hat / a));
                        if (nb == 1) {
                            if (hh != 0) return error.BadStat;
                        } else if (h_est > @as(f64, hh) * (1.0 + 0x1p-20) + 0x1p-120) return error.HBound;
                    } else if (hh != 0) return error.BadStat;
                    at += nb;
                }
                const t = pt.tail(li, k);
                if (!std.math.isFinite(t) or t < 0) return error.BadStat;
            }
            if (s.metric == .squared_l2) {
                // g: exact squaredL2(o, c) inside [x_norm2_lo, x_norm2_hi]
                const ex = try vea.squaredL2(o, c32);
                const xn = pt.xNorm2(k);
                if (!std.math.isFinite(xn[0]) or !std.math.isFinite(xn[1])) return error.BadStat;
                var lo: vea.Acc = .{};
                try lo.addProduct(xn[0], 1.0);
                var hi: vea.Acc = .{};
                try hi.addProduct(xn[1], 1.0);
                if (vea.Acc.order(lo, ex) == .gt or vea.Acc.order(ex, hi) == .gt) return error.NormBound;
            }
        }
        for (0..d) |i| if (!std.math.isFinite(pt.rotatedCentre(i))) return error.BadStat;
    }
    return rows;
}

fn expectThreadsEqual(fx: *const Fixture, base: []const u8) !void {
    for ([_]usize{ 1, 8, 36 }) |t| {
        const b = try buildBits(fx, t);
        defer alloc.free(b);
        try std.testing.expectEqualSlices(u8, base, b);
    }
}

// ---- a: frozen fixtures --------------------------------------------------------------------

const mixed_levels = [_]L{ .{ .prefix = 16, .planes = 1 }, .{ .prefix = 32, .planes = 2 }, .{ .prefix = 64, .planes = 1 }, .{ .prefix = 64, .planes = 4 } };
const nested_levels = [_]L{ .{ .prefix = 32, .planes = 1 }, .{ .prefix = 32, .planes = 3 }, .{ .prefix = 48, .planes = 2 } };

fn mixedSpec(metric: q8.Metric) Spec {
    return .{ .seed = 0xC713_0001, .metric = metric, .dims = 64, .parts = &.{ 700, 800, 500 }, .planes = 4, .levels = &mixed_levels };
}

fn nestedSpec(metric: q8.Metric) Spec {
    return .{ .seed = 0xC713_0002, .metric = metric, .dims = 48, .parts = &.{ 180, 120 }, .layout = .nested, .declared = &.{ 32, 16 }, .planes = 3, .levels = &nested_levels };
}

const frozen = [_]struct { metric: q8.Metric, nested: bool, digest: []const u8 }{
    .{ .metric = .dot, .nested = false, .digest = "e57a83ca6653984df1345eda02f2286d17a7d741578baa4d095f33eeea1c65d8" },
    .{ .metric = .cosine, .nested = false, .digest = "5b15c3cdb30571d064b779e07fd03c19e7f5004f5c6b0a3c6eb52a64392d5512" },
    .{ .metric = .squared_l2, .nested = false, .digest = "8c7f09c2f509ebc02c1868749aa2d837fb1a86998c09edd365964b1b42551e90" },
    .{ .metric = .dot, .nested = true, .digest = "00f88d2e869885f0053e15ed724eed28c7aa00a78952b99a1dbec3252191b1d3" },
    .{ .metric = .cosine, .nested = true, .digest = "b0d5c6d787be200a9a2f94fa2232c75436bbe26eac133947ede028587f4457b2" },
    .{ .metric = .squared_l2, .nested = true, .digest = "572032b4bf767e0687b1ea59f93b0fbf144a8bcc2b3bfb016375786767a0b3b3" },
};

test "a, c, d: frozen digests per metric and layout; reference, thread and property checks" {
    var mismatch = false;
    for (frozen) |f| {
        const fx = try fixture(if (f.nested) nestedSpec(f.metric) else mixedSpec(f.metric));
        defer fx.destroy();
        const b = try buildBits(fx, 1);
        defer alloc.free(b);
        const got = digestHex(b);
        if (!std.mem.eql(u8, &got, f.digest)) {
            std.debug.print("FROZEN {s} nested={} digest={s} len={d}\n", .{ @tagName(f.metric), f.nested, got, b.len });
            mismatch = true;
        }
        const ref = try refBuild(fx);
        defer alloc.free(ref);
        try std.testing.expectEqualSlices(u8, ref, b);
        try expectThreadsEqual(fx, b);
        _ = try checkProperties(fx, b);
    }
    try std.testing.expect(!mismatch);
}

const small_levels = [_]L{ .{ .prefix = 4, .planes = 1 }, .{ .prefix = 8, .planes = 2 } };
const small_hex =
    \\1a727572616c2e63616e6f70792e766563746f722d626974732f31010145b1acc8269e1f5f098005b8b63ec7662421ad981f8df894efdcbae586afa32d01be97
    \\757fa2ab1a9cdd9b9c4db5d6102d61860256985b2c0decff555307414e260198466ab29c8ec2a96377b3daea99a3bc08100a2fb711301940e7f926b92d5a3a02
    \\08000000280000000200000001010008000000020204000000010800000002190000000f000000c9ffffffd0ffffff3d0000002f000000d7ffffff1c000000d1
    \\fffffff2ffffff6090080bd6aec8bf00d469a5852ee9bf75ec6d4fc3c4c0bf08afc532cba6d2bf35f405171e73f53f5c50f5a9f6d7e93fd8284224b88adc3ffb
    \\69cbf9b550e7bf2a00000000000000b000000000000000fb00000000000000ab00000000000000e200000000000000e0000000000000002c00000000000000d5
    \\000000000000002500000000000000e400000000000000170000000000000067000000000000003d000000000000004c000000000000002c0000000000000094
    \\0000000000000088000000000000006b000000000000006f00000000000000ca000000000000004d00000000000000ba000000000000004e0000000000000015
    \\00000000000000d90000000000000002000000000000001000000000000000020000000000000002000000000000001000000000000000020000000000000024
    \\00000000000000220000000000000001000000000000008000000000000000800000000000000008000000000000004000000000000000400000000000000000
    \\000000000000009000000000000000400000000000000010000000000000004000000000000000000000000000000004000000000000001000000000000000a0
    \\0000000000000030000000000000000100000000000000cd34903e1774bb3e000000000000000075cba83eedda033f0000000004000000b8d9903e2a31e03e00
    \\000000feffffff73038e3ef0ecac3e00000000feffffffd9d3f33e19dd613f00000000020000003d849f3ef2ddaf3e0000000004000000244cdb3e78a7383f00
    \\000000000000003fd59e3ef198e43e0000000000000000b0b4403e792c993e000000000000000063ef8a3e1b0fe43e0000000002000000ce4fca3ec355333f00
    \\000000feffffff59c0523e3b078d3e00000000feffffffdcdc743e03dbca3e00000000feffffff24f6ad3eb8c40e3f0000000000000000f35e8c3ee1f2c23e00
    \\000000000000000094f83e3df05c3f00000000020000006e080f3f441e863f000000000200000092125e3ea7d4a33e00000000feffffffc75ae23e8b2c4b3f00
    \\000000fcfffffff28e793ec4283c3e0000000000000000b2ee8b3e7028e73e00000000feffffff92016b3eb345a53e00000000000000004c05e93e6005593f00
    \\000000feffffff36a61a3f5069903f0000000000000000ee56db3e6e00393f0000000000000000e29eec3de648323e00000000000000000f02de3d3c7c0b3e00
    \\00000000000000946ccc3d1746343e00000000f8ffffffe7c4f43d4c3f3f3e00000000fcffffff21a5c53d34ca113e0000000002000000df50133e3ea07c3e00
    \\00000004000000e456d13dea8f453e00000000feffffffe9f1c13d0d43303e000000000200000061c07d3ddef0c43d00000000000000008ba6a93d5258ef3d00
    \\000000feffffffd806c13d6fe7ba3d0000000002000000e0e1a43d2743ce3d0000000000000000d6379a3d40140d3e0000000000000000c74dd73d2d5e253e00
    \\000000000000006173223e8acf5a3e0000000002000000f861c43dc9241a3e00000000feffffffa248d13d6aa9023e0000000006000000cfce9f3def5edd3d00
    \\000000000000004921d73d67ac203e00000000faffffffec753b3e3dd3813e000000000000000055cba93d1c12fb3d00000000feffffff6ad7b23d283aff3d00
    \\000000fcffffffbe868f3d7832b73d000000000400000013c9ba3d1d5ae73d00000000020000003933003efb074a3e00000000fcfffffff6aa3b3ef7aa3b3e89
    \\872d3e8a872d3e9180033e9280033e0f50463e1050463ee3d5033ee4d5033e77628a3e78628a3ec9a85a3ecaa85a3ee70e3e3ee80e3e3e63a5553d64a5553ddf
    \\e1c43de0e1c43dff03093e0004093e589ebf3d599ebf3dccee923dcdee923d1a5f1a3e1b5f1a3eef6a1f3ef06a1f3e2cc54a3e2dc54a3e8d6b1a3e8e6b1a3e76
    \\97af3d7797af3df0921b3ef1921b3e69b4503e6ab4503e9f74c23da074c23ded11da3dee11da3d4504e13d4604e13df75b3f3ef85b3f3ee8f0583ee9f0583e07
    \\000000280000003a0000002200000019000000c4ffffff18000000daffffffdd2120b08e1cd5bfe77d824deb1ee5bf53cc23cf6ca3b0bf10719c5cab1ff43fa0
    \\073af28a5fd1bf77ee71e3ac0ae53fb7853aaf1d06dfbfac2ef67e5388d93ffb00000000000000c4000000000000000d00000000000000280000000000000076
    \\0000000000000024000000000000002b00000000000000e6000000000000004400000000000000f5000000000000008c00000000000000db00000000000000b9
    \\000000000000001b000000000000003c00000000000000200000000000000008000000000000000100000000000000040000000000000042000000000000000c
    \\00000000000000440000000000000001000000000000005000000000000000020000000000000020000000000000002000000000000000440000000000000050
    \\000000000000005000000000000000cb02e43eaf52453f00000000feffffff9fa5a43ea71bd53e0000000002000000e22c493e4f64793e00000000feffffff6b
    \\e74a3e12f6813e0000000002000000eae5b73e7f190c3f00000000000000007b1eb13e68ddee3e0000000002000000f096563e3397a43e00000000feffffff2f
    \\78683e6917903e00000000000000000b3a2f3ff3d6aa3f0000000002000000dfffa23e2c5ff33e0000000000000000313c5d3e4466bc3e0000000000000000d1
    \\f3d13ef89c393f00000000feffffffe4b2853e7809b13e00000000000000003fe8f93eea77653f00000000feffffffecb40c3f3aa9823f000000000000000073
    \\6dee3db731083e00000000f8ffffffc299033ebb2e1e3e0000000004000000ddd1a23d10649f3d0000000000000000d025aa3d3cad083e0000000006000000c6
    \\cbc63deeb0c83d00000000faffffff6ecadc3dd308093e0000000004000000e9bc653d4cfd663d0000000004000000cb20c63dc3981a3e0000000000000000d4
    \\4e853d6d85c23d0000000004000000f009ef3d20f0483e00000000feffffffa91e733dd2aa913d000000000400000032add93de4613c3e00000000feffffff04
    \\6aae3ddcee133e0000000002000000490ca73da289ce3d00000000000000006accb83d01742e3e00000000000000007af24b3e7bf24b3e742b763e752b763ee1
    \\b4c23de2b4c23d38b0bd3d39b0bd3d75ba5d3e76ba5d3e1ca6853e1da6853e411d943d421d943db4ff013eb5ff013e32c7bd3d33c7bd3d89c5373e8ac5373e7b
    \\2a523d7c2a523d186f163e196f163e61df1c3e62df1c3e6e17193e6f17193e40612a3e41612a3e01bc90873c3e5999463e1318228a8d176ba936a642fbc9ca01
    \\333eb5875bbf7731
;

/// Bytes of a hex text (line breaks ignored).
fn unhex(text: []const u8) ![]u8 {
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(alloc);
    var hi: ?u8 = null;
    for (text) |c| {
        if (c == '\n') continue;
        const v = std.fmt.charToDigit(c, 16) catch return error.BadHex;
        if (hi) |h| {
            try out.append(alloc, h * 16 + v);
            hi = null;
        } else hi = v;
    }
    return out.toOwnedSlice(alloc);
}

test "a: full frozen bytes of a 40-row blob (squared_l2, mixed, 8 dims, P = 2, two parts)" {
    const fx = try fixture(.{ .seed = 0xC713_0040, .metric = .squared_l2, .dims = 8, .parts = &.{ 25, 15 }, .planes = 2, .levels = &small_levels });
    defer fx.destroy();
    const b = try buildBits(fx, 1);
    defer alloc.free(b);
    const ref = try refBuild(fx);
    defer alloc.free(ref);
    try std.testing.expectEqualSlices(u8, ref, b);
    const want: []u8 = unhex(small_hex) catch try alloc.alloc(u8, 0);
    defer alloc.free(want);
    const ok = std.mem.eql(u8, want, b);
    if (!ok) {
        std.debug.print("FROZEN40 len={d}\n", .{b.len});
        var i: usize = 0;
        while (i < b.len) : (i += 64) {
            std.debug.print("    \\\\", .{});
            for (b[i..@min(b.len, i + 64)]) |c| std.debug.print("{x:0>2}", .{c});
            std.debug.print("\n", .{});
        }
    }
    try std.testing.expect(ok);
    try expectThreadsEqual(fx, b);
    _ = try checkProperties(fx, b);
    const blob = try bits.decode(b, bits.bindingOf(&fx.qb, &fx.rt));
    const re = try alloc.alloc(u8, b.len);
    defer alloc.free(re);
    try std.testing.expectEqualSlices(u8, b, try blob.reencode(re));
}

// ---- b, g: kappa slack and the squared_l2 norm pair over >= 10^5 rows ------------------------

test "b, g: kappa_b <v_b, y_b> within kappa_rel_slack and x_norm2_lo <= ||x||^2 <= x_norm2_hi, >= 10^5 rows each" {
    const lv16 = [_]L{ .{ .prefix = 4, .planes = 1 }, .{ .prefix = 8, .planes = 2 }, .{ .prefix = 16, .planes = 1 }, .{ .prefix = 16, .planes = 4 } };
    const lvn = [_]L{ .{ .prefix = 6, .planes = 2 }, .{ .prefix = 16, .planes = 3 } };
    var parts: [100]u32 = undefined;
    for (&parts, 0..) |*p, i| p.* = 900 + @as(u32, @intCast(i % 7)) * 50;
    var kappa_rows: usize = 0;
    var l2_rows: usize = 0;
    for ([_]q8.Metric{ .dot, .cosine, .squared_l2 }, 0..) |metric, mi| {
        for ([_]bool{ false, true }) |nested| {
            const spec: Spec = if (nested)
                .{ .seed = 0xB000 + mi, .metric = metric, .dims = 16, .parts = &parts, .layout = .nested, .declared = &.{ 6, 10 }, .planes = 3, .levels = &lvn, .gen = .scaled }
            else
                .{ .seed = 0xA000 + mi, .metric = metric, .dims = 16, .parts = &parts, .planes = 4, .levels = &lv16, .gen = .scaled };
            const fx = try fixture(spec);
            defer fx.destroy();
            const b = try buildBits(fx, 8);
            defer alloc.free(b);
            const rows = try checkProperties(fx, b);
            if (!nested) kappa_rows += rows;
            if (metric == .squared_l2) l2_rows += rows;
        }
    }
    try std.testing.expect(kappa_rows >= 100_000);
    try std.testing.expect(l2_rows >= 100_000 * 2);
}

// ---- d: thread counts over >= 100 parts per metric -------------------------------------------

test "d: byte-equal at 1, 8 and 36 threads over 120 seeded parts per metric" {
    const lv = [_]L{ .{ .prefix = 7, .planes = 1 }, .{ .prefix = 24, .planes = 3 } };
    var parts: [120]u32 = undefined;
    var m: Mix = .{ .s = 0xD13 };
    for (&parts) |*p| p.* = 1 + @as(u32, @intCast(m.below(40)));
    for ([_]q8.Metric{ .dot, .cosine, .squared_l2 }) |metric| {
        const fx = try fixture(.{ .seed = @as(u64, 0xD000) + @intFromEnum(metric), .metric = metric, .dims = 24, .parts = &parts, .planes = 3, .levels = &lv });
        defer fx.destroy();
        const b = try buildBits(fx, 1);
        defer alloc.free(b);
        try expectThreadsEqual(fx, b);
        const blob = try bits.decode(b, bits.bindingOf(&fx.qb, &fx.rt));
        try std.testing.expectEqual(@as(u32, 120), blob.shape.part_count);
    }
}

// ---- e: scalar reference over >= 500 seeded parts; centre rounding ---------------------------

fn randomLevels(m: *Mix, layout: d2.Layout, sizes: []const u32, dims: u32, P: u8, out: []L) usize {
    var cand: [64]L = undefined;
    var nc: usize = 0;
    const want = 1 + m.below(4);
    var tries: usize = 0;
    while (nc < want and tries < 64) : (tries += 1) {
        var prefix: u32 = undefined;
        if (layout == .nested) {
            const k = 1 + m.below(sizes.len);
            prefix = 0;
            for (sizes[0..k]) |s| prefix += s;
        } else prefix = 1 + @as(u32, @intCast(m.below(dims)));
        const l: L = .{ .prefix = prefix, .planes = 1 + @as(u8, @intCast(m.below(P))) };
        var dup = false;
        for (cand[0..nc]) |c| dup = dup or (c.prefix == l.prefix and c.planes == l.planes);
        if (!dup) {
            cand[nc] = l;
            nc += 1;
        }
    }
    std.mem.sort(L, cand[0..nc], {}, struct {
        fn lt(_: void, a: L, b: L) bool {
            return a.prefix < b.prefix or (a.prefix == b.prefix and a.planes < b.planes);
        }
    }.lt);
    @memcpy(out[0..nc], cand[0..nc]);
    return nc;
}

test "e: >= 500 seeded parts (n 1..300, dims 1..128, P 1..4) equal the scalar reference byte for byte" {
    var m: Mix = .{ .s = 0xE500 };
    var parts_done: usize = 0;
    var blobs: usize = 0;
    while (parts_done < 500) : (blobs += 1) {
        const dims: u32 = 1 + @as(u32, @intCast(m.below(128)));
        const P: u8 = 1 + @as(u8, @intCast(m.below(4)));
        const metric: q8.Metric = @enumFromInt(m.below(3));
        var sizes: [4]u32 = undefined;
        var nsizes: usize = 0;
        const layout: d2.Layout = if (m.below(2) == 0) .mixed else .nested;
        if (layout == .nested) {
            var left = dims;
            while (left > 0 and nsizes < 4) {
                const s: u32 = if (nsizes == 3) left else 1 + @as(u32, @intCast(m.below(left)));
                sizes[nsizes] = s;
                nsizes += 1;
                left -= s;
            }
        }
        var lv: [8]L = undefined;
        const nl = randomLevels(&m, layout, sizes[0..nsizes], dims, P, &lv);
        var parts: [16]u32 = undefined;
        const np = 1 + m.below(12);
        // keep the Debug run short: rows x dims^2 per blob below ~2^22
        const budget: u64 = @max(1, (@as(u64, 1) << 22) / (@as(u64, dims) * dims * np));
        for (parts[0..np]) |*p| p.* = 1 + @as(u32, @intCast(m.below(@min(300, budget))));
        if (blobs % 5 == 0) parts[0] = 300 - @as(u32, @intCast(m.below(20)));
        const gens = [_]Gen{ .clustered, .uniform, .scaled };
        const fx = try fixture(.{ .seed = m.next() | 1, .metric = metric, .dims = dims, .parts = parts[0..np], .layout = layout, .declared = sizes[0..nsizes], .planes = P, .levels = lv[0..nl], .gen = gens[m.below(3)] });
        defer fx.destroy();
        const b = try buildBits(fx, 1 + m.below(8));
        defer alloc.free(b);
        const ref = try refBuild(fx);
        defer alloc.free(ref);
        try std.testing.expectEqualSlices(u8, ref, b);
        parts_done += np;
    }
    try std.testing.expect(parts_done >= 500);
}

test "e: centre = part mean of the q8 codes rounded half to even (2r = n with q odd and even)" {
    // dims 2: coordinate 0 pins e = -7 (127 * 2^-7); coordinate 1 carries codes t exactly.
    const cases = [_]struct { t: [2]i8, want: i32 }{
        .{ .t = .{ 1, 2 }, .want = 2 }, // S = 3, n = 2: q = 1 odd, 2r = n -> 2
        .{ .t = .{ 2, 3 }, .want = 2 }, // S = 5: q = 2 even -> 2
        .{ .t = .{ -1, -2 }, .want = -2 }, // S = -3: q = -2 even -> -2
        .{ .t = .{ -2, -3 }, .want = -2 }, // S = -5: q = -3 odd -> -2
        .{ .t = .{ 4, 7 }, .want = 6 }, // S = 11: q = 5 odd -> 6
        .{ .t = .{ 0, 1 }, .want = 0 }, // S = 1: q = 0 even -> 0
    };
    for (cases) |c| {
        const flat = try alloc.alloc(f32, 4);
        for (0..2) |r| {
            flat[2 * r] = 127.0 * 0x1p-7;
            flat[2 * r + 1] = @as(f32, @floatFromInt(c.t[r])) * 0x1p-7;
        }
        const fx = try fixtureFrom(.{ .seed = 0xCE, .metric = .dot, .dims = 2, .parts = &.{2}, .planes = 1, .levels = &.{.{ .prefix = 2, .planes = 1 }} }, flat, null);
        defer fx.destroy();
        try std.testing.expectEqual(@as(i16, -7), fx.qb.partExponent(0));
        const b = try buildBits(fx, 1);
        defer alloc.free(b);
        const blob = try bits.decode(b, .{});
        try std.testing.expectEqual(@as(i32, 127), blob.part(0).centre(0));
        try std.testing.expectEqual(c.want, blob.part(0).centre(1));
        try std.testing.expectEqual(@as(i64, c.want), refHalfEven(@as(i64, c.t[0]) + c.t[1], 2));
    }
    // three rows: 2r = n never happens for odd n; S = 4, n = 3 -> 1; S = 5 -> 2
    try std.testing.expectEqual(@as(i64, 1), refHalfEven(4, 3));
    try std.testing.expectEqual(@as(i64, 2), refHalfEven(5, 3));
    var m: Mix = .{ .s = 0xCE17 };
    for (0..100_000) |_| {
        const n: u32 = 1 + @as(u32, @intCast(m.below(1000)));
        const s: i64 = @as(i64, @intCast(m.below(254 * @as(u64, n) + 1))) - 127 * @as(i64, n);
        try std.testing.expectEqual(refHalfEven(s, n), rural.canopy_vector_graph_build.divRoundHalfEven(s, n));
    }
}

// ---- f: CANOPY-B F2 edge cases ----------------------------------------------------------------

/// A C-ROT blob with the given blocks (row-major matrices), identity permutation.
fn craftRotation(layout: d2.Layout, sizes: []const u32, mats: []const []const f64) ![]u8 {
    var r: Ref = .{};
    errdefer r.buf.deinit(alloc);
    var dims: u32 = 0;
    for (sizes) |s| dims += s;
    try r.u8_(rot.domain.len);
    try r.bytes(rot.domain);
    try r.u8_(1);
    try r.int(u64, 1);
    try r.u8_(@intFromEnum(layout));
    try r.int(u32, dims);
    try r.int(u16, @intCast(sizes.len));
    for (sizes) |s| try r.int(u32, s);
    for (0..dims) |i| try r.int(u32, @intCast(i));
    for (sizes, mats) |s, q| {
        const n: usize = s;
        for (q) |v| try r.int(u64, @bitCast(v));
        const cols = try alloc.alloc(f64, n * n);
        defer alloc.free(cols);
        for (0..n) |i| for (0..n) |j| {
            cols[j * n + i] = q[i * n + j];
        };
        const c = try alloc.alloc(f64, n);
        defer alloc.free(c);
        try r.int(u64, @bitCast(try rot.orthDefectUp(n, cols, c)));
    }
    var h: [32]u8 = undefined;
    Sha256.hash(r.buf.items, &h, .{});
    try r.u8_(1);
    try r.bytes(&h);
    return r.buf.toOwnedSlice(alloc);
}

fn scanFinite(b: []const u8, blob: *const bits.Blob) !void {
    const s = &blob.shape;
    for (0..s.part_count) |p| {
        const pt = blob.part(p);
        for (0..pt.row_count) |k| {
            for (0..s.level_count) |li| {
                for (0..s.level_blocks[li]) |bl| {
                    try std.testing.expect(std.math.isFinite(pt.kappa(li, k, bl)) and std.math.isFinite(pt.h(li, k, bl)));
                }
                try std.testing.expect(std.math.isFinite(pt.tail(li, k)));
            }
        }
    }
    _ = b;
}

test "f: n_b = 1 blocks carry kappa_b with h_b = 0 (no Lemma-B term)" {
    const lv = [_]L{ .{ .prefix = 1, .planes = 1 }, .{ .prefix = 4, .planes = 2 }, .{ .prefix = 8, .planes = 2 } };
    for ([_]q8.Metric{ .dot, .cosine, .squared_l2 }) |metric| {
        const fx = try fixture(.{ .seed = @as(u64, 0xF1) + @intFromEnum(metric), .metric = metric, .dims = 8, .parts = &.{ 50, 70 }, .layout = .nested, .declared = &.{ 1, 3, 1, 3 }, .planes = 2, .levels = &lv });
        defer fx.destroy();
        const b = try buildBits(fx, 4);
        defer alloc.free(b);
        _ = try checkProperties(fx, b);
        const blob = try bits.decode(b, .{});
        try scanFinite(b, &blob);
        var covered: usize = 0;
        const v = try alloc.alloc(i8, 8);
        defer alloc.free(v);
        for (0..2) |p| {
            const pt = blob.part(p);
            for (0..pt.row_count) |k| {
                for (0..3) |li| {
                    try std.testing.expectEqual(@as(f32, 0), pt.h(li, k, 0));
                    if (li == 2) try std.testing.expectEqual(@as(f32, 0), pt.h(li, k, 2));
                    if (pt.kappa(li, k, 0) > 0) covered += 1;
                }
                // kappa_0 * v_0 reproduces y_0 = +-x_0 (Q = +-1): |kappa v| = |x_0| within the slack
                try pt.levelCode(k, 2, v);
                const kap: f64 = pt.kappa(2, k, 0);
                if (kap > 0) {
                    const y0 = kap * @as(f64, @floatFromInt(v[0]));
                    try std.testing.expect(y0 != 0);
                }
            }
        }
        try std.testing.expect(covered > 0);
    }
}

test "f: x_b = 0 gives kappa_b = h_b = 0 and contributes 0 (not in T)" {
    const lv = [_]L{ .{ .prefix = 2, .planes = 1 }, .{ .prefix = 4, .planes = 2 } };
    for ([_]q8.Metric{ .dot, .squared_l2 }) |metric| {
        var m: Mix = .{ .s = 0xF2 };
        const n = 60;
        const flat = try alloc.alloc(f32, 4 * n);
        for (0..n) |r| {
            flat[4 * r] = 0.5;
            flat[4 * r + 1] = -0.25;
            flat[4 * r + 2] = m.unit();
            flat[4 * r + 3] = m.unit();
        }
        const fx = try fixtureFrom(.{ .seed = 0xF2, .metric = metric, .dims = 4, .parts = &.{n}, .layout = .nested, .declared = &.{ 2, 2 }, .planes = 2, .levels = &lv }, flat, null);
        defer fx.destroy();
        const b = try buildBits(fx, 2);
        defer alloc.free(b);
        _ = try checkProperties(fx, b);
        const blob = try bits.decode(b, .{});
        try scanFinite(b, &blob);
        const pt = blob.part(0);
        const e = fx.qb.partExponent(0);
        for (0..n) |k| {
            // block 0 is exactly the centre
            for (0..2) |li| {
                try std.testing.expectEqual(@as(f32, 0), pt.kappa(li, k, 0));
                try std.testing.expectEqual(@as(f32, 0), pt.h(li, k, 0));
            }
            // level 0: T = RU ||x_b1|| (block 1 is outside the prefix)
            var acc: vea.Acc = .{};
            for (2..4) |i| {
                const c: f32 = @floatCast(@as(f64, @floatFromInt(pt.centre(i))) * std.math.ldexp(@as(f64, 1.0), e));
                try acc.addSquaredDifference(flat[4 * k + i], c);
            }
            const t = pt.tail(0, k);
            var t2: vea.Acc = .{};
            try t2.addProduct(t, t);
            try std.testing.expect(vea.Acc.order(acc, t2) != .gt);
            try std.testing.expect(@as(f64, t) <= @sqrt(acc.label()) * (1.0 + 0x1p-20) + 0x1p-140);
            // level 1: block 1 covered, block 0 contributes 0: T = 0
            if (!acc.isZero()) try std.testing.expect(pt.kappa(1, k, 1) > 0);
            try std.testing.expectEqual(@as(f32, 0), pt.tail(1, k));
        }
    }
}

test "f: <v_b, y_b> <= 0 marks the block uncovered (kappa_b = h_b = 0, ||x_b|| rounded up into T)" {
    // Q = [[0, 1], [1, 0]] (orthogonal, mixed, dims 2): y_0 = 0 * x_0 + 1 * x_1 = x_1 = 0 when
    // coordinate 1 equals the centre, so the prefix-1 code meets y in <v, y> = 0 with x != 0.
    const q = [_]f64{ 0, 1, 1, 0 };
    const lv = [_]L{ .{ .prefix = 1, .planes = 1 }, .{ .prefix = 2, .planes = 2 } };
    for ([_]q8.Metric{ .dot, .squared_l2 }) |metric| {
        var m: Mix = .{ .s = 0xF3 };
        const n = 40;
        const flat = try alloc.alloc(f32, 2 * n);
        for (0..n) |r| {
            flat[2 * r] = m.unit();
            flat[2 * r + 1] = 0.25;
        }
        flat[0] = 0.75; // x_0 != 0 in every row below (centre of coordinate 0 is the code mean)
        const rb = try craftRotation(.mixed, &.{2}, &.{&q});
        const fx = try fixtureFrom(.{ .seed = 0xF3, .metric = metric, .dims = 2, .parts = &.{n}, .planes = 2, .levels = &lv }, flat, rb);
        defer fx.destroy();
        const b = try buildBits(fx, 3);
        defer alloc.free(b);
        _ = try checkProperties(fx, b);
        const ref = try refBuild(fx);
        defer alloc.free(ref);
        try std.testing.expectEqualSlices(u8, ref, b);
        const blob = try bits.decode(b, .{});
        try scanFinite(b, &blob);
        const pt = blob.part(0);
        const e = fx.qb.partExponent(0);
        var uncovered: usize = 0;
        for (0..n) |k| {
            var acc: vea.Acc = .{};
            for (0..2) |i| {
                const c: f32 = @floatCast(@as(f64, @floatFromInt(pt.centre(i))) * std.math.ldexp(@as(f64, 1.0), e));
                try acc.addSquaredDifference(flat[2 * k + i], c);
            }
            if (acc.isZero()) continue;
            try std.testing.expectEqual(@as(f32, 0), pt.kappa(0, k, 0));
            try std.testing.expectEqual(@as(f32, 0), pt.h(0, k, 0));
            const t = pt.tail(0, k);
            var t2: vea.Acc = .{};
            try t2.addProduct(t, t);
            try std.testing.expect(t > 0 and vea.Acc.order(acc, t2) != .gt);
            try std.testing.expect(pt.kappa(1, k, 0) > 0);
            try std.testing.expectEqual(@as(f32, 0), pt.tail(1, k));
            uncovered += 1;
        }
        try std.testing.expect(uncovered >= n - 2);
    }
}

// ---- h: typed refusals and the decoder fuzz --------------------------------------------------

fn redigest(b: []u8) void {
    const body = b.len - bits.digest_bytes;
    b[body] = 1;
    Sha256.hash(b[0..body], b[body + 1 ..][0..32], .{});
}

fn expectDecodeError(want: bits.Error, b: []const u8, expect: bits.Expect) !void {
    try std.testing.expectError(want, bits.decode(b, expect));
}

const refusal_levels = [_]L{ .{ .prefix = 10, .planes = 1 }, .{ .prefix = 70, .planes = 3 } };

test "h: decode refusals are typed (framing, header, length, digests, padding, centre, sidecar, x_norm2)" {
    const fx = try fixture(.{ .seed = 0x4EF, .metric = .squared_l2, .dims = 70, .parts = &.{ 3, 4 }, .planes = 3, .levels = &refusal_levels });
    defer fx.destroy();
    const good = try buildBits(fx, 1);
    defer alloc.free(good);
    const blob = try bits.decode(good, bits.bindingOf(&fx.qb, &fx.rt));
    const m = try alloc.dupe(u8, good);
    defer alloc.free(m);
    const reset = struct {
        fn f(dst: []u8, src: []const u8) void {
            @memcpy(dst, src);
        }
    }.f;

    try expectDecodeError(error.Truncated, good[0 .. good.len - 1], .{});
    try expectDecodeError(error.Truncated, good[0..20], .{});
    const longer = try alloc.alloc(u8, good.len + 1);
    defer alloc.free(longer);
    @memcpy(longer[0..good.len], good);
    longer[good.len] = 0;
    try expectDecodeError(error.TrailingByte, longer, .{});
    reset(m, good);
    m[1] ^= 1;
    try expectDecodeError(error.WrongDomain, m, .{});
    reset(m, good);
    m[27] = 2;
    try expectDecodeError(error.WrongAlg, m, .{});
    reset(m, good);
    m[28 + 33] = 0;
    try expectDecodeError(error.WrongAlg, m, .{});
    reset(m, good);
    m[127] = 3;
    try expectDecodeError(error.UnknownCode, m, .{});
    reset(m, good);
    m[140] = 0;
    try expectDecodeError(error.UnknownCode, m, .{});
    reset(m, good);
    std.mem.writeInt(u32, m[128..132], 0, .little);
    try expectDecodeError(error.InvalidField, m, .{});
    reset(m, good);
    std.mem.writeInt(u32, m[136..140], 8, .little); // part_count > row_count
    try expectDecodeError(error.InvalidField, m, .{});
    reset(m, good);
    std.mem.writeInt(u32, m[143..147], 69, .little); // block sizes do not sum to dims
    try expectDecodeError(error.InvalidField, m, .{});
    reset(m, good);
    m[147] = 5;
    try expectDecodeError(error.PlanesOutOfRange, m, .{});
    reset(m, good);
    m[149 + 5 + 4] = 4; // level planes > P
    try expectDecodeError(error.PlanesOutOfRange, m, .{});
    reset(m, good);
    std.mem.writeInt(u32, m[149..153], 71, .little); // prefix > dims
    try expectDecodeError(error.InvalidLevel, m, .{});
    reset(m, good);
    std.mem.writeInt(u32, m[149..153], 70, .little);
    m[149 + 4] = 3; // equal to the next level: not strictly ascending
    try expectDecodeError(error.InvalidLevel, m, .{});
    reset(m, good);
    std.mem.writeInt(u32, m[159..163], 2, .little); // part rows do not sum to row_count
    try expectDecodeError(error.InvalidField, m, .{});
    reset(m, good);
    std.mem.writeInt(u32, m[159..163], 0, .little);
    try expectDecodeError(error.InvalidField, m, .{});
    reset(m, good);
    m[good.len - 40] ^= 1;
    try expectDecodeError(error.BadDigest, m, .{});
    reset(m, good);
    m[good.len - 33] = 2;
    try expectDecodeError(error.WrongAlg, m, .{});

    var other = bits.bindingOf(&fx.qb, &fx.rt);
    other.truth_digest.?[5] ^= 1;
    try expectDecodeError(error.WrongTruthDigest, good, other);
    other = bits.bindingOf(&fx.qb, &fx.rt);
    other.rotation_digest.?[5] ^= 1;
    try expectDecodeError(error.WrongRotationDigest, good, other);
    other = bits.bindingOf(&fx.qb, &fx.rt);
    other.q8_digest.?[5] ^= 1;
    try expectDecodeError(error.WrongQ8Digest, good, other);

    const p0 = blob.part(0);
    const n0: usize = p0.row_count;
    const words: usize = 2;
    const planes_at = p0.offset + 12 * 70;
    // padding bit 6 of word 1 (dims 70) in plane 2, row 1
    reset(m, good);
    m[planes_at + ((2 * n0 + 1) * words + 1) * 8] |= 0x40;
    redigest(m);
    try expectDecodeError(error.NonZeroPadding, m, .{});
    reset(m, good);
    std.mem.writeInt(i32, m[p0.offset..][0..4], 128, .little);
    redigest(m);
    try expectDecodeError(error.InvalidCentre, m, .{});
    reset(m, good);
    std.mem.writeInt(i32, m[p0.offset + 8 ..][0..4], -128, .little);
    redigest(m);
    try expectDecodeError(error.InvalidCentre, m, .{});
    reset(m, good);
    std.mem.writeInt(u64, m[p0.offset + 4 * 70 + 8 ..][0..8], 0x7ff8_0000_0000_0000, .little);
    redigest(m);
    try expectDecodeError(error.NonFinite, m, .{});
    const side = planes_at + 3 * n0 * words * 8; // level 0 records: (kappa, h, T, sum-v)
    reset(m, good);
    std.mem.writeInt(u32, m[side + 4 ..][0..4], 0x7f80_0000, .little); // h = +Inf
    redigest(m);
    try expectDecodeError(error.NonFinite, m, .{});
    reset(m, good);
    std.mem.writeInt(u32, m[side..][0..4], 0xffc0_0000, .little); // kappa = NaN
    redigest(m);
    try expectDecodeError(error.NonFinite, m, .{});
    reset(m, good);
    std.mem.writeInt(u32, m[side + 4 ..][0..4], 0xbf80_0000, .little); // h = -1
    redigest(m);
    try expectDecodeError(error.InvalidStat, m, .{});
    reset(m, good);
    std.mem.writeInt(u32, m[side + 8 ..][0..4], 0x8000_0000, .little); // T = -0
    redigest(m);
    try expectDecodeError(error.InvalidStat, m, .{});
    reset(m, good);
    std.mem.writeInt(u32, m[side..][0..4], 0, .little); // kappa = 0 with h != 0
    std.mem.writeInt(u32, m[side + 4 ..][0..4], 0x3f80_0000, .little);
    redigest(m);
    try expectDecodeError(error.InvalidStat, m, .{});
    reset(m, good);
    const sv = std.mem.readInt(i32, m[side + 12 ..][0..4], .little);
    std.mem.writeInt(i32, m[side + 12 ..][0..4], sv + 2, .little);
    redigest(m);
    try expectDecodeError(error.SumMismatch, m, .{});
    const xn = p0.offset + p0.bytes.len * 0 + (blob.part(1).offset - p0.offset) - 8 * n0;
    reset(m, good);
    std.mem.writeInt(u32, m[xn..][0..4], @bitCast(@as(f32, 2.0)), .little); // lo
    std.mem.writeInt(u32, m[xn + 4 ..][0..4], @bitCast(@as(f32, 1.0)), .little); // hi
    redigest(m);
    try expectDecodeError(error.InvalidStat, m, .{});
    reset(m, good);
    std.mem.writeInt(u32, m[xn + 4 ..][0..4], 0x7f80_0000, .little); // hi = +Inf
    redigest(m);
    try expectDecodeError(error.NonFinite, m, .{});
    // the unmutated blob still decodes and re-encodes byte-equal
    reset(m, good);
    const back = try alloc.alloc(u8, good.len);
    defer alloc.free(back);
    try std.testing.expectEqualSlices(u8, good, try (try bits.decode(m, .{})).reencode(back));
}

test "h: build refusals are typed and leave no blob" {
    const lv = [_]L{.{ .prefix = 4, .planes = 2 }};
    const fx = try fixture(.{ .seed = 0x4E0, .metric = .cosine, .dims = 8, .parts = &.{ 5, 6 }, .layout = .nested, .declared = &.{ 4, 4 }, .planes = 2, .levels = &lv });
    defer fx.destroy();
    var in = fx.input();
    const out = try alloc.alloc(u8, try bits.encodedLen(&in));
    defer alloc.free(out);
    const work = try alloc.alloc(u64, try bits.workLen(&in, 4));
    defer alloc.free(work);
    _ = try bits.build(&in, out, work, 4);
    try std.testing.expectError(error.Truncated, bits.build(&in, out[0 .. out.len - 1], work, 4));
    try std.testing.expectError(error.WorkTooSmall, bits.build(&in, out, work[0 .. work.len - 1], 4));
    in.truth_digest[3] ^= 1;
    try std.testing.expectError(error.WrongTruthDigest, bits.build(&in, out, work, 1));
    in = fx.input();
    in.planes = 0;
    try std.testing.expectError(error.PlanesOutOfRange, bits.build(&in, out, work, 1));
    in.planes = 5;
    try std.testing.expectError(error.PlanesOutOfRange, bits.build(&in, out, work, 1));
    in.planes = 1;
    try std.testing.expectError(error.PlanesOutOfRange, bits.build(&in, out, work, 1)); // level planes 2 > P
    in = fx.input();
    in.levels = &.{.{ .prefix = 3, .planes = 1 }}; // nested: not a block boundary
    try std.testing.expectError(error.InvalidLevel, bits.build(&in, out, work, 1));
    in.levels = &.{.{ .prefix = 9, .planes = 1 }};
    try std.testing.expectError(error.InvalidLevel, bits.build(&in, out, work, 1));
    in.levels = &.{ .{ .prefix = 8, .planes = 1 }, .{ .prefix = 4, .planes = 1 } };
    try std.testing.expectError(error.InvalidLevel, bits.build(&in, out, work, 1));
    in.levels = &.{};
    try std.testing.expectError(error.InvalidLevel, bits.build(&in, out, work, 1));
    in = fx.input();
    // the C-Q8 blob holds the part count and the row count (not the part rows)
    const three = [_]q8.PartRange{ .{ .first_row = 0, .row_count = 5 }, .{ .first_row = 5, .row_count = 3 }, .{ .first_row = 8, .row_count = 3 } };
    in.rows = .{ .slices = .{ .parts = &three, .vectors = fx.rows } };
    try std.testing.expectError(error.PartMismatch, bits.build(&in, out, work, 1));
    const gap = [_]q8.PartRange{ .{ .first_row = 0, .row_count = 5 }, .{ .first_row = 6, .row_count = 5 } };
    in.rows = .{ .slices = .{ .parts = &gap, .vectors = fx.rows } };
    try std.testing.expectError(error.PartMismatch, bits.build(&in, out, work, 1));
    const empty = [_]q8.PartRange{ .{ .first_row = 0, .row_count = 11 }, .{ .first_row = 11, .row_count = 0 } };
    in.rows = .{ .slices = .{ .parts = &empty, .vectors = fx.rows } };
    try std.testing.expectError(error.PartMismatch, bits.build(&in, out, work, 1));
    in.rows = .{ .slices = .{ .parts = fx.ranges, .vectors = fx.rows[0..10] } };
    try std.testing.expectError(error.PartMismatch, bits.build(&in, out, work, 1));
    // a rotation of other dims
    const rs: rot.Spec = .{ .seed = 3, .dims = 9, .layout = .mixed };
    const rb = try alloc.alloc(u8, try rot.encodedLen(rs));
    defer alloc.free(rb);
    const scratch = try alloc.alloc(f64, try rot.scratchLen(rs, 1));
    defer alloc.free(scratch);
    const r9 = try rot.decode(try rot.build(rs, rb, scratch));
    in = fx.input();
    in.rotation = &r9;
    try std.testing.expectError(error.DimensionMismatch, bits.build(&in, out, work, 1));
    // rows that differ from the rows the q8 blob was built from: zero (cosine), NaN
    const saved = fx.flat[8 * 7 ..][0..8].*;
    @memset(fx.flat[8 * 7 ..][0..8], 0);
    in = fx.input();
    try std.testing.expectError(error.ZeroNorm, bits.build(&in, out, work, 3));
    fx.flat[8 * 7] = std.math.nan(f32);
    try std.testing.expectError(error.NonFinite, bits.build(&in, out, work, 3));
    fx.flat[8 * 7 ..][0..8].* = saved;
    _ = try bits.build(&in, out, work, 3);
    // squared_l2 with ||x||^2 above the f32 range: x_norm2_hi would be +Inf
    const big = try alloc.alloc(f32, 2 * 4);
    for (big, 0..) |*x, i| x.* = if ((i % 2 == 0) == (i < 4)) 0x1p70 else -0x1p70; // centre 0, ||x||^2 = 2^142
    const fb = try fixtureFrom(.{ .seed = 0x4E1, .metric = .squared_l2, .dims = 4, .parts = &.{2}, .planes = 1, .levels = &.{.{ .prefix = 4, .planes = 1 }} }, big, null);
    defer fb.destroy();
    const inb = fb.input();
    const ob = try alloc.alloc(u8, try bits.encodedLen(&inb));
    defer alloc.free(ob);
    const wb = try alloc.alloc(u64, try bits.workLen(&inb, 1));
    defer alloc.free(wb);
    try std.testing.expectError(error.OutOfRange, bits.build(&inb, ob, wb, 1));
}

test "h: seeded decoder fuzz, >= 10^5 mutations: a typed refusal or a blob that re-encodes byte-equal" {
    var bases: [3][]u8 = undefined;
    var fxs: [3]*Fixture = undefined;
    const lv = [_]L{ .{ .prefix = 5, .planes = 1 }, .{ .prefix = 20, .planes = 2 } };
    for ([_]q8.Metric{ .dot, .cosine, .squared_l2 }, 0..) |metric, i| {
        fxs[i] = try fixture(.{ .seed = 0xF22 + i, .metric = metric, .dims = 20, .parts = &.{ 2, 3 }, .layout = if (i == 1) .nested else .mixed, .declared = if (i == 1) &.{ 5, 15 } else &.{}, .planes = 2, .levels = &lv });
        bases[i] = try buildBits(fxs[i], 1);
    }
    defer for (0..3) |i| {
        alloc.free(bases[i]);
        fxs[i].destroy();
    };
    var m: Mix = .{ .s = 0xF0221 };
    const buf = try alloc.alloc(u8, 4096);
    defer alloc.free(buf);
    const back = try alloc.alloc(u8, 4096);
    defer alloc.free(back);
    var accepted: usize = 0;
    var refused: usize = 0;
    var kinds = [_]usize{0} ** 8;
    const total = 100_000;
    for (0..total) |_| {
        const base = bases[m.below(3)];
        var len = base.len;
        @memcpy(buf[0..len], base);
        const kind = m.below(6);
        switch (kind) {
            0 => buf[m.below(len)] ^= @as(u8, 1) << @intCast(m.below(8)),
            1, 2 => {
                const at = m.below(len - bits.digest_bytes);
                if (kind == 1) buf[at] ^= @as(u8, 1) << @intCast(m.below(8)) else buf[at] = @intCast(m.below(256));
                redigest(buf[0..len]);
            },
            3 => len = m.below(len),
            4 => {
                const extra = 1 + m.below(16);
                for (buf[len .. len + extra]) |*c| c.* = @intCast(m.below(256));
                len += extra;
            },
            else => {
                buf[m.below(170)] = @intCast(m.below(256));
                redigest(buf[0..len]);
            },
        }
        if (bits.decode(buf[0..len], .{})) |blob| {
            accepted += 1;
            const re = blob.reencode(back) catch |e| return e;
            try std.testing.expectEqualSlices(u8, buf[0..len], re);
        } else |e| {
            refused += 1;
            kinds[@min(7, @intFromError(e) % 8)] += 1;
        }
    }
    try std.testing.expectEqual(@as(usize, total), accepted + refused);
    try std.testing.expect(accepted > 0 and refused > 0);
}

// ---- i: registry, float path, datum ----------------------------------------------------------

test "i: registry row canopy.vector-bits accepted; source constants; float-path review" {
    const row = vf.find("canopy.vector-bits") orelse return error.MissingFormat;
    try std.testing.expectEqualStrings(bits.domain, row.domain.?);
    try std.testing.expect(row.status == .accepted);
    try std.testing.expectEqualStrings("src/modalities/canopy/vector/bits.zig", row.file);
    try std.testing.expect(std.mem.startsWith(u8, row.source, "src/modalities/canopy/vector/bits.zig"));
    try std.testing.expectEqual(@as(u32, 1), row.version);
    try std.testing.expectEqual(@as(?u8, bits.alg_sha256), row.alg_id);
    try std.testing.expect(vf.byDomain(bits.domain).?.area == .canopy);
    var needle: [128]u8 = undefined;
    const text = try std.fmt.bufPrint(&needle, "pub const domain = \"{s}\";", .{row.domain.?});
    try std.testing.expect(std.mem.indexOf(u8, own_source, text) != null);
    try std.testing.expect(std.mem.indexOf(u8, own_source, "pub const alg_sha256: u8 = 1;") != null);
    // only + - * / sqrt and the CV-04 directed helpers on the float path
    for ([_][]const u8{ "@mulAdd", "@exp", "@log", "@sin", "@cos", "@tan", "std.math.pow", "std.math.sqrt", "std.math.exp", "std.math.log", "@setFloatMode", "@reduce" }) |forbidden| {
        try std.testing.expect(std.mem.indexOf(u8, own_source, forbidden) == null);
    }
    // no allocation, no IO in the library file
    for ([_][]const u8{ "Allocator", "std.fs", "std.Io", "std.posix", "std.heap" }) |forbidden| {
        try std.testing.expect(std.mem.indexOf(u8, own_source, forbidden) == null);
    }
}

fn envSet(name: []const u8) bool {
    const text = std.testing.environ.getAlloc(alloc, name) catch return false;
    defer alloc.free(text);
    return std.mem.eql(u8, text, "1");
}

test "i: datum: q8 + bits build rows/s per core, 100,000 x 1,024 cosine (RURAL_CANOPY_BITS_BENCH=1)" {
    if (!envSet("RURAL_CANOPY_BITS_BENCH")) return;
    const n: u32 = 100_000;
    const dims: u32 = 1024;
    const part_rows: u32 = 1000;
    const big = std.heap.page_allocator;
    var m: Mix = .{ .s = 0x100_000_1024 };
    const centres = try big.alloc(f32, 256 * dims);
    defer big.free(centres);
    for (centres) |*c| c.* = m.unit();
    const flat = try big.alloc(f32, @as(usize, n) * dims);
    defer big.free(flat);
    for (0..n) |i| {
        const c = centres[m.below(256) * dims ..][0..dims];
        for (flat[i * dims ..][0..dims], c) |*x, cv| x.* = cv + m.unit() * 0.5;
    }
    const rows = try big.alloc([]const f32, n);
    defer big.free(rows);
    for (rows, 0..) |*r, i| r.* = flat[i * dims ..][0..dims];
    const pc = n / part_rows;
    const ranges = try big.alloc(q8.PartRange, pc);
    defer big.free(ranges);
    for (ranges, 0..) |*r, p| r.* = .{ .first_row = @intCast(p * part_rows), .row_count = part_rows };
    var truth: bits.Digest = undefined;
    truth[0] = 1;
    @memset(truth[1..], 0xB1);
    const io = std.testing.io;
    const qbytes = try big.alloc(u8, try q8.encodedLen(.cosine, dims, n, pc));
    defer big.free(qbytes);
    const t0 = std.Io.Clock.Timestamp.now(io, .awake);
    _ = try q8.buildParallel(.{ .truth_digest = truth, .metric = .cosine, .dims = dims, .parts = ranges, .vectors = rows }, qbytes, 1);
    const t1 = std.Io.Clock.Timestamp.now(io, .awake);
    const qb = try q8.decode(qbytes);
    const rs: rot.Spec = .{ .seed = 0x5EED, .dims = dims, .layout = .mixed };
    const rbytes = try big.alloc(u8, try rot.encodedLen(rs));
    defer big.free(rbytes);
    const scratch = try big.alloc(f64, try rot.scratchLen(rs, 1));
    defer big.free(scratch);
    const rt = try rot.decode(try rot.build(rs, rbytes, scratch));
    const levels = [_]L{ .{ .prefix = 256, .planes = 1 }, .{ .prefix = 1024, .planes = 1 }, .{ .prefix = 1024, .planes = 4 } };
    const in: bits.Input = .{ .truth_digest = truth, .rows = .{ .slices = .{ .parts = ranges, .vectors = rows } }, .q8 = &qb, .rotation = &rt, .planes = 4, .levels = &levels };
    const out = try big.alloc(u8, try bits.encodedLen(&in));
    defer big.free(out);
    const threads_list = [_]usize{ 1, 36 };
    const work = try big.alloc(u64, try bits.workLen(&in, 36));
    defer big.free(work);
    var secs: [2]f64 = undefined;
    var dig: [2]u64 = undefined;
    for (threads_list, 0..) |t, i| {
        const a = std.Io.Clock.Timestamp.now(io, .awake);
        _ = try bits.build(&in, out, work, t);
        const z = std.Io.Clock.Timestamp.now(io, .awake);
        secs[i] = @as(f64, @floatFromInt(a.durationTo(z).raw.nanoseconds)) / 1e9;
        dig[i] = hex8(out);
    }
    try std.testing.expectEqual(dig[0], dig[1]);
    const q8_s = @as(f64, @floatFromInt(t0.durationTo(t1).raw.nanoseconds)) / 1e9;
    const per_core = @as(f64, @floatFromInt(n)) / (q8_s + secs[0]);
    std.debug.print("BENCH canopy-bits n={d} dims={d} cosine P=4 levels=3 q8_s_1t={d:.2} bits_s_1t={d:.2} bits_s_36t={d:.2} q8_bits_rows_s_core={d:.0} bytes={d} digest={x:0>16}\n", .{ n, dims, q8_s, secs[0], secs[1], per_core, out.len, dig[0] });
}

test "e: a decoded truth segment as row source gives the same bytes as the raw rows" {
    const ts = rural.canopy_vector_truth_segment;
    const lv = [_]L{ .{ .prefix = 9, .planes = 1 }, .{ .prefix = 30, .planes = 2 } };
    const parts = [_]u32{ 17, 1, 40 };
    for ([_]q8.Metric{ .dot, .cosine, .squared_l2 }) |metric| {
        const spec: Spec = .{ .seed = 0x5E6 + @as(u64, @intFromEnum(metric)), .metric = metric, .dims = 30, .parts = &parts, .planes = 2, .levels = &lv };
        const fx = try fixtureFrom(spec, try genRows(spec), null);
        defer fx.destroy();
        const flat = fx.flat;
        const trows = try alloc.alloc(ts.Row, 58);
        defer alloc.free(trows);
        const ids = try alloc.alloc([8]u8, 58);
        defer alloc.free(ids);
        var at: usize = 0;
        for (parts, 0..) |n, p| {
            for (0..n) |_| {
                _ = try std.fmt.bufPrint(&ids[at], "r{d:0>7}", .{at});
                trows[at] = .{ .partition = @intCast(p), .id = &ids[at], .revision = 1, .vector = flat[at * 30 ..][0..30] };
                at += 1;
            }
        }
        var space_id: ts.SpaceId = undefined;
        space_id[0] = 1;
        @memset(space_id[1..], 0x5E);
        const tin: ts.Input = .{ .space_id = space_id, .dims = 30, .rows = trows };
        const tbuf = try alloc.alloc(u8, try ts.encodedLen(tin));
        defer alloc.free(tbuf);
        const seg = try ts.decode(try ts.encode(tin, tbuf));
        // the q8 blob of the segment names the segment's digest
        const qbytes = try alloc.alloc(u8, fx.qbytes.len);
        defer alloc.free(qbytes);
        const qb = try q8.decode(try q8.buildFromSegment(seg, metric, qbytes));
        var in_seg: bits.Input = .{ .truth_digest = seg.digest, .rows = .{ .segment = &seg }, .q8 = &qb, .rotation = &fx.rt, .planes = 2, .levels = &lv };
        var in_raw = in_seg;
        in_raw.rows = .{ .slices = .{ .parts = fx.ranges, .vectors = fx.rows } };
        var outs: [2][]u8 = undefined;
        for ([_]*bits.Input{ &in_seg, &in_raw }, 0..) |in, i| {
            outs[i] = try alloc.alloc(u8, try bits.encodedLen(in));
            const work = try alloc.alloc(u64, try bits.workLen(in, 5));
            defer alloc.free(work);
            _ = try bits.build(in, outs[i], work, 5);
        }
        defer for (outs) |o| alloc.free(o);
        try std.testing.expectEqualSlices(u8, outs[0], outs[1]);
        var wrong = seg.digest;
        wrong[9] ^= 1;
        in_seg.truth_digest = wrong;
        try std.testing.expectError(error.WrongTruthDigest, bits.encodedLen(&in_seg));
    }
}
