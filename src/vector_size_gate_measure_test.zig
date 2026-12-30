//! V-BUDGET sizeGate measurement (ROOT-20261010T2138 DR-P4, POST-CAMPAIGN-BUILD-PLAN slot Q3).
//! Owner Bot05, reviewer Bot04. Measurement only; leaf set = baseline fdaf3fe + V-LIT r3.
//! Proposed path: src/vector_size_gate_measure_test.zig (src root, so the relative imports below
//! stay inside the module path; it does NOT import "rural", so no file is in two modules).
//! Prints:
//!   SIZEGATE size <name>=<@sizeOf>              every size P4-r3 sizeGate() compares (Lifetime is
//!                                                absent in baseline: P1 leaf) plus Work/Construction
//!   SIZEGATE window n= d= id= model= probe_lo= probe_hi=
//!        model = engine-only first-build window from the MEASURED sizes (publishWindow arithmetic,
//!        hnsw_counted_builder.zig:144-157); probe_lo = publishGranted at limit model-1,
//!        probe_hi = publishGranted at limit model (budget_exceeded / passed_window / other)
//!   SIZEGATE maxdim id=<L> d=<max d with steady window + rebuild extras <= 16 MiB>
//!   SIZEGATE dim1536 <entry>=<error name>
//! No graph is built: a NaN coordinate makes install's s.quote refuse (InvalidInput) right after
//! publishGranted's window check (builder.zig:262-263, :212). Largest allocation ~4 MiB.
//! It fails only on harness faults, never on a measured value.
const std = @import("std");
const s = @import("query/hnsw_counted_source.zig");
const b = @import("query/hnsw_counted_builder.zig");
const c = @import("query/hnsw_counted_codec.zig");
const q = @import("query/hnsw_counted_query.zig");
const v = @import("query/vector_search.zig");
const retained = @import("engine/retained.zig");
const literal = @import("query/vector_literal.zig");

const ScratchShape = struct { left: [256]f32, right: [256]f32, indices: [17]u16, scores: [17]f64 };
const ConstructionShape = struct { graph: *b.Graph, scratch: *ScratchShape, limits: b.Limits, work: *b.Work };

const Sizes = struct {
    snapshot: usize = @sizeOf(s.Snapshot),
    borrow: usize = @sizeOf(s.Borrow),
    graph: usize = @sizeOf(b.Graph),
    scratch: usize = @sizeOf(ScratchShape),
    node: usize = @sizeOf(c.Node),
    candidate: usize = @sizeOf(v.Candidate),
    binding: usize = @sizeOf(v.Binding),
    granted: usize = @sizeOf(b.Granted),
    allowed: usize = @sizeOf(q.Allowed),
    side_op: usize = @sizeOf(retained.SideOp),
    work: usize = @sizeOf(b.Work),
    construction: usize = @sizeOf(ConstructionShape),
};
const z: Sizes = .{};
const ceiling: usize = s.peak_max;
/// P4-r3 Extras.rebuild(.ram): request arena + response cap + walk doc scratch + snapshot handle.
const rebuild_extras: usize = 1024 * 1024 + 64 * 1024 + 256 * 1024 + (retained.max_delta * @sizeOf(retained.SideOp) + 64 + 2 * @bitSizeOf(usize) * @sizeOf(usize));

fn snapshotBlocks(n: usize, d: usize, id_len: usize) usize {
    return z.snapshot + n * d * 4 + n * id_len + (n + 1) * 4 + n * 8 + n;
}
fn engineFirst(n: usize, d: usize, id_len: usize) usize {
    const sb = snapshotBlocks(n, d, id_len);
    const steady = sb + z.graph + n * z.node;
    const build = steady + z.scratch + (c.encodedLen(n) catch unreachable);
    const create = sb + 2 * n;
    const caller = n * z.granted + n * id_len + n * d * 4;
    return @max(build, create) + caller + n * z.candidate;
}
fn steadyTotal(n: usize, d: usize, id_len: usize) usize {
    return engineFirst(n, d, id_len) + snapshotBlocks(n, d, id_len) + z.graph + n * z.node + rebuild_extras;
}

const Outcome = enum { budget_exceeded, passed_window, other };
fn bindingFor(d: usize) v.Binding {
    return .{ .store_id = .{1} ** 16, .incarnation = .{2} ** 16, .root_digest = .{3} ** 32, .branch_id = 1, .snapshot = 1, .policy_epoch = 1, .space = 1, .generation = 1, .dimension = d, .metric = .squared_l2 };
}
const Rows = struct {
    ids: []u8,
    coords: []f32,
    rows: []b.Granted,
    fn init(a: std.mem.Allocator, n: usize, d: usize, id_len: usize) !Rows {
        const ids = try a.alloc(u8, n * id_len);
        errdefer a.free(ids);
        const coords = try a.alloc(f32, n * d);
        errdefer a.free(coords);
        const rows = try a.alloc(b.Granted, n);
        @memset(ids, 'x');
        @memset(coords, 1);
        coords[0] = std.math.nan(f32);
        for (rows, 0..) |*row, i| {
            const id = ids[i * id_len ..][0..id_len];
            // Low-order digit first, so distinct ids differ in the first bytes and the O(n^2)
            // duplicate checks (builder.zig:256, source.zig:22) stop early.
            var k: usize = i;
            for (0..@min(6, id_len)) |j| {
                id[j] = '0' + @as(u8, @intCast(k % 10));
                k /= 10;
            }
            row.* = .{ .id = id, .revision = 1, .coordinates = coords[i * d ..][0..d], .query_allowed = true, .construction_allowed = true };
        }
        return .{ .ids = ids, .coords = coords, .rows = rows };
    }
    fn deinit(self: Rows, a: std.mem.Allocator) void {
        a.free(self.rows);
        a.free(self.coords);
        a.free(self.ids);
    }
};
fn probe(a: std.mem.Allocator, rows: Rows, n: usize, d: usize, id_len: usize, limit: usize) Outcome {
    var gen: b.Generation = .{ .allocator = a };
    defer gen.deinit();
    const caller = n * @sizeOf(b.Granted) + n * id_len + n * d * 4;
    gen.publishGranted(bindingFor(d), [_]u8{4} ** 32, rows.rows, 1, .{ .total_peak_limit = limit }, caller) catch |err| return switch (err) {
        error.BudgetExceeded => .budget_exceeded,
        error.InvalidInput => .passed_window,
        else => blk: {
            std.debug.print("SIZEGATE probe-error n={d} d={d} id={d} limit={d} err={s}\n", .{ n, d, id_len, limit, @errorName(err) });
            break :blk .other;
        },
    };
    return .other;
}

fn maxDim(n: usize, id_len: usize) usize {
    var best: usize = 0;
    for (1..257) |d| {
        if (steadyTotal(n, d, id_len) <= ceiling) best = d;
    }
    return best;
}

test "V-BUDGET sizeGate measurement (prints only)" {
    const a = std.testing.allocator;
    inline for (std.meta.fields(Sizes)) |f| std.debug.print("SIZEGATE size {s}={d}\n", .{ f.name, @field(z, f.name) });
    std.debug.print("SIZEGATE const ceiling={d} rebuild_extras={d} engine_limit={d} max_delta={d} literal_max_dimension={d}\n", .{ ceiling, rebuild_extras, ceiling - rebuild_extras, retained.max_delta, literal.max_dimension });
    const n: usize = 4096;
    for ([_]usize{ 16, 64, 160 }) |id_len| {
        const md = maxDim(n, id_len);
        std.debug.print("SIZEGATE maxdim id={d} d={d}\n", .{ id_len, md });
        const dims = [3]usize{ md, @min(md + 1, 256), 256 };
        for (dims) |d| {
            const rows = try Rows.init(a, n, d, id_len);
            defer rows.deinit(a);
            const model = engineFirst(n, d, id_len);
            if (model > ceiling) {
                std.debug.print("SIZEGATE window n={d} d={d} id={d} model={d} probe_lo=skipped probe_hi=skipped steady_total={d}\n", .{ n, d, id_len, model, steadyTotal(n, d, id_len) });
                continue;
            }
            const lo = probe(a, rows, n, d, id_len, model - 1);
            const hi = probe(a, rows, n, d, id_len, model);
            std.debug.print("SIZEGATE window n={d} d={d} id={d} model={d} probe_lo={s} probe_hi={s} steady_total={d}\n", .{ n, d, id_len, model, @tagName(lo), @tagName(hi), steadyTotal(n, d, id_len) });
            try std.testing.expect(lo != .other and hi != .other);
        }
    }
}

test "V-BUDGET 1536-dim entry refusals (prints only)" {
    const a = std.testing.allocator;
    const d: usize = 1536;
    const coords = try a.alloc(f32, d);
    defer a.free(coords);
    @memset(coords, 1);
    if (v.score(.dot, coords, coords)) |_| {
        std.debug.print("SIZEGATE dim1536 vector_search.score=ok\n", .{});
    } else |err| std.debug.print("SIZEGATE dim1536 vector_search.score={s}\n", .{@errorName(err)});
    var gen: b.Generation = .{ .allocator = a };
    defer gen.deinit();
    const rows = [_]b.Granted{.{ .id = "a", .revision = 1, .coordinates = coords, .query_allowed = true, .construction_allowed = true }};
    if (gen.publishGranted(bindingFor(d), [_]u8{4} ** 32, &rows, 1, .{}, 1 * @sizeOf(b.Granted) + 1 + d * 4)) |_| {
        std.debug.print("SIZEGATE dim1536 publishGranted=ok\n", .{});
    } else |err| std.debug.print("SIZEGATE dim1536 publishGranted={s}\n", .{@errorName(err)});
    var out: [256]f32 = undefined;
    if (literal.parseVector(.{ .null = {} }, d, &out)) |_| {
        std.debug.print("SIZEGATE dim1536 vector_literal.parseVector=ok\n", .{});
    } else |err| std.debug.print("SIZEGATE dim1536 vector_literal.parseVector={s}\n", .{@errorName(err)});
}
