//! V-WIRE-FLAT r5 tests (lease ROOT-20261010T2326; r3 per ROOT-20261010T2351, r4 per Bot07 r2 review #2, r5 per Bot03 REVISE 12d9caa4). The main table is NORMATIVE: Bot05
//! V-WIRE-FLAT-FIXTURES-r1.expected.json (sha256 7c3e04d3...), every case that reaches this entry point
//! (89 ok + 11 refusals); literals converted to f32 by V-LIT D3. Bot05 literal-layer refusals
//! (REF-01/03/04/09) are V-LIT's; REF-11 (k == 0 with a bad literal) is deferred to the wiring unit.
//! Fields compared: refusal error; ids (as row indices) and order; label bits; complete; k_effective.
//! Bot04-only rows (vwf_oracle.py, PROVISIONAL, where Bot05 has none): T4, T6, T12 for stage assertions.
//! Not compiled or run by its author.

const std = @import("std");
const vs = @import("vector_search_certified.zig");
const vc = @import("vector_certified.zig");
const vea = @import("vector_exact_acc.zig");

const max_n = 16;
const max_d = 16;

const Buffers = struct {
    q_codes: [max_d]i8 = undefined,
    row_codes: [max_d]i8 = undefined,
    intervals: [max_n]vc.Interval = undefined,
    source: [max_n]vs.Source = undefined,
    order: [max_n]u32 = undefined,
    ordered: [max_n]vc.Interval = undefined,
    flags: [max_n]bool = undefined,
    exact: [max_n]vea.Exact = undefined,
    hits: [max_n]vs.Hit = undefined,

    fn work(b: *Buffers) vs.Work {
        return .{ .q_codes = &b.q_codes, .row_codes = &b.row_codes, .intervals = &b.intervals, .source = &b.source, .order = &b.order, .ordered = &b.ordered, .flags = &b.flags, .exact = &b.exact };
    }
};

fn floats(comptime bits: []const u32) [bits.len]f32 {
    var out: [bits.len]f32 = undefined;
    for (bits, 0..) |b, i| out[i] = @bitCast(b);
    return out;
}

const Want = struct { row: u32, label: u64 };
const Case = struct { name: []const u8, metric: vs.Metric, k: usize, q: []const f32, rows: []const vs.Row, err: ?vs.Error = null, k_effective: usize = 0, want: []const Want = &.{} };

const B0_Q = floats(&.{ 0x3f800000, 0x40000000 });
const B0_R0 = floats(&.{ 0x3f800000, 0x3f800000 });
const B0_R1 = floats(&.{ 0x3f800000, 0x3f800000 });
const B0_R2 = floats(&.{ 0x3f000000, 0x40400000 });
const B0_R3 = floats(&.{ 0x40000000, 0xbf800000 });
const B0_ROWS = [_]vs.Row{
    .{ .id = "b", .vector = &B0_R0 },
    .{ .id = "a", .vector = &B0_R1 },
    .{ .id = "c", .vector = &B0_R2 },
    .{ .id = "d", .vector = &B0_R3 },
};

const B1_Q = floats(&.{ 0x40400000, 0x40800000 });
const B1_R0 = floats(&.{ 0x40800000, 0x40400000 });
const B1_R1 = floats(&.{ 0x40800000, 0x40400000 });
const B1_R2 = floats(&.{ 0x40800000, 0x40400000 });
const B1_ROWS = [_]vs.Row{
    .{ .id = "zz", .vector = &B1_R0 },
    .{ .id = "z", .vector = &B1_R1 },
    .{ .id = "za", .vector = &B1_R2 },
};

const B2_Q = floats(&.{ 0x3f800000, 0x3f800000 });
const B2_R0 = floats(&.{ 0x3dcccccd, 0x3e4ccccd });
const B2_R1 = floats(&.{ 0x3dcccccd, 0x3e4ccccd });
const B2_R2 = floats(&.{ 0x3dcccccd, 0x3e4ccccd });
const B2_ROWS = [_]vs.Row{
    .{ .id = "y", .vector = &B2_R0 },
    .{ .id = "x", .vector = &B2_R1 },
    .{ .id = "w", .vector = &B2_R2 },
};

const B3_Q = floats(&.{ 0x3f800000, 0x00000000, 0x00000000 });
const B3_R0 = floats(&.{ 0x3f800000, 0x00000000, 0x00000000 });
const B3_R1 = floats(&.{ 0x00000000, 0x3f800000, 0x00000000 });
const B3_R2 = floats(&.{ 0x00000000, 0x00000000, 0x3f800000 });
const B3_R3 = floats(&.{ 0x00000000, 0xbf800000, 0x00000000 });
const B3_R4 = floats(&.{ 0x00000000, 0x00000000, 0xbf800000 });
const B3_ROWS = [_]vs.Row{
    .{ .id = "e", .vector = &B3_R0 },
    .{ .id = "d", .vector = &B3_R1 },
    .{ .id = "c", .vector = &B3_R2 },
    .{ .id = "b", .vector = &B3_R3 },
    .{ .id = "a", .vector = &B3_R4 },
};

const B4_Q = floats(&.{ 0x3f800000, 0x40000000 });
const B4_R0 = floats(&.{ 0x3f800000, 0x3f800000 });
const B4_R1 = floats(&.{ 0x3f800000, 0x3f800000 });
const B4_R2 = floats(&.{ 0x3f000000, 0x40400000 });
const B4_R3 = floats(&.{ 0x40000000, 0xbf800000 });
const B4_ROWS = [_]vs.Row{
    .{ .id = "b", .vector = &B4_R0 },
    .{ .id = "a", .vector = &B4_R1 },
    .{ .id = "c", .vector = &B4_R2 },
    .{ .id = "d", .vector = &B4_R3 },
};

const B5_Q = floats(&.{ 0x40400000, 0x40800000 });
const B5_R0 = floats(&.{ 0x40800000, 0x40400000 });
const B5_R1 = floats(&.{ 0x40800000, 0x40400000 });
const B5_R2 = floats(&.{ 0x40800000, 0x40400000 });
const B5_ROWS = [_]vs.Row{
    .{ .id = "zz", .vector = &B5_R0 },
    .{ .id = "z", .vector = &B5_R1 },
    .{ .id = "za", .vector = &B5_R2 },
};

const B6_Q = floats(&.{ 0x3f800000, 0x3f800000 });
const B6_R0 = floats(&.{ 0x3dcccccd, 0x3e4ccccd });
const B6_R1 = floats(&.{ 0x3dcccccd, 0x3e4ccccd });
const B6_R2 = floats(&.{ 0x3dcccccd, 0x3e4ccccd });
const B6_ROWS = [_]vs.Row{
    .{ .id = "y", .vector = &B6_R0 },
    .{ .id = "x", .vector = &B6_R1 },
    .{ .id = "w", .vector = &B6_R2 },
};

const B7_Q = floats(&.{ 0x3f800000, 0x00000000, 0x00000000 });
const B7_R0 = floats(&.{ 0x3f800000, 0x00000000, 0x00000000 });
const B7_R1 = floats(&.{ 0x00000000, 0x3f800000, 0x00000000 });
const B7_R2 = floats(&.{ 0x00000000, 0x00000000, 0x3f800000 });
const B7_R3 = floats(&.{ 0x00000000, 0xbf800000, 0x00000000 });
const B7_R4 = floats(&.{ 0x00000000, 0x00000000, 0xbf800000 });
const B7_ROWS = [_]vs.Row{
    .{ .id = "e", .vector = &B7_R0 },
    .{ .id = "d", .vector = &B7_R1 },
    .{ .id = "c", .vector = &B7_R2 },
    .{ .id = "b", .vector = &B7_R3 },
    .{ .id = "a", .vector = &B7_R4 },
};

const B8_Q = floats(&.{ 0x3f800000, 0x40000000 });
const B8_R0 = floats(&.{ 0x3f800000, 0x3f800000 });
const B8_R1 = floats(&.{ 0x3f800000, 0x3f800000 });
const B8_R2 = floats(&.{ 0x3f000000, 0x40400000 });
const B8_R3 = floats(&.{ 0x40000000, 0xbf800000 });
const B8_ROWS = [_]vs.Row{
    .{ .id = "b", .vector = &B8_R0 },
    .{ .id = "a", .vector = &B8_R1 },
    .{ .id = "c", .vector = &B8_R2 },
    .{ .id = "d", .vector = &B8_R3 },
};

const B9_Q = floats(&.{ 0x40400000, 0x40800000 });
const B9_R0 = floats(&.{ 0x40800000, 0x40400000 });
const B9_R1 = floats(&.{ 0x40800000, 0x40400000 });
const B9_R2 = floats(&.{ 0x40800000, 0x40400000 });
const B9_ROWS = [_]vs.Row{
    .{ .id = "zz", .vector = &B9_R0 },
    .{ .id = "z", .vector = &B9_R1 },
    .{ .id = "za", .vector = &B9_R2 },
};

const B10_Q = floats(&.{ 0x3f800000, 0x3f800000 });
const B10_R0 = floats(&.{ 0x3dcccccd, 0x3e4ccccd });
const B10_R1 = floats(&.{ 0x3dcccccd, 0x3e4ccccd });
const B10_R2 = floats(&.{ 0x3dcccccd, 0x3e4ccccd });
const B10_ROWS = [_]vs.Row{
    .{ .id = "y", .vector = &B10_R0 },
    .{ .id = "x", .vector = &B10_R1 },
    .{ .id = "w", .vector = &B10_R2 },
};

const B11_Q = floats(&.{ 0x3f800000, 0x00000000, 0x00000000 });
const B11_R0 = floats(&.{ 0x3f800000, 0x00000000, 0x00000000 });
const B11_R1 = floats(&.{ 0x00000000, 0x3f800000, 0x00000000 });
const B11_R2 = floats(&.{ 0x00000000, 0x00000000, 0x3f800000 });
const B11_R3 = floats(&.{ 0x00000000, 0xbf800000, 0x00000000 });
const B11_R4 = floats(&.{ 0x00000000, 0x00000000, 0xbf800000 });
const B11_ROWS = [_]vs.Row{
    .{ .id = "e", .vector = &B11_R0 },
    .{ .id = "d", .vector = &B11_R1 },
    .{ .id = "c", .vector = &B11_R2 },
    .{ .id = "b", .vector = &B11_R3 },
    .{ .id = "a", .vector = &B11_R4 },
};

const B12_Q = floats(&.{ 0x00000000, 0x00000000 });
const B12_R0 = floats(&.{ 0x40400000, 0x40800000 });
const B12_R1 = floats(&.{ 0xc0800000, 0x40400000 });
const B12_R2 = floats(&.{ 0x40a00000, 0x00000000 });
const B12_R3 = floats(&.{ 0x00000000, 0xc0a00000 });
const B12_ROWS = [_]vs.Row{
    .{ .id = "n", .vector = &B12_R0 },
    .{ .id = "m", .vector = &B12_R1 },
    .{ .id = "o", .vector = &B12_R2 },
    .{ .id = "p", .vector = &B12_R3 },
};

const B13_Q = floats(&.{ 0x3f800000, 0x3f800000 });
const B13_R0 = floats(&.{ 0x80000000, 0x00000000 });
const B13_R1 = floats(&.{ 0x00000000, 0x80000000 });
const B13_R2 = floats(&.{ 0x80000001, 0x00000001 });
const B13_ROWS = [_]vs.Row{
    .{ .id = "b", .vector = &B13_R0 },
    .{ .id = "a", .vector = &B13_R1 },
    .{ .id = "c", .vector = &B13_R2 },
};

const B14_Q = floats(&.{0x3f800000});
const B14_R0 = floats(&.{0x40000000});
const B14_R1 = floats(&.{0x40000000});
const B14_R2 = floats(&.{0x40000000});
const B14_R3 = floats(&.{0x3f800000});
const B14_ROWS = [_]vs.Row{
    .{ .id = "\xc3\xa9", .vector = &B14_R0 },
    .{ .id = "e", .vector = &B14_R1 },
    .{ .id = "\xc3\xa8", .vector = &B14_R2 },
    .{ .id = "f", .vector = &B14_R3 },
};

const B15_Q = floats(&.{ 0x3f800000, 0xc0000000 });
const B15_R0 = floats(&.{ 0x40400000, 0x3f800000 });
const B15_R1 = floats(&.{ 0xbf800000, 0x3f000000 });
const B15_R2 = floats(&.{ 0x3e800000, 0x3e800000 });
const B15_ROWS = [_]vs.Row{
    .{ .id = "a", .vector = &B15_R0 },
    .{ .id = "b", .vector = &B15_R1 },
    .{ .id = "c", .vector = &B15_R2 },
};

const B16_Q = floats(&.{ 0x3f800000, 0x40000000 });
const B16_ROWS = [_]vs.Row{};

const B17_Q = floats(&.{0x3f000000});
const B17_R0 = floats(&.{0xbf400000});
const B17_ROWS = [_]vs.Row{
    .{ .id = "only", .vector = &B17_R0 },
};

const B18_Q = floats(&.{ 0x3f800000, 0xc0000000 });
const B18_R0 = floats(&.{ 0x40400000, 0x3f800000 });
const B18_R1 = floats(&.{ 0xbf800000, 0x3f000000 });
const B18_R2 = floats(&.{ 0x3e800000, 0x3e800000 });
const B18_ROWS = [_]vs.Row{
    .{ .id = "a", .vector = &B18_R0 },
    .{ .id = "b", .vector = &B18_R1 },
    .{ .id = "c", .vector = &B18_R2 },
};

const B19_Q = floats(&.{ 0x3f800000, 0x40000000 });
const B19_ROWS = [_]vs.Row{};

const B20_Q = floats(&.{0x3f000000});
const B20_R0 = floats(&.{0xbf400000});
const B20_ROWS = [_]vs.Row{
    .{ .id = "only", .vector = &B20_R0 },
};

const B21_Q = floats(&.{ 0x3f800000, 0xc0000000 });
const B21_R0 = floats(&.{ 0x40400000, 0x3f800000 });
const B21_R1 = floats(&.{ 0xbf800000, 0x3f000000 });
const B21_R2 = floats(&.{ 0x3e800000, 0x3e800000 });
const B21_ROWS = [_]vs.Row{
    .{ .id = "a", .vector = &B21_R0 },
    .{ .id = "b", .vector = &B21_R1 },
    .{ .id = "c", .vector = &B21_R2 },
};

const B22_Q = floats(&.{ 0x3f800000, 0x40000000 });
const B22_ROWS = [_]vs.Row{};

const B23_Q = floats(&.{0x3f000000});
const B23_R0 = floats(&.{0xbf400000});
const B23_ROWS = [_]vs.Row{
    .{ .id = "only", .vector = &B23_R0 },
};

const B24_Q = floats(&.{ 0x3f800000, 0x3f800000 });
const B24_R0 = floats(&.{ 0x3f800000, 0x40000000 });
const B24_R1 = floats(&.{ 0x40000000, 0x3f800000 });
const B24_R2 = floats(&.{ 0x3fc00000, 0x3fc00000 });
const B24_ROWS = [_]vs.Row{
    .{ .id = "a", .vector = &B24_R0 },
    .{ .id = "b", .vector = &B24_R1 },
    .{ .id = "c", .vector = &B24_R2 },
};

const B25_Q = floats(&.{0x3f800000});
const B25_R0 = floats(&.{0x3f800000});
const B25_ROWS = [_]vs.Row{
    .{ .id = "a", .vector = &B25_R0 },
};

const B26_Q = floats(&.{ 0x00000000, 0x00000000 });
const B26_R0 = floats(&.{ 0x3f800000, 0x00000000 });
const B26_ROWS = [_]vs.Row{
    .{ .id = "a", .vector = &B26_R0 },
};

const B27_Q = floats(&.{ 0x80000000, 0x80000000 });
const B27_R0 = floats(&.{ 0x3f800000, 0x00000000 });
const B27_ROWS = [_]vs.Row{
    .{ .id = "a", .vector = &B27_R0 },
};

const B28_Q = floats(&.{ 0x00000000, 0x80000000 });
const B28_R0 = floats(&.{ 0x3f800000, 0x00000000 });
const B28_ROWS = [_]vs.Row{
    .{ .id = "a", .vector = &B28_R0 },
};

const B29_Q = floats(&.{ 0x3f800000, 0x00000000 });
const B29_R0 = floats(&.{ 0x3f800000, 0x00000000 });
const B29_R1 = floats(&.{ 0x00000000, 0x80000000 });
const B29_R2 = floats(&.{ 0x00000000, 0x3f800000 });
const B29_ROWS = [_]vs.Row{
    .{ .id = "a", .vector = &B29_R0 },
    .{ .id = "b", .vector = &B29_R1 },
    .{ .id = "c", .vector = &B29_R2 },
};

const B30_Q = floats(&.{ 0x3f800000, 0x00000000 });
const B30_R0 = floats(&.{ 0x00000000, 0x00000000 });
const B30_R1 = floats(&.{ 0x3f800000, 0x00000000 });
const B30_ROWS = [_]vs.Row{
    .{ .id = "z", .vector = &B30_R0 },
    .{ .id = "a", .vector = &B30_R1 },
};

const B31_Q = floats(&.{ 0x00000001, 0x00000000 });
const B31_R0 = floats(&.{ 0x00000001, 0x00000000 });
const B31_R1 = floats(&.{ 0x3f800000, 0x3f800000 });
const B31_R2 = floats(&.{ 0xbf800000, 0x00000000 });
const B31_ROWS = [_]vs.Row{
    .{ .id = "a", .vector = &B31_R0 },
    .{ .id = "b", .vector = &B31_R1 },
    .{ .id = "c", .vector = &B31_R2 },
};

const B32_Q = floats(&.{ 0x00000000, 0x00000000 });
const B32_R0 = floats(&.{ 0x3f800000, 0x40000000 });
const B32_R1 = floats(&.{ 0xbf800000, 0x00000000 });
const B32_R2 = floats(&.{ 0x00000000, 0x00000000 });
const B32_ROWS = [_]vs.Row{
    .{ .id = "a", .vector = &B32_R0 },
    .{ .id = "b", .vector = &B32_R1 },
    .{ .id = "c", .vector = &B32_R2 },
};

const B33_Q = floats(&.{ 0x3f800000, 0xbf800000 });
const B33_R0 = floats(&.{ 0x00000000, 0x00000000 });
const B33_R1 = floats(&.{ 0x80000000, 0x80000000 });
const B33_R2 = floats(&.{ 0x40000000, 0x3f800000 });
const B33_ROWS = [_]vs.Row{
    .{ .id = "a", .vector = &B33_R0 },
    .{ .id = "b", .vector = &B33_R1 },
    .{ .id = "c", .vector = &B33_R2 },
};

const B34_Q = floats(&.{ 0x00000000, 0x00000000 });
const B34_R0 = floats(&.{ 0x3f800000, 0x40000000 });
const B34_R1 = floats(&.{ 0xbf800000, 0x00000000 });
const B34_R2 = floats(&.{ 0x00000000, 0x00000000 });
const B34_ROWS = [_]vs.Row{
    .{ .id = "a", .vector = &B34_R0 },
    .{ .id = "b", .vector = &B34_R1 },
    .{ .id = "c", .vector = &B34_R2 },
};

const B35_Q = floats(&.{ 0x3f800000, 0xbf800000 });
const B35_R0 = floats(&.{ 0x00000000, 0x00000000 });
const B35_R1 = floats(&.{ 0x80000000, 0x80000000 });
const B35_R2 = floats(&.{ 0x40000000, 0x3f800000 });
const B35_ROWS = [_]vs.Row{
    .{ .id = "a", .vector = &B35_R0 },
    .{ .id = "b", .vector = &B35_R1 },
    .{ .id = "c", .vector = &B35_R2 },
};

const B36_Q = floats(&.{0x7f7fffff});
const B36_R0 = floats(&.{0x3f800000});
const B36_R1 = floats(&.{0xbf800000});
const B36_ROWS = [_]vs.Row{
    .{ .id = "a", .vector = &B36_R0 },
    .{ .id = "b", .vector = &B36_R1 },
};

const B37_Q = floats(&.{ 0x3f800000, 0x40000000 });
const B37_R0 = floats(&.{ 0x3f800000, 0x40000000 });
const B37_R1 = floats(&.{0x3f800000});
const B37_ROWS = [_]vs.Row{
    .{ .id = "a", .vector = &B37_R0 },
    .{ .id = "b", .vector = &B37_R1 },
};

const B38_Q = floats(&.{});
const B38_R0 = floats(&.{});
const B38_ROWS = [_]vs.Row{
    .{ .id = "a", .vector = &B38_R0 },
};

const B39_Q = floats(&.{0x3f800000});
const B39_R0 = floats(&.{0x3f800000});
const B39_R1 = floats(&.{0x40000000});
const B39_ROWS = [_]vs.Row{
    .{ .id = "a", .vector = &B39_R0 },
    .{ .id = "a", .vector = &B39_R1 },
};

const B40_Q = floats(&.{0x3f800000});
const B40_R0 = floats(&.{0x3f800000});
const B40_ROWS = [_]vs.Row{
    .{ .id = "", .vector = &B40_R0 },
};

const B41_Q = floats(&.{ 0x3f800000, 0x00000000 });
const B41_R0 = floats(&.{ 0x00000000, 0x00000000 });
const B41_R1 = floats(&.{0x3f800000});
const B41_ROWS = [_]vs.Row{
    .{ .id = "a", .vector = &B41_R0 },
    .{ .id = "b", .vector = &B41_R1 },
};

const B42_Q = floats(&.{ 0x3f800000, 0x40000000, 0x40000000 });
const B42_R0 = floats(&.{ 0x40000000, 0x3f800000, 0xc0000000 });
const B42_R1 = floats(&.{ 0x3f800000, 0x3f800000, 0x3f800000 });
const B42_R2 = floats(&.{ 0xbf800000, 0x00000000, 0x00000000 });
const B42_ROWS = [_]vs.Row{
    .{ .id = "a", .vector = &B42_R0 },
    .{ .id = "b", .vector = &B42_R1 },
    .{ .id = "c", .vector = &B42_R2 },
};

const B43_Q = floats(&.{ 0x00000001, 0x00000001 });
const B43_R0 = floats(&.{ 0x00000001, 0x00000001 });
const B43_R1 = floats(&.{ 0x00000002, 0x00000000 });
const B43_R2 = floats(&.{ 0x80000001, 0x00000000 });
const B43_ROWS = [_]vs.Row{
    .{ .id = "a", .vector = &B43_R0 },
    .{ .id = "b", .vector = &B43_R1 },
    .{ .id = "c", .vector = &B43_R2 },
};

const B44_Q = floats(&.{ 0x7f7fc99e, 0xff7fc99e });
const B44_R0 = floats(&.{ 0xff7fc99e, 0x7f7fc99e });
const B44_R1 = floats(&.{ 0x00000000, 0x00000000 });
const B44_R2 = floats(&.{ 0x7f7fc99e, 0xff7fc99e });
const B44_ROWS = [_]vs.Row{
    .{ .id = "a", .vector = &B44_R0 },
    .{ .id = "b", .vector = &B44_R1 },
    .{ .id = "c", .vector = &B44_R2 },
};

const B45_Q = floats(&.{ 0x3f800000, 0x3f800000 });
const B45_R0 = floats(&.{ 0x3f800000, 0x34000000 });
const B45_R1 = floats(&.{ 0x3f800000, 0x00000000 });
const B45_ROWS = [_]vs.Row{
    .{ .id = "a", .vector = &B45_R0 },
    .{ .id = "b", .vector = &B45_R1 },
};

const B46_Q = floats(&.{ 0x40400000, 0x40800000 });
const B46_R0 = floats(&.{ 0x40c00000, 0x41000000 });
const B46_R1 = floats(&.{ 0x3e99999a, 0x3ecccccd });
const B46_R2 = floats(&.{ 0x40800000, 0x40400000 });
const B46_ROWS = [_]vs.Row{
    .{ .id = "a", .vector = &B46_R0 },
    .{ .id = "b", .vector = &B46_R1 },
    .{ .id = "c", .vector = &B46_R2 },
};

const B47_Q = floats(&.{ 0x00000000, 0x3f800000 });
const B47_R0 = floats(&.{ 0x3f800000, 0x00000000 });
const B47_R1 = floats(&.{ 0x3f800000, 0x3b7f9724 });
const B47_ROWS = [_]vs.Row{
    .{ .id = "a", .vector = &B47_R0 },
    .{ .id = "b", .vector = &B47_R1 },
};

const B48_Q = floats(&.{ 0x3f800000, 0x3b03126f });
const B48_R0 = floats(&.{ 0x3f800000, 0x00000000 });
const B48_R1 = floats(&.{ 0x3f800000, 0x3b7f9724 });
const B48_ROWS = [_]vs.Row{
    .{ .id = "a", .vector = &B48_R0 },
    .{ .id = "b", .vector = &B48_R1 },
};

const B49_Q = floats(&.{ 0x3c23d70a, 0x3f800000 });
const B49_R0 = floats(&.{ 0x3f800000, 0x00000000 });
const B49_R1 = floats(&.{ 0x3f800000, 0x3b7f9724 });
const B49_ROWS = [_]vs.Row{
    .{ .id = "a", .vector = &B49_R0 },
    .{ .id = "b", .vector = &B49_R1 },
};

const B50_Q = floats(&.{ 0x00000000, 0x3f800000 });
const B50_R0 = floats(&.{ 0x3f800000, 0x00000000 });
const B50_R1 = floats(&.{ 0x3f800000, 0x00000000 });
const B50_R2 = floats(&.{ 0x3f800000, 0x00000000 });
const B50_R3 = floats(&.{ 0x3f800000, 0x3b23d70a });
const B50_R4 = floats(&.{ 0x3f800000, 0x3b449ba6 });
const B50_R5 = floats(&.{ 0x3f800000, 0x3b7f9724 });
const B50_ROWS = [_]vs.Row{
    .{ .id = "a", .vector = &B50_R0 },
    .{ .id = "b", .vector = &B50_R1 },
    .{ .id = "c", .vector = &B50_R2 },
    .{ .id = "x", .vector = &B50_R3 },
    .{ .id = "y", .vector = &B50_R4 },
    .{ .id = "z", .vector = &B50_R5 },
};

const B51_Q = floats(&.{ 0x3f800000, 0x3b83126f });
const B51_R0 = floats(&.{ 0x3f800000, 0x00000000 });
const B51_R1 = floats(&.{ 0x3f800000, 0x00000000 });
const B51_R2 = floats(&.{ 0x3f800000, 0x00000000 });
const B51_R3 = floats(&.{ 0x3f800000, 0x3b23d70a });
const B51_R4 = floats(&.{ 0x3f800000, 0x3b449ba6 });
const B51_R5 = floats(&.{ 0x3f800000, 0x3b7f9724 });
const B51_ROWS = [_]vs.Row{
    .{ .id = "a", .vector = &B51_R0 },
    .{ .id = "b", .vector = &B51_R1 },
    .{ .id = "c", .vector = &B51_R2 },
    .{ .id = "x", .vector = &B51_R3 },
    .{ .id = "y", .vector = &B51_R4 },
    .{ .id = "z", .vector = &B51_R5 },
};

const B52_Q = floats(&.{ 0x3a83126f, 0x3f800000 });
const B52_R0 = floats(&.{ 0x3f800000, 0x00000000 });
const B52_R1 = floats(&.{ 0x3f800000, 0x00000000 });
const B52_R2 = floats(&.{ 0x3f800000, 0x00000000 });
const B52_R3 = floats(&.{ 0x3f800000, 0x3b23d70a });
const B52_R4 = floats(&.{ 0x3f800000, 0x3b449ba6 });
const B52_R5 = floats(&.{ 0x3f800000, 0x3b7f9724 });
const B52_ROWS = [_]vs.Row{
    .{ .id = "a", .vector = &B52_R0 },
    .{ .id = "b", .vector = &B52_R1 },
    .{ .id = "c", .vector = &B52_R2 },
    .{ .id = "x", .vector = &B52_R3 },
    .{ .id = "y", .vector = &B52_R4 },
    .{ .id = "z", .vector = &B52_R5 },
};

const B53_Q = floats(&.{ 0x7149f2ca, 0x3f800000, 0xf149f2ca });
const B53_R0 = floats(&.{ 0x3f800000, 0x3f000000, 0x3f800000 });
const B53_R1 = floats(&.{ 0x3f800000, 0x3f400000, 0x3f800000 });
const B53_R2 = floats(&.{ 0x3f800000, 0x3e800000, 0x3f800000 });
const B53_ROWS = [_]vs.Row{
    .{ .id = "a", .vector = &B53_R0 },
    .{ .id = "b", .vector = &B53_R1 },
    .{ .id = "c", .vector = &B53_R2 },
};

const B54_Q = floats(&.{ 0x7149f2ca, 0x3f800000, 0xf149f2ca });
const B54_R0 = floats(&.{ 0x3f800000, 0x3f000000, 0x3f800000 });
const B54_R1 = floats(&.{ 0x3f800000, 0x3f400000, 0x3f800000 });
const B54_R2 = floats(&.{ 0x3f800000, 0x3e800000, 0x3f800000 });
const B54_R3 = floats(&.{ 0x3f800000, 0x3f400000, 0x3f800000 });
const B54_ROWS = [_]vs.Row{
    .{ .id = "a", .vector = &B54_R0 },
    .{ .id = "b", .vector = &B54_R1 },
    .{ .id = "c", .vector = &B54_R2 },
    .{ .id = "d", .vector = &B54_R3 },
};

const B55_Q = floats(&.{ 0x00000000, 0x3f800000 });
const B55_R0 = floats(&.{ 0x3f800000, 0x00000000 });
const B55_R1 = floats(&.{ 0x3f800000, 0x3b449ba6 });
const B55_R2 = floats(&.{ 0x3f800000, 0x3b449ba6 });
const B55_R3 = floats(&.{ 0x3f800000, 0x3b03126f });
const B55_ROWS = [_]vs.Row{
    .{ .id = "a", .vector = &B55_R0 },
    .{ .id = "m", .vector = &B55_R1 },
    .{ .id = "n", .vector = &B55_R2 },
    .{ .id = "p", .vector = &B55_R3 },
};

const B56_Q = floats(&.{ 0xc252eb85, 0xbf6a43fe, 0xbee147ae, 0xc2868083 });
const B56_R0 = floats(&.{ 0xbbe56042, 0x42c6c83e, 0x3e6147ae, 0xc2b73852 });
const B56_R1 = floats(&.{ 0x39d1b717, 0xc201147b, 0x3a5aa0cb, 0x3f211373 });
const B56_R2 = floats(&.{ 0xc1c40000, 0xbf37f62b, 0x3bceb357, 0x3f4b4afd });
const B56_R3 = floats(&.{ 0x3ed2b021, 0xc11451ec, 0xbdb22d0e, 0x3ed0624e });
const B56_R4 = floats(&.{ 0x4184e148, 0x3e79a6b5, 0x3b12ab69, 0x420f5604 });
const B56_R5 = floats(&.{ 0xc2be570a, 0xbf772474, 0xbf266666, 0x3f75c28f });
const B56_R6 = floats(&.{ 0x3f045a1d, 0xbf16c8b4, 0x00000000, 0xba3bf50e });
const B56_R7 = floats(&.{ 0x3edafb7f, 0xbf14fdf4, 0x38d1b717, 0xbf5cac08 });
const B56_R8 = floats(&.{ 0x3f23126f, 0x3f69e69b, 0xc2681eb8, 0xbf19999a });
const B56_R9 = floats(&.{ 0xbe8ff972, 0x00000000, 0x3ea978d5, 0xba03126f });
const B56_R10 = floats(&.{ 0x3f2872b0, 0x3a94812c, 0xbf1eb852, 0xbecfd220 });
const B56_R11 = floats(&.{ 0x3d75c28f, 0x00000000, 0x3f672b02, 0x3f25e354 });
const B56_ROWS = [_]vs.Row{
    .{ .id = "r00", .vector = &B56_R0 },
    .{ .id = "r01", .vector = &B56_R1 },
    .{ .id = "r02", .vector = &B56_R2 },
    .{ .id = "r03", .vector = &B56_R3 },
    .{ .id = "r04", .vector = &B56_R4 },
    .{ .id = "r05", .vector = &B56_R5 },
    .{ .id = "r06", .vector = &B56_R6 },
    .{ .id = "r07", .vector = &B56_R7 },
    .{ .id = "r08", .vector = &B56_R8 },
    .{ .id = "r09", .vector = &B56_R9 },
    .{ .id = "r10", .vector = &B56_R10 },
    .{ .id = "r11", .vector = &B56_R11 },
};

const B57_Q = floats(&.{ 0x40f0e8a7, 0x80000000, 0x3e202ff9, 0x80000000 });
const B57_R0 = floats(&.{ 0xc0e506f7, 0xbe23d70a, 0xb99d4952, 0x3c1374bc });
const B57_R1 = floats(&.{ 0xbf1c6ee3, 0x3f05e354, 0xbe926e98, 0xbec3126f });
const B57_R2 = floats(&.{ 0x3c23d70a, 0xc29d428f, 0xba76ad71, 0x00000000 });
const B57_R3 = floats(&.{ 0x80000000, 0xbf059b3d, 0x3f508fb8, 0x3f475254 });
const B57_R4 = floats(&.{ 0x411d672a, 0xbe6353f8, 0x3f0f5c29, 0xba0feac4 });
const B57_R5 = floats(&.{ 0x40b16bfd, 0xbf6e147b, 0x3f4999aa, 0x40df182b });
const B57_R6 = floats(&.{ 0x3f7f3b64, 0xc0deb852, 0xbcc49ba6, 0x3f178d50 });
const B57_R7 = floats(&.{ 0x3e3851ec, 0x42b86148, 0x3bff64d0, 0xbe947ae1 });
const B57_R8 = floats(&.{ 0xbf733333, 0x3efa36e3, 0x3e989375, 0x42b7437b });
const B57_R9 = floats(&.{ 0xbea9d495, 0xc119b08a, 0xc04a9fbe, 0x3f40c49c });
const B57_R10 = floats(&.{ 0x41b09724, 0xbeedda6a, 0xbf17e879, 0xbc132d6f });
const B57_R11 = floats(&.{ 0xc2ad7be7, 0xbf2147ae, 0x41862681, 0xbe4ed917 });
const B57_ROWS = [_]vs.Row{
    .{ .id = "r00", .vector = &B57_R0 },
    .{ .id = "r01", .vector = &B57_R1 },
    .{ .id = "r02", .vector = &B57_R2 },
    .{ .id = "r03", .vector = &B57_R3 },
    .{ .id = "r04", .vector = &B57_R4 },
    .{ .id = "r05", .vector = &B57_R5 },
    .{ .id = "r06", .vector = &B57_R6 },
    .{ .id = "r07", .vector = &B57_R7 },
    .{ .id = "r08", .vector = &B57_R8 },
    .{ .id = "r09", .vector = &B57_R9 },
    .{ .id = "r10", .vector = &B57_R10 },
    .{ .id = "r11", .vector = &B57_R11 },
};

const B58_Q = floats(&.{ 0xbefced91, 0xc2985779, 0xbf400000, 0x3a83126f });
const B58_R0 = floats(&.{ 0x421673b6, 0x80000000, 0x3ee83298, 0x38d1b717 });
const B58_R1 = floats(&.{ 0x3c08c1db, 0xbf53dd98, 0xbeae147b, 0xbf5eb852 });
const B58_R2 = floats(&.{ 0xbf6cb296, 0xc24dcccd, 0xbf9ee88e, 0xc1bd9fbe });
const B58_R3 = floats(&.{ 0xbf7b295f, 0xbf5a4a8c, 0x428b65e3, 0xbe6147ae });
const B58_R4 = floats(&.{ 0xbe7e5c92, 0x3a378034, 0x3c1374bc, 0x3f7851ec });
const B58_R5 = floats(&.{ 0x3eae147b, 0x3f58cb8e, 0xba4aa327, 0x41f453f8 });
const B58_R6 = floats(&.{ 0xbf17dbf5, 0xba07ca64, 0x3f241893, 0xbe9374bc });
const B58_R7 = floats(&.{ 0xc2178831, 0xbe613a50, 0xbf333333, 0x3f0598bf });
const B58_ROWS = [_]vs.Row{
    .{ .id = "r00", .vector = &B58_R0 },
    .{ .id = "r01", .vector = &B58_R1 },
    .{ .id = "r02", .vector = &B58_R2 },
    .{ .id = "r03", .vector = &B58_R3 },
    .{ .id = "r04", .vector = &B58_R4 },
    .{ .id = "r05", .vector = &B58_R5 },
    .{ .id = "r06", .vector = &B58_R6 },
    .{ .id = "r07", .vector = &B58_R7 },
};

const B59_Q = floats(&.{ 0xbe8a3d71, 0x409a6e98, 0xc2aec51f, 0x3a15af29 });
const B59_R0 = floats(&.{ 0xbd83686a, 0xbcc154ca, 0x417ab1ad, 0xbef1a9fc });
const B59_R1 = floats(&.{ 0x80000000, 0xc2b2d70a, 0xb9d1b717, 0x3e16872b });
const B59_R2 = floats(&.{ 0xbf72de01, 0xbc23d70a, 0x3b1d4952, 0xc090362a });
const B59_R3 = floats(&.{ 0x41c6e148, 0xbe03126f, 0xbf208312, 0x40ce872b });
const B59_R4 = floats(&.{ 0xbba3d70a, 0x428d0000, 0x4255240b, 0x3f87ae14 });
const B59_R5 = floats(&.{ 0xc1f90cc7, 0xbf23c9ef, 0x3a83126f, 0x3e9eb852 });
const B59_R6 = floats(&.{ 0xc2ad11ec, 0x3ef43958, 0x3eaf1aa0, 0x428fd1ec });
const B59_R7 = floats(&.{ 0xc161f61f, 0xb9d1b717, 0x3a6cb74e, 0x3c1374bc });
const B59_ROWS = [_]vs.Row{
    .{ .id = "r00", .vector = &B59_R0 },
    .{ .id = "r01", .vector = &B59_R1 },
    .{ .id = "r02", .vector = &B59_R2 },
    .{ .id = "r03", .vector = &B59_R3 },
    .{ .id = "r04", .vector = &B59_R4 },
    .{ .id = "r05", .vector = &B59_R5 },
    .{ .id = "r06", .vector = &B59_R6 },
    .{ .id = "r07", .vector = &B59_R7 },
};

const B60_Q = floats(&.{ 0x3e342917, 0x3f04dd2f });
const B60_R0 = floats(&.{ 0x00000000, 0x3f6b851f });
const B60_R1 = floats(&.{ 0x3f126e98, 0xba3673c5 });
const B60_R2 = floats(&.{ 0x3ec68d33, 0x3efc56b4 });
const B60_R3 = floats(&.{ 0x3f73c9ef, 0x00000000 });
const B60_R4 = floats(&.{ 0x80000000, 0x3f3ae148 });
const B60_R5 = floats(&.{ 0x42b9051f, 0x3c23d70a });
const B60_R6 = floats(&.{ 0xbe0b4396, 0xba51b717 });
const B60_R7 = floats(&.{ 0x3d3020c5, 0xc277ee49 });
const B60_R8 = floats(&.{ 0x42b70f5c, 0xbefd70a4 });
const B60_R9 = floats(&.{ 0x3f737a3e, 0xbf91aa37 });
const B60_R10 = floats(&.{ 0xbd8c154d, 0x3be56042 });
const B60_R11 = floats(&.{ 0x3eae147b, 0x39d1b717 });
const B60_ROWS = [_]vs.Row{
    .{ .id = "r00", .vector = &B60_R0 },
    .{ .id = "r01", .vector = &B60_R1 },
    .{ .id = "r02", .vector = &B60_R2 },
    .{ .id = "r03", .vector = &B60_R3 },
    .{ .id = "r04", .vector = &B60_R4 },
    .{ .id = "r05", .vector = &B60_R5 },
    .{ .id = "r06", .vector = &B60_R6 },
    .{ .id = "r07", .vector = &B60_R7 },
    .{ .id = "r08", .vector = &B60_R8 },
    .{ .id = "r09", .vector = &B60_R9 },
    .{ .id = "r10", .vector = &B60_R10 },
    .{ .id = "r11", .vector = &B60_R11 },
};

const B61_Q = floats(&.{ 0xc247fc27, 0x3a378034, 0xc00a88ce, 0xbf4bc6a8 });
const B61_R0 = floats(&.{ 0xbf021694, 0xc0c2d9d5, 0x3f738d82, 0xc0d37cee });
const B61_R1 = floats(&.{ 0xbf11eb85, 0x3b32745c, 0x410c9e58, 0x3f9a0275 });
const B61_R2 = floats(&.{ 0xbf017c1c, 0xbc23d70a, 0xc0c2e148, 0x42a2a0c5 });
const B61_R3 = floats(&.{ 0x80000000, 0x40a51eb8, 0xbf63d70a, 0x80000000 });
const B61_R4 = floats(&.{ 0xbefc6a7f, 0xbee66666, 0xb8d1b717, 0xbf147ae1 });
const B61_ROWS = [_]vs.Row{
    .{ .id = "r00", .vector = &B61_R0 },
    .{ .id = "r01", .vector = &B61_R1 },
    .{ .id = "r02", .vector = &B61_R2 },
    .{ .id = "r03", .vector = &B61_R3 },
    .{ .id = "r04", .vector = &B61_R4 },
};

const B62_Q = floats(&.{ 0xbef0a3d7, 0x42a7d1ec, 0xbf7a86a5, 0x3ebe31b6 });
const B62_R0 = floats(&.{ 0xba83126f, 0xc0ae6666, 0xbfa8f5c3, 0xbc23d70a });
const B62_R1 = floats(&.{ 0xbf2b4396, 0x00000000, 0x3bf56649, 0xbbfc5048 });
const B62_R2 = floats(&.{ 0x429572b0, 0x3f6793de, 0x3e178d50, 0x3f4b020c });
const B62_R3 = floats(&.{ 0xbedca57a, 0xc2b31f97, 0xc0f768b0, 0xbe6c8b44 });
const B62_R4 = floats(&.{ 0xc2ade320, 0x3b6ebf66, 0x4111b696, 0xbf7bc5df });
const B62_ROWS = [_]vs.Row{
    .{ .id = "r00", .vector = &B62_R0 },
    .{ .id = "r01", .vector = &B62_R1 },
    .{ .id = "r02", .vector = &B62_R2 },
    .{ .id = "r03", .vector = &B62_R3 },
    .{ .id = "r04", .vector = &B62_R4 },
};

const B63_Q = floats(&.{ 0xbdd2f1aa, 0x421930be, 0xbf30a3d7 });
const B63_R0 = floats(&.{ 0xbad1b717, 0xba83126f, 0x3ec0520d });
const B63_R1 = floats(&.{ 0x4267ea7f, 0xbf4ccccd, 0x4102ac08 });
const B63_R2 = floats(&.{ 0xc106353f, 0x3c03126f, 0xba03dbc2 });
const B63_R3 = floats(&.{ 0x4074f41f, 0xbc1728a6, 0xbef566cf });
const B63_R4 = floats(&.{ 0xbe883127, 0x3a83126f, 0x3e04ea4b });
const B63_R5 = floats(&.{ 0x42a7d581, 0x42ab0f5c, 0x3ba350d3 });
const B63_R6 = floats(&.{ 0xc0e3020c, 0x3e5b1034, 0x3f400000 });
const B63_R7 = floats(&.{ 0x3e0f5c29, 0xbba71de7, 0x3e953f7d });
const B63_ROWS = [_]vs.Row{
    .{ .id = "r00", .vector = &B63_R0 },
    .{ .id = "r01", .vector = &B63_R1 },
    .{ .id = "r02", .vector = &B63_R2 },
    .{ .id = "r03", .vector = &B63_R3 },
    .{ .id = "r04", .vector = &B63_R4 },
    .{ .id = "r05", .vector = &B63_R5 },
    .{ .id = "r06", .vector = &B63_R6 },
    .{ .id = "r07", .vector = &B63_R7 },
};

const B64_Q = floats(&.{ 0x3f051eb8, 0x3ecc6fdf, 0x3be8a71e, 0xbed628cc });
const B64_R0 = floats(&.{ 0x3c23d70a, 0x40128f5c, 0xbb902de0, 0xbf7746dc });
const B64_R1 = floats(&.{ 0x3f0b851f, 0xb9a9de8b, 0xba0d0892, 0x40450e56 });
const B64_R2 = floats(&.{ 0x417ce148, 0x3bd98394, 0xc2b2ab7d, 0xbaebedfa });
const B64_R3 = floats(&.{ 0x00000000, 0x38f34507, 0x3a288f00, 0xbf4a3d71 });
const B64_R4 = floats(&.{ 0x3d4ccccd, 0x00000000, 0x3c16bb99, 0x3c03126f });
const B64_R5 = floats(&.{ 0x42a34cae, 0x3f08db8c, 0xbf64727e, 0xbf547ae1 });
const B64_R6 = floats(&.{ 0xbd27daa5, 0x427cc427, 0x3ed525ab, 0xbda05bc0 });
const B64_R7 = floats(&.{ 0x3ee66666, 0x420528f6, 0xbea58794, 0x3c23d70a });
const B64_R8 = floats(&.{ 0x42b4a3d7, 0x3f400000, 0xbeb30660, 0x40728f5c });
const B64_R9 = floats(&.{ 0xbf3fbe77, 0x3f7851ec, 0x3e3ec56d, 0xbf4e4f98 });
const B64_R10 = floats(&.{ 0x41047efa, 0x00000000, 0xbdef9db2, 0x3e3937d2 });
const B64_R11 = floats(&.{ 0x3ec3d70a, 0x3f42680a, 0xbf47ae14, 0xc28e0069 });
const B64_ROWS = [_]vs.Row{
    .{ .id = "r00", .vector = &B64_R0 },
    .{ .id = "r01", .vector = &B64_R1 },
    .{ .id = "r02", .vector = &B64_R2 },
    .{ .id = "r03", .vector = &B64_R3 },
    .{ .id = "r04", .vector = &B64_R4 },
    .{ .id = "r05", .vector = &B64_R5 },
    .{ .id = "r06", .vector = &B64_R6 },
    .{ .id = "r07", .vector = &B64_R7 },
    .{ .id = "r08", .vector = &B64_R8 },
    .{ .id = "r09", .vector = &B64_R9 },
    .{ .id = "r10", .vector = &B64_R10 },
    .{ .id = "r11", .vector = &B64_R11 },
};

const B65_Q = floats(&.{ 0x42aac284, 0xbe947ae1, 0xbc1374bc });
const B65_R0 = floats(&.{ 0x4086b852, 0x40f90a3d, 0x4037126f });
const B65_R1 = floats(&.{ 0x00000000, 0x3e23d70a, 0xc0783e42 });
const B65_R2 = floats(&.{ 0xbb93f291, 0xc19822fb, 0x3a83126f });
const B65_R3 = floats(&.{ 0x3a3f1a5d, 0x3b2a64c3, 0xbf547ae1 });
const B65_R4 = floats(&.{ 0xc24d7a93, 0x3e69702e, 0x3eae7d56 });
const B65_ROWS = [_]vs.Row{
    .{ .id = "r00", .vector = &B65_R0 },
    .{ .id = "r01", .vector = &B65_R1 },
    .{ .id = "r02", .vector = &B65_R2 },
    .{ .id = "r03", .vector = &B65_R3 },
    .{ .id = "r04", .vector = &B65_R4 },
};

const B66_Q = floats(&.{ 0xbfb70a3d, 0x3f33b646, 0x41700000, 0xb9d1b717, 0x3f69fbe7, 0x39d1b717 });
const B66_R0 = floats(&.{ 0x38d1b717, 0xbbb3e575, 0x3e8e0d45, 0xc24d3333, 0x00000000, 0x3f570a3d });
const B66_R1 = floats(&.{ 0x80000000, 0xbba0902e, 0x3e9c7582, 0xc2811efa, 0xbe0e703b, 0xba5ed289 });
const B66_R2 = floats(&.{ 0xc08a4092, 0xbf547ae1, 0xbe714120, 0xbf2d0bfa, 0x3f6f212d, 0xbfb51eb8 });
const B66_R3 = floats(&.{ 0x3e2fa440, 0xc0adfa44, 0xc28410e5, 0xbfca8f5c, 0x3ec68db9, 0xc200c28f });
const B66_R4 = floats(&.{ 0x00000000, 0x3b449ba6, 0xc01fec57, 0x3a83126f, 0xbc23d70a, 0xbfa70a3d });
const B66_R5 = floats(&.{ 0x42086c8b, 0x80000000, 0xbf44a18c, 0xc0eab678, 0x00000000, 0xbf566dce });
const B66_R6 = floats(&.{ 0xbbf27bb3, 0xbd5b5c7d, 0xba1246bf, 0x3ae92d56, 0xc2668312, 0xbbc49ba6 });
const B66_R7 = floats(&.{ 0xbf072b02, 0xba378034, 0x3a83126f, 0xbd1ba5e3, 0x80000000, 0x3b449ba6 });
const B66_R8 = floats(&.{ 0xbebbe76d, 0x3c1374bc, 0xbf645a1d, 0xbe9374bc, 0xc26828f6, 0x4007ae14 });
const B66_R9 = floats(&.{ 0xbf4ed917, 0xbdf72bcb, 0x39701fb8, 0x419db021, 0x3f5a515d, 0x80000000 });
const B66_R10 = floats(&.{ 0xbf51eb85, 0x00000000, 0x3f50a3d7, 0xbf000000, 0xbf75c28f, 0x3f6147ae });
const B66_R11 = floats(&.{ 0x3c23d70a, 0xbf6b851f, 0x80000000, 0x3b03126f, 0x420c83b4, 0x40c1c4b3 });
const B66_ROWS = [_]vs.Row{
    .{ .id = "r00", .vector = &B66_R0 },
    .{ .id = "r01", .vector = &B66_R1 },
    .{ .id = "r02", .vector = &B66_R2 },
    .{ .id = "r03", .vector = &B66_R3 },
    .{ .id = "r04", .vector = &B66_R4 },
    .{ .id = "r05", .vector = &B66_R5 },
    .{ .id = "r06", .vector = &B66_R6 },
    .{ .id = "r07", .vector = &B66_R7 },
    .{ .id = "r08", .vector = &B66_R8 },
    .{ .id = "r09", .vector = &B66_R9 },
    .{ .id = "r10", .vector = &B66_R10 },
    .{ .id = "r11", .vector = &B66_R11 },
};

const B67_Q = floats(&.{ 0x3b03126f, 0x3f781d08 });
const B67_R0 = floats(&.{ 0x80000000, 0x3f68f5c3 });
const B67_R1 = floats(&.{ 0xbf7be76d, 0x409b9581 });
const B67_R2 = floats(&.{ 0xbf90ac32, 0xbb727bb3 });
const B67_R3 = floats(&.{ 0x3ea8f5c3, 0xbd958106 });
const B67_R4 = floats(&.{ 0xbc23d70a, 0x3f70a3d7 });
const B67_R5 = floats(&.{ 0xbfa9be12, 0x3e8bc6a8 });
const B67_R6 = floats(&.{ 0xba1d4952, 0x00000000 });
const B67_R7 = floats(&.{ 0x3f73f7cf, 0x80000000 });
const B67_ROWS = [_]vs.Row{
    .{ .id = "r00", .vector = &B67_R0 },
    .{ .id = "r01", .vector = &B67_R1 },
    .{ .id = "r02", .vector = &B67_R2 },
    .{ .id = "r03", .vector = &B67_R3 },
    .{ .id = "r04", .vector = &B67_R4 },
    .{ .id = "r05", .vector = &B67_R5 },
    .{ .id = "r06", .vector = &B67_R6 },
    .{ .id = "r07", .vector = &B67_R7 },
};

const B68_Q = floats(&.{ 0x3f01cac1, 0xc0d9f6fd });
const B68_R0 = floats(&.{ 0x3f760419, 0xc246013b });
const B68_R1 = floats(&.{ 0xbe8d4fdf, 0x3f4343e9 });
const B68_R2 = floats(&.{ 0x3f6c0831, 0xc08c28f6 });
const B68_R3 = floats(&.{ 0x40a0a3d7, 0x00000000 });
const B68_R4 = floats(&.{ 0xbc23d70a, 0xbe230553 });
const B68_ROWS = [_]vs.Row{
    .{ .id = "r00", .vector = &B68_R0 },
    .{ .id = "r01", .vector = &B68_R1 },
    .{ .id = "r02", .vector = &B68_R2 },
    .{ .id = "r03", .vector = &B68_R3 },
    .{ .id = "r04", .vector = &B68_R4 },
};

const B69_Q = floats(&.{ 0xbe851eb8, 0xc0fdc28f, 0x00000000 });
const B69_R0 = floats(&.{ 0xc2c64ccd, 0xbf514db6, 0xbd4ccccd });
const B69_R1 = floats(&.{ 0xbe570a3d, 0xbf7ae148, 0x3f53b646 });
const B69_R2 = floats(&.{ 0xbf251eb8, 0x40f64dd3, 0xbf1b22d1 });
const B69_R3 = floats(&.{ 0xb9f12c28, 0xbf589e77, 0x409cc4a6 });
const B69_R4 = floats(&.{ 0x3f10624e, 0x3dcccccd, 0xba83126f });
const B69_R5 = floats(&.{ 0x3f05119d, 0x3e303afb, 0xb9de4c51 });
const B69_R6 = floats(&.{ 0x3b2f2d80, 0x3bba1f4b, 0xbf7e4f76 });
const B69_R7 = floats(&.{ 0x3c23d70a, 0x42695917, 0x4113d70a });
const B69_R8 = floats(&.{ 0x00000000, 0xbf733333, 0xbf3305ea });
const B69_R9 = floats(&.{ 0x80000000, 0xbf0d35a8, 0xc2be526f });
const B69_R10 = floats(&.{ 0x3f380bdd, 0x3f3868ba, 0x00000000 });
const B69_R11 = floats(&.{ 0xbfdef9db, 0x80000000, 0x3c23d70a });
const B69_ROWS = [_]vs.Row{
    .{ .id = "r00", .vector = &B69_R0 },
    .{ .id = "r01", .vector = &B69_R1 },
    .{ .id = "r02", .vector = &B69_R2 },
    .{ .id = "r03", .vector = &B69_R3 },
    .{ .id = "r04", .vector = &B69_R4 },
    .{ .id = "r05", .vector = &B69_R5 },
    .{ .id = "r06", .vector = &B69_R6 },
    .{ .id = "r07", .vector = &B69_R7 },
    .{ .id = "r08", .vector = &B69_R8 },
    .{ .id = "r09", .vector = &B69_R9 },
    .{ .id = "r10", .vector = &B69_R10 },
    .{ .id = "r11", .vector = &B69_R11 },
};

const B70_Q = floats(&.{ 0x3f6353f8, 0x38d1b717 });
const B70_R0 = floats(&.{ 0x00000000, 0xc1111326 });
const B70_R1 = floats(&.{ 0x80000000, 0x3f269fe0 });
const B70_R2 = floats(&.{ 0x3ed42c3d, 0xc2be386c });
const B70_R3 = floats(&.{ 0x3a62c12b, 0xc142147b });
const B70_R4 = floats(&.{ 0x80000000, 0xc0a570a4 });
const B70_R5 = floats(&.{ 0xbe6b5c3a, 0x00000000 });
const B70_R6 = floats(&.{ 0x80000000, 0xc2a8d460 });
const B70_R7 = floats(&.{ 0xbf45c28f, 0xc0b69e4d });
const B70_R8 = floats(&.{ 0x3b03126f, 0x3e570a3d });
const B70_R9 = floats(&.{ 0xc0a849ba, 0x3a03126f });
const B70_R10 = floats(&.{ 0x3a738822, 0xbf67ef9e });
const B70_R11 = floats(&.{ 0xbe26809d, 0x42c3ec08 });
const B70_ROWS = [_]vs.Row{
    .{ .id = "r00", .vector = &B70_R0 },
    .{ .id = "r01", .vector = &B70_R1 },
    .{ .id = "r02", .vector = &B70_R2 },
    .{ .id = "r03", .vector = &B70_R3 },
    .{ .id = "r04", .vector = &B70_R4 },
    .{ .id = "r05", .vector = &B70_R5 },
    .{ .id = "r06", .vector = &B70_R6 },
    .{ .id = "r07", .vector = &B70_R7 },
    .{ .id = "r08", .vector = &B70_R8 },
    .{ .id = "r09", .vector = &B70_R9 },
    .{ .id = "r10", .vector = &B70_R10 },
    .{ .id = "r11", .vector = &B70_R11 },
};

const B71_Q = floats(&.{ 0xba1d8c6d, 0xc2b48f24, 0xc05d7f99 });
const B71_R0 = floats(&.{ 0xba83126f, 0xbee538ef, 0xba378034 });
const B71_R1 = floats(&.{ 0x41e8d2f2, 0xc2ad2d1b, 0xbf30a3d7 });
const B71_R2 = floats(&.{ 0xbe9f99c4, 0xbeae147b, 0x3f45a1cb });
const B71_R3 = floats(&.{ 0x3f6147ae, 0xc0b851ec, 0xbee147ae });
const B71_R4 = floats(&.{ 0xbf727525, 0xbeeb0f28, 0xc0cfae14 });
const B71_ROWS = [_]vs.Row{
    .{ .id = "r00", .vector = &B71_R0 },
    .{ .id = "r01", .vector = &B71_R1 },
    .{ .id = "r02", .vector = &B71_R2 },
    .{ .id = "r03", .vector = &B71_R3 },
    .{ .id = "r04", .vector = &B71_R4 },
};

const B72_Q = floats(&.{ 0x00000000, 0x3f34357a });
const B72_R0 = floats(&.{ 0xc0ba6a7f, 0xc1b75d98 });
const B72_R1 = floats(&.{ 0xbf79374c, 0x3f598c7e });
const B72_R2 = floats(&.{ 0x40fb911b, 0x42522042 });
const B72_R3 = floats(&.{ 0xbf75e9e2, 0x425f49ba });
const B72_R4 = floats(&.{ 0x408e64c3, 0x405f3c9b });
const B72_R5 = floats(&.{ 0xbefcd35b, 0x3f70a3d7 });
const B72_R6 = floats(&.{ 0x00000000, 0x3ebae148 });
const B72_R7 = floats(&.{ 0xbec77f4a, 0x3fdd3261 });
const B72_R8 = floats(&.{ 0xbc8a71de, 0x3f6ac083 });
const B72_R9 = floats(&.{ 0x3f666666, 0xc221d620 });
const B72_R10 = floats(&.{ 0xc2051aeb, 0xc04edfa4 });
const B72_R11 = floats(&.{ 0x80000000, 0xbf0d14e4 });
const B72_ROWS = [_]vs.Row{
    .{ .id = "r00", .vector = &B72_R0 },
    .{ .id = "r01", .vector = &B72_R1 },
    .{ .id = "r02", .vector = &B72_R2 },
    .{ .id = "r03", .vector = &B72_R3 },
    .{ .id = "r04", .vector = &B72_R4 },
    .{ .id = "r05", .vector = &B72_R5 },
    .{ .id = "r06", .vector = &B72_R6 },
    .{ .id = "r07", .vector = &B72_R7 },
    .{ .id = "r08", .vector = &B72_R8 },
    .{ .id = "r09", .vector = &B72_R9 },
    .{ .id = "r10", .vector = &B72_R10 },
    .{ .id = "r11", .vector = &B72_R11 },
};

const B73_Q = floats(&.{ 0xbeef9db2, 0xc28a0419 });
const B73_R0 = floats(&.{ 0xbf570a3d, 0x3f547ae1 });
const B73_R1 = floats(&.{ 0x38d1b717, 0x3ee47497 });
const B73_R2 = floats(&.{ 0x411b3333, 0x3a83126f });
const B73_R3 = floats(&.{ 0xbdb851ec, 0x39766a55 });
const B73_R4 = floats(&.{ 0x3b449ba6, 0xbc03126f });
const B73_R5 = floats(&.{ 0x3f47ae14, 0x3f70a3d7 });
const B73_R6 = floats(&.{ 0x3c1d4952, 0x3e99999a });
const B73_R7 = floats(&.{ 0xba6410b6, 0x42c2420c });
const B73_R8 = floats(&.{ 0xc11bbf90, 0xbedb1e7e });
const B73_R9 = floats(&.{ 0x40f00831, 0x3b53e0bd });
const B73_R10 = floats(&.{ 0xc0c74396, 0xbea3d70a });
const B73_R11 = floats(&.{ 0xbe189375, 0x394c78ea });
const B73_ROWS = [_]vs.Row{
    .{ .id = "r00", .vector = &B73_R0 },
    .{ .id = "r01", .vector = &B73_R1 },
    .{ .id = "r02", .vector = &B73_R2 },
    .{ .id = "r03", .vector = &B73_R3 },
    .{ .id = "r04", .vector = &B73_R4 },
    .{ .id = "r05", .vector = &B73_R5 },
    .{ .id = "r06", .vector = &B73_R6 },
    .{ .id = "r07", .vector = &B73_R7 },
    .{ .id = "r08", .vector = &B73_R8 },
    .{ .id = "r09", .vector = &B73_R9 },
    .{ .id = "r10", .vector = &B73_R10 },
    .{ .id = "r11", .vector = &B73_R11 },
};

const B74_Q = floats(&.{ 0xb99d4952, 0x80000000 });
const B74_R0 = floats(&.{ 0x00000000, 0x3bac3223 });
const B74_R1 = floats(&.{ 0x42c7f852, 0xbeeb851f });
const B74_R2 = floats(&.{ 0xbf6b851f, 0x80000000 });
const B74_R3 = floats(&.{ 0xba83126f, 0xc08c624e });
const B74_R4 = floats(&.{ 0xc24c51ec, 0xc084e7d5 });
const B74_ROWS = [_]vs.Row{
    .{ .id = "r00", .vector = &B74_R0 },
    .{ .id = "r01", .vector = &B74_R1 },
    .{ .id = "r02", .vector = &B74_R2 },
    .{ .id = "r03", .vector = &B74_R3 },
    .{ .id = "r04", .vector = &B74_R4 },
};

const B75_Q = floats(&.{ 0x3a6bedfa, 0x80000000, 0xbe698aec, 0x425625bd, 0xbd75c28f, 0xbf59999a });
const B75_R0 = floats(&.{ 0x3cdd2f1b, 0x3ddd2f1b, 0xc09b4e92, 0xbec00d1b, 0x3f6fc127, 0x3951b717 });
const B75_R1 = floats(&.{ 0xb8d1b717, 0x3f51eb85, 0xbf7851ec, 0x3b03126f, 0x3e656042, 0x00000000 });
const B75_R2 = floats(&.{ 0xbc012381, 0x3f5eb852, 0xc2714083, 0x3c03126f, 0x3f5db22d, 0x3e19999a });
const B75_R3 = floats(&.{ 0xc2584e7b, 0x4194bc6a, 0xbf1205bc, 0xbf196abe, 0x3d5d54da, 0x40e2a98b });
const B75_R4 = floats(&.{ 0x3ecd4fdf, 0xbef0a3d7, 0x42b747ae, 0x3e46655a, 0xbf00691f, 0xbc23d70a });
const B75_R5 = floats(&.{ 0x3eda9fbe, 0xbb51b717, 0xbb9d4952, 0x423a7df4, 0x3be56042, 0x3a83126f });
const B75_R6 = floats(&.{ 0x3f0fdf3b, 0x3ee4ffeb, 0x40f85d27, 0x00000000, 0x3f63d70a, 0xbf7537c1 });
const B75_R7 = floats(&.{ 0x3f5126e9, 0x80000000, 0x80000000, 0xc2bf9eb8, 0x429d2858, 0x40cf12fb });
const B75_ROWS = [_]vs.Row{
    .{ .id = "r00", .vector = &B75_R0 },
    .{ .id = "r01", .vector = &B75_R1 },
    .{ .id = "r02", .vector = &B75_R2 },
    .{ .id = "r03", .vector = &B75_R3 },
    .{ .id = "r04", .vector = &B75_R4 },
    .{ .id = "r05", .vector = &B75_R5 },
    .{ .id = "r06", .vector = &B75_R6 },
    .{ .id = "r07", .vector = &B75_R7 },
};

const B76_Q = floats(&.{ 0xba49539c, 0xbf3f7cee, 0xbba0902e, 0xc2af1eb8 });
const B76_R0 = floats(&.{ 0x3e851eb8, 0xbe7ced91, 0x3a378034, 0xc1df47ae });
const B76_R1 = floats(&.{ 0x3e4eeb70, 0xc2921eb8, 0x3a378034, 0xbf6b851f });
const B76_R2 = floats(&.{ 0x4082978d, 0x3ab3f63c, 0xb9d1b717, 0xbf1d42c4 });
const B76_R3 = floats(&.{ 0x3f39f55a, 0xbf26e4c1, 0x3950aaa8, 0x3b5ed289 });
const B76_R4 = floats(&.{ 0x3e656042, 0x3fd7ced9, 0x3e79db23, 0xbe2b020c });
const B76_R5 = floats(&.{ 0x00000000, 0x4081db23, 0x3eed9168, 0xbeff212d });
const B76_R6 = floats(&.{ 0x3e6339c1, 0x42718b29, 0xbf378d50, 0x4245a3d7 });
const B76_R7 = floats(&.{ 0xbf4ed917, 0x40a70a3d, 0x4276f2ff, 0xc0c5f141 });
const B76_R8 = floats(&.{ 0x3bd77b7c, 0x3bb17050, 0x3f09ba5e, 0x00000000 });
const B76_R9 = floats(&.{ 0xbc1fc6da, 0xbf307f02, 0xbea449fd, 0x3f05f06f });
const B76_R10 = floats(&.{ 0x3f7f7cee, 0x3d78a090, 0x3c102de0, 0x40ad1eb8 });
const B76_R11 = floats(&.{ 0xbe495183, 0xbf2978d5, 0x428fff14, 0x80000000 });
const B76_ROWS = [_]vs.Row{
    .{ .id = "r00", .vector = &B76_R0 },
    .{ .id = "r01", .vector = &B76_R1 },
    .{ .id = "r02", .vector = &B76_R2 },
    .{ .id = "r03", .vector = &B76_R3 },
    .{ .id = "r04", .vector = &B76_R4 },
    .{ .id = "r05", .vector = &B76_R5 },
    .{ .id = "r06", .vector = &B76_R6 },
    .{ .id = "r07", .vector = &B76_R7 },
    .{ .id = "r08", .vector = &B76_R8 },
    .{ .id = "r09", .vector = &B76_R9 },
    .{ .id = "r10", .vector = &B76_R10 },
    .{ .id = "r11", .vector = &B76_R11 },
};

const B77_Q = floats(&.{ 0x42835b48, 0x42790a3d, 0x3f60f27c, 0xbe5f20a7 });
const B77_R0 = floats(&.{ 0xc278b87d, 0xbf451eb8, 0x3a83126f, 0xb8d1b717 });
const B77_R1 = floats(&.{ 0x3f77a787, 0xc26ceb85, 0x3e85a1cb, 0x80000000 });
const B77_R2 = floats(&.{ 0x39d1b717, 0xbf26a26e, 0xc1135c29, 0x39d1b717 });
const B77_R3 = floats(&.{ 0x4095a0f9, 0xbc20902e, 0xbaded289, 0x41e04f3b });
const B77_R4 = floats(&.{ 0x3c23d70a, 0xc2c0ecb9, 0x3f25a1cb, 0x3f60a106 });
const B77_R5 = floats(&.{ 0xbf19999a, 0xbc06594b, 0xbf3851ec, 0xc11e147b });
const B77_R6 = floats(&.{ 0x3ee1cac1, 0x4051eb85, 0xbf3ce704, 0x3e9182aa });
const B77_R7 = floats(&.{ 0x3f67279a, 0xc0af07c8, 0x425249ba, 0xc1d46666 });
const B77_ROWS = [_]vs.Row{
    .{ .id = "r00", .vector = &B77_R0 },
    .{ .id = "r01", .vector = &B77_R1 },
    .{ .id = "r02", .vector = &B77_R2 },
    .{ .id = "r03", .vector = &B77_R3 },
    .{ .id = "r04", .vector = &B77_R4 },
    .{ .id = "r05", .vector = &B77_R5 },
    .{ .id = "r06", .vector = &B77_R6 },
    .{ .id = "r07", .vector = &B77_R7 },
};

const B78_Q = floats(&.{ 0x4042a7ce, 0xbf6b851f, 0x3ee147ae });
const B78_R0 = floats(&.{ 0xbeb16873, 0xc18dafa3, 0xbad1b717 });
const B78_R1 = floats(&.{ 0x40c51eb8, 0x3b0a47ed, 0x3bc8c500 });
const B78_R2 = floats(&.{ 0x3f4d3922, 0x3d18a655, 0xbfe6809d });
const B78_R3 = floats(&.{ 0xbeb43958, 0xbeef1aa0, 0xbea3d70a });
const B78_R4 = floats(&.{ 0xc29cb333, 0xc28d245b, 0xb99d4952 });
const B78_ROWS = [_]vs.Row{
    .{ .id = "r00", .vector = &B78_R0 },
    .{ .id = "r01", .vector = &B78_R1 },
    .{ .id = "r02", .vector = &B78_R2 },
    .{ .id = "r03", .vector = &B78_R3 },
    .{ .id = "r04", .vector = &B78_R4 },
};

const B79_Q = floats(&.{ 0x00000000, 0x421dcac1, 0xba378034, 0xc29e851f });
const B79_R0 = floats(&.{ 0xc1f1016f, 0x00000000, 0x4286d917, 0xbf52e48f });
const B79_R1 = floats(&.{ 0x3f200000, 0x3a6bedfa, 0xbf26e579, 0x40b147ae });
const B79_R2 = floats(&.{ 0xbe96872b, 0xbc23d70a, 0x3ea529fe, 0x3b656042 });
const B79_R3 = floats(&.{ 0xbefd70a4, 0x39a06ea0, 0x3d257a78, 0xbbc49ba6 });
const B79_R4 = floats(&.{ 0x3a1d4952, 0xc08c2b6b, 0x41c5b941, 0x00000000 });
const B79_R5 = floats(&.{ 0xbf163886, 0x3e9d2f1b, 0xbd8b4396, 0xc2c0cac1 });
const B79_R6 = floats(&.{ 0x3b03126f, 0xc2394189, 0x3f2f2303, 0x00000000 });
const B79_R7 = floats(&.{ 0xbf6c51fc, 0x396f1349, 0xba83126f, 0xbec28f5c });
const B79_R8 = floats(&.{ 0xbe5fb507, 0x00000000, 0xb9a9de8b, 0x41ccd2f2 });
const B79_R9 = floats(&.{ 0x3f666666, 0x3cab367a, 0x42a6e666, 0xc2b1b333 });
const B79_R10 = floats(&.{ 0x3907442c, 0x415dac71, 0xc2c7820c, 0x42a1a45a });
const B79_R11 = floats(&.{ 0x3a5ed289, 0x3c18cc14, 0xbbf27bb3, 0x00000000 });
const B79_ROWS = [_]vs.Row{
    .{ .id = "r00", .vector = &B79_R0 },
    .{ .id = "r01", .vector = &B79_R1 },
    .{ .id = "r02", .vector = &B79_R2 },
    .{ .id = "r03", .vector = &B79_R3 },
    .{ .id = "r04", .vector = &B79_R4 },
    .{ .id = "r05", .vector = &B79_R5 },
    .{ .id = "r06", .vector = &B79_R6 },
    .{ .id = "r07", .vector = &B79_R7 },
    .{ .id = "r08", .vector = &B79_R8 },
    .{ .id = "r09", .vector = &B79_R9 },
    .{ .id = "r10", .vector = &B79_R10 },
    .{ .id = "r11", .vector = &B79_R11 },
};

const B80_Q = floats(&.{ 0xba306c44, 0xc0cf5c29 });
const B80_R0 = floats(&.{ 0xc0fa8f5c, 0x3e86cf42 });
const B80_R1 = floats(&.{ 0xc0debb82, 0x3a694ee4 });
const B80_R2 = floats(&.{ 0x3c23d70a, 0x3f286727 });
const B80_ROWS = [_]vs.Row{
    .{ .id = "d00", .vector = &B80_R0 },
    .{ .id = "d01", .vector = &B80_R1 },
    .{ .id = "d02", .vector = &B80_R2 },
};

const B81_Q = floats(&.{ 0x41078e97, 0x3a83126f, 0xbf540842, 0x3f87ae14, 0x00000000 });
const B81_R0 = floats(&.{ 0x41012ae0, 0xbf312589, 0x40c51eb8, 0xc1752bc5, 0xbf2e147b });
const B81_R1 = floats(&.{ 0xbba3d70a, 0x3f3d70a4, 0xbf7b33ca, 0x405d0e56, 0xc12bcbb2 });
const B81_R2 = floats(&.{ 0xc286eaac, 0xc0af33b7, 0xc0177176, 0x40931687, 0xc0a9dcc6 });
const B81_R3 = floats(&.{ 0xbf7de69b, 0x3e68c932, 0xbea872b0, 0x3f23810f, 0x3ef23a2a });
const B81_R4 = floats(&.{ 0xbf251d36, 0xbfe66666, 0x3b29ef52, 0x41038e57, 0xbe23d70a });
const B81_R5 = floats(&.{ 0xbe12b170, 0xc0f8dd2f, 0x00000000, 0x3ea5e354, 0x3dc1bda5 });
const B81_R6 = floats(&.{ 0x80000000, 0x80000000, 0xc27e0814, 0xbe78d4fe, 0xbec7ae14 });
const B81_R7 = floats(&.{ 0xbf6ed917, 0xbf6b851f, 0xbe53f7cf, 0xc0eeb852, 0x41fa786b });
const B81_R8 = floats(&.{ 0x3f48793e, 0x3c1374bc, 0x3f398fd6, 0x00000000, 0x3a03126f });
const B81_R9 = floats(&.{ 0x3c23d70a, 0x3ec56042, 0x3f18cee6, 0x00000000, 0x38d1b717 });
const B81_ROWS = [_]vs.Row{
    .{ .id = "d00", .vector = &B81_R0 },
    .{ .id = "d01", .vector = &B81_R1 },
    .{ .id = "d02", .vector = &B81_R2 },
    .{ .id = "d03", .vector = &B81_R3 },
    .{ .id = "d04", .vector = &B81_R4 },
    .{ .id = "d05", .vector = &B81_R5 },
    .{ .id = "d06", .vector = &B81_R6 },
    .{ .id = "d07", .vector = &B81_R7 },
    .{ .id = "d08", .vector = &B81_R8 },
    .{ .id = "d09", .vector = &B81_R9 },
};

const B82_Q = floats(&.{ 0xbee9422d, 0x3f4e8da8, 0x80000000 });
const B82_R0 = floats(&.{ 0x3f7f6944, 0xbf028f5c, 0x00000000 });
const B82_R1 = floats(&.{ 0x428ffae1, 0x3f7d42d5, 0xc29ed3f8 });
const B82_R2 = floats(&.{ 0xbecfc569, 0x41d03c36, 0x3f140581 });
const B82_R3 = floats(&.{ 0x3bb6e936, 0x3a83126f, 0xc0d47dac });
const B82_R4 = floats(&.{ 0x3f0ccccd, 0x3e9f62b7, 0xbbfebd0a });
const B82_R5 = floats(&.{ 0x3f124dd3, 0x00000000, 0x4104e83e });
const B82_R6 = floats(&.{ 0xbffc49ba, 0x3f0149b6, 0xbed81062 });
const B82_R7 = floats(&.{ 0xba1d4952, 0x3f14fece, 0xb99d4952 });
const B82_R8 = floats(&.{ 0xc09a3d71, 0xba51b717, 0x3f1abb66 });
const B82_R9 = floats(&.{ 0x42c70083, 0x3e051eb8, 0x00000000 });
const B82_ROWS = [_]vs.Row{
    .{ .id = "d00", .vector = &B82_R0 },
    .{ .id = "d01", .vector = &B82_R1 },
    .{ .id = "d02", .vector = &B82_R2 },
    .{ .id = "d03", .vector = &B82_R3 },
    .{ .id = "d04", .vector = &B82_R4 },
    .{ .id = "d05", .vector = &B82_R5 },
    .{ .id = "d06", .vector = &B82_R6 },
    .{ .id = "d07", .vector = &B82_R7 },
    .{ .id = "d08", .vector = &B82_R8 },
    .{ .id = "d09", .vector = &B82_R9 },
};

const B83_Q = floats(&.{ 0xbb77b9e0, 0xba334e77 });
const B83_R0 = floats(&.{ 0xbc23d70a, 0x3c03126f });
const B83_R1 = floats(&.{ 0xbec28f5c, 0xbf1b50b1 });
const B83_R2 = floats(&.{ 0xba1203a3, 0xbd75c28f });
const B83_R3 = floats(&.{ 0x4268e684, 0x3f9f06f7 });
const B83_R4 = floats(&.{ 0xbf3645a2, 0x3a378034 });
const B83_R5 = floats(&.{ 0xc2602618, 0x421e6282 });
const B83_R6 = floats(&.{ 0x3dccd078, 0x3e3126e9 });
const B83_R7 = floats(&.{ 0xbf1205bc, 0xbe45a1cb });
const B83_R8 = floats(&.{ 0x403d6d4c, 0x42c6e7f0 });
const B83_R9 = floats(&.{ 0xba83126f, 0x3e6872b0 });
const B83_ROWS = [_]vs.Row{
    .{ .id = "d00", .vector = &B83_R0 },
    .{ .id = "d01", .vector = &B83_R1 },
    .{ .id = "d02", .vector = &B83_R2 },
    .{ .id = "d03", .vector = &B83_R3 },
    .{ .id = "d04", .vector = &B83_R4 },
    .{ .id = "d05", .vector = &B83_R5 },
    .{ .id = "d06", .vector = &B83_R6 },
    .{ .id = "d07", .vector = &B83_R7 },
    .{ .id = "d08", .vector = &B83_R8 },
    .{ .id = "d09", .vector = &B83_R9 },
};

const B84_Q = floats(&.{ 0x3a51b717, 0x3e9eb852, 0xbedc28f6 });
const B84_R0 = floats(&.{ 0xbf3db22d, 0x3f5ed917, 0xc2310b92 });
const B84_R1 = floats(&.{ 0x3a4fe154, 0x39ddc619, 0x3e502de0 });
const B84_R2 = floats(&.{ 0xbe8a3d71, 0x40c051ec, 0x4086a4a9 });
const B84_R3 = floats(&.{ 0xbced9168, 0x3d99999a, 0x4033b646 });
const B84_R4 = floats(&.{ 0xba83126f, 0x3dec3eb8, 0xbe666666 });
const B84_R5 = floats(&.{ 0xc29a4543, 0x3eb1a9fc, 0x3f3e76c9 });
const B84_R6 = floats(&.{ 0x3d8d4fdf, 0x3c0240b8, 0xbd27ef9e });
const B84_R7 = floats(&.{ 0xbe303afb, 0xbeb33333, 0xbf74bc6a });
const B84_R8 = floats(&.{ 0x4236ea1e, 0xc27ca8f6, 0x80000000 });
const B84_R9 = floats(&.{ 0x80000000, 0xc2a50f1b, 0xbb9d7343 });
const B84_ROWS = [_]vs.Row{
    .{ .id = "d00", .vector = &B84_R0 },
    .{ .id = "d01", .vector = &B84_R1 },
    .{ .id = "d02", .vector = &B84_R2 },
    .{ .id = "d03", .vector = &B84_R3 },
    .{ .id = "d04", .vector = &B84_R4 },
    .{ .id = "d05", .vector = &B84_R5 },
    .{ .id = "d06", .vector = &B84_R6 },
    .{ .id = "d07", .vector = &B84_R7 },
    .{ .id = "d08", .vector = &B84_R8 },
    .{ .id = "d09", .vector = &B84_R9 },
};

const B85_Q = floats(&.{ 0x3f7e2eb2, 0xc2358f5c });
const B85_R0 = floats(&.{ 0x3b51b717, 0xc03b53ce });
const B85_R1 = floats(&.{ 0x3f758106, 0x3f08a82a });
const B85_R2 = floats(&.{ 0xbd6d9168, 0x3f67ae14 });
const B85_R3 = floats(&.{ 0x42432f1b, 0xbf4e874d });
const B85_R4 = floats(&.{ 0x00000000, 0xc0d87ae1 });
const B85_R5 = floats(&.{ 0x3f8dd2f2, 0xbf3d70a4 });
const B85_R6 = floats(&.{ 0x3f05e354, 0x3b548883 });
const B85_R7 = floats(&.{ 0xbe30068e, 0x00000000 });
const B85_R8 = floats(&.{ 0xbd8f5c29, 0xbe6b851f });
const B85_R9 = floats(&.{ 0x3c23d70a, 0xbabb9064 });
const B85_ROWS = [_]vs.Row{
    .{ .id = "d00", .vector = &B85_R0 },
    .{ .id = "d01", .vector = &B85_R1 },
    .{ .id = "d02", .vector = &B85_R2 },
    .{ .id = "d03", .vector = &B85_R3 },
    .{ .id = "d04", .vector = &B85_R4 },
    .{ .id = "d05", .vector = &B85_R5 },
    .{ .id = "d06", .vector = &B85_R6 },
    .{ .id = "d07", .vector = &B85_R7 },
    .{ .id = "d08", .vector = &B85_R8 },
    .{ .id = "d09", .vector = &B85_R9 },
};

const B86_Q = floats(&.{ 0xb914e5d6, 0x4121ced9, 0xbdd38ef3 });
const B86_R0 = floats(&.{ 0x426ecd9f, 0x3f0963cc, 0xbf310310 });
const B86_R1 = floats(&.{ 0x80000000, 0x3e2e147b, 0x3b03126f });
const B86_R2 = floats(&.{ 0xbff89375, 0x3f2e5604, 0xb8d1b717 });
const B86_R3 = floats(&.{ 0x80000000, 0xb951b717, 0xbf24dd2f });
const B86_R4 = floats(&.{ 0x40f9f905, 0xbdc76189, 0xbb26dacb });
const B86_R5 = floats(&.{ 0x3efc9eed, 0xbf589375, 0x3f6147ae });
const B86_R6 = floats(&.{ 0xbc03126f, 0xba83126f, 0xbf1e2824 });
const B86_R7 = floats(&.{ 0xc1cae354, 0x3f224dd3, 0x40470a3d });
const B86_R8 = floats(&.{ 0x3a83126f, 0xb951b717, 0xbf3126e9 });
const B86_R9 = floats(&.{ 0x4074ed91, 0xbdced917, 0xb9d1b717 });
const B86_ROWS = [_]vs.Row{
    .{ .id = "d00", .vector = &B86_R0 },
    .{ .id = "d01", .vector = &B86_R1 },
    .{ .id = "d02", .vector = &B86_R2 },
    .{ .id = "d03", .vector = &B86_R3 },
    .{ .id = "d04", .vector = &B86_R4 },
    .{ .id = "d05", .vector = &B86_R5 },
    .{ .id = "d06", .vector = &B86_R6 },
    .{ .id = "d07", .vector = &B86_R7 },
    .{ .id = "d08", .vector = &B86_R8 },
    .{ .id = "d09", .vector = &B86_R9 },
};

const B87_Q = floats(&.{ 0xc0373eab, 0x3ee7ef9e });
const B87_R0 = floats(&.{ 0x80000000, 0x40c9d220 });
const B87_R1 = floats(&.{ 0x3c0ce704, 0xb951b717 });
const B87_R2 = floats(&.{ 0x3c23d70a, 0x3d02a993 });
const B87_R3 = floats(&.{ 0x00000000, 0x3c04b5dd });
const B87_R4 = floats(&.{ 0x3a83126f, 0xbc23d70a });
const B87_R5 = floats(&.{ 0x42277924, 0xbf2d0e56 });
const B87_ROWS = [_]vs.Row{
    .{ .id = "d00", .vector = &B87_R0 },
    .{ .id = "d01", .vector = &B87_R1 },
    .{ .id = "d02", .vector = &B87_R2 },
    .{ .id = "d03", .vector = &B87_R3 },
    .{ .id = "d04", .vector = &B87_R4 },
    .{ .id = "d05", .vector = &B87_R5 },
};

const B88_Q = floats(&.{ 0xbf2f9db2, 0x40d7a52b, 0x42381eb8, 0x00000000, 0x40f32fcd });
const B88_R0 = floats(&.{ 0xc2ae46cf, 0x3c160fa1, 0x3f0cbea5, 0x3ed0ea3a, 0xbe83d70a });
const B88_R1 = floats(&.{ 0x80000000, 0xbe5c28f6, 0xbef58106, 0x3c07fcb9, 0xc1e0e148 });
const B88_R2 = floats(&.{ 0x3ec624dd, 0xbf547ae1, 0xbf79db23, 0xba83126f, 0xbf68b439 });
const B88_R3 = floats(&.{ 0xbd371759, 0x80000000, 0x3a83126f, 0xba03126f, 0xc2bd86f7 });
const B88_R4 = floats(&.{ 0xc1ac22d1, 0x3f46e979, 0x3ba3400c, 0xbf19999a, 0x3c23d70a });
const B88_R5 = floats(&.{ 0x3f051eb8, 0xbed6872b, 0xbf5cd9e8, 0x3eb851ec, 0x405a9931 });
const B88_R6 = floats(&.{ 0x3f6b851f, 0xc292e560, 0x3d978d50, 0x3be56042, 0xbf6b851f });
const B88_R7 = floats(&.{ 0xbf45e6bc, 0xbe9b573f, 0x3a1528f2, 0x3f63126f, 0x00000000 });
const B88_R8 = floats(&.{ 0x3eeb5c3a, 0xc0c9e7dc, 0x3f2e147b, 0x3a83126f, 0x80000000 });
const B88_R9 = floats(&.{ 0xc2b44ccd, 0x3d0ca0c3, 0xbe6b851f, 0x42ada5e3, 0x413b3f7d });
const B88_ROWS = [_]vs.Row{
    .{ .id = "d00", .vector = &B88_R0 },
    .{ .id = "d01", .vector = &B88_R1 },
    .{ .id = "d02", .vector = &B88_R2 },
    .{ .id = "d03", .vector = &B88_R3 },
    .{ .id = "d04", .vector = &B88_R4 },
    .{ .id = "d05", .vector = &B88_R5 },
    .{ .id = "d06", .vector = &B88_R6 },
    .{ .id = "d07", .vector = &B88_R7 },
    .{ .id = "d08", .vector = &B88_R8 },
    .{ .id = "d09", .vector = &B88_R9 },
};

const B89_Q = floats(&.{ 0x3f7851ec, 0x80000000, 0x3f54b5aa });
const B89_R0 = floats(&.{ 0x3f4ab325, 0x3f2fd8ae, 0xc1a3dd2f });
const B89_R1 = floats(&.{ 0x40f92474, 0x00000000, 0x3d01d7dc });
const B89_R2 = floats(&.{ 0x3fec1bda, 0xc25d27d5, 0xc0e334d7 });
const B89_ROWS = [_]vs.Row{
    .{ .id = "d00", .vector = &B89_R0 },
    .{ .id = "d01", .vector = &B89_R1 },
    .{ .id = "d02", .vector = &B89_R2 },
};

const B90_Q = floats(&.{ 0x80000000, 0xbb449ba6 });
const B90_R0 = floats(&.{ 0x3f6645a2, 0x3a6bedfa });
const B90_R1 = floats(&.{ 0xbf78d4fe, 0x3d6a4229 });
const B90_R2 = floats(&.{ 0x3fa0624e, 0x3ee45a1d });
const B90_R3 = floats(&.{ 0xbea8f5c3, 0x3a1f6230 });
const B90_R4 = floats(&.{ 0x4044ac08, 0xc250cccd });
const B90_R5 = floats(&.{ 0xc1b7c8c4, 0x3e851eb8 });
const B90_ROWS = [_]vs.Row{
    .{ .id = "d00", .vector = &B90_R0 },
    .{ .id = "d01", .vector = &B90_R1 },
    .{ .id = "d02", .vector = &B90_R2 },
    .{ .id = "d03", .vector = &B90_R3 },
    .{ .id = "d04", .vector = &B90_R4 },
    .{ .id = "d05", .vector = &B90_R5 },
};

const B91_Q = floats(&.{ 0x3e8f5c29, 0xc289f4bc, 0x3efb645a, 0xc04d9168, 0x3a378034 });
const B91_R0 = floats(&.{ 0x3b0f3238, 0x80000000, 0xbf010cb3, 0x3ee4d76b, 0xc21ab74c });
const B91_R1 = floats(&.{ 0xba83126f, 0xbe3837b5, 0x3ea1a36e, 0x3a3aa583, 0x3f54a8c1 });
const B91_R2 = floats(&.{ 0x3f266666, 0xbf51eb85, 0xbf160a31, 0x3f3126e9, 0xbeea3055 });
const B91_ROWS = [_]vs.Row{
    .{ .id = "d00", .vector = &B91_R0 },
    .{ .id = "d01", .vector = &B91_R1 },
    .{ .id = "d02", .vector = &B91_R2 },
};

const B92_Q = floats(&.{ 0x4111999a, 0x404e147b, 0x3a52806b, 0xbf4f9724, 0xbf1c28f6 });
const B92_R0 = floats(&.{ 0x413c98ae, 0x3f42e48f, 0x00000000, 0x3eb2b021, 0x3ab78034 });
const B92_R1 = floats(&.{ 0x3fb84146, 0xbf232a7c, 0x80000000, 0xc11f5c29, 0x3e851eb8 });
const B92_R2 = floats(&.{ 0x3c42f838, 0x3a734507, 0x3a3ae89f, 0x407cfdf4, 0xc101eb85 });
const B92_ROWS = [_]vs.Row{
    .{ .id = "d00", .vector = &B92_R0 },
    .{ .id = "d01", .vector = &B92_R1 },
    .{ .id = "d02", .vector = &B92_R2 },
};

const B93_Q = floats(&.{ 0x3f7d423e, 0x80000000, 0x00000000, 0x42866148, 0xbebd70a4 });
const B93_R0 = floats(&.{ 0xba51b717, 0xbf01eb85, 0xc1a12f1b, 0xbe0f5c29, 0xbea3d70a });
const B93_R1 = floats(&.{ 0x3a03126f, 0x3f2b851f, 0xba52806b, 0x40d20ebf, 0xbedac711 });
const B93_R2 = floats(&.{ 0xba378034, 0xc1088fc5, 0xc2c7b375, 0x00000000, 0x00000000 });
const B93_R3 = floats(&.{ 0xc22fbc6a, 0x3af2e05d, 0xc28df5c3, 0xc2ad1683, 0xbf0569c2 });
const B93_R4 = floats(&.{ 0xc068f5c3, 0xbf3d70a4, 0x3f333333, 0xbe5a5615, 0xc016f007 });
const B93_R5 = floats(&.{ 0xbf3d70a4, 0x3be8a71e, 0x3f538ca8, 0xbf6147ae, 0x408554ca });
const B93_R6 = floats(&.{ 0xc0ddc28f, 0x3c23d70a, 0xbd8f5c29, 0x41c476c9, 0xbe16b767 });
const B93_R7 = floats(&.{ 0xbee9044f, 0xbf2e147b, 0xbf67fcb9, 0x409b851f, 0xbec28f5c });
const B93_R8 = floats(&.{ 0xbef0a3d7, 0x3a267621, 0x3d2c0831, 0xc00e48bb, 0xbf64dd2f });
const B93_R9 = floats(&.{ 0x80000000, 0x41fb24dd, 0xbf428f5c, 0x3a61b4bb, 0x424399ce });
const B93_ROWS = [_]vs.Row{
    .{ .id = "d00", .vector = &B93_R0 },
    .{ .id = "d01", .vector = &B93_R1 },
    .{ .id = "d02", .vector = &B93_R2 },
    .{ .id = "d03", .vector = &B93_R3 },
    .{ .id = "d04", .vector = &B93_R4 },
    .{ .id = "d05", .vector = &B93_R5 },
    .{ .id = "d06", .vector = &B93_R6 },
    .{ .id = "d07", .vector = &B93_R7 },
    .{ .id = "d08", .vector = &B93_R8 },
    .{ .id = "d09", .vector = &B93_R9 },
};

const B94_Q = floats(&.{ 0x00000000, 0xba5cfcc6, 0xbef404ea });
const B94_R0 = floats(&.{ 0xbf0d9168, 0xbb03126f, 0xbf202de0 });
const B94_R1 = floats(&.{ 0x3a1d4952, 0x415d43fe, 0x3f05a1cb });
const B94_R2 = floats(&.{ 0x80000000, 0x3a03126f, 0xc24547ae });
const B94_ROWS = [_]vs.Row{
    .{ .id = "d00", .vector = &B94_R0 },
    .{ .id = "d01", .vector = &B94_R1 },
    .{ .id = "d02", .vector = &B94_R2 },
};

const B95_Q = floats(&.{ 0x80000000, 0xbb03126f, 0x3ebef9db, 0xc2167ae1, 0xc089448b });
const B95_R0 = floats(&.{ 0x00000000, 0x3f20a644, 0x406db22d, 0xbf1eb852, 0xc0531412 });
const B95_R1 = floats(&.{ 0x411ba5e3, 0xc00810e4, 0xc15147ae, 0x415428f6, 0xc0219a95 });
const B95_R2 = floats(&.{ 0xbcebedfa, 0x4282624e, 0xc2a3526f, 0x3e3fe436, 0xc10c66c9 });
const B95_R3 = floats(&.{ 0x3f5f3b64, 0x3a83126f, 0xbf76b26c, 0xc2511eb8, 0x3c03126f });
const B95_R4 = floats(&.{ 0x3f3851ec, 0xb9b45ae6, 0x3c20902e, 0xbb89a027, 0xc0f20577 });
const B95_R5 = floats(&.{ 0x3ee5cc85, 0x3f726e98, 0x3e59e83e, 0x38734507, 0x3b2fb3b7 });
const B95_ROWS = [_]vs.Row{
    .{ .id = "d00", .vector = &B95_R0 },
    .{ .id = "d01", .vector = &B95_R1 },
    .{ .id = "d02", .vector = &B95_R2 },
    .{ .id = "d03", .vector = &B95_R3 },
    .{ .id = "d04", .vector = &B95_R4 },
    .{ .id = "d05", .vector = &B95_R5 },
};

const B96_Q = floats(&.{ 0x42ba3d71, 0x3f42d0e5, 0x4294eb02, 0x409669ad, 0x40cf0a3d });
const B96_R0 = floats(&.{ 0xc2503f31, 0x42b7bf7d, 0x3e6b851f, 0x42bfda1d, 0x42a4c48a });
const B96_R1 = floats(&.{ 0x429b4f9d, 0x3e153155, 0xc28ff5c3, 0xc0806b51, 0x41e871ae });
const B96_R2 = floats(&.{ 0xbe84816f, 0x00000000, 0xbd75c28f, 0xbf1df3b6, 0x00000000 });
const B96_ROWS = [_]vs.Row{
    .{ .id = "d00", .vector = &B96_R0 },
    .{ .id = "d01", .vector = &B96_R1 },
    .{ .id = "d02", .vector = &B96_R2 },
};

const B97_Q = floats(&.{ 0x3f124745, 0x3f144d01 });
const B97_R0 = floats(&.{ 0x3f733333, 0xbdb6cdf2 });
const B97_R1 = floats(&.{ 0x3f666666, 0xbe800000 });
const B97_R2 = floats(&.{ 0x3a83126f, 0x411af213 });
const B97_ROWS = [_]vs.Row{
    .{ .id = "d00", .vector = &B97_R0 },
    .{ .id = "d01", .vector = &B97_R1 },
    .{ .id = "d02", .vector = &B97_R2 },
};

const B98_Q = floats(&.{ 0x3f800000, 0x3f800000 });
const B98_R0 = floats(&.{ 0x42c80000, 0x42c80000 });
const B98_R1 = floats(&.{ 0x41200000, 0x41200000 });
const B98_R2 = floats(&.{ 0x3f800000, 0x3f800000 });
const B98_R3 = floats(&.{ 0xc2480000, 0xc2480000 });
const B98_ROWS = [_]vs.Row{
    .{ .id = "a", .vector = &B98_R0 },
    .{ .id = "b", .vector = &B98_R1 },
    .{ .id = "c", .vector = &B98_R2 },
    .{ .id = "d", .vector = &B98_R3 },
};

const B99_Q = floats(&.{ 0x00000000, 0x00000000 });
const B99_R0 = floats(&.{ 0x3f800000, 0x3f800000 });
const B99_R1 = floats(&.{ 0x42480000, 0x42480000 });
const B99_R2 = floats(&.{ 0xc2c80000, 0x40400000 });
const B99_ROWS = [_]vs.Row{
    .{ .id = "a", .vector = &B99_R0 },
    .{ .id = "b", .vector = &B99_R1 },
    .{ .id = "c", .vector = &B99_R2 },
};

const BOT05 = [_]Case{
    .{ .name = "TIE-01", .metric = .dot, .k = 2, .q = &B0_Q, .rows = &B0_ROWS, .k_effective = 2, .want = &.{ .{ .row = 2, .label = 0x401a000000000000 }, .{ .row = 1, .label = 0x4008000000000000 } } },
    .{ .name = "TIE-02", .metric = .dot, .k = 1, .q = &B1_Q, .rows = &B1_ROWS, .k_effective = 1, .want = &.{.{ .row = 1, .label = 0x4038000000000000 }} },
    .{ .name = "TIE-03", .metric = .dot, .k = 2, .q = &B2_Q, .rows = &B2_ROWS, .k_effective = 2, .want = &.{ .{ .row = 2, .label = 0x3fd3333338000000 }, .{ .row = 1, .label = 0x3fd3333338000000 } } },
    .{ .name = "TIE-04", .metric = .dot, .k = 3, .q = &B3_Q, .rows = &B3_ROWS, .k_effective = 3, .want = &.{ .{ .row = 0, .label = 0x3ff0000000000000 }, .{ .row = 4, .label = 0x0000000000000000 }, .{ .row = 3, .label = 0x0000000000000000 } } },
    .{ .name = "TIE-05", .metric = .squared_l2, .k = 2, .q = &B4_Q, .rows = &B4_ROWS, .k_effective = 2, .want = &.{ .{ .row = 1, .label = 0x3ff0000000000000 }, .{ .row = 0, .label = 0x3ff0000000000000 } } },
    .{ .name = "TIE-06", .metric = .squared_l2, .k = 1, .q = &B5_Q, .rows = &B5_ROWS, .k_effective = 1, .want = &.{.{ .row = 1, .label = 0x4000000000000000 }} },
    .{ .name = "TIE-07", .metric = .squared_l2, .k = 2, .q = &B6_Q, .rows = &B6_ROWS, .k_effective = 2, .want = &.{ .{ .row = 2, .label = 0x3ff7333331333333 }, .{ .row = 1, .label = 0x3ff7333331333333 } } },
    .{ .name = "TIE-08", .metric = .squared_l2, .k = 3, .q = &B7_Q, .rows = &B7_ROWS, .k_effective = 3, .want = &.{ .{ .row = 0, .label = 0x0000000000000000 }, .{ .row = 4, .label = 0x4000000000000000 }, .{ .row = 3, .label = 0x4000000000000000 } } },
    .{ .name = "TIE-09", .metric = .cosine, .k = 2, .q = &B8_Q, .rows = &B8_ROWS, .k_effective = 2, .want = &.{ .{ .row = 2, .label = 0x3fee95bddc154019 }, .{ .row = 1, .label = 0x3fee5b9d136c6d96 } } },
    .{ .name = "TIE-10", .metric = .cosine, .k = 1, .q = &B9_Q, .rows = &B9_ROWS, .k_effective = 1, .want = &.{.{ .row = 1, .label = 0x3feeb851eb851eb8 }} },
    .{ .name = "TIE-11", .metric = .cosine, .k = 2, .q = &B10_Q, .rows = &B10_ROWS, .k_effective = 2, .want = &.{ .{ .row = 2, .label = 0x3fee5b9d136c6d96 }, .{ .row = 1, .label = 0x3fee5b9d136c6d96 } } },
    .{ .name = "TIE-12", .metric = .cosine, .k = 3, .q = &B11_Q, .rows = &B11_ROWS, .k_effective = 3, .want = &.{ .{ .row = 0, .label = 0x3ff0000000000000 }, .{ .row = 4, .label = 0x0000000000000000 }, .{ .row = 3, .label = 0x0000000000000000 } } },
    .{ .name = "TIE-13", .metric = .squared_l2, .k = 2, .q = &B12_Q, .rows = &B12_ROWS, .k_effective = 2, .want = &.{ .{ .row = 1, .label = 0x4039000000000000 }, .{ .row = 0, .label = 0x4039000000000000 } } },
    .{ .name = "TIE-14", .metric = .dot, .k = 2, .q = &B13_Q, .rows = &B13_ROWS, .k_effective = 2, .want = &.{ .{ .row = 1, .label = 0x0000000000000000 }, .{ .row = 0, .label = 0x0000000000000000 } } },
    .{ .name = "TIE-15", .metric = .dot, .k = 2, .q = &B14_Q, .rows = &B14_ROWS, .k_effective = 2, .want = &.{ .{ .row = 1, .label = 0x4000000000000000 }, .{ .row = 2, .label = 0x4000000000000000 } } },
    .{ .name = "KN-01", .metric = .dot, .k = 10, .q = &B15_Q, .rows = &B15_ROWS, .k_effective = 3, .want = &.{ .{ .row = 0, .label = 0x3ff0000000000000 }, .{ .row = 2, .label = 0xbfd0000000000000 }, .{ .row = 1, .label = 0xc000000000000000 } } },
    .{ .name = "KN-02", .metric = .dot, .k = 3, .q = &B16_Q, .rows = &B16_ROWS, .k_effective = 0, .want = &.{} },
    .{ .name = "KN-03", .metric = .dot, .k = 16, .q = &B17_Q, .rows = &B17_ROWS, .k_effective = 1, .want = &.{.{ .row = 0, .label = 0xbfd8000000000000 }} },
    .{ .name = "KN-04", .metric = .squared_l2, .k = 10, .q = &B18_Q, .rows = &B18_ROWS, .k_effective = 3, .want = &.{ .{ .row = 2, .label = 0x4016800000000000 }, .{ .row = 1, .label = 0x4024800000000000 }, .{ .row = 0, .label = 0x402a000000000000 } } },
    .{ .name = "KN-05", .metric = .squared_l2, .k = 3, .q = &B19_Q, .rows = &B19_ROWS, .k_effective = 0, .want = &.{} },
    .{ .name = "KN-06", .metric = .squared_l2, .k = 16, .q = &B20_Q, .rows = &B20_ROWS, .k_effective = 1, .want = &.{.{ .row = 0, .label = 0x3ff9000000000000 }} },
    .{ .name = "KN-07", .metric = .cosine, .k = 10, .q = &B21_Q, .rows = &B21_ROWS, .k_effective = 3, .want = &.{ .{ .row = 0, .label = 0x3fc21a1851ff630a }, .{ .row = 2, .label = 0xbfd43d136248490f }, .{ .row = 1, .label = 0xbfe999999999999a } } },
    .{ .name = "KN-08", .metric = .cosine, .k = 3, .q = &B22_Q, .rows = &B22_ROWS, .k_effective = 0, .want = &.{} },
    .{ .name = "KN-09", .metric = .cosine, .k = 16, .q = &B23_Q, .rows = &B23_ROWS, .k_effective = 1, .want = &.{.{ .row = 0, .label = 0xbff0000000000000 }} },
    .{ .name = "KN-10", .metric = .dot, .k = 3, .q = &B24_Q, .rows = &B24_ROWS, .k_effective = 3, .want = &.{ .{ .row = 0, .label = 0x4008000000000000 }, .{ .row = 1, .label = 0x4008000000000000 }, .{ .row = 2, .label = 0x4008000000000000 } } },
    .{ .name = "KN-11", .metric = .dot, .k = 0, .q = &B25_Q, .rows = &B25_ROWS, .err = error.InvalidInput },
    .{ .name = "ZN-01", .metric = .cosine, .k = 2, .q = &B26_Q, .rows = &B26_ROWS, .err = error.ZeroNorm },
    .{ .name = "ZN-02", .metric = .cosine, .k = 2, .q = &B27_Q, .rows = &B27_ROWS, .err = error.ZeroNorm },
    .{ .name = "ZN-03", .metric = .cosine, .k = 2, .q = &B28_Q, .rows = &B28_ROWS, .err = error.ZeroNorm },
    .{ .name = "ZN-04", .metric = .cosine, .k = 2, .q = &B29_Q, .rows = &B29_ROWS, .err = error.ZeroNorm },
    .{ .name = "ZN-05", .metric = .cosine, .k = 1, .q = &B30_Q, .rows = &B30_ROWS, .err = error.ZeroNorm },
    .{ .name = "ZN-06", .metric = .cosine, .k = 2, .q = &B31_Q, .rows = &B31_ROWS, .k_effective = 2, .want = &.{ .{ .row = 0, .label = 0x3ff0000000000000 }, .{ .row = 1, .label = 0x3fe6a09e667f3bcd } } },
    .{ .name = "ZN-07", .metric = .dot, .k = 2, .q = &B32_Q, .rows = &B32_ROWS, .k_effective = 2, .want = &.{ .{ .row = 0, .label = 0x0000000000000000 }, .{ .row = 1, .label = 0x0000000000000000 } } },
    .{ .name = "ZN-08", .metric = .dot, .k = 2, .q = &B33_Q, .rows = &B33_ROWS, .k_effective = 2, .want = &.{ .{ .row = 2, .label = 0x3ff0000000000000 }, .{ .row = 0, .label = 0x0000000000000000 } } },
    .{ .name = "ZN-09", .metric = .squared_l2, .k = 2, .q = &B34_Q, .rows = &B34_ROWS, .k_effective = 2, .want = &.{ .{ .row = 2, .label = 0x0000000000000000 }, .{ .row = 1, .label = 0x3ff0000000000000 } } },
    .{ .name = "ZN-10", .metric = .squared_l2, .k = 2, .q = &B35_Q, .rows = &B35_ROWS, .k_effective = 2, .want = &.{ .{ .row = 0, .label = 0x4000000000000000 }, .{ .row = 1, .label = 0x4000000000000000 } } },
    .{ .name = "REF-02", .metric = .dot, .k = 1, .q = &B36_Q, .rows = &B36_ROWS, .k_effective = 1, .want = &.{.{ .row = 0, .label = 0x47efffffe0000000 }} },
    .{ .name = "REF-05", .metric = .squared_l2, .k = 1, .q = &B37_Q, .rows = &B37_ROWS, .err = error.DimensionMismatch },
    .{ .name = "REF-06", .metric = .dot, .k = 1, .q = &B38_Q, .rows = &B38_ROWS, .err = error.InvalidInput },
    .{ .name = "REF-07", .metric = .dot, .k = 1, .q = &B39_Q, .rows = &B39_ROWS, .err = error.InvalidCandidate },
    .{ .name = "REF-08", .metric = .dot, .k = 1, .q = &B40_Q, .rows = &B40_ROWS, .err = error.InvalidCandidate },
    .{ .name = "REF-10", .metric = .cosine, .k = 1, .q = &B41_Q, .rows = &B41_ROWS, .err = error.ZeroNorm },
    .{ .name = "LAB-01", .metric = .cosine, .k = 3, .q = &B42_Q, .rows = &B42_ROWS, .k_effective = 3, .want = &.{ .{ .row = 1, .label = 0x3feecac173f0552f }, .{ .row = 0, .label = 0x0000000000000000 }, .{ .row = 2, .label = 0xbfd5555555555555 } } },
    .{ .name = "LAB-02", .metric = .dot, .k = 2, .q = &B43_Q, .rows = &B43_ROWS, .k_effective = 2, .want = &.{ .{ .row = 0, .label = 0x2d60000000000000 }, .{ .row = 1, .label = 0x2d60000000000000 } } },
    .{ .name = "LAB-03", .metric = .squared_l2, .k = 2, .q = &B44_Q, .rows = &B44_ROWS, .k_effective = 2, .want = &.{ .{ .row = 2, .label = 0x0000000000000000 }, .{ .row = 1, .label = 0x4ffff268f1afb080 } } },
    .{ .name = "LAB-04", .metric = .dot, .k = 1, .q = &B45_Q, .rows = &B45_ROWS, .k_effective = 1, .want = &.{.{ .row = 0, .label = 0x3ff0000020000000 }} },
    .{ .name = "LAB-05", .metric = .cosine, .k = 2, .q = &B46_Q, .rows = &B46_ROWS, .k_effective = 2, .want = &.{ .{ .row = 0, .label = 0x3ff0000000000000 }, .{ .row = 1, .label = 0x3fefffffffffffff } } },
    .{ .name = "MISS-01", .metric = .dot, .k = 1, .q = &B47_Q, .rows = &B47_ROWS, .k_effective = 1, .want = &.{.{ .row = 1, .label = 0x3f6ff2e480000000 }} },
    .{ .name = "MISS-02", .metric = .squared_l2, .k = 1, .q = &B48_Q, .rows = &B48_ROWS, .k_effective = 1, .want = &.{.{ .row = 1, .label = 0x3ece486a1193fc80 }} },
    .{ .name = "MISS-03", .metric = .cosine, .k = 1, .q = &B49_Q, .rows = &B49_ROWS, .k_effective = 1, .want = &.{.{ .row = 1, .label = 0x3f8c772ee9d8cc1e }} },
    .{ .name = "MISS-04", .metric = .dot, .k = 3, .q = &B50_Q, .rows = &B50_ROWS, .k_effective = 3, .want = &.{ .{ .row = 5, .label = 0x3f6ff2e480000000 }, .{ .row = 4, .label = 0x3f689374c0000000 }, .{ .row = 3, .label = 0x3f647ae140000000 } } },
    .{ .name = "MISS-05", .metric = .squared_l2, .k = 3, .q = &B51_Q, .rows = &B51_ROWS, .k_effective = 3, .want = &.{ .{ .row = 5, .label = 0x3e45799735920000 }, .{ .row = 4, .label = 0x3eb0c6f7fcfc4000 }, .{ .row = 3, .label = 0x3ec2dfd6fc9bc800 } } },
    .{ .name = "MISS-06", .metric = .cosine, .k = 3, .q = &B52_Q, .rows = &B52_ROWS, .k_effective = 3, .want = &.{ .{ .row = 5, .label = 0x3f7411fb0edf0167 }, .{ .row = 4, .label = 0x3f706248799e9600 }, .{ .row = 3, .label = 0x3f6cac0160405582 } } },
    .{ .name = "MISS-07", .metric = .dot, .k = 1, .q = &B53_Q, .rows = &B53_ROWS, .k_effective = 1, .want = &.{.{ .row = 1, .label = 0x3fe8000000000000 }} },
    .{ .name = "MISS-08", .metric = .dot, .k = 2, .q = &B54_Q, .rows = &B54_ROWS, .k_effective = 2, .want = &.{ .{ .row = 1, .label = 0x3fe8000000000000 }, .{ .row = 3, .label = 0x3fe8000000000000 } } },
    .{ .name = "MISS-09", .metric = .dot, .k = 2, .q = &B55_Q, .rows = &B55_ROWS, .k_effective = 2, .want = &.{ .{ .row = 1, .label = 0x3f689374c0000000 }, .{ .row = 2, .label = 0x3f689374c0000000 } } },
    .{ .name = "MISS-10", .metric = .dot, .k = 5, .q = &B56_Q, .rows = &B56_ROWS, .k_effective = 5, .want = &.{ .{ .row = 0, .label = 0x40b7b62f01a8e1cb }, .{ .row = 5, .label = 0x40b35aec24fc1a22 }, .{ .row = 2, .label = 0x40935c8a267f4849 }, .{ .row = 7, .label = 0x4041f9a2e38e494a }, .{ .row = 8, .label = 0x403f756c6bd07f76 } } },
    .{ .name = "MISS-11", .metric = .dot, .k = 5, .q = &B57_Q, .rows = &B57_ROWS, .k_effective = 5, .want = &.{ .{ .row = 10, .label = 0x4064c2cd4f4e94da }, .{ .row = 4, .label = 0x40528993b8fb4f6e }, .{ .row = 5, .label = 0x4044ee941388d6eb }, .{ .row = 6, .label = 0x401e021c114f508c }, .{ .row = 7, .label = 0x3ff5b3886e597872 } } },
    .{ .name = "MISS-12", .metric = .dot, .k = 3, .q = &B58_Q, .rows = &B58_ROWS, .k_effective = 3, .want = &.{ .{ .row = 2, .label = 0x40aea0b5582e5191 }, .{ .row = 1, .label = 0x404fa4fde3d5d508 }, .{ .row = 7, .label = 0x4041ff288b8622fa } } },
    .{ .name = "MISS-13", .metric = .cosine, .k = 2, .q = &B59_Q, .rows = &B59_ROWS, .k_effective = 2, .want = &.{ .{ .row = 3, .label = 0x3f959d93e85c33f8 }, .{ .row = 7, .label = 0x3f68bcaed19a658f } } },
    .{ .name = "MISS-14", .metric = .cosine, .k = 1, .q = &B60_Q, .rows = &B60_ROWS, .k_effective = 1, .want = &.{.{ .row = 0, .label = 0x3fee4e565c8adf35 }} },
    .{ .name = "MISS-15", .metric = .squared_l2, .k = 2, .q = &B61_Q, .rows = &B61_ROWS, .k_effective = 2, .want = &.{ .{ .row = 4, .label = 0x40a32f0300efe93a }, .{ .row = 3, .label = 0x40a3c1007105a52c } } },
    .{ .name = "MISS-16", .metric = .dot, .k = 2, .q = &B62_Q, .rows = &B62_ROWS, .k_effective = 2, .want = &.{ .{ .row = 2, .label = 0x4044779c35e6a190 }, .{ .row = 4, .label = 0x403fe4393b76fb5f } } },
    .{ .name = "MISS-17", .metric = .dot, .k = 3, .q = &B63_Q, .rows = &B63_ROWS, .k_effective = 3, .want = &.{ .{ .row = 5, .label = 0x40a985e4bf80b02e }, .{ .row = 6, .label = 0x4020cff2c70222f0 }, .{ .row = 2, .label = 0x3ff2bb275cd16938 } } },
    .{ .name = "MISS-18", .metric = .squared_l2, .k = 1, .q = &B64_Q, .rows = &B64_ROWS, .k_effective = 1, .want = &.{.{ .row = 4, .label = 0x3fe1fc5532b884c0 }} },
    .{ .name = "MISS-19", .metric = .dot, .k = 2, .q = &B65_Q, .rows = &B65_ROWS, .k_effective = 2, .want = &.{ .{ .row = 0, .label = 0x407652ab15f944c3 }, .{ .row = 2, .label = 0x4014848f8a0880e9 } } },
    .{ .name = "MISS-20", .metric = .cosine, .k = 5, .q = &B66_Q, .rows = &B66_ROWS, .k_effective = 5, .want = &.{ .{ .row = 10, .label = 0x3fdd444fe37cd7a0 }, .{ .row = 7, .label = 0x3fb8a0542ded8763 }, .{ .row = 11, .label = 0x3fade1a8e98d0852 }, .{ .row = 2, .label = 0x3fa4b59aabdcce9d }, .{ .row = 9, .label = 0x3f7955ba8a769f80 } } },
    .{ .name = "MISS-21", .metric = .dot, .k = 5, .q = &B67_Q, .rows = &B67_ROWS, .k_effective = 5, .want = &.{ .{ .row = 1, .label = 0x4012d74b524808f7 }, .{ .row = 4, .label = 0x3fed27165a241387 }, .{ .row = 0, .label = 0x3fec391000d8a300 }, .{ .row = 5, .label = 0x3fd0c39555d15119 }, .{ .row = 7, .label = 0x3f5f3a5808803040 } } },
    .{ .name = "MISS-22", .metric = .cosine, .k = 2, .q = &B68_Q, .rows = &B68_ROWS, .k_effective = 2, .want = &.{ .{ .row = 0, .label = 0x3feff3aa0253be2f }, .{ .row = 2, .label = 0x3fefb77609d148e5 } } },
    .{ .name = "MISS-23", .metric = .dot, .k = 3, .q = &B69_Q, .rows = &B69_ROWS, .k_effective = 3, .want = &.{ .{ .row = 0, .label = 0x40402199bbb87da8 }, .{ .row = 1, .label = 0x401f4dd2f046a7ec }, .{ .row = 8, .label = 0x401e224dc1a7efa0 } } },
    .{ .name = "MISS-24", .metric = .cosine, .k = 2, .q = &B70_Q, .rows = &B70_ROWS, .k_effective = 2, .want = &.{ .{ .row = 8, .label = 0x3f83bc081fd82b55 }, .{ .row = 2, .label = 0x3f71629300180de3 } } },
    .{ .name = "MISS-25", .metric = .squared_l2, .k = 3, .q = &B71_Q, .rows = &B71_ROWS, .k_effective = 3, .want = &.{ .{ .row = 1, .label = 0x408b2298ba4974e7 }, .{ .row = 3, .label = 0x40bbf175951e1213 }, .{ .row = 4, .label = 0x40bf8dc9d02610cd } } },
    .{ .name = "MISS-26", .metric = .cosine, .k = 2, .q = &B72_Q, .rows = &B72_ROWS, .k_effective = 2, .want = &.{ .{ .row = 6, .label = 0x3ff0000000000000 }, .{ .row = 3, .label = 0x3feffec98f520a46 } } },
    .{ .name = "MISS-27", .metric = .squared_l2, .k = 3, .q = &B73_Q, .rows = &B73_ROWS, .k_effective = 3, .want = &.{ .{ .row = 10, .label = 0x40b28f35372ce6c1 }, .{ .row = 4, .label = 0x40b29938e7d2f2d7 }, .{ .row = 11, .label = 0x40b29a3bb1fcad63 } } },
    .{ .name = "MISS-28", .metric = .cosine, .k = 3, .q = &B74_Q, .rows = &B74_ROWS, .k_effective = 3, .want = &.{ .{ .row = 2, .label = 0x3ff0000000000000 }, .{ .row = 4, .label = 0x3fefe50dc4d74308 }, .{ .row = 3, .label = 0x3f2de09afe56668c } } },
    .{ .name = "MISS-29", .metric = .cosine, .k = 2, .q = &B75_Q, .rows = &B75_ROWS, .k_effective = 2, .want = &.{ .{ .row = 5, .label = 0x3feffe8b96bffe60 }, .{ .row = 1, .label = 0x3f72acc4683273e5 } } },
    .{ .name = "MISS-30", .metric = .squared_l2, .k = 5, .q = &B76_Q, .rows = &B76_ROWS, .k_effective = 5, .want = &.{ .{ .row = 0, .label = 0x40abcce1ecbc879a }, .{ .row = 2, .label = 0x40bd98c6d7d34f15 }, .{ .row = 5, .label = 0x40bdb30e832ce9aa }, .{ .row = 4, .label = 0x40bddb92a65c71bb }, .{ .row = 8, .label = 0x40bdf39d9806d40b } } },
    .{ .name = "MISS-31", .metric = .squared_l2, .k = 2, .q = &B77_Q, .rows = &B77_ROWS, .k_effective = 2, .want = &.{ .{ .row = 6, .label = 0x40be3968acb016ad }, .{ .row = 5, .label = 0x40c0570696b022dd } } },
    .{ .name = "MISS-32", .metric = .squared_l2, .k = 1, .q = &B78_Q, .rows = &B78_ROWS, .k_effective = 1, .want = &.{.{ .row = 1, .label = 0x402586f9b7cd8921 }} },
    .{ .name = "MISS-33", .metric = .squared_l2, .k = 3, .q = &B79_Q, .rows = &B79_ROWS, .k_effective = 3, .want = &.{ .{ .row = 5, .label = 0x409c8809aa9271b7 }, .{ .row = 7, .label = 0x40be6308a4a17ba8 }, .{ .row = 11, .label = 0x40be9d8ea0983ce3 } } },
    .{ .name = "RAND-01", .metric = .dot, .k = 20, .q = &B80_Q, .rows = &B80_ROWS, .k_effective = 3, .want = &.{ .{ .row = 1, .label = 0xbf51bdd63775fe00 }, .{ .row = 0, .label = 0xbffb36f20b7147f2 }, .{ .row = 2, .label = 0xc0110d02d615ac55 } } },
    .{ .name = "RAND-02", .metric = .squared_l2, .k = 20, .q = &B81_Q, .rows = &B81_ROWS, .k_effective = 10, .want = &.{ .{ .row = 8, .label = 0x404f54735d42585d }, .{ .row = 9, .label = 0x4052ba7284055455 }, .{ .row = 3, .label = 0x4056915baa65781c }, .{ .row = 5, .label = 0x4060fec8111e75ee }, .{ .row = 4, .label = 0x40614c3bcc7cfeb4 }, .{ .row = 1, .label = 0x40682e84b919243c }, .{ .row = 0, .label = 0x4073e58b5dac35d5 }, .{ .row = 7, .label = 0x4091da19eaaf86a7 }, .{ .row = 6, .label = 0x40af44bbe3f25bb6 }, .{ .row = 2, .label = 0x40b6ce8049551495 } } },
    .{ .name = "RAND-03", .metric = .cosine, .k = 4, .q = &B82_Q, .rows = &B82_ROWS, .k_effective = 4, .want = &.{ .{ .row = 2, .label = 0x3fec198bd78bd4a6 }, .{ .row = 7, .label = 0x3febe18c35020783 }, .{ .row = 6, .label = 0x3fe5b22eb6877116 }, .{ .row = 8, .label = 0x3fdf36b93c584c22 } } },
    .{ .name = "RAND-04", .metric = .dot, .k = 1, .q = &B83_Q, .rows = &B83_ROWS, .k_effective = 1, .want = &.{.{ .row = 5, .label = 0x3fc7a574b5ca6c90 }} },
    .{ .name = "RAND-05", .metric = .squared_l2, .k = 2, .q = &B84_Q, .rows = &B84_ROWS, .k_effective = 2, .want = &.{ .{ .row = 4, .label = 0x3fb475546f50ae72 }, .{ .row = 6, .label = 0x3fcfa475fcff1735 } } },
    .{ .name = "RAND-06", .metric = .cosine, .k = 20, .q = &B85_Q, .rows = &B85_ROWS, .k_effective = 10, .want = &.{ .{ .row = 0, .label = 0x3feffe3b50a88ba5 }, .{ .row = 4, .label = 0x3feffe0a6d2134c3 }, .{ .row = 8, .label = 0x3fee6708e1f7df55 }, .{ .row = 5, .label = 0x3fe259ac71e6c4a2 }, .{ .row = 9, .label = 0x3fc4e61a2f3403a9 }, .{ .row = 3, .label = 0x3fa3a8530d2a1668 }, .{ .row = 6, .label = 0x3f900bcf200b3f76 }, .{ .row = 7, .label = 0xbf9664fe19afb776 }, .{ .row = 1, .label = 0xbfdde5a1851c6ec7 }, .{ .row = 2, .label = 0xbfeff8bb29e51277 } } },
    .{ .name = "RAND-07", .metric = .dot, .k = 1, .q = &B86_Q, .rows = &B86_ROWS, .k_effective = 1, .want = &.{.{ .row = 2, .label = 0x401b8c885ffa0ec9 }} },
    .{ .name = "RAND-08", .metric = .squared_l2, .k = 2, .q = &B87_Q, .rows = &B87_ROWS, .k_effective = 2, .want = &.{ .{ .row = 3, .label = 0x4020caacd8cfb89f }, .{ .row = 4, .label = 0x4020d60574207715 } } },
    .{ .name = "RAND-09", .metric = .cosine, .k = 20, .q = &B88_Q, .rows = &B88_ROWS, .k_effective = 10, .want = &.{ .{ .row = 9, .label = 0x3f9843b9cb64748f }, .{ .row = 0, .label = 0x3f94bc6fd1fee8dd }, .{ .row = 4, .label = 0x3f94794663e07a0e }, .{ .row = 7, .label = 0xbf9a9a084f265e93 }, .{ .row = 8, .label = 0xbfa3b045c7e897f7 }, .{ .row = 5, .label = 0xbfb9845a44d57209 }, .{ .row = 6, .label = 0xbfc27349f07b1569 }, .{ .row = 3, .label = 0xbfc4a1cecc251cf4 }, .{ .row = 1, .label = 0xbfc6e6f0c75ec059 }, .{ .row = 2, .label = 0xbfe8348ba9024594 } } },
    .{ .name = "RAND-10", .metric = .dot, .k = 4, .q = &B89_Q, .rows = &B89_ROWS, .k_effective = 3, .want = &.{ .{ .row = 1, .label = 0x401e505a0c4bd706 }, .{ .row = 2, .label = 0xc01070eb5bd60100 }, .{ .row = 0, .label = 0xc030404ffa7faba4 } } },
    .{ .name = "RAND-11", .metric = .squared_l2, .k = 20, .q = &B90_Q, .rows = &B90_ROWS, .k_effective = 6, .want = &.{ .{ .row = 3, .label = 0x3fbbe1b95e258f9a }, .{ .row = 0, .label = 0x3fe9e44626e5cee3 }, .{ .row = 1, .label = 0x3fee5959cf632706 }, .{ .row = 2, .label = 0x3ffc5883caae3b28 }, .{ .row = 5, .label = 0x40807ea25dd41d4a }, .{ .row = 4, .label = 0x40a55bf0c05481a6 } } },
    .{ .name = "RAND-12", .metric = .cosine, .k = 2, .q = &B91_Q, .rows = &B91_ROWS, .k_effective = 2, .want = &.{ .{ .row = 2, .label = 0x3fe13bed709766ff }, .{ .row = 1, .label = 0x3fc9ae6e159b4478 } } },
    .{ .name = "RAND-13", .metric = .dot, .k = 20, .q = &B92_Q, .rows = &B92_ROWS, .k_effective = 3, .want = &.{ .{ .row = 0, .label = 0x405b5ba197e0be96 }, .{ .row = 1, .label = 0x4032f70b865d0708 }, .{ .row = 2, .label = 0x3ffdbe6d7dab8103 } } },
    .{ .name = "RAND-14", .metric = .squared_l2, .k = 2, .q = &B93_Q, .rows = &B93_ROWS, .k_effective = 2, .want = &.{ .{ .row = 6, .label = 0x409d610797a85f3b }, .{ .row = 1, .label = 0x40acb9cfb5a9081f } } },
    .{ .name = "RAND-15", .metric = .cosine, .k = 2, .q = &B94_Q, .rows = &B94_ROWS, .k_effective = 2, .want = &.{ .{ .row = 2, .label = 0x3feffffcae86a294 }, .{ .row = 0, .label = 0x3fe7fa3d62373e96 } } },
    .{ .name = "RAND-16", .metric = .dot, .k = 4, .q = &B95_Q, .rows = &B95_ROWS, .k_effective = 4, .want = &.{ .{ .row = 3, .label = 0x409eb984d9057f26 }, .{ .row = 0, .label = 0x40436d9320457daf }, .{ .row = 4, .label = 0x40404d6878783dcc }, .{ .row = 5, .label = 0x3fb0551066323949 } } },
    .{ .name = "RAND-17", .metric = .squared_l2, .k = 20, .q = &B96_Q, .rows = &B96_ROWS, .k_effective = 3, .want = &.{ .{ .row = 2, .label = 0x40cc03b2cc930703 }, .{ .row = 1, .label = 0x40d5bf7c40c71905 }, .{ .row = 0, .label = 0x40e7e9c8ea9c28c3 } } },
    .{ .name = "RAND-18", .metric = .cosine, .k = 1, .q = &B97_Q, .rows = &B97_ROWS, .k_effective = 1, .want = &.{.{ .row = 2, .label = 0x3fe6c8d808457938 }} },
    .{ .name = "RAND-19", .metric = .dot, .k = 2, .q = &B98_Q, .rows = &B98_ROWS, .k_effective = 2, .want = &.{ .{ .row = 0, .label = 0x4069000000000000 }, .{ .row = 1, .label = 0x4034000000000000 } } },
    .{ .name = "RAND-20", .metric = .squared_l2, .k = 2, .q = &B99_Q, .rows = &B99_ROWS, .k_effective = 2, .want = &.{ .{ .row = 0, .label = 0x4000000000000000 }, .{ .row = 1, .label = 0x40b3880000000000 } } },
};

const I_REF_07 = 39;
const I_REF_08 = 40;
const I_REF_10 = 41;
const I_KN_01 = 15;
const M_T4_Q = floats(&.{ 0x3f800000, 0x3f800000 });
const M_T4_R0 = floats(&.{ 0x40000000, 0x40400000 });
const M_T4_R1 = floats(&.{ 0x40400000, 0x40000000 });
const M_T4_R2 = floats(&.{ 0x3f800000, 0x3f800000 });
const M_T4_R3 = floats(&.{ 0x40200000, 0x40200000 });
const M_T4_ROWS = [_]vs.Row{
    .{ .id = "b", .vector = &M_T4_R0 },
    .{ .id = "a", .vector = &M_T4_R1 },
    .{ .id = "c", .vector = &M_T4_R2 },
    .{ .id = "a0", .vector = &M_T4_R3 },
};
const MINE_T4 = Case{ .name = "T4_ties_by_id (Bot04-only, PROVISIONAL)", .metric = .dot, .k = 2, .q = &M_T4_Q, .rows = &M_T4_ROWS, .k_effective = 2, .want = &.{ .{ .row = 1, .label = 0x4014000000000000 }, .{ .row = 3, .label = 0x4014000000000000 } } };

const M_T6_Q = floats(&.{ 0x3f800000, 0x00000000 });
const M_T6_R0 = floats(&.{ 0x3f7ffff0, 0x00000000 });
const M_T6_R1 = floats(&.{ 0x3f800000, 0x00000000 });
const M_T6_R2 = floats(&.{ 0x3f000000, 0x00000000 });
const M_T6_ROWS = [_]vs.Row{
    .{ .id = "lo", .vector = &M_T6_R0 },
    .{ .id = "hi", .vector = &M_T6_R1 },
    .{ .id = "far", .vector = &M_T6_R2 },
};
const MINE_T6 = Case{ .name = "T6_int8_cannot_separate (Bot04-only, PROVISIONAL)", .metric = .dot, .k = 1, .q = &M_T6_Q, .rows = &M_T6_ROWS, .k_effective = 1, .want = &.{.{ .row = 1, .label = 0x3ff0000000000000 }} };

const M_T12_Q = floats(&.{ 0x3f000000, 0x3f000000 });
const M_T12_R0 = floats(&.{ 0x3f800000, 0x3f800000 });
const M_T12_R1 = floats(&.{ 0x3f800000, 0x3f800000 });
const M_T12_R2 = floats(&.{ 0x3f800000, 0x3f800000 });
const M_T12_ROWS = [_]vs.Row{
    .{ .id = "z9", .vector = &M_T12_R0 },
    .{ .id = "z1", .vector = &M_T12_R1 },
    .{ .id = "z5", .vector = &M_T12_R2 },
};
const MINE_T12 = Case{ .name = "T12_identical_rows (Bot04-only, PROVISIONAL)", .metric = .squared_l2, .k = 2, .q = &M_T12_Q, .rows = &M_T12_ROWS, .k_effective = 2, .want = &.{ .{ .row = 1, .label = 0x3fe0000000000000 }, .{ .row = 2, .label = 0x3fe0000000000000 } } };

comptime {
    std.debug.assert(std.mem.eql(u8, BOT05[I_REF_07].name, "REF-07"));
    std.debug.assert(std.mem.eql(u8, BOT05[I_REF_08].name, "REF-08"));
    std.debug.assert(std.mem.eql(u8, BOT05[I_REF_10].name, "REF-10"));
    std.debug.assert(std.mem.eql(u8, BOT05[I_KN_01].name, "KN-01"));
}

fn run(c: Case, b: *Buffers, options: vs.Options) vs.Error!vs.Result {
    return vs.search(c.metric, c.q, c.rows, c.k, options, b.work(), &b.hits);
}

fn expectCase(c: Case, b: *Buffers, options: vs.Options) !vs.Result {
    if (c.err) |e| {
        try std.testing.expectError(e, run(c, b, options));
        return .{ .count = 0, .complete = false, .stage = .empty };
    }
    const r = try run(c, b, options);
    try std.testing.expect(r.complete);
    try std.testing.expectEqual(c.k_effective, r.count);
    try std.testing.expectEqual(c.want.len, r.count);
    for (c.want, b.hits[0..r.count]) |want, h| {
        try std.testing.expectEqual(want.row, h.row);
        try std.testing.expectEqual(want.label, @as(u64, @bitCast(h.label)));
    }
    return r;
}

test "V-WIRE-FLAT: constants" {
    try std.testing.expectEqual(@as(usize, 1 << 16), vs.max_dims);
    try std.testing.expectEqual(@as(usize, std.math.maxInt(u32)), vs.max_rows);
    try std.testing.expectEqual(@as(usize, 160), vs.max_id_bytes);
}

test "V-WIRE-FLAT: Bot05 normative fixtures r1 (100 cases reaching this entry point)" {
    for (BOT05) |c| {
        var b: Buffers = .{};
        _ = try expectCase(c, &b, .{});
    }
}

test "V-WIRE-FLAT: ties at k are decided by the exact stage, by lesser id (Bot04-only rows)" {
    for ([_]Case{ MINE_T4, MINE_T12 }) |c| {
        var b: Buffers = .{};
        const r = try expectCase(c, &b, .{});
        try std.testing.expectEqual(vs.Stage.exact, r.stage);
    }
    var b: Buffers = .{};
    const r = try expectCase(MINE_T12, &b, .{});
    try std.testing.expectEqual(@as(usize, 3), r.exact_scored);
}

test "V-WIRE-FLAT: int8 bound cannot separate, f64 rescore recovers the true top row (Bot04-only row)" {
    var b: Buffers = .{};
    const r = try expectCase(MINE_T6, &b, .{});
    try std.testing.expectEqual(vs.Stage.f64, r.stage);
    try std.testing.expect(r.f64_intervals >= 1);
}

test "V-WIRE-FLAT: k > n returns every row (Bot05 KN-01)" {
    var b: Buffers = .{};
    const c = BOT05[I_KN_01];
    const r = try expectCase(c, &b, .{});
    try std.testing.expect(c.k > c.rows.len);
    try std.testing.expectEqual(c.rows.len, r.count);
}

test "V-WIRE-FLAT: zero query under dot, all scores +0, lesser id first" {
    const q = [_]f32{ 0, 0 };
    const v1 = [_]f32{ 3, 4 };
    const v0 = [_]f32{ 1, 2 };
    const rows = [_]vs.Row{ .{ .id = "b", .vector = &v1 }, .{ .id = "a", .vector = &v0 } };
    var b: Buffers = .{};
    const r = try vs.search(.dot, &q, &rows, 1, .{}, b.work(), &b.hits);
    try std.testing.expect(r.complete);
    try std.testing.expectEqual(@as(usize, 1), r.count);
    try std.testing.expectEqual(@as(u32, 1), b.hits[0].row);
    try std.testing.expectEqual(@as(u64, 0), @as(u64, @bitCast(b.hits[0].label)));
    try std.testing.expect(b.hits[0].position == .exact);
}

test "V-WIRE-FLAT: empty row set" {
    const q = [_]f32{ 1, 2 };
    var b: Buffers = .{};
    const r = try vs.search(.cosine, &q, &.{}, 3, .{}, b.work(), &b.hits);
    try std.testing.expect(r.complete);
    try std.testing.expectEqual(@as(usize, 0), r.count);
    try std.testing.expectEqual(vs.Stage.empty, r.stage);
}

test "V-WIRE-FLAT: budget cut gives complete=false but exact labels on every row (AD-W5, ROOT-2351 DR-2)" {
    var b: Buffers = .{};
    const r = try run(MINE_T12, &b, .{ .exact_budget = 0 });
    try std.testing.expect(!r.complete);
    try std.testing.expectEqual(vs.Stage.budget_exceeded, r.stage);
    try std.testing.expectEqual(@as(usize, 2), r.count);
    try std.testing.expectEqual(@as(usize, 2), r.exact_scored);
    // T12's three rows are identical, so every row's exact label is the oracle's label (0.5, exact).
    for (b.hits[0..r.count]) |h| {
        try std.testing.expectEqual(MINE_T12.want[0].label, @as(u64, @bitCast(h.label)));
        try std.testing.expect(h.position == .exact);
        try std.testing.expect(h.row < MINE_T12.rows.len);
    }
    // Under a cut the rows are distinct and in fast order; the labels are still exact D1 labels.
    try std.testing.expect(b.hits[0].row != b.hits[1].row);
    var b2: Buffers = .{};
    const r2 = try expectCase(MINE_T12, &b2, .{ .exact_budget = 3 });
    try std.testing.expectEqual(vs.Stage.exact, r2.stage);
}

test "V-WIRE-FLAT: invalid arguments and short buffers" {
    const q = [_]f32{ 1, 2 };
    const v = [_]f32{ 2, 1 };
    const rows = [_]vs.Row{ .{ .id = "a", .vector = &v }, .{ .id = "b", .vector = &v } };
    var b: Buffers = .{};
    try std.testing.expectError(error.InvalidInput, vs.search(.dot, &q, &rows, 0, .{}, b.work(), &b.hits));
    try std.testing.expectError(error.InvalidInput, vs.search(.dot, &q, &rows, 2, .{}, b.work(), b.hits[0..1]));
    var w = b.work();
    w.flags = w.flags[0..1];
    try std.testing.expectError(error.InvalidInput, vs.search(.dot, &q, &rows, 1, .{}, w, &b.hits));
    var w2 = b.work();
    w2.q_codes = w2.q_codes[0..1];
    try std.testing.expectError(error.InvalidInput, vs.search(.dot, &q, &rows, 1, .{}, w2, &b.hits));
    const e = [_]f32{};
    const erows = [_]vs.Row{.{ .id = "a", .vector = &e }};
    try std.testing.expectError(error.InvalidInput, vs.search(.dot, &e, &erows, 1, .{}, b.work(), &b.hits));
}

const too_many = [_]f32{0} ** (vs.max_dims + 1);

test "V-WIRE-FLAT: dimension refusals" {
    const q = [_]f32{ 1, 2 };
    const v3 = [_]f32{ 1, 2, 3 };
    const rows = [_]vs.Row{.{ .id = "a", .vector = &v3 }};
    var b: Buffers = .{};
    try std.testing.expectError(error.DimensionMismatch, vs.search(.dot, &q, &rows, 1, .{}, b.work(), &b.hits));
    // ROOT-2351 AD-W12: N > 2^16 is the existing InvalidInput at this boundary.
    try std.testing.expectError(error.InvalidInput, vs.search(.dot, &too_many, &.{}, 1, .{}, b.work(), &b.hits));
}

test "V-WIRE-FLAT: non-finite input and S-4 precedence" {
    const nan = std.math.nan(f32);
    const inf = std.math.inf(f32);
    const q = [_]f32{ 1, 2 };
    const qn = [_]f32{ nan, 2 };
    const vi = [_]f32{ inf, 0 };
    const ok = [_]f32{ 1, 1 };
    var b: Buffers = .{};
    const r1 = [_]vs.Row{.{ .id = "a", .vector = &ok }};
    try std.testing.expectError(error.NonFiniteInput, vs.search(.dot, &qn, &r1, 1, .{}, b.work(), &b.hits));
    const r2 = [_]vs.Row{ .{ .id = "a", .vector = &ok }, .{ .id = "b", .vector = &vi } };
    try std.testing.expectError(error.NonFiniteInput, vs.search(.squared_l2, &q, &r2, 1, .{}, b.work(), &b.hits));
    // S-4: cosine q = [NaN], v = [0] is NonFiniteInput (as V-EXACT-ACC), not ZeroNorm.
    const q1 = [_]f32{nan};
    const z1 = [_]f32{0};
    const r3 = [_]vs.Row{.{ .id = "z", .vector = &z1 }};
    try std.testing.expectError(error.NonFiniteInput, vs.search(.cosine, &q1, &r3, 1, .{}, b.work(), &b.hits));
    // Within one row NonFiniteInput precedes ZeroNorm too.
    const zn = [_]f32{ 0, nan };
    const r4 = [_]vs.Row{.{ .id = "y", .vector = &zn }};
    try std.testing.expectError(error.NonFiniteInput, vs.search(.cosine, &q, &r4, 1, .{}, b.work(), &b.hits));
}

test "V-WIRE-FLAT: cosine zero-norm refusal (query or row)" {
    const q = [_]f32{ 1, 2 };
    const qz = [_]f32{ 0, -0.0 };
    const v = [_]f32{ 2, 1 };
    const vz = [_]f32{ -0.0, 0 };
    var b: Buffers = .{};
    const r1 = [_]vs.Row{.{ .id = "a", .vector = &v }};
    try std.testing.expectError(error.ZeroNorm, vs.search(.cosine, &qz, &r1, 1, .{}, b.work(), &b.hits));
    const r2 = [_]vs.Row{ .{ .id = "a", .vector = &v }, .{ .id = "z", .vector = &vz } };
    try std.testing.expectError(error.ZeroNorm, vs.search(.cosine, &q, &r2, 1, .{}, b.work(), &b.hits));
    // Not refused under dot or squared_l2.
    const r = try vs.search(.squared_l2, &q, &r2, 1, .{}, b.work(), &b.hits);
    try std.testing.expect(r.complete);
}

test "V-WIRE-FLAT: REF-07 duplicate id is InvalidCandidate" {
    var b: Buffers = .{};
    _ = try expectCase(BOT05[I_REF_07], &b, .{});
    const v = [_]f32{ 1, 2 };
    const rows = [_]vs.Row{ .{ .id = "a", .vector = &v }, .{ .id = "b", .vector = &v }, .{ .id = "a", .vector = &v } };
    try std.testing.expectError(error.InvalidCandidate, vs.search(.dot, &v, &rows, 1, .{}, b.work(), &b.hits));
}

const id160 = [_]u8{'x'} ** 160;
const id161 = [_]u8{'x'} ** 161;

test "V-WIRE-FLAT: REF-08 empty, over-long and non-UTF-8 ids are InvalidCandidate" {
    var b: Buffers = .{};
    _ = try expectCase(BOT05[I_REF_08], &b, .{});
    const v = [_]f32{ 1, 2 };
    const long = [_]vs.Row{.{ .id = &id161, .vector = &v }};
    try std.testing.expectError(error.InvalidCandidate, vs.search(.dot, &v, &long, 1, .{}, b.work(), &b.hits));
    const bad = [_]vs.Row{.{ .id = "a\xff", .vector = &v }};
    try std.testing.expectError(error.InvalidCandidate, vs.search(.dot, &v, &bad, 1, .{}, b.work(), &b.hits));
    const surrogate = [_]vs.Row{.{ .id = "\xed\xa0\x80", .vector = &v }};
    try std.testing.expectError(error.InvalidCandidate, vs.search(.dot, &v, &surrogate, 1, .{}, b.work(), &b.hits));
    // 160 bytes and multi-byte UTF-8 are accepted.
    const fine = [_]vs.Row{ .{ .id = &id160, .vector = &v }, .{ .id = "\xc3\xa9", .vector = &v } };
    const r = try vs.search(.dot, &v, &fine, 2, .{}, b.work(), &b.hits);
    try std.testing.expect(r.complete);
    try std.testing.expectEqual(@as(usize, 2), r.count);
}

test "V-WIRE-FLAT: REF-10 per-row refusal order, first failing row decides" {
    var b: Buffers = .{};
    _ = try expectCase(BOT05[I_REF_10], &b, .{});
    const q = [_]f32{ 1, 0 };
    const ok = [_]f32{ 1, 1 };
    const zero = [_]f32{ 0, 0 };
    const short = [_]f32{1};
    // A dimension error in an earlier row beats a later duplicate id.
    const a = [_]vs.Row{ .{ .id = "a", .vector = &ok }, .{ .id = "b", .vector = &short }, .{ .id = "a", .vector = &ok } };
    try std.testing.expectError(error.DimensionMismatch, vs.search(.dot, &q, &a, 1, .{}, b.work(), &b.hits));
    // Within one row: id before dimension.
    const c = [_]vs.Row{.{ .id = "", .vector = &short }};
    try std.testing.expectError(error.InvalidCandidate, vs.search(.dot, &q, &c, 1, .{}, b.work(), &b.hits));
    // Within one row: dimension before zero norm.
    const d = [_]vs.Row{.{ .id = "d", .vector = &[_]f32{0} }};
    try std.testing.expectError(error.DimensionMismatch, vs.search(.cosine, &q, &d, 1, .{}, b.work(), &b.hits));
    // An earlier zero row beats a later duplicate id under cosine.
    const e = [_]vs.Row{ .{ .id = "e", .vector = &zero }, .{ .id = "e", .vector = &ok } };
    try std.testing.expectError(error.ZeroNorm, vs.search(.cosine, &q, &e, 1, .{}, b.work(), &b.hits));
    // k is still checked first.
    try std.testing.expectError(error.InvalidInput, vs.search(.cosine, &q, &e, 0, .{}, b.work(), &b.hits));
}

const dup_ids = [_][]const u8{ "m", "c", "x", "a", "q", "b", "z", "d", "k", "e", "y", "f", "w", "g", "v", "c" };

test "V-WIRE-FLAT: sort-based duplicate check keeps input-order semantics (Bot07 r2 #2)" {
    const q = [_]f32{ 1, 0 };
    const ok = [_]f32{ 1, 1 };
    const short = [_]f32{1};
    var b: Buffers = .{};
    // 16 rows, ids unsorted; the only duplicate is rows 1 and 15 ("c").
    var rows: [16]vs.Row = undefined;
    for (&rows, dup_ids) |*r, id| r.* = .{ .id = id, .vector = &ok };
    try std.testing.expectError(error.InvalidCandidate, vs.search(.dot, &q, &rows, 1, .{}, b.work(), &b.hits));
    // A dimension error at row 9 (before the duplicate at row 15) decides first.
    rows[9].vector = &short;
    try std.testing.expectError(error.DimensionMismatch, vs.search(.dot, &q, &rows, 1, .{}, b.work(), &b.hits));
    // Without the duplicate (row 15 renamed) and the dimension fixed, the query succeeds.
    rows[9].vector = &ok;
    rows[15].id = "c2";
    const r = try vs.search(.dot, &q, &rows, 3, .{}, b.work(), &b.hits);
    try std.testing.expect(r.complete);
    try std.testing.expectEqual(@as(usize, 3), r.count);
    // All 16 scores tie (dot = 1), so the top 3 are the three least ids: "a", "b", "c".
    try std.testing.expectEqual(@as(u32, 3), b.hits[0].row);
    try std.testing.expectEqual(@as(u32, 5), b.hits[1].row);
    try std.testing.expectEqual(@as(u32, 1), b.hits[2].row);
    // Three equal ids: the second and third are duplicates; the first is not.
    const three = [_]vs.Row{ .{ .id = "t", .vector = &ok }, .{ .id = "t", .vector = &short }, .{ .id = "t", .vector = &ok } };
    try std.testing.expectError(error.InvalidCandidate, vs.search(.dot, &q, &three, 1, .{}, b.work(), &b.hits));
    // r4 buffer precedence: short order/flags are refused before the row checks.
    var w = b.work();
    w.order = w.order[0..1];
    try std.testing.expectError(error.InvalidInput, vs.search(.dot, &q, &three, 1, .{}, w, &b.hits));
}

test "V-WIRE-FLAT: public Error excludes V-EXACT-ACC TooManyDimensions (r5, AD-W12)" {
    // search() must return exactly vs.Error, and vs.Error must not contain TooManyDimensions; any leak
    // from vea.score fails to compile here (Bot03 build-2 REVISE 12d9caa4).
    const ret = @typeInfo(@TypeOf(vs.search)).@"fn".return_type.?;
    comptime std.debug.assert(@typeInfo(ret).error_union.error_set == vs.Error);
    inline for (@typeInfo(vs.Error).error_set.?) |e| {
        comptime std.debug.assert(!std.mem.eql(u8, e.name, "TooManyDimensions"));
    }
    // At the boundary the over-wide query is InvalidInput, for every metric.
    var b: Buffers = .{}; // too_many: the file-level max_dims + 1 query
    inline for (.{ vs.Metric.dot, vs.Metric.squared_l2, vs.Metric.cosine }) |m| {
        try std.testing.expectError(error.InvalidInput, vs.search(m, &too_many, &.{}, 1, .{}, b.work(), &b.hits));
    }
}
