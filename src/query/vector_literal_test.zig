//! V-LIT r5 tests for vector_literal (ROOT-20261010T2114/2119/2122b; re-scoped by ROOT-20261010T2141
//! to VECTOR-DECISIONS D3; encoding rural.vector-literal/1 and error precedence by ROOT-20261010T2153). Expected bit patterns and spans come from
//! reviews/Bot04/V-LIT/rne_oracle-r4.py -> RNE-ORACLE-r4.json: exact Fraction arithmetic, two
//! independent models (plain RNE and the D3.2 rule as worded) that agree on every case, and a
//! regex tokenizer for spans that shares no code with the Zig scanner. The first 37 cases are the
//! frozen r3 table, unchanged. `bits = null` means UnsupportedVectorNumber (grammar or overflow).
const std = @import("std");
const literal = @import("vector_literal.zig");

const Case = struct { name: []const u8, token: []const u8, bits: ?u32 };

const cases = [_]Case{
    .{ .name = "0.1", .token = "0.1", .bits = 0x3dcccccd },
    .{ .name = "neg_0.1", .token = "-0.1", .bits = 0xbdcccccd },
    .{ .name = "one_third", .token = "0.3333333333333333333333333333", .bits = 0x3eaaaaab },
    .{ .name = "1e-1", .token = "1e-1", .bits = 0x3dcccccd },
    .{ .name = "tie_even_down", .token = "16777217", .bits = 0x4b800000 },
    .{ .name = "tie_even_up", .token = "16777219", .bits = 0x4b800002 },
    .{ .name = "above_tie", .token = "16777217.000000000000000000001", .bits = 0x4b800001 },
    .{ .name = "max_f32", .token = "340282346638528859811704183484516925440", .bits = 0x7f7fffff },
    .{ .name = "max_f32_short", .token = "3.4028235e38", .bits = 0x7f7fffff },
    .{ .name = "just_below_half_over", .token = "340282356779733661637539395458142568447", .bits = 0x7f7fffff },
    .{ .name = "half_over_tie", .token = "340282356779733661637539395458142568448", .bits = null },
    .{ .name = "overflow_1e39", .token = "1e39", .bits = null },
    .{ .name = "huge_exp", .token = "1e999999999", .bits = null },
    .{ .name = "min_subnormal", .token = "0.00000000000000000000000000000000000000000000140129846432481707092372958328991613128026194187651577175706828388979108268586060148663818836212158203125", .bits = 0x00000001 },
    .{ .name = "min_subnormal_short", .token = "1.401298464324817e-45", .bits = 0x00000001 },
    .{ .name = "half_min_subnormal_tie", .token = "0.000000000000000000000000000000000000000000000700649232162408535461864791644958065640130970938257885878534141944895541342930300743319094181060791015625", .bits = 0x00000000 },
    .{ .name = "above_half_min_subnormal", .token = "0.0000000000000000000000000000000000000000000007006492321624085354618647916449580656401309709382578858785341419448955413429303007433190941810607910156251", .bits = 0x00000001 },
    .{ .name = "below_half_min_subnormal", .token = "7e-46", .bits = 0x00000000 },
    .{ .name = "neg_underflow", .token = "-1e-50", .bits = 0x80000000 },
    .{ .name = "tiny_exp", .token = "1e-999999999", .bits = 0x00000000 },
    .{ .name = "min_normal", .token = "0.000000000000000000000000000000000000011754943508222875079687365372222456778186655567720875215087517062784172594547271728515625", .bits = 0x00800000 },
    .{ .name = "below_min_normal_rounds_up", .token = "0.0000000000000000000000000000000000000117549431578982589984830976412900609557076227476553897459585741235171016220995010570504746283404529094696044921875", .bits = 0x00800000 },
    .{ .name = "neg_zero", .token = "-0", .bits = 0x80000000 },
    .{ .name = "zero_exp", .token = "0e5", .bits = 0x00000000 },
    .{ .name = "long_digits", .token = "1.0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000001", .bits = 0x3f800000 },
    .{ .name = "g_leading_zero", .token = "01", .bits = null },
    .{ .name = "g_trailing_dot", .token = "1.", .bits = null },
    .{ .name = "g_leading_dot", .token = ".5", .bits = null },
    .{ .name = "g_plus", .token = "+1", .bits = null },
    .{ .name = "g_bare_e", .token = "1e", .bits = null },
    .{ .name = "g_inf", .token = "inf", .bits = null },
    .{ .name = "g_nan", .token = "NaN", .bits = null },
    .{ .name = "g_hex", .token = "0x10", .bits = null },
    .{ .name = "g_underscore", .token = "1_0", .bits = null },
    .{ .name = "g_empty", .token = "", .bits = null },
    .{ .name = "g_minus", .token = "-", .bits = null },
    .{ .name = "g_space", .token = " 1", .bits = null },
    .{ .name = "neg_max_f32", .token = "-340282346638528859811704183484516925440", .bits = 0xff7fffff },
    .{ .name = "neg_half_over_tie", .token = "-340282356779733661637539395458142568448", .bits = null },
    .{ .name = "half_over_tie_sci", .token = "3.40282356779733661637539395458142568448e38", .bits = null },
    .{ .name = "half_over_tie_trailing_zeros", .token = "340282356779733661637539395458142568448.000", .bits = null },
    .{ .name = "half_over_tie_shifted", .token = "0.0340282356779733661637539395458142568448e40", .bits = null },
    .{ .name = "just_below_half_over_frac", .token = "340282356779733661637539395458142568447.99999999999999999999", .bits = 0x7f7fffff },
    .{ .name = "just_above_half_over_frac", .token = "340282356779733661637539395458142568448.00000000000000000001", .bits = null },
    .{ .name = "neg_just_below_half_over", .token = "-340282356779733661637539395458142568447", .bits = 0xff7fffff },
    .{ .name = "neg_half_min_subnormal_tie", .token = "-0.000000000000000000000000000000000000000000000700649232162408535461864791644958065640130970938257885878534141944895541342930300743319094181060791015625", .bits = 0x80000000 },
    .{ .name = "neg_above_half_min_subnormal", .token = "-0.0000000000000000000000000000000000000000000007006492321624085354618647916449580656401309709382578858785341419448955413429303007433190941810607910156251", .bits = 0x80000001 },
    .{ .name = "half_min_subnormal_tie_sci", .token = "7.00649232162408535461864791644958065640130970938257885878534141944895541342930300743319094181060791015625e-46", .bits = 0x00000000 },
    .{ .name = "neg_min_subnormal", .token = "-0.00000000000000000000000000000000000000000000140129846432481707092372958328991613128026194187651577175706828388979108268586060148663818836212158203125", .bits = 0x80000001 },
    .{ .name = "neg_min_subnormal_short", .token = "-1.401298464324817e-45", .bits = 0x80000001 },
    .{ .name = "three_half_min_subnormal_tie", .token = "0.000000000000000000000000000000000000000000002101947696487225606385594374934874196920392912814773657635602425834686624028790902229957282543182373046875", .bits = 0x00000002 },
    .{ .name = "neg_zero_frac", .token = "-0.0", .bits = 0x80000000 },
    .{ .name = "neg_zero_exp", .token = "-0e-5", .bits = 0x80000000 },
    .{ .name = "zero_long", .token = "0.0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000", .bits = 0x00000000 },
    .{ .name = "dec_tie_one_down", .token = "1.000000059604644775390625", .bits = 0x3f800000 },
    .{ .name = "dec_tie_one_up", .token = "1.000000178813934326171875", .bits = 0x3f800002 },
    .{ .name = "dec_tie_above", .token = "1.0000000596046447753906250000001", .bits = 0x3f800001 },
    .{ .name = "dec_tie_below", .token = "1.0000000596046447753906249999999", .bits = 0x3f800000 },
    .{ .name = "dec_round_large", .token = "33554435", .bits = 0x4c000001 },
    .{ .name = "dec_tie_large", .token = "33554434", .bits = 0x4c000000 },
    .{ .name = "exp_saturation_pos", .token = "0.000000001e999999999999999999999", .bits = null },
    .{ .name = "exp_saturation_neg", .token = "1000000000e-999999999999999999999", .bits = 0x00000000 },
    .{ .name = "big_exp_cancel", .token = "0.0000000000000000000000000000000000001e37", .bits = 0x3f800000 },
};

test "D3.1/D3.2 decimal to f32: RNE, explicit thresholds, typed refusals" {
    for (cases) |case| {
        if (case.bits) |bits| {
            const value = literal.parseNumber(case.token) catch |err| {
                std.debug.print("case {s}: unexpected {s}\n", .{ case.name, @errorName(err) });
                return err;
            };
            std.testing.expectEqual(bits, @as(u32, @bitCast(value))) catch |err| {
                std.debug.print("case {s}: bits mismatch\n", .{case.name});
                return err;
            };
        } else {
            std.testing.expectError(error.UnsupportedVectorNumber, literal.parseNumber(case.token)) catch |err| {
                std.debug.print("case {s}: expected refusal\n", .{case.name});
                return err;
            };
        }
    }
}

test "D3.2 overflow threshold 2^128 - 2^103: the tie and everything above it are refused, both signs" {
    const half = "340282356779733661637539395458142568448";
    try std.testing.expectEqualStrings(half, literal.overflow_threshold.digits);
    try std.testing.expectEqual(@as(i64, 39), literal.overflow_threshold.point);
    for ([_][]const u8{ half, "-" ++ half, half ++ ".0", "3.40282356779733661637539395458142568448e38", "0.0340282356779733661637539395458142568448E+40", half ++ ".00000000000000000001", "1e39", "-1e39" }) |token|
        try std.testing.expectError(error.UnsupportedVectorNumber, literal.parseNumber(token));
    // Just below the tie rounds to max f32 (0x7f7fffff), keeping the sign.
    try std.testing.expectEqual(@as(u32, 0x7f7fffff), @as(u32, @bitCast(try literal.parseNumber("340282356779733661637539395458142568447.99999999999999999999"))));
    try std.testing.expectEqual(@as(u32, 0xff7fffff), @as(u32, @bitCast(try literal.parseNumber("-340282356779733661637539395458142568447"))));
}

test "D3.2 underflow: |x| <= 2^-150 is signed zero, the exact tie goes to 0, subnormals admitted" {
    const tie = "0.000000000000000000000000000000000000000000000700649232162408535461864791644958065640130970938257885878534141944895541342930300743319094181060791015625";
    try std.testing.expectEqual(@as(i64, -45), literal.underflow_tie.point);
    try std.testing.expectEqual(@as(u32, 0x00000000), @as(u32, @bitCast(try literal.parseNumber(tie))));
    try std.testing.expectEqual(@as(u32, 0x80000000), @as(u32, @bitCast(try literal.parseNumber("-" ++ tie))));
    try std.testing.expectEqual(@as(u32, 0x00000001), @as(u32, @bitCast(try literal.parseNumber(tie ++ "1"))));
    try std.testing.expectEqual(@as(u32, 0x80000001), @as(u32, @bitCast(try literal.parseNumber("-" ++ tie ++ "1"))));
    const positive = try literal.parseNumber("1e-50");
    try std.testing.expectEqual(@as(u32, 0x00000000), @as(u32, @bitCast(positive)));
    const negative = try literal.parseNumber("-1e-50");
    try std.testing.expectEqual(@as(u32, 0x80000000), @as(u32, @bitCast(negative)));
    try std.testing.expect(std.math.signbit(negative));
    try std.testing.expectEqual(@as(u32, 0), @as(u32, @bitCast(try literal.parseNumber("7e-46"))));
    try std.testing.expectEqual(@as(u32, 0x80000000), @as(u32, @bitCast(try literal.parseNumber("-7e-46"))));
    try std.testing.expectEqual(@as(u32, 1), @as(u32, @bitCast(try literal.parseNumber("7.1e-46"))));
    for ([_][]const u8{ "-0", "-0.0", "-0e-5", "-0E+99" }) |token|
        try std.testing.expectEqual(@as(u32, 0x80000000), @as(u32, @bitCast(try literal.parseNumber(token))));
}

test "D3.5 lexemes over max_token_bytes are refused with UnsupportedVectorNumber" {
    try std.testing.expectEqual(@as(usize, 1024), literal.max_token_bytes);
    var at_limit: [literal.max_token_bytes]u8 = undefined;
    at_limit[0] = '1';
    at_limit[1] = '.';
    @memset(at_limit[2..], '0');
    try std.testing.expectEqual(@as(u32, 0x3f800000), @as(u32, @bitCast(try literal.parseNumber(&at_limit))));
    var over: [literal.max_token_bytes + 1]u8 = undefined;
    over[0] = '1';
    over[1] = '.';
    @memset(over[2..], '0');
    try std.testing.expectError(error.UnsupportedVectorNumber, literal.parseNumber(&over));
    var junk: [literal.max_token_bytes + 1]u8 = undefined;
    @memset(&junk, 'x');
    try std.testing.expectError(error.UnsupportedVectorNumber, literal.parseNumber(&junk));
    try std.testing.expect(std.math.isFinite(try literal.parseNumber("1" ++ "0" ** 38)));
}

test "D3.5 an over-length element is refused through parseVector and parseArray" {
    const token = "1." ++ "0" ** (literal.max_token_bytes - 1);
    try std.testing.expectEqual(@as(usize, 1025), token.len);
    const text = "[" ++ token ++ ", 0]";
    const parsed = try std.json.parseFromSlice(std.json.Value, std.testing.allocator, text, .{ .parse_numbers = false });
    defer parsed.deinit();
    var out: [2]f32 = undefined;
    try std.testing.expectError(error.UnsupportedVectorNumber, literal.parseVector(parsed.value, 2, &out));
    var spans: [2]literal.Parsed = undefined;
    try std.testing.expectError(error.UnsupportedVectorNumber, literal.parseArray(text, 2, &spans));
    const at_limit = "[1." ++ "0" ** (literal.max_token_bytes - 2) ++ ", 0]";
    const span = try literal.parseArray(at_limit, 2, &spans);
    try std.testing.expectEqual(@as(usize, 1024), spans[0].span.len);
    try std.testing.expectEqual(@as(usize, at_limit.len), span.len);
}

const SpanCase = struct { offset: usize, len: usize, bits: u32 };
const ArrayCase = struct { name: []const u8, source: []const u8, array: literal.Span, elements: []const SpanCase };
const arrays = [_]ArrayCase{
    .{ .name = "a_basic", .source = "[0.1, -0, 1e-1]", .array = .{ .offset = 0, .len = 15 }, .elements = &.{ .{ .offset = 1, .len = 3, .bits = 0x3dcccccd }, .{ .offset = 6, .len = 2, .bits = 0x80000000 }, .{ .offset = 10, .len = 4, .bits = 0x3dcccccd } } },
    .{ .name = "a_ws", .source = " \t\n[ 3.4028235e38 ,\r\n-7e-46 ]\n ", .array = .{ .offset = 3, .len = 26 }, .elements = &.{ .{ .offset = 5, .len = 12, .bits = 0x7f7fffff }, .{ .offset = 21, .len = 6, .bits = 0x80000000 } } },
    .{ .name = "a_tight", .source = "[1,2,3]", .array = .{ .offset = 0, .len = 7 }, .elements = &.{ .{ .offset = 1, .len = 1, .bits = 0x3f800000 }, .{ .offset = 3, .len = 1, .bits = 0x40000000 }, .{ .offset = 5, .len = 1, .bits = 0x40400000 } } },
    .{ .name = "a_lexeme_kept", .source = "[0.100000001490116119384765625, 0.1]", .array = .{ .offset = 0, .len = 36 }, .elements = &.{ .{ .offset = 1, .len = 29, .bits = 0x3dcccccd }, .{ .offset = 32, .len = 3, .bits = 0x3dcccccd } } },
};

test "D3.3 parseArray returns each value with its source span; lexemes are not rewritten" {
    for (arrays) |case| {
        var out: [8]literal.Parsed = undefined;
        const n = case.elements.len;
        const span = try literal.parseArray(case.source, n, out[0..n]);
        try std.testing.expectEqual(case.array.offset, span.offset);
        try std.testing.expectEqual(case.array.len, span.len);
        for (case.elements, out[0..n]) |want, got| {
            try std.testing.expectEqual(want.offset, got.span.offset);
            try std.testing.expectEqual(want.len, got.span.len);
            try std.testing.expectEqual(want.bits, @as(u32, @bitCast(got.value)));
        }
    }
    // Two spellings of the same f32 keep their own lexemes.
    const source = "[0.100000001490116119384765625, 0.1]";
    var out: [2]literal.Parsed = undefined;
    _ = try literal.parseArray(source, 2, &out);
    try std.testing.expectEqualStrings("0.100000001490116119384765625", source[out[0].span.offset..][0..out[0].span.len]);
    try std.testing.expectEqualStrings("0.1", source[out[1].span.offset..][0..out[1].span.len]);
    try std.testing.expectEqual(@as(u32, @bitCast(out[0].value)), @as(u32, @bitCast(out[1].value)));
}

test "D3.3 parseVectorRetaining returns the std.json lexeme with each value" {
    const parsed = try std.json.parseFromSlice(std.json.Value, std.testing.allocator, "[1e-1, -0.0]", .{ .parse_numbers = false });
    defer parsed.deinit();
    var out: [2]literal.Retained = undefined;
    try literal.parseVectorRetaining(parsed.value, 2, &out);
    try std.testing.expectEqualStrings("1e-1", out[0].lexeme);
    try std.testing.expectEqual(@as(u32, 0x3dcccccd), @as(u32, @bitCast(out[0].value)));
    try std.testing.expectEqualStrings("-0.0", out[1].lexeme);
    try std.testing.expectEqual(@as(u32, 0x80000000), @as(u32, @bitCast(out[1].value)));
}

test "parseArray structure, count and element errors are typed" {
    var two: [2]literal.Parsed = undefined;
    for ([_][]const u8{ "1, 2", "[1, 2", "[1 2]", "[1, 2] x", "[1, 2],", "" }) |source|
        try std.testing.expectError(error.UnsupportedField, literal.parseArray(source, 2, &two));
    for ([_][]const u8{ "[1]", "[1, 2, 3]", "[]", " [ ] " }) |source|
        try std.testing.expectError(error.DimensionMismatch, literal.parseArray(source, 2, &two));
    for ([_][]const u8{ "[\"1\", 2]", "[1, true]", "[1, null]", "[[1], 2]", "[1, ]", "[1, 1e39]", "[+1, 2]", "[01, 2]", "[1, NaN]" }) |source|
        try std.testing.expectError(error.UnsupportedVectorNumber, literal.parseArray(source, 2, &two));
    var one: [1]literal.Parsed = undefined;
    try std.testing.expectError(error.DimensionMismatch, literal.parseArray("[1]", 2, &one));
    try std.testing.expectError(error.UnsupportedVectorNumber, literal.parseNumberSpan("[1]", .{ .offset = 2, .len = 5 }));
}

test "encoding rural.vector-literal/1 pins its bound (ROOT-2153 VL4-Q1)" {
    try std.testing.expectEqualStrings("rural.vector-literal/1", literal.encoding);
    try std.testing.expectEqual(@as(usize, 1024), literal.max_token_bytes);
}

test "VL4-Q3 parseVector precedence: count first, before any element" {
    const parsed = try std.json.parseFromSlice(std.json.Value, std.testing.allocator, "[1e39]", .{ .parse_numbers = false });
    defer parsed.deinit();
    var out: [2]f32 = undefined;
    // One malformed (overflowing) element and a wrong count: the count wins.
    try std.testing.expectError(error.DimensionMismatch, literal.parseVector(parsed.value, 2, &out));
    var retained: [2]literal.Retained = undefined;
    try std.testing.expectError(error.DimensionMismatch, literal.parseVectorRetaining(parsed.value, 2, &retained));
    // With the right count the element error is reported.
    var one: [1]f32 = undefined;
    try std.testing.expectError(error.UnsupportedVectorNumber, literal.parseVector(parsed.value, 1, &one));
}

test "VL4-Q3 parseArray precedence: element error first, in source order" {
    var out: [2]literal.Parsed = undefined;
    // Same input as above: the element is reached before the short count is known.
    try std.testing.expectError(error.UnsupportedVectorNumber, literal.parseArray("[1e39]", 2, &out));
    // A bad element is reported before a later structural error.
    try std.testing.expectError(error.UnsupportedVectorNumber, literal.parseArray("[1e39, 1", 2, &out));
    // An element beyond `dimension` is never parsed: too many -> DimensionMismatch even if malformed.
    try std.testing.expectError(error.DimensionMismatch, literal.parseArray("[1, 2, 1e39]", 2, &out));
    // Valid elements, short count -> DimensionMismatch after ']'.
    try std.testing.expectError(error.DimensionMismatch, literal.parseArray("[1]", 2, &out));
}
