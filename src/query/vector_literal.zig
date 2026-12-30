//! Pure f32 vector literal parser (unit V-LIT r5, ROOT-20261010T2114/2119/2122b, re-scoped by
//! ROOT-20261010T2141 to VECTOR-DECISIONS D3, sha256 1ac6571e...; encoding named by ROOT-20261010T2153).
//!
//! Encoding `rural.vector-literal/1` (`encoding`; ROOT-2153 VL4-Q1, D3.5 and D10.2): a JSON array of
//! JSON number lexemes, each at most max_token_bytes = 1024 bytes, each converted to binary32 by
//! roundTiesToEven of its exact decimal value under the D3.2 thresholds below. Any change to the
//! bound, the grammar, the thresholds or the rounding is a new encoding version (/2), never a
//! silent change to /1.
//!
//! The single canonical
//! vector_literal (ROOT-2119 D1). One parser for stored document fields and the public `query`
//! argument. Both arrive from std.json with `.parse_numbers = false` (application.zig:447,
//! document.zig:116,176), so JSON numbers are `.number_string` with their lexeme preserved.
//!
//! D3.1 A JSON decimal is converted to f32 by correct IEEE 754 roundTiesToEven of its exact
//! decimal value; the canonical input is the resulting f32 bits, not the decimal.
//! D3.2 Explicit thresholds, decided here by exact decimal comparison of the lexeme's own digits
//! (no float arithmetic), before std.fmt.parseFloat is consulted:
//!   - |x| >= 2^128 - 2^103 (overflow_threshold) is refused with UnsupportedVectorNumber. The
//!     threshold is the midpoint between max f32 (2^24-1)*2^104 and 2^128; it ties to the even
//!     neighbour 2^128, which overflows, so the tie itself is refused.
//!   - |x| <= 2^-150 (underflow_tie) is +-0 with the lexeme's sign kept; the exact tie 2^-150
//!     goes to 0 (even), never to the smallest subnormal. `-0`, `-0.0`, `-1e-50` give -0.
//!   - Subnormal results are admitted.
//!   NaN, Inf and malformed input are refused: anything that is not an RFC 8259 number lexeme
//!   (strings, NaN/Infinity spellings, hex, underscores, leading '+', leading zeros, bare '.'/'e').
//! D3.3 The original lexeme is retained, never rewritten: parseArray returns each value with
//!   its source span (offset, length) into the caller's bytes, and parseVectorRetaining
//!   returns the borrowed std.json lexeme with each value.
//! D3.5 Lexemes longer than `max_token_bytes` (1024) are refused with UnsupportedVectorNumber
//!   (ROOT-2119 D3 as amended by ROOT-2122b): the existing malformed-literal error, which P4-r3
//!   classify() maps to invalid_request. The length is checked first.
//! The error set is unchanged from r3. No allocation, no IO.
const std = @import("std");

/// Versioned name of this vector literal encoding (ROOT-2153 VL4-Q1; D3.5, D10.2).
pub const encoding = "rural.vector-literal/1";

pub const Error = error{ UnsupportedField, DimensionMismatch, UnsupportedVectorNumber };
pub const NumberError = error{UnsupportedVectorNumber};

/// Largest admitted dimension (vector_search Binding validation range).
pub const max_dimension: usize = 256;

/// Longest admitted number lexeme (ROOT-2119 D3, ROOT-2122b; D3.5). Bounds per-element work;
/// far above any shortest round-trip binary32 spelling and the exact subnormal expansions
/// (~153 bytes). A longer lexeme is refused with UnsupportedVectorNumber.
pub const max_token_bytes: usize = 1024;

/// An exact positive decimal constant 0.d1d2d3... x 10^point, d1 != 0, no trailing zeros.
pub const Constant = struct { digits: []const u8, point: i64 };

/// 2^128 - 2^103 (D3.2): magnitudes at or above it are refused.
pub const overflow_threshold: Constant = .{ .digits = "340282356779733661637539395458142568448", .point = 39 };

/// 2^-150 = 5^150 x 10^-150 (D3.2): magnitudes at or below it become +-0.
pub const underflow_tie: Constant = .{ .digits = "700649232162408535461864791644958065640130970938257885878534141944895541342930300743319094181060791015625", .point = -45 };

/// Byte span of a lexeme inside the caller's source text.
pub const Span = struct { offset: usize, len: usize };
/// A parsed element: the canonical f32 and where its lexeme sits in the source (D3.3).
pub const Parsed = struct { value: f32, span: Span };
/// A parsed std.json element: the canonical f32 and the borrowed lexeme (D3.3).
pub const Retained = struct { value: f32, lexeme: []const u8 };

/// Parse exactly `dimension` JSON numbers into `out`, each rounded to nearest f32.
/// Non-array -> UnsupportedField; wrong length -> DimensionMismatch;
/// a JSON string, bool, null, object, array, malformed, overflowing or over-length
/// (> max_token_bytes) number -> UnsupportedVectorNumber.
/// Error precedence (ROOT-2153 VL4-Q3), deterministic: (1) bad `dimension`/`out` length ->
/// DimensionMismatch; (2) not an array -> UnsupportedField; (3) COUNT FIRST: items.len !=
/// dimension -> DimensionMismatch, before any element is inspected; (4) elements left to right,
/// the first bad one -> UnsupportedVectorNumber. parseVectorRetaining has the same precedence.
pub fn parseVector(value: std.json.Value, dimension: usize, out: []f32) Error!void {
    const items = try arrayItems(value, dimension, out.len);
    for (items, out) |item, *slot| slot.* = try parseNumber(try lexemeOf(item));
}

/// parseVector, also returning each element's lexeme (borrowed from `value`, D3.3).
pub fn parseVectorRetaining(value: std.json.Value, dimension: usize, out: []Retained) Error!void {
    const items = try arrayItems(value, dimension, out.len);
    for (items, out) |item, *slot| {
        const lexeme = try lexemeOf(item);
        slot.* = .{ .value = try parseNumber(lexeme), .lexeme = lexeme };
    }
}

/// Shape and number check before the definition's dimension is known
/// (V2 section 8 step 7). Returns the element count; nothing is retained.
pub fn preflight(value: std.json.Value) Error!usize {
    const items = switch (value) {
        .array => |array| array.items,
        else => return error.UnsupportedField,
    };
    if (items.len == 0 or items.len > max_dimension) return error.DimensionMismatch;
    for (items) |item| _ = try parseNumber(try lexemeOf(item));
    return items.len;
}

/// Parse one JSON array of exactly `dimension` numbers directly from source bytes. Each
/// out[i].span is the element lexeme's byte range in `source`; the return value is the span
/// of the array itself ('[' through ']'). JSON whitespace (space, tab, LF, CR) is allowed
/// around the array and its tokens; nothing else may follow the closing ']'.
/// Structure (no '[', missing ',' or ']', trailing bytes) -> UnsupportedField. An element that
/// is not a number lexeme, or is malformed, overflowing or over-length -> UnsupportedVectorNumber.
/// Too few or too many elements -> DimensionMismatch.
/// Error precedence (ROOT-2153 VL4-Q3), deterministic and streaming: (1) bad `dimension`/`out`
/// length -> DimensionMismatch; (2) then errors in SOURCE ORDER, ELEMENT ERROR FIRST: each of the
/// first `dimension` elements is parsed as it is reached, so a bad element is reported before a
/// later structural error or a short count; an element beyond `dimension` is never parsed and
/// gives DimensionMismatch; a count check after ']' gives DimensionMismatch for too few.
/// Example: "[1e39]" with dimension 2 -> UnsupportedVectorNumber (parseVector: DimensionMismatch).
pub fn parseArray(source: []const u8, dimension: usize, out: []Parsed) Error!Span {
    if (dimension == 0 or dimension > max_dimension or out.len != dimension) return error.DimensionMismatch;
    var i = skipWhitespace(source, 0);
    if (i == source.len or source[i] != '[') return error.UnsupportedField;
    const open = i;
    i = skipWhitespace(source, i + 1);
    var count: usize = 0;
    if (i < source.len and source[i] == ']') return error.DimensionMismatch;
    while (true) {
        const start = i;
        while (i < source.len and isNumberByte(source[i])) : (i += 1) {
            if (i - start == max_token_bytes) return error.UnsupportedVectorNumber;
        }
        if (count == dimension) return error.DimensionMismatch;
        out[count] = try parseNumberSpan(source, .{ .offset = start, .len = i - start });
        count += 1;
        i = skipWhitespace(source, i);
        if (i == source.len) return error.UnsupportedField;
        if (source[i] == ']') break;
        if (source[i] != ',') return error.UnsupportedField;
        i = skipWhitespace(source, i + 1);
    }
    const close = i;
    if (skipWhitespace(source, close + 1) != source.len) return error.UnsupportedField;
    if (count != dimension) return error.DimensionMismatch;
    return .{ .offset = open, .len = close + 1 - open };
}

/// parseNumber on source[span], returning the value with the same span.
pub fn parseNumberSpan(source: []const u8, span: Span) NumberError!Parsed {
    if (span.offset > source.len or span.len > source.len - span.offset) return error.UnsupportedVectorNumber;
    return .{ .value = try parseNumber(source[span.offset..][0..span.len]), .span = span };
}

/// One JSON number lexeme -> canonical f32 under D3. Over-length (checked first), malformed,
/// or |x| >= 2^128 - 2^103 -> UnsupportedVectorNumber; |x| <= 2^-150 -> signed zero.
pub fn parseNumber(token: []const u8) NumberError!f32 {
    if (token.len > max_token_bytes) return error.UnsupportedVectorNumber;
    if (token.len == 0 or !isJsonNumber(token)) return error.UnsupportedVectorNumber;
    const x = Decimal.of(token);
    if (compareMagnitude(x, overflow_threshold) != .lt) return error.UnsupportedVectorNumber;
    if (compareMagnitude(x, underflow_tie) != .gt) return if (x.negative) negative_zero else 0;
    // Strictly between the thresholds: a finite nonzero f32 under correct rounding.
    const value = std.fmt.parseFloat(f32, token) catch return error.UnsupportedVectorNumber;
    // Unreachable for a correctly rounded parseFloat; refuse rather than mis-round.
    if (!std.math.isFinite(value) or value == 0) return error.UnsupportedVectorNumber;
    return value;
}

const negative_zero: f32 = @bitCast(@as(u32, 0x8000_0000));

fn arrayItems(value: std.json.Value, dimension: usize, out_len: usize) Error![]const std.json.Value {
    if (dimension == 0 or dimension > max_dimension or out_len != dimension) return error.DimensionMismatch;
    const items = switch (value) {
        .array => |array| array.items,
        else => return error.UnsupportedField,
    };
    if (items.len != dimension) return error.DimensionMismatch;
    return items;
}

fn lexemeOf(item: std.json.Value) Error![]const u8 {
    return switch (item) {
        .number_string => |lexeme| lexeme,
        else => error.UnsupportedVectorNumber,
    };
}

fn skipWhitespace(source: []const u8, from: usize) usize {
    var i = from;
    while (i < source.len and (source[i] == ' ' or source[i] == '\t' or source[i] == '\n' or source[i] == '\r')) i += 1;
    return i;
}

fn isNumberByte(byte: u8) bool {
    return std.ascii.isDigit(byte) or byte == '-' or byte == '+' or byte == '.' or byte == 'e' or byte == 'E';
}

/// A grammar-checked lexeme split into sign, integer digits, fraction digits and a saturated
/// decimal exponent. Saturation at +-2^40 cannot change any comparison: a token holds at most
/// 1024 digits, and the constants' points are 39 and -45.
const Decimal = struct {
    negative: bool,
    int: []const u8,
    frac: []const u8,
    exp: i64,
    const exp_cap: i64 = 1 << 40;
    fn of(token: []const u8) Decimal {
        var i: usize = 0;
        const negative = token[0] == '-';
        if (negative) i += 1;
        const int_start = i;
        while (i < token.len and std.ascii.isDigit(token[i])) i += 1;
        const int = token[int_start..i];
        var frac: []const u8 = "";
        if (i < token.len and token[i] == '.') {
            const frac_start = i + 1;
            i = frac_start;
            while (i < token.len and std.ascii.isDigit(token[i])) i += 1;
            frac = token[frac_start..i];
        }
        var exp: i64 = 0;
        if (i < token.len) { // 'e' or 'E'
            i += 1;
            var minus = false;
            if (token[i] == '+' or token[i] == '-') {
                minus = token[i] == '-';
                i += 1;
            }
            while (i < token.len) : (i += 1) exp = @min(exp_cap, exp * 10 + (token[i] - '0'));
            if (minus) exp = -exp;
        }
        return .{ .negative = negative, .int = int, .frac = frac, .exp = exp };
    }
    fn len(self: Decimal) usize {
        return self.int.len + self.frac.len;
    }
    fn digit(self: Decimal, index: usize) u8 {
        return if (index < self.int.len) self.int[index] else self.frac[index - self.int.len];
    }
};

/// Exact comparison of |x| with a positive constant, digit by digit.
fn compareMagnitude(x: Decimal, c: Constant) std.math.Order {
    var first: usize = 0;
    while (first < x.len() and x.digit(first) == '0') first += 1;
    if (first == x.len()) return .lt; // zero
    const point = @as(i64, @intCast(x.int.len)) - @as(i64, @intCast(first)) + x.exp;
    if (point != c.point) return std.math.order(point, c.point);
    var k: usize = 0;
    while (true) : (k += 1) {
        const a: u8 = if (first + k < x.len()) x.digit(first + k) else '0';
        const b: u8 = if (k < c.digits.len) c.digits[k] else '0';
        if (a != b) return std.math.order(a, b);
        if (first + k >= x.len() and k >= c.digits.len) return .eq;
    }
}

/// RFC 8259 number: -? (0 | [1-9][0-9]*) (. [0-9]+)? ([eE] [+-]? [0-9]+)?
fn isJsonNumber(token: []const u8) bool {
    var i: usize = 0;
    if (token[i] == '-') {
        i += 1;
        if (i == token.len) return false;
    }
    if (token[i] == '0') {
        i += 1;
    } else if (token[i] >= '1' and token[i] <= '9') {
        while (i < token.len and std.ascii.isDigit(token[i])) i += 1;
    } else return false;
    if (i < token.len and token[i] == '.') {
        i += 1;
        const start = i;
        while (i < token.len and std.ascii.isDigit(token[i])) i += 1;
        if (i == start) return false;
    }
    if (i < token.len and (token[i] == 'e' or token[i] == 'E')) {
        i += 1;
        if (i < token.len and (token[i] == '+' or token[i] == '-')) i += 1;
        const start = i;
        while (i < token.len and std.ascii.isDigit(token[i])) i += 1;
        if (i == start) return false;
    }
    return i == token.len;
}

const t = std.testing;
fn parsed(text: []const u8) !std.json.Parsed(std.json.Value) {
    return std.json.parseFromSlice(std.json.Value, t.allocator, text, .{ .parse_numbers = false });
}

test "exact JSON numbers are accepted unchanged" {
    const p = try parsed("[0.5, 1, -0, 2.5e-1]");
    defer p.deinit();
    var out: [4]f32 = undefined;
    try parseVector(p.value, 4, &out);
    try t.expectEqual(@as(f32, 0.5), out[0]);
    try t.expectEqual(@as(f32, 1), out[1]);
    try t.expect(std.math.signbit(out[2]));
    try t.expectEqual(@as(f32, 0.25), out[3]);
    try t.expectEqual(@as(usize, 4), try preflight(p.value));
}
test "inexact decimals round to nearest f32; JSON strings are refused" {
    const strings = try parsed("[\"0.5\", \"1\"]");
    defer strings.deinit();
    var out: [2]f32 = undefined;
    try t.expectError(error.UnsupportedVectorNumber, parseVector(strings.value, 2, &out));
    const inexact = try parsed("[0.1, 0]");
    defer inexact.deinit();
    try parseVector(inexact.value, 2, &out);
    try t.expectEqual(@as(u32, 0x3dcccccd), @as(u32, @bitCast(out[0])));
    const exact = try parsed("[0.100000001490116119384765625, 0]");
    defer exact.deinit();
    var same: [2]f32 = undefined;
    try parseVector(exact.value, 2, &same);
    try t.expectEqual(@as(u32, @bitCast(out[0])), @as(u32, @bitCast(same[0])));
}
test "shape errors are typed" {
    const scalar = try parsed("0.5");
    defer scalar.deinit();
    var out: [2]f32 = undefined;
    try t.expectError(error.UnsupportedField, parseVector(scalar.value, 2, &out));
    const short = try parsed("[0.5]");
    defer short.deinit();
    try t.expectError(error.DimensionMismatch, parseVector(short.value, 2, &out));
    const empty = try parsed("[]");
    defer empty.deinit();
    try t.expectError(error.DimensionMismatch, preflight(empty.value));
}
test "overflow is refused" {
    const big = try parsed("[1e39, 0]");
    defer big.deinit();
    var out: [2]f32 = undefined;
    try t.expectError(error.UnsupportedVectorNumber, parseVector(big.value, 2, &out));
}
test "encoding name (ROOT-2153 VL4-Q1)" {
    try t.expectEqualStrings("rural.vector-literal/1", encoding);
}
test "D3 constants are the exact thresholds" {
    try t.expectEqualStrings("340282356779733661637539395458142568448", overflow_threshold.digits);
    try t.expectEqual(@as(usize, 105), underflow_tie.digits.len);
}
test "isJsonNumber grammar" {
    try t.expect(isJsonNumber("0"));
    try t.expect(isJsonNumber("-1"));
    try t.expect(isJsonNumber("1.5"));
    try t.expect(isJsonNumber("1e3"));
    try t.expect(isJsonNumber("2E-2"));
    try t.expect(!isJsonNumber("-"));
    try t.expect(!isJsonNumber("01"));
    try t.expect(!isJsonNumber("1."));
    try t.expect(!isJsonNumber(".5"));
    try t.expect(!isJsonNumber("1e"));
    try t.expect(!isJsonNumber("+1"));
}
