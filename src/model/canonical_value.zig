//! Versioned scalar comparison and prefix-free ordered keys.
const std = @import("std");
pub const codec_version = "rural/value-key/1";
pub const magnitude_bytes = 143;
pub const Value = union(enum) { missing, null_value, boolean: bool, signed: i64, unsigned: u64, float: f64, string: []const u8 };
pub const Error = error{ NonFinite, InvalidUtf8, UnsupportedNumber, BufferTooSmall };
const Number = struct { negative: bool, significand: u64, exponent: i32 };
fn number(v: Value) Error!Number {
    return switch (v) {
        .signed => |n| .{ .negative = n < 0, .significand = if (n < 0) 0 -% @as(u64, @bitCast(n)) else @intCast(n), .exponent = 0 },
        .unsigned => |n| .{ .negative = false, .significand = n, .exponent = 0 },
        .float => |f| blk: {
            const bits: u64 = @bitCast(f);
            const exp = (bits >> 52) & 0x7ff;
            if (exp == 0x7ff) return error.NonFinite;
            const fraction = bits & 0xfffffffffffff;
            break :blk .{ .negative = bits >> 63 != 0 and (exp != 0 or fraction != 0), .significand = fraction | (if (exp == 0) @as(u64, 0) else @as(u64, 1) << 52), .exponent = if (exp == 0) -1074 else @as(i32, @intCast(exp)) - 1075 };
        },
        else => unreachable,
    };
}
fn rank(v: Value) u8 {
    return switch (v) {
        .missing => 0,
        .null_value => 1,
        .boolean => |b| if (b) 3 else 2,
        .signed, .unsigned, .float => 4,
        .string => 5,
    };
}
fn high(n: Number) i32 {
    return n.exponent + 63 - @as(i32, @intCast(@clz(n.significand)));
}
fn magnitudeCompare(a: Number, b: Number) std.math.Order {
    if (a.significand == 0 or b.significand == 0) return std.math.order(a.significand, b.significand);
    const ah = high(a);
    const bh = high(b);
    if (ah != bh) return std.math.order(ah, bh);
    // Equal highest powers: align significands at bit127. No float conversion.
    const av = @as(u128, a.significand) << @as(u7, @intCast(64 + @clz(a.significand)));
    const bv = @as(u128, b.significand) << @as(u7, @intCast(64 + @clz(b.significand)));
    return std.math.order(av, bv);
}
pub fn compare(a: Value, b: Value) Error!std.math.Order {
    // Validate both operands even if their domain tags decide the answer.
    if (a == .float) _ = try number(a);
    if (b == .float) _ = try number(b);
    if (a == .string and !std.unicode.utf8ValidateSlice(a.string)) return error.InvalidUtf8;
    if (b == .string and !std.unicode.utf8ValidateSlice(b.string)) return error.InvalidUtf8;
    const ar = rank(a);
    const br = rank(b);
    if (ar != br) return std.math.order(ar, br);
    if (ar == 4) {
        const an = try number(a);
        const bn = try number(b);
        if (an.negative != bn.negative) return if (an.negative) .lt else .gt;
        const order = magnitudeCompare(an, bn);
        return if (an.negative) order.invert() else order;
    }
    if (a == .string) return std.mem.order(u8, a.string, b.string);
    return .eq;
}
/// Caller owns output; no allocation. Numbers use one sign byte +143 magnitude bytes.
pub fn encode(v: Value, output: []u8) Error![]const u8 {
    const r = rank(v);
    if (r < 4) {
        if (output.len < 1) return error.BufferTooSmall;
        output[0] = switch (r) {
            0 => 0x10,
            1 => 0x20,
            2 => 0x30,
            else => 0x31,
        };
        return output[0..1];
    }
    if (r == 4) {
        const n = try number(v);
        if (n.significand != 0 and high(n) > 63) return error.UnsupportedNumber;
        if (output.len < magnitude_bytes + 2) return error.BufferTooSmall;
        output[0] = 0x40;
        output[1] = if (n.significand == 0) 1 else if (n.negative) 0 else 2;
        @memset(output[2..][0..magnitude_bytes], 0);
        var bit: u7 = 0;
        while (bit < 64) : (bit += 1) {
            if ((n.significand & (@as(u64, 1) << @as(u6, @intCast(bit)))) == 0) continue;
            const position: usize = @intCast(63 - (n.exponent + @as(i32, bit)));
            output[2 + position / 8] |= @as(u8, 0x80) >> @as(u3, @intCast(position % 8));
        }
        if (n.negative) for (output[2..][0..magnitude_bytes]) |*byte| {
            byte.* = ~byte.*;
        };
        return output[0 .. magnitude_bytes + 2];
    }
    if (!std.unicode.utf8ValidateSlice(v.string)) return error.InvalidUtf8;
    var required: usize = 3;
    for (v.string) |byte| required = std.math.add(usize, required, if (byte == 0) 2 else 1) catch return error.BufferTooSmall;
    if (output.len < required) return error.BufferTooSmall;
    output[0] = 0x50;
    var pos: usize = 1;
    for (v.string) |byte| {
        output[pos] = byte;
        pos += 1;
        if (byte == 0) {
            output[pos] = 0xff;
            pos += 1;
        }
    }
    output[pos] = 0;
    output[pos + 1] = 0;
    return output[0..required];
}
pub const Truth = enum { false_value, true_value, unknown };
pub fn sqlEqual(a: Value, b: Value) Error!Truth {
    if (a == .missing or b == .missing or a == .null_value or b == .null_value) return .unknown;
    return if (try compare(a, b) == .eq) .true_value else .false_value;
}
pub fn sqlNot(v: Truth) Truth {
    return switch (v) {
        .true_value => .false_value,
        .false_value => .true_value,
        .unknown => .unknown,
    };
}
pub fn sqlAnd(a: Truth, b: Truth) Truth {
    if (a == .false_value or b == .false_value) return .false_value;
    if (a == .unknown or b == .unknown) return .unknown;
    return .true_value;
}
pub fn sqlOr(a: Truth, b: Truth) Truth {
    if (a == .true_value or b == .true_value) return .true_value;
    if (a == .unknown or b == .unknown) return .unknown;
    return .false_value;
}

/// Exact JSON integer token admission. Fraction/exponent tokens need a separately declared adapter.
pub fn parseInteger(token: []const u8) error{ InvalidInteger, NumericOverflow, UnsupportedNumber }!Value {
    if (token.len == 0) return error.InvalidInteger;
    const negative = token[0] == '-';
    const digits = token[@intFromBool(negative)..];
    if (digits.len == 0 or (digits.len > 1 and digits[0] == '0' and digits[1] >= '0' and digits[1] <= '9')) return error.InvalidInteger;
    var magnitude: u64 = 0;
    for (digits) |c| {
        if (c == '.' or c == 'e' or c == 'E') return error.UnsupportedNumber;
        if (c < '0' or c > '9') return error.InvalidInteger;
        magnitude = std.math.mul(u64, magnitude, 10) catch return error.NumericOverflow;
        magnitude = std.math.add(u64, magnitude, c - '0') catch return error.NumericOverflow;
    }
    if (negative) {
        if (magnitude > @as(u64, 1) << 63) return error.NumericOverflow;
        return .{ .signed = @bitCast(0 -% magnitude) };
    }
    return .{ .unsigned = magnitude };
}
/// Checks durable key bytes without allocating or accepting unsupported numeric lattices.
/// String scratch is caller-owned and returned string borrows it.
pub fn decode(encoded: []const u8, scratch: []u8) (Error || error{InvalidEncoding})!Value {
    if (encoded.len == 0) return error.InvalidEncoding;
    if (encoded[0] != 0x40 and encoded[0] != 0x50) {
        if (encoded.len != 1) return error.InvalidEncoding;
        return switch (encoded[0]) {
            0x10 => .missing,
            0x20 => .null_value,
            0x30 => .{ .boolean = false },
            0x31 => .{ .boolean = true },
            else => error.InvalidEncoding,
        };
    }
    if (encoded[0] == 0x50) {
        var i: usize = 1;
        var count: usize = 0;
        while (i < encoded.len) {
            var byte = encoded[i];
            i += 1;
            if (byte == 0) {
                if (i == encoded.len) return error.InvalidEncoding;
                const following = encoded[i];
                i += 1;
                if (following == 0) {
                    if (i != encoded.len) return error.InvalidEncoding;
                    if (!std.unicode.utf8ValidateSlice(scratch[0..count])) return error.InvalidUtf8;
                    return .{ .string = scratch[0..count] };
                }
                if (following != 0xff) return error.InvalidEncoding;
                byte = 0;
            }
            if (count == scratch.len) return error.BufferTooSmall;
            scratch[count] = byte;
            count += 1;
        }
        return error.InvalidEncoding;
    }
    if (encoded.len != magnitude_bytes + 2 or encoded[1] > 2) return error.InvalidEncoding;
    const negative = encoded[1] == 0;
    var magnitude: [magnitude_bytes]u8 = undefined;
    for (encoded[2..], &magnitude) |byte, *dest| dest.* = if (negative) ~byte else byte;
    if (magnitude[magnitude_bytes - 1] & 0x3f != 0) return error.InvalidEncoding;
    var first: ?usize = null;
    var last: usize = 0;
    for (0..1138) |position| if (magnitude[position / 8] & (@as(u8, 0x80) >> @as(u3, @intCast(position % 8))) != 0) {
        if (first == null) first = position;
        last = position;
    };
    if (first == null) {
        if (encoded[1] != 1) return error.InvalidEncoding;
        return .{ .unsigned = 0 };
    }
    if (encoded[1] == 1) return error.InvalidEncoding;
    const highest: i32 = 63 - @as(i32, @intCast(first.?));
    const lowest: i32 = 63 - @as(i32, @intCast(last));
    if (lowest >= 0) {
        var integer: u64 = 0;
        for (0..64) |position| if (magnitude[position / 8] & (@as(u8, 0x80) >> @as(u3, @intCast(position % 8))) != 0) {
            integer |= @as(u64, 1) << @as(u6, @intCast(63 - position));
        };
        if (!negative) return .{ .unsigned = integer };
        if (integer <= @as(u64, 1) << 63) return .{ .signed = @bitCast(0 -% integer) };
    }
    if (highest - lowest > 52) return error.InvalidEncoding;
    var bits: u64 = if (negative) @as(u64, 1) << 63 else 0;
    if (highest >= -1022) {
        bits |= @as(u64, @intCast(highest + 1023)) << 52;
        for (first.? + 1..last + 1) |position| if (magnitude[position / 8] & (@as(u8, 0x80) >> @as(u3, @intCast(position % 8))) != 0) {
            const shift = 52 - (position - first.?);
            bits |= @as(u64, 1) << @as(u6, @intCast(shift));
        };
    } else {
        for (first.?..last + 1) |position| if (magnitude[position / 8] & (@as(u8, 0x80) >> @as(u3, @intCast(position % 8))) != 0) {
            bits |= @as(u64, 1) << @as(u6, @intCast(1137 - position));
        };
    }
    return .{ .float = @bitCast(bits) };
}

pub const exact_f32_codec_version: u32 = 1;
const ExactDecimal = struct {
    digits: [128]u8 = @splat(0), // Least significant decimal digit first.
    len: usize = 0,
    exponent: i32 = 0,
    negative: bool = false,
    fn multiply(self: *ExactDecimal, factor: u8) error{UnsupportedVectorNumber}!void {
        var carry: u16 = 0;
        for (self.digits[0..self.len]) |*digit| {
            const value = @as(u16, digit.*) * factor + carry;
            digit.* = @intCast(value % 10);
            carry = value / 10;
        }
        while (carry != 0) {
            if (self.len == self.digits.len) return error.UnsupportedVectorNumber;
            self.digits[self.len] = @intCast(carry % 10);
            self.len += 1;
            carry /= 10;
        }
    }
    fn normalize(self: *ExactDecimal) void {
        while (self.len > 1 and self.digits[0] == 0) {
            for (0..self.len - 1) |i| self.digits[i] = self.digits[i + 1];
            self.len -= 1;
            self.exponent += 1;
        }
        if (self.len == 0 or (self.len == 1 and self.digits[0] == 0)) {
            self.len = 0;
            self.exponent = 0;
            self.negative = false;
        }
    }
};
fn decimalToken(token: []const u8) error{UnsupportedVectorNumber}!ExactDecimal {
    if (token.len == 0 or token.len > 256) return error.UnsupportedVectorNumber;
    var i: usize = @intFromBool(token[0] == '-');
    const negative = i == 1;
    if (i == token.len) return error.UnsupportedVectorNumber;
    var raw: [256]u8 = undefined;
    var n: usize = 0;
    if (token[i] == '0') {
        raw[n] = 0;
        n += 1;
        i += 1;
    } else {
        if (token[i] < '1' or token[i] > '9') return error.UnsupportedVectorNumber;
        while (i < token.len and token[i] >= '0' and token[i] <= '9') : (i += 1) {
            raw[n] = token[i] - '0';
            n += 1;
        }
    }
    var fraction: i32 = 0;
    if (i < token.len and token[i] == '.') {
        i += 1;
        const start = i;
        while (i < token.len and token[i] >= '0' and token[i] <= '9') : (i += 1) {
            raw[n] = token[i] - '0';
            n += 1;
            fraction += 1;
        }
        if (i == start) return error.UnsupportedVectorNumber;
    }
    var exponent: i32 = 0;
    if (i < token.len and (token[i] == 'e' or token[i] == 'E')) {
        i += 1;
        var minus = false;
        if (i < token.len and (token[i] == '+' or token[i] == '-')) {
            minus = token[i] == '-';
            i += 1;
        }
        const start = i;
        while (i < token.len and token[i] >= '0' and token[i] <= '9') : (i += 1) {
            exponent = exponent * 10 + token[i] - '0';
            if (exponent > 512) return error.UnsupportedVectorNumber;
        }
        if (i == start) return error.UnsupportedVectorNumber;
        if (minus) exponent = -exponent;
    }
    if (i != token.len) return error.UnsupportedVectorNumber;
    var first: usize = 0;
    while (first < n and raw[first] == 0) : (first += 1) {}
    if (first == n) return .{};
    var end = n;
    while (end > first and raw[end - 1] == 0) {
        end -= 1;
        exponent += 1;
    }
    exponent -= fraction;
    if (end - first > 128 or exponent < -149 or exponent > 149) return error.UnsupportedVectorNumber;
    var result: ExactDecimal = .{ .len = end - first, .exponent = exponent, .negative = negative };
    for (0..result.len) |j| result.digits[j] = raw[end - 1 - j];
    return result;
}
/// Exact JSON lexical binary32 admission. Parsing only nominates a candidate;
/// bounded exact decimal equality admits it. Existing scalar grammar is unchanged.
pub fn parseExactF32(token: []const u8) error{UnsupportedVectorNumber}!f32 {
    const expected = try decimalToken(token);
    const candidate = std.fmt.parseFloat(f32, token) catch return error.UnsupportedVectorNumber;
    if (!std.math.isFinite(candidate)) return error.UnsupportedVectorNumber;
    const bits: u32 = @bitCast(candidate);
    const exp = (bits >> 23) & 0xff;
    var mantissa = bits & 0x7fffff;
    if (exp != 0) mantissa |= 1 << 23;
    var exact: ExactDecimal = .{ .negative = bits >> 31 != 0 };
    while (mantissa != 0) {
        exact.digits[exact.len] = @intCast(mantissa % 10);
        exact.len += 1;
        mantissa /= 10;
    }
    const binary_exponent: i32 = if (exp == 0) -149 else @as(i32, @intCast(exp)) - 150;
    if (binary_exponent < 0) exact.exponent = binary_exponent;
    var steps: i32 = if (binary_exponent < 0) -binary_exponent else binary_exponent;
    while (steps > 0) : (steps -= 1) try exact.multiply(if (binary_exponent < 0) 5 else 2);
    exact.normalize();
    if (expected.len != exact.len or expected.exponent != exact.exponent or expected.negative != exact.negative or
        !std.mem.eql(u8, expected.digits[0..expected.len], exact.digits[0..exact.len])) return error.UnsupportedVectorNumber;
    return candidate;
}
