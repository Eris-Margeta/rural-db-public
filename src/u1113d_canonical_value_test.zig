//! Property and hostile suite for src/model/canonical_value.zig: the
//! versioned scalar order, the prefix-free ordered key codec, SQL three-valued
//! logic, JSON integer admission and exact binary32 admission.
//! Pure buffers, no IO. Root test file at src/ so relative imports stay inside
//! the module path; does NOT import "rural".
//!
//! Run: zsh scripts/zig.sh test src/u1113d_canonical_value_test.zig
const std = @import("std");
const testing = std.testing;
const cv = @import("model/canonical_value.zig");
const Value = cv.Value;

const key_len = cv.magnitude_bytes + 2;
const two64: f64 = 18446744073709551616.0;

// ---------------------------------------------------------------- helpers

const Slot = struct {
    value: Value = .missing,
    text: [16]u8 = undefined,
    key: [160]u8 = undefined,
    key_len: usize = 0,
    fn bytes(self: *const Slot) []const u8 {
        return self.key[0..self.key_len];
    }
};

fn encodeAlloc(v: Value, out: []u8) []const u8 {
    return cv.encode(v, out) catch |err| std.debug.panic("encode {any}: {s}", .{ v, @errorName(err) });
}

/// Finite doubles whose magnitude stays below 2^64 (the codec's lattice).
fn randomFloat(r: std.Random) f64 {
    while (true) {
        const f: f64 = switch (r.uintLessThan(u8, 6)) {
            0 => @bitCast(r.int(u64)),
            1 => @bitCast((r.int(u64) & 0x800f_ffff_ffff_ffff) | (@as(u64, r.uintAtMost(u11, 1023 + 63)) << 52)),
            2 => @as(f64, @floatFromInt(r.intRangeAtMost(i64, -40, 40))) / @as(f64, @floatFromInt(@as(u64, 1) << r.uintAtMost(u6, 8))),
            3 => @bitCast(r.int(u64) & 0x800f_ffff_ffff_ffff), // subnormals and signed zero
            4 => @as(f64, @floatFromInt(r.int(i64))),
            else => @as(f64, @floatFromInt(r.int(u64))),
        };
        if (std.math.isFinite(f) and @abs(f) < two64) return f;
    }
}

fn randomValue(r: std.Random, slot: *Slot) void {
    slot.value = switch (r.uintLessThan(u8, 11)) {
        0 => .missing,
        1 => .null_value,
        2 => .{ .boolean = r.boolean() },
        3 => .{ .signed = r.int(i64) },
        4 => .{ .signed = r.intRangeAtMost(i64, -40, 40) },
        5 => .{ .unsigned = r.int(u64) },
        6 => .{ .unsigned = r.uintAtMost(u64, 40) },
        7, 8 => .{ .float = randomFloat(r) },
        else => blk: {
            const alphabet = [_][]const u8{ "\x00", "\x01", "a", "b", "\x7f", "\xc3\xa9", "\xf0\x9f\x8c\xb2" };
            var n: usize = 0;
            const parts = r.uintAtMost(usize, 3);
            for (0..parts) |_| {
                const piece = alphabet[r.uintLessThan(usize, alphabet.len)];
                @memcpy(slot.text[n..][0..piece.len], piece);
                n += piece.len;
            }
            break :blk .{ .string = slot.text[0..n] };
        },
    };
    slot.key_len = encodeAlloc(slot.value, &slot.key).len;
}

// ---------------------------------------------------------------- order

test "property: key byte order equals compare order, eq iff identical keys" {
    var seed: u64 = 1;
    while (seed <= 160) : (seed += 1) {
        var prng = std.Random.DefaultPrng.init(seed);
        const r = prng.random();
        var slots: [72]Slot = undefined;
        for (&slots) |*s| {
            s.* = .{};
            randomValue(r, s);
        }
        for (&slots) |*a| for (&slots) |*b| {
            const want = try cv.compare(a.value, b.value);
            try testing.expectEqual(want, std.mem.order(u8, a.bytes(), b.bytes()));
            try testing.expectEqual(want.invert(), try cv.compare(b.value, a.value));
        };
    }
}

test "property: compare is transitive over random triples" {
    var prng = std.Random.DefaultPrng.init(0x7a11);
    const r = prng.random();
    var slots: [48]Slot = undefined;
    for (&slots) |*s| {
        s.* = .{};
        randomValue(r, s);
    }
    for (&slots) |*a| for (&slots) |*b| for (&slots) |*c| {
        const ab = try cv.compare(a.value, b.value);
        const bc = try cv.compare(b.value, c.value);
        if (ab != .gt and bc != .gt) try testing.expect(try cv.compare(a.value, c.value) != .gt);
    };
}

test "numeric domain: integers and floats of equal value share one key" {
    const Pair = struct { a: Value, b: Value };
    const pairs = [_]Pair{
        .{ .a = .{ .unsigned = 0 }, .b = .{ .float = -0.0 } },
        .{ .a = .{ .signed = 0 }, .b = .{ .float = 0.0 } },
        .{ .a = .{ .signed = 5 }, .b = .{ .unsigned = 5 } },
        .{ .a = .{ .signed = -1 }, .b = .{ .float = -1.0 } },
        .{ .a = .{ .signed = std.math.minInt(i64) }, .b = .{ .float = -9223372036854775808.0 } },
        .{ .a = .{ .unsigned = 1 << 63 }, .b = .{ .float = 9223372036854775808.0 } },
        .{ .a = .{ .unsigned = 18446744073709549568 }, .b = .{ .float = 18446744073709549568.0 } },
    };
    for (pairs) |p| {
        var ka: [key_len]u8 = undefined;
        var kb: [key_len]u8 = undefined;
        try testing.expectEqual(std.math.Order.eq, try cv.compare(p.a, p.b));
        try testing.expectEqualSlices(u8, try cv.encode(p.a, &ka), try cv.encode(p.b, &kb));
    }
    // Neighbours that differ only past the 53-bit float mantissa stay distinct.
    try testing.expectEqual(std.math.Order.gt, try cv.compare(.{ .unsigned = std.math.maxInt(u64) }, .{ .float = 18446744073709549568.0 }));
    try testing.expectEqual(std.math.Order.gt, try cv.compare(.{ .signed = std.math.minInt(i64) + 1 }, .{ .float = -9223372036854775808.0 }));
    try testing.expectEqual(std.math.Order.lt, try cv.compare(.{ .float = std.math.floatTrueMin(f64) }, .{ .unsigned = 1 }));
    try testing.expectEqual(std.math.Order.gt, try cv.compare(.{ .float = std.math.floatTrueMin(f64) }, .{ .float = -std.math.floatTrueMin(f64) }));
}

test "rank order across domains is missing < null < false < true < number < string" {
    const ladder = [_]Value{ .missing, .null_value, .{ .boolean = false }, .{ .boolean = true }, .{ .signed = std.math.minInt(i64) }, .{ .float = -1e-300 }, .{ .unsigned = 0 }, .{ .float = 1e-300 }, .{ .unsigned = std.math.maxInt(u64) }, .{ .string = "" }, .{ .string = "\x00" }, .{ .string = "\x00\x00" }, .{ .string = "\x01" }, .{ .string = "a" }, .{ .string = "a\x00" }, .{ .string = "\xf0\x9f\x8c\xb2" } };
    var prev: [160]u8 = undefined;
    var prev_len: usize = 0;
    for (ladder, 0..) |v, i| {
        var key: [160]u8 = undefined;
        const k = try cv.encode(v, &key);
        if (i > 0) {
            try testing.expectEqual(std.math.Order.lt, try cv.compare(ladder[i - 1], v));
            try testing.expectEqual(std.math.Order.lt, std.mem.order(u8, prev[0..prev_len], k));
        }
        @memcpy(prev[0..k.len], k);
        prev_len = k.len;
    }
}

test "prefix-free: no key is a proper prefix of another" {
    var prng = std.Random.DefaultPrng.init(0xbeef);
    const r = prng.random();
    var slots: [96]Slot = undefined;
    for (&slots) |*s| {
        s.* = .{};
        randomValue(r, s);
    }
    for (&slots) |*a| for (&slots) |*b| {
        if (a.key_len < b.key_len) try testing.expect(!std.mem.startsWith(u8, b.bytes(), a.bytes()));
    };
}

// ---------------------------------------------------------------- validation

test "hostile operands: non-finite floats and invalid UTF-8 refused even when rank decides" {
    const bad_floats = [_]f64{ std.math.nan(f64), -std.math.nan(f64), std.math.inf(f64), -std.math.inf(f64), @bitCast(@as(u64, 0x7ff0_0000_0000_0001)) };
    const others = [_]Value{ .missing, .null_value, .{ .boolean = true }, .{ .unsigned = 1 }, .{ .string = "a" } };
    var key: [key_len]u8 = undefined;
    for (bad_floats) |f| {
        try testing.expectError(error.NonFinite, cv.encode(.{ .float = f }, &key));
        for (others) |o| {
            try testing.expectError(error.NonFinite, cv.compare(.{ .float = f }, o));
            try testing.expectError(error.NonFinite, cv.compare(o, .{ .float = f }));
            if (o != .missing and o != .null_value) try testing.expectError(error.NonFinite, cv.sqlEqual(o, .{ .float = f }));
        }
    }
    const bad_strings = [_][]const u8{ "\xff", "\xc3", "a\x80", "\xed\xa0\x80", "\xc0\x80", "\xf4\x90\x80\x80" };
    for (bad_strings) |s| {
        try testing.expectError(error.InvalidUtf8, cv.encode(.{ .string = s }, &key));
        for (others) |o| {
            try testing.expectError(error.InvalidUtf8, cv.compare(.{ .string = s }, o));
            try testing.expectError(error.InvalidUtf8, cv.compare(o, .{ .string = s }));
        }
    }
}

test "numbers at or above 2^64 are UnsupportedNumber; largest admitted double encodes" {
    var key: [key_len]u8 = undefined;
    for ([_]f64{ two64, -two64, 1e19 * 2.0, -1e300, std.math.floatMax(f64) }) |f|
        try testing.expectError(error.UnsupportedNumber, cv.encode(.{ .float = f }, &key));
    const largest: f64 = @bitCast(@as(u64, @bitCast(two64)) - 1);
    _ = try cv.encode(.{ .float = largest }, &key);
    _ = try cv.encode(.{ .float = -largest }, &key);
    // compare still orders them (no lattice limit there).
    try testing.expectEqual(std.math.Order.gt, try cv.compare(.{ .float = two64 }, .{ .unsigned = std.math.maxInt(u64) }));
    try testing.expectEqual(std.math.Order.lt, try cv.compare(.{ .float = -two64 }, .{ .signed = std.math.minInt(i64) }));
}

test "BufferTooSmall is exact for every domain" {
    var prng = std.Random.DefaultPrng.init(0x5eed);
    const r = prng.random();
    for (0..2000) |_| {
        var slot: Slot = .{};
        randomValue(r, &slot);
        var big: [160]u8 = undefined;
        @memset(&big, 0xaa);
        const k = try cv.encode(slot.value, big[0..slot.key_len]);
        try testing.expectEqualSlices(u8, slot.bytes(), k);
        if (slot.key_len > 0) try testing.expectError(error.BufferTooSmall, cv.encode(slot.value, big[0 .. slot.key_len - 1]));
    }
    try testing.expectError(error.BufferTooSmall, cv.encode(.missing, &[_]u8{}));
}

// ---------------------------------------------------------------- decode

fn expectCanonicalDecode(bytes: []const u8) !bool {
    var scratch: [160]u8 = undefined;
    const v = cv.decode(bytes, &scratch) catch return false;
    var again: [160]u8 = undefined;
    const k = cv.encode(v, &again) catch |err| {
        std.debug.print("decoded value does not re-encode: {s} {any}\n", .{ @errorName(err), bytes });
        return err;
    };
    try testing.expectEqualSlices(u8, bytes, k);
    return true;
}

test "property: decode(encode(v)) == v and re-encodes byte-identically" {
    var prng = std.Random.DefaultPrng.init(0xdec0de);
    const r = prng.random();
    for (0..20000) |_| {
        var slot: Slot = .{};
        randomValue(r, &slot);
        var scratch: [16]u8 = undefined;
        const v = try cv.decode(slot.bytes(), &scratch);
        try testing.expectEqual(std.math.Order.eq, try cv.compare(slot.value, v));
        // Canonical integer form: non-negative integral values decode as unsigned.
        switch (v) {
            .signed => |n| try testing.expect(n < 0),
            .float => |f| try testing.expect(@trunc(f) != f or f < -9223372036854775808.0),
            else => {},
        }
        try testing.expect(try expectCanonicalDecode(slot.bytes()));
    }
}

test "hostile decode: every single-bit flip of number and string keys is refused or canonical" {
    const seeds = [_]Value{ .{ .unsigned = 0 }, .{ .unsigned = 1 }, .{ .signed = -1 }, .{ .signed = std.math.minInt(i64) }, .{ .unsigned = std.math.maxInt(u64) }, .{ .float = 0.5 }, .{ .float = -std.math.floatTrueMin(f64) }, .{ .float = std.math.floatMin(f64) }, .{ .float = -1.0e-200 }, .{ .string = "" }, .{ .string = "a\x00b" }, .{ .boolean = true }, .null_value };
    for (seeds) |v| {
        var key: [160]u8 = undefined;
        const k = try cv.encode(v, &key);
        var work: [160]u8 = undefined;
        for (0..k.len * 8) |bit| {
            @memcpy(work[0..k.len], k);
            work[bit / 8] ^= @as(u8, 1) << @intCast(bit % 8);
            _ = try expectCanonicalDecode(work[0..k.len]);
        }
        // Truncation and extension never decode.
        for (0..k.len) |n| try testing.expect(!try expectCanonicalDecode(k[0..n]));
        @memcpy(work[0..k.len], k);
        work[k.len] = 0;
        try testing.expect(!try expectCanonicalDecode(work[0 .. k.len + 1]));
    }
}

test "hostile decode: random byte strings are refused or canonical" {
    var prng = std.Random.DefaultPrng.init(0x0bad);
    const r = prng.random();
    var buf: [key_len + 4]u8 = undefined;
    var accepted: usize = 0;
    for (0..60000) |i| {
        const len: usize = switch (i % 4) {
            0 => key_len,
            1 => r.uintAtMost(usize, 12),
            else => r.uintAtMost(usize, buf.len),
        };
        r.bytes(buf[0..len]);
        if (len > 0 and i % 3 == 0) buf[0] = ([_]u8{ 0x40, 0x50 })[i % 2];
        if (len > 2 and buf[0] == 0x40 and i % 5 == 0) {
            // Plausible numeric key: legal sign byte, low padding bits clear, sparse magnitude.
            buf[1] = r.uintAtMost(u8, 2);
            @memset(buf[2..len], if (buf[1] == 0) 0xff else 0);
            const at = 2 + r.uintLessThan(usize, len - 2);
            buf[at] ^= r.int(u8);
            if (len == key_len) buf[key_len - 1] &= if (buf[1] == 0) 0xff else 0xc0;
        }
        if (try expectCanonicalDecode(buf[0..len])) accepted += 1;
    }
    try testing.expect(accepted > 100);
}

test "decode string scratch: exact fit ok, one short is BufferTooSmall, zero escapes enforced" {
    var key: [160]u8 = undefined;
    const k = try cv.encode(.{ .string = "a\x00\x00b" }, &key);
    try testing.expectEqualSlices(u8, "\x50a\x00\xff\x00\xffb\x00\x00", k);
    var scratch: [4]u8 = undefined;
    const v = try cv.decode(k, &scratch);
    try testing.expectEqualSlices(u8, "a\x00\x00b", v.string);
    try testing.expectError(error.BufferTooSmall, cv.decode(k, scratch[0..3]));
    _ = try cv.decode("\x50\x00\x00", scratch[0..0]);
    try testing.expectError(error.InvalidEncoding, cv.decode("\x50a\x00\x01\x00\x00", &scratch));
    try testing.expectError(error.InvalidEncoding, cv.decode("\x50a\x00", &scratch));
    try testing.expectError(error.InvalidEncoding, cv.decode("\x50a", &scratch));
    try testing.expectError(error.InvalidEncoding, cv.decode("\x50\x00\x00\x00", &scratch));
    try testing.expectError(error.InvalidUtf8, cv.decode("\x50\xff\x00\x00", &scratch));
    for ([_][]const u8{ "", "\x00", "\x11", "\x10\x10", "\x31\x00", "\x40", "\x60" }) |bad|
        try testing.expectError(error.InvalidEncoding, cv.decode(bad, &scratch));
}

// ---------------------------------------------------------------- SQL logic

test "three-valued logic matches the Kleene min/max model exhaustively" {
    const T = cv.Truth;
    const all = [_]T{ .false_value, .unknown, .true_value };
    const lvl = struct {
        fn of(t: T) u2 {
            return switch (t) {
                .false_value => 0,
                .unknown => 1,
                .true_value => 2,
            };
        }
    };
    for (all) |a| {
        try testing.expectEqual(2 - @as(u2, lvl.of(a)), lvl.of(cv.sqlNot(a)));
        for (all) |b| {
            try testing.expectEqual(@min(lvl.of(a), lvl.of(b)), lvl.of(cv.sqlAnd(a, b)));
            try testing.expectEqual(@max(lvl.of(a), lvl.of(b)), lvl.of(cv.sqlOr(a, b)));
        }
    }
    const vals = [_]Value{ .missing, .null_value, .{ .boolean = false }, .{ .unsigned = 3 }, .{ .float = 3.0 }, .{ .string = "3" } };
    for (vals) |a| for (vals) |b| {
        const t = try cv.sqlEqual(a, b);
        if (a == .missing or a == .null_value or b == .missing or b == .null_value) {
            try testing.expectEqual(T.unknown, t);
        } else {
            try testing.expectEqual(try cv.compare(a, b) == .eq, t == .true_value);
        }
    };
}

// ---------------------------------------------------------------- parseInteger

test "parseInteger: JSON integer grammar, exact bounds, refusals" {
    const ok = [_]struct { []const u8, Value }{
        .{ "0", .{ .unsigned = 0 } },
        .{ "-0", .{ .signed = 0 } },
        .{ "7", .{ .unsigned = 7 } },
        .{ "-7", .{ .signed = -7 } },
        .{ "18446744073709551615", .{ .unsigned = std.math.maxInt(u64) } },
        .{ "-9223372036854775808", .{ .signed = std.math.minInt(i64) } },
    };
    for (ok) |c| try testing.expectEqual(std.math.Order.eq, try cv.compare(c[1], try cv.parseInteger(c[0])));
    try testing.expect((try cv.parseInteger("-9223372036854775808")).signed == std.math.minInt(i64));
    for ([_][]const u8{ "", "-", "+1", "01", "-01", "00", " 1", "1 ", "0x10", "1_000", "--1", "١" }) |bad|
        try testing.expectError(error.InvalidInteger, cv.parseInteger(bad));
    for ([_][]const u8{ "18446744073709551616", "99999999999999999999999", "-9223372036854775809", "-18446744073709551616" }) |bad|
        try testing.expectError(error.NumericOverflow, cv.parseInteger(bad));
    // A leading zero followed by a fraction or exponent is a JSON number, not a
    // malformed integer (was InvalidInteger before the fix).
    for ([_][]const u8{ "1.0", "1e3", "-2E1", "0.5", "-0.5", "0e1", "0E-1", "0.x" }) |bad|
        try testing.expectError(error.UnsupportedNumber, cv.parseInteger(bad));
}

test "property: parseInteger round-trips every printed i64/u64" {
    var prng = std.Random.DefaultPrng.init(42);
    const r = prng.random();
    var buf: [32]u8 = undefined;
    for (0..20000) |_| {
        const s = r.int(i64);
        const v = try cv.parseInteger(try std.fmt.bufPrint(&buf, "{d}", .{s}));
        try testing.expectEqual(std.math.Order.eq, try cv.compare(.{ .signed = s }, v));
        const u = r.int(u64);
        try testing.expectEqual(u, (try cv.parseInteger(try std.fmt.bufPrint(&buf, "{d}", .{u}))).unsigned);
    }
}

// ---------------------------------------------------------------- parseExactF32

/// Independent oracle: exact decimal of a finite f32 as "D" or "De-K"
/// (D an integer without trailing-zero stripping), using base-1e9 limbs.
const Exact = struct {
    buf: [200]u8 = undefined,
    len: usize = 0,
    digits_len: usize = 0, // length of the integer part D (sign excluded)
    neg_exp: u32 = 0, // K, the count of fractional decimal digits

    fn of(x: f32) Exact {
        var self: Exact = .{};
        const bits: u32 = @bitCast(x);
        const exp_field = (bits >> 23) & 0xff;
        var m: u64 = bits & 0x7fffff;
        if (exp_field != 0) m |= 1 << 23;
        const e: i32 = if (exp_field == 0) -149 else @as(i32, @intCast(exp_field)) - 150;
        var limbs: [20]u64 = @splat(0);
        limbs[0] = m % 1_000_000_000;
        limbs[1] = m / 1_000_000_000;
        var used: usize = 2;
        const factor: u64 = if (e < 0) 5 else 2;
        var steps: u32 = @intCast(@abs(e));
        while (steps > 0) : (steps -= 1) {
            var carry: u64 = 0;
            for (limbs[0..used]) |*l| {
                const t = l.* * factor + carry;
                l.* = t % 1_000_000_000;
                carry = t / 1_000_000_000;
            }
            if (carry != 0) {
                limbs[used] = carry;
                used += 1;
            }
        }
        while (used > 1 and limbs[used - 1] == 0) used -= 1;
        if (bits >> 31 != 0) {
            self.buf[0] = '-';
            self.len = 1;
        }
        const start = self.len;
        const head = std.fmt.bufPrint(self.buf[self.len..], "{d}", .{limbs[used - 1]}) catch unreachable;
        self.len += head.len;
        var i = used - 1;
        while (i > 0) {
            i -= 1;
            const part = std.fmt.bufPrint(self.buf[self.len..], "{d:0>9}", .{limbs[i]}) catch unreachable;
            self.len += part.len;
        }
        self.digits_len = self.len - start;
        self.neg_exp = if (e < 0) @intCast(-e) else 0;
        while (self.neg_exp > 0 and self.digits_len > 1 and self.buf[self.len - 1] == '0') {
            self.len -= 1;
            self.digits_len -= 1;
            self.neg_exp -= 1;
        }
        return self;
    }
    fn digits(self: *const Exact) []const u8 {
        return self.buf[self.len - self.digits_len .. self.len];
    }
    /// "De-K" (or "D" for integers).
    fn sci(self: *const Exact, out: []u8) []const u8 {
        if (self.neg_exp == 0) return std.fmt.bufPrint(out, "{s}", .{self.buf[0..self.len]}) catch unreachable;
        return std.fmt.bufPrint(out, "{s}e-{d}", .{ self.buf[0..self.len], self.neg_exp }) catch unreachable;
    }
    /// Plain positional form "[-]I.F".
    fn plain(self: *const Exact, out: []u8) []const u8 {
        const sign: []const u8 = if (self.len > self.digits_len) "-" else "";
        const d = self.digits();
        if (self.neg_exp == 0) return std.fmt.bufPrint(out, "{s}{s}", .{ sign, d }) catch unreachable;
        const k: usize = self.neg_exp;
        var n: usize = 0;
        @memcpy(out[n..][0..sign.len], sign);
        n += sign.len;
        if (d.len > k) {
            @memcpy(out[n..][0 .. d.len - k], d[0 .. d.len - k]);
            n += d.len - k;
        } else {
            out[n] = '0';
            n += 1;
        }
        out[n] = '.';
        n += 1;
        if (d.len < k) {
            @memset(out[n..][0 .. k - d.len], '0');
            n += k - d.len;
        }
        const frac = if (d.len > k) d[d.len - k ..] else d;
        @memcpy(out[n..][0..frac.len], frac);
        return out[0 .. n + frac.len];
    }
};

fn randomF32(r: std.Random) f32 {
    while (true) {
        const x: f32 = switch (r.uintLessThan(u8, 4)) {
            0 => @bitCast(r.int(u32)),
            1 => @bitCast(r.int(u32) & 0x807f_ffff), // subnormals
            2 => @as(f32, @floatFromInt(r.intRangeAtMost(i32, -100000, 100000))) / 64.0,
            else => @bitCast(r.int(u32) | 0x7f00_0000 & ~@as(u32, 0x0080_0000)),
        };
        if (std.math.isFinite(x)) return x;
    }
}

test "property: exact decimal of every sampled f32 is admitted bit-exactly (sci and plain)" {
    var prng = std.Random.DefaultPrng.init(0xf32);
    const r = prng.random();
    var out: [400]u8 = undefined;
    var checked: usize = 0;
    for (0..12000) |_| {
        const x = randomF32(r);
        const ex = Exact.of(x);
        const sci = ex.sci(&out);
        try testing.expectEqual(@as(u32, @bitCast(x)), @as(u32, @bitCast(try cv.parseExactF32(sci))));
        const plain = ex.plain(&out);
        if (plain.len <= 256) {
            try testing.expectEqual(@as(u32, @bitCast(x)), @as(u32, @bitCast(try cv.parseExactF32(plain))));
            checked += 1;
        }
    }
    try testing.expect(checked > 1000);
}

test "property: a non-integral f32 decimal nudged in its last digit is never admitted" {
    var prng = std.Random.DefaultPrng.init(0xa11);
    const r = prng.random();
    var out: [400]u8 = undefined;
    var tried: usize = 0;
    for (0..12000) |_| {
        const x = randomF32(r);
        const ex = Exact.of(x);
        if (ex.neg_exp == 0) continue;
        const sci = ex.sci(&out);
        const at = ex.len - 1; // last digit of D, before "e-K"
        try testing.expectEqual(@as(u8, '5'), out[at]);
        for ([_]u8{ '4', '6' }) |digit| {
            out[at] = digit;
            try testing.expectError(error.UnsupportedVectorNumber, cv.parseExactF32(sci));
        }
        out[at] = '5';
        tried += 1;
    }
    try testing.expect(tried > 1000);
}

test "parseExactF32 boundaries and hostile tokens" {
    const ok = [_]struct { []const u8, f32 }{
        .{ "0", 0.0 },
        .{ "1", 1.0 },
        .{ "1.5", 1.5 },
        .{ "-0.25", -0.25 },
        .{ "1E2", 100.0 },
        .{ "1e+2", 100.0 },
        .{ "2500e-2", 25.0 },
        .{ "0.000", 0.0 },
        .{ "16777216", 16777216.0 },
        .{ "340282346638528859811704183484516925440", std.math.floatMax(f32) },
    };
    for (ok) |c| try testing.expectEqual(@as(u32, @bitCast(c[1])), @as(u32, @bitCast(try cv.parseExactF32(c[0]))));
    try testing.expect(std.math.signbit(try cv.parseExactF32("-0")));
    const bad = [_][]const u8{
        "",      "-",         "+1",   "01",    "00",       "1.",
        ".5",    "1e",        "1e+",  "1e-",   " 1",       "1 ",
        "0x1p3", "inf",       "-inf", "nan",   "NaN",      "Infinity",
        "1e513", "1e-150",    "1e39", "0.1",   "16777217", "3.4028235e38",
        "1e-45", "1.0e-45.0", "--1",  "1e1e1", "1_0",      "1,5",
        "340282366920938463463374607431768211456", // 2^128, past f32 max
    };
    for (bad) |s| try testing.expectError(error.UnsupportedVectorNumber, cv.parseExactF32(s));
    // Length and significant-digit caps.
    var long: [300]u8 = undefined;
    @memset(&long, '1');
    try testing.expectError(error.UnsupportedVectorNumber, cv.parseExactF32(long[0..257]));
    try testing.expectError(error.UnsupportedVectorNumber, cv.parseExactF32(long[0..129]));
    // 256 chars with zeros only beyond the significand stays admissible.
    long[0] = '0';
    long[1] = '.';
    @memset(long[2..256], '0');
    try testing.expectEqual(@as(f32, 0.0), try cv.parseExactF32(long[0..256]));
    // Exponent digits past the overflow guard are refused, not wrapped.
    try testing.expectError(error.UnsupportedVectorNumber, cv.parseExactF32("1e99999999999999999999"));
    try testing.expectError(error.UnsupportedVectorNumber, cv.parseExactF32("1e-99999999999999999999"));
}
