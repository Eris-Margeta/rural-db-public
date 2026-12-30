//! Property and hostile suite for src/product/json_limits.zig (bounded JSON
//! shape admission shared by durable codecs and protocol envelopes).
//! Pure buffers, no IO. Root test file at src/ so relative imports stay inside
//! the module path; does NOT import "rural".
//!
//! Run: zsh scripts/zig.sh test src/u1113d_json_limits_test.zig
const std = @import("std");
const testing = std.testing;
const jl = @import("product/json_limits.zig");

const Stats = struct { depth: usize = 0, fields: usize = 0, values: usize = 0, max_bytes: usize = 0 };

/// Random JSON generator that tracks exactly what preflight counts.
const Gen = struct {
    r: std.Random,
    out: []u8,
    n: usize = 0,
    st: Stats = .{},

    fn put(g: *Gen, s: []const u8) void {
        @memcpy(g.out[g.n..][0..s.len], s);
        g.n += s.len;
    }
    fn ws(g: *Gen) void {
        if (g.r.uintLessThan(u8, 4) != 0) return;
        const spaces = [_][]const u8{ " ", "\n", "\t", "\r\n  " };
        g.put(spaces[g.r.uintLessThan(usize, spaces.len)]);
    }
    fn string(g: *Gen) void {
        // raw spelling, decoded byte count
        const parts = [_]struct { []const u8, usize }{
            .{ "a", 1 },            .{ "\\n", 1 },  .{ "\\u00e9", 2 }, .{ "\\ud83c\\udf32", 4 },
            .{ "\xc3\xa9", 2 },     .{ "\\\\", 1 }, .{ "\\/", 1 },     .{ "\\u0000", 1 },
            .{ "\xe2\x82\xac", 3 }, .{ "\\\"", 1 },
        };
        g.put("\"");
        var decoded: usize = 0;
        for (0..g.r.uintAtMost(usize, 7)) |_| {
            const p = parts[g.r.uintLessThan(usize, parts.len)];
            g.put(p[0]);
            decoded += p[1];
        }
        g.put("\"");
        g.st.max_bytes = @max(g.st.max_bytes, decoded);
    }
    fn value(g: *Gen, depth: usize) void {
        g.st.values += 1;
        g.ws();
        const kind = g.r.uintLessThan(u8, 10);
        if (depth < 5 and kind < 4) {
            g.st.depth = @max(g.st.depth, depth + 1);
            const object = kind < 2;
            g.put(if (object) "{" else "[");
            g.ws();
            const k = g.r.uintAtMost(usize, 3);
            for (0..k) |i| {
                if (i > 0) g.put(",");
                if (object) {
                    g.ws();
                    g.string();
                    g.st.fields += 1;
                    g.ws();
                    g.put(":");
                }
                g.value(depth + 1);
            }
            g.ws();
            g.put(if (object) "}" else "]");
        } else switch (kind % 4) {
            0 => g.string(),
            1 => {
                const nums = [_][]const u8{ "0", "-1", "12.5e-3", "1E+2", "123456789", "-0.0", "9007199254740993" };
                const s = nums[g.r.uintLessThan(usize, nums.len)];
                g.put(s);
                g.st.max_bytes = @max(g.st.max_bytes, s.len);
            },
            2 => g.put(if (g.r.boolean()) "true" else "false"),
            else => g.put("null"),
        }
        g.ws();
    }
};

fn exactLimits(st: Stats, len: usize) jl.Limits {
    return .{
        .max_message_bytes = len,
        .max_depth = @max(st.depth, 1),
        .max_fields = @max(st.fields, 1),
        .max_values = st.values,
        .max_value_bytes = @max(st.max_bytes, 1),
    };
}

test "property: exact limits admit, each limit one tighter refuses with its own error" {
    var buf: [64 * 1024]u8 = undefined;
    var seed: u64 = 1;
    var tightened: [5]usize = @splat(0);
    while (seed <= 1500) : (seed += 1) {
        var prng = std.Random.DefaultPrng.init(seed);
        var g: Gen = .{ .r = prng.random(), .out = &buf };
        g.value(0);
        const doc = buf[0..g.n];
        try testing.expect(try std.json.validate(testing.allocator, doc));
        const exact = exactLimits(g.st, doc.len);
        try jl.preflight(testing.allocator, doc, exact);

        var l = exact;
        l.max_message_bytes -= 1;
        try testing.expectError(error.MessageTooLong, jl.preflight(testing.allocator, doc, l));
        tightened[0] += 1;
        if (g.st.depth >= 2) {
            l = exact;
            l.max_depth -= 1;
            try testing.expectError(error.TooDeep, jl.preflight(testing.allocator, doc, l));
            tightened[1] += 1;
        }
        if (g.st.fields >= 2) {
            l = exact;
            l.max_fields -= 1;
            try testing.expectError(error.TooManyFields, jl.preflight(testing.allocator, doc, l));
            tightened[2] += 1;
        }
        if (g.st.values >= 2) {
            l = exact;
            l.max_values -= 1;
            try testing.expectError(error.TooManyValues, jl.preflight(testing.allocator, doc, l));
            tightened[3] += 1;
        }
        if (g.st.max_bytes >= 2) {
            l = exact;
            l.max_value_bytes -= 1;
            try testing.expectError(error.ValueTooLong, jl.preflight(testing.allocator, doc, l));
            tightened[4] += 1;
        }
    }
    for (tightened) |t| try testing.expect(t > 200);
}

test "value bytes count decoded string bytes, not escape spelling" {
    const a = testing.allocator;
    // Six raw bytes, two decoded.
    try jl.preflight(a, "\"\\u00e9\"", .{ .max_value_bytes = 2 });
    try testing.expectError(error.ValueTooLong, jl.preflight(a, "\"\\u00e9\"", .{ .max_value_bytes = 1 }));
    // Surrogate pair: twelve raw bytes, four decoded.
    try jl.preflight(a, "[\"\\ud83c\\udf32\"]", .{ .max_value_bytes = 4 });
    try testing.expectError(error.ValueTooLong, jl.preflight(a, "[\"\\ud83c\\udf32\"]", .{ .max_value_bytes = 3 }));
    // Keys count too; numbers count their spelling.
    try testing.expectError(error.ValueTooLong, jl.preflight(a, "{\"abcd\":1}", .{ .max_value_bytes = 3 }));
    try testing.expectError(error.ValueTooLong, jl.preflight(a, "[1234]", .{ .max_value_bytes = 3 }));
    try jl.preflight(a, "[123]", .{ .max_value_bytes = 3 });
    // Keys are fields, not values; the root counts as a value.
    try jl.preflight(a, "{\"k\":1}", .{ .max_fields = 1, .max_values = 2 });
    try testing.expectError(error.TooManyValues, jl.preflight(a, "{\"k\":1}", .{ .max_values = 1 }));
    try testing.expectError(error.TooManyFields, jl.preflight(a, "{\"k\":1,\"j\":2}", .{ .max_fields = 1 }));
    // String values inside objects are not mistaken for keys.
    try jl.preflight(a, "{\"k\":\"v\",\"j\":\"w\"}", .{ .max_fields = 2, .max_values = 3 });
    try jl.preflight(a, "{\"k\":[\"a\",\"b\"],\"j\":{\"x\":\"y\"}}", .{ .max_fields = 3, .max_values = 6 });
}

test "invalid limits are refused before reading the frame" {
    const a = testing.allocator;
    const bad = [_]jl.Limits{
        .{ .max_depth = 0 },  .{ .max_depth = 65 }, .{ .max_depth = std.math.maxInt(usize) },
        .{ .max_fields = 0 }, .{ .max_values = 0 }, .{ .max_value_bytes = 0 },
    };
    for (bad) |l| try testing.expectError(error.InvalidLimits, jl.preflight(a, "\xff not json", l));
    try jl.preflight(a, "[]", .{ .max_depth = 64 });
}

test "hostile frames: syntax errors map to InvalidJson, bad UTF-8 to InvalidUtf8" {
    const a = testing.allocator;
    const invalid = [_][]const u8{
        "",                   " ",        "{",         "}",       "[",                 "]",              "[1,]",        "{\"a\":1,}",
        "{a:1}",              "{'a':1}",  "01",        "-",       "1.",                ".5",             "1e",          "+1",
        "NaN",                "Infinity", "-Infinity", "tru",     "nul",               "[1 2]",          "{\"a\" 1}",   "{\"a\":}",
        "{} {}",              "{}x",      "[]]",       "/*c*/{}", "{}//c",             "\"a",            "\"\\x\"",     "\"\\u12\"",
        "\"\x01\"",           "\"\n\"",   "[,1]",      "{,}",     "{\"a\":1 \"b\":2}", "\xef\xbb\xbf{}", "\"\\ud800\"", "\"\\udc00x\"",
        "\"\\ud83c\\u0041\"", "[1]\x00",
    };
    for (invalid) |s| {
        try testing.expect(!(try std.json.validate(a, s)));
        jl.preflight(a, s, .{}) catch |err| {
            try testing.expectEqual(error.InvalidJson, err);
            continue;
        };
        std.debug.print("accepted invalid JSON: {any}\n", .{s});
        return error.TestUnexpectedResult;
    }
    for ([_][]const u8{ "\"\xff\"", "\"\xc3\"", "\"\xed\xa0\x80\"", "\"\xc0\x80\"", "{\"\xf4\x90\x80\x80\":1}" }) |s|
        try testing.expectError(error.InvalidUtf8, jl.preflight(a, s, .{}));
    // Length is checked before UTF-8 and syntax.
    try testing.expectError(error.MessageTooLong, jl.preflight(a, "\xff\xff\xff", .{ .max_message_bytes = 2 }));
}

test "deep nesting is refused in bounded memory" {
    var deep: [200_000]u8 = undefined;
    @memset(deep[0..100_000], '[');
    @memset(deep[100_000..], ']');
    var mem: [4096]u8 = undefined;
    for ([_]usize{ 1, 16, 64 }) |d| {
        var fba = std.heap.FixedBufferAllocator.init(&mem);
        try testing.expectError(error.TooDeep, jl.preflight(fba.allocator(), &deep, .{ .max_message_bytes = deep.len, .max_depth = d, .max_values = 1 << 20 }));
    }
    // Exactly at the ceiling is admitted.
    var ok: [128]u8 = undefined;
    @memset(ok[0..64], '[');
    @memset(ok[64..], ']');
    try jl.preflight(testing.allocator, &ok, .{ .max_depth = 64, .max_values = 64 });
    try testing.expectError(error.TooDeep, jl.preflight(testing.allocator, &ok, .{ .max_depth = 63, .max_values = 64 }));
}

test "allocation failure at every point is ParseBudgetExceeded and leaks nothing" {
    const doc = "{\"k\\u00e9y\":[\"long \\n escaped \\u20ac string\",{\"n\":-12.5e3,\"t\":true}],\"z\":null}";
    var admitted = false;
    var i: usize = 0;
    while (i < 64) : (i += 1) {
        var failing = std.testing.FailingAllocator.init(testing.allocator, .{ .fail_index = i });
        jl.preflight(failing.allocator(), doc, .{}) catch |err| {
            try testing.expectEqual(error.ParseBudgetExceeded, err);
            continue;
        };
        admitted = true;
        break;
    }
    try testing.expect(admitted);
}

test "differential: mutated documents agree with std.json.validate under generous limits" {
    var buf: [64 * 1024]u8 = undefined;
    var prng = std.Random.DefaultPrng.init(0x15011);
    const r = prng.random();
    var refused: usize = 0;
    var admitted: usize = 0;
    for (0..3000) |seed| {
        var gp = std.Random.DefaultPrng.init(seed + 1_000_000);
        var g: Gen = .{ .r = gp.random(), .out = &buf };
        g.value(0);
        const doc = buf[0..g.n];
        const edits = 1 + r.uintLessThan(usize, 3);
        for (0..edits) |_| {
            const at = r.uintLessThan(usize, doc.len);
            const alphabet = "{}[],:\"\\ 0-.eEtfn1u";
            doc[at] = alphabet[r.uintLessThan(usize, alphabet.len)];
        }
        const expect_ok = try std.json.validate(testing.allocator, doc);
        if (jl.preflight(testing.allocator, doc, .{ .max_message_bytes = doc.len, .max_depth = 64, .max_fields = 1 << 20, .max_values = 1 << 20, .max_value_bytes = 1 << 20 })) |_| {
            try testing.expect(expect_ok);
            admitted += 1;
        } else |err| {
            if (err != error.InvalidUtf8) try testing.expectEqual(error.InvalidJson, err);
            try testing.expect(!expect_ok);
            refused += 1;
        }
    }
    try testing.expect(admitted > 100 and refused > 100);
}

test "mapParseError keeps the documented contract" {
    try testing.expectEqual(error.ParseBudgetExceeded, jl.mapParseError(error.OutOfMemory));
    try testing.expectEqual(error.ValueTooLong, jl.mapParseError(error.ValueTooLong));
    try testing.expectEqual(error.DuplicateField, jl.mapParseError(error.DuplicateField));
    try testing.expectEqual(error.InvalidJson, jl.mapParseError(error.SyntaxError));
    try testing.expectEqual(error.InvalidJson, jl.mapParseError(error.UnexpectedEndOfInput));
}
