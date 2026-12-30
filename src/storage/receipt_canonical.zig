//! Byte-exact signed receipt body validation for GROVE contract 1.0.0 (§1.3, §2.9).
//! The body is a compact UTF-8 JSON object with strictly ordered lowercase ASCII
//! identifier keys, safe integers, and canonical JSON.stringify string escapes.
//! This accepts at most 16,384 bytes and 64 containers on an active path, including
//! the root. It does not allocate, build a value tree, or rewrite the supplied bytes.

const std = @import("std");

const max_body_bytes = 16_384;
const max_depth = 64;
const max_integer = 9_007_199_254_740_991;
const Invalid = error{InvalidRecord};

pub fn validate(body: []const u8) error{InvalidRecord}!void {
    if (body.len == 0 or body.len > max_body_bytes or body[0] != '{' or
        !std.unicode.utf8ValidateSlice(body)) return error.InvalidRecord;
    var parser: Parser = .{ .rest = body };
    try parser.value(0);
    if (parser.rest.len != 0) return error.InvalidRecord;
}

const Parser = struct {
    rest: []const u8,

    fn value(self: *Parser, depth: usize) Invalid!void {
        if (self.rest.len == 0) return error.InvalidRecord;
        switch (self.rest[0]) {
            '{', '[' => |open| {
                if (depth == max_depth) return error.InvalidRecord;
                self.rest = self.rest[1..];
                if (open == '{') return self.object(depth + 1);
                return self.array(depth + 1);
            },
            '"' => return self.string(),
            '-', '0'...'9' => return self.integer(),
            't' => return self.word("true"),
            'f' => return self.word("false"),
            'n' => return self.word("null"),
            else => return error.InvalidRecord,
        }
    }

    fn object(self: *Parser, depth: usize) Invalid!void {
        if (self.take('}')) return;
        var previous: []const u8 = "";
        while (true) {
            const name = try self.key();
            if (std.mem.order(u8, previous, name) != .lt or !self.take(':'))
                return error.InvalidRecord;
            previous = name;
            try self.value(depth);
            if (self.take('}')) return;
            if (!self.take(',')) return error.InvalidRecord;
        }
    }

    fn array(self: *Parser, depth: usize) Invalid!void {
        if (self.take(']')) return;
        while (true) {
            try self.value(depth);
            if (self.take(']')) return;
            if (!self.take(',')) return error.InvalidRecord;
        }
    }

    fn key(self: *Parser) Invalid![]const u8 {
        if (!self.take('"') or self.rest.len == 0 or !std.ascii.isLower(self.rest[0]))
            return error.InvalidRecord;
        const start = self.rest;
        self.rest = self.rest[1..];
        while (self.rest.len != 0) {
            switch (self.rest[0]) {
                'a'...'z', '0'...'9', '_' => self.rest = self.rest[1..],
                else => break,
            }
        }
        const name = start[0 .. start.len - self.rest.len];
        if (!self.take('"')) return error.InvalidRecord;
        return name;
    }

    fn string(self: *Parser) Invalid!void {
        self.rest = self.rest[1..];
        while (self.rest.len != 0) {
            const byte = self.rest[0];
            self.rest = self.rest[1..];
            switch (byte) {
                '"' => return,
                0...31 => return error.InvalidRecord,
                '\\' => try self.escape(),
                else => {},
            }
        }
        return error.InvalidRecord;
    }

    fn escape(self: *Parser) Invalid!void {
        if (self.rest.len == 0) return error.InvalidRecord;
        const byte = self.rest[0];
        self.rest = self.rest[1..];
        switch (byte) {
            '"', '\\', 'b', 't', 'n', 'f', 'r' => {},
            'u' => {
                if (self.rest.len < 4 or self.rest[0] != '0' or self.rest[1] != '0')
                    return error.InvalidRecord;
                const high = try hex(self.rest[2]);
                const low = try hex(self.rest[3]);
                switch (high * 16 + low) {
                    0...7, 11, 14...31 => self.rest = self.rest[4..],
                    else => return error.InvalidRecord,
                }
            },
            else => return error.InvalidRecord,
        }
    }

    fn integer(self: *Parser) Invalid!void {
        const negative = self.take('-');
        if (self.rest.len == 0 or !std.ascii.isDigit(self.rest[0])) return error.InvalidRecord;
        if (self.take('0')) {
            if (negative or (self.rest.len != 0 and std.ascii.isDigit(self.rest[0])))
                return error.InvalidRecord;
            return;
        }
        var magnitude: u64 = 0;
        while (self.rest.len != 0 and std.ascii.isDigit(self.rest[0])) {
            // Each previous magnitude passed the safe-integer check, so this cannot overflow.
            magnitude = magnitude * 10 + (self.rest[0] - '0');
            if (magnitude > max_integer) return error.InvalidRecord;
            self.rest = self.rest[1..];
        }
    }

    fn word(self: *Parser, literal: []const u8) Invalid!void {
        if (!std.mem.startsWith(u8, self.rest, literal)) return error.InvalidRecord;
        self.rest = self.rest[literal.len..];
    }

    fn take(self: *Parser, byte: u8) bool {
        if (self.rest.len == 0 or self.rest[0] != byte) return false;
        self.rest = self.rest[1..];
        return true;
    }

    fn hex(byte: u8) Invalid!u8 {
        return switch (byte) {
            '0'...'9' => byte - '0',
            'a'...'f' => byte - 'a' + 10,
            else => error.InvalidRecord,
        };
    }
};

test "RU-09 import canonical GROVE vectors and verbatim UTF-8" {
    try validate("{\"a\":[true,false,null],\"b\":1,\"c\":\"x\\\"y\\\\z\\n\\t\\u0001é/\u{2028}\"}");
    try validate("{\"a\":{},\"a_b\":9007199254740991,\"ab\":-5,\"z\":[]}");
    try validate("{\"a\":[0,-9007199254740991,\"\\b\\r\\f\\u0000\\u000b\\u001fé\u{2029}\u{1f334}\"]}");
    try validate("{}");
}

test "RU-09 import canonical rejects malformed and differently spelled bodies" {
    const invalid = [_][]const u8{
        "",                             "[]",                  "true",                     "{verbatim}",
        " {}",                          "{}\n",                "{}{}",                     "{\"a\":1 }",
        "{\"a\":1.5}",                  "{\"a\":1e3}",         "{\"a\":+1}",               "{\"a\":-0}",
        "{\"a\":01}",                   "{\"a\":-}",           "{\"a\":9007199254740992}", "{\"a\":-9007199254740992}",
        "{\"a\":18446744073709551616}", "{\"a\":truefalse}",   "{\"a\":[1,]}",             "{\"a\":1,}",
        "{\"a\":{\"a\":1,\"a\":2}}",    "{\"b\":1,\"a\":2}",   "{\"B\":1}",                "{\"\":1}",
        "{\"a-\":1}",
        "{\"é\":1}",
        "{\"\\u0061\":1}",              "{\"a\":\"\\u00e9\"}", "{\"a\":\"\\/\"}",          "{\"a\":\"\\u001F\"}",
        "{\"a\":\"\\u000a\"}",          "{\"a\":\"\\u0020\"}", "{\"a\":\"\\uD800\"}",      "{\"a\":\"\\u0\"}",
        "{\"a\":\"\\x\"}",              "{\"a\":\"\x00\"}",    "{\"a\":\"\xff\"}",         "{\"a\":\"\xed\xa0\x80\"}",
        "{\"a\":\"",                    "{\"a\"",
    };
    for (invalid) |body| try std.testing.expectError(error.InvalidRecord, validate(body));
}

test "RU-09 import canonical bounds body length and container depth" {
    var long: [max_body_bytes + 1]u8 = @splat('x');
    @memcpy(long[0..6], "{\"a\":\"");
    @memcpy(long[max_body_bytes - 2 .. max_body_bytes], "\"}");
    try validate(long[0..max_body_bytes]);
    @memcpy(long[max_body_bytes - 2 ..], "x\"}");
    try std.testing.expectError(error.InvalidRecord, validate(&long));

    const arrays = "[" ** 63 ++ "0" ++ "]" ** 63;
    try validate("{\"a\":" ++ arrays ++ "}");
    try std.testing.expectError(error.InvalidRecord, validate("{\"a\":[" ++ arrays ++ "]}"));
    try validate("{\"a\":" ** 63 ++ "{}" ++ "}" ** 63);
    try std.testing.expectError(error.InvalidRecord, validate("{\"a\":" ** 64 ++ "{}" ++ "}" ** 64));
}
