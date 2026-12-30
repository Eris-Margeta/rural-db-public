//! Pure Board shape/record and strict canonical-JSON stand-in bridge.
//! No storage, admission receipts, CAS, leases, or artifact I/O.
//! Provisional schema/JSON choices are enumerated in R-B01a.md as SPEC-GAPs.
const std = @import("std");
pub const codec = @import("grove_shape.zig");
const A = std.mem.Allocator;
pub const Address = codec.Address;
pub const Value = codec.Value;
pub const max_safe_integer: u64 = 9_007_199_254_740_991;
// Worst case is a record of control-character text, escaped as six JSON bytes.
pub const json_limit = codec.limit * 6 + 4096;

const text: codec.Type = .text;
const addr: codec.Type = .addr;
const list_addr: codec.Type = .{ .list = &addr };
const list_text: codec.Type = .{ .list = &text };
fn field(comptime name: []const u8, comptime t: codec.Type) codec.Field {
    return .{ .name = name, .type = t };
}
fn enumeration(comptime names: []const []const u8) codec.Type {
    const fields = comptime blk: {
        var fs: [names.len]codec.Field = undefined;
        for (names, 0..) |name, i| fs[i] = field(name, .boolean);
        break :blk fs;
    };
    return .{ .one_of = &fields };
}
pub const budget_type: codec.Type = .{ .record = &.{
    field("bytes", .u64),     field("cpu_s", .u64),           field("instr", .u64),
    field("mem", .u64),       field("provider_tokens", .u64), field("receipts", .u64),
    field("usd_cents", .u64),
} };
pub const size_type = enumeration(&.{ "L", "M", "P", "S", "XS" });
pub const lane_type = enumeration(&.{ "B", "F", "G", "I", "K", "L", "M", "O", "P", "R", "S", "W", "Y" });
pub const class_type = enumeration(&.{ "decision", "deterministic", "external", "hermetic" });
pub const worker_type = enumeration(&.{ "astra", "fable", "free", "local", "opus", "owner", "sol", "sonnet" });

pub const Kind = enum {
    board,
    thread,
    post,
    task,
    claim,
    result,
    artifact_manifest,
    artifact_ref,
    review,
    card,
    checkpoint,
    verdict,
    decision,
    starved,
};
pub const Schema = struct { id: []const u8, type: codec.Type };
/// Structural types, in Kind order. Names/variants use unsigned byte order.
/// Shape IDs are registry names; Ch.02 addresses depend only on structure.
pub const schemas = [_]Schema{
    .{ .id = "board@1", .type = .{ .record = &.{field("threads", list_addr)} } },
    .{ .id = "thread@1", .type = .{ .record = &.{field("posts", list_addr)} } },
    .{ .id = "post@1", .type = .{ .record = &.{field("body", .{ .one_of = &.{ field("blob", .addr), field("inline", .text) } })} } },
    .{ .id = "task@1", .type = .{ .record = &.{ field("head", .addr), field("spec", .text), field("status", .text) } } },
    .{ .id = "claim@1", .type = .{ .record = &.{ field("agent", .addr), field("expected_head", .addr), field("task", .addr) } } },
    .{ .id = "result@1", .type = .{ .record = &.{ field("artifacts", list_addr), field("receipts", list_addr) } } },
    .{ .id = "artifact-manifest@1", .type = .{ .record = &.{ field("chunk_list", .addr), field("licence", .text), field("size", .u64), field("tree_root", .addr) } } },
    .{ .id = "artifact-ref@1", .type = .{ .record = &.{field("address", .addr)} } },
    .{ .id = "review@1", .type = .{ .record = &.{field("verdict", .addr)} } },
    .{ .id = "card@1", .type = .{ .record = &.{
        field("budget", budget_type),     field("class", class_type), field("deps", list_addr),
        field("exit", .text),             field("id", .text),         field("lane", lane_type),
        field("min_worker", worker_type), field("owns", list_text),   field("phase", .text),
        field("priority", .u64),          field("size", size_type),   field("status", .addr),
        field("tests", list_text),
    } } },
    .{ .id = "checkpoint@1", .type = .{ .record = &.{ field("notes", .text), field("tree_root", .addr) } } },
    .{ .id = "verdict@1", .type = .{ .record = &.{ field("candidate", .addr), field("evidence", .addr), field("outcome", enumeration(&.{ "fail", "pass", "unknown" })), field("rules_applied", list_addr) } } },
    .{ .id = "decision@1", .type = .{ .record = &.{ field("answer", .text), field("card", .addr) } } },
    .{ .id = "starved@1", .type = .{ .record = &.{ field("card", .addr), field("reason", .text) } } },
};
pub fn schema(kind: Kind) Schema {
    return schemas[@intFromEnum(kind)];
}
pub fn kindForId(id: []const u8) !Kind {
    for (schemas, 0..) |s, i| if (std.mem.eql(u8, id, s.id)) return @enumFromInt(i);
    return error.UnknownShape;
}
pub fn shapeBytes(a: A, kind: Kind) ![]u8 {
    return codec.encodeShape(a, schema(kind).type);
}
pub fn shapeAddress(a: A, kind: Kind) !Address {
    return codec.shapeAddress(a, schema(kind).type);
}

const Output = struct {
    a: A,
    buf: std.ArrayList(u8) = .empty,
    fn deinit(self: *Output) void {
        self.buf.deinit(self.a);
    }
    fn put(self: *Output, bytes: []const u8) !void {
        if (bytes.len > json_limit - self.buf.items.len) return error.TooLarge;
        try self.buf.appendSlice(self.a, bytes);
    }
    fn byte(self: *Output, b: u8) !void {
        try self.put(&.{b});
    }
    fn string(self: *Output, s: []const u8) !void {
        try codec.textValid(s);
        try self.byte('"');
        for (s) |b| switch (b) {
            '"' => try self.put("\\\""),
            '\\' => try self.put("\\\\"),
            8 => try self.put("\\b"),
            9 => try self.put("\\t"),
            10 => try self.put("\\n"),
            12 => try self.put("\\f"),
            13 => try self.put("\\r"),
            0...7, 11, 14...31 => {
                const hex = "0123456789abcdef";
                try self.put(&.{ '\\', 'u', '0', '0', hex[b >> 4], hex[b & 15] });
            },
            else => try self.byte(b),
        };
        try self.byte('"');
    }
};
fn isEnum(t: codec.Type) bool {
    if (t != .one_of) return false;
    for (t.one_of) |f| if (f.type != .boolean) return false;
    return true;
}
fn writeView(out: *Output, v: codec.View) anyerror!void {
    switch (v.type) {
        .boolean => try out.put(if (try v.boolean()) "true" else "false"),
        .u64 => {
            const n = try v.unsigned();
            if (n > max_safe_integer) return error.UnsafeInteger;
            var buf: [20]u8 = undefined;
            try out.put(try std.fmt.bufPrint(&buf, "{d}", .{n}));
        },
        .text => try out.string(try v.raw()),
        .bytes => {
            try out.byte('"');
            for (try v.raw()) |b| try out.put(&std.fmt.bytesToHex([_]u8{b}, .lower));
            try out.byte('"');
        },
        .addr => try out.string(&std.fmt.bytesToHex(&(try v.address()), .lower)),
        .record => |fs| {
            try out.byte('{');
            for (fs, 0..) |f, i| {
                if (i != 0) try out.byte(',');
                try out.string(f.name);
                try out.byte(':');
                try writeView(out, (try v.field(f.name)).?);
            }
            try out.byte('}');
        },
        .list => {
            try out.byte('[');
            for (0..try v.count()) |i| {
                if (i != 0) try out.byte(',');
                try writeView(out, try v.element(i));
            }
            try out.byte(']');
        },
        .opt => if (try v.optional()) |child| try writeView(out, child) else try out.put("null"),
        .one_of => |fs| {
            const variant = try v.variant();
            const f = fs[variant.index];
            if (isEnum(v.type)) {
                if (!try variant.value.boolean()) return error.InvalidEnum;
                try out.string(f.name);
            } else {
                try out.byte('{');
                try out.string(f.name);
                try out.byte(':');
                try writeView(out, variant.value);
                try out.byte('}');
            }
        },
        else => return error.UnsupportedBoardType,
    }
}
/// Validates canonical record bytes and the JSON-safe Board value domain.
/// Output owns its buffer. Reads borrow the existing canonical binary record.
pub fn encodeJson(a: A, kind: Kind, bytes: []const u8) ![]u8 {
    const view = try codec.decodeRecord(schema(kind).type, bytes, .{});
    var out = Output{ .a = a };
    defer out.deinit();
    try out.put("{\"shape\":");
    try out.string(schema(kind).id);
    try out.put(",\"value\":");
    try writeView(&out, view);
    try out.byte('}');
    return out.buf.toOwnedSlice(a);
}

// Parsing follows the trusted, bounded schema tree rather than arbitrary JSON
// nesting. Exact field/tag order and a final re-export check reject aliases.
const Parser = struct {
    a: A,
    bytes: []const u8,
    pos: usize = 0,
    fn peek(self: Parser) ?u8 {
        return if (self.pos < self.bytes.len) self.bytes[self.pos] else null;
    }
    fn take(self: *Parser, b: u8) !void {
        if (self.peek() != b) return error.NonCanonicalJson;
        self.pos += 1;
    }
    fn literal(self: *Parser, s: []const u8) !void {
        if (!std.mem.startsWith(u8, self.bytes[self.pos..], s)) return error.NonCanonicalJson;
        self.pos += s.len;
    }
    fn string(self: *Parser) ![]const u8 {
        try self.take('"');
        var buf: std.ArrayList(u8) = .empty;
        // Arena owned by decodeJson; no per-string cleanup is necessary.
        while (self.peek()) |b| {
            self.pos += 1;
            if (b == '"') {
                try codec.textValid(buf.items);
                return buf.items;
            }
            if (b < 32) return error.NonCanonicalJson;
            const decoded: u8 = if (b == '\\') blk: {
                const escape = self.peek() orelse return error.NonCanonicalJson;
                self.pos += 1;
                break :blk switch (escape) {
                    '"' => '"',
                    '\\' => '\\',
                    'b' => 8,
                    't' => 9,
                    'n' => 10,
                    'f' => 12,
                    'r' => 13,
                    'u' => uni: {
                        try self.literal("00");
                        const hi = self.peek() orelse return error.NonCanonicalJson;
                        self.pos += 1;
                        const lo = self.peek() orelse return error.NonCanonicalJson;
                        self.pos += 1;
                        const cp = (try nibble(hi)) * 16 + try nibble(lo);
                        // Other Unicode escapes and short-escape aliases refuse.
                        if (cp >= 32 or cp == 8 or cp == 9 or cp == 10 or cp == 12 or cp == 13) return error.NonCanonicalJson;
                        break :uni cp;
                    },
                    else => return error.NonCanonicalJson,
                };
            } else b;
            if (buf.items.len >= codec.limit) return error.TooLarge;
            try buf.append(self.a, decoded);
        }
        return error.NonCanonicalJson;
    }
    fn named(self: *Parser, name: []const u8) !void {
        if (!std.mem.eql(u8, try self.string(), name)) return error.NonCanonicalJson;
        try self.take(':');
    }
    fn number(self: *Parser) !u64 {
        const start = self.pos;
        var n: u64 = 0;
        while (self.peek()) |b| {
            if (b < '0' or b > '9') break;
            const digit: u64 = b - '0';
            if (n > (max_safe_integer - digit) / 10) return error.UnsafeInteger;
            n = n * 10 + digit;
            self.pos += 1;
        }
        if (self.pos == start or (self.pos > start + 1 and self.bytes[start] == '0')) return error.NonCanonicalJson;
        return n;
    }
    fn value(self: *Parser, t: codec.Type) anyerror!Value {
        return switch (t) {
            .boolean => blk: {
                if (self.peek() == 't') {
                    try self.literal("true");
                    break :blk .{ .boolean = true };
                }
                try self.literal("false");
                break :blk .{ .boolean = false };
            },
            .u64 => .{ .u64 = try self.number() },
            .text => .{ .text = try self.string() },
            .bytes => .{ .bytes = try self.hex() },
            .addr => blk: {
                const bytes = try self.hex();
                if (bytes.len != 36) return error.InvalidAddress;
                break :blk .{ .addr = bytes[0..36].* };
            },
            .record => |fs| blk: {
                try self.take('{');
                const values = try self.a.alloc(Value, fs.len);
                for (fs, values, 0..) |f, *v, i| {
                    if (i != 0) try self.take(',');
                    try self.named(f.name);
                    v.* = try self.value(f.type);
                }
                try self.take('}');
                break :blk .{ .record = values };
            },
            .list => |child| blk: {
                try self.take('[');
                var values: std.ArrayList(Value) = .empty;
                if (self.peek() != ']') while (true) {
                    // Every list element occupies at least one binary byte.
                    if (values.items.len >= codec.limit) return error.TooLarge;
                    try values.append(self.a, try self.value(child.*));
                    if (self.peek() != ',') break;
                    self.pos += 1;
                };
                try self.take(']');
                break :blk .{ .list = values.items };
            },
            .opt => |child| blk: {
                if (self.peek() == 'n') {
                    try self.literal("null");
                    break :blk .{ .opt = null };
                }
                const v = try self.a.create(Value);
                v.* = try self.value(child.*);
                break :blk .{ .opt = v };
            },
            .one_of => |fs| blk: {
                const is_enum = isEnum(t);
                if (!is_enum) try self.take('{');
                const name = try self.string();
                for (fs, 0..) |f, i| if (std.mem.eql(u8, f.name, name)) {
                    const v = try self.a.create(Value);
                    if (is_enum) v.* = .{ .boolean = true } else {
                        try self.take(':');
                        v.* = try self.value(f.type);
                        try self.take('}');
                    }
                    break :blk .{ .one_of = .{ .index = @intCast(i), .value = v } };
                };
                return error.InvalidTag;
            },
            else => error.UnsupportedBoardType,
        };
    }
    fn hex(self: *Parser) ![]const u8 {
        const s = try self.string();
        if (s.len % 2 != 0) return error.InvalidHex;
        const bytes = try self.a.alloc(u8, s.len / 2);
        for (bytes, 0..) |*b, i| b.* = (try nibble(s[i * 2])) * 16 + try nibble(s[i * 2 + 1]);
        return bytes;
    }
};
fn nibble(b: u8) !u8 {
    return switch (b) {
        '0'...'9' => b - '0',
        'a'...'f' => b - 'a' + 10,
        else => error.InvalidHex,
    };
}

pub const Record = struct {
    kind: Kind,
    bytes: []u8,
    pub fn deinit(self: *Record, a: A) void {
        a.free(self.bytes);
        self.* = undefined;
    }
};
/// Strict admission: no whitespace, reordering, duplicates, missing/extra fields,
/// numeric aliases, escaping aliases, non-NFC text, or unknown versions.
pub fn decodeJson(a: A, json: []const u8) !Record {
    if (json.len > json_limit) return error.TooLarge;
    var arena = std.heap.ArenaAllocator.init(a);
    defer arena.deinit();
    var p = Parser{ .a = arena.allocator(), .bytes = json };
    try p.take('{');
    try p.named("shape");
    const kind = try kindForId(try p.string());
    try p.take(',');
    try p.named("value");
    const value = try p.value(schema(kind).type);
    try p.take('}');
    if (p.pos != json.len) return error.NonCanonicalJson;
    const bytes = try codec.encodeRecord(a, schema(kind).type, value);
    errdefer a.free(bytes);
    const canonical = try encodeJson(a, kind, bytes);
    defer a.free(canonical);
    if (!std.mem.eql(u8, json, canonical)) return error.NonCanonicalJson;
    return .{ .kind = kind, .bytes = bytes };
}
/// A Board value must also lie in the JSON stand-in domain (safe integers,
/// enum sentinels). Returning bytes that cannot be exported is refused.
pub fn encodeRecord(a: A, kind: Kind, value: Value) ![]u8 {
    const bytes = try codec.encodeRecord(a, schema(kind).type, value);
    errdefer a.free(bytes);
    const json = try encodeJson(a, kind, bytes);
    a.free(json);
    return bytes;
}
/// Arena-compatible whole-byte BLAKE3 address in a Ch.02 36-byte slot.
/// Ordinary record identity is provisional: see SPEC-GAP in the result.
pub fn blobAddress(bytes: []const u8) Address {
    var address: Address = .{0} ** 36;
    address[0] = 0x1e;
    address[1] = 0x20;
    std.crypto.hash.Blake3.hash(bytes, address[2..34], .{});
    return address;
}
pub fn recordAddress(kind: Kind, bytes: []const u8) !Address {
    _ = try codec.decodeRecord(schema(kind).type, bytes, .{});
    return blobAddress(bytes);
}
/// RF-168's pure first-half check. Caller retains the original JSON; output is
/// canonical record bytes plus the independently recomputed content address.
/// Fresh-cell import/receipt retention belong to B-01b.
pub const Import = struct {
    record: Record,
    address: Address,
    pub fn deinit(self: *Import, a: A) void {
        self.record.deinit(a);
        self.* = undefined;
    }
};
pub fn importTest(a: A, json: []const u8) !Import {
    var first = try decodeJson(a, json);
    errdefer first.deinit(a);
    const exported = try encodeJson(a, first.kind, first.bytes);
    defer a.free(exported);
    if (!std.mem.eql(u8, json, exported)) return error.ImportDivergence;
    // Import the export a second time, rather than hashing the same buffer twice.
    var second = try decodeJson(a, exported);
    defer second.deinit(a);
    const address = try recordAddress(first.kind, first.bytes);
    const again = try recordAddress(second.kind, second.bytes);
    if (!std.mem.eql(u8, first.bytes, second.bytes) or !std.mem.eql(u8, &address, &again)) return error.ImportDivergence;
    return .{ .record = first, .address = address };
}

test "string rejects input above codec.limit and accepts codec.limit" {
    const a = std.testing.allocator;
    // Parser.string rejects decoded strings exceeding codec.limit (line 250) and accepts codec.limit.
    {
        const raw = try a.alloc(u8, codec.limit + 3);
        defer a.free(raw);
        raw[0] = '"';
        @memset(raw[1 .. codec.limit + 2], 'a');
        raw[codec.limit + 2] = '"';
        var arena = std.heap.ArenaAllocator.init(a);
        defer arena.deinit();
        var p = Parser{ .a = arena.allocator(), .bytes = raw };
        try std.testing.expectError(error.TooLarge, p.string());
    }

    {
        const raw = try a.alloc(u8, codec.limit + 2);
        defer a.free(raw);
        raw[0] = '"';
        @memset(raw[1 .. codec.limit + 1], 'a');
        raw[codec.limit + 1] = '"';
        var arena = std.heap.ArenaAllocator.init(a);
        defer arena.deinit();
        var p = Parser{ .a = arena.allocator(), .bytes = raw };
        const s = try p.string();
        try std.testing.expectEqual(codec.limit, s.len);
    }

    // decodeJson enforces total encoded record size <= codec.limit (answer + header + card).
    {
        const prefix = "{\"shape\":\"decision@1\",\"value\":{\"answer\":\"";
        const suffix = "\",\"card\":\"" ++ ("0" ** 72) ++ "\"}}";
        const buf = try a.alloc(u8, codec.limit);
        defer a.free(buf);
        @memset(buf, 'a');
        var json: std.ArrayList(u8) = .empty;
        defer json.deinit(a);
        try json.appendSlice(a, prefix);
        try json.appendSlice(a, buf);
        try json.appendSlice(a, suffix);
        try std.testing.expectError(error.TooLarge, decodeJson(a, json.items));
    }
}
