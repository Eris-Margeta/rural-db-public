//! ReadAt pages from an already authenticated scope and selected generation.
//!
//! Wire layout: `RTR1`, u16 version, u16 ReadAt opcode, u64 generation,
//! u32 entry count, ordered entries, and an optional next cursor. Integers
//! are little-endian. Each entry is a u32-length byte string key, a u64 key
//! generation and an optional 34-byte BLAKE3 address. Each optional uses a
//! u8 tag (0 absent, 1 present). A present cursor is a u32-length byte string.
//! Every byte shown here counts against the request credit.
const std = @import("std");
const t = @import("transaction_types.zig");
const r = @import("transaction_records.zig");
const Tree = @import("transaction_tree.zig").Tree;
const wire = @import("transaction_wire.zig");
const Allocator = std.mem.Allocator;

const magic = "RTR1";
const header_bytes = 4 + 2 + 2 + 8 + 4;
const base_bytes = header_bytes + 1; // Header and cursor presence tag.

pub const Entry = struct { key: []const u8, value: r.Key };

pub const Page = struct {
    entries: []Entry,
    next: ?[]const u8,
    generation: u64,

    pub fn deinit(self: Page, a: Allocator) void {
        for (self.entries) |entry| a.free(entry.key);
        a.free(self.entries);
        if (self.next) |cursor| a.free(cursor);
    }

    /// The caller owns the returned buffer.
    pub fn encode(self: Page, a: Allocator) ![]u8 {
        var size: usize = base_bytes;
        var previous: []const u8 = "";
        for (self.entries) |entry| {
            if (entry.key.len > t.max_key or std.mem.order(u8, previous, entry.key) != .lt or
                entry.value.generation > self.generation) return error.Malformed;
            if (entry.value.address) |hash| {
                if (entry.value.generation == 0) return error.Malformed;
                _ = r.valid(hash) catch return error.Malformed;
            }
            size += entrySize(entry.key, entry.value);
            if (size > t.max_credit) return error.RequestTooLarge;
            previous = entry.key;
        }
        if (self.next) |cursor| {
            if (self.entries.len == 0 or !std.mem.eql(u8, previous, cursor)) return error.Malformed;
            size += cursorSize(cursor);
            if (size > t.max_credit) return error.RequestTooLarge;
        }

        const bytes = try a.alloc(u8, size);
        bytes[0..4].* = magic.*;
        std.mem.writeInt(u16, bytes[4..6], t.version, .little);
        std.mem.writeInt(u16, bytes[6..8], @intFromEnum(t.Operation.read_at), .little);
        std.mem.writeInt(u64, bytes[8..16], self.generation, .little);
        std.mem.writeInt(u32, bytes[16..20], @intCast(self.entries.len), .little);
        var writer: Writer = .{ .rest = bytes[header_bytes..] };
        for (self.entries) |entry| {
            writer.string(entry.key);
            writer.int(u64, entry.value.generation);
            writer.int(u8, @intFromBool(entry.value.address != null));
            if (entry.value.address) |hash| writer.bytes(&hash);
        }
        writer.int(u8, @intFromBool(self.next != null));
        if (self.next) |cursor| writer.string(cursor);
        std.debug.assert(writer.rest.len == 0);
        return bytes;
    }
};

const Writer = struct {
    rest: []u8,

    fn bytes(w: *Writer, value: []const u8) void {
        @memcpy(w.rest[0..value.len], value);
        w.rest = w.rest[value.len..];
    }

    fn int(w: *Writer, comptime T: type, value: T) void {
        std.mem.writeInt(T, w.rest[0..@sizeOf(T)], value, .little);
        w.rest = w.rest[@sizeOf(T)..];
    }

    fn string(w: *Writer, value: []const u8) void {
        w.int(u32, @intCast(value.len));
        w.bytes(value);
    }
};

fn cursorSize(key: []const u8) usize {
    return @sizeOf(u32) + key.len;
}

fn entrySize(key: []const u8, value: r.Key) usize {
    return cursorSize(key) + @sizeOf(u64) + 1 + if (value.address != null) @sizeOf(t.Hash) else @as(usize, 0);
}

const Builder = struct {
    a: Allocator,
    generation: u64,
    credit: usize,
    entries: std.ArrayList(Entry) = .empty,
    size: usize = base_bytes,
    more: bool = false,
    prefix: []const u8 = "",

    fn append(b: *Builder, key: []const u8, value: r.Key) !bool {
        if (value.generation > b.generation) return error.Corrupt;
        const size = entrySize(key, value);
        if (size > b.credit - b.size) {
            b.more = true;
            return false;
        }
        const copy = try b.a.dupe(u8, key);
        errdefer b.a.free(copy);
        try b.entries.append(b.a, .{ .key = copy, .value = value });
        b.size += size;
        return true;
    }

    fn lookup(b: *Builder, tree: Tree, key: []const u8, missing: ?r.Key) !bool {
        const raw = try tree.get(b.a, key) orelse {
            if (missing) |value| return b.append(key, value);
            return true;
        };
        defer b.a.free(raw);
        return b.append(key, try r.Key.decode(raw));
    }

    fn visit(b: *Builder, key: []const u8, raw: []const u8) anyerror!bool {
        if (!std.mem.startsWith(u8, key, b.prefix)) return false;
        return b.append(key, try r.Key.decode(raw));
    }

    fn finish(b: *Builder) !Page {
        var next: ?[]const u8 = null;
        errdefer if (next) |key| b.a.free(key);
        if (b.more) {
            // First find the longest prefix whose rows fit without a cursor.
            // If rows remain, discard trailing entries until the continuation
            // also fits. Its key length may differ from one entry to the next.
            while (b.entries.getLastOrNull()) |last| {
                if (cursorSize(last.key) <= b.credit - b.size) {
                    next = try b.a.dupe(u8, last.key);
                    break;
                }
                _ = b.entries.pop();
                b.size -= entrySize(last.key, last.value);
                b.a.free(last.key);
            } else return error.CreditTooSmall;
        }
        return .{ .entries = try b.entries.toOwnedSlice(b.a), .next = next, .generation = b.generation };
    }

    fn deinit(b: *Builder) void {
        for (b.entries.items) |entry| b.a.free(entry.key);
        b.entries.deinit(b.a);
    }
};

/// The host selects the exact immutable key table for q.generation after
/// authorizing q.scope. A successful response advances or ends the scan.
/// CreditTooSmall means the response cannot fit without losing progress.
pub fn read(a: Allocator, tree: Tree, q: t.ReadAt) !Page {
    try wire.validate(.{ .read_at = q });
    if (q.credit < base_bytes) return error.CreditTooSmall;
    var result: Builder = .{ .a = a, .credit = q.credit, .generation = q.generation };
    defer result.deinit();
    if (q.prefix) |prefix| {
        result.prefix = prefix;
        if (q.cursor) |cursor| {
            try tree.walk(a, cursor, &result, Builder.visit);
        } else if (prefix.len == 0) {
            try tree.walk(a, null, &result, Builder.visit);
        } else {
            // The tree cursor is exclusive. Include the exact prefix itself
            // before seeking its descendants.
            if (try result.lookup(tree, prefix, null)) try tree.walk(a, prefix, &result, Builder.visit);
        }
    } else {
        for (q.keys) |key| {
            if (q.cursor) |cursor| if (std.mem.order(u8, key, cursor) != .gt) continue;
            if (!try result.lookup(tree, key, .{})) break;
        }
    }
    return result.finish();
}

const testing = std.testing;
const Arena = @import("arena.zig").Arena;
const test_scope: t.Scope = .{ .store_id = @splat(1), .tenant_id = @splat(2), .domain_id = @splat(3) };
const sample_hash: t.Hash = .{ 0x1e, 0x20 } ++ [_]u8{0x5a} ** 32;

test "transaction read exact keys distinguish absent, tombstone and bound values" {
    const a = testing.allocator;
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var arena = try Arena.open(a, testing.io, tmp.dir, "arena", .{ .sync = false });
    defer arena.close();
    var tree: Tree = .{ .arena = &arena };
    const bound: r.Key = .{ .generation = 2, .address = sample_hash };
    const deleted: r.Key = .{ .generation = 3 };
    try tree.put(a, "b", &bound.encode());
    const snapshot = tree;
    try tree.put(a, "b", &deleted.encode());
    try tree.put(a, "c", &bound.encode());

    var q: t.ReadAt = .{ .scope = test_scope, .generation = 3, .keys = &.{ "a", "b", "c" }, .credit = 40 };
    const page = try read(a, tree, q);
    defer page.deinit(a);
    try testing.expectEqual(3, page.generation);
    try testing.expectEqual(1, page.entries.len);
    try testing.expectEqualStrings("a", page.entries[0].key);
    try testing.expectEqual(r.Key{}, page.entries[0].value);
    try testing.expectEqualStrings("a", page.next.?);
    const bytes = try page.encode(a);
    defer a.free(bytes);
    const expected = "RTR1\x01\x00\x05\x01\x03\x00\x00\x00\x00\x00\x00\x00\x01\x00\x00\x00" ++
        "\x01\x00\x00\x00a\x00\x00\x00\x00\x00\x00\x00\x00\x00" ++ "\x01\x01\x00\x00\x00a";
    try testing.expectEqualSlices(u8, expected, bytes);
    try testing.expectEqual(q.credit, bytes.len);
    q.credit -= 1;
    try testing.expectError(error.CreditTooSmall, read(a, tree, q));

    q.cursor = page.next;
    q.credit = 21 + 14 + 48;
    const tail = try read(a, tree, q);
    defer tail.deinit(a);
    try testing.expectEqual(2, tail.entries.len);
    try testing.expectEqualStrings("b", tail.entries[0].key);
    try testing.expectEqual(deleted, tail.entries[0].value);
    try testing.expectEqual(bound, tail.entries[1].value);
    try testing.expectEqual(null, tail.next);
    const tail_bytes = try tail.encode(a);
    defer a.free(tail_bytes);
    try testing.expectEqual(q.credit, tail_bytes.len);
    try testing.expectEqualSlices(u8, &sample_hash, tail_bytes[tail_bytes.len - 35 ..][0..34]);
    try testing.expectEqual(0, tail_bytes[tail_bytes.len - 1]);

    q.generation = 2;
    const earlier = try read(a, snapshot, q);
    defer earlier.deinit(a);
    try testing.expectEqual(bound, earlier.entries[0].value);
    try testing.expectEqual(r.Key{}, earlier.entries[1].value);
    try testing.expectError(error.Corrupt, read(a, tree, q));
}

test "transaction read binary prefix includes itself and seeks exclusive cursors" {
    const a = testing.allocator;
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var arena = try Arena.open(a, testing.io, tmp.dir, "arena", .{ .sync = false });
    defer arena.close();
    var tree: Tree = .{ .arena = &arena };
    const tombstone: r.Key = .{ .generation = 1 };
    for ([_][]const u8{ "\x00", "\x00\x80", "\x00\xff", "\x01", "\xff" }) |key| {
        try tree.put(a, key, &tombstone.encode());
    }
    var q: t.ReadAt = .{ .scope = test_scope, .generation = 1, .prefix = "\x00", .credit = 40 };
    const page = try read(a, tree, q);
    defer page.deinit(a);
    try testing.expectEqual(1, page.entries.len);
    try testing.expectEqualStrings("\x00", page.entries[0].key);
    try testing.expectEqual(tombstone, page.entries[0].value);
    try testing.expectEqualStrings("\x00", page.next.?);
    q.cursor = "\x00\x81"; // A prefix cursor can fall between entries.
    q.credit = 36;
    const tail = try read(a, tree, q);
    defer tail.deinit(a);
    try testing.expectEqual(1, tail.entries.len);
    try testing.expectEqualStrings("\x00\xff", tail.entries[0].key);
    try testing.expectEqual(null, tail.next);

    q.cursor = null;
    q.prefix = "\xff";
    const last = try read(a, tree, q);
    defer last.deinit(a);
    try testing.expectEqual(1, last.entries.len);
    try testing.expectEqual(null, last.next);
    q.prefix = "\x01\x00";
    q.credit = 21;
    const empty = try read(a, tree, q);
    defer empty.deinit(a);
    try testing.expectEqual(0, empty.entries.len);
    try testing.expectEqual(null, empty.next);
    const bytes = try empty.encode(a);
    defer a.free(bytes);
    try testing.expectEqual(q.credit, bytes.len);
}

test "transaction read reserves the continuation cursor and validates before loading" {
    const a = testing.allocator;
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var arena = try Arena.open(a, testing.io, tmp.dir, "arena", .{ .sync = false });
    defer arena.close();
    var tree: Tree = .{ .arena = &arena };
    tree.root = sample_hash; // The requested tree is deliberately missing.
    var q: t.ReadAt = .{ .scope = test_scope, .generation = 1, .keys = &.{ "b", "a" }, .credit = 20 };
    try testing.expectError(error.Malformed, read(a, tree, q));
    q.keys = &.{ "a", "b" };
    try testing.expectError(error.CreditTooSmall, read(a, tree, q));
    q.credit = 21;
    try testing.expectError(error.Corrupt, read(a, tree, q));

    tree.root = null;
    const value: r.Key = .{ .generation = 1 };
    const longer = [_]u8{'a'} ** 100;
    try tree.put(a, "a", &value.encode());
    try tree.put(a, &longer, &value.encode());
    try tree.put(a, "b", &value.encode());
    q.keys = &.{};
    q.prefix = "";
    q.credit = 21 + 14 + 113;
    const page = try read(a, tree, q);
    defer page.deinit(a);
    try testing.expectEqual(1, page.entries.len);
    try testing.expectEqualStrings("a", page.next.?);
    q.cursor = page.next;
    q.credit = 21 + 113 + 14;
    const tail = try read(a, tree, q);
    defer tail.deinit(a);
    try testing.expectEqual(2, tail.entries.len);
    try testing.expectEqualSlices(u8, &longer, tail.entries[0].key);
    try testing.expectEqualStrings("b", tail.entries[1].key);
    try testing.expectEqual(null, tail.next);
}
