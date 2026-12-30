//! Persistent AVL index over immutable, BLAKE3-addressed Arena blobs.
//! Each node has a canonical encoding. Retain a root hash to keep a snapshot.
//! Keys compare as unsigned bytes. Values, including empty values and any
//! caller-defined tombstones, are opaque to the index.
const std = @import("std");
const storage = @import("arena.zig");
const Allocator = std.mem.Allocator;

pub const Hash = storage.Hash;
pub const max_key_bytes = 4096;
pub const max_value_bytes = 65536;

// A child reference encodes its height and its complete multihash. A missing
// child is all zero bytes. The parent height is derived from its children.
const magic = "RTAVL001";
const ref_bytes = 1 + @sizeOf(Hash);
const refs_offset = magic.len + 2 + 4;
const header_bytes = refs_offset + 2 * ref_bytes;
pub const max_node_bytes = header_bytes + max_key_bytes + max_value_bytes;
// An AVL tree with a u64-representable node count fits within this height.
pub const max_height = 96;

const Ref = struct {
    hash: Hash,
    height: u8,

    fn decode(bytes: *const [ref_bytes]u8) !?Ref {
        const h = bytes[0];
        const hash = bytes[1..ref_bytes].*;
        if (h == 0) {
            if (!std.mem.allEqual(u8, &hash, 0)) return error.Corrupt;
            return null;
        }
        if (h >= max_height or !validHash(hash)) return error.Corrupt;
        return .{ .hash = hash, .height = h };
    }

    fn encode(ref: ?Ref, bytes: *[ref_bytes]u8) void {
        if (ref) |r| {
            bytes[0] = r.height;
            bytes[1..ref_bytes].* = r.hash;
        } else @memset(bytes, 0);
    }
};

fn validHash(hash: Hash) bool {
    return hash[0] == 0x1e and hash[1] == 0x20;
}

fn height(ref: ?Ref) u8 {
    return if (ref) |r| r.height else 0;
}

const Side = enum(u1) {
    left,
    right,

    fn other(side: Side) Side {
        return switch (side) {
            .left => .right,
            .right => .left,
        };
    }
};

const Bounds = struct {
    lower: ?[]const u8 = null,
    upper: ?[]const u8 = null,

    fn contains(bounds: Bounds, key: []const u8) bool {
        if (bounds.lower) |lo| if (std.mem.order(u8, lo, key) != .lt) return false;
        if (bounds.upper) |hi| if (std.mem.order(u8, key, hi) != .lt) return false;
        return true;
    }

    fn child(bounds: Bounds, key: []const u8, side: Side) Bounds {
        return switch (side) {
            .left => .{ .lower = bounds.lower, .upper = key },
            .right => .{ .lower = key, .upper = bounds.upper },
        };
    }
};

const Entry = struct {
    key: []const u8,
    value: []const u8,
    children: [2]?Ref = .{ null, null },

    fn child(entry: Entry, side: Side) ?Ref {
        return entry.children[@intFromEnum(side)];
    }

    fn setChild(entry: *Entry, side: Side, ref: ?Ref) void {
        entry.children[@intFromEnum(side)] = ref;
    }

    fn heavySide(entry: Entry) ?Side {
        const left = height(entry.child(.left));
        const right = height(entry.child(.right));
        if (left > right + 1) return .left;
        if (right > left + 1) return .right;
        return null;
    }

    fn nodeHeight(entry: Entry) u8 {
        return 1 + @max(height(entry.child(.left)), height(entry.child(.right)));
    }
};

const Node = struct {
    bytes: []u8,
    entry: Entry,

    fn decode(bytes: []u8, hash: Hash, expected_height: ?u8, bounds: Bounds) !Node {
        if (bytes.len < header_bytes or bytes.len > max_node_bytes or
            !std.mem.startsWith(u8, bytes, magic) or
            !std.mem.eql(u8, &storage.blake3Multihash(bytes), &hash)) return error.Corrupt;

        const key_len: usize = std.mem.readInt(u16, bytes[magic.len..][0..2], .little);
        const value_len: usize = std.mem.readInt(u32, bytes[magic.len + 2 ..][0..4], .little);
        if (key_len == 0 or key_len > max_key_bytes or value_len > max_value_bytes or
            bytes.len != header_bytes + key_len + value_len) return error.Corrupt;

        const entry: Entry = .{
            .key = bytes[header_bytes..][0..key_len],
            .value = bytes[header_bytes + key_len ..],
            .children = .{
                try Ref.decode(bytes[refs_offset..][0..ref_bytes]),
                try Ref.decode(bytes[refs_offset + ref_bytes ..][0..ref_bytes]),
            },
        };
        if (!bounds.contains(entry.key) or entry.heavySide() != null) return error.Corrupt;
        if (expected_height) |h| if (entry.nodeHeight() != h) return error.Corrupt;
        return .{ .bytes = bytes, .entry = entry };
    }
};

/// The Arena and its serialization contract also apply to this borrowed handle.
pub const Tree = struct {
    arena: *storage.Arena,
    root: ?Hash = null,
    /// Recompute the same successor path on recovery. Never repair a missing
    /// node by writing it back before the committed history is trusted.
    verify_only: bool = false,

    /// The caller owns the returned value and frees it with `a`.
    pub fn get(self: Tree, a: Allocator, key: []const u8) !?[]u8 {
        try validateKey(key);
        const root = self.root orelse return null;
        return self.lookup(a, root, null, .{}, key);
    }

    /// Copy the affected search path from a verified root. Update the handle
    /// after every needed blob has been stored. Arena writes can leave unused
    /// blobs after failure or rotation.
    pub fn put(self: *Tree, a: Allocator, key: []const u8, value: []const u8) !void {
        try validateKey(key);
        if (value.len > max_value_bytes) return error.ValueTooLarge;
        // Arena reads only published content, including children we rotate.
        if (self.arena.group != null) return error.GroupActive;
        const root = try self.insert(a, self.root, null, .{}, .{ .key = key, .value = value });
        self.root = root.hash;
    }

    /// Authenticate and validate every reachable node and edge.
    pub fn verify(self: Tree, a: Allocator) !void {
        try self.walk(a, null, {}, accept);
    }

    /// Visit entries strictly greater than `after`, in byte order. A null
    /// cursor starts at the first key. Visitor slices last only for the call.
    pub fn walk(self: Tree, a: Allocator, after: ?[]const u8, ctx: anytype, comptime visitor: anytype) !void {
        const root = self.root orelse return;
        _ = try self.visit(a, root, null, .{}, after, ctx, visitor);
    }

    fn accept(_: void, _: []const u8, _: []const u8) anyerror!bool {
        return true;
    }

    fn load(self: Tree, a: Allocator, hash: Hash, expected_height: ?u8, bounds: Bounds) !Node {
        if (!validHash(hash)) return error.Corrupt;
        // ReadSource applies this bound before allocating any representation.
        var source: storage.ReadSource = .{
            .io = self.arena.io,
            .dir = self.arena.dir,
            .options = self.arena.options,
            .packs = self.arena.packs,
        };
        source.options.max_blob_bytes = @min(source.options.max_blob_bytes, max_node_bytes);
        const bytes = source.get(a, hash, null) catch |err| switch (err) {
            error.NotFound, error.Redacted => return error.Corrupt,
            else => return err,
        };
        errdefer a.free(bytes);
        // A node's validated height strictly decreases on every traversed edge.
        return Node.decode(bytes, hash, expected_height, bounds);
    }

    fn save(self: Tree, a: Allocator, entry: Entry) !Ref {
        const node_height = entry.nodeHeight();
        if (node_height > max_height) return error.TreeTooDeep;
        std.debug.assert(entry.heavySide() == null);
        const bytes = try a.alloc(u8, header_bytes + entry.key.len + entry.value.len);
        defer a.free(bytes);
        @memcpy(bytes[0..magic.len], magic);
        std.mem.writeInt(u16, bytes[magic.len..][0..2], @intCast(entry.key.len), .little);
        std.mem.writeInt(u32, bytes[magic.len + 2 ..][0..4], @intCast(entry.value.len), .little);
        Ref.encode(entry.child(.left), bytes[refs_offset..][0..ref_bytes]);
        Ref.encode(entry.child(.right), bytes[refs_offset + ref_bytes ..][0..ref_bytes]);
        @memcpy(bytes[header_bytes..][0..entry.key.len], entry.key);
        @memcpy(bytes[header_bytes + entry.key.len ..], entry.value);
        if (self.verify_only) {
            const hash = storage.blake3Multihash(bytes);
            const existing = try self.load(a, hash, node_height, .{});
            defer a.free(existing.bytes);
            if (!std.mem.eql(u8, bytes, existing.bytes)) return error.Corrupt;
            return .{ .hash = hash, .height = node_height };
        }
        return .{ .hash = try self.arena.put(bytes), .height = node_height };
    }

    fn lookup(self: Tree, a: Allocator, hash: Hash, expected_height: ?u8, bounds: Bounds, key: []const u8) anyerror!?[]u8 {
        const node = try self.load(a, hash, expected_height, bounds);
        defer a.free(node.bytes);
        const entry = node.entry;
        const side: Side = switch (std.mem.order(u8, key, entry.key)) {
            .eq => return try a.dupe(u8, entry.value),
            .lt => .left,
            .gt => .right,
        };
        const ref = entry.child(side) orelse return null;
        return self.lookup(a, ref.hash, ref.height, bounds.child(entry.key, side), key);
    }

    fn insert(self: Tree, a: Allocator, hash: ?Hash, expected_height: ?u8, bounds: Bounds, incoming: Entry) anyerror!Ref {
        const old_hash = hash orelse return self.save(a, incoming);
        const node = try self.load(a, old_hash, expected_height, bounds);
        defer a.free(node.bytes);
        var entry = node.entry;
        const old = Ref{ .hash = old_hash, .height = entry.nodeHeight() };
        const side: Side = switch (std.mem.order(u8, incoming.key, entry.key)) {
            .eq => {
                if (std.mem.eql(u8, incoming.value, entry.value)) return old;
                entry.value = incoming.value;
                return self.save(a, entry);
            },
            .lt => .left,
            .gt => .right,
        };
        const prior = entry.child(side);
        const next = try self.insert(a, if (prior) |p| p.hash else null, if (prior) |p| p.height else null, bounds.child(entry.key, side), incoming);
        if (prior) |p| if (std.mem.eql(u8, &p.hash, &next.hash)) return old;
        entry.setChild(side, next);
        return self.rebalance(a, entry, bounds);
    }

    fn rebalance(self: Tree, a: Allocator, entry: Entry, bounds: Bounds) !Ref {
        const heavy = entry.heavySide() orelse return self.save(a, entry);
        const light = heavy.other();
        const child_bounds = bounds.child(entry.key, heavy);
        const child_ref = entry.child(heavy) orelse return error.Corrupt;
        const child = try self.load(a, child_ref.hash, child_ref.height, child_bounds);
        defer a.free(child.bytes);

        var upper = child.entry;
        var lower = entry;
        if (height(upper.child(light)) > height(upper.child(heavy))) {
            // Double rotation: place the inner grandchild above both entries.
            const pivot_ref = upper.child(light) orelse return error.Corrupt;
            const pivot = try self.load(a, pivot_ref.hash, pivot_ref.height, child_bounds.child(upper.key, light));
            defer a.free(pivot.bytes);
            var parent = pivot.entry;
            upper.setChild(light, parent.child(heavy));
            lower.setChild(heavy, parent.child(light));
            parent.setChild(heavy, try self.save(a, upper));
            parent.setChild(light, try self.save(a, lower));
            return self.save(a, parent);
        }

        lower.setChild(heavy, upper.child(light));
        upper.setChild(light, try self.save(a, lower));
        return self.save(a, upper);
    }

    fn visit(self: Tree, a: Allocator, hash: Hash, expected_height: ?u8, bounds: Bounds, after: ?[]const u8, ctx: anytype, comptime visitor: anytype) anyerror!bool {
        const node = try self.load(a, hash, expected_height, bounds);
        defer a.free(node.bytes);
        const entry = node.entry;
        const eligible = if (after) |key| std.mem.order(u8, key, entry.key) == .lt else true;
        if (eligible) {
            if (entry.child(.left)) |left| {
                if (!try self.visit(a, left.hash, left.height, bounds.child(entry.key, .left), after, ctx, visitor)) return false;
            }
            if (!try visitor(ctx, entry.key, entry.value)) return false;
        }
        if (entry.child(.right)) |right| {
            return self.visit(a, right.hash, right.height, bounds.child(entry.key, .right), if (eligible) null else after, ctx, visitor);
        }
        return true;
    }
};

fn validateKey(key: []const u8) !void {
    if (key.len == 0 or key.len > max_key_bytes) return error.InvalidKey;
}

const testing = std.testing;

fn integerKey(i: u16) [2]u8 {
    var key: [2]u8 = undefined;
    std.mem.writeInt(u16, &key, i, .big);
    return key;
}

fn expectValue(tree: Tree, key: []const u8, value: []const u8) !void {
    const found = (try tree.get(testing.allocator, key)) orelse return error.TestExpectedValue;
    defer testing.allocator.free(found);
    try testing.expectEqualSlices(u8, value, found);
}

test "transaction tree randomized inserts and updates retain earlier versions across reopen" {
    const a = testing.allocator;
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const count = 257;
    var order: [count]u16 = undefined;
    for (&order, 0..) |*i, n| i.* = @intCast(n);
    var rng = std.Random.DefaultPrng.init(0x9ac4bda11);
    const random = rng.random();
    random.shuffle(u16, &order);

    var original_root: ?Hash = null;
    var latest_root: ?Hash = null;
    var current_values: [count]u16 = undefined;
    {
        var arena = try storage.Arena.open(a, testing.io, tmp.dir, "arena", .{ .sync = false });
        defer arena.close();
        var tree: Tree = .{ .arena = &arena };
        for (order) |i| {
            current_values[i] = i;
            const key = integerKey(i);
            try tree.put(a, &key, &key);
        }
        try tree.verify(a);
        original_root = tree.root;
        for (0..100) |_| {
            const i = random.uintLessThan(u16, count);
            const value = random.int(u16);
            current_values[i] = value;
            try tree.put(a, &integerKey(i), &integerKey(value));
        }
        try tree.verify(a);
        latest_root = tree.root;
    }

    var reopened = try storage.Arena.openReadOnly(a, testing.io, tmp.dir, "arena", .{});
    defer reopened.close();
    const original: Tree = .{ .arena = &reopened, .root = original_root };
    const latest: Tree = .{ .arena = &reopened, .root = latest_root };
    try original.verify(a);
    try latest.verify(a);
    for (current_values, 0..) |value, i| {
        const key = integerKey(@intCast(i));
        try expectValue(original, &key, &key);
        try expectValue(latest, &key, &integerKey(value));
    }
    const Order = struct {
        index: usize = 0,
        values: []const u16,

        fn check(ctx: *@This(), key: []const u8, value: []const u8) anyerror!bool {
            try testing.expect(ctx.index < ctx.values.len);
            try testing.expectEqualSlices(u8, &integerKey(@intCast(ctx.index)), key);
            try testing.expectEqualSlices(u8, &integerKey(ctx.values[ctx.index]), value);
            ctx.index += 1;
            return true;
        }
    };
    var scan = Order{ .values = &current_values };
    try latest.walk(a, null, &scan, Order.check);
    try testing.expectEqual(count, scan.index);
}

test "transaction tree empty, binary, boundary and borrowed versus owned values" {
    const a = testing.allocator;
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var arena = try storage.Arena.open(a, testing.io, tmp.dir, "arena", .{ .sync = false });
    defer arena.close();
    var tree: Tree = .{ .arena = &arena };
    try tree.verify(a);
    try testing.expectEqual(null, try tree.get(a, "key"));
    const Unexpected = struct {
        fn visit(_: void, _: []const u8, _: []const u8) anyerror!bool {
            return error.TestUnexpectedResult;
        }
    };
    try tree.walk(a, null, {}, Unexpected.visit);
    try testing.expectError(error.InvalidKey, tree.get(a, ""));
    try testing.expectError(error.InvalidKey, tree.put(a, "", "x"));
    const long_key = [_]u8{0xff} ** (max_key_bytes + 1);
    const long_value = [_]u8{0x3f} ** (max_value_bytes + 1);
    try testing.expectError(error.InvalidKey, tree.put(a, &long_key, "x"));
    try testing.expectError(error.ValueTooLarge, tree.put(a, "x", &long_value));
    try testing.expectEqual(null, tree.root);

    var key = [_]u8{ 0, 0xff };
    var value = [_]u8{ 0xff, 0x00, 0x80 };
    try tree.put(a, &key, &value);
    key[0] = 1;
    value[0] = 2;
    const found = (try tree.get(a, "\x00\xff")).?;
    defer a.free(found);
    try testing.expectEqualSlices(u8, "\xff\x00\x80", found);
    found[0] = 3;
    try expectValue(tree, "\x00\xff", "\xff\x00\x80");
    try tree.put(a, "\x00", "");
    try expectValue(tree, "\x00", "");
    try testing.expectEqual(null, try tree.get(a, "\x00\x00"));
    try tree.put(a, long_key[0..max_key_bytes], long_value[0..max_value_bytes]);
    try expectValue(tree, long_key[0..max_key_bytes], long_value[0..max_value_bytes]);
    const unchanged = tree.root;
    try tree.put(a, "\x00\xff", "\xff\x00\x80");
    try testing.expectEqual(unchanged, tree.root);
    try tree.verify(a);
}

test "transaction tree walk seeks an exclusive cursor and stops at visitor request" {
    const a = testing.allocator;
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var arena = try storage.Arena.open(a, testing.io, tmp.dir, "arena", .{ .sync = false });
    defer arena.close();
    var tree: Tree = .{ .arena = &arena };
    for (0..64) |n| try tree.put(a, &integerKey(@intCast(n * 2)), "");
    try tree.verify(a);
    const Visit = struct {
        calls: usize = 0,
        first: u16,
        limit: usize,

        fn next(ctx: *@This(), key: []const u8, value: []const u8) anyerror!bool {
            try testing.expect(ctx.calls < ctx.limit);
            try testing.expectEqualSlices(u8, &integerKey(ctx.first + @as(u16, @intCast(ctx.calls * 2))), key);
            try testing.expectEqualSlices(u8, "", value);
            ctx.calls += 1;
            return ctx.calls < ctx.limit;
        }
    };
    var scan = Visit{ .first = 100, .limit = 3 };
    try tree.walk(a, &integerKey(98), &scan, Visit.next);
    try testing.expectEqual(3, scan.calls);
    scan = .{ .first = 100, .limit = 4 };
    try tree.walk(a, &integerKey(99), &scan, Visit.next);
    try testing.expectEqual(4, scan.calls);
    scan = .{ .first = 124, .limit = 3 };
    try tree.walk(a, &integerKey(123), &scan, Visit.next);
    try testing.expectEqual(2, scan.calls);
    scan = .{ .first = 0, .limit = 0 };
    try tree.walk(a, &integerKey(126), &scan, Visit.next);
    try testing.expectEqual(0, scan.calls);
}

test "transaction tree rejects corrupt nodes and missing descendants" {
    const a = testing.allocator;
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var arena = try storage.Arena.open(a, testing.io, tmp.dir, "arena", .{ .sync = false, .pack = true });
    defer arena.close();
    var tree: Tree = .{ .arena = &arena };
    tree.root = storage.blake3Multihash("missing");
    try testing.expectError(error.Corrupt, tree.verify(a));
    tree.root = [1]u8{0} ** @sizeOf(Hash);
    try testing.expectError(error.Corrupt, tree.get(a, "x"));
    tree.root = try arena.put("unrecognized");
    try testing.expectError(error.Corrupt, tree.verify(a));
    tree.root = try arena.put(&([_]u8{0} ** (max_node_bytes + 1)));
    var no_allocations = std.testing.FailingAllocator.init(a, .{ .fail_index = 0 });
    try testing.expectError(error.Corrupt, tree.verify(no_allocations.allocator()));

    // Exercise the same allocation bound through the packed-read path.
    try arena.beginGroup();
    tree.root = try arena.put(&([_]u8{1} ** (max_node_bytes + 1)));
    try arena.commitGroup();
    try testing.expectError(error.Corrupt, tree.verify(no_allocations.allocator()));

    const missing = Ref{ .hash = storage.blake3Multihash("absent child"), .height = 1 };
    const other = try tree.save(a, .{ .key = "z", .value = "" });
    tree.root = (try tree.save(a, .{ .key = "m", .value = "", .children = .{ missing, other } })).hash;
    try expectValue(tree, "z", "");
    try testing.expectError(error.Corrupt, tree.get(a, "a"));
    try testing.expectError(error.Corrupt, tree.verify(a));
    const original = tree.root;
    try testing.expectError(error.Corrupt, tree.put(a, "a", "x"));
    try testing.expectEqual(original, tree.root);

    tree.root = (try tree.save(a, .{ .key = "m", .value = "", .children = .{ other, null } })).hash;
    try testing.expectError(error.Corrupt, tree.verify(a));
    tree.root = (try tree.save(a, .{ .key = "a", .value = "", .children = .{ missing, .{ .hash = other.hash, .height = 2 } } })).hash;
    try testing.expectError(error.Corrupt, tree.get(a, "z"));

    const good = try tree.save(a, .{ .key = "m", .value = "n" });
    const bytes = try arena.get(a, good.hash, null);
    defer a.free(bytes);
    bytes[refs_offset + 1] = 0x1e; // Null child references must be entirely zero.
    tree.root = try arena.put(bytes);
    try testing.expectError(error.Corrupt, tree.verify(a));
    Ref.encode(.{ .hash = other.hash, .height = max_height }, bytes[refs_offset..][0..ref_bytes]);
    tree.root = try arena.put(bytes);
    try testing.expectError(error.Corrupt, tree.verify(a));
    Ref.encode(null, bytes[refs_offset..][0..ref_bytes]);
    std.mem.writeInt(u32, bytes[magic.len + 2 ..][0..4], max_value_bytes + 1, .little);
    tree.root = try arena.put(bytes);
    try testing.expectError(error.Corrupt, tree.verify(a));

    const hex = storage.hexName(good.hash);
    const path = hex[4..6].* ++ "/" ++ hex;
    const damaged = try arena.dir.openFile(testing.io, path, .{ .mode = .read_write });
    defer damaged.close(testing.io);
    try damaged.writePositionalAll(testing.io, "x", header_bytes + 1);
    tree.root = good.hash;
    try testing.expectError(error.Corrupt, tree.verify(a));
}

test "transaction tree keeps the old root after a failed path copy" {
    const fault = @import("grove_fault_io.zig");
    const a = testing.allocator;
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var arena = try storage.Arena.open(a, testing.io, tmp.dir, "arena", .{ .sync = false });
    defer arena.close();
    var tree: Tree = .{ .arena = &arena };
    try tree.put(a, "b", "b");
    const root = tree.root;
    const Fail = struct {
        fn visit(_: *const anyopaque, point: fault.Point, ordinal: u64) fault.Action {
            return if (point == .reserve and ordinal == 2) .out_of_memory else .proceed;
        }
    };
    const context: u8 = 0;
    arena.fault = .{ .context = &context, .callback = Fail.visit };
    try testing.expectError(error.OutOfMemory, tree.put(a, "a", "a"));
    try testing.expectEqual(root, tree.root);
    try testing.expectEqual(null, try tree.get(a, "a"));
    try expectValue(tree, "b", "b");
    try tree.put(a, "a", "a");
    try expectValue(tree, "a", "a");
    try tree.verify(a);
}
