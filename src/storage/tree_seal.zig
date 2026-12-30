//! GROVE tree sealing, SPEC sections 1 and 3.
//! Depends only on the persistent map and std; chunk keys borrow the map.
const std = @import("std");
const Map = @import("persistent_map.zig").Map;
const Allocator = std.mem.Allocator;
const Blake3 = std.crypto.hash.Blake3;

pub const Hash = [34]u8;
pub const leaf_len = 48;
pub const max_chunk_bytes = 64 * 1024;
pub const Error = error{ InvalidLeaf, KeyTooLong };
pub const Chunk = struct { hash: Hash, first_key: []const u8, entries: u32 };
pub const Sealed = struct {
    root: Hash,
    chunks: []Chunk,
    pub fn deinit(self: *Sealed, allocator: Allocator) void {
        allocator.free(self.chunks);
        self.* = undefined;
    }
};

pub fn gear(i: u8) u64 {
    var hasher = Blake3.init(.{});
    hasher.update("rural-grove-gear");
    hasher.update(&.{i});
    var digest: [32]u8 = undefined;
    hasher.final(&digest);
    return std.mem.readInt(u64, digest[0..8], .little);
}

fn finish(hasher: *const Blake3) Hash {
    var hash: Hash = undefined;
    hash[0] = 0x1e;
    hash[1] = 0x20;
    hasher.final(hash[2..]);
    return hash;
}

pub fn seal(allocator: Allocator, map: *const Map) (Error || Allocator.Error)!Sealed {
    var table: [256]u64 = undefined;
    for (&table, 0..) |*value, i| value.* = gear(@intCast(i));
    var chunks: std.ArrayList(Chunk) = .empty;
    defer chunks.deinit(allocator);
    var root = Blake3.init(.{});
    root.update(&.{1});
    var chunk = Blake3.init(.{});
    var h: u64 = 0;
    var bytes: usize = 0;
    var entries: u32 = 0;
    var first: []const u8 = "";
    var it = map.iterator();
    defer it.deinit();
    // The snapshot has exactly map.count() entries; chunks cannot outnumber them.
    for (0..map.count()) |_| {
        const entry = it.next().?;
        if (entry.value.len != leaf_len) return error.InvalidLeaf;
        if (entry.key.len > 4096) return error.KeyTooLong;
        const size = 4 + entry.key.len + leaf_len;
        if (entries != 0 and bytes + size > max_chunk_bytes) {
            const hash = finish(&chunk);
            try chunks.append(allocator, .{ .hash = hash, .first_key = first, .entries = entries });
            root.update(&hash);
            chunk = Blake3.init(.{});
            h = 0;
            bytes = 0;
            entries = 0;
        }
        if (entries == 0) first = entry.key;
        var prefix: [4]u8 = undefined;
        std.mem.writeInt(u32, &prefix, @intCast(entry.key.len), .little);
        for ([_][]const u8{ &prefix, entry.key, entry.value }) |part| {
            chunk.update(part);
            for (part) |b| h = (h << 1) +% table[b];
        }
        bytes += size;
        entries += 1;
        if (h & 0xfff == 0) {
            const hash = finish(&chunk);
            try chunks.append(allocator, .{ .hash = hash, .first_key = first, .entries = entries });
            root.update(&hash);
            chunk = Blake3.init(.{});
            h = 0;
            bytes = 0;
            entries = 0;
        }
    }
    if (entries != 0) {
        const hash = finish(&chunk);
        try chunks.append(allocator, .{ .hash = hash, .first_key = first, .entries = entries });
        root.update(&hash);
    }
    return .{ .root = finish(&root), .chunks = try chunks.toOwnedSlice(allocator) };
}

pub fn sealRoot(allocator: Allocator, map: *const Map) (Error || Allocator.Error)!Hash {
    var result = try seal(allocator, map);
    defer result.deinit(allocator);
    return result.root;
}

/// GROVE contract 1.0.0, §2.3. The phase-1 Gear API above remains the default.
pub const v1 = struct {
    pub const max_entries = 256;

    const Child = struct { last_path: []const u8, hash: Hash, leaves: u64 };
    const Discard = struct {
        pub fn putNode(_: @This(), _: []const u8) error{}!void {}
    };

    /// The cap is separate: this predicate depends only on level and path bytes.
    pub fn boundary(level: u8, path: []const u8) bool {
        var hasher = Blake3.init(.{});
        hasher.update(&.{level});
        hasher.update(path);
        var digest: [32]u8 = undefined;
        hasher.final(&digest);
        return std.mem.readInt(u32, digest[0..4], .little) < (1 << 26);
    }

    fn validateLeaf(leaf: []const u8) Error!void {
        if (leaf.len != leaf_len) return error.InvalidLeaf;
        const mode = std.mem.readInt(u32, leaf[35..39], .little);
        const valid_mode = switch (leaf[0]) {
            0 => mode == 0o100644 or mode == 0o100755,
            1 => mode == 0o120000,
            3 => mode == 0o160000,
            else => false,
        };
        // Match the Rust Leaf::from_bytes decoder, including its two digest codes.
        if (!valid_mode or (leaf[1] != 0x1e and leaf[1] != 0x12) or leaf[2] != 0x20 or
            leaf[39] > 1 or (leaf[39] != 0 and leaf[0] != 0)) return error.InvalidLeaf;
    }

    fn appendInt(comptime T: type, allocator: Allocator, bytes: *std.ArrayList(u8), value: T) Allocator.Error!void {
        var encoded: [@sizeOf(T)]u8 = undefined;
        std.mem.writeInt(T, &encoded, value, .little);
        try bytes.appendSlice(allocator, &encoded);
    }

    fn appendPath(allocator: Allocator, bytes: *std.ArrayList(u8), path: []const u8) Allocator.Error!void {
        // All paths are validated before any node is emitted.
        try appendInt(u16, allocator, bytes, @intCast(path.len));
        try bytes.appendSlice(allocator, path);
    }

    fn closeNode(bytes: *std.ArrayList(u8), level: u8, count: u32, sink: anytype) !Hash {
        bytes.items[0] = level;
        std.mem.writeInt(u32, bytes.items[1..5], count, .little);
        var hasher = Blake3.init(.{});
        hasher.update(bytes.items);
        const hash = finish(&hasher);
        try sink.putNode(bytes.items);
        bytes.shrinkRetainingCapacity(5);
        return hash;
    }

    pub fn sealRoot(allocator: Allocator, map: *const Map) !Hash {
        return v1.seal(allocator, map, Discard{});
    }

    /// Emit exact node bytes in level order. The sink must consume/copy bytes
    /// during putNode; they are borrowed only for that call. Sink errors propagate
    /// without retries; nodes already emitted before a failure may remain stored.
    pub fn seal(allocator: Allocator, map: *const Map, sink: anytype) !Hash {
        // Retain the validated snapshot and its borrowed paths through every level.
        var snapshot = map.clone();
        defer snapshot.deinit();
        var validation = snapshot.iterator();
        defer validation.deinit();
        while (validation.next()) |entry| {
            if (entry.key.len > 4096) return error.KeyTooLong;
            try validateLeaf(entry.value);
        }

        var bytes: std.ArrayList(u8) = .empty;
        defer bytes.deinit(allocator);
        try bytes.appendSlice(allocator, &.{ 0, 0, 0, 0, 0 });
        if (snapshot.count() == 0) return closeNode(&bytes, 0, 0, sink);

        var children: std.ArrayList(Child) = .empty;
        defer children.deinit(allocator);
        var next: std.ArrayList(Child) = .empty;
        defer next.deinit(allocator);
        var it = snapshot.iterator();
        defer it.deinit();
        var remaining = snapshot.count();
        var count: u32 = 0;
        while (it.next()) |entry| {
            try appendPath(allocator, &bytes, entry.key);
            try bytes.appendSlice(allocator, entry.value);
            count += 1;
            remaining -= 1;
            if (count == max_entries or boundary(0, entry.key) or remaining == 0) {
                const hash = try closeNode(&bytes, 0, count, sink);
                try children.append(allocator, .{ .last_path = entry.key, .hash = hash, .leaves = count });
                count = 0;
            }
        }

        var level: u8 = 0;
        while (children.items.len > 1) {
            level = std.math.add(u8, level, 1) catch return error.Capacity;
            var leaves: u64 = 0;
            for (children.items, 0..) |child, i| {
                try appendPath(allocator, &bytes, child.last_path);
                try bytes.appendSlice(allocator, &child.hash);
                try appendInt(u64, allocator, &bytes, child.leaves);
                leaves = std.math.add(u64, leaves, child.leaves) catch return error.Capacity;
                count += 1;
                if (count == max_entries or boundary(level, child.last_path) or i + 1 == children.items.len) {
                    const hash = try closeNode(&bytes, level, count, sink);
                    try next.append(allocator, .{ .last_path = child.last_path, .hash = hash, .leaves = leaves });
                    count = 0;
                    leaves = 0;
                }
            }
            std.mem.swap(std.ArrayList(Child), &children, &next);
            next.clearRetainingCapacity();
        }
        return children.items[0].hash;
    }
};

fn put(map: *Map, key: []const u8, value: []const u8) !void {
    const next = try map.put(key, value);
    map.deinit();
    map.* = next;
}

const Fixture = struct {
    keys: [300][32]u8 = undefined,
    lengths: [300]usize = undefined,
    leaves: [300][leaf_len]u8 = undefined,
    fn init() !Fixture {
        var result: Fixture = .{};
        var prng = std.Random.DefaultPrng.init(42);
        for (0..300) |i| {
            const path = try std.fmt.bufPrint(&result.keys[i], "dir{d}/file{d}.txt", .{ i % 7, i });
            result.lengths[i] = path.len;
            prng.random().bytes(&result.leaves[i]);
        }
        return result;
    }
    fn key(self: *const Fixture, i: usize) []const u8 {
        return self.keys[i][0..self.lengths[i]];
    }
};

test "history independence across 1000 shuffled edit histories" {
    const a = std.testing.allocator;
    const fixture = try Fixture.init();
    var order: [300]usize = undefined;
    for (&order, 0..) |*v, i| v.* = i;
    std.mem.sort(usize, &order, &fixture, struct {
        fn less(f: *const Fixture, l: usize, r: usize) bool {
            return std.mem.lessThan(u8, f.key(l), f.key(r));
        }
    }.less);
    var sorted = Map.init(a);
    defer sorted.deinit();
    for (order) |i| if (i % 5 != 0) {
        try put(&sorted, fixture.key(i), &fixture.leaves[i]);
    };
    const expected = try sealRoot(a, &sorted);
    for (1..1001) |seed| {
        var prng = std.Random.DefaultPrng.init(seed);
        prng.random().shuffle(usize, &order);
        // Keep allocator bookkeeping local to a single history. Every seed
        // still checks for leaked map nodes before starting the next one.
        var checked: std.heap.DebugAllocator(.{ .stack_trace_frames = 0 }) = .init;
        defer if (checked.deinit() == .leak) @panic("shuffled map leaked");
        var map = Map.init(checked.allocator());
        defer map.deinit();
        // Each key's ordered edit sequence is independent; shuffle their interleaving.
        for (order) |i| try put(&map, fixture.key(i), &([_]u8{0} ** leaf_len));
        prng.random().shuffle(usize, &order);
        for (order) |i| try put(&map, fixture.key(i), &fixture.leaves[i]);
        prng.random().shuffle(usize, &order);
        for (order) |i| if (i % 5 == 0) {
            const next = try map.remove(fixture.key(i));
            map.deinit();
            map = next;
        };
        try std.testing.expectEqual(expected, try sealRoot(a, &map));
    }
}

test "one changed leaf byte changes root" {
    const a = std.testing.allocator;
    var map = Map.init(a);
    defer map.deinit();
    var leaf = [_]u8{1} ** leaf_len;
    try put(&map, "a", &leaf);
    const before = try sealRoot(a, &map);
    leaf[17] ^= 1;
    try put(&map, "a", &leaf);
    try std.testing.expect(!std.mem.eql(u8, &before, &(try sealRoot(a, &map))));
}

test "5000 entries obey every chunk boundary and hash" {
    const a = std.testing.allocator;
    var map = Map.init(a);
    defer map.deinit();
    var prng = std.Random.DefaultPrng.init(73);
    for (0..5000) |i| {
        var key: [40]u8 = undefined;
        var leaf: [leaf_len]u8 = undefined;
        prng.random().bytes(&leaf);
        try put(&map, try std.fmt.bufPrint(&key, "dir{d}/file{d}.txt", .{ i % 7, i }), &leaf);
    }
    var result = try seal(a, &map);
    defer result.deinit(a);
    try std.testing.expect(result.chunks.len > 1);
    var it = map.iterator();
    defer it.deinit();
    var table: [256]u64 = undefined;
    for (&table, 0..) |*v, i| v.* = gear(@intCast(i));
    var pending = it.next();
    var root = Blake3.init(.{});
    root.update(&.{1});
    for (result.chunks, 0..) |c, index| {
        var h: u64 = 0;
        var bytes: usize = 0;
        var hasher = Blake3.init(.{});
        try std.testing.expectEqualStrings(c.first_key, pending.?.key);
        for (0..c.entries) |j| {
            const e = pending.?;
            var prefix: [4]u8 = undefined;
            std.mem.writeInt(u32, &prefix, @intCast(e.key.len), .little);
            bytes += 4 + e.key.len + leaf_len;
            try std.testing.expect(bytes <= max_chunk_bytes);
            for ([_][]const u8{ &prefix, e.key, e.value }) |part| {
                hasher.update(part);
                for (part) |b| h = (h << 1) +% table[b];
            }
            pending = it.next();
            if (j + 1 < c.entries) try std.testing.expect(h & 0xfff != 0);
        }
        try std.testing.expectEqual(c.hash, finish(&hasher));
        root.update(&c.hash);
        if (index + 1 < result.chunks.len) {
            try std.testing.expect(h & 0xfff == 0 or bytes + 4 + pending.?.key.len + leaf_len > max_chunk_bytes);
        }
    }
    try std.testing.expect(pending == null);
    try std.testing.expectEqual(result.root, finish(&root));
}

test "golden roots and gear zero" {
    const a = std.testing.allocator;
    var map = Map.init(a);
    defer map.deinit();
    const empty = try sealRoot(a, &map);
    try put(&map, "a", &([_]u8{1} ** leaf_len));
    try put(&map, "b/c", &([_]u8{2} ** leaf_len));
    try put(&map, "d", &([_]u8{3} ** leaf_len));
    const three = try sealRoot(a, &map);
    try std.testing.expectEqualStrings("1e2048fc721fbbc172e0925fa27af1671de225ba927134802998b10a1568a188652b", &std.fmt.bytesToHex(empty, .lower));
    try std.testing.expectEqualStrings("1e20acb9e8155b69bd7c71867527ede9b1d5df4df5939a7791dd0442cbc659133e8d", &std.fmt.bytesToHex(three, .lower));
    try std.testing.expectEqual(@as(u64, 0x8b5fb73aba29f203), gear(0));
}

test "invalid leaf and excessive key" {
    const a = std.testing.allocator;
    var map = Map.init(a);
    defer map.deinit();
    try put(&map, "bad", &([_]u8{0} ** 47));
    try std.testing.expectError(error.InvalidLeaf, seal(a, &map));
    map.deinit();
    map = Map.init(a);
    try put(&map, &([_]u8{'x'} ** 4097), &([_]u8{0} ** leaf_len));
    try std.testing.expectError(error.KeyTooLong, sealRoot(a, &map));
}

pub const Change = struct { key: []const u8, before: ?[]const u8, after: ?[]const u8 };
pub const Stats = struct { chunks_visited: u64 = 0 };

pub fn diff(allocator: Allocator, a: *const Map, sa: *const Sealed, b: *const Map, sb: *const Sealed, out: *std.ArrayList(Change)) Allocator.Error!Stats {
    var stats: Stats = .{};
    if (std.mem.eql(u8, &sa.root, &sb.root)) return stats;
    var indices: std.AutoHashMapUnmanaged(Hash, usize) = .empty;
    defer indices.deinit(allocator);
    for (sb.chunks, 0..) |chunk, index| try indices.put(allocator, chunk.hash, index);
    var i: usize = 0;
    var j: usize = 0;
    while (i < sa.chunks.len or j < sb.chunks.len) {
        if (i < sa.chunks.len and j < sb.chunks.len and std.mem.eql(u8, &sa.chunks[i].hash, &sb.chunks[j].hash)) {
            i += 1;
            j += 1;
            continue;
        }
        var a_end = i;
        var b_end = sb.chunks.len;
        while (a_end < sa.chunks.len) : (a_end += 1) {
            if (indices.get(sa.chunks[a_end].hash)) |index| if (index >= j) {
                b_end = index;
                break;
            };
        }
        var an: usize = 0;
        var bn: usize = 0;
        for (sa.chunks[i..a_end]) |chunk| an += chunk.entries;
        for (sb.chunks[j..b_end]) |chunk| bn += chunk.entries;
        var ai = a.iteratorFrom(if (an > 0) sa.chunks[i].first_key else "");
        defer ai.deinit();
        var bi = b.iteratorFrom(if (bn > 0) sb.chunks[j].first_key else "");
        defer bi.deinit();
        var ae = if (an > 0) ai.next() else null;
        var be = if (bn > 0) bi.next() else null;
        while (an > 0 or bn > 0) {
            const order: std.math.Order = if (ae == null) .gt else if (be == null) .lt else std.mem.order(u8, ae.?.key, be.?.key);
            switch (order) {
                .lt => try out.append(allocator, .{ .key = ae.?.key, .before = ae.?.value, .after = null }),
                .gt => try out.append(allocator, .{ .key = be.?.key, .before = null, .after = be.?.value }),
                .eq => if (!std.mem.eql(u8, ae.?.value, be.?.value)) {
                    try out.append(allocator, .{ .key = ae.?.key, .before = ae.?.value, .after = be.?.value });
                },
            }
            if (order != .gt) {
                an -= 1;
                ae = if (an > 0) ai.next() else null;
            }
            if (order != .lt) {
                bn -= 1;
                be = if (bn > 0) bi.next() else null;
            }
        }
        stats.chunks_visited += (a_end - i) + (b_end - j);
        i = a_end;
        j = b_end;
    }
    return stats;
}

fn expectChanges(expected: []const Change, actual: []const Change) !void {
    try std.testing.expectEqual(expected.len, actual.len);
    for (expected, actual) |e, v| {
        try std.testing.expectEqualStrings(e.key, v.key);
        for ([_]?[]const u8{ e.before, e.after }, [_]?[]const u8{ v.before, v.after }) |x, y| {
            if (x) |bytes| try std.testing.expectEqualStrings(bytes, y orelse return error.TestUnexpectedResult) else try std.testing.expect(y == null);
        }
    }
}

fn checkDiff(a: *const Map, b: *const Map) !void {
    const gpa = std.testing.allocator;
    var sa = try seal(gpa, a);
    defer sa.deinit(gpa);
    var sb = try seal(gpa, b);
    defer sb.deinit(gpa);
    var actual: std.ArrayList(Change) = .empty;
    defer actual.deinit(gpa);
    _ = try diff(gpa, a, &sa, b, &sb, &actual);
    var expected: std.ArrayList(Change) = .empty;
    defer expected.deinit(gpa);
    var ai = a.iterator();
    defer ai.deinit();
    var bi = b.iterator();
    defer bi.deinit();
    var ae = ai.next();
    var be = bi.next();
    for (0..a.count() + b.count()) |_| {
        if (ae == null and be == null) break;
        const order: std.math.Order = if (ae == null) .gt else if (be == null) .lt else std.mem.order(u8, ae.?.key, be.?.key);
        if (order == .lt) try expected.append(gpa, .{ .key = ae.?.key, .before = ae.?.value, .after = null });
        if (order == .gt) try expected.append(gpa, .{ .key = be.?.key, .before = null, .after = be.?.value });
        if (order == .eq and !std.mem.eql(u8, ae.?.value, be.?.value)) try expected.append(gpa, .{ .key = ae.?.key, .before = ae.?.value, .after = be.?.value });
        if (order != .gt) ae = ai.next();
        if (order != .lt) be = bi.next();
    }
    try expectChanges(expected.items, actual.items);
}

test "diff three changes and identical roots" {
    const gpa = std.testing.allocator;
    var a = Map.init(gpa);
    defer a.deinit();
    const old = [_]u8{1} ** leaf_len;
    const new = [_]u8{2} ** leaf_len;
    for ([_][]const u8{ "a.txt", "b/c.txt", "b/d.txt" }) |key| try put(&a, key, &old);
    var b = try a.remove("a.txt");
    defer b.deinit();
    try put(&b, "b/c.txt", &new);
    try put(&b, "e.txt", &new);
    var sa = try seal(gpa, &a);
    defer sa.deinit(gpa);
    var sb = try seal(gpa, &b);
    defer sb.deinit(gpa);
    var out: std.ArrayList(Change) = .empty;
    defer out.deinit(gpa);
    _ = try diff(gpa, &a, &sa, &b, &sb, &out);
    try expectChanges(&.{
        .{ .key = "a.txt", .before = &old, .after = null },
        .{ .key = "b/c.txt", .before = &old, .after = &new },
        .{ .key = "e.txt", .before = null, .after = &new },
    }, out.items);
    out.clearRetainingCapacity();
    const stats = try diff(gpa, &a, &sa, &a, &sa, &out);
    try std.testing.expectEqual(@as(usize, 0), out.items.len);
    try std.testing.expectEqual(@as(u64, 0), stats.chunks_visited);
    var empty = Map.init(gpa);
    defer empty.deinit();
    try checkDiff(&empty, &a);
    try checkDiff(&a, &empty);
}

fn diffFixture(count: usize) !Map {
    var map = Map.init(std.testing.allocator);
    errdefer map.deinit();
    var prng = std.Random.DefaultPrng.init(91);
    for (0..count) |i| {
        var key: [32]u8 = undefined;
        var leaf: [leaf_len]u8 = undefined;
        prng.random().bytes(&leaf);
        try put(&map, try std.fmt.bufPrint(&key, "file{d:0>6}", .{i}), &leaf);
    }
    return map;
}

test "diff matches naive merge for 50 seeded random edit sets" {
    var a = try diffFixture(2000);
    defer a.deinit();
    var prng = std.Random.DefaultPrng.init(153);
    for (0..50) |_| {
        var b = a.clone();
        defer b.deinit();
        for (0..100) |_| {
            var buffer: [32]u8 = undefined;
            const key = try std.fmt.bufPrint(&buffer, "file{d:0>6}", .{prng.random().uintLessThan(usize, 2400)});
            if (prng.random().boolean()) {
                const next = try b.remove(key);
                b.deinit();
                b = next;
            } else {
                var leaf: [leaf_len]u8 = undefined;
                prng.random().bytes(&leaf);
                try put(&b, key, &leaf);
            }
        }
        try checkDiff(&a, &b);
    }
}

test "diff visits only changed chunks on 20000 entries" {
    const gpa = std.testing.allocator;
    var a = try diffFixture(20000);
    defer a.deinit();
    var sa = try seal(gpa, &a);
    defer sa.deinit(gpa);
    for ([_]usize{ 1, 1000 }) |count| {
        var b = a.clone();
        defer b.deinit();
        for (0..count) |i| {
            var buffer: [32]u8 = undefined;
            const key = try std.fmt.bufPrint(&buffer, "file{d:0>6}", .{if (count == 1) 10000 else i * 20});
            var leaf: [leaf_len]u8 = a.get(key).?[0..leaf_len].*;
            leaf[0] ^= 1;
            try put(&b, key, &leaf);
        }
        var sb = try seal(gpa, &b);
        defer sb.deinit(gpa);
        var out: std.ArrayList(Change) = .empty;
        defer out.deinit(gpa);
        const stats = try diff(gpa, &a, &sa, &b, &sb, &out);
        try std.testing.expectEqual(count, out.items.len);
        try std.testing.expect(stats.chunks_visited <= if (count == 1) @as(u64, 4) else 2 * count + 4);
    }
}

// Test support is kept beside the v1 tests at the bottom of this file.
const V1Tests = struct {
    const Saved = struct { bytes: []u8, hash: Hash, last_path: []const u8, leaves: u64 };
    const Sink = struct {
        nodes: std.ArrayList(Saved) = .empty,

        fn deinit(self: *Sink) void {
            for (self.nodes.items) |node| std.testing.allocator.free(node.bytes);
            self.nodes.deinit(std.testing.allocator);
        }

        pub fn putNode(self: *Sink, raw: []const u8) !void {
            const bytes = try std.testing.allocator.dupe(u8, raw);
            errdefer std.testing.allocator.free(bytes);
            try std.testing.expect(bytes.len >= 5);
            const level = bytes[0];
            const count = std.mem.readInt(u32, bytes[1..5], .little);
            try std.testing.expect(count <= 256);
            try std.testing.expect(count != 0 or level == 0);
            var offset: usize = 5;
            var last: []const u8 = "";
            var leaves: u64 = 0;
            for (0..count) |i| {
                try std.testing.expect(offset + 2 <= bytes.len);
                const len = std.mem.readInt(u16, bytes[offset..][0..2], .little);
                offset += 2;
                try std.testing.expect(offset + len <= bytes.len);
                const path = bytes[offset..][0..len];
                try std.testing.expect(i == 0 or std.mem.lessThan(u8, last, path));
                offset += len;
                if (level == 0) {
                    try std.testing.expect(offset + leaf_len <= bytes.len);
                    offset += leaf_len;
                    leaves += 1;
                } else {
                    try std.testing.expect(offset + 42 <= bytes.len);
                    const hash = bytes[offset..][0..34];
                    const under = std.mem.readInt(u64, bytes[offset + 34 ..][0..8], .little);
                    var found = false;
                    for (self.nodes.items) |child| {
                        if (std.mem.eql(u8, hash, &child.hash)) {
                            try std.testing.expectEqual(level - 1, child.bytes[0]);
                            try std.testing.expectEqualStrings(path, child.last_path);
                            try std.testing.expectEqual(under, child.leaves);
                            found = true;
                            break;
                        }
                    }
                    try std.testing.expect(found);
                    offset += 42;
                    leaves += under;
                }
                if (i + 1 < count) try std.testing.expect(!v1.boundary(level, path));
                last = path;
            }
            try std.testing.expectEqual(bytes.len, offset);
            if (self.nodes.items.len > 0) {
                const previous = self.nodes.items[self.nodes.items.len - 1];
                try std.testing.expect(level >= previous.bytes[0]);
                if (level == previous.bytes[0]) {
                    const previous_count = std.mem.readInt(u32, previous.bytes[1..5], .little);
                    try std.testing.expect(previous_count == 256 or v1.boundary(level, previous.last_path));
                    try std.testing.expect(std.mem.lessThan(u8, previous.last_path, last));
                }
            }
            var hasher = Blake3.init(.{});
            hasher.update(bytes);
            try self.nodes.append(std.testing.allocator, .{ .bytes = bytes, .hash = finish(&hasher), .last_path = last, .leaves = leaves });
        }
    };

    fn leaf(path: []const u8) [leaf_len]u8 {
        const blob = if (std.mem.eql(u8, path, "README.md")) "hello\n" else path;
        var result = [_]u8{0} ** leaf_len;
        result[1] = 0x1e;
        result[2] = 0x20;
        Blake3.hash(blob, result[3..35], .{});
        std.mem.writeInt(u32, result[35..39], 0o100644, .little);
        std.mem.writeInt(u64, result[40..48], @intCast(blob.len), .little);
        return result;
    }

    fn add(map: *Map, path: []const u8) !void {
        try put(map, path, &leaf(path));
    }

    fn vector(map: *const Map, hex: []const u8, shape: []const []const u32, node_counts: []const usize) !void {
        var sink: Sink = .{};
        defer sink.deinit();
        const root = try v1.seal(std.testing.allocator, map, &sink);
        try std.testing.expectEqualStrings(hex, &std.fmt.bytesToHex(root, .lower));
        try std.testing.expectEqual(root, try v1.sealRoot(std.testing.allocator, map));
        const top = sink.nodes.items[sink.nodes.items.len - 1];
        try std.testing.expectEqual(root, top.hash);
        try std.testing.expectEqual(@as(u64, @intCast(map.count())), top.leaves);
        var index: usize = 0;
        for (node_counts, 0..) |expected, level| {
            var count: usize = 0;
            while (index < sink.nodes.items.len and sink.nodes.items[index].bytes[0] == level) : (index += 1) {
                if (shape.len != 0) {
                    try std.testing.expect(count < shape[level].len);
                    try std.testing.expectEqual(shape[level][count], std.mem.readInt(u32, sink.nodes.items[index].bytes[1..5], .little));
                }
                count += 1;
            }
            try std.testing.expectEqual(expected, count);
        }
        try std.testing.expectEqual(sink.nodes.items.len, index);
        if (map.count() == 0) try std.testing.expectEqualSlices(u8, &.{ 0, 0, 0, 0, 0 }, top.bytes);
        if (map.count() == 1 and map.get("README.md") != null) {
            const prefix = [_]u8{ 0, 1, 0, 0, 0, 9, 0 } ++ "README.md";
            const expected = prefix ++ leaf("README.md");
            try std.testing.expectEqualSlices(u8, expected, top.bytes);
        }
    }

    fn allocationCheck(allocator: Allocator, map: *const Map) !void {
        _ = try v1.sealRoot(allocator, map);
    }
};

test "v1 every V-3 root, shape, child multihash and leaves-under count" {
    const a = std.testing.allocator;
    var map = Map.init(a);
    defer map.deinit();
    try V1Tests.vector(&map, "1e20cdc96eca844d7912acdbb3dca677757d0db5747a1df61166339cfc7156d4880f", &.{&.{0}}, &.{1});
    try V1Tests.add(&map, "README.md");
    try V1Tests.vector(&map, "1e20751b51a128af4fc71b214baf6d841b51126347469b335530e64ebeeaa6750f7e", &.{&.{1}}, &.{1});
    map.deinit();
    map = Map.init(a);
    for (0..300) |i| {
        var buffer: [32]u8 = undefined;
        try V1Tests.add(&map, try std.fmt.bufPrint(&buffer, "d/f{d:0>3}.rs", .{i}));
    }
    try V1Tests.vector(&map, "1e202d6b9c74e2152bb6377e4bf7987bce8f2936db26e5f64ca6c902582518550c07", &.{ &.{ 256, 28, 14, 2 }, &.{4} }, &.{ 4, 1 });
    map.deinit();
    map = Map.init(a);
    var searched: usize = 0;
    while (map.count() < 300) : (searched += 1) {
        var buffer: [32]u8 = undefined;
        const path = try std.fmt.bufPrint(&buffer, "cap/{d:0>6}", .{searched});
        if (!v1.boundary(0, path)) {
            if (map.count() == 0) try std.testing.expectEqualStrings("cap/000000", path);
            if (map.count() == 299) try std.testing.expectEqualStrings("cap/000306", path);
            try V1Tests.add(&map, path);
        }
    }
    try std.testing.expectEqual(@as(usize, 307), searched);
    try V1Tests.vector(&map, "1e2079be39e0e4905b9ad7ebba23e363e6fe1a21c94d12324595bdbf80f895843a82", &.{ &.{ 256, 44 }, &.{2} }, &.{ 2, 1 });
    map.deinit();
    map = Map.init(a);
    for (0..15284) |i| {
        var buffer: [32]u8 = undefined;
        try V1Tests.add(&map, try std.fmt.bufPrint(&buffer, "s/{d:0>2}/{d:0>5}.txt", .{ i % 97, i }));
    }
    try V1Tests.vector(&map, "1e20b16526db589b8e0e234f07eaba7c669bf329c079f5b71421513033016da24d47", &.{}, &.{ 263, 4, 1 });
}

test "v1 history independence for V-3 300 paths, seeds 0 through 999" {
    var keys: [300][9]u8 = undefined;
    var leaves: [300][leaf_len]u8 = undefined;
    for (&keys, &leaves, 0..) |*key, *leaf, i| {
        const path = try std.fmt.bufPrint(key, "d/f{d:0>3}.rs", .{i});
        leaf.* = V1Tests.leaf(path);
    }
    for (0..1000) |seed| {
        var order: [300]usize = undefined;
        for (&order, 0..) |*item, i| item.* = i;
        // The same seeded permutation generator as the Rust reference.
        var state: u64 = @intCast(seed);
        var i: usize = order.len - 1;
        while (i > 0) : (i -= 1) {
            state = state *% 6364136223846793005 +% 1;
            std.mem.swap(usize, &order[i], &order[@intCast(state % (i + 1))]);
        }
        var checked: std.heap.DebugAllocator(.{ .stack_trace_frames = 0 }) = .init;
        defer if (checked.deinit() == .leak) @panic("V-3 map leaked");
        var map = Map.init(checked.allocator());
        defer map.deinit();
        for (order) |index| try put(&map, &keys[index], &leaves[index]);
        const root = try v1.sealRoot(std.testing.allocator, &map);
        try std.testing.expectEqualStrings("1e202d6b9c74e2152bb6377e4bf7987bce8f2936db26e5f64ca6c902582518550c07", &std.fmt.bytesToHex(root, .lower));
    }
}

test "v1 validates V-2 kinds, full modes, sealed flags and multihashes" {
    const a = std.testing.allocator;
    var map = Map.init(a);
    defer map.deinit();
    // Includes every V-2 refusal, and rejects an absent leaf even when canonical.
    for (0..5) |kind| {
        for ([_]u32{ 0, 0o100644, 0o100755, 0o120000, 0o160000, 0o100664, 0xffff81a4 }) |mode| {
            for (0..3) |sealed| {
                var leaf = V1Tests.leaf("a/b");
                leaf[0] = @intCast(kind);
                std.mem.writeInt(u32, leaf[35..39], mode, .little);
                leaf[39] = @intCast(sealed);
                try put(&map, "a", &leaf);
                const valid_mode = (kind == 0 and (mode == 0o100644 or mode == 0o100755)) or
                    (kind == 1 and mode == 0o120000) or (kind == 3 and mode == 0o160000);
                if (valid_mode and sealed <= 1 and (sealed == 0 or kind == 0)) {
                    _ = try v1.sealRoot(a, &map);
                } else {
                    try std.testing.expectError(error.InvalidLeaf, v1.sealRoot(a, &map));
                }
            }
        }
    }
    var absent = [_]u8{0} ** leaf_len;
    absent[0] = 2;
    try put(&map, "a", &absent);
    try std.testing.expectError(error.InvalidLeaf, v1.sealRoot(a, &map));
    const malformed = [_]u8{0} ** 49;
    for ([_]usize{ 0, 47, 49 }) |len| {
        try put(&map, "a", malformed[0..len]);
        try std.testing.expectError(error.InvalidLeaf, v1.sealRoot(a, &map));
    }
    for ([_][2]u8{ .{ 0, 0 }, .{ 0x1e, 31 }, .{ 0x12, 33 }, .{ 0xff, 32 } }) |prefix| {
        var leaf = V1Tests.leaf("a");
        @memcpy(leaf[1..3], &prefix);
        try put(&map, "a", &leaf);
        try std.testing.expectError(error.InvalidLeaf, v1.sealRoot(a, &map));
    }
    var sha_leaf = V1Tests.leaf("a");
    sha_leaf[1] = 0x12;
    try put(&map, "a", &sha_leaf);
    _ = try v1.sealRoot(a, &map);
}

test "v1 key length limit and invalid input emits no nodes" {
    const a = std.testing.allocator;
    var map = Map.init(a);
    defer map.deinit();
    const leaf = V1Tests.leaf("a");
    try put(&map, &([_]u8{'a'} ** 4096), &leaf);
    _ = try v1.sealRoot(a, &map);
    var sink: V1Tests.Sink = .{};
    defer sink.deinit();
    try put(&map, &([_]u8{'z'} ** 4097), &leaf);
    try std.testing.expectError(error.KeyTooLong, v1.seal(a, &map, &sink));
    try std.testing.expectEqual(@as(usize, 0), sink.nodes.items.len);
    map.deinit();
    map = Map.init(a);
    for (0..300) |i| {
        var buffer: [32]u8 = undefined;
        try V1Tests.add(&map, try std.fmt.bufPrint(&buffer, "d/f{d:0>3}.rs", .{i}));
    }
    try put(&map, "z", &([_]u8{0} ** 47));
    try std.testing.expectError(error.InvalidLeaf, v1.seal(a, &map, &sink));
    try std.testing.expectEqual(@as(usize, 0), sink.nodes.items.len);
}

test "v1 sink failures propagate at empty, leaf and internal nodes" {
    const Fail = struct {
        fail_at: usize,
        calls: usize = 0,
        pub fn putNode(self: *@This(), _: []const u8) error{SinkFailure}!void {
            self.calls += 1;
            if (self.calls == self.fail_at) return error.SinkFailure;
        }
    };
    const a = std.testing.allocator;
    var map = Map.init(a);
    defer map.deinit();
    var empty_sink: Fail = .{ .fail_at = 1 };
    try std.testing.expectError(error.SinkFailure, v1.seal(a, &map, &empty_sink));
    try std.testing.expectEqual(@as(usize, 1), empty_sink.calls);
    for (0..300) |i| {
        var buffer: [32]u8 = undefined;
        try V1Tests.add(&map, try std.fmt.bufPrint(&buffer, "d/f{d:0>3}.rs", .{i}));
    }
    for (1..6) |fail_at| {
        var sink: Fail = .{ .fail_at = fail_at };
        try std.testing.expectError(error.SinkFailure, v1.seal(a, &map, &sink));
        try std.testing.expectEqual(fail_at, sink.calls);
    }
    try std.testing.checkAllAllocationFailures(a, V1Tests.allocationCheck, .{&map});
}

test "sealing the same tree twice yields identical digest" {
    const a = std.testing.allocator;
    const fixture = try Fixture.init();
    var map = Map.init(a);
    defer map.deinit();
    for (0..100) |i| {
        const key = fixture.key(i);
        try put(&map, key, &V1Tests.leaf(key));
    }
    const first = try sealRoot(a, &map);
    const second = try sealRoot(a, &map);
    try std.testing.expectEqualSlices(u8, &first, &second);
    var s1 = try seal(a, &map);
    defer s1.deinit(a);
    var s2 = try seal(a, &map);
    defer s2.deinit(a);
    try std.testing.expectEqualSlices(u8, &s1.root, &s2.root);
    try std.testing.expectEqual(s1.chunks.len, s2.chunks.len);
    for (s1.chunks, s2.chunks) |c1, c2| {
        try std.testing.expectEqualSlices(u8, &c1.hash, &c2.hash);
        try std.testing.expectEqual(c1.entries, c2.entries);
    }
    const v1_first = try v1.sealRoot(a, &map);
    const v1_second = try v1.sealRoot(a, &map);
    try std.testing.expectEqualSlices(u8, &v1_first, &v1_second);
}
