const std = @import("std");
const Map = @import("rural").persistent_map.Map;

const long_key = [_]u8{'b'} ** 320;
const keys = [_][]const u8{
    "", "\x00", "\x00\xff", "a", "a\x00", "ab", long_key[0..],
    "\xff", "\xff\x00", "\xff\xff",
};
const Model = [keys.len]?u32;

fn lessIndex(_: void, a: usize, b: usize) bool {
    return std.mem.lessThan(u8, keys[a], keys[b]);
}

fn selected(key: []const u8, range: Map.Range) bool {
    if (range.lower) |lower| if (std.mem.order(u8, key, lower) == .lt) return false;
    if (range.upper) |upper| if (std.mem.order(u8, key, upper) != .lt) return false;
    return true;
}

fn expectedIndices(model: *const Model, range: Map.Range) !std.array_list.Managed(usize) {
    var result = std.array_list.Managed(usize).init(std.testing.allocator);
    errdefer result.deinit();
    for (model, 0..) |value, i| {
        if (value != null and selected(keys[i], range)) try result.append(i);
    }
    std.mem.sort(usize, result.items, {}, lessIndex);
    if (range.direction == .reverse) std.mem.reverse(usize, result.items);
    return result;
}

fn checkRange(map: *const Map, model: *const Model, range: Map.Range) !void {
    var expected = try expectedIndices(model, range);
    defer expected.deinit();
    var iterator = map.rangeIterator(range);
    defer iterator.deinit();
    for (expected.items) |index| {
        const entry = iterator.next() orelse return error.MissingRangeEntry;
        try std.testing.expectEqualSlices(u8, keys[index], entry.key);
        try std.testing.expectEqual(@as(usize, 4), entry.value.len);
        try std.testing.expectEqual(model[index].?, std.mem.readInt(u32, entry.value[0..4], .little));
    }
    try std.testing.expect(iterator.next() == null);
    try std.testing.expect(iterator.next() == null);
}

fn checkPrefix(map: *const Map, model: *const Model, prefix: []const u8) !void {
    var expected = std.array_list.Managed(usize).init(std.testing.allocator);
    defer expected.deinit();
    for (model, 0..) |value, i| {
        if (value != null and std.mem.startsWith(u8, keys[i], prefix)) try expected.append(i);
    }
    std.mem.sort(usize, expected.items, {}, lessIndex);
    var iterator = map.iteratorFrom(prefix);
    defer iterator.deinit();
    var found: usize = 0;
    while (iterator.next()) |entry| {
        if (!std.mem.startsWith(u8, entry.key, prefix)) break;
        try std.testing.expect(found < expected.items.len);
        try std.testing.expectEqualSlices(u8, keys[expected.items[found]], entry.key);
        found += 1;
    }
    try std.testing.expectEqual(expected.items.len, found);
}

test "PF02 ranges and prefixes match independently sorted keys through deterministic forks" {
    var maps: [4]Map = undefined;
    for (&maps) |*map| map.* = Map.init(std.testing.allocator);
    defer for (&maps) |*map| map.deinit();
    var models = [_]Model{[_]?u32{null} ** keys.len} ** maps.len;
    const ranges = [_]Map.Range{
        .{}, .{ .direction = .reverse },
        .{ .lower = "a", .upper = "\xff" },
        .{ .lower = "a", .upper = "\xff", .direction = .reverse },
        .{ .lower = "a", .upper = "a" },
        .{ .lower = "\xff", .upper = "a", .direction = .reverse },
        .{ .lower = "\xff" },
        .{ .upper = "\xff", .direction = .reverse },
        .{ .lower = "", .upper = "\x00" },
        .{ .lower = "\x00\xff", .upper = "\xff\xff", .direction = .reverse },
    };
    var prng = std.Random.DefaultPrng.init(0x77aa1166);
    const random = prng.random();
    for (0..440) |step| {
        const dest = random.uintLessThan(usize, maps.len);
        const index = random.uintLessThan(usize, keys.len);
        switch (random.uintLessThan(u8, 4)) {
            0 => {
                const source = random.uintLessThan(usize, maps.len);
                const next = maps[source].clone();
                maps[dest].deinit();
                maps[dest] = next;
                models[dest] = models[source];
            },
            1 => {
                const next = try maps[dest].remove(keys[index]);
                maps[dest].deinit();
                maps[dest] = next;
                models[dest][index] = null;
            },
            else => {
                const value: u32 = @intCast(step + 1);
                var bytes: [4]u8 = undefined;
                std.mem.writeInt(u32, &bytes, value, .little);
                const next = try maps[dest].put(keys[index], &bytes);
                maps[dest].deinit();
                maps[dest] = next;
                models[dest][index] = value;
            },
        }
        if (step % 7 == 0) {
            const branch = step % maps.len;
            for (ranges) |range| try checkRange(&maps[branch], &models[branch], range);
            for ([_][]const u8{ "", "a", "a\x00", "a\xff", "\xff", "\xff\xff", "\xff\xff\xff" }) |prefix| {
                try checkPrefix(&maps[branch], &models[branch], prefix);
            }
        }
    }
}

test "PF02 iterator retains root and borrows bounds without allocating" {
    var tracker = std.testing.FailingAllocator.init(std.testing.allocator, .{});
    var empty = Map.init(tracker.allocator());
    defer empty.deinit();
    var map = try empty.put("life", "owned");
    const before = tracker.alloc_index;
    tracker.fail_index = before;
    var iterator = map.rangeIterator(.{ .lower = "life", .upper = "life\xff" });
    var backwards = map.rangeIterator(.{ .lower = "life", .direction = .reverse });
    try std.testing.expectEqual(before, tracker.alloc_index);
    map.deinit();
    try std.testing.expectEqualStrings("owned", iterator.next().?.value);
    try std.testing.expect(iterator.next() == null);
    try std.testing.expectEqualStrings("life", backwards.next().?.key);
    try std.testing.expect(backwards.next() == null);
    iterator.deinit();
    backwards.deinit();
    try std.testing.expectEqual(tracker.allocated_bytes, tracker.freed_bytes);
}

test "PF02 late ranges descend one AVL path rather than scan the map" {
    var map = Map.init(std.testing.allocator);
    defer map.deinit();
    for (0..2048) |index| {
        var key: [4]u8 = undefined;
        std.mem.writeInt(u32, &key, @intCast(index), .big);
        const next = try map.put(&key, "v");
        map.deinit();
        map = next;
    }

    var lower: [4]u8 = undefined;
    std.mem.writeInt(u32, &lower, 2044, .big);
    var forward = map.rangeIterator(.{ .lower = &lower });
    defer forward.deinit();
    try std.testing.expect(forward.seek_visits > 0);
    try std.testing.expect(forward.seek_visits <= 2 * @bitSizeOf(usize));
    try std.testing.expectEqualSlices(u8, &lower, forward.next().?.key);

    var upper: [4]u8 = undefined;
    std.mem.writeInt(u32, &upper, 2048, .big);
    var reverse = map.rangeIterator(.{ .upper = &upper, .direction = .reverse });
    defer reverse.deinit();
    try std.testing.expect(reverse.seek_visits > 0);
    try std.testing.expect(reverse.seek_visits <= 2 * @bitSizeOf(usize));
    var last: [4]u8 = undefined;
    std.mem.writeInt(u32, &last, 2047, .big);
    try std.testing.expectEqualSlices(u8, &last, reverse.next().?.key);
}
