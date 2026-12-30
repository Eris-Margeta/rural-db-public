//! An immutable, reference-counted AVL map for in-memory snapshot roots.
//! Keys sort lexicographically as bytes. Map handles own their root: use clone()
//! for another owner, and deinit() once per owner. This module does not publish
//! roots between threads or make them durable.

const std = @import("std");
const builtin = @import("builtin");
const Allocator = std.mem.Allocator;
const RefCount = std.atomic.Value(usize);

pub const Map = struct {
    allocator: Allocator,
    root: ?*Node = null,

    pub const Entry = struct {
        key: []const u8,
        value: []const u8,
    };

    pub const Direction = enum { forward, reverse };

    /// Bytewise bounds: lower is inclusive; upper is exclusive in either
    /// direction. Bound bytes are borrowed for the iterator's lifetime.
    pub const Range = struct {
        lower: ?[]const u8 = null,
        upper: ?[]const u8 = null,
        direction: Direction = .forward,
    };

    /// An owning snapshot iterator. Returned slices remain valid until its
    /// deinit(), even if the map that created the iterator has been released.
    /// The iterator itself must not be used concurrently or copied by value.
    pub const Iterator = struct {
        snapshot: Map,
        lower: ?[]const u8 = null,
        upper: ?[]const u8 = null,
        direction: Direction = .forward,
        // An AVL tree with a usize-representable node count has height less
        // than twice the bit width of usize. This stack needs no allocation.
        stack: [2 * @bitSizeOf(usize)]*Node = undefined,
        depth: usize = 0,
        // Test-only structural oracle: a late seek must visit one AVL path.
        seek_visits: if (builtin.is_test) usize else void = if (builtin.is_test) 0 else {},

        fn pushLeft(self: *Iterator, start: ?*Node) void {
            var cursor = start;
            while (cursor) |node| {
                std.debug.assert(self.depth < self.stack.len);
                self.stack[self.depth] = node;
                self.depth += 1;
                cursor = node.left;
            }
        }

        fn pushRight(self: *Iterator, start: ?*Node) void {
            var cursor = start;
            while (cursor) |node| {
                std.debug.assert(self.depth < self.stack.len);
                self.stack[self.depth] = node;
                self.depth += 1;
                cursor = node.right;
            }
        }

        fn seekForward(self: *Iterator, start: ?*Node, lower: []const u8) void {
            var cursor = start;
            while (cursor) |node| {
                if (builtin.is_test) self.seek_visits += 1;
                if (std.mem.order(u8, node.payload.key, lower) == .lt) {
                    cursor = node.right;
                } else {
                    std.debug.assert(self.depth < self.stack.len);
                    self.stack[self.depth] = node;
                    self.depth += 1;
                    cursor = node.left;
                }
            }
        }

        fn seekReverse(self: *Iterator, start: ?*Node, upper: []const u8) void {
            var cursor = start;
            while (cursor) |node| {
                if (builtin.is_test) self.seek_visits += 1;
                if (std.mem.order(u8, node.payload.key, upper) != .lt) {
                    cursor = node.left;
                } else {
                    std.debug.assert(self.depth < self.stack.len);
                    self.stack[self.depth] = node;
                    self.depth += 1;
                    cursor = node.right;
                }
            }
        }

        pub fn next(self: *Iterator) ?Entry {
            if (self.depth == 0) return null;
            self.depth -= 1;
            const node = self.stack[self.depth];
            if (self.lower) |bound| if (std.mem.order(u8, node.payload.key, bound) == .lt) {
                self.depth = 0;
                return null;
            };
            if (self.upper) |bound| if (std.mem.order(u8, node.payload.key, bound) != .lt) {
                self.depth = 0;
                return null;
            };
            switch (self.direction) {
                .forward => self.pushLeft(node.right),
                .reverse => self.pushRight(node.left),
            }
            return .{ .key = node.payload.key, .value = node.payload.value };
        }

        pub fn deinit(self: *Iterator) void {
            self.depth = 0;
            self.snapshot.deinit();
        }
    };

    pub fn init(allocator: Allocator) Map {
        return .{ .allocator = allocator };
    }

    /// O(1), allocation-free retention of this root. The source handle must
    /// remain alive for the call; atomics do not synchronize its root field.
    pub fn clone(self: *const Map) Map {
        retainNode(self.root);
        return self.*;
    }

    /// Releases this handle and leaves it empty. Separately retained handles
    /// remain valid. The allocator must outlive every map and iterator using it.
    pub fn deinit(self: *Map) void {
        const root = self.root;
        self.root = null;
        releaseNode(self.allocator, root);
    }

    /// The result is borrowed from this snapshot, not copied. Keep the handle
    /// alive while using the slice; a different snapshot may not retain it.
    pub fn get(self: *const Map, key: []const u8) ?[]const u8 {
        var cursor = self.root;
        while (cursor) |node| {
            switch (std.mem.order(u8, key, node.payload.key)) {
                .lt => cursor = node.left,
                .gt => cursor = node.right,
                .eq => return node.payload.value,
            }
        }
        return null;
    }

    /// Returns a new owning map. Copies the input bytes and changed tree paths;
    /// the source map is unchanged, including on allocation failure.
    pub fn put(self: *const Map, key: []const u8, value: []const u8) Allocator.Error!Map {
        if (self.get(key)) |previous| {
            if (std.mem.eql(u8, previous, value)) return self.clone();
        }
        const payload = try Payload.create(self.allocator, key, value);
        defer payload.release(self.allocator);
        return .{
            .allocator = self.allocator,
            .root = try insert(self.allocator, self.root, payload),
        };
    }

    /// Removing an absent key returns an allocation-free clone.
    pub fn remove(self: *const Map, key: []const u8) Allocator.Error!Map {
        if (self.get(key) == null) return self.clone();
        return .{
            .allocator = self.allocator,
            .root = try erase(self.allocator, self.root.?, key),
        };
    }

    pub fn count(self: *const Map) usize {
        return nodeCount(self.root);
    }

    /// Retains its own root; call Iterator.deinit() even after exhaustion.
    pub fn iterator(self: *const Map) Iterator {
        return self.rangeIterator(.{});
    }

    /// Seek to the first key at or after `lower`, retaining the source root.
    /// The caller keeps `lower` immutable until Iterator.deinit(). Prefix
    /// callers stop when next() first returns a nonmatching key.
    pub fn iteratorFrom(self: *const Map, lower: []const u8) Iterator {
        return self.rangeIterator(.{ .lower = lower });
    }

    /// O(tree height + returned entries), without allocating or copying keys.
    /// The source map may be released after creation; bound bytes may not.
    pub fn rangeIterator(self: *const Map, range: Range) Iterator {
        var result: Iterator = .{
            .snapshot = self.clone(),
            .lower = range.lower,
            .upper = range.upper,
            .direction = range.direction,
        };
        if (range.lower) |lower| if (range.upper) |upper| {
            if (std.mem.order(u8, lower, upper) != .lt) return result;
        };
        switch (range.direction) {
            .forward => if (range.lower) |lower| result.seekForward(result.snapshot.root, lower) else result.pushLeft(result.snapshot.root),
            .reverse => if (range.upper) |upper| result.seekReverse(result.snapshot.root, upper) else result.pushRight(result.snapshot.root),
        }
        return result;
    }
};

/// Structural oracle for root-level durability/property tests; no release API.
pub const Testing = if (builtin.is_test) struct {
    pub fn validate(map: *const Map) !void {
        _ = try validateTree(map.root, null, null);
    }
} else struct {};

// Payload ownership is separate from node ownership: path-copying an ancestor
// does not copy its potentially large key/value bytes.
const Payload = struct {
    refs: RefCount = RefCount.init(1),
    bytes: []u8,
    key: []const u8,
    value: []const u8,

    fn create(allocator: Allocator, key: []const u8, value: []const u8) Allocator.Error!*Payload {
        const length = std.math.add(usize, key.len, value.len) catch return error.OutOfMemory;
        const bytes = try allocator.alloc(u8, length);
        errdefer allocator.free(bytes);
        @memcpy(bytes[0..key.len], key);
        @memcpy(bytes[key.len..], value);
        const payload = try allocator.create(Payload);
        payload.* = .{ .bytes = bytes, .key = bytes[0..key.len], .value = bytes[key.len..] };
        return payload;
    }

    fn retain(self: *Payload) void {
        retainRef(&self.refs);
    }

    fn release(self: *Payload, allocator: Allocator) void {
        if (self.refs.fetchSub(1, .acq_rel) != 1) return;
        allocator.free(self.bytes);
        allocator.destroy(self);
    }
};

const Node = struct {
    refs: RefCount = RefCount.init(1),
    payload: *Payload,
    left: ?*Node,
    right: ?*Node,
    height: u8,
    size: usize,

    /// Borrows inputs and returns one owned node, retaining every input edge.
    fn create(allocator: Allocator, payload: *Payload, left: ?*Node, right: ?*Node) Allocator.Error!*Node {
        const node = try allocator.create(Node);
        payload.retain();
        retainNode(left);
        retainNode(right);
        node.* = .{
            .payload = payload,
            .left = left,
            .right = right,
            .height = @max(height(left), height(right)) + 1,
            .size = nodeCount(left) + nodeCount(right) + 1,
        };
        return node;
    }
};

fn retainRef(refs: *RefCount) void {
    var current = refs.load(.monotonic);
    while (true) {
        // Do not wrap a reference count even in ReleaseFast. A valid existing
        // owner is required; retaining a freed allocation is never supported.
        if (current == 0 or current == std.math.maxInt(usize)) @panic("invalid persistent-map reference count");
        current = refs.cmpxchgWeak(current, current + 1, .monotonic, .monotonic) orelse return;
    }
}

fn retainNode(node: ?*Node) void {
    if (node) |present| retainRef(&present.refs);
}

fn releaseNode(allocator: Allocator, node: ?*Node) void {
    const present = node orelse return;
    if (present.refs.fetchSub(1, .acq_rel) != 1) return;
    // Destruction visits only nodes whose last owner was released. Recursion
    // follows the balanced tree, never a chain of snapshot parents.
    releaseNode(allocator, present.left);
    releaseNode(allocator, present.right);
    present.payload.release(allocator);
    allocator.destroy(present);
}

fn height(node: ?*Node) u8 {
    return if (node) |present| present.height else 0;
}

fn nodeCount(node: ?*Node) usize {
    return if (node) |present| present.size else 0;
}

/// All arguments are borrowed; the result owns one reference. Rotations build
/// new nodes and share untouched subtrees, including on deletion rebalance.
fn balanced(allocator: Allocator, payload: *Payload, left: ?*Node, right: ?*Node) Allocator.Error!*Node {
    const balance = @as(i16, height(left)) - @as(i16, height(right));
    if (balance > 1) {
        const pivot = left.?;
        if (height(pivot.left) >= height(pivot.right)) {
            const new_right = try Node.create(allocator, payload, pivot.right, right);
            defer releaseNode(allocator, new_right);
            return Node.create(allocator, pivot.payload, pivot.left, new_right);
        }
        const middle = pivot.right.?;
        const new_left = try Node.create(allocator, pivot.payload, pivot.left, middle.left);
        defer releaseNode(allocator, new_left);
        const new_right = try Node.create(allocator, payload, middle.right, right);
        defer releaseNode(allocator, new_right);
        return Node.create(allocator, middle.payload, new_left, new_right);
    }
    if (balance < -1) {
        const pivot = right.?;
        if (height(pivot.right) >= height(pivot.left)) {
            const new_left = try Node.create(allocator, payload, left, pivot.left);
            defer releaseNode(allocator, new_left);
            return Node.create(allocator, pivot.payload, new_left, pivot.right);
        }
        const middle = pivot.left.?;
        const new_left = try Node.create(allocator, payload, left, middle.left);
        defer releaseNode(allocator, new_left);
        const new_right = try Node.create(allocator, pivot.payload, middle.right, pivot.right);
        defer releaseNode(allocator, new_right);
        return Node.create(allocator, middle.payload, new_left, new_right);
    }
    return Node.create(allocator, payload, left, right);
}

fn insert(allocator: Allocator, root: ?*Node, payload: *Payload) Allocator.Error!*Node {
    const node = root orelse return Node.create(allocator, payload, null, null);
    switch (std.mem.order(u8, payload.key, node.payload.key)) {
        .eq => return Node.create(allocator, payload, node.left, node.right),
        .lt => {
            const left = try insert(allocator, node.left, payload);
            defer releaseNode(allocator, left);
            return balanced(allocator, node.payload, left, node.right);
        },
        .gt => {
            const right = try insert(allocator, node.right, payload);
            defer releaseNode(allocator, right);
            return balanced(allocator, node.payload, node.left, right);
        },
    }
}

fn eraseMinimum(allocator: Allocator, node: *Node) Allocator.Error!?*Node {
    const old_left = node.left orelse {
        retainNode(node.right);
        return node.right;
    };
    const left = try eraseMinimum(allocator, old_left);
    defer releaseNode(allocator, left);
    return try balanced(allocator, node.payload, left, node.right);
}

// The caller has already established that the key exists in this subtree.
fn erase(allocator: Allocator, node: *Node, key: []const u8) Allocator.Error!?*Node {
    switch (std.mem.order(u8, key, node.payload.key)) {
        .lt => {
            const left = try erase(allocator, node.left.?, key);
            defer releaseNode(allocator, left);
            return try balanced(allocator, node.payload, left, node.right);
        },
        .gt => {
            const right = try erase(allocator, node.right.?, key);
            defer releaseNode(allocator, right);
            return try balanced(allocator, node.payload, node.left, right);
        },
        .eq => {
            if (node.left == null) {
                retainNode(node.right);
                return node.right;
            }
            const old_right = node.right orelse {
                retainNode(node.left);
                return node.left;
            };
            var successor = old_right;
            while (successor.left) |left| successor = left;
            const right = try eraseMinimum(allocator, old_right);
            defer releaseNode(allocator, right);
            return try balanced(allocator, successor.payload, node.left, right);
        },
    }
}

fn validateTree(node: ?*Node, minimum: ?[]const u8, maximum: ?[]const u8) !usize {
    const present = node orelse return 0;
    if (minimum) |key| try std.testing.expect(std.mem.order(u8, key, present.payload.key) == .lt);
    if (maximum) |key| try std.testing.expect(std.mem.order(u8, present.payload.key, key) == .lt);
    const left_size = try validateTree(present.left, minimum, present.payload.key);
    const right_size = try validateTree(present.right, present.payload.key, maximum);
    try std.testing.expectEqual(left_size + right_size + 1, present.size);
    try std.testing.expectEqual(@max(height(present.left), height(present.right)) + 1, present.height);
    const balance = @as(i16, height(present.left)) - @as(i16, height(present.right));
    try std.testing.expect(balance >= -1 and balance <= 1);
    try std.testing.expect(present.refs.load(.monotonic) > 0);
    try std.testing.expect(present.payload.refs.load(.monotonic) > 0);
    return present.size;
}

test "branches of branches retain owned bytes through updates and deletions" {
    var empty = Map.init(std.testing.allocator);
    defer empty.deinit();
    try std.testing.expectEqual(@as(usize, 0), empty.count());
    try std.testing.expect(empty.get("") == null);

    var key = [_]u8{ 'k', 'e', 'y' };
    var value = [_]u8{ 'o', 'l', 'd' };
    var parent = try empty.put(&key, &value);
    defer parent.deinit();
    key[0] = 'x';
    value[0] = 'x';
    try std.testing.expectEqualStrings("old", parent.get("key").?);

    var child = try parent.put("key", "new");
    defer child.deinit();
    var grandchild = try child.put("", "");
    defer grandchild.deinit();
    var removed = try grandchild.remove("key");
    defer removed.deinit();
    try std.testing.expectEqualStrings("old", parent.get("key").?);
    try std.testing.expectEqualStrings("new", child.get("key").?);
    try std.testing.expectEqualStrings("new", grandchild.get("key").?);
    try std.testing.expectEqualStrings("", removed.get("").?);
    try std.testing.expect(removed.get("key") == null);
    try std.testing.expect(child.get("") == null);
    try std.testing.expectEqual(@as(usize, 2), grandchild.count());
    try std.testing.expectEqual(@as(usize, 1), removed.count());

    parent.deinit();
    child.deinit();
    grandchild.deinit();
    try std.testing.expectEqualStrings("", removed.get("").?);
    var last = try removed.remove("");
    defer last.deinit();
    try std.testing.expectEqual(@as(usize, 0), last.count());
}

test "iterator owns its snapshot and orders arbitrary byte keys" {
    var map = Map.init(std.testing.allocator);
    defer map.deinit();
    const keys = [_][]const u8{ "\xff", "aa", "", "a", "\x00" };
    for (keys) |key| {
        const next = try map.put(key, key);
        map.deinit();
        map = next;
    }
    var iterator = map.iterator();
    defer iterator.deinit();
    var changed = try map.remove("a");
    defer changed.deinit();
    map.deinit();
    changed.deinit();
    const ordered = [_][]const u8{ "", "\x00", "a", "aa", "\xff" };
    for (ordered) |expected| {
        const entry = iterator.next().?;
        try std.testing.expectEqualSlices(u8, expected, entry.key);
        try std.testing.expectEqualSlices(u8, expected, entry.value);
    }
    try std.testing.expect(iterator.next() == null);
    try std.testing.expect(iterator.next() == null);
}

test "forks allocate nothing and mutation shares subtrees and payloads" {
    var tracker = std.testing.FailingAllocator.init(std.testing.allocator, .{});
    var map = Map.init(tracker.allocator());
    defer map.deinit();
    for ([_][]const u8{ "4", "2", "6", "1", "3", "5", "7" }) |key| {
        const next = try map.put(key, "payload");
        map.deinit();
        map = next;
    }
    const before = tracker.alloc_index;
    var child = map.clone();
    defer child.deinit();
    var grandchild = child.clone();
    defer grandchild.deinit();
    try std.testing.expect(map.root == child.root and child.root == grandchild.root);
    try std.testing.expectEqual(@as(usize, 3), map.root.?.refs.load(.monotonic));
    try std.testing.expectEqual(before, tracker.alloc_index);

    var changed = try grandchild.put("7", "updated");
    defer changed.deinit();
    try std.testing.expect(changed.root != map.root);
    try std.testing.expect(changed.root.?.left == map.root.?.left);
    try std.testing.expect(changed.root.?.payload == map.root.?.payload);
    try std.testing.expect(changed.root.?.right.?.left == map.root.?.right.?.left);
    try std.testing.expect(tracker.alloc_index - before <= 3 * @as(usize, map.root.?.height) + 2);
    _ = try validateTree(changed.root, null, null);
    try std.testing.expectEqualStrings("payload", map.get("7").?);

    tracker.fail_index = tracker.alloc_index;
    var unchanged = try map.put("7", "payload");
    defer unchanged.deinit();
    var absent = try map.remove("absent");
    defer absent.deinit();
    try std.testing.expect(unchanged.root == map.root and absent.root == map.root);
    try std.testing.expectError(error.OutOfMemory, map.put("7", "cannot allocate"));
    try std.testing.expectEqualStrings("payload", map.get("7").?);

    absent.deinit();
    unchanged.deinit();
    changed.deinit();
    grandchild.deinit();
    child.deinit();
    map.deinit();
    try std.testing.expectEqual(tracker.allocated_bytes, tracker.freed_bytes);
}

test "ascending inserts and alternating deletes stay balanced" {
    var map = Map.init(std.testing.allocator);
    defer map.deinit();
    for (0..1024) |number| {
        var key: [2]u8 = undefined;
        std.mem.writeInt(u16, &key, @intCast(number), .big);
        const next = try map.put(&key, "v");
        map.deinit();
        map = next;
    }
    var snapshot = map.clone();
    defer snapshot.deinit();
    _ = try validateTree(map.root, null, null);
    for (0..2) |parity| {
        for (0..512) |index| {
            var key: [2]u8 = undefined;
            std.mem.writeInt(u16, &key, @intCast(2 * index + parity), .big);
            const next = try map.remove(&key);
            map.deinit();
            map = next;
            _ = try validateTree(map.root, null, null);
        }
    }
    try std.testing.expectEqual(@as(usize, 0), map.count());
    try std.testing.expectEqual(@as(usize, 1024), snapshot.count());
    _ = try validateTree(snapshot.root, null, null);
}

const model_keys = 96;

fn expectModel(map: *const Map, model: *const [model_keys]?u64) !void {
    var expected_count: usize = 0;
    for (model, 0..) |expected, index| {
        var key: [2]u8 = undefined;
        std.mem.writeInt(u16, &key, @intCast(index), .big);
        const actual = map.get(&key);
        if (expected) |number| {
            expected_count += 1;
            try std.testing.expect(actual != null);
            try std.testing.expectEqual(@as(usize, 8), actual.?.len);
            try std.testing.expectEqual(number, std.mem.readInt(u64, actual.?[0..8], .little));
        } else {
            try std.testing.expect(actual == null);
        }
    }
    try std.testing.expectEqual(expected_count, map.count());
    _ = try validateTree(map.root, null, null);
    var iterator = map.iterator();
    defer iterator.deinit();
    var visited: usize = 0;
    var previous: ?[]const u8 = null;
    while (iterator.next()) |entry| {
        if (previous) |key| try std.testing.expect(std.mem.order(u8, key, entry.key) == .lt);
        previous = entry.key;
        const index = std.mem.readInt(u16, entry.key[0..2], .big);
        try std.testing.expectEqual(model[index].?, std.mem.readInt(u64, entry.value[0..8], .little));
        visited += 1;
    }
    try std.testing.expectEqual(expected_count, visited);
}

test "randomized branches agree with an independent reference model" {
    const branches = 12;
    var maps: [branches]Map = undefined;
    for (&maps) |*map| map.* = Map.init(std.testing.allocator);
    defer for (&maps) |*map| map.deinit();
    var models = [_][model_keys]?u64{[_]?u64{null} ** model_keys} ** branches;
    var prng = std.Random.DefaultPrng.init(0x71503acbed19);
    const random = prng.random();
    for (0..2400) |step| {
        const destination = random.uintLessThan(usize, branches);
        const index = random.uintLessThan(usize, model_keys);
        var key: [2]u8 = undefined;
        std.mem.writeInt(u16, &key, @intCast(index), .big);
        switch (random.uintLessThan(u8, 4)) {
            0 => {
                const source = random.uintLessThan(usize, branches);
                const next = maps[source].clone();
                maps[destination].deinit();
                maps[destination] = next;
                models[destination] = models[source];
            },
            1, 2 => {
                const number = random.int(u64);
                var value: [8]u8 = undefined;
                std.mem.writeInt(u64, &value, number, .little);
                const next = try maps[destination].put(&key, &value);
                maps[destination].deinit();
                maps[destination] = next;
                models[destination][index] = number;
            },
            3 => {
                const next = try maps[destination].remove(&key);
                maps[destination].deinit();
                maps[destination] = next;
                models[destination][index] = null;
            },
            else => unreachable,
        }
        try expectModel(&maps[destination], &models[destination]);
        if (step % 32 == 0) {
            for (&maps, &models) |*map, *model| try expectModel(map, model);
        }
    }
    for (&maps, &models) |*map, *model| try expectModel(map, model);
}

fn allocationFailureExercise(allocator: Allocator) !void {
    var map = Map.init(allocator);
    defer map.deinit();
    for ([_][]const u8{ "5", "2", "8", "1", "4", "7", "9", "3", "6" }) |key| {
        const next = try map.put(key, "initial");
        map.deinit();
        map = next;
    }
    var snapshot = map.clone();
    defer snapshot.deinit();
    var updated = try map.put("4", "replacement");
    defer updated.deinit();
    for ([_][]const u8{ "5", "9", "8", "7", "1", "2", "3", "4", "6" }) |key| {
        const next = try map.remove(key);
        map.deinit();
        map = next;
    }
    try std.testing.expectEqual(@as(usize, 0), map.count());
    try std.testing.expectEqualStrings("initial", snapshot.get("4").?);
    try std.testing.expectEqualStrings("replacement", updated.get("4").?);
}

test "every allocation failure releases temporary paths without damaging retained roots" {
    try std.testing.checkAllAllocationFailures(std.testing.allocator, allocationFailureExercise, .{});
}

test "failed path copies preserve source contents and live allocation size" {
    var tracker = std.testing.FailingAllocator.init(std.testing.allocator, .{});
    var map = Map.init(tracker.allocator());
    defer map.deinit();
    for ([_][]const u8{ "5", "2", "8", "1", "4", "7", "9", "3", "6" }) |key| {
        const next = try map.put(key, "original");
        map.deinit();
        map = next;
    }
    const baseline = tracker.allocated_bytes - tracker.freed_bytes;
    for (0..2) |operation| {
        var offset: usize = 0;
        while (true) : (offset += 1) {
            tracker.fail_index = tracker.alloc_index + offset;
            const attempt = if (operation == 0) map.put("0", "new") else map.remove("5");
            if (attempt) |result| {
                var owned = result;
                owned.deinit();
                break;
            } else |err| {
                try std.testing.expectEqual(error.OutOfMemory, err);
                try std.testing.expectEqual(baseline, tracker.allocated_bytes - tracker.freed_bytes);
                try std.testing.expectEqual(@as(usize, 9), map.count());
                try std.testing.expect(map.get("0") == null);
                for ([_][]const u8{ "1", "2", "3", "4", "5", "6", "7", "8", "9" }) |key| {
                    try std.testing.expectEqualStrings("original", map.get(key).?);
                }
                _ = try validateTree(map.root, null, null);
            }
        }
        try std.testing.expect(offset > 0);
        try std.testing.expectEqual(baseline, tracker.allocated_bytes - tracker.freed_bytes);
    }
}

const ThreadContext = struct {
    snapshot: Map,
    failures: *RefCount,
};

fn concurrentReader(context: ThreadContext) void {
    var snapshot = context.snapshot;
    defer snapshot.deinit();
    for (0..128) |_| {
        var retained = snapshot.clone();
        defer retained.deinit();
        if (!std.mem.eql(u8, retained.get("stable").?, "original")) {
            _ = context.failures.fetchAdd(1, .monotonic);
        }
        var iterator = retained.iterator();
        defer iterator.deinit();
        var seen: usize = 0;
        while (iterator.next()) |_| seen += 1;
        if (seen != 3) _ = context.failures.fetchAdd(1, .monotonic);
        var changed = retained.put("stable", "private") catch {
            _ = context.failures.fetchAdd(1, .monotonic);
            return;
        };
        defer changed.deinit();
        var removed = changed.remove("other") catch {
            _ = context.failures.fetchAdd(1, .monotonic);
            return;
        };
        defer removed.deinit();
        if (removed.count() != 2 or !std.mem.eql(u8, snapshot.get("stable").?, "original")) {
            _ = context.failures.fetchAdd(1, .monotonic);
        }
    }
}

test "independent retained handles support concurrent reads updates and releases" {
    // page_allocator permits concurrent allocation/free. The other tests use
    // testing.allocator for leak checking and exhaustive allocation failures.
    var map = Map.init(std.heap.page_allocator);
    defer map.deinit();
    for ([_][]const u8{ "stable", "other", "third" }) |key| {
        const next = try map.put(key, "original");
        map.deinit();
        map = next;
    }
    var failures = RefCount.init(0);
    var threads: [4]std.Thread = undefined;
    var spawned: usize = 0;
    defer for (threads[0..spawned]) |thread| thread.join();
    for (&threads) |*thread| {
        var snapshot = map.clone();
        thread.* = std.Thread.spawn(.{}, concurrentReader, .{ThreadContext{
            .snapshot = snapshot,
            .failures = &failures,
        }}) catch |err| {
            snapshot.deinit();
            return err;
        };
        spawned += 1;
    }
    // The spawning handle may disappear while retained roots are being used.
    map.deinit();
    for (threads[0..spawned]) |thread| thread.join();
    spawned = 0;
    try std.testing.expectEqual(@as(usize, 0), failures.load(.monotonic));
}
