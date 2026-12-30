const std = @import("std");
const s = @import("subject");
const format = @import("grove_format");
const a = std.testing.allocator;
const expect = std.testing.expect;
const eq = std.testing.expectEqual;

const Memory = struct {
    nodes: std.AutoHashMapUnmanaged(format.Hash, []u8) = .empty,
    reads: usize = 0,
    writes: usize = 0,
    read_bytes: usize = 0,
    write_bytes: usize = 0,
    trace: bool = false,
    get_hashes: std.ArrayList(s.Hash) = .empty,
    put_hashes: std.ArrayList(s.Hash) = .empty,
    fail_get_at: ?usize = null,
    fail_put_at: ?usize = null,
    wrong_hash: bool = false,
    fn reset(self: *Memory) void {
        self.reads = 0;
        self.writes = 0;
        self.read_bytes = 0;
        self.write_bytes = 0;
        self.get_hashes.clearRetainingCapacity();
        self.put_hashes.clearRetainingCapacity();
    }
    fn deinit(self: *Memory) void {
        var it = self.nodes.valueIterator();
        while (it.next()) |v| a.free(v.*);
        self.nodes.deinit(a);
        self.get_hashes.deinit(a);
        self.put_hashes.deinit(a);
    }
    pub fn put(self: *Memory, bytes: []const u8) !s.Hash {
        self.writes += 1;
        self.write_bytes += bytes.len;
        const h = s.address(bytes);
        if (self.trace) try self.put_hashes.append(a, h);
        if (self.fail_put_at == self.writes) return error.NoSpaceLeft;
        if (self.wrong_hash) return s.address("incorrect source response");
        if (!self.nodes.contains(h)) {
            const copy = try a.dupe(u8, bytes);
            errdefer a.free(copy);
            try self.nodes.put(a, h, copy);
        }
        return h;
    }
    pub fn get(self: *Memory, allocator: std.mem.Allocator, hash: s.Hash, _: ?void) ![]u8 {
        self.reads += 1;
        if (self.trace) try self.get_hashes.append(a, hash);
        if (self.fail_get_at == self.reads) return error.InputOutput;
        const bytes = self.nodes.get(hash) orelse return error.NotFound;
        self.read_bytes += bytes.len;
        return allocator.dupe(u8, bytes);
    }
    fn tree(self: *Memory, h: s.Hash) s.Tree(Memory) {
        return .{ .allocator = a, .source = self, .root = h };
    }
};
fn integer(comptime T: type, out: *std.ArrayList(u8), value: T) !void {
    var b: [@sizeOf(T)]u8 = undefined;
    std.mem.writeInt(T, &b, value, .little);
    try out.appendSlice(a, &b);
}
fn path(out: *std.ArrayList(u8), p: []const u8) !void {
    try integer(u16, out, @intCast(p.len));
    try out.appendSlice(a, p);
}
fn leaf(p: []const u8) s.Leaf {
    const blob = if (std.mem.eql(u8, p, "README.md")) "hello\n" else p;
    var v: s.Leaf = .{0} ** 48;
    v[1..35].* = s.address(blob);
    std.mem.writeInt(u32, v[35..39], 0o100644, .little);
    std.mem.writeInt(u64, v[40..48], @intCast(blob.len), .little);
    return v;
}
// Independent full canonical builder oracle. It uses only the frozen key rule,
// not the reader's decoder, boundary predicate or traversal.
fn cut(level: u8, p: []const u8) bool {
    var h = std.crypto.hash.Blake3.init(.{});
    h.update(&.{level});
    h.update(p);
    var b: [32]u8 = undefined;
    h.final(&b);
    return std.mem.readInt(u32, b[0..4], .little) < 67108864;
}
const Child = struct { last: []const u8, hash: s.Hash, leaves: u64 };
fn build(store: anytype, keys: [][]const u8) !s.Hash {
    return buildWith(store, keys, null);
}
fn buildWith(store: anytype, keys: [][]const u8, values: ?*const std.StringHashMapUnmanaged(s.Leaf)) !s.Hash {
    std.mem.sort([]const u8, keys, {}, struct {
        fn less(_: void, x: []const u8, y: []const u8) bool {
            return std.mem.lessThan(u8, x, y);
        }
    }.less);
    var bytes: std.ArrayList(u8) = .empty;
    defer bytes.deinit(a);
    try bytes.appendSlice(a, &.{ 0, 0, 0, 0, 0 });
    if (keys.len == 0) return store.put(bytes.items);
    var current: std.ArrayList(Child) = .empty;
    defer current.deinit(a);
    var next: std.ArrayList(Child) = .empty;
    defer next.deinit(a);
    var count: u32 = 0;
    for (keys, 0..) |p, i| {
        try path(&bytes, p);
        try bytes.appendSlice(a, &(if (values) |v| v.get(p).? else leaf(p)));
        count += 1;
        if (count == 256 or cut(0, p) or i + 1 == keys.len) {
            std.mem.writeInt(u32, bytes.items[1..5], count, .little);
            try current.append(a, .{ .last = p, .hash = try store.put(bytes.items), .leaves = count });
            bytes.shrinkRetainingCapacity(5);
            count = 0;
        }
    }
    var level: u8 = 0;
    while (current.items.len > 1) {
        level += 1;
        bytes.items[0] = level;
        var under: u64 = 0;
        for (current.items, 0..) |c, i| {
            try path(&bytes, c.last);
            try bytes.appendSlice(a, &c.hash);
            try integer(u64, &bytes, c.leaves);
            under += c.leaves;
            count += 1;
            if (count == 256 or cut(level, c.last) or i + 1 == current.items.len) {
                std.mem.writeInt(u32, bytes.items[1..5], count, .little);
                try next.append(a, .{ .last = c.last, .hash = try store.put(bytes.items), .leaves = under });
                bytes.shrinkRetainingCapacity(5);
                count = 0;
                under = 0;
            }
        }
        std.mem.swap(std.ArrayList(Child), &current, &next);
        next.clearRetainingCapacity();
    }
    return current.items[0].hash;
}
fn freeKeys(keys: [][]const u8) void {
    for (keys) |p| a.free(p);
    a.free(keys);
}
fn keysFor(n: usize, comptime pattern: []const u8) ![][]const u8 {
    const keys = try a.alloc([]const u8, n);
    var done: usize = 0;
    errdefer {
        for (keys[0..done]) |p| a.free(p);
        a.free(keys);
    }
    for (keys, 0..) |*p, i| {
        p.* = try std.fmt.allocPrint(a, pattern, .{i});
        done += 1;
    }
    return keys;
}

test "all five frozen V-3 roots decode and descend to every leaf" {
    const roots = [_][]const u8{
        "1e20cdc96eca844d7912acdbb3dca677757d0db5747a1df61166339cfc7156d4880f",
        "1e20751b51a128af4fc71b214baf6d841b51126347469b335530e64ebeeaa6750f7e",
        "1e202d6b9c74e2152bb6377e4bf7987bce8f2936db26e5f64ca6c902582518550c07",
        "1e2079be39e0e4905b9ad7ebba23e363e6fe1a21c94d12324595bdbf80f895843a82",
        "1e20b16526db589b8e0e234f07eaba7c669bf329c079f5b71421513033016da24d47",
    };
    var checked: usize = 0;
    for (roots, 0..) |root_hex, vector| {
        var store: Memory = .{};
        defer store.deinit();
        const n: usize = switch (vector) {
            0 => 0,
            1 => 1,
            2, 3 => 300,
            else => 15284,
        };
        const keys = try a.alloc([]const u8, n);
        defer freeKeys(keys);
        switch (vector) {
            0 => {},
            1 => keys[0] = try a.dupe(u8, "README.md"),
            2 => for (keys, 0..) |*p, i| {
                p.* = try std.fmt.allocPrint(a, "d/f{d:0>3}.rs", .{i});
            },
            3 => {
                var i: usize = 0;
                var j: usize = 0;
                while (j < n) : (i += 1) {
                    const p = try std.fmt.allocPrint(a, "cap/{d:0>6}", .{i});
                    if (cut(0, p)) {
                        a.free(p);
                        continue;
                    }
                    keys[j] = p;
                    j += 1;
                }
                try eq(@as(usize, 307), i);
            },
            else => for (keys, 0..) |*p, i| {
                p.* = try std.fmt.allocPrint(a, "s/{d:0>2}/{d:0>5}.txt", .{ i % 97, i });
            },
        }
        const h = try build(&store, keys);
        try std.testing.expectEqualStrings(root_hex, &std.fmt.bytesToHex(h, .lower));
        const tree = store.tree(h);
        try eq(@as(u64, @intCast(n)), try tree.len());
        for (keys) |p| {
            try eq(leaf(p), (try tree.get(p)).?);
            checked += 1;
        }
        var f = try tree.fork();
        defer f.deinit();
        try eq(@as(usize, 0), f.edits.count());
        store.writes = 0;
        try eq(h, try f.seal());
        try eq(@as(usize, 0), store.writes);
        var empty: [0][]const u8 = .{};
        var from_empty = try store.tree(try build(&store, &empty)).fork();
        defer from_empty.deinit();
        var reverse = keys.len;
        while (reverse > 0) {
            reverse -= 1;
            try from_empty.set(keys[reverse], leaf(keys[reverse]));
        }
        try eq(h, try from_empty.seal());

        try expect(try f.get("zz/missing") == null);
    }
    try eq(@as(usize, 15885), checked);
}

const Disk = struct {
    arena: s.Arena,
    reads: usize = 0,
    writes: usize = 0,
    read_bytes: usize = 0,
    write_bytes: usize = 0,
    pub fn get(self: *Disk, allocator: std.mem.Allocator, h: s.Hash, _: ?void) ![]u8 {
        self.reads += 1;
        const bytes = try self.arena.get(allocator, h, null);
        self.read_bytes += bytes.len;
        return bytes;
    }
    pub fn put(self: *Disk, bytes: []const u8) !s.Hash {
        self.writes += 1;
        self.write_bytes += bytes.len;
        return self.arena.put(bytes);
    }
};
test "cold 100k-leaf Arena get reads depth+1; 10k forks read roots only" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var disk = Disk{ .arena = try s.Arena.open(a, std.testing.io, tmp.dir, "arena", .{ .sync = false }) };
    defer disk.arena.close();
    const keys = try keysFor(100000, "large/f{d:0>6}");
    defer freeKeys(keys);
    const h = try build(&disk, keys);
    const root_bytes = try disk.arena.get(a, h, null);
    const depth = root_bytes[0];
    a.free(root_bytes);
    // No in-memory tree/node state survives publication; reopen the Arena too.
    disk.arena.close();
    disk.arena = try s.Arena.open(a, std.testing.io, tmp.dir, "arena", .{ .sync = false });
    const tree = s.Tree(Disk){ .allocator = a, .source = &disk, .root = h };
    var max_reads: usize = 0;
    for ([_]usize{ 0, 1, 12345, 50000, 99999 }) |i| {
        disk.reads = 0;
        try eq(leaf(keys[i]), (try tree.get(keys[i])).?);
        try expect(disk.reads <= @as(usize, depth) + 1);
        max_reads = @max(max_reads, disk.reads);
    }
    disk.reads = 0;
    try eq(@as(u64, 100000), try tree.len());
    try eq(@as(usize, 1), disk.reads);
    disk.reads = 0;
    for (0..10000) |_| {
        var f = try tree.fork();
        defer f.deinit();
        try eq(@as(usize, 0), f.edits.count());
    }
    try eq(@as(usize, 10000), disk.reads);
    var f = try tree.fork();
    defer f.deinit();
    const setup_reads = disk.reads - 10000;
    disk.reads = 0;
    disk.writes = 0;
    disk.read_bytes = 0;
    disk.write_bytes = 0;
    try eq(h, try f.seal());
    try eq(@as(usize, 0), disk.writes);
    try eq(@as(usize, 0), disk.reads);
    const identical = try tree.diff(tree);
    defer identical.deinit(a);
    try eq(@as(usize, 0), identical.entries.len);
    try eq(@as(usize, 0), disk.reads);
    try f.set(keys[50000], leaf("replacement"));
    const changed = try f.seal();
    const seal_reads = disk.reads;
    const seal_writes = disk.writes;
    const seal_read_bytes = disk.read_bytes;
    const seal_write_bytes = disk.write_bytes;
    try eq(seal_read_bytes, seal_write_bytes);
    try expect(seal_writes <= @as(usize, depth) + 1);
    try expect(seal_reads <= 2 * (@as(usize, depth) + 1));
    disk.reads = 0;
    disk.read_bytes = 0;
    const other = s.Tree(Disk){ .allocator = a, .source = &disk, .root = changed };
    const delta = try tree.diff(other);
    defer delta.deinit(a);
    try eq(@as(usize, 1), delta.entries.len);
    try std.testing.expectEqualStrings(keys[50000], delta.entries[0].path);
    try eq(leaf(keys[50000]), delta.entries[0].before.?);
    try eq(leaf("replacement"), delta.entries[0].after.?);
    try expect(disk.reads <= 2 * (@as(usize, depth) + 1));
    try eq(2 * seal_read_bytes, disk.read_bytes);
    std.debug.print("R-07b cold: depth={d} setup_gets={d} unchanged_gets=0 unchanged_puts=0 identical_diff_gets=0 seal_gets={d} seal_puts={d} seal_get_bytes={d} seal_put_bytes={d} diff_gets={d} diff_get_bytes={d}\n", .{ depth, setup_reads, seal_reads, seal_writes, seal_read_bytes, seal_write_bytes, disk.reads, disk.read_bytes });
    std.debug.print("R-07a counters: leaves=100000 depth={d} max_cold_get_reads={d} len_reads=1 forks=10000 fork_reads={d}\n", .{ depth, max_reads, @as(usize, 10000) });
}

test "fork overlay isolation, tombstones, lengths and collapsed sorted listings" {
    var store: Memory = .{};
    defer store.deinit();
    var keys = [_][]const u8{ "a", "a/b", "a-/x", "d/f", "d/g", "d/sub/h", "z", "é/f" };
    const tree = store.tree(try build(&store, &keys));
    var f = try tree.fork();
    defer f.deinit();
    var other = try tree.fork();
    defer other.deinit();
    const v = leaf("new");
    try f.set("d/f", null);
    try f.set("d/g", v);
    try f.set("d/new", v);
    try f.set("missing", null);
    try eq(@as(u64, keys.len), try f.len());
    try eq(leaf("d/f"), (try other.get("d/f")).?);
    try expect(try f.get("d/f") == null);
    try eq(v, (try f.get("d/g")).?);
    var listing = try f.list("d");
    defer listing.deinit(a);
    try eq(@as(usize, 3), listing.entries.len);
    for (listing.entries, [_][]const u8{ "g", "new", "sub" }, 0..) |e, name, i| {
        try std.testing.expectEqualStrings(name, e.name);
        try expect((e.leaf == null) == (i == 2));
    }
    var top = try f.list("");
    defer top.deinit(a);
    try eq(@as(usize, 5), top.entries.len);
    for (top.entries, [_][]const u8{ "a", "a-", "d", "z", "é" }) |e, name| try std.testing.expectEqualStrings(name, e.name);
    try expect(top.entries[0].leaf == null); // §2.3: directory wins over direct leaf
    try f.set("d/sub/h", null);
    var collapsed = try f.list("d/sub");
    defer collapsed.deinit(a);
    try eq(@as(usize, 0), collapsed.entries.len);
    try f.set("d/g", null);
    try f.set("d/new", null);
    var emptied = try f.list("d");
    defer emptied.deinit(a);
    try eq(@as(usize, 0), emptied.entries.len);
    try eq(@as(u64, 5), try f.len());
}

fn rawLeaf(store: *Memory, p: []const u8, v: s.Leaf) !s.Hash {
    var b: std.ArrayList(u8) = .empty;
    defer b.deinit(a);
    try b.appendSlice(a, &.{ 0, 1, 0, 0, 0 });
    try path(&b, p);
    try b.appendSlice(a, &v);
    return store.put(b.items);
}
fn rawParent(store: *Memory, level: u8, children: []const Child) !s.Hash {
    var b: std.ArrayList(u8) = .empty;
    defer b.deinit(a);
    try b.append(a, level);
    try integer(u32, &b, @intCast(children.len));
    for (children) |c| {
        try path(&b, c.last);
        try b.appendSlice(a, &c.hash);
        try integer(u64, &b, c.leaves);
    }
    return store.put(b.items);
}
fn refuses(bytes: []const u8) !void {
    try std.testing.expectError(error.Corrupt, s.Node.decode(a, s.address(bytes), bytes));
}

test "hash-valid malformed nodes, all prefix truncations and leaf/path mutations refuse Corrupt" {
    var store: Memory = .{};
    defer store.deinit();
    const h = try rawLeaf(&store, "good", leaf("good"));
    const good = store.nodes.get(h).?;
    for (0..good.len) |n| try refuses(good[0..n]);
    for ([_]usize{ 0, 1, 2, 3, 4, 5, 6, 11, 12, 13, 46, 50 }) |offset| {
        const b = try a.dupe(u8, good);
        defer a.free(b);
        b[offset] = 0xff;
        try refuses(b);
    }
    const extra = try std.mem.concat(a, u8, &.{ good, "x" });
    defer a.free(extra);
    try refuses(extra);
    for ([_][]const u8{ "", "/x", "x/", "x//y", ".", "a/../b", "a/./b", "a\x00b", "\xff" }) |p| {
        const bad = try rawLeaf(&store, p, leaf("good"));
        try std.testing.expectError(error.Corrupt, store.tree(bad).get("good"));
    }
    const long = [_]u8{'x'} ** 4097;
    const badlong = try rawLeaf(&store, &long, leaf("x"));
    try std.testing.expectError(error.Corrupt, store.tree(badlong).get("x"));
    var v = leaf("x");
    v[0] = 2;
    const absent = try rawLeaf(&store, "x", v);
    try std.testing.expectError(error.Corrupt, store.tree(absent).len());
    v = leaf("x");
    v[0] = 3;
    std.mem.writeInt(u32, v[35..39], 0o160000, .little);
    const badgit = try rawLeaf(&store, "x", v);
    try std.testing.expectError(error.Corrupt, store.tree(badgit).len());
    // Correct bytes supplied under the wrong content address never decode.
    try std.testing.expectError(error.Corrupt, s.Node.decode(a, s.address("other"), good));
}

test "visited edges reject level/count/fence/ordering/closure and missing-child damage" {
    var store: Memory = .{};
    defer store.deinit();
    // Boundary-closed left child makes an otherwise valid two-child root.
    var keybuf: [32]u8 = undefined;
    var k: usize = 0;
    const left_path = while (true) : (k += 1) {
        const p = try std.fmt.bufPrint(&keybuf, "a/{d:0>6}", .{k});
        if (cut(0, p) and !cut(1, p)) break p;
    };
    const left = try rawLeaf(&store, left_path, leaf(left_path));
    const right = try rawLeaf(&store, "z", leaf("z"));
    const children = [_]Child{ .{ .last = left_path, .hash = left, .leaves = 1 }, .{ .last = "z", .hash = right, .leaves = 1 } };
    const valid = store.tree(try rawParent(&store, 1, &children));
    try eq(leaf(left_path), (try valid.get(left_path)).?);
    try eq(leaf("z"), (try valid.get("z")).?);
    for (0..8) |mutation| {
        var c = children;
        var level: u8 = 1;
        switch (mutation) {
            0 => level = 2,
            1 => c[0].leaves = 2,
            2 => c[0].last = "b",
            3 => c[1].last = left_path,
            4 => std.mem.swap(Child, &c[0], &c[1]),
            5 => c[0].hash = s.address("not stored"),
            6 => c[0].leaves = 0,
            7 => {
                c[0].leaves = std.math.maxInt(u64);
                c[1].leaves = 1;
            },
            else => unreachable,
        }
        const tree = store.tree(try rawParent(&store, level, &c));
        try std.testing.expectError(error.Corrupt, tree.get(left_path));
        try std.testing.expectError(error.Corrupt, tree.list(""));
    }
    // Child lies before its inherited lower fence despite matching its upper.
    var badkeys = [_][]const u8{ "a", "z" };
    const overlap = try build(&store, &badkeys);
    var c = children;
    c[1].hash = overlap;
    c[1].leaves = 2;
    try std.testing.expectError(error.Corrupt, store.tree(try rawParent(&store, 1, &c)).get("z"));
    // A short nonfinal node must close on its key boundary.
    c = children;
    c[0] = .{ .last = "b", .hash = try rawLeaf(&store, "b", leaf("b")), .leaves = 1 };
    try expect(!cut(0, "b") and !cut(1, "b"));
    try std.testing.expectError(error.Corrupt, store.tree(try rawParent(&store, 1, &c)).get("b"));
    const singleton = store.tree(try rawParent(&store, 1, children[0..1]));
    try std.testing.expectError(error.Corrupt, singleton.len());
    const missing = store.tree(s.address("missing root"));
    try std.testing.expectError(error.NotFound, missing.fork());
    try std.testing.expectError(error.NotFound, missing.get("x"));
    try std.testing.expectError(error.NotFound, missing.len());
    try std.testing.expectError(error.NotFound, missing.list(""));
}

fn allocations(allocator: std.mem.Allocator, store: *Memory, h: s.Hash) !void {
    const tree = s.Tree(Memory){ .allocator = allocator, .source = store, .root = h };
    var f = try tree.fork();
    defer f.deinit();
    try f.set("d/one", leaf("changed"));
    try f.set("d/two", null);
    try f.set("new/file", leaf("new"));
    _ = try f.get("d/one");
    _ = try f.get("d/two");
    _ = try f.len();
    const listing = try f.list("");
    defer listing.deinit(allocator);
}
test "allocation failure sweep releases nodes, overlays and partial listings" {
    var store: Memory = .{};
    defer store.deinit();
    var keys = [_][]const u8{ "d/one", "d/two", "z" };
    const h = try build(&store, &keys);
    try std.testing.checkAllAllocationFailures(a, allocations, .{ &store, h });
}

test "seeded overlay get len and list agree with flat oracle after replacements and deletes" {
    var store: Memory = .{};
    defer store.deinit();
    const keys = try keysFor(400, "d/f{d:0>4}");
    defer freeKeys(keys);
    const h = try build(&store, keys[0..300]);
    for (0..10) |seed| {
        var prng = std.Random.DefaultPrng.init(seed);
        var expected: [400]?s.Leaf = .{null} ** 400;
        for (keys[0..300], 0..) |p, i| expected[i] = leaf(p);
        var f = try store.tree(h).fork();
        defer f.deinit();
        for (0..200) |_| {
            const i = prng.random().uintLessThan(usize, 400);
            const value: ?s.Leaf = if (prng.random().boolean()) leaf("changed") else null;
            try f.set(keys[i], value);
            expected[i] = value;
        }
        var count: u64 = 0;
        for (keys, expected) |p, e| {
            try eq(e, try f.get(p));
            if (e != null) count += 1;
        }
        try eq(count, try f.len());
        const listing = try f.list("d");
        defer listing.deinit(a);
        try eq(count, listing.entries.len);
        var j: usize = 0;
        for (keys, expected) |p, e| if (e) |v| {
            try std.testing.expectEqualStrings(p[2..], listing.entries[j].name);
            try eq(v, listing.entries[j].leaf.?);
            j += 1;
        };
        try eq(@as(u64, 300), try store.tree(h).len());
    }
}

test "range listing prunes unrelated subtrees and owns returned names" {
    var store: Memory = .{};
    defer store.deinit();
    const keys = try a.alloc([]const u8, 10000);
    defer freeKeys(keys);
    for (keys, 0..) |*p, i| p.* = try std.fmt.allocPrint(a, "dir{d:0>2}/f{d:0>5}", .{ i % 20, i });
    const tree = store.tree(try build(&store, keys));
    store.reads = 0;
    const listing = try tree.list("dir09");
    defer listing.deinit(a);
    try eq(@as(usize, 500), listing.entries.len);
    try expect(store.reads < store.nodes.count() / 4);
    for (listing.entries) |e| {
        try expect(e.leaf != null);
        try expect(std.mem.startsWith(u8, e.name, "f"));
    }
    store.reads = 0;
    const missing = try tree.list("zz");
    defer missing.deinit(a);
    try eq(@as(usize, 0), missing.entries.len);
    try eq(@as(usize, 1), store.reads);
}

test "input path and leaf refusals preserve the overlay; all stored leaf modes decode" {
    var store: Memory = .{};
    defer store.deinit();
    var keys: [0][]const u8 = .{};
    var f = try store.tree(try build(&store, &keys)).fork();
    defer f.deinit();
    for ([_][]const u8{ "", "/", "a/../b", "a\x00b", "\xff" }) |p| {
        try std.testing.expectError(error.InvalidPath, f.get(p));
        try std.testing.expectError(error.InvalidPath, f.set(p, leaf("x")));
    }
    var v = leaf("x");
    v[39] = 2;
    try std.testing.expectError(error.BadLeaf, f.set("x", v));
    try eq(@as(usize, 0), f.edits.count());
    for ([_]u32{ 0o100644, 0o100755, 0o120000, 0o160000 }) |mode| {
        v = leaf("x");
        v[0] = switch (mode) {
            0o120000 => 1,
            0o160000 => 3,
            else => 0,
        };
        std.mem.writeInt(u32, v[35..39], mode, .little);
        if (mode == 0o160000) std.mem.writeInt(u64, v[40..48], 40, .little);
        try eq(v, (try store.tree(try rawLeaf(&store, "x", v)).get("x")).?);
        if (v[0] == 0) {
            v[39] = 1;
            v[1] = 0x12; // decoder accepts the frozen future SHA-256 leaf code
            try eq(v, (try store.tree(try rawLeaf(&store, "x", v)).get("x")).?);
        }
    }
}

test "canonical node cap, empty interiors and premature key boundaries refuse" {
    try refuses(&.{ 0, 1, 1, 0, 0 }); // 257 entries, before allocating rows
    try refuses(&.{ 1, 0, 0, 0, 0 });
    var store: Memory = .{};
    defer store.deinit();
    var keybuf: [32]u8 = undefined;
    var i: usize = 0;
    const first = while (true) : (i += 1) {
        const p = try std.fmt.bufPrint(&keybuf, "a/{d:0>6}", .{i});
        if (cut(0, p)) break p;
    };
    var b: std.ArrayList(u8) = .empty;
    defer b.deinit(a);
    try b.appendSlice(a, &.{ 0, 2, 0, 0, 0 });
    try path(&b, first);
    try b.appendSlice(a, &leaf(first));
    try path(&b, "z");
    try b.appendSlice(a, &leaf("z"));
    try refuses(b.items); // the first entry should already have closed this node
    for ([_][]const u8{ "z", "a" }) |second| {
        b.clearRetainingCapacity();
        try b.appendSlice(a, &.{ 0, 2, 0, 0, 0 });
        try path(&b, "z");
        try b.appendSlice(a, &leaf("z"));
        try path(&b, second);
        try b.appendSlice(a, &leaf(second));
        try refuses(b.items); // duplicate / unsigned-byte descending leaf keys
    }
}

fn oracle(store: *Memory, keys: [][]const u8, values: []const ?s.Leaf) !s.Hash {
    var present: std.ArrayList([]const u8) = .empty;
    defer present.deinit(a);
    var map: std.StringHashMapUnmanaged(s.Leaf) = .empty;
    defer map.deinit(a);
    for (keys, values) |p, v| if (v) |value| {
        try present.append(a, p);
        try map.put(a, p, value);
    };
    return buildWith(store, present.items, &map);
}
fn checkChanges(before: s.Tree(Memory), after: s.Tree(Memory), keys: [][]const u8, old: []const ?s.Leaf, new: []const ?s.Leaf) !void {
    const changes = try before.diff(after);
    defer changes.deinit(a);
    var j: usize = 0;
    for (keys, old, new) |p, x, y| {
        if (std.meta.eql(x, y)) continue;
        try expect(j < changes.entries.len);
        const c = changes.entries[j];
        try std.testing.expectEqualStrings(p, c.path);
        try eq(x, c.before);
        try eq(y, c.after);
        j += 1;
    }
    try eq(j, changes.entries.len);
}
fn equalNodes(candidate: *Memory, reference: *Memory, h: s.Hash) anyerror!void {
    const bytes = reference.nodes.get(h).?;
    try std.testing.expectEqualSlices(u8, bytes, candidate.nodes.get(h).?);
    const n = try s.Node.decode(a, h, bytes);
    defer n.deinit(a);
    if (n.level != 0) for (n.entries) |e| try equalNodes(candidate, reference, e.value.child);
}

test "1000 seeded insert delete replace histories and edit permutations seal byte-identically; diff flat oracle" {
    var store: Memory = .{};
    defer store.deinit();
    const keys = try keysFor(400, "d/f{d:0>4}");
    defer freeKeys(keys);
    const base = try build(&store, keys[0..300]);
    var old: [400]?s.Leaf = .{null} ** 400;
    for (keys[0..300], 0..) |p, i| old[i] = leaf(p);
    var max_reads: usize = 0;
    var max_puts: usize = 0;
    for (0..1000) |seed| {
        var prng = std.Random.DefaultPrng.init(seed);
        var values = old;
        var f = try store.tree(base).fork();
        defer f.deinit();
        for (0..200) |_| {
            const i = prng.random().uintLessThan(usize, keys.len);
            const value: ?s.Leaf = switch (prng.random().uintLessThan(u8, 3)) {
                0 => null,
                1 => leaf(keys[i]),
                else => leaf("replacement"),
            };
            try f.set(keys[i], value);
            values[i] = value;
        }
        var reference: Memory = .{};
        defer reference.deinit();
        const expected = try oracle(&reference, keys, &values);
        store.reads = 0;
        store.writes = 0;
        const h = try f.seal();
        try eq(expected, h); // Stop at the first canonical root mismatch.
        max_reads = @max(max_reads, store.reads);
        max_puts = @max(max_puts, store.writes);
        try equalNodes(&store, &reference, h);
        try eq(base, f.tree.root);
        var permutation: [400]usize = undefined;
        for (&permutation, 0..) |*v, i| v.* = i;
        prng.random().shuffle(usize, &permutation);
        var g = try store.tree(base).fork();
        defer g.deinit();
        for (permutation) |i| try g.set(keys[i], values[i]);
        try eq(expected, try g.seal());
        try checkChanges(store.tree(base), store.tree(h), keys, &old, &values);
        try checkChanges(store.tree(h), store.tree(base), keys, &values, &old);
    }
    std.debug.print("R-07b histories: seeds=0..999 histories=1000 operations=200000 permutations=1000 forward_reverse_diffs=2000 max_seal_gets={d} max_seal_puts={d}\n", .{ max_reads, max_puts });
}

test "seal grows and collapses heights including empty; unequal-height diff is sorted" {
    var store: Memory = .{};
    defer store.deinit();
    const keys = try keysFor(20000, "grow/{d:0>6}");
    defer freeKeys(keys);
    var no_keys: [0][]const u8 = .{};
    const empty = try build(&store, &no_keys);
    var f = try store.tree(empty).fork();
    defer f.deinit();
    for (keys) |p| try f.set(p, leaf(p));
    const h = try f.seal();
    var reference: Memory = .{};
    defer reference.deinit();
    try eq(try build(&reference, keys), h);
    try equalNodes(&store, &reference, h);
    const delta = try store.tree(empty).diff(store.tree(h));
    defer delta.deinit(a);
    try eq(keys.len, delta.entries.len);
    for (keys, delta.entries) |p, e| {
        try std.testing.expectEqualStrings(p, e.path);
        try eq(@as(?s.Leaf, null), e.before);
        try eq(leaf(p), e.after.?);
    }
    for ([_]usize{ 0, 1, 2, 100, 300 }) |keep| {
        var g = try store.tree(h).fork();
        defer g.deinit();
        for (keys[keep..]) |p| try g.set(p, null);
        const small = try g.seal();
        try eq(try build(&reference, keys[0..keep]), small);
        try equalNodes(&store, &reference, small);
        const removed = try store.tree(h).diff(store.tree(small));
        defer removed.deinit(a);
        try eq(keys.len - keep, removed.entries.len);
        for (keys[keep..], removed.entries) |p, e| {
            try std.testing.expectEqualStrings(p, e.path);
            try eq(leaf(p), e.before.?);
            try eq(@as(?s.Leaf, null), e.after);
        }
    }
}

const Shape = struct { hash: s.Hash, level: u8, first: []const u8, last: []const u8, count: u32 };
// Independent shape inspection: no subject decoder or boundary predicate.
fn shape(h: s.Hash, bytes: []const u8) Shape {
    const level = bytes[0];
    const count = std.mem.readInt(u32, bytes[1..5], .little);
    var first: []const u8 = "";
    var last: []const u8 = "";
    var pos: usize = 5;
    for (0..count) |i| {
        const n = std.mem.readInt(u16, bytes[pos..][0..2], .little);
        pos += 2;
        last = bytes[pos..][0..n];
        if (i == 0) first = last;
        pos += n + @as(usize, if (level == 0) 48 else 42);
    }
    std.debug.assert(pos == bytes.len);
    return .{ .hash = h, .level = level, .first = first, .last = last, .count = count };
}
fn shapes(store: *Memory) ![]Shape {
    const out = try a.alloc(Shape, store.nodes.count());
    var it = store.nodes.iterator();
    var i: usize = 0;
    while (it.next()) |e| : (i += 1) out[i] = shape(e.key_ptr.*, e.value_ptr.*);
    std.mem.sort(Shape, out, {}, struct {
        fn less(_: void, x: Shape, y: Shape) bool {
            return if (x.level != y.level) x.level < y.level else std.mem.lessThan(u8, x.last, y.last);
        }
    }.less);
    return out;
}
fn hasHash(hashes: []const s.Hash, h: s.Hash) bool {
    for (hashes) |v| if (std.mem.eql(u8, &v, &h)) return true;
    return false;
}
fn shapeHash(nodes: []const Shape, h: s.Hash) bool {
    for (nodes) |n| if (std.mem.eql(u8, &n.hash, &h)) return true;
    return false;
}

test "key-only and 256-entry insert delete frontiers realign; equal exterior subtrees issue no I/O" {
    for ([_]bool{ false, true }) |cap_only| {
        // Two independent full builder stores contain only reachable old/new nodes.
        var old_store: Memory = .{};
        defer old_store.deinit();
        var store: Memory = .{};
        defer store.deinit();
        const keys = try a.alloc([]const u8, 5000);
        defer freeKeys(keys);
        var serial: usize = 0;
        for (keys, 0..) |*p, key_index| {
            while (true) : (serial += 1) {
                const name = try std.fmt.allocPrint(a, "front/{d:0>7}", .{serial});
                if (cap_only and key_index < 600 and cut(0, name)) {
                    a.free(name);
                    continue;
                }
                p.* = name;
                serial += 1;
                break;
            }
        }
        const base = try build(&old_store, keys);
        try eq(base, try build(&store, keys));
        const before = try shapes(&old_store);
        defer a.free(before);
        try expect(before[0].count == 256 or cut(0, before[0].last));
        if (cap_only) try eq(@as(u32, 256), before[0].count);
        const first_last = before[0].last;
        for ([_]bool{ false, true }) |remove| {
            var f = try store.tree(base).fork();
            defer f.deinit();
            // Delete a key boundary, or insert just before a cap/key boundary.
            const edit = if (remove) try a.dupe(u8, first_last) else try std.mem.concat(a, u8, &.{ keys[before[0].count - 2], "/insert" });
            defer a.free(edit);
            try f.set(edit, if (remove) null else leaf(edit));
            var reference: Memory = .{};
            defer reference.deinit();
            var oracle_keys: std.ArrayList([]const u8) = .empty;
            defer oracle_keys.deinit(a);
            for (keys) |p| if (!remove or !std.mem.eql(u8, p, edit)) {
                try oracle_keys.append(a, p);
            };
            if (!remove) try oracle_keys.append(a, edit);
            const expected = try build(&reference, oracle_keys.items);
            const after = try shapes(&reference);
            defer a.free(after);
            store.trace = true;
            store.reset();
            const h = try f.seal();
            try eq(expected, h);
            try equalNodes(&store, &reference, h);
            const seal_gets = store.reads;
            const seal_puts = store.writes;
            const seal_read_bytes = store.read_bytes;
            const seal_write_bytes = store.write_bytes;
            var old_frontier: usize = 0;
            var new_frontier: usize = 0;
            var expected_get_bytes: usize = 0;
            var expected_put_bytes: usize = 0;
            var realigned: ?[]const u8 = null;
            for (before) |n| {
                if (!shapeHash(after, n.hash)) {
                    old_frontier += 1;
                    expected_get_bytes += old_store.nodes.get(n.hash).?.len;
                } else {
                    // Equal subtrees outside the builder's changed frontier.
                    try expect(!hasHash(store.get_hashes.items, n.hash));
                    try expect(!hasHash(store.put_hashes.items, n.hash));
                    if (n.level == 0 and std.mem.order(u8, n.first, edit) == .gt and realigned == null) realigned = n.first;
                }
            }
            for (after) |n| if (!shapeHash(before, n.hash)) {
                new_frontier += 1;
                expected_put_bytes += reference.nodes.get(n.hash).?.len;
            };
            try expect(realigned != null); // Changed range ends before the tree's tail.
            try eq(old_frontier, seal_gets);
            try eq(new_frontier, seal_puts);
            try eq(expected_get_bytes, seal_read_bytes);
            try eq(expected_put_bytes, seal_write_bytes);
            store.reset();
            const changes = try store.tree(base).diff(store.tree(h));
            defer changes.deinit(a);
            try eq(@as(usize, 1), changes.entries.len);
            try std.testing.expectEqualStrings(edit, changes.entries[0].path);
            try eq(if (remove) @as(?s.Leaf, leaf(edit)) else null, changes.entries[0].before);
            try eq(if (remove) null else @as(?s.Leaf, leaf(edit)), changes.entries[0].after);
            try eq(expected_get_bytes + expected_put_bytes, store.read_bytes);
            try eq(old_frontier + new_frontier, store.reads);
            for (before) |n| if (shapeHash(after, n.hash)) {
                try expect(!hasHash(store.get_hashes.items, n.hash));
                try expect(!hasHash(store.put_hashes.items, n.hash));
            };
            std.debug.print("R-07b frontier: cap_only={any} delete={any} old_nodes={d} new_nodes={d} realigned_at={s} seal_gets={d} seal_puts={d} seal_get_bytes={d} seal_put_bytes={d} diff_gets={d} diff_get_bytes={d} equal_exterior_io=0\n", .{ cap_only, remove, old_frontier, new_frontier, realigned.?, seal_gets, seal_puts, seal_read_bytes, seal_write_bytes, store.reads, store.read_bytes });
            store.trace = false;
        }
    }
}

fn sealAllocations(allocator: std.mem.Allocator, store: *Memory, base: s.Hash, expected: s.Hash, calls: *usize) !void {
    calls.* += 1;
    const tree = s.Tree(Memory){ .allocator = allocator, .source = store, .root = base };
    var f = try tree.fork();
    defer f.deinit();
    try f.set("d/f0250", leaf("replacement"));
    const h = f.seal() catch |err| {
        try eq(base, f.tree.root);
        try eq(@as(usize, 1), f.edits.count());
        try eq(leaf("replacement"), (try f.get("d/f0250")).?);
        var retry = f;
        retry.tree.allocator = a;
        try eq(expected, try retry.seal());
        return err;
    };
    try eq(expected, h);
}
fn diffAllocations(allocator: std.mem.Allocator, store: *Memory, base: s.Hash, target: s.Hash, calls: *usize) !void {
    calls.* += 1;
    const tree = s.Tree(Memory){ .allocator = allocator, .source = store, .root = base };
    const changes = try tree.diff(store.tree(target));
    defer changes.deinit(allocator);
    try eq(@as(usize, 1), changes.entries.len);
}

test "allocation I/O and corrupt-node failures preserve original root and retryable overlay" {
    var store: Memory = .{};
    defer store.deinit();
    const keys = try keysFor(1000, "d/f{d:0>4}");
    defer freeKeys(keys);
    const base = try build(&store, keys);
    var f = try store.tree(base).fork();
    defer f.deinit();
    try f.set(keys[250], leaf("replacement"));
    store.reset();
    const expected = try f.seal();
    const gets = store.reads;
    const puts = store.writes;
    for (1..gets + 1) |fail_at| {
        store.reset();
        store.fail_get_at = fail_at;
        try std.testing.expectError(error.InputOutput, f.seal());
        store.fail_get_at = null;
        try eq(base, f.tree.root);
        try eq(@as(usize, 1), f.edits.count());
        try eq(leaf("replacement"), (try f.get(keys[250])).?);
        try eq(expected, try f.seal());
    }
    for (1..puts + 1) |fail_at| {
        store.reset();
        store.fail_put_at = fail_at;
        try std.testing.expectError(error.NoSpaceLeft, f.seal());
        store.fail_put_at = null;
        try eq(base, f.tree.root);
        try eq(@as(usize, 1), f.edits.count());
        try eq(expected, try f.seal());
    }
    store.wrong_hash = true;
    try std.testing.expectError(error.Corrupt, f.seal());
    store.wrong_hash = false;
    const bytes = store.nodes.get(base).?;
    bytes[0] ^= 0x80;
    try std.testing.expectError(error.Corrupt, f.seal());
    try std.testing.expectError(error.Corrupt, store.tree(base).diff(store.tree(expected)));
    bytes[0] ^= 0x80;
    try eq(base, f.tree.root);
    try eq(expected, try f.seal());
    // An acknowledged parent referencing a missing child is Corrupt, not NotFound.
    const n = try s.Node.decode(a, base, bytes);
    defer n.deinit(a);
    const index = for (n.entries, 0..) |e, i| {
        if (std.mem.order(u8, keys[250], e.path) != .gt) break i;
    } else unreachable;
    const child_hash = n.entries[index].value.child;
    const child = store.nodes.fetchRemove(child_hash).?;
    try std.testing.expectError(error.Corrupt, f.seal());
    try std.testing.expectError(error.Corrupt, store.tree(base).diff(store.tree(expected)));
    try store.nodes.put(a, child.key, child.value);
    try eq(expected, try f.seal());
    var seal_calls: usize = 0;
    var diff_calls: usize = 0;
    try std.testing.checkAllAllocationFailures(a, sealAllocations, .{ &store, base, expected, &seal_calls });
    try std.testing.checkAllAllocationFailures(a, diffAllocations, .{ &store, base, expected, &diff_calls });
    std.debug.print("R-07b failures: get_cuts={d} put_cuts={d} wrong_put_hash=1 corrupt_root=2 missing_child=2 allocation_sweeps=2 seal_sweep_calls={d} diff_sweep_calls={d} retries_preserved=true\n", .{ gets, puts, seal_calls, diff_calls });
}

test "no-op overlays issue zero puts; diff paths use unsigned byte order and own storage" {
    var store: Memory = .{};
    defer store.deinit();
    var keys = [_][]const u8{ "a", "a-", "a/b", "z", "é/f", "Ω" };
    const base = try build(&store, &keys);
    var f = try store.tree(base).fork();
    defer f.deinit();
    for (keys) |p| try f.set(p, leaf(p));
    try f.set("missing", null);
    store.reset();
    try eq(base, try f.seal());
    try eq(@as(usize, 0), store.writes);
    try eq(@as(usize, 0), store.write_bytes);
    try f.set("a-", null);
    try f.set("z", leaf("new"));
    try f.set("é/f", null);
    try f.set("雪", leaf("snow"));
    const target = try f.seal();
    const changes = try store.tree(base).diff(store.tree(target));
    defer changes.deinit(a);
    const paths = [_][]const u8{ "a-", "z", "é/f", "雪" };
    try eq(paths.len, changes.entries.len);
    for (changes.entries, paths) |e, p| try std.testing.expectEqualStrings(p, e.path);
    store.fail_get_at = 1;
    store.reset();
    try std.testing.expectError(error.InputOutput, store.tree(base).diff(store.tree(target)));
    store.fail_get_at = null;
    try eq(base, f.tree.root);
    try eq(target, try f.seal());
    // Results survive source and overlay destruction (free only source nodes here).
    var it = store.nodes.valueIterator();
    while (it.next()) |v| a.free(v.*);
    store.nodes.clearRetainingCapacity();
    for (changes.entries, paths) |e, p| try std.testing.expectEqualStrings(p, e.path);
    try eq(leaf("new"), changes.entries[1].after.?);
}

test "collapse descends through an untouched unary interior child before promoting the root" {
    var store: Memory = .{};
    defer store.deinit();
    const keys = try a.alloc([]const u8, 5001);
    defer freeKeys(keys);
    var serial: usize = 0;
    while (true) : (serial += 1) {
        const p = try std.fmt.allocPrint(a, "a/{d:0>6}", .{serial});
        if (cut(0, p) and cut(1, p)) {
            keys[0] = p;
            break;
        }
        a.free(p);
    }
    for (keys[1..], 0..) |*p, i| p.* = try std.fmt.allocPrint(a, "z/{d:0>6}", .{i});
    const base = try build(&store, keys);
    const root = try s.Node.decode(a, base, store.nodes.get(base).?);
    defer root.deinit(a);
    try expect(root.level >= 2);
    const first = try s.Node.decode(a, root.entries[0].value.child, store.nodes.get(root.entries[0].value.child).?);
    defer first.deinit(a);
    try eq(@as(u8, 1), first.level);
    try eq(@as(usize, 1), first.entries.len);
    var f = try store.tree(base).fork();
    defer f.deinit();
    for (keys[1..]) |p| try f.set(p, null);
    const expected = try build(&store, keys[0..1]);
    const target = try f.seal();
    try eq(expected, target);
    try eq(leaf(keys[0]), (try store.tree(target).get(keys[0])).?);
    const delta = try store.tree(base).diff(store.tree(target));
    defer delta.deinit(a);
    try eq(@as(usize, 5000), delta.entries.len);
    for (delta.entries, keys[1..]) |e, p| {
        try std.testing.expectEqualStrings(p, e.path);
        try eq(leaf(p), e.before.?);
        try eq(@as(?s.Leaf, null), e.after);
    }
    // Reparenting must not turn a malformed nonfinal child into a valid root.
    var keybuf: [32]u8 = undefined;
    serial = 0;
    const p = while (true) : (serial += 1) {
        const name = try std.fmt.bufPrint(&keybuf, "a/{d:0>6}", .{serial});
        if (cut(0, name) and !cut(1, name) and !cut(2, name)) break name;
    };
    const left_leaf = try rawLeaf(&store, p, leaf(p));
    const left_parent = try rawParent(&store, 1, &.{.{ .last = p, .hash = left_leaf, .leaves = 1 }});
    const right_leaf = try rawLeaf(&store, "z", leaf("z"));
    const right_parent = try rawParent(&store, 1, &.{.{ .last = "z", .hash = right_leaf, .leaves = 1 }});
    const malformed = try rawParent(&store, 2, &.{
        .{ .last = p, .hash = left_parent, .leaves = 1 },
        .{ .last = "z", .hash = right_parent, .leaves = 1 },
    });
    var bad = try store.tree(malformed).fork();
    defer bad.deinit();
    try bad.set("z", null);
    try std.testing.expectError(error.Corrupt, bad.seal());
    try eq(malformed, bad.tree.root);
    try eq(@as(usize, 1), bad.edits.count());
    try expect(try bad.get("z") == null);
}

test "node cache: hits skip source reads, enforces resident byte bound and LRU eviction" {
    var store: Memory = .{};
    defer store.deinit();
    const keys = try keysFor(600, "k/{d:0>4}");
    defer freeKeys(keys);
    const root = try build(&store, keys);

    // Full-fit cache: first pass populates, second pass issues zero source reads.
    var cache = s.NodeCache.init(a, 1024 * 1024);
    defer cache.deinit();
    var tree = store.tree(root);
    tree.cache = &cache;
    store.reset();
    for (keys) |k| try eq(leaf(k), (try tree.get(k)).?);
    try expect(store.reads > 0);
    try expect(cache.residentBytes() > 0);
    try expect(cache.residentBytes() <= cache.max_bytes);

    store.reset();
    for (keys) |k| try eq(leaf(k), (try tree.get(k)).?);
    try eq(@as(usize, 0), store.reads);
    try expect(cache.hits > 0);

    // Tiny bound: forces eviction while keeping resident_bytes strictly <= max_bytes.
    const tiny_bound: usize = 8192;
    var tiny = s.NodeCache.init(a, tiny_bound);
    defer tiny.deinit();
    var tiny_tree = store.tree(root);
    tiny_tree.cache = &tiny;
    for (keys) |k| {
        try eq(leaf(k), (try tiny_tree.get(k)).?);
        try expect(tiny.residentBytes() <= tiny_bound);
    }
    try expect(tiny.evictions > 0);

    // Bound 0: disabled, zero resident bytes, every read hits source.
    var off = s.NodeCache.init(a, 0);
    defer off.deinit();
    var off_tree = store.tree(root);
    off_tree.cache = &off;
    store.reset();
    try eq(leaf(keys[0]), (try off_tree.get(keys[0])).?);
    const first_reads = store.reads;
    try expect(first_reads > 0);
    try eq(@as(usize, 0), off.residentBytes());
    store.reset();
    try eq(leaf(keys[0]), (try off_tree.get(keys[0])).?);
    try eq(first_reads, store.reads);
    try eq(@as(usize, 0), off.residentBytes());
}

test "node cache: evicted entry stays valid while held by a reader, checkFence runs on hit" {
    var store: Memory = .{};
    defer store.deinit();
    const keys = try keysFor(300, "r/{d:0>4}");
    defer freeKeys(keys);
    const root = try build(&store, keys);

    // Measure root node cost and size cache to hold only 1-2 nodes so root gets evicted.
    const root_decoded = try s.Node.decode(a, root, store.nodes.get(root).?);
    const root_cost = s.NodeCache.entryBytes(root_decoded);
    root_decoded.deinit(a);

    var cache = s.NodeCache.init(a, root_cost + 4096);
    defer cache.deinit();
    var tree = store.tree(root);
    tree.cache = &cache;
    // Populate root and acquire a live refcount handle to it.
    _ = try tree.len();
    const held = cache.acquire(root).?;
    defer cache.release(held);
    try expect(!held.in_cache or held.refs >= 2);
    // Drive evictions while `held` is pinned.
    for (keys) |k| {
        try eq(leaf(k), (try tree.get(k)).?);
        try expect(cache.residentBytes() <= cache.max_bytes);
    }
    // Even if evicted from the map, `held.value.node` remains intact until release.
    try eq(@as(u64, 300), held.value.node.leaves);

    // checkFence still runs on cache hit: a valid cached child with a wrong parent leaf count is refused.
    const good_leaf = try rawLeaf(&store, "x", leaf("x"));
    var fence_cache = s.NodeCache.init(a, 1024 * 1024);
    defer fence_cache.deinit();
    var good_tree = store.tree(good_leaf);
    good_tree.cache = &fence_cache;
    try eq(leaf("x"), (try good_tree.get("x")).?);
    try expect(fence_cache.entryCount() == 1);
    const bad_parent = try rawParent(&store, 1, &.{
        .{ .last = "x", .hash = good_leaf, .leaves = 99 },
        .{ .last = "z", .hash = try rawLeaf(&store, "z", leaf("z")), .leaves = 1 },
    });
    var bad_tree = store.tree(bad_parent);
    bad_tree.cache = &fence_cache;
    try std.testing.expectError(error.Corrupt, bad_tree.get("x"));
}

test "node cache: OOM fallback, corrupt node refused, failed seal never caches staged nodes" {
    var store: Memory = .{};
    defer store.deinit();
    const keys = try keysFor(200, "m/{d:0>4}");
    defer freeKeys(keys);
    const root = try build(&store, keys);

    // OOM in cache allocator falls back cleanly to uncached read (DATASAFE P2).
    var failing = std.testing.FailingAllocator.init(a, .{ .fail_index = 0 });
    var oom_cache = s.NodeCache.init(failing.allocator(), 1024 * 1024);
    defer oom_cache.deinit();
    var oom_tree = store.tree(root);
    oom_tree.cache = &oom_cache;
    for (keys[0..20]) |k| try eq(leaf(k), (try oom_tree.get(k)).?);
    try eq(@as(usize, 0), oom_cache.residentBytes());

    // Corrupt stored node is refused on first read and never cached.
    var corrupt_cache = s.NodeCache.init(a, 1024 * 1024);
    defer corrupt_cache.deinit();
    const raw = store.nodes.get(root).?;
    const saved = try a.dupe(u8, raw);
    defer a.free(saved);
    raw[raw.len - 1] ^= 0xff;
    var bad_tree = store.tree(root);
    bad_tree.cache = &corrupt_cache;
    try std.testing.expectError(error.Corrupt, bad_tree.get(keys[0]));
    try eq(@as(usize, 0), corrupt_cache.entryCount());
    try eq(@as(usize, 0), corrupt_cache.residentBytes());
    @memcpy(raw, saved);

    // Failed seal must never insert un-persisted staged nodes into the cache.
    var seal_cache = s.NodeCache.init(a, 1024 * 1024);
    defer seal_cache.deinit();
    var seal_tree = store.tree(root);
    seal_tree.cache = &seal_cache;
    var f = try seal_tree.fork();
    defer f.deinit();
    try f.set("new/key", leaf("new/key"));
    const before_count = seal_cache.entryCount();
    store.reset();
    store.fail_put_at = 1;
    try std.testing.expectError(error.NoSpaceLeft, f.seal());
    store.fail_put_at = null;
    // Only durable base nodes read during seal may be in cache, never a staged node not in store.
    try expect(seal_cache.entryCount() >= before_count);
    var it = seal_cache.map.keyIterator();
    while (it.next()) |h| try expect(store.nodes.contains(h.*));
}
