//! Tests for src/kv/read.zig. The write path is not used here: `Store` below builds namespaces with the
//! kernel's map API (fork/set/seal on a real Arena) plus the codec; it is test code, not a stand-in for write.zig.
const std = @import("std");
const codec = @import("codec.zig");
const read = @import("read.zig");
const write = @import("write.zig");
const testing = std.testing;

const Arena = read.garena.Arena;
const Tree = read.gmap.ArenaTree;
const View = read.View(Arena);

const Store = struct {
    tmp: testing.TmpDir,
    arena: Arena,
    empty: read.Hash,
    /// roots[v-1] = root of commit v.
    roots: std.ArrayList(read.Hash) = .empty,

    fn init(self: *Store) !void {
        self.tmp = testing.tmpDir(.{});
        self.arena = try Arena.open(testing.allocator, testing.io, self.tmp.dir, "arena", .{ .sync = false });
        self.empty = try self.arena.put(&.{ 0, 0, 0, 0, 0 });
        self.roots = .empty;
    }
    fn deinit(self: *Store) void {
        self.roots.deinit(testing.allocator);
        self.arena.close();
        self.tmp.cleanup();
    }
    fn head(self: *Store) ?read.Hash {
        return if (self.roots.items.len == 0) null else self.roots.items[self.roots.items.len - 1];
    }
    fn version(self: *Store) u64 {
        return self.roots.items.len;
    }
    fn blobFor(self: *Store, v: u64, payload: []const u8) !read.Hash {
        const buf = try testing.allocator.alloc(u8, codec.envelope_header_len + payload.len);
        defer testing.allocator.free(buf);
        return self.arena.put(try codec.encodeEnvelope(buf, v, payload));
    }
    /// One commit: sets (key, payload) pairs; a null payload deletes.
    fn commit(self: *Store, ops: []const struct { []const u8, ?[]const u8 }) !void {
        const v = self.version() + 1;
        const tree = Tree{ .allocator = testing.allocator, .source = &self.arena, .root = self.head() orelse self.empty };
        var fork = try tree.fork();
        defer fork.deinit();
        for (ops) |op| {
            var pb: [codec.pathLen(codec.max_key_bytes)]u8 = undefined;
            const path = try codec.encodePath(&pb, op[0]);
            if (op[1]) |payload| {
                try fork.set(path, try codec.buildLeaf(try self.blobFor(v, payload), payload.len));
            } else try fork.set(path, null);
        }
        try self.roots.append(testing.allocator, try fork.seal());
    }
    fn view(self: *Store) View {
        return View.open(testing.allocator, &self.arena, self.head(), self.version());
    }
    pub fn rootAt(self: *Store, v: u64) !?read.Hash {
        return if (v >= 1 and v <= self.roots.items.len) self.roots.items[v - 1] else null;
    }
};

fn keysOf(page: read.Page, out: *[64][]const u8) []const []const u8 {
    for (page.rows, 0..) |r, i| out[i] = r.key;
    return out[0..page.rows.len];
}

fn expectKeys(page: read.Page, want: []const []const u8) !void {
    try testing.expectEqual(want.len, page.rows.len);
    for (want, page.rows) |w, r| try testing.expectEqualSlices(u8, w, r.key);
}

test "kv read: get of a present and an absent key" {
    var s: Store = undefined;
    try s.init();
    defer s.deinit();
    // Empty namespace: head unset.
    try testing.expect(try s.view().get("a") == null);
    try s.commit(&.{ .{ "alpha", "one" }, .{ "beta", "" }, .{ &.{ 0x00, 0xff }, "bin" } });
    const v = try s.view().get("alpha");
    defer v.?.deinit(testing.allocator);
    try testing.expectEqualStrings("one", v.?.payload);
    try testing.expectEqual(@as(u64, 1), v.?.key_version);
    const e = try s.view().get("beta");
    defer e.?.deinit(testing.allocator);
    try testing.expectEqual(@as(usize, 0), e.?.payload.len);
    const b = try s.view().get(&.{ 0x00, 0xff });
    defer b.?.deinit(testing.allocator);
    try testing.expectEqualStrings("bin", b.?.payload);
    try testing.expect(try s.view().get("alph") == null);
    try testing.expect(try s.view().get("alphas") == null);
    try testing.expectError(error.InvalidKey, s.view().get(""));
}

test "kv read: scan is ascending by unsigned key bytes, with prefix, bounds and paging" {
    var s: Store = undefined;
    try s.init();
    defer s.deinit();
    // Shared prefixes: "a" is a prefix of "a\x00" and "ab"; 0xff sorts after ASCII.
    try s.commit(&.{ .{ "b", "1" }, .{ "a", "1" }, .{ "ab", "1" }, .{ "a\x00", "1" }, .{ "abc", "1" }, .{ "ac", "1" }, .{ &.{0xff}, "1" }, .{ "a\x00z", "1" } });
    const a = testing.allocator;
    const all = [_][]const u8{ "a", "a\x00", "a\x00z", "ab", "abc", "ac", "b", &.{0xff} };
    {
        const p = try s.view().scan(.{});
        defer p.deinit(a);
        try expectKeys(p, &all);
        try testing.expect(!p.more);
        try testing.expectEqual(@as(u64, 1), p.rows[0].key_version);
        try testing.expectEqual(@as(u64, 1), p.rows[0].value_len);
    }
    { // prefix "ab" includes "ab" itself, "abc"; prefix "a" includes the file "a" whose name is also a directory.
        const p = try s.view().scan(.{ .prefix = "ab" });
        defer p.deinit(a);
        try expectKeys(p, &.{ "ab", "abc" });
        const q = try s.view().scan(.{ .prefix = "a" });
        defer q.deinit(a);
        try expectKeys(q, all[0..6]);
        const n = try s.view().scan(.{ .prefix = "abd" });
        defer n.deinit(a);
        try expectKeys(n, &.{});
    }
    { // after is exclusive, end is exclusive; range ends inside a shared prefix.
        const p = try s.view().scan(.{ .after = "a", .end = "ab" });
        defer p.deinit(a);
        try expectKeys(p, &.{ "a\x00", "a\x00z" });
        const q = try s.view().scan(.{ .after = "ab", .end = "ac" });
        defer q.deinit(a);
        try expectKeys(q, &.{"abc"});
        const r = try s.view().scan(.{ .after = "a\x00", .end = "abc" });
        defer r.deinit(a);
        try expectKeys(r, &.{ "a\x00z", "ab" });
    }
    { // empty ranges
        const p = try s.view().scan(.{ .after = "b", .end = "b" });
        defer p.deinit(a);
        try expectKeys(p, &.{});
        const q = try s.view().scan(.{ .after = "c", .end = "a" });
        defer q.deinit(a);
        try expectKeys(q, &.{});
        const r = try s.view().scan(.{ .after = "ac", .end = "b" });
        defer r.deinit(a);
        try expectKeys(r, &.{});
        const t = try s.view().scan(.{ .after = &.{0xff} });
        defer t.deinit(a);
        try expectKeys(t, &.{});
    }
    { // paging: concatenated pages equal the full scan
        var got: [8][]u8 = undefined;
        var n: usize = 0;
        var after: ?[]const u8 = null;
        while (true) {
            const p = try s.view().scan(.{ .after = after, .limit = 3 });
            defer p.deinit(a);
            for (p.rows) |r| {
                got[n] = try a.dupe(u8, r.key);
                n += 1;
            }
            if (!p.more) break;
            try testing.expectEqual(@as(usize, 3), p.rows.len);
            after = got[n - 1];
        }
        defer for (got[0..n]) |g| a.free(g);
        try testing.expectEqual(all.len, n);
        for (all, got[0..n]) |w, g| try testing.expectEqualSlices(u8, w, g);
    }
    try testing.expectError(error.InvalidLimit, s.view().scan(.{ .limit = 0 }));
    try testing.expectError(error.InvalidLimit, s.view().scan(.{ .limit = 1025 }));
    // Empty namespace scans empty.
    var s2: Store = undefined;
    try s2.init();
    defer s2.deinit();
    const e = try s2.view().scan(.{});
    defer e.deinit(a);
    try testing.expectEqual(@as(usize, 0), e.rows.len);
}

test "kv read: scan order equals unsigned byte order over a wide key set" {
    var s: Store = undefined;
    try s.init();
    defer s.deinit();
    var ops: std.ArrayList(struct { []const u8, ?[]const u8 }) = .empty;
    defer ops.deinit(testing.allocator);
    var keys: std.ArrayList([]u8) = .empty;
    defer {
        for (keys.items) |k| testing.allocator.free(k);
        keys.deinit(testing.allocator);
    }
    var prng = std.Random.DefaultPrng.init(0x4b56);
    const rnd = prng.random();
    for (0..300) |_| {
        const n = rnd.intRangeAtMost(usize, 1, 4);
        const k = try testing.allocator.alloc(u8, n);
        for (k) |*b| b.* = rnd.intRangeAtMost(u8, 0, 3) * 0x55; // few distinct bytes: many shared prefixes
        try keys.append(testing.allocator, k);
        try ops.append(testing.allocator, .{ k, "x" });
    }
    try s.commit(ops.items);
    std.mem.sort([]u8, keys.items, {}, struct {
        fn lt(_: void, x: []u8, y: []u8) bool {
            return std.mem.lessThan(u8, x, y);
        }
    }.lt);
    var uniq: std.ArrayList([]u8) = .empty;
    defer uniq.deinit(testing.allocator);
    for (keys.items) |k| if (uniq.items.len == 0 or !std.mem.eql(u8, uniq.items[uniq.items.len - 1], k)) try uniq.append(testing.allocator, k);
    const p = try s.view().scan(.{});
    defer p.deinit(testing.allocator);
    try testing.expectEqual(uniq.items.len, p.rows.len);
    for (uniq.items, p.rows) |w, r| try testing.expectEqualSlices(u8, w, r.key);
}

test "kv read: snapshot still shows the old value after the head moved" {
    var s: Store = undefined;
    try s.init();
    defer s.deinit();
    try s.commit(&.{ .{ "k", "old" }, .{ "gone", "x" } });
    const snap = s.view().snapshot();
    try s.commit(&.{ .{ "k", "new" }, .{ "gone", null }, .{ "fresh", "y" } });
    try testing.expectEqual(@as(u64, 2), s.version());
    const old = try snap.get("k");
    defer old.?.deinit(testing.allocator);
    try testing.expectEqualStrings("old", old.?.payload);
    try testing.expectEqual(@as(u64, 1), old.?.key_version);
    const gone = try snap.get("gone");
    defer gone.?.deinit(testing.allocator);
    try testing.expectEqualStrings("x", gone.?.payload);
    try testing.expect(try snap.get("fresh") == null);
    const p = try snap.scan(.{});
    defer p.deinit(testing.allocator);
    try expectKeys(p, &.{ "gone", "k" });
    // The current view sees the new state.
    const cur = try s.view().get("k");
    defer cur.?.deinit(testing.allocator);
    try testing.expectEqualStrings("new", cur.?.payload);
    try testing.expectEqual(@as(u64, 2), cur.?.key_version);
    try testing.expect(try s.view().get("gone") == null);
}

test "kv read: get at an older version, version 0 and a retired version" {
    var s: Store = undefined;
    try s.init();
    defer s.deinit();
    try s.commit(&.{.{ "k", "v1" }});
    try s.commit(&.{.{ "k", "v2" }});
    try s.commit(&.{.{ "k", null }});
    const a = testing.allocator;
    const v1 = try View.openAt(a, &s.arena, &s, 1);
    const g1 = try v1.get("k");
    defer g1.?.deinit(a);
    try testing.expectEqualStrings("v1", g1.?.payload);
    const g2 = try (try View.openAt(a, &s.arena, &s, 2)).get("k");
    defer g2.?.deinit(a);
    try testing.expectEqualStrings("v2", g2.?.payload);
    try testing.expectEqual(@as(u64, 2), g2.?.key_version);
    try testing.expect(try (try View.openAt(a, &s.arena, &s, 3)).get("k") == null);
    try testing.expect(try (try View.openAt(a, &s.arena, &s, 0)).get("k") == null);
    try testing.expectError(error.Retired, View.openAt(a, &s.arena, &s, 9));
}

test "kv read: version to root through a kvcommit receipt body" {
    const hex = "1e20" ++ "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff";
    const body = "{\"base\":\"" ++ hex ++ "\",\"root\":\"" ++ hex ++ "\",\"ops\":[{\"k\":\"61\",\"h\":null}]}";
    const h = try read.rootFromReceiptBody(testing.allocator, body);
    try testing.expectEqual(@as(u8, 0x1e), h[0]);
    try testing.expectEqual(@as(u8, 0xff), h[33]);
    try testing.expectError(error.Corrupt, read.rootFromReceiptBody(testing.allocator, "{\"root\":\"zz\"}"));
    try testing.expectError(error.Corrupt, read.rootFromReceiptBody(testing.allocator, "not json"));
    var kb: [64]u8 = undefined;
    try testing.expectEqualStrings("kv/users/head", try read.headKey(&kb, "users"));
}

fn blobPath(h: read.Hash) [71]u8 {
    const hex = std.fmt.bytesToHex(h, .lower);
    return hex[4..6].* ++ "/".* ++ hex;
}

test "kv read: a corrupted value blob is an error, never a wrong value" {
    var s: Store = undefined;
    try s.init();
    defer s.deinit();
    try s.commit(&.{ .{ "k", "genuine" }, .{ "other", "fine" } });
    const leaf = (try (Tree{ .allocator = testing.allocator, .source = &s.arena, .root = s.head().? }).get("6b")).?;
    const d = try codec.decodeLeaf(leaf);
    const path = blobPath(d.hash);
    var forged: [codec.envelope_header_len + 7]u8 = undefined;
    _ = try codec.encodeEnvelope(&forged, 1, "forgery");
    try s.arena.dir.writeFile(testing.io, .{ .sub_path = &path, .data = &forged });
    try testing.expectError(error.Corrupt, s.view().get("k"));
    try testing.expectError(error.Corrupt, s.view().scan(.{}));
    const ok = try s.view().get("other");
    defer ok.?.deinit(testing.allocator);
    try testing.expectEqualStrings("fine", ok.?.payload);
}

test "kv read: a corrupted leaf or envelope is an error, never a wrong value" {
    var s: Store = undefined;
    try s.init();
    defer s.deinit();
    const a = testing.allocator;
    // (1) A leaf the kernel accepts but the KV layout refuses (executable mode).
    // (2) A well-formed blob whose payload length disagrees with the leaf size.
    // (3) A blob with an unknown envelope format.
    const good = try s.blobFor(1, "abc");
    var bad_len = try codec.buildLeaf(good, 3);
    std.mem.writeInt(u64, bad_len[40..48], 4, .little);
    var bad_mode = try codec.buildLeaf(good, 3);
    std.mem.writeInt(u32, bad_mode[35..39], 0o100755, .little);
    const raw = try s.arena.put("\x07\x01\x00\x00\x00\x00\x00\x00\x00abc");
    const bad_fmt = try codec.buildLeaf(raw, 3);
    const tree = Tree{ .allocator = a, .source = &s.arena, .root = s.empty };
    var fork = try tree.fork();
    defer fork.deinit();
    try fork.set("61", try codec.buildLeaf(good, 3));
    try fork.set("62", bad_len);
    try fork.set("63", bad_mode);
    try fork.set("64", bad_fmt);
    try s.roots.append(a, try fork.seal());
    const g = try s.view().get("a");
    g.?.deinit(a);
    try testing.expectError(error.Corrupt, s.view().get("b"));
    try testing.expectError(error.Corrupt, s.view().get("c"));
    try testing.expectError(error.Corrupt, s.view().get("d"));
    try testing.expectError(error.Corrupt, s.view().scan(.{}));
    // Rows before the damaged key are not returned as a partial success.
    try testing.expectError(error.Corrupt, s.view().scan(.{ .after = "a" }));
    // A scan that does not reach the damaged keys is fine.
    const p = try s.view().scan(.{ .end = "b" });
    defer p.deinit(a);
    try expectKeys(p, &.{"a"});
}

test "kv read: a corrupted map node is an error" {
    var s: Store = undefined;
    try s.init();
    defer s.deinit();
    try s.commit(&.{.{ "k", "v" }});
    const path = blobPath(s.head().?);
    try s.arena.dir.writeFile(testing.io, .{ .sub_path = &path, .data = "garbage" });
    try testing.expectError(error.Corrupt, s.view().get("k"));
    try testing.expectError(error.Corrupt, s.view().scan(.{}));
}

fn expectSameView(a: std.mem.Allocator, v0: write.View, v1: write.View, keys: []const []const u8) !void {
    try testing.expectEqual(v0.version, v1.version);
    for (keys) |k| {
        const g0 = try v0.get(k);
        defer if (g0) |x| x.deinit(a);
        const g1 = try v1.get(k);
        defer if (g1) |x| x.deinit(a);
        if (g0 == null or g1 == null) {
            try testing.expectEqual(g0 == null, g1 == null);
        } else {
            try testing.expectEqual(g0.?.key_version, g1.?.key_version);
            try testing.expectEqualSlices(u8, g0.?.payload, g1.?.payload);
        }
    }
    const scans = [_]read.ScanOptions{
        .{ .limit = 1024 },
        .{ .limit = 7 },
        .{ .prefix = "k0", .limit = 16 },
        .{ .after = "k005", .end = "k025", .limit = 9 },
    };
    for (scans) |opt| {
        const p0 = try v0.scan(opt);
        defer p0.deinit(a);
        const p1 = try v1.scan(opt);
        defer p1.deinit(a);
        try testing.expectEqual(p0.more, p1.more);
        try testing.expectEqual(p0.rows.len, p1.rows.len);
        for (p0.rows, p1.rows) |r0, r1| {
            try testing.expectEqualSlices(u8, r0.key, r1.key);
            try testing.expectEqualSlices(u8, &r0.value_hash, &r1.value_hash);
            try testing.expectEqual(r0.value_len, r1.value_len);
            try testing.expectEqual(r0.key_version, r1.key_version);
        }
    }
}

test "kv cache: differential equality (size 0 vs normal vs tiny eviction bound) over seeded sequences" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const a = testing.allocator;
    const at: [20]u8 = "2026-12-07T00:00:00Z".*;
    const tiny_bound: usize = 2048;
    const norm_bound: usize = 4 * 1024 * 1024;
    var s_off = try write.Store.open(a, testing.io, tmp.dir, "off", .{ .sync = false, .at = at, .node_cache_bytes = 0 });
    defer s_off.close();
    var s_norm = try write.Store.open(a, testing.io, tmp.dir, "norm", .{ .sync = false, .at = at, .node_cache_bytes = norm_bound });
    defer s_norm.close();
    var s_tiny = try write.Store.open(a, testing.io, tmp.dir, "tiny", .{ .sync = false, .at = at, .node_cache_bytes = tiny_bound });
    defer s_tiny.close();

    var key_storage: [40][4]u8 = undefined;
    var keys: [40][]const u8 = undefined;
    for (0..40) |i| {
        keys[i] = std.fmt.bufPrint(&key_storage[i], "k{d:0>3}", .{i}) catch unreachable;
    }

    var prng = std.Random.DefaultPrng.init(0x524b02);
    const rnd = prng.random();
    var val_buf: [64]u8 = undefined;
    var snap_off: ?write.View = null;
    var snap_norm: ?write.View = null;
    var snap_tiny: ?write.View = null;

    for (0..60) |step| {
        const op_kind = rnd.intRangeAtMost(u8, 0, 3);
        if (op_kind == 0) {
            const k = keys[rnd.intRangeLessThan(usize, 0, keys.len)];
            const vlen = rnd.intRangeAtMost(usize, 0, val_buf.len);
            rnd.bytes(val_buf[0..vlen]);
            const v0 = try s_off.put("ns", k, val_buf[0..vlen]);
            const v1 = try s_norm.put("ns", k, val_buf[0..vlen]);
            const v2 = try s_tiny.put("ns", k, val_buf[0..vlen]);
            try testing.expectEqual(v0, v1);
            try testing.expectEqual(v0, v2);
        } else if (op_kind == 1) {
            const k = keys[rnd.intRangeLessThan(usize, 0, keys.len)];
            const v0 = try s_off.delete("ns", k);
            const v1 = try s_norm.delete("ns", k);
            const v2 = try s_tiny.delete("ns", k);
            try testing.expectEqual(v0, v1);
            try testing.expectEqual(v0, v2);
        } else {
            // Batch of 4 distinct keys.
            var ops: [4]write.Op = undefined;
            var bufs: [4][24]u8 = undefined;
            const base_idx = rnd.intRangeLessThan(usize, 0, keys.len - 4);
            for (0..4) |j| {
                if (rnd.boolean()) {
                    const n = rnd.intRangeAtMost(usize, 1, 24);
                    rnd.bytes(bufs[j][0..n]);
                    ops[j] = .{ .key = keys[base_idx + j], .value = bufs[j][0..n] };
                } else {
                    ops[j] = .{ .key = keys[base_idx + j], .value = null };
                }
            }
            const r0 = try s_off.batch("ns", &ops);
            const r1 = try s_norm.batch("ns", &ops);
            const r2 = try s_tiny.batch("ns", &ops);
            try testing.expectEqualDeep(r0, r1);
            try testing.expectEqualDeep(r0, r2);
        }

        if (step == 20) {
            snap_off = (try s_off.view("ns")).snapshot();
            snap_norm = (try s_norm.view("ns")).snapshot();
            snap_tiny = (try s_tiny.view("ns")).snapshot();
        }
        if (step % 10 == 9) {
            try expectSameView(a, try s_off.view("ns"), try s_norm.view("ns"), &keys);
            try expectSameView(a, try s_off.view("ns"), try s_tiny.view("ns"), &keys);
        }
        try testing.expectEqual(@as(usize, 0), s_off.node_cache.residentBytes());
        try testing.expect(s_norm.node_cache.residentBytes() <= norm_bound);
        try testing.expect(s_tiny.node_cache.residentBytes() <= tiny_bound);
    }

    try expectSameView(a, snap_off.?, snap_norm.?, &keys);
    try expectSameView(a, snap_off.?, snap_tiny.?, &keys);
    try testing.expect(s_tiny.node_cache.evictions > 0);
}

test "kv cache: corrupt stored node is refused on first read with cache enabled" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const a = testing.allocator;
    const at: [20]u8 = "2026-12-07T00:00:00Z".*;
    var root: read.Hash = undefined;
    {
        var s = try write.Store.open(a, testing.io, tmp.dir, "corrupt", .{ .sync = false, .at = at });
        defer s.close();
        _ = try s.put("ns", "alpha", "hello");
        root = (try s.view("ns")).root.?;
        const path = blobPath(root);
        try s.arena.dir.writeFile(testing.io, .{ .sub_path = &path, .data = "corrupted-node" });
    }
    var reopened = try write.Store.open(a, testing.io, tmp.dir, "corrupt", .{ .sync = false, .at = at, .node_cache_bytes = 64 * 1024 * 1024 });
    defer reopened.close();
    try testing.expectError(error.Corrupt, (try reopened.view("ns")).get("alpha"));
    try testing.expectError(error.Corrupt, (try reopened.view("ns")).scan(.{}));
    try testing.expectEqual(@as(usize, 0), reopened.node_cache.entryCount());
    try testing.expectEqual(@as(usize, 0), reopened.node_cache.residentBytes());
}
