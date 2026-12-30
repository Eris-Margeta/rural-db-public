//! Property and hostile suite for src/storage/paged_cache.zig (sealed page
//! copies, bounded FIFO cache, read budgets and root invalidation).
//! Root test file at src/ so relative imports stay inside the module path
//! (precedent: src/vector_binding_root_test.zig); does NOT import "rural".
//!
//! Run: zsh scripts/zig.sh test src/u1113d_paged_cache_test.zig
const std = @import("std");
const testing = std.testing;
const io = testing.io;
const pc = @import("storage/paged_cache.zig");

const page_size = pc.page_size;
const Page = [page_size]u8;

fn makePage(seed: u64) Page {
    var p: Page = undefined;
    var prng = std.Random.DefaultPrng.init(seed);
    prng.random().bytes(p[0..pc.payload_size]);
    pc.seal(&p);
    return p;
}

fn keyFor(root: u8, page: u64) pc.Key {
    return .{ .store = @splat(root), .incarnation = @splat(0xa0 ^ root), .generation = root, .digest = @splat(root +% 1), .page = page };
}

/// Writes `count` sealed pages (page i from seed base+i) into a fresh file.
fn writePages(dir: std.Io.Dir, name: []const u8, base: u64, count: usize) !std.Io.File {
    const file = try dir.createFile(io, name, .{ .read = true });
    for (0..count) |i| {
        const p = makePage(base + i);
        try file.writePositionalAll(io, &p, i * page_size);
    }
    return file;
}

test "seal/verify: sealed pages verify and every bit flip is CorruptPage" {
    var p = makePage(1);
    try pc.verify(&p);
    for (0..page_size * 8) |bit| {
        p[bit / 8] ^= @as(u8, 1) << @intCast(bit % 8);
        try testing.expectError(error.CorruptPage, pc.verify(&p));
        p[bit / 8] ^= @as(u8, 1) << @intCast(bit % 8);
    }
    try pc.verify(&p);
    var zero: Page = @splat(0);
    try testing.expectError(error.CorruptPage, pc.verify(&zero));
    pc.seal(&zero);
    try pc.verify(&zero);
}

test "init: page limits and allocation accounting" {
    try testing.expectError(error.InvalidLimits, pc.Cache.init(testing.allocator, 0));
    for ([_]usize{ 9, 64, std.math.maxInt(usize) }) |n|
        try testing.expectError(error.InvalidLimits, pc.Cache.init(testing.allocator, n));
    for (1..9) |n| {
        var c = try pc.Cache.init(testing.allocator, n);
        defer c.deinit();
        try testing.expectEqual(n, c.slots.len);
        try testing.expect(c.counters.allocated_bytes >= n * page_size);
        for (c.slots) |s| try testing.expect(!s.valid);
    }
    var failing = testing.FailingAllocator.init(testing.allocator, .{ .fail_index = 0 });
    try testing.expectError(error.OutOfMemory, pc.Cache.init(failing.allocator(), 4));
}

test "copyInto: misses read exact bytes, hits charge nothing and return copies" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const file = try writePages(tmp.dir, "p", 100, 4);
    defer file.close(io);
    var c = try pc.Cache.init(testing.allocator, 4);
    defer c.deinit();
    var remaining: u64 = 4 * page_size;
    var out: Page = undefined;
    for (0..4) |i| {
        try c.copyInto(io, file, keyFor(1, i), &out, &remaining);
        try testing.expectEqualSlices(u8, &makePage(100 + i), &out);
    }
    try testing.expectEqual(@as(u64, 0), remaining);
    try testing.expectEqual(@as(u64, 4), c.counters.reads);
    try testing.expectEqual(@as(u64, 4 * page_size), c.counters.read_bytes);
    // Budget is empty, hits still succeed and are copies.
    for (0..4) |i| {
        out = @splat(0xee);
        try c.copyInto(io, file, keyFor(1, i), &out, &remaining);
        try testing.expectEqualSlices(u8, &makePage(100 + i), &out);
        out[0] ^= 0xff; // must not reach the cached slot
    }
    try c.copyInto(io, file, keyFor(1, 0), &out, &remaining);
    try testing.expectEqualSlices(u8, &makePage(100), &out);
    try testing.expectEqual(@as(u64, 5), c.counters.hits);
    try testing.expectEqual(@as(u64, 4), c.counters.attempted_reads);
    // A miss with an empty budget is refused before any dispatch.
    try testing.expectError(error.ReadBudget, c.copyInto(io, file, keyFor(2, 0), &out, &remaining));
    var short: u64 = page_size - 1;
    try testing.expectError(error.ReadBudget, c.copyInto(io, file, keyFor(2, 0), &out, &short));
    try testing.expectEqual(@as(u64, page_size - 1), short);
    try testing.expectEqual(@as(u64, 4), c.counters.attempted_reads);
    try testing.expectEqual(@as(usize, 4 * page_size), c.counters.peak_payload_bytes);
}

test "copyInto: every key field separates entries" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const file = try writePages(tmp.dir, "p", 7, 2);
    defer file.close(io);
    var c = try pc.Cache.init(testing.allocator, 8);
    defer c.deinit();
    var remaining: u64 = std.math.maxInt(u64);
    var out: Page = undefined;
    const base = keyFor(3, 1);
    try c.copyInto(io, file, base, &out, &remaining);
    var variants: [6]pc.Key = @splat(base);
    variants[0].store[15] ^= 1;
    variants[1].incarnation[0] ^= 1;
    variants[2].generation +%= 1;
    variants[3].digest[31] ^= 1;
    variants[4].physical_nonce = 1;
    variants[5].page = 0;
    for (variants, 0..) |k, i| {
        try c.copyInto(io, file, k, &out, &remaining);
        try testing.expectEqual(@as(u64, 0), c.counters.hits);
        try testing.expectEqual(@as(u64, i + 2), c.counters.reads);
    }
    try c.copyInto(io, file, base, &out, &remaining);
    try testing.expectEqual(@as(u64, 1), c.counters.hits);
}

test "copyInto: hostile page offsets are refused before any charge" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const file = try writePages(tmp.dir, "p", 0, 1);
    defer file.close(io);
    var budget: pc.ProviderBudget = .{ .max_reads = std.math.maxInt(u64), .max_writes = 0 };
    var c = try pc.Cache.init(testing.allocator, 1);
    defer c.deinit();
    c.provider = &budget;
    var remaining: u64 = std.math.maxInt(u64);
    var out: Page = undefined;
    const max_page: u64 = @divFloor(std.math.maxInt(i64) - page_size, page_size);
    for ([_]u64{ std.math.maxInt(u64), std.math.maxInt(u64) / page_size, max_page + 1, @as(u64, 1) << 52 }) |page| {
        try testing.expectError(error.InvalidOffset, c.copyInto(io, file, keyFor(1, page), &out, &remaining));
    }
    try testing.expectEqual(@as(u64, std.math.maxInt(u64)), remaining);
    try testing.expectEqual(@as(u64, 0), c.counters.attempted_reads);
    try testing.expectEqual(@as(u64, 0), budget.read_calls);
    // The largest admitted page offset dispatches and reports a short read.
    try testing.expectError(error.TruncatedPage, c.copyInto(io, file, keyFor(1, max_page), &out, &remaining));
    try testing.expectEqual(@as(u64, 1), budget.read_calls);
}

test "copyInto: truncated and corrupt pages are charged but never cached" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const file = try writePages(tmp.dir, "p", 50, 3);
    defer file.close(io);
    // Corrupt page 1 and leave page 2 half written.
    try file.writePositionalAll(io, "X", page_size + 17);
    try file.setLength(io, 2 * page_size + page_size / 2);
    var budget: pc.ProviderBudget = .{ .max_reads = 64 * page_size, .max_writes = 0 };
    var c = try pc.Cache.init(testing.allocator, 4);
    defer c.deinit();
    c.provider = &budget;
    var remaining: u64 = 64 * page_size;
    var out: Page = @splat(0x5a);
    for (0..3) |round| {
        try testing.expectError(error.CorruptPage, c.copyInto(io, file, keyFor(1, 1), &out, &remaining));
        try testing.expectError(error.TruncatedPage, c.copyInto(io, file, keyFor(1, 2), &out, &remaining));
        try testing.expectError(error.TruncatedPage, c.copyInto(io, file, keyFor(1, 99), &out, &remaining));
        try testing.expectEqual(@as(u64, 3 * (round + 1)), c.counters.attempted_reads);
        try testing.expectEqual(@as(u64, round + 1), c.counters.reads);
    }
    try testing.expectEqual(@as(u64, 0), c.counters.hits);
    for (c.slots) |s| try testing.expect(!s.valid);
    try testing.expectEqual(@as(u64, 9), budget.read_calls);
    try testing.expectEqual(@as(u64, 9 * page_size), budget.read_bytes);
    try testing.expectEqual(@as(u64, 64 * page_size - 9 * page_size), remaining);
    // A failed copy leaves the caller's output untouched.
    for (out) |b| try testing.expectEqual(@as(u8, 0x5a), b);
    try c.copyInto(io, file, keyFor(1, 0), &out, &remaining);
    try testing.expectEqualSlices(u8, &makePage(50), &out);
}

test "provider budget: exact limits, refusals change nothing, overflow refused" {
    var b: pc.ProviderBudget = .{ .max_reads = 10, .max_writes = 3 };
    try b.read(io, 4);
    try b.read(io, 6);
    try b.read(io, 0);
    try testing.expectError(error.ReadBudget, b.read(io, 1));
    try testing.expectEqual(@as(u64, 10), b.read_bytes);
    try testing.expectEqual(@as(u64, 3), b.read_calls);
    try b.write(io, 3);
    try testing.expectError(error.WriteBudget, b.write(io, 1));
    try testing.expectEqual(@as(u64, 1), b.write_calls);
    var big: pc.ProviderBudget = .{ .max_reads = std.math.maxInt(u64), .max_writes = std.math.maxInt(u64) };
    try big.read(io, std.math.maxInt(u64));
    try testing.expectError(error.Overflow, big.read(io, 1));
    try big.write(io, std.math.maxInt(u64) - 1);
    try big.write(io, 1);
    try testing.expectError(error.Overflow, big.write(io, 1));
    try testing.expectEqual(@as(u64, 1), big.read_calls);
    try testing.expectEqual(@as(u64, 2), big.write_calls);
}

test "provider budget exhaustion refuses the miss without touching the caller budget" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const file = try writePages(tmp.dir, "p", 0, 3);
    defer file.close(io);
    var budget: pc.ProviderBudget = .{ .max_reads = 2 * page_size, .max_writes = 0 };
    var c = try pc.Cache.init(testing.allocator, 2);
    defer c.deinit();
    c.provider = &budget;
    var remaining: u64 = 10 * page_size;
    var out: Page = undefined;
    try c.copyInto(io, file, keyFor(1, 0), &out, &remaining);
    try c.copyInto(io, file, keyFor(1, 1), &out, &remaining);
    try testing.expectError(error.ReadBudget, c.copyInto(io, file, keyFor(1, 2), &out, &remaining));
    try testing.expectEqual(@as(u64, 8 * page_size), remaining);
    try testing.expectEqual(@as(u64, 2), c.counters.attempted_reads);
    // Hits never charge the provider.
    try c.copyInto(io, file, keyFor(1, 0), &out, &remaining);
    try c.copyInto(io, file, keyFor(1, 1), &out, &remaining);
    try testing.expectEqual(@as(u64, 2), budget.read_calls);
}

const Model = struct {
    keys: [8]?pc.Key = @splat(null),
    next: usize = 0,
    len: usize,

    fn find(self: *const Model, k: pc.Key) bool {
        for (self.keys[0..self.len]) |s| if (s) |sk| if (std.meta.eql(sk, k)) return true;
        return false;
    }
    fn insert(self: *Model, k: pc.Key) void {
        self.keys[self.next] = k;
        self.next = (self.next + 1) % self.len;
    }
    fn invalidate(self: *Model, root: pc.Key) void {
        for (self.keys[0..self.len]) |*s| if (s.*) |sk| {
            if (std.mem.eql(u8, &sk.store, &root.store) and std.mem.eql(u8, &sk.incarnation, &root.incarnation) and
                sk.generation == root.generation and std.mem.eql(u8, &sk.digest, &root.digest)) s.* = null;
        };
    }
};

test "property: random reads and root invalidations match a FIFO ring model" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const pages = 12;
    const file = try writePages(tmp.dir, "p", 900, pages);
    defer file.close(io);
    for (0..48) |seed| {
        var prng = std.Random.DefaultPrng.init(seed);
        const r = prng.random();
        const cap = 1 + r.uintLessThan(usize, 8);
        var c = try pc.Cache.init(testing.allocator, cap);
        defer c.deinit();
        var m: Model = .{ .len = cap };
        var remaining: u64 = std.math.maxInt(u64);
        var hits: u64 = 0;
        var reads: u64 = 0;
        for (0..400) |_| {
            const root: u8 = r.uintLessThan(u8, 3);
            if (r.uintLessThan(u8, 10) == 0) {
                // Page and nonce are ignored by invalidation.
                var k = keyFor(root, r.int(u64));
                k.physical_nonce = r.int(u64);
                try c.invalidateRoot(io, k);
                m.invalidate(k);
                continue;
            }
            const page = r.uintLessThan(u64, pages);
            const k = keyFor(root, page);
            var out: Page = undefined;
            try c.copyInto(io, file, k, &out, &remaining);
            try testing.expectEqualSlices(u8, &makePage(900 + page), &out);
            if (m.find(k)) hits += 1 else {
                reads += 1;
                m.insert(k);
            }
            try testing.expectEqual(hits, c.counters.hits);
            try testing.expectEqual(reads, c.counters.reads);
        }
        for (c.slots, 0..) |s, i| {
            try testing.expectEqual(m.keys[i] != null, s.valid);
            if (s.valid) try testing.expect(std.meta.eql(s.key, m.keys[i].?));
        }
    }
}

test "concurrent readers share one cache and stay consistent" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const pages = 6;
    const file = try writePages(tmp.dir, "p", 300, pages);
    defer file.close(io);
    var c = try pc.Cache.init(testing.allocator, 3);
    defer c.deinit();
    const Worker = struct {
        fn run(cache: *pc.Cache, f: std.Io.File, seed: u64, bad: *std.atomic.Value(u32)) void {
            var prng = std.Random.DefaultPrng.init(seed);
            const r = prng.random();
            var remaining: u64 = std.math.maxInt(u64);
            for (0..300) |_| {
                const page = r.uintLessThan(u64, pages);
                var out: Page = undefined;
                cache.copyInto(io, f, keyFor(1, page), &out, &remaining) catch {
                    _ = bad.fetchAdd(1, .monotonic);
                    continue;
                };
                if (!std.mem.eql(u8, &out, &makePage(300 + page))) _ = bad.fetchAdd(1, .monotonic);
            }
        }
    };
    var bad = std.atomic.Value(u32).init(0);
    var threads: [4]std.Thread = undefined;
    for (&threads, 0..) |*t, i| t.* = try std.Thread.spawn(.{}, Worker.run, .{ &c, file, i, &bad });
    for (threads) |t| t.join();
    try testing.expectEqual(@as(u32, 0), bad.load(.monotonic));
    try testing.expectEqual(@as(u64, 4 * 300), c.counters.hits + c.counters.reads);
}
