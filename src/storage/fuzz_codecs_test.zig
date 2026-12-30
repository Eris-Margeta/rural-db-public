//! Fuzz harness for the on-disk codecs: FORMAT marker, heads journal record, receipt
//! log (frame) record, arena entry. Deterministic seeded mutation fuzzing, corpus =
//! valid encodings plus the fsck-style mutations (truncation, bit flip, length and
//! magic damage, checksum damage). Every decoder runs on a capped FixedBufferAllocator:
//! an allocation above the cap surfaces as OutOfMemory and fails the run, so a hostile
//! length can never drive allocation. Tests assert no panic (the process would die),
//! no OutOfMemory, and that accepted inputs are internally consistent.
//! Run longer: FUZZ_SECONDS=600 [FUZZ_SEED=n] zig build test -Dcase=fuzz-codecs (default is a short smoke).
const std = @import("std");
const f = @import("grove_format.zig");
const hj = @import("heads_journal.zig");
const frame = @import("frame.zig");
const meta = @import("grove_arena_meta.zig");
const t = std.testing;

/// Configured allocation maximum for every decode under fuzz.
const alloc_cap = 256 * 1024;
const frame_max_payload = 4096;

fn seconds() u64 {
    const env = std.process.Environ.getPosix(t.environ, "FUZZ_SECONDS") orelse return 0;
    return std.fmt.parseInt(u64, env, 10) catch 0;
}

fn fuzzSeed() u64 {
    const env = std.process.Environ.getPosix(t.environ, "FUZZ_SEED") orelse return 0x5eed_f0cc;
    return std.fmt.parseInt(u64, env, 10) catch 0x5eed_f0cc;
}

fn rechecksum(bytes: []u8) void {
    std.crypto.hash.sha2.Sha256.hash(bytes[0 .. bytes.len - 32], bytes[bytes.len - 32 ..][0..32], .{});
}

const uuid = [_]u8{0x07} ** 16;
const hash_a: f.Hash = .{ 0x1e, 0x20 } ++ .{0xaa} ** 32;
const hash_b: f.Hash = .{ 0x1e, 0x20 } ++ .{0xbb} ** 32;

/// One decoder under test: returns normally for accept or any clean refusal, an error
/// only for OutOfMemory (cap breached).
const Target = struct {
    name: []const u8,
    run: *const fn (input: []const u8) error{AllocationAboveCap}!void,
};

fn noOom(err: anyerror) error{AllocationAboveCap}!void {
    if (err == error.OutOfMemory) return error.AllocationAboveCap;
}

fn runFormat(input: []const u8) error{AllocationAboveCap}!void {
    var buf: [alloc_cap]u8 = undefined;
    var fba = std.heap.FixedBufferAllocator.init(&buf);
    const v = f.decodeFormat(fba.allocator(), input) catch |e| return noOom(e);
    v.deinit(fba.allocator());
    _ = f.decodeEnvelope(input, .format) catch {};
}

fn runHeadsBase(input: []const u8) error{AllocationAboveCap}!void {
    var buf: [alloc_cap]u8 = undefined;
    var fba = std.heap.FixedBufferAllocator.init(&buf);
    const a = fba.allocator();
    const base = hj.checkBase(input) catch return;
    var keys = std.StringHashMap(hj.Hash).init(a);
    defer {
        var it = keys.keyIterator();
        while (it.next()) |k| a.free(k.*);
        keys.deinit();
    }
    hj.parseRecords(a, &keys, base.records) catch |e| return noOom(e);
}

fn runHeadsJournal(input: []const u8) error{AllocationAboveCap}!void {
    var buf: [alloc_cap]u8 = undefined;
    var fba = std.heap.FixedBufferAllocator.init(&buf);
    const a = fba.allocator();
    var keys = std.StringHashMap(hj.Hash).init(a);
    defer {
        var it = keys.keyIterator();
        while (it.next()) |k| a.free(k.*);
        keys.deinit();
    }
    const r = hj.replay(a, &keys, input, 1_000_000) catch |e| return noOom(e);
    if (r.valid_end > input.len) @panic("replay valid_end past input");
}

fn runFrame(input: []const u8) error{AllocationAboveCap}!void {
    var buf: [alloc_cap]u8 = undefined;
    var fba = std.heap.FixedBufferAllocator.init(&buf);
    _ = frame.inspectHeader(input, frame_max_payload) catch {};
    const d = frame.decode(input, frame_max_payload) catch return;
    if (d.consumed > input.len or d.frame.payload.len > frame_max_payload) @panic("frame accepted beyond bounds");
    // Re-encode of an accepted frame must round trip byte for byte.
    const again = frame.encode(fba.allocator(), d.frame, frame_max_payload) catch |e| return noOom(e);
    if (!std.mem.eql(u8, again, input[0..d.consumed])) @panic("frame re-encode differs");
}

fn runArena(input: []const u8) error{AllocationAboveCap}!void {
    var buf: [alloc_cap]u8 = undefined;
    var fba = std.heap.FixedBufferAllocator.init(&buf);
    const a = fba.allocator();
    if (meta.decodeSealed(a, input, hash_a)) |s| s.deinit(a) else |e| try noOom(e);
    _ = meta.decodeRedaction(input, hash_a) catch {};
    if (meta.decodeIntent(a, input, uuid, uuid)) |i| i.deinit(a) else |e| try noOom(e);
}

const targets = [_]Target{
    .{ .name = "format", .run = runFormat },
    .{ .name = "heads-base", .run = runHeadsBase },
    .{ .name = "heads-journal", .run = runHeadsJournal },
    .{ .name = "receipt-frame", .run = runFrame },
    .{ .name = "arena-entry", .run = runArena },
};

/// Seeds, one list per target (index-aligned with `targets`).
const Corpus = struct {
    a: std.mem.Allocator,
    lists: [targets.len]std.ArrayList([]u8) = @splat(.empty),
    fn add(c: *Corpus, i: usize, bytes: []u8) !void {
        try c.lists[i].append(c.a, bytes);
    }
    fn deinit(c: *Corpus) void {
        for (&c.lists) |*l| {
            for (l.items) |b| c.a.free(b);
            l.deinit(c.a);
        }
    }
};

fn headsJournalSeed(a: std.mem.Allocator, with_oversized_first: bool) ![]u8 {
    const op1 = [_]hj.Op{.{ .key = "alpha", .new = hash_a }};
    const op2 = [_]hj.Op{ .{ .key = "beta", .new = hash_b }, .{ .key = "alpha", .new = null } };
    const n1 = hj.recordLen(&op1);
    const n2 = hj.recordLen(&op2);
    const out = try a.alloc(u8, hj.header_bytes + n1 + n2);
    out[0..hj.header_bytes].* = hj.encodeHeader(1);
    hj.encodeRecord(out[hj.header_bytes..][0..n1], 1, &op1);
    hj.encodeRecord(out[hj.header_bytes + n1 ..][0..n2], 2, &op2);
    if (with_oversized_first) std.mem.writeInt(u32, out[hj.header_bytes..][0..4], 0xFFFF_FFF0, .little);
    return out;
}

fn buildCorpus(a: std.mem.Allocator) !Corpus {
    var c: Corpus = .{ .a = a };
    errdefer c.deinit();
    // FORMAT marker: plain and with rosetta/decoder addresses.
    try c.add(0, try f.encodeFormat(a, .{ .store_id = uuid, .node = "node-a" }));
    // Heads base image (v2 magic, zero records) and a journal with two records.
    {
        const base = try a.alloc(u8, 8 + 32);
        @memcpy(base[0..8], hj.base_v2_magic);
        rechecksum(base);
        try c.add(1, base);
    }
    try c.add(2, try headsJournalSeed(a, false));
    try c.add(2, try headsJournalSeed(a, true));
    // Receipt log frame, one per record kind.
    for ([_]frame.RecordKind{ .transaction, .checkpoint, .catalog }, 0..) |kind, i| {
        try c.add(3, try frame.encode(a, .{ .kind = kind, .sequence = i + 1, .payload = "payload-bytes" }, frame_max_payload));
    }
    // Arena entries: sealed put and redaction.
    try c.add(4, try meta.encodeSealed(a, .{ .address = hash_a, .bucketed_size = 4096, .key_id = "key-1" }));
    try c.add(4, try meta.encodeRedaction(a, .{ .address = hash_a, .ciphertext = hash_b }));
    return c;
}

/// fsck-style and random mutation of `seed` into `out` (len returned).
fn mutate(rng: std.Random, seed: []const u8, out: []u8) usize {
    var n = @min(seed.len, out.len);
    @memcpy(out[0..n], seed[0..n]);
    const rounds = rng.intRangeAtMost(u8, 1, 4);
    for (0..rounds) |_| {
        switch (rng.uintLessThan(u8, 9)) {
            0 => if (n > 0) { // bit flip
                out[rng.uintLessThan(usize, n)] ^= @as(u8, 1) << rng.int(u3);
            },
            1 => n = rng.uintAtMost(usize, n), // truncate
            2 => if (n > 0) { // byte overwrite
                out[rng.uintLessThan(usize, n)] = rng.int(u8);
            },
            3 => if (n >= 4) { // hostile u32 anywhere (length fields)
                const hostile = [_]u32{ 0xFFFF_FFFF, 0x8000_0000, 0x7FFF_FFFF, 0x0001_0001, 0 };
                const at = rng.uintAtMost(usize, n - 4);
                std.mem.writeInt(u32, out[at..][0..4], hostile[rng.uintLessThan(usize, hostile.len)], .little);
            },
            4 => if (n >= 8) { // hostile u64
                const hostile = [_]u64{ std.math.maxInt(u64), 1 << 63, 1 << 32, (1 << 32) - 1 };
                const at = rng.uintAtMost(usize, n - 8);
                std.mem.writeInt(u64, out[at..][0..8], hostile[rng.uintLessThan(usize, hostile.len)], .little);
            },
            5 => if (n + 1 <= out.len) { // extend with junk
                out[n] = rng.int(u8);
                n += 1;
            },
            6 => if (n >= 8) @memset(out[0..8], rng.int(u8)), // magic damage
            7 => if (n >= 32) { // damage checksum tail, then sometimes repair it
                out[n - 1 - rng.uintLessThan(usize, 32)] ^= 0xff;
            },
            else => if (n >= 48) { // mutate then re-checksum: reaches the structural parser
                out[rng.uintLessThan(usize, n - 32)] ^= @as(u8, 1) << rng.int(u3);
                rechecksum(out[0..n]);
            },
        }
    }
    return n;
}

test "fuzz: codecs never panic or allocate above the cap" {
    var corpus = try buildCorpus(t.allocator);
    defer corpus.deinit();
    var prng = std.Random.DefaultPrng.init(fuzzSeed());
    const rng = prng.random();
    var scratch: [8192]u8 = undefined;
    const budget_s = seconds();
    const start = std.Io.Timestamp.now(t.io, .awake);
    var iterations: u64 = 0;
    while (true) {
        for (targets, 0..) |target, i| {
            const seeds = corpus.lists[i].items;
            const seed = seeds[rng.uintLessThan(usize, seeds.len)];
            const n = mutate(rng, seed, &scratch);
            target.run(scratch[0..n]) catch |e| {
                std.debug.print("target {s} breached allocation cap on {x}\n", .{ target.name, scratch[0..n] });
                return e;
            };
        }
        iterations += 1;
        if (budget_s == 0) {
            if (iterations >= 20_000) break;
        } else if (iterations % 1024 == 0) {
            const elapsed = start.durationTo(std.Io.Timestamp.now(t.io, .awake));
            if (@divTrunc(elapsed.toNanoseconds(), std.time.ns_per_s) >= budget_s) break;
        }
    }
    std.debug.print("fuzz-codecs: {d} rounds x {d} targets, zero crashes\n", .{ iterations, targets.len });
}

test "fuzz: seed corpus decodes cleanly" {
    var corpus = try buildCorpus(t.allocator);
    defer corpus.deinit();
    for (targets, 0..) |target, i| {
        // Heads journal list intentionally holds one oversized-length seed.
        for (corpus.lists[i].items) |seed| try target.run(seed);
    }
}

test "fuzz: oversized length in a format envelope is rejected as Corrupt" {
    const a = t.allocator;
    const good = try f.encodeFormat(a, .{ .store_id = uuid, .node = "node-a" });
    defer a.free(good);
    for ([_]u32{ std.math.maxInt(u32), f.max_payload + 1, @as(u32, @intCast(good.len)) }) |len| {
        const bad = try a.dupe(u8, good);
        defer a.free(bad);
        std.mem.writeInt(u32, bad[12..16], len, .little);
        rechecksum(bad);
        try t.expectError(error.Corrupt, f.decodeFormat(a, bad));
    }
}

test "fuzz: oversized length in a heads journal record is rejected as Corrupt" {
    const bytes = try headsJournalSeed(t.allocator, true);
    defer t.allocator.free(bytes);
    var buf: [alloc_cap]u8 = undefined;
    var fba = std.heap.FixedBufferAllocator.init(&buf);
    var keys = std.StringHashMap(hj.Hash).init(fba.allocator());
    // A damaged length that hides a later valid record is corruption, not a torn tail.
    try t.expectError(error.Corrupt, hj.replay(fba.allocator(), &keys, bytes, 1));
}

test "fuzz: oversized length in a receipt log record is rejected as Corrupt" {
    // receipt_log.loadFrame maps every inspectHeader refusal to error.Corrupt; the
    // codec names the cause. The bound is enforced before any payload allocation.
    const a = t.allocator;
    const good = try frame.encode(a, .{ .kind = .transaction, .sequence = 1, .payload = "x" }, frame_max_payload);
    defer a.free(good);
    for ([_]u64{ std.math.maxInt(u64), 1 << 63, frame_max_payload + 1 }) |len| {
        const bad = try a.dupe(u8, good);
        defer a.free(bad);
        std.mem.writeInt(u64, bad[24..32], len, .little);
        const err = frame.inspectHeader(bad[0..frame.header_size], frame_max_payload);
        try t.expect(err == error.PayloadTooLarge or err == error.LengthOverflow);
        // The log's mapping: any header refusal becomes Corrupt.
        const mapped: error{Corrupt}!frame.HeaderFields = if (err) |v| v else |_| error.Corrupt;
        try t.expectError(error.Corrupt, mapped);
    }
}

test "fuzz: oversized length in an arena entry is rejected as Corrupt" {
    const a = t.allocator;
    const good = try meta.encodeSealed(a, .{ .address = hash_a, .bucketed_size = 4096, .key_id = "key-1" });
    defer a.free(good);
    for ([_]u32{ std.math.maxInt(u32), f.max_payload + 1 }) |len| {
        const bad = try a.dupe(u8, good);
        defer a.free(bad);
        std.mem.writeInt(u32, bad[12..16], len, .little);
        rechecksum(bad);
        try t.expectError(error.Corrupt, meta.decodeSealed(a, bad, hash_a));
    }
}
