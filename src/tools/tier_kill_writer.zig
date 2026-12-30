//! Process-kill writer and checker for the barrier store (`tiered_store.zig`).
//!
//! `write <store> <kill_at> <every>`: reopens the store (recovery runs), then
//! repeats rounds of put, swap and append, with a barrier after every
//! `<every>` operations. After each barrier it prints `HARD <barrier> <rounds>`:
//! everything in the first `<rounds>` rounds is a HARD landing. At operation
//! `<kill_at>` the process SIGKILLs itself: on even `<kill_at>` from a second
//! thread while the writer keeps going (the kill lands inside a later
//! operation, often inside a barrier), on odd `<kill_at>` right there.
//!
//! `verify <store> <rounds> <barrier>`: reopens the store and checks that the
//! reopen succeeded, that the barrier number and the log reached at least the
//! last reported HARD point, that every receipt and blob of the first
//! `<rounds>` rounds is intact, and that every head names a present blob that
//! is at or after its HARD value.
const std = @import("std");
const ts = @import("tiered_store");

const Io = std.Io;
const Hash = ts.Hash;

const node = "kill";
const keys = [_][]const u8{ "k0", "k1", "k2", "k3" };
const options: ts.Options = .{ .segment_bytes = 4096, .max_payload = 1024 };
const max_extra_ops: u64 = 100_000;

fn blake3Multihash(bytes: []const u8) Hash {
    var hash: Hash = undefined;
    hash[0..2].* = .{ 0x1e, 0x20 };
    std.crypto.hash.Blake3.hash(bytes, hash[2..34], .{});
    return hash;
}

fn blobBytes(buf: *[512]u8, i: u64) []u8 {
    const len: usize = 24 + @as(usize, @intCast(i % 300)) * 37 % 400;
    for (buf[0..len], 0..) |*b, j| b.* = @truncate(i *% 131 +% @as(u64, j) *% 7 +% 3);
    _ = std.fmt.bufPrint(buf[0..16], "blob-{d:0>11}", .{i}) catch unreachable;
    return buf[0..len];
}

fn blobHash(i: u64) Hash {
    var buf: [512]u8 = undefined;
    return blake3Multihash(blobBytes(&buf, i));
}

fn receiptBody(buf: []u8, i: u64) []const u8 {
    const hex = std.fmt.bytesToHex(blobHash(i), .lower);
    return std.fmt.bufPrint(buf, "round {d} {s}", .{ i, hex[0..24] }) catch unreachable;
}

fn say(io: Io, comptime fmt: []const u8, args: anytype) void {
    var buf: [512]u8 = undefined;
    const line = std.fmt.bufPrint(&buf, fmt ++ "\n", args) catch return;
    std.Io.File.stdout().writeStreamingAll(io, line) catch {};
}

fn fail(io: Io, comptime fmt: []const u8, args: anytype) u8 {
    var buf: [512]u8 = undefined;
    const line = std.fmt.bufPrint(&buf, "tier_kill_writer: " ++ fmt ++ "\n", args) catch "tier_kill_writer: failure\n";
    std.Io.File.stderr().writeStreamingAll(io, line) catch {};
    return 1;
}

fn killSelf() void {
    std.posix.kill(std.os.linux.getpid(), .KILL) catch {};
}

const Writer = struct {
    store: *ts.TieredStore,
    io: Io,
    kill_at: u64,
    every: u64,
    ops: u64 = 0,

    fn count(self: *Writer) !void {
        self.ops += 1;
        if (self.ops == self.kill_at) {
            if (self.kill_at % 2 == 1) killSelf();
            const t = try std.Thread.spawn(.{}, killSelf, .{});
            t.detach();
        }
    }

    /// Counts one finished operation; fires the kill and the barrier.
    fn tick(self: *Writer, rounds: u64) !void {
        try self.count();
        if (self.ops % self.every == 0) {
            const b = try self.store.barrier();
            say(self.io, "HARD {d} {d}", .{ b, rounds });
            try self.count();
        }
    }
};

fn write(a: std.mem.Allocator, io: Io, path: []const u8, kill_at: u64, every: u64) !u8 {
    var store = try ts.TieredStore.open(a, io, std.Io.Dir.cwd(), path, options);
    defer store.close();
    const r = store.recovery;
    var round = try store.head(node);
    say(io, "OPEN barrier={d} rounds={d} kept={d} cut={d} segments_removed={d} blobs_removed={d} temps_removed={d} heads_restored={}", .{ store.hardBarrier(), round, r.receipts_kept, r.bytes_cut, r.segments_removed, r.blobs_removed, r.temps_removed, r.heads_restored });
    var w: Writer = .{ .store = &store, .io = io, .kill_at = kill_at, .every = every };
    while (w.ops < kill_at + max_extra_ops) : (round += 1) {
        var buf: [512]u8 = undefined;
        const hash = try store.put(blobBytes(&buf, round));
        if (!std.mem.eql(u8, &hash, &blobHash(round))) return fail(io, "put {d}: wrong hash", .{round});
        try w.tick(round);
        const key = keys[round % keys.len];
        switch (try store.swap(key, try store.getHead(key), hash)) {
            .swapped => {},
            .mismatch => return fail(io, "swap {d}: mismatch", .{round}),
        }
        try w.tick(round);
        var body: [96]u8 = undefined;
        const appended = try store.append(node, "land", "t", receiptBody(&body, round));
        if (appended.seq != round + 1) return fail(io, "append {d}: seq {d}", .{ round, appended.seq });
        try w.tick(round + 1);
    }
    return fail(io, "not killed after {d} operations", .{w.ops});
}

fn verify(a: std.mem.Allocator, io: Io, path: []const u8, hard_rounds: u64, hard_barrier: u64) !u8 {
    var verify_options = options;
    verify_options.verify_all_blobs = true;
    var store = ts.TieredStore.open(a, io, std.Io.Dir.cwd(), path, verify_options) catch |err|
        return fail(io, "reopen failed: {t}", .{err});
    defer store.close();
    const r = store.recovery;
    if (store.hardBarrier() < hard_barrier) return fail(io, "barrier {d} < reported {d}", .{ store.hardBarrier(), hard_barrier });
    const rounds = try store.head(node);
    if (rounds < hard_rounds) return fail(io, "log has {d} rounds < HARD {d}", .{ rounds, hard_rounds });
    if (rounds > 0) {
        var scratch: std.heap.ArenaAllocator = .init(a);
        defer scratch.deinit();
        const receipts = try store.read(scratch.allocator(), node, 1, rounds);
        if (receipts.len != rounds) return fail(io, "read {d} of {d} receipts", .{ receipts.len, rounds });
        for (receipts, 0..) |rec, j| {
            var body: [96]u8 = undefined;
            if (rec.seq != j + 1 or !std.mem.eql(u8, rec.body, receiptBody(&body, j)))
                return fail(io, "receipt {d} damaged", .{j});
        }
    }
    // Every blob of a HARD round, and every SOFT one a receipt acknowledged,
    // is present and hashes to its name.
    var i: u64 = 0;
    while (i < rounds) : (i += 1) {
        const bytes = store.get(a, blobHash(i)) catch |err|
            return fail(io, "blob {d} ({s}) lost: {t}", .{ i, if (i < hard_rounds) "HARD" else "SOFT", err });
        defer a.free(bytes);
        var buf: [512]u8 = undefined;
        if (!std.mem.eql(u8, bytes, blobBytes(&buf, i))) return fail(io, "blob {d} damaged", .{i});
    }
    for (keys, 0..) |key, k| {
        // HARD floor for this key: the last HARD round that swapped it.
        var floor: ?u64 = null;
        var j: u64 = k;
        while (j < hard_rounds) : (j += keys.len) floor = j;
        const got = try store.getHead(key) orelse {
            if (floor) |f| return fail(io, "head {s} lost (HARD round {d})", .{ key, f });
            continue;
        };
        // The head may come from one round past the log (put and swap landed,
        // append did not).
        var found = false;
        j = k;
        while (j <= rounds) : (j += keys.len) {
            if (std.mem.eql(u8, &got, &blobHash(j))) {
                if (floor) |f| if (j < f) return fail(io, "head {s} at round {d} below HARD round {d}", .{ key, j, f });
                found = true;
                break;
            }
        }
        if (!found) return fail(io, "head {s} names no round of this key", .{key});
        const bytes = store.get(a, got) catch |err| return fail(io, "head {s} blob missing: {t}", .{ key, err });
        a.free(bytes);
    }
    say(io, "OK rounds={d} hard_rounds={d} barrier={d} soft_rounds={d} kept={d} cut={d} segments_removed={d} blobs_checked={d} blobs_removed={d} temps_removed={d} heads_restored={}", .{ rounds, hard_rounds, store.hardBarrier(), rounds - hard_rounds, r.receipts_kept, r.bytes_cut, r.segments_removed, r.blobs_checked, r.blobs_removed, r.temps_removed, r.heads_restored });
    return 0;
}

fn usage(io: Io) u8 {
    std.Io.File.stderr().writeStreamingAll(io, "usage: tier_kill_writer write <store> <kill_at> <every>\n       tier_kill_writer verify <store> <hard_rounds> <hard_barrier>\n") catch {};
    return 2;
}

pub fn main(init: std.process.Init) !u8 {
    const io = init.io;
    const args = try init.minimal.args.toSlice(init.arena.allocator());
    if (args.len != 5) return usage(io);
    const n1 = std.fmt.parseInt(u64, args[3], 10) catch return usage(io);
    const n2 = std.fmt.parseInt(u64, args[4], 10) catch return usage(io);
    if (std.mem.eql(u8, args[1], "write")) {
        if (n1 == 0 or n2 < 2) return usage(io);
        return write(init.gpa, io, args[2], n1, n2);
    }
    if (std.mem.eql(u8, args[1], "verify")) return verify(init.gpa, io, args[2], n1, n2);
    return usage(io);
}
