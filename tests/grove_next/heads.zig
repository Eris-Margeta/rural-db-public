//! Heads integrity/CAS qualification. Real file reopen tests; no power-loss claim.
const std = @import("std");
const s = @import("subject");
const f = @import("grove_format");
const t = std.testing;
const a = t.allocator;
const io = t.io;
const h1: s.Hash = .{ 0x12, 0x20 } ++ .{0x11} ** 32;
const h2: s.Hash = .{ 0x12, 0x20 } ++ .{0x22} ** 32;
const Row = struct { key: []const u8, value: s.Hash = h1 };

fn write(dir: std.Io.Dir, path: []const u8, bytes: []const u8) !void {
    const file = try dir.createFile(io, path, .{});
    defer file.close(io);
    try file.writePositionalAll(io, bytes, 0);
}
fn read(dir: std.Io.Dir, path: []const u8) ![]u8 {
    const file = try dir.openFile(io, path, .{});
    defer file.close(io);
    const size = (try file.stat(io)).size;
    const bytes = try a.alloc(u8, @intCast(size));
    errdefer a.free(bytes);
    try t.expectEqual(bytes.len, try file.readPositionalAll(io, bytes, 0));
    return bytes;
}
fn mark(dir: std.Io.Dir) !void {
    const bytes = try f.encodeFormat(a, .{ .store_id = .{1} ** 16, .node = "local" });
    defer a.free(bytes);
    try write(dir, "FORMAT", bytes);
}
// Independent record/envelope fixture builder, deliberately allows invalid rows.
fn snapshot(rows: []const Row) ![]u8 {
    var size: usize = 40;
    for (rows) |row| size += 2 + row.key.len + 34;
    const bytes = try a.alloc(u8, size);
    @memcpy(bytes[0..8], "RHEADS02");
    var offset: usize = 8;
    for (rows) |row| {
        std.mem.writeInt(u16, bytes[offset..][0..2], @intCast(row.key.len), .little);
        offset += 2;
        @memcpy(bytes[offset..][0..row.key.len], row.key);
        offset += row.key.len;
        @memcpy(bytes[offset..][0..34], &row.value);
        offset += 34;
    }
    checksum(bytes);
    return bytes;
}
/// RS-02: the effective heads (base image + heads journal) as exact RHEADS02 bytes.
fn effective(dir: std.Io.Dir) ![]u8 {
    const log = try dir.openDir(io, "log", .{});
    defer log.close(io);
    var state = try s.heads_journal.load(a, io, log);
    defer state.deinit();
    const rows = try a.alloc(Row, state.keys.count());
    defer a.free(rows);
    var it = state.keys.iterator();
    var i: usize = 0;
    while (it.next()) |entry| : (i += 1) rows[i] = .{ .key = entry.key_ptr.*, .value = entry.value_ptr.* };
    std.mem.sort(Row, rows, {}, struct {
        fn less(_: void, x: Row, y: Row) bool {
            return std.mem.order(u8, x.key, y.key) == .lt;
        }
    }.less);
    return snapshot(rows);
}
fn checksum(bytes: []u8) void {
    std.crypto.hash.sha2.Sha256.hash(bytes[0 .. bytes.len - 32], bytes[bytes.len - 32 ..][0..32], .{});
}
fn open(dir: std.Io.Dir) !s.ReceiptLog {
    return s.ReceiptLog.open(a, io, dir, "log", .{ .sync = false });
}
fn reject(dir: std.Io.Dir, bytes: []const u8) !void {
    try write(dir, "log/heads.bin", bytes);
    try t.expectError(error.Corrupt, open(dir));
    const after = try read(dir, "log/heads.bin");
    defer a.free(after);
    try t.expectEqualSlices(u8, bytes, after);
}
fn expectKeys(log: *s.ReceiptLog, names: []const []const u8, value: ?s.Hash) !void {
    for (names) |key| try t.expectEqualDeep(value, try log.getKey(key));
}
const keys = [_][]const u8{ "k00", "k01", "k02", "k03", "k04", "k05", "k06", "k07", "k08", "k09", "k10", "k11", "k12", "k13", "k14", "k15" };
fn operations(expected: ?s.Hash, new: ?s.Hash) [16]s.ReceiptLog.CasOp {
    var ops: [16]s.ReceiptLog.CasOp = undefined;
    for (&ops, keys) |*op, key| op.* = .{ .key = key, .expected = expected, .new = new };
    return ops;
}

test "2772 mutations: all bits and every truncation including zero refuse" {
    const populated = try snapshot(&.{ .{ .key = "a" }, .{ .key = "z", .value = h2 } });
    defer a.free(populated);
    const empty = f.legacyRefusalSentinel();
    var mutations: usize = 0;
    // Both paths must refuse, including the unmarked compatibility reader.
    for ([_]bool{ false, true }) |marked| {
        var tmp = t.tmpDir(.{});
        defer tmp.cleanup();
        try tmp.dir.createDir(io, "log", .default_dir);
        if (marked) try mark(tmp.dir);
        for ([_][]const u8{ &empty, populated }) |bytes| {
            try write(tmp.dir, "log/heads.bin", bytes);
            var valid = try open(tmp.dir);
            valid.close();
            const changed = try a.dupe(u8, bytes);
            defer a.free(changed);
            for (0..bytes.len) |offset| {
                for (0..8) |bit| {
                    changed[offset] ^= @as(u8, 1) << @intCast(bit);
                    try reject(tmp.dir, changed);
                    changed[offset] ^= @as(u8, 1) << @intCast(bit);
                    mutations += 1;
                }
            }
            for (0..bytes.len) |length| {
                try reject(tmp.dir, bytes[0..length]);
                mutations += 1;
            }
        }
    }
    try t.expectEqual(@as(usize, 2772), mutations);
}

test "checksummed duplicate unsorted empty oversize and incomplete records refuse" {
    var tmp = t.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.createDir(io, "log", .default_dir);
    try mark(tmp.dir);
    const cases = [_][]const Row{
        &.{.{ .key = "" }},
        &.{.{ .key = "k" ** 513 }},
        &.{ .{ .key = "a" }, .{ .key = "a", .value = h2 } },
        &.{ .{ .key = "b" }, .{ .key = "a" } },
        &.{ .{ .key = "a" }, .{ .key = "b" }, .{ .key = "b" } },
        &.{ .{ .key = "\x80" }, .{ .key = "\x7f" } },
    };
    for (cases) |rows| {
        const bytes = try snapshot(rows);
        defer a.free(bytes);
        try reject(tmp.dir, bytes);
    }
    const good = try snapshot(&.{ .{ .key = "a" }, .{ .key = "z" } });
    defer a.free(good);
    // Recompute checksums so the structural parser, rather than just the
    // envelope digest, has to reject every partial final record (37 cases).
    for (0..37) |tail| {
        const partial = try a.alloc(u8, 40 + 37 + tail);
        defer a.free(partial);
        @memcpy(partial[0 .. partial.len - 32], good[0 .. partial.len - 32]);
        if (tail == 0) partial[8] = 0; // otherwise this is a valid one-row file
        checksum(partial);
        try reject(tmp.dir, partial);
    }
    const extra = try std.mem.concat(a, u8, &.{ good, "x" });
    defer a.free(extra);
    try reject(tmp.dir, extra);
    checksum(extra);
    try reject(tmp.dir, extra);
    for ([_]u16{ 0, 513, 65535 }) |length| {
        std.mem.writeInt(u16, good[8..10], length, .little);
        checksum(good);
        try reject(tmp.dir, good);
    }
}

test "FORMAT presence forbids missing or legacy heads regardless of marker contents" {
    var tmp = t.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.createDir(io, "log", .default_dir);
    const legacy = "\x01\x00k" ++ h1;
    try write(tmp.dir, "log/heads", legacy);
    // Unmarked legacy fixtures stay readable and are rewritten as exact v2.
    {
        var log = try open(tmp.dir);
        defer log.close();
        try t.expectEqualDeep(@as(?s.Hash, h1), try log.getKey("k"));
        try t.expectEqualDeep(s.CasResult.swapped, try log.cas("k", h1, h2));
    }
    const expected = try snapshot(&.{.{ .key = "k", .value = h2 }});
    defer a.free(expected);
    const rewritten = try effective(tmp.dir);
    defer a.free(rewritten);
    try t.expectEqualSlices(u8, expected, rewritten);
    try mark(tmp.dir);
    {
        var log = try open(tmp.dir);
        log.close();
    }
    try tmp.dir.deleteFile(io, "log/heads.bin");
    // A legacy file must not be consulted when heads.bin is absent.
    try t.expectError(error.Corrupt, open(tmp.dir));
    try write(tmp.dir, "log/heads.bin", legacy);
    try t.expectError(error.Corrupt, open(tmp.dir));
    // Empty/damaged markers still fence off the legacy parser.
    try write(tmp.dir, "FORMAT", "");
    try t.expectError(error.Corrupt, open(tmp.dir));
    try write(tmp.dir, "FORMAT", "BROKEN");
    try t.expectError(error.Corrupt, open(tmp.dir));
    try tmp.dir.deleteFile(io, "log/heads.bin");
    try tmp.dir.deleteFile(io, "log/heads");
    try t.expectError(error.Corrupt, open(tmp.dir));
}

test "heads size bound refuses before reading a sparse oversize file" {
    var tmp = t.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.createDir(io, "log", .default_dir);
    try mark(tmp.dir);
    const file = try tmp.dir.createFile(io, "log/heads.bin", .{});
    defer file.close(io);
    try file.setLength(io, s.heads_journal.max_base_bytes + 1);
    try t.expectError(error.Corrupt, open(tmp.dir));
}

test "writer preserves v2 bytes unsigned order binary keys and 512 byte keys" {
    var tmp = t.tmpDir(.{});
    defer tmp.cleanup();
    const ops = [_]s.ReceiptLog.CasOp{
        .{ .key = "\xff", .expected = null, .new = h2 },
        .{ .key = "z" ** 512, .expected = null, .new = h1 },
        .{ .key = "\x00", .expected = null, .new = h1 },
        .{ .key = "\x80", .expected = null, .new = h2 },
        .{ .key = "\x7f", .expected = null, .new = h1 },
    };
    {
        var log = try open(tmp.dir);
        defer log.close();
        try t.expectEqualDeep(s.ReceiptLog.CasAllResult.swapped, try log.casAll(&ops));
    }
    const bytes = try effective(tmp.dir);
    defer a.free(bytes);
    const expected = try snapshot(&.{ .{ .key = "\x00" }, .{ .key = "z" ** 512 }, .{ .key = "\x7f" }, .{ .key = "\x80", .value = h2 }, .{ .key = "\xff", .value = h2 } });
    defer a.free(expected);
    try t.expectEqualSlices(u8, expected, bytes);
    try mark(tmp.dir);
    var log = try open(tmp.dir);
    defer log.close();
    for (ops) |op| try t.expectEqualDeep(op.new, try log.getKey(op.key));
    try t.expectEqualDeep(s.CasResult.swapped, try log.cas("\x7f", h1, h2));
    const single = try effective(tmp.dir);
    defer a.free(single);
    const single_expected = try snapshot(&.{ .{ .key = "\x00" }, .{ .key = "z" ** 512 }, .{ .key = "\x7f", .value = h2 }, .{ .key = "\x80", .value = h2 }, .{ .key = "\xff", .value = h2 } });
    defer a.free(single_expected);
    try t.expectEqualSlices(u8, single_expected, single);
}

const Format2 = s.Format2(f);

fn expectInventory(log: *Format2, dir: std.Io.Dir, rows: []const Row, heads: []const u8) !void {
    const stored = try effective(dir);
    defer a.free(stored);
    try t.expect(std.mem.eql(u8, heads, stored));

    const page = try log.scanCas(a, "", @intCast(rows.len));
    defer page.deinit(a);
    try t.expect(!page.more);
    try t.expectEqual(rows.len, page.rows.len);
    for (rows, page.rows) |want, got| {
        try t.expect(std.mem.eql(u8, want.key, got.key));
        try t.expectEqualSlices(u8, &want.value, got.value);
        try t.expectEqualDeep(@as(?s.Hash, want.value), try log.getKey(want.key));
    }
}

test "format-2 single and batch CAS preserve enumerable heads across refusal and reopen" {
    var tmp = t.tmpDir(.{});
    defer tmp.cleanup();
    try mark(tmp.dir);
    try tmp.dir.createDir(io, "log", .default_dir);
    try write(tmp.dir, "log/heads.bin", &f.legacyRefusalSentinel());
    const identity = f.Format{ .store_id = .{1} ** 16, .node = "local" };
    const control = "k\n\x1b\"\u{17e}";
    const blake3: s.Hash = .{ 0x1e, 0x20 } ++ .{0x33} ** 32;
    const rows = [_]Row{ .{ .key = control }, .{ .key = "z", .value = blake3 } };
    const heads = try snapshot(&rows);
    defer a.free(heads);
    {
        var log = try Format2.open(a, io, tmp.dir, identity, .{});
        defer log.close();
        try t.expectEqualDeep(s.CasResult.swapped, try log.cas(control, null, h1));
        try t.expectEqualDeep(s.ReceiptLog.CasAllResult.swapped, try log.casAll(&.{.{ .key = "z", .expected = null, .new = blake3 }}));
        try expectInventory(&log, tmp.dir, &rows, heads);

        const cases = [_]struct { key: []const u8, new: s.Hash, err: s.Error }{
            .{ .key = "\xff", .new = h2, .err = error.InvalidKey },
            .{ .key = "bad", .new = @splat(0), .err = error.InvalidRecord },
            .{ .key = "bad", .new = .{ 0xff, 0x20 } ++ h2[2..].*, .err = error.InvalidRecord },
            .{ .key = "bad", .new = .{ 0x1e, 0x1f } ++ h2[2..].*, .err = error.InvalidRecord },
        };
        for (cases) |case| {
            try t.expectError(case.err, log.cas(case.key, null, case.new));
            try expectInventory(&log, tmp.dir, &rows, heads);
            try t.expectError(case.err, log.casAll(&.{
                .{ .key = control, .expected = h1, .new = h2 },
                .{ .key = case.key, .expected = null, .new = case.new },
            }));
            try expectInventory(&log, tmp.dir, &rows, heads);
        }
    }
    var reopened = try Format2.open(a, io, tmp.dir, identity, .{});
    defer reopened.close();
    try expectInventory(&reopened, tmp.dir, &rows, heads);
}

test "16 key set replace unset and mixed batches survive marked reopen atomically" {
    var tmp = t.tmpDir(.{});
    defer tmp.cleanup();
    {
        var log = try open(tmp.dir);
        defer log.close();
        const ops = operations(null, h1);
        try t.expectEqualDeep(s.ReceiptLog.CasAllResult.swapped, try log.casAll(&ops));
        try expectKeys(&log, &keys, h1);
    }
    try mark(tmp.dir);
    {
        var log = try open(tmp.dir);
        defer log.close();
        try expectKeys(&log, &keys, h1);
        const ops = operations(h1, h2);
        try t.expectEqualDeep(s.ReceiptLog.CasAllResult.swapped, try log.casAll(&ops));
    }
    {
        var log = try open(tmp.dir);
        defer log.close();
        try expectKeys(&log, &keys, h2);
        const ops = operations(h2, null);
        try t.expectEqualDeep(s.ReceiptLog.CasAllResult.swapped, try log.casAll(&ops));
        try expectKeys(&log, &keys, null);
    }
    const empty = try effective(tmp.dir);
    defer a.free(empty);
    try t.expectEqualSlices(u8, &f.legacyRefusalSentinel(), empty);
    {
        var log = try open(tmp.dir);
        defer log.close();
        try expectKeys(&log, &keys, null);
        var ops = operations(null, h1);
        for (&ops, 0..) |*op, i| if (i % 2 == 0) {
            op.new = null;
        };
        try t.expectEqualDeep(s.ReceiptLog.CasAllResult.swapped, try log.casAll(&ops));
        ops = operations(h1, h2);
        for (&ops, 0..) |*op, i| {
            if (i % 2 == 0) op.expected = null else op.new = null;
        }
        try t.expectEqualDeep(s.ReceiptLog.CasAllResult.swapped, try log.casAll(&ops));
    }
    var log = try open(tmp.dir);
    defer log.close();
    for (keys, 0..) |key, i| try t.expectEqualDeep(@as(?s.Hash, if (i % 2 == 0) h2 else null), try log.getKey(key));
}

test "each mismatch position preserves all 16 keys and returns first mismatch current" {
    var tmp = t.tmpDir(.{});
    defer tmp.cleanup();
    var log = try open(tmp.dir);
    defer log.close();
    const initial = operations(null, h1);
    _ = try log.casAll(&initial);
    try mark(tmp.dir);
    const before = try read(tmp.dir, "log/heads.bin");
    defer a.free(before);
    var mutations: usize = 0;
    for (0..16) |index| {
        for ([_]?s.Hash{ null, h2 }) |wrong| {
            var ops = operations(h1, h2);
            ops[index].expected = wrong;
            ops[15].expected = wrong;
            for (&ops, 0..) |*op, i| if (i % 2 == 0) {
                op.new = null;
            };
            const result = try log.casAll(&ops);
            try t.expectEqualDeep(s.ReceiptLog.CasAllResult{ .mismatch = .{ .index = index, .current = h1 } }, result);
            try expectKeys(&log, &keys, h1);
            const after = try read(tmp.dir, "log/heads.bin");
            defer a.free(after);
            try t.expectEqualSlices(u8, before, after);
            var reopened = try open(tmp.dir);
            defer reopened.close();
            try expectKeys(&reopened, &keys, h1);
            mutations += 1;
        }
    }
    const missing = [_]s.ReceiptLog.CasOp{.{ .key = "absent", .expected = h1, .new = h2 }};
    try t.expectEqualDeep(s.ReceiptLog.CasAllResult{ .mismatch = .{ .index = 0, .current = null } }, try log.casAll(&missing));
    try t.expectEqual(@as(usize, 32), mutations);
}

test "invalid batch counts duplicate keys and key bounds refuse without publication" {
    var tmp = t.tmpDir(.{});
    defer tmp.cleanup();
    var log = try open(tmp.dir);
    defer log.close();
    const initial = operations(null, h1);
    _ = try log.casAll(&initial);
    const before = try read(tmp.dir, "log/heads.bin");
    defer a.free(before);
    try t.expectError(error.InvalidRecord, log.casAll(&.{}));
    const too_many = initial ++ .{s.ReceiptLog.CasOp{ .key = "extra", .expected = null, .new = h2 }};
    try t.expectError(error.InvalidRecord, log.casAll(&too_many));
    for (1..16) |i| {
        var ops = operations(h1, null);
        ops[i].key = ops[0].key;
        try t.expectError(error.InvalidRecord, log.casAll(&ops));
    }
    for ([_][]const u8{ "", "k" ** 513 }) |key| {
        var ops = operations(h1, null);
        ops[15].key = key;
        try t.expectError(error.InvalidKey, log.casAll(&ops));
        try t.expectError(error.InvalidKey, log.cas(key, null, h2));
        try t.expectError(error.InvalidKey, log.getKey(key));
    }
    try expectKeys(&log, &keys, h1);
    const after = try read(tmp.dir, "log/heads.bin");
    defer a.free(after);
    try t.expectEqualSlices(u8, before, after);
    var reopened = try open(tmp.dir);
    defer reopened.close();
    try expectKeys(&reopened, &keys, h1);
}

test "staging failure preserves the complete old snapshot for single and batch CAS" {
    for ([_]bool{ false, true }) |batch| {
        var tmp = t.tmpDir(.{});
        defer tmp.cleanup();
        var log = try open(tmp.dir);
        defer log.close();
        const initial = operations(null, h1);
        _ = try log.casAll(&initial);
        const before = try read(tmp.dir, "log/heads.bin");
        defer a.free(before);
        try log.dir.createDir(io, "heads.bin.tmp", .default_dir);
        // RS-02: appends do not stage; force the next CAS through the fold staging path.
        log.journal_live = false;
        if (batch) {
            const ops = operations(h1, null);
            if (log.casAll(&ops)) |_| return error.ExpectedStagingFailure else |_| {}
        } else {
            if (log.cas(keys[0], h1, h2)) |_| return error.ExpectedStagingFailure else |_| {}
        }
        try t.expect(!log.poisoned);
        try expectKeys(&log, &keys, h1);
        const after = try read(tmp.dir, "log/heads.bin");
        defer a.free(after);
        try t.expectEqualSlices(u8, before, after);
        var reopened = try open(tmp.dir);
        defer reopened.close();
        try expectKeys(&reopened, &keys, h1);
        try log.dir.deleteDir(io, "heads.bin.tmp");
        const ops = operations(h1, h2);
        try t.expectEqualDeep(s.ReceiptLog.CasAllResult.swapped, try log.casAll(&ops));
    }
}

test "rename uncertainty poisons single and batch CAS before any memory publication" {
    for ([_]bool{ false, true }) |batch| {
        var tmp = t.tmpDir(.{});
        defer tmp.cleanup();
        var log = try open(tmp.dir);
        defer log.close();
        try log.dir.createDir(io, "heads.bin", .default_dir);
        if (batch) {
            const ops = operations(null, h1);
            try t.expectError(error.AppendOutcomeUnknown, log.casAll(&ops));
        } else try t.expectError(error.AppendOutcomeUnknown, log.cas("k", null, h1));
        try t.expect(log.poisoned);
        try t.expectEqual(@as(u32, 0), log.keys.count());
        try t.expectError(error.AppendOutcomeUnknown, log.getKey("k"));
        try t.expectError(error.AppendOutcomeUnknown, log.cas("k", null, h1));
        const ops = operations(null, h1);
        try t.expectError(error.AppendOutcomeUnknown, log.casAll(&ops));
        try t.expectError(error.FileNotFound, log.dir.statFile(io, "heads.bin.tmp", .{}));
    }
}

test "node boundary is 32 for validation and log open with no path on refusal" {
    try s.validateNode("n" ** 32);
    try t.expectError(error.InvalidNode, s.validateNode("n" ** 33));
    try t.expectError(error.InvalidNode, s.validateNode("n" ** 64));
    try t.expectError(error.InvalidNode, s.validateNode(""));
    try t.expectError(error.InvalidNode, s.validateNode("../n"));
    var tmp = t.tmpDir(.{});
    defer tmp.cleanup();
    var log = try s.ReceiptLog.open(a, io, tmp.dir, "n" ** 32, .{ .sync = false });
    defer log.close();
    try t.expectError(error.InvalidNode, s.ReceiptLog.open(a, io, tmp.dir, "n" ** 33, .{}));
    try t.expectError(error.FileNotFound, tmp.dir.statFile(io, "n" ** 33, .{}));
    try t.expectError(error.InvalidNode, log.head("n" ** 33));
}

test "competing 16 key CAS batches have one winner and no mixed snapshot" {
    const Worker = struct {
        log: *s.ReceiptLog,
        start: *std.atomic.Value(bool),
        value: s.Hash,
        result: ?s.ReceiptLog.CasAllResult = null,
        failed: bool = false,
        fn run(self: *@This()) void {
            while (!self.start.load(.acquire)) std.atomic.spinLoopHint();
            const ops = operations(null, self.value);
            self.result = self.log.casAll(&ops) catch {
                self.failed = true;
                return;
            };
        }
    };
    var tmp = t.tmpDir(.{});
    defer tmp.cleanup();
    var log = try open(tmp.dir);
    defer log.close();
    var start = std.atomic.Value(bool).init(false);
    var workers = [_]Worker{
        .{ .log = &log, .start = &start, .value = h1 },
        .{ .log = &log, .start = &start, .value = h2 },
    };
    const first = try std.Thread.spawn(.{}, Worker.run, .{&workers[0]});
    const second = std.Thread.spawn(.{}, Worker.run, .{&workers[1]}) catch |err| {
        start.store(true, .release);
        first.join();
        return err;
    };
    start.store(true, .release);
    first.join();
    second.join();
    const winner = (try log.getKey(keys[0])).?;
    var swaps: usize = 0;
    for (workers) |worker| {
        try t.expect(!worker.failed);
        switch (worker.result.?) {
            .swapped => {
                swaps += 1;
                try t.expectEqual(winner, worker.value);
            },
            .mismatch => |mismatch| {
                try t.expectEqual(@as(usize, 0), mismatch.index);
                try t.expectEqualDeep(@as(?s.Hash, winner), mismatch.current);
            },
        }
    }
    try t.expectEqual(@as(usize, 1), swaps);
    try expectKeys(&log, &keys, winner);
    try mark(tmp.dir);
    var reopened = try open(tmp.dir);
    defer reopened.close();
    try expectKeys(&reopened, &keys, winner);
}
