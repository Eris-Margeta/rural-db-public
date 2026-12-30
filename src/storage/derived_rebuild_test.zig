const std = @import("std");
const format = @import("grove_format.zig");
const maintenance = @import("grove_maintenance.zig").Codec(format);
const audit = @import("derived_rebuild.zig");
const receipts = @import("receipt_log.zig");
const Log = receipts.Format2(format);
const ix = maintenance.index;
const e = std.testing;
const a = e.allocator;
const io = e.io;
const Io = std.Io;

const identity: format.Format = .{ .store_id = @splat(1), .node = "local" };
const node_path = "log/local";
const time = "2026-01-02T03:04:05Z";
const effects = [_][]const u8{
    "{\"effect\":\"reserved\",\"units\":19}",
    "{\"effect\":\"spent\",\"units\":7}",
    "{\"effect\":\"returned\",\"units\":12}",
    "{\"effect\":\"closed\",\"units\":0}",
};

fn commit(dir: Io.Dir) !format.Commit {
    const node = try dir.openDir(io, node_path, .{ .follow_symlinks = false });
    defer node.close(io);
    return maintenance.meta.load(a, io, node, identity);
}

fn fixture(dir: Io.Dir, journal: *std.ArrayList(receipts.Receipt)) !void {
    const lock = try dir.createFile(io, "LOCK", .{ .exclusive = true, .lock = .exclusive });
    defer lock.close(io);
    const marker = try format.encodeFormat(a, identity);
    defer a.free(marker);
    try dir.writeFile(io, .{ .sub_path = "FORMAT", .data = marker });
    try dir.createDir(io, "log", .default_dir);
    try dir.writeFile(io, .{ .sub_path = "log/heads.bin", .data = &format.legacyRefusalSentinel() });
    try dir.createDir(io, node_path, .default_dir);
    try dir.createDir(io, "arena", .default_dir);
    const node = try dir.openDir(io, node_path, .{});
    defer node.close(io);
    const initial = try format.encodeCommitSlot(a, .{
        .store_id = identity.store_id,
        .node = identity.node,
        .generation = 1,
        .head = .{},
        .index = .{},
    });
    defer a.free(initial);
    try maintenance.meta.publish(io, node, initial, null);

    var log = try Log.open(a, io, dir, identity, .{ .segment_bytes = 215, .checkpoint_receipts = 0 });
    defer log.close();
    try journal.ensureUnusedCapacity(a, effects.len);
    for (effects, 1..) |body, seq| {
        const observed = try log.append(identity.node, "effect", time, body);
        journal.appendAssumeCapacity(observed);
        try e.expectEqual(seq, observed.seq);
        try e.expectEqualStrings(body, observed.body);
    }
    const selected = try commit(dir);
    defer selected.deinit(a);
    try e.expectError(error.LockUnavailable, audit.verify(a, io, dir, identity, selected.head));
}

fn authoritativeBytes(dir: Io.Dir, head: format.Boundary) ![32]u8 {
    var digest = std.crypto.hash.Blake3.init(.{});
    const node = try dir.openDir(io, node_path, .{ .follow_symlinks = false });
    defer node.close(io);
    for (1..@as(usize, head.segment) + 1) |seg| {
        var path: [14]u8 = undefined;
        const name = try std.fmt.bufPrint(&path, "seg-{d:0>6}.log", .{seg});
        const bytes = try node.readFileAlloc(io, name, a, .limited(4096));
        defer a.free(bytes);
        var length: [8]u8 = undefined;
        std.mem.writeInt(u64, &length, bytes.len, .little);
        digest.update(name);
        digest.update(&length);
        digest.update(bytes);
    }
    var hash: [32]u8 = undefined;
    digest.final(&hash);
    return hash;
}

fn readAll(dir: Io.Dir, acknowledged: []const receipts.Receipt) !void {
    var view = try Log.openReadOnly(a, io, dir, identity);
    defer view.close();
    try e.expectEqual(acknowledged.len, try view.head(identity.node));
    const actual = try view.read(a, identity.node, 1, acknowledged.len);
    defer receipts.freeReceipts(a, actual);
    try e.expectEqualDeep(acknowledged, actual);
}

fn mutateByte(dir: Io.Dir, path: []const u8, offset: u64) !void {
    const file = try dir.openFile(io, path, .{ .mode = .read_write, .follow_symlinks = false });
    defer file.close(io);
    var value: [1]u8 = undefined;
    try e.expectEqual(1, try file.readPositionalAll(io, &value, offset));
    value[0] ^= 0x80;
    try file.writePositionalAll(io, &value, offset);
    try file.sync(io);
}

const Defect = enum { omit_last, wrong_hash };

fn plantIndex(dir: Io.Dir, selected: format.Commit, defect: Defect) !void {
    // The test changes derived metadata alone. The authority still names the
    // last acknowledged receipt, with precisely the same hash and position.
    const node = try dir.openDir(io, node_path, .{ .follow_symlinks = false });
    defer node.close(io);
    var fs = try ix.Filesystem.init(io, dir, identity);
    var prior = try ix.Index.init(a, fs.reader(), identity, selected.index, 0);
    defer prior.deinit();
    var buffer: [effects.len]ix.Location = undefined;
    const rows = buffer[0..if (defect == .omit_last) effects.len - 1 else effects.len];
    for (rows, 1..) |*row, seq| row.* = try prior.lookup(seq);
    if (defect == .wrong_hash) rows[1].receipt_hash = rows[0].receipt_hash;
    var wrong = selected;
    wrong.generation += 1;
    wrong.index = try ix.extend(a, &fs, identity, .{}, rows);
    const raw = try format.encodeCommitSlot(a, wrong);
    defer a.free(raw);
    try maintenance.meta.publish(io, node, raw, null);
}

test "transaction derived rebuild restores every acknowledged effect and rejects an omitted index row" {
    var tmp = e.tmpDir(.{});
    defer tmp.cleanup();
    var acknowledged: std.ArrayList(receipts.Receipt) = .empty;
    defer {
        for (acknowledged.items) |row| receipts.freeReceipt(a, row);
        acknowledged.deinit(a);
    }
    try fixture(tmp.dir, &acknowledged);
    const before = try commit(tmp.dir);
    defer before.deinit(a);
    try e.expectEqual(effects.len, before.head.seq);
    try e.expect(before.head.segment > 1);
    try e.expectEqual(acknowledged.items[effects.len - 1].hash, before.head.hash);
    const authoritative = try authoritativeBytes(tmp.dir, before.head);

    var fs = try ix.Filesystem.init(io, tmp.dir, identity);
    var path: [112]u8 = undefined;
    try mutateByte(tmp.dir, try fs.pagePath(before.index.digest, &path), 0);
    try e.expectError(error.RebuiltIndexMismatch, audit.verify(a, io, tmp.dir, identity, before.head));

    const stats = try maintenance.rebuild(a, io, tmp.dir, true, .{});
    try e.expectEqual(1, stats.commit_replacements);
    try e.expectEqual(effects.len, stats.frames);
    const after = try commit(tmp.dir);
    defer after.deinit(a);
    try e.expectEqual(before.generation + 1, after.generation);
    try e.expectEqualDeep(before.head, after.head);
    try e.expectEqual(authoritative, try authoritativeBytes(tmp.dir, before.head));
    const full: audit.Summary = .{ .committed_frames = effects.len, .index_rows = effects.len, .nodes = 1 };
    try e.expectEqualDeep(full, try audit.verify(a, io, tmp.dir, identity, before.head));
    try readAll(tmp.dir, acknowledged.items);

    try plantIndex(tmp.dir, after, .omit_last);
    var general = try maintenance.checker.check(a, io, tmp.dir, .{});
    defer general.deinit();
    try e.expect(general.complete and general.clean);
    try e.expectEqual(effects.len, general.counts.committed_frames);
    try e.expectEqual(effects.len - 1, general.counts.index_rows);
    try e.expectError(error.IncompleteIndex, audit.verify(a, io, tmp.dir, identity, before.head));
    try e.expectError(error.AuthoritativeCutChanged, audit.verify(a, io, tmp.dir, identity, .{}));

    _ = try maintenance.rebuild(a, io, tmp.dir, true, .{});
    try e.expectEqualDeep(full, try audit.verify(a, io, tmp.dir, identity, before.head));
    try e.expectEqual(authoritative, try authoritativeBytes(tmp.dir, before.head));
    try readAll(tmp.dir, acknowledged.items);

    const full_commit = try commit(tmp.dir);
    defer full_commit.deinit(a);
    try plantIndex(tmp.dir, full_commit, .wrong_hash);
    var inconsistent = try maintenance.checker.check(a, io, tmp.dir, .{});
    defer inconsistent.deinit();
    try e.expect(inconsistent.complete and !inconsistent.clean);
    try e.expectEqual(effects.len, inconsistent.counts.committed_frames);
    try e.expectEqual(effects.len, inconsistent.counts.index_rows);
    const finding = inconsistent.first_failure orelse return error.MissingIndexMismatchFinding;
    try e.expectEqualStrings("index location/hash differs from source frame", finding.invariant);
    try e.expectError(error.RebuiltIndexMismatch, audit.verify(a, io, tmp.dir, identity, before.head));
    try e.expectEqual(authoritative, try authoritativeBytes(tmp.dir, before.head));
}

test "transaction derived rebuild refuses damaged authoritative history without rollback" {
    var tmp = e.tmpDir(.{});
    defer tmp.cleanup();
    var acknowledged: std.ArrayList(receipts.Receipt) = .empty;
    defer {
        for (acknowledged.items) |row| receipts.freeReceipt(a, row);
        acknowledged.deinit(a);
    }
    try fixture(tmp.dir, &acknowledged);
    const before = try commit(tmp.dir);
    defer before.deinit(a);
    try mutateByte(tmp.dir, node_path ++ "/seg-000001.log", @import("frame.zig").header_size);
    const damaged = try authoritativeBytes(tmp.dir, before.head);

    try e.expectError(error.Corrupt, maintenance.rebuild(a, io, tmp.dir, true, .{}));
    try e.expectError(error.RebuiltIndexMismatch, audit.verify(a, io, tmp.dir, identity, before.head));
    const retained = try commit(tmp.dir);
    defer retained.deinit(a);
    try e.expect(format.checkpointMatches(before, retained));
    try e.expectEqualDeep(before.index, retained.index);
    try e.expectEqual(damaged, try authoritativeBytes(tmp.dir, before.head));
}

test "RU-19 offline replay refuses a false million-row mark within a small working budget" {
    var tmp = e.tmpDir(.{});
    defer tmp.cleanup();
    var acknowledged: std.ArrayList(receipts.Receipt) = .empty;
    defer {
        for (acknowledged.items) |row| receipts.freeReceipt(a, row);
        acknowledged.deinit(a);
    }
    try fixture(tmp.dir, &acknowledged);
    var selected = try commit(tmp.dir);
    defer selected.deinit(a);
    const original = try Log.inspect(a, io, tmp.dir, identity);
    defer original.deinit(a);
    try e.expectEqual(effects.len, original.rows.len);
    // A valid envelope and plausible index boundary do not prove that the
    // claimed rows exist. Never allocate the whole claimed index up front.
    selected.generation += 1;
    selected.head.seq = 1_000_000;
    selected.index.boundary = selected.head;
    const raw = try format.encodeCommitSlot(a, selected);
    defer a.free(raw);
    const node = try tmp.dir.openDir(io, node_path, .{ .follow_symlinks = false });
    defer node.close(io);
    try maintenance.meta.publish(io, node, raw, null);
    const claimed = try commit(tmp.dir);
    defer claimed.deinit(a);
    try e.expectEqual(selected.head.seq, claimed.head.seq);
    var memory: [256 * 1024]u8 = undefined;
    var bounded = std.heap.FixedBufferAllocator.init(&memory);
    try e.expectError(error.Corrupt, Log.inspect(bounded.allocator(), io, tmp.dir, identity));
}

test "RU-19 offline replay grows past a full block and returns every verified row" {
    var tmp = e.tmpDir(.{});
    defer tmp.cleanup();
    var acknowledged: std.ArrayList(receipts.Receipt) = .empty;
    defer {
        for (acknowledged.items) |row| receipts.freeReceipt(a, row);
        acknowledged.deinit(a);
    }
    try fixture(tmp.dir, &acknowledged);
    {
        const lock = try tmp.dir.openFile(io, "LOCK", .{ .lock = .exclusive });
        defer lock.close(io);
        var log = try Log.open(a, io, tmp.dir, identity, .{ .checkpoint_receipts = 0 });
        defer log.close();
        try acknowledged.ensureTotalCapacity(a, 39);
        while (acknowledged.items.len < 39) {
            acknowledged.appendAssumeCapacity(try log.append(identity.node, "effect", time, effects[0]));
        }
    }
    const cut = try Log.inspect(a, io, tmp.dir, identity);
    defer cut.deinit(a);
    try e.expectEqual(acknowledged.items.len, cut.rows.len);
    for (acknowledged.items, cut.rows) |observed, indexed| {
        try e.expectEqual(observed.seq, indexed.seq);
        try e.expectEqual(observed.hash, indexed.receipt_hash);
    }
}
