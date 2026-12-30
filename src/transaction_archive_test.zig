const std = @import("std");
const tx = @import("storage/transaction_commit.zig");
const arena = @import("storage/arena.zig");
const archive = @import("storage/transaction_checkpoint_archive.zig");
const retention = @import("storage/transaction_retention.zig");
const e = std.testing;
const a = e.allocator;
const io = e.io;
const t = tx.types;

const scope: t.Scope = .{ .store_id = @splat(101), .tenant_id = @splat(102), .domain_id = @splat(103) };
const config: tx.Config = .{ .scope = scope, .epoch = 7, .authority = @splat(104), .max_replies = 16 };
const access: tx.Access = .{ .scope = scope, .epoch = config.epoch, .authority = config.authority, .client = @splat(105), .read = true, .write = true, .maintain = true };
const policy: t.Digest = @splat(106);
const limits: tx.RetentionLimits = .{ .objects = 10_000, .bytes = 16 << 20 };
const work: tx.WorkBudget = .{ .visits = 5000, .bytes = 8 << 20 };
const original_key = "archive/archived";
const tail_key = "archive/tail";
const original_value = "historical value and reply retained by an independent archive pin";

const Receipt = struct {
    query: t.Resolve,
    outcome_hash: t.Hash,
    generation: u64,
    outcome: [256]u8,
    len: usize,

    fn expect(self: Receipt, store: *tx.Store) !void {
        const result = (try store.resolve(access, self.query)) orelse return error.TestMissingReply;
        defer result.deinit(a);
        try e.expect(result.replayed);
        try e.expectEqual(self.generation, result.generation);
        try e.expectEqualSlices(u8, self.outcome[0..self.len], result.bytes);
    }
};

fn write(store: *tx.Store, serial: u64, key: []const u8, value: []const u8) !Receipt {
    const addr = try store.stage(access, value);
    const q: t.Commit = .{
        .scope = scope,
        .epoch = access.epoch,
        .client = access.client,
        .serial = serial,
        .expected = &.{.{ .key = key, .generation = 0 }},
        .writes = &.{.{ .key = key, .address = addr }},
        .reply = addr,
    };
    const request = try tx.wire.encode(a, .{ .commit = q });
    defer a.free(request);
    const result = try store.commit(access, q);
    defer result.deinit(a);
    try e.expect(!result.replayed);
    const outcome_hash = store.head.outcome orelse return error.TestMissingOutcome;
    try e.expectEqual(arena.blake3Multihash(result.bytes), outcome_hash);
    try e.expect(!std.meta.eql(addr, outcome_hash));
    var outcome: [256]u8 = undefined;
    if (result.bytes.len > outcome.len) return error.TestOversizedOutcome;
    @memcpy(outcome[0..result.bytes.len], result.bytes);
    return .{
        .query = .{ .scope = scope, .client = access.client, .serial = serial, .digest = tx.wire.digest(request) },
        .outcome_hash = outcome_hash,
        .generation = result.generation,
        .outcome = outcome,
        .len = result.bytes.len,
    };
}

const Saved = struct {
    pin: archive.Pin,
    name: archive.Name,
    footprint: tx.RetentionLimits,
    receipt: Receipt,
};

fn fixture(parent: std.Io.Dir, leaf: []const u8, value: []const u8) !Saved {
    try tx.create(a, io, parent, leaf, config, &.{});
    const receipt = blk: {
        var store = try tx.open(a, io, parent, leaf, config);
        defer store.close();
        const first = try write(&store, 1, original_key, value);
        _ = try store.checkpoint(access, .{ .scope = scope, .generation = store.head.generation });
        break :blk first;
    };
    const keeper = try tx.certifyCheckpoint(a, io, parent, leaf, config, policy, limits);
    defer keeper.release();
    return .{ .pin = keeper.checkpoint(), .name = keeper.archiveName(), .footprint = keeper.stats(), .receipt = receipt };
}

fn restore(parent: std.Io.Dir, leaf: []const u8, pin: archive.Pin, caps: tx.RetentionLimits) !*tx.Keeper {
    return tx.restoreCheckpoint(a, io, parent, leaf, config, policy, pin, caps);
}

fn certified(parent: std.Io.Dir, leaf: []const u8, keeper: *tx.Keeper) !tx.Store {
    var usage: tx.WorkUsage = undefined;
    var store = try tx.openCertified(a, io, parent, leaf, config, .{ .keeper = keeper, .policy = policy, .max_tail = 2, .limits = work }, &usage);
    errdefer store.close();
    try e.expectEqualDeep(tx.WorkBudget{ .visits = 0, .bytes = 0 }, usage.full_replay);
    return store;
}

fn flipByte(file: std.Io.File, offset: u64) !void {
    var byte: [1]u8 = undefined;
    try e.expectEqual(1, try file.readPositionalAll(io, &byte, offset));
    byte[0] ^= 0x80;
    try file.writePositionalAll(io, &byte, offset);
}

fn flipLast(file: std.Io.File) !void {
    try flipByte(file, (try file.stat(io)).size - 1);
}

test "transaction certified archive restores a missing primary reply and continues writing" {
    var tmp = e.tmpDir(.{});
    defer tmp.cleanup();
    const leaf = "cold-keeper";
    const saved = try fixture(tmp.dir, leaf, original_value);
    {
        const dir = try tmp.dir.openDir(io, leaf, .{});
        defer dir.close(io);
        const data = try dir.openDir(io, "arena", .{});
        defer data.close(io);
        const name = arena.hexName(saved.receipt.outcome_hash);
        const path = name[4..6].* ++ "/" ++ name;
        try data.deleteFile(io, path);
        try e.expectError(error.FileNotFound, data.statFile(io, path, .{}));
    }
    try e.expectError(error.Corrupt, tx.open(a, io, tmp.dir, leaf, config));

    const keeper = try restore(tmp.dir, leaf, saved.pin, saved.footprint);
    var held = true;
    defer if (held) keeper.release();
    try e.expectEqual(saved.pin, keeper.checkpoint());
    try e.expectEqual(saved.name, keeper.archiveName());
    try e.expectEqualDeep(saved.footprint, keeper.stats());
    var store = try certified(tmp.dir, leaf, keeper);
    defer store.close();
    keeper.release();
    held = false;
    try saved.receipt.expect(&store);
    const next = try write(&store, 2, tail_key, "fresh commit after recovering the retained outcome");
    try e.expectEqual(3, next.generation);
    try next.expect(&store);
    try saved.receipt.expect(&store);
}

test "transaction certified archive refuses same-size corruption and truncation" {
    var tmp = e.tmpDir(.{});
    defer tmp.cleanup();
    const leaf = "damage";
    const saved = try fixture(tmp.dir, leaf, original_value);
    const dir = try tmp.dir.openDir(io, leaf, .{});
    defer dir.close(io);
    const pristine = try dir.readFileAlloc(io, &saved.name, a, .limited(16 << 20));
    defer a.free(pristine);
    {
        const file = try dir.openFile(io, &saved.name, .{ .mode = .read_write });
        defer file.close(io);
        try flipLast(file);
        try e.expectEqual(pristine.len, (try file.stat(io)).size);
    }
    try e.expectError(error.Corrupt, restore(tmp.dir, leaf, saved.pin, limits));
    try dir.writeFile(io, .{ .sub_path = &saved.name, .data = pristine[0 .. pristine.len - 1] });
    try e.expectError(error.Corrupt, restore(tmp.dir, leaf, saved.pin, limits));
    try dir.writeFile(io, .{ .sub_path = &saved.name, .data = pristine });
    const corrected = try restore(tmp.dir, leaf, saved.pin, limits);
    defer corrected.release();
}

test "transaction certified archive restores blobs across batched read boundaries" {
    var tmp = e.tmpDir(.{});
    defer tmp.cleanup();
    const leaf = "batched-reads";
    const window = 64 << 10;
    const lengths = [_]usize{ window - 1, window, window + 1, 2 * window + 19 };
    const keys = [_][]const u8{ "archive/below", "archive/exact", "archive/above", "archive/multi" };
    const buffer = try a.alloc(u8, lengths[lengths.len - 1]);
    defer a.free(buffer);
    for (buffer, 0..) |*byte, i| byte.* = @truncate(i ^ (i >> 8) ^ (i >> 16));

    try tx.create(a, io, tmp.dir, leaf, config, &.{});
    var receipts: [lengths.len]Receipt = undefined;
    {
        var store = try tx.open(a, io, tmp.dir, leaf, config);
        defer store.close();
        for (keys, lengths, &receipts, 1..) |key, len, *receipt, serial| {
            buffer[0] = @intCast(serial);
            receipt.* = try write(&store, serial, key, buffer[0..len]);
        }
        _ = try store.checkpoint(access, .{ .scope = scope, .generation = store.head.generation });
    }
    const pin, const name, const footprint = blk: {
        const keeper = try tx.certifyCheckpoint(a, io, tmp.dir, leaf, config, policy, limits);
        defer keeper.release();
        break :blk .{ keeper.checkpoint(), keeper.archiveName(), keeper.stats() };
    };
    {
        const repeated = try tx.certifyCheckpoint(a, io, tmp.dir, leaf, config, policy, footprint);
        defer repeated.release();
        try e.expectEqual(pin, repeated.checkpoint());
    }
    {
        const keeper = try restore(tmp.dir, leaf, pin, footprint);
        defer keeper.release();
        var store = try certified(tmp.dir, leaf, keeper);
        defer store.close();
        try e.expectEqual(lengths.len + 1, store.head.generation);
        for (lengths, receipts, 1..) |len, receipt, serial| {
            buffer[0] = @intCast(serial);
            const value = buffer[0..len];
            const exact = keeper.snapshot().lookup(arena.blake3Multihash(value)) orelse return error.TestMissingPayload;
            try e.expectEqualSlices(u8, value, exact);
            try receipt.expect(&store);
        }
    }

    const dir = try tmp.dir.openDir(io, leaf, .{});
    defer dir.close(io);
    const file = try dir.openFile(io, &name, .{ .mode = .read_write });
    defer file.close(io);
    const length = (try file.stat(io)).size;
    // The archive has an independently admitted fixed header. Exercise
    // both the file boundary and the first body reader refill.
    const first_refill = "RURALRP1".len + tx.checkpoint_image.size + 16 + window;
    for ([_]u64{ window - 1, window, first_refill - 1, first_refill, length - 1 }) |offset| {
        try flipByte(file, offset);
        try e.expectError(error.Corrupt, restore(tmp.dir, leaf, pin, footprint));
        try e.expectError(error.Corrupt, tx.certifyCheckpoint(a, io, tmp.dir, leaf, config, policy, footprint));
        try flipByte(file, offset);
    }
    const corrected = try restore(tmp.dir, leaf, pin, footprint);
    defer corrected.release();
}

test "transaction certified archive enforces exact limits and the independent pin" {
    var tmp = e.tmpDir(.{});
    defer tmp.cleanup();
    const leaf = "budget-and-pin";
    const saved = try fixture(tmp.dir, leaf, original_value);
    try e.expect(saved.footprint.objects > 0 and saved.footprint.bytes > 0);
    try e.expectError(error.RetentionLimit, restore(tmp.dir, leaf, saved.pin, .{ .objects = saved.footprint.objects - 1, .bytes = saved.footprint.bytes }));
    try e.expectError(error.RetentionLimit, restore(tmp.dir, leaf, saved.pin, .{ .objects = saved.footprint.objects, .bytes = saved.footprint.bytes - 1 }));
    const exact = try restore(tmp.dir, leaf, saved.pin, saved.footprint);
    defer exact.release();
    try e.expectEqualDeep(saved.footprint, exact.stats());

    var damaged_pin = saved.pin;
    damaged_pin[damaged_pin.len - 1] ^= 1;
    try e.expectError(error.Corrupt, restore(tmp.dir, leaf, damaged_pin, limits));
    var altered = try tx.checkpoint_image.Image.decode(&saved.pin);
    altered.authority[0] ^= 1;
    const wrong_pin = try altered.encode();
    const dir = try tmp.dir.openDir(io, leaf, .{});
    defer dir.close(io);
    try dir.copyFile(&saved.name, dir, &archive.name(&wrong_pin), io, .{});
    try e.expectError(error.Corrupt, restore(tmp.dir, leaf, wrong_pin, limits));
}

test "transaction certified archive rejects an authentic extra object absent from replay" {
    var tmp = e.tmpDir(.{});
    defer tmp.cleanup();
    const leaf = "extra-record";
    const saved = try fixture(tmp.dir, leaf, original_value);
    const extra = "valid content address with no role in the certified transaction history";
    const extra_hash = arena.blake3Multihash(extra);
    var builder = retention.Builder.init(a, .{ .objects = saved.footprint.objects + 1, .bytes = saved.footprint.bytes + extra.len });
    defer builder.deinit();
    {
        const keeper = try restore(tmp.dir, leaf, saved.pin, limits);
        defer keeper.release();
        const retained = keeper.snapshot();
        try e.expect(retained.lookup(extra_hash) == null);
        var i: usize = 0;
        while (retained.at(i)) |object| : (i += 1) try builder.put(object.hash, object.bytes);
    }
    try builder.put(extra_hash, extra);
    const enlarged = try builder.finish();
    defer enlarged.release();
    const dir = try tmp.dir.openDir(io, leaf, .{});
    defer dir.close(io);
    try dir.deleteFile(io, &saved.name);
    const backing = try archive.save(io, dir, &saved.pin, enlarged);
    defer backing.close(io);
    try e.expectError(error.CheckpointMismatch, restore(tmp.dir, leaf, saved.pin, limits));
}

test "transaction certified archive repeated certification preserves exact existing custody" {
    var tmp = e.tmpDir(.{});
    defer tmp.cleanup();
    const leaf = "repeat-install";
    const saved = try fixture(tmp.dir, leaf, original_value);
    const dir = try tmp.dir.openDir(io, leaf, .{});
    defer dir.close(io);
    const before = try dir.statFile(io, &saved.name, .{ .follow_symlinks = false });
    {
        const repeated = try tx.certifyCheckpoint(a, io, tmp.dir, leaf, config, policy, saved.footprint);
        defer repeated.release();
        try e.expectEqual(saved.pin, repeated.checkpoint());
        try e.expectEqual(saved.name, repeated.archiveName());
        const after = try dir.statFile(io, &saved.name, .{ .follow_symlinks = false });
        try e.expectEqual(before.inode, after.inode);
        try e.expectEqual(before.size, after.size);
    }
    const file = try dir.openFile(io, &saved.name, .{ .mode = .read_write });
    defer file.close(io);
    try flipLast(file);
    try e.expectError(error.Corrupt, tx.certifyCheckpoint(a, io, tmp.dir, leaf, config, policy, limits));
    try e.expectError(error.Corrupt, restore(tmp.dir, leaf, saved.pin, limits));
    try e.expectEqual(before.inode, (try dir.statFile(io, &saved.name, .{ .follow_symlinks = false })).inode);
}

test "transaction certified archive refuses missing redirected and foreign backing" {
    var tmp = e.tmpDir(.{});
    defer tmp.cleanup();
    const leaf = "expected-domain";
    const foreign_leaf = "other-domain";
    const saved = try fixture(tmp.dir, leaf, original_value);
    const foreign = try fixture(tmp.dir, foreign_leaf, "a different checkpoint with different complete closure");
    try e.expect(!std.mem.eql(u8, &saved.pin, &foreign.pin));
    const dir = try tmp.dir.openDir(io, leaf, .{});
    defer dir.close(io);
    const foreign_dir = try tmp.dir.openDir(io, foreign_leaf, .{});
    defer foreign_dir.close(io);
    try dir.rename(&saved.name, dir, "saved-archive", io);
    try e.expectError(error.FileNotFound, restore(tmp.dir, leaf, saved.pin, limits));
    try dir.symLink(io, "saved-archive", &saved.name, .{});
    try e.expectError(error.Corrupt, restore(tmp.dir, leaf, saved.pin, limits));
    try dir.deleteFile(io, &saved.name);
    try foreign_dir.copyFile(&foreign.name, dir, &saved.name, io, .{});
    try e.expectError(error.Corrupt, restore(tmp.dir, leaf, saved.pin, limits));
}

fn liveFault(comptime leaf: []const u8, mutation: bool) !void {
    var tmp = e.tmpDir(.{});
    defer tmp.cleanup();
    const saved = try fixture(tmp.dir, leaf, original_value);
    const keeper = try restore(tmp.dir, leaf, saved.pin, limits);
    defer keeper.release();
    var store = try certified(tmp.dir, leaf, keeper);
    defer store.close();
    try saved.receipt.expect(&store);
    const selected = store.directory.slot;
    if (mutation) {
        const file = try store.directory.dir.openFile(io, &saved.name, .{ .mode = .read_write });
        defer file.close(io);
        try flipLast(file);
        try file.setTimestamps(io, .{ .modify_timestamp = .{ .new = .zero } });
    } else {
        try store.directory.dir.deleteFile(io, &saved.name);
    }
    try e.expectError(error.CheckpointUnavailable, store.resolve(access, saved.receipt.query));
    try e.expectError(error.OutcomeUnknown, store.stage(access, "fenced work"));
    try e.expectEqualDeep(selected, store.directory.slot);
}

test "transaction certified archive live same-size mutation fences the restored store" {
    try liveFault("active-mutated", true);
}

test "transaction certified archive live unlink fences the restored store" {
    try liveFault("active-unlinked", false);
}
