const std = @import("std");
const tx = @import("storage/transaction_commit.zig");
const arena = @import("storage/arena.zig");
const archive = @import("storage/transaction_checkpoint_archive.zig");
const retention = @import("storage/transaction_retention.zig");
const slots = @import("storage/transaction_slots.zig");
const loose = @import("storage/transaction_loose.zig");

const e = std.testing;
const a = e.allocator;
const io = e.io;
const t = tx.types;
const scope: t.Scope = .{ .store_id = @splat(111), .tenant_id = @splat(112), .domain_id = @splat(113) };
const config: tx.Config = .{ .scope = scope, .epoch = 7, .authority = @splat(114), .max_replies = 16 };
const access: tx.Access = .{ .scope = scope, .authority = config.authority, .epoch = config.epoch, .client = @splat(115), .read = true, .write = true, .maintain = true };
const policy: t.Digest = @splat(116);
const limits: tx.RetentionLimits = .{ .objects = 10_000, .bytes = 16 << 20 };
const work: tx.WorkBudget = .{ .visits = 5000, .bytes = 8 << 20 };
const no_work: tx.WorkBudget = .{ .visits = 0, .bytes = 0 };

const Receipt = struct {
    query: t.Resolve,
    hash: t.Hash,
    generation: u64,
    outcome: [256]u8,
    len: usize,

    fn check(self: Receipt, store: *tx.Store) !void {
        const result = (try store.resolve(access, self.query)) orelse return error.MissingFixtureReceipt;
        defer result.deinit(a);
        try e.expect(result.replayed);
        try e.expectEqual(self.generation, result.generation);
        try e.expectEqualSlices(u8, self.outcome[0..self.len], result.bytes);
    }
};

fn write(store: *tx.Store, serial: u64, key: []const u8, value: []const u8) !Receipt {
    const hash = try store.stage(access, value);
    const q: t.Commit = .{
        .scope = scope,
        .epoch = access.epoch,
        .client = access.client,
        .serial = serial,
        .expected = &.{.{ .key = key, .generation = 0 }},
        .writes = &.{.{ .key = key, .address = hash }},
        .reply = hash,
    };
    const request = try tx.wire.encode(a, .{ .commit = q });
    defer a.free(request);
    const result = try store.commit(access, q);
    defer result.deinit(a);
    try e.expect(!result.replayed);
    var outcome: [256]u8 = undefined;
    try e.expect(result.bytes.len <= outcome.len);
    @memcpy(outcome[0..result.bytes.len], result.bytes);
    return .{
        .query = .{ .scope = scope, .client = access.client, .serial = serial, .digest = tx.wire.digest(request) },
        .hash = arena.blake3Multihash(result.bytes),
        .generation = result.generation,
        .outcome = outcome,
        .len = result.bytes.len,
    };
}

fn checkpoint(store: *tx.Store) !tx.Checkpoint {
    return store.checkpoint(access, .{ .scope = scope, .generation = store.head.generation });
}

const Fixture = struct {
    receipt: Receipt,
    cut: tx.Checkpoint,
};

fn build(parent: std.Io.Dir, leaf: []const u8, value: []const u8) !Fixture {
    try tx.create(a, io, parent, leaf, config, &.{});
    var store = try tx.open(a, io, parent, leaf, config);
    defer store.close();
    const receipt = try write(&store, 1, "handoff/base", value);
    return .{ .receipt = receipt, .cut = try checkpoint(&store) };
}

fn scratch(parent: std.Io.Dir) !std.Io.Dir {
    try parent.createDir(io, "private-scratch", .fromMode(0o700));
    return parent.openDir(io, "private-scratch", .{ .iterate = true });
}

fn lend(parent: std.Io.Dir, leaf: []const u8, private_dir: std.Io.Dir) !*tx.Handoff {
    const keeper = try tx.certifyCheckpoint(a, io, parent, leaf, config, policy, limits);
    defer keeper.release();
    return tx.lendCheckpoint(a, io, parent, leaf, config, keeper, private_dir);
}

fn openHandoff(parent: std.Io.Dir, leaf: []const u8, handoff: *tx.Handoff, budget: tx.WorkBudget, usage: *tx.WorkUsage) !tx.Store {
    return tx.openHandoff(a, io, parent, leaf, config, .{
        .handoff = handoff,
        .policy = policy,
        .max_tail = 3,
        .limits = budget,
    }, usage);
}

fn adopt(parent: std.Io.Dir, leaf: []const u8, handoff: *tx.Handoff) !*tx.Handoff {
    return tx.adoptCheckpoint(a, io, parent, leaf, config, policy, handoff.ticket(), handoff.file(), handoff.stats());
}

fn refuseAdopt(attempt: anyerror!*tx.Handoff) !void {
    if (attempt) |unexpected| {
        unexpected.release();
        return error.UnexpectedHandoffAdoption;
    } else |_| {}
}

fn refuseOpen(attempt: anyerror!tx.Store) !void {
    if (attempt) |unexpected| {
        var store = unexpected;
        store.close();
        return error.UnexpectedHandoffOpen;
    } else |_| {}
}

fn expectNoFullReplay(usage: tx.WorkUsage) !void {
    try e.expectEqualDeep(no_work, usage.full_replay);
    try e.expect(usage.exhausted_in == null);
}

fn removePrimary(parent: std.Io.Dir, leaf: []const u8, hash: t.Hash) !void {
    const dir = try parent.openDir(io, leaf, .{});
    defer dir.close(io);
    const data = try dir.openDir(io, "arena", .{});
    defer data.close(io);
    const name = arena.hexName(hash);
    const path = name[4..6].* ++ "/" ++ name;
    try data.deleteFile(io, path);
    try e.expectError(error.FileNotFound, data.statFile(io, path, .{}));
}

test "transaction handoff transfers custody, recovers a missing reply, and renews after bounded writes" {
    var tmp = e.tmpDir(.{});
    defer tmp.cleanup();
    const leaf = "handoff-cold";
    const base = try build(tmp.dir, leaf, "original committed value");
    const private_dir = try scratch(tmp.dir);
    defer private_dir.close(io);

    const archive_name, const original = blk: {
        const keeper = try tx.certifyCheckpoint(a, io, tmp.dir, leaf, config, policy, limits);
        defer keeper.release();
        const handoff = try tx.lendCheckpoint(a, io, tmp.dir, leaf, config, keeper, private_dir);
        break :blk .{ keeper.archiveName(), handoff };
    };
    var original_held = true;
    defer if (original_held) original.release();
    const backing = original.file();
    const stat = try backing.stat(io);
    try e.expectEqual(.file, stat.kind);
    try e.expectEqual(0, stat.nlink);
    try e.expect(stat.size > 0);
    var files = private_dir.iterate();
    try e.expect((try files.next(io)) == null);
    var first: [1]u8 = undefined;
    try e.expectEqual(1, try backing.readPositionalAll(io, &first, 0));
    try e.expectError(error.NotOpenForWriting, backing.writePositionalAll(io, &first, 0));

    try removePrimary(tmp.dir, leaf, base.receipt.hash);
    try e.expectError(error.Corrupt, tx.open(a, io, tmp.dir, leaf, config));
    const adopted = try adopt(tmp.dir, leaf, original);
    var adopted_held = true;
    defer if (adopted_held) adopted.release();
    try e.expectEqualDeep(original.stats(), adopted.stats());
    original.release();
    original_held = false;

    var usage: tx.WorkUsage = undefined;
    const tail = blk: {
        var store = try openHandoff(tmp.dir, leaf, adopted, work, &usage);
        defer store.close();
        try expectNoFullReplay(usage);
        try e.expectEqual(base.cut.generation, store.head.generation);
        try base.receipt.check(&store);
        break :blk try write(&store, 2, "handoff/tail", "added through the adopted handoff");
    };
    const latest, const new_cut = blk: {
        var store = try openHandoff(tmp.dir, leaf, adopted, work, &usage);
        defer store.close();
        try expectNoFullReplay(usage);
        try e.expect(usage.checkpoint_replay.visits > 0);
        try e.expectEqual(tail.generation, store.head.generation);
        try base.receipt.check(&store);
        try tail.check(&store);
        const latest = try write(&store, 3, "handoff/latest", "added after reopening the same handoff");
        const new_cut = try checkpoint(&store);
        try e.expectEqual(base.cut.generation + 3, new_cut.generation);
        try e.expectError(error.CheckpointTailExceeded, store.stage(access, "beyond the handoff horizon"));
        break :blk .{ latest, new_cut };
    };
    const renewed = try tx.renewHandoff(a, io, tmp.dir, leaf, config, policy, limits, adopted);
    defer renewed.release();

    const next = try tx.lendCheckpoint(a, io, tmp.dir, leaf, config, renewed, private_dir);
    var next_held = true;
    defer if (next_held) next.release();
    adopted.release();
    adopted_held = false;
    const dir = try tmp.dir.openDir(io, leaf, .{});
    defer dir.close(io);
    try dir.deleteFile(io, &archive_name);

    var store = try openHandoff(tmp.dir, leaf, next, work, &usage);
    defer store.close();
    next.release();
    next_held = false;
    try expectNoFullReplay(usage);
    try e.expectEqual(new_cut.generation, store.head.generation);
    try base.receipt.check(&store);
    try tail.check(&store);
    try latest.check(&store);
}

test "transaction handoff rejects altered tickets and descriptors, stale floors and inadequate limits" {
    var tmp = e.tmpDir(.{});
    defer tmp.cleanup();
    const leaf = "handoff-admission";
    const base = try build(tmp.dir, leaf, "value covered by the ticket");
    const private_dir = try scratch(tmp.dir);
    defer private_dir.close(io);
    const issued = try lend(tmp.dir, leaf, private_dir);
    defer issued.release();
    const ticket = issued.ticket();
    const file = issued.file();
    const footprint = issued.stats();

    inline for (.{ "pin", "stamp", "seal", "witness" }) |field| {
        var altered = ticket;
        @field(altered, field)[0] ^= 1;
        try refuseAdopt(tx.adoptCheckpoint(a, io, tmp.dir, leaf, config, policy, altered, file, limits));
    }
    const wrong_store = "handoff-other";
    _ = try build(tmp.dir, wrong_store, "a different retained reply");
    const other = try lend(tmp.dir, wrong_store, private_dir);
    defer other.release();
    try refuseAdopt(tx.adoptCheckpoint(a, io, tmp.dir, leaf, config, policy, ticket, other.file(), limits));

    // Re-present a same-size index with one changed byte as an unlinked RO file.
    const index = try a.alloc(u8, @intCast((try file.stat(io)).size));
    defer a.free(index);
    try e.expect(index.len > 0);
    try e.expectEqual(index.len, try file.readPositionalAll(io, index, 0));
    index[index.len - 1] ^= 1;
    try private_dir.writeFile(io, .{ .sub_path = "altered-index", .data = index });
    const corrupt_index = try private_dir.openFile(io, "altered-index", .{ .mode = .read_only });
    defer corrupt_index.close(io);
    try private_dir.deleteFile(io, "altered-index");
    try refuseAdopt(tx.adoptCheckpoint(a, io, tmp.dir, leaf, config, policy, ticket, corrupt_index, limits));

    var wrong_policy = policy;
    wrong_policy[0] ^= 1;
    try e.expectError(error.CheckpointPolicyMismatch, tx.adoptCheckpoint(a, io, tmp.dir, leaf, config, wrong_policy, ticket, file, limits));
    var floored = config;
    floored.minimum_generation = base.cut.generation + 1;
    try e.expectError(error.StaleGeneration, tx.adoptCheckpoint(a, io, tmp.dir, leaf, floored, policy, ticket, file, limits));
    try e.expect(footprint.objects > 0 and footprint.bytes > 0);
    try e.expectError(error.RetentionLimit, tx.adoptCheckpoint(a, io, tmp.dir, leaf, config, policy, ticket, file, .{
        .objects = footprint.objects - 1,
        .bytes = footprint.bytes,
    }));
    try e.expectError(error.RetentionLimit, tx.adoptCheckpoint(a, io, tmp.dir, leaf, config, policy, ticket, file, .{
        .objects = footprint.objects,
        .bytes = footprint.bytes - 1,
    }));

    const adopted = try adopt(tmp.dir, leaf, issued);
    defer adopted.release();
    var usage: tx.WorkUsage = undefined;
    try e.expectError(error.StaleGeneration, tx.openHandoff(a, io, tmp.dir, leaf, floored, .{
        .handoff = adopted,
        .policy = policy,
        .max_tail = 3,
        .limits = work,
    }, &usage));
    try expectNoFullReplay(usage);
    try e.expectError(error.CheckpointPolicyMismatch, tx.openHandoff(a, io, tmp.dir, leaf, config, .{
        .handoff = adopted,
        .policy = wrong_policy,
        .max_tail = 3,
        .limits = work,
    }, &usage));
    try expectNoFullReplay(usage);
    try e.expectError(error.ReopenBudgetExceeded, openHandoff(tmp.dir, leaf, adopted, no_work, &usage));
    try e.expectEqualDeep(no_work, usage.full_replay);
    try e.expect(usage.exhausted_in != null and usage.exhausted_in.? != .full_replay);
    var opened = try openHandoff(tmp.dir, leaf, adopted, work, &usage);
    defer opened.close();
    try expectNoFullReplay(usage);
    try base.receipt.check(&opened);
}

test "transaction handoff rechecks a same-generation alternate branch after adoption" {
    var tmp = e.tmpDir(.{});
    defer tmp.cleanup();
    const leaf = "handoff-original-branch";
    const fork_leaf = "handoff-alternate-branch";
    const base = try build(tmp.dir, leaf, "original branch value");
    const fork = try build(tmp.dir, fork_leaf, "alternate branch value");
    try e.expectEqual(base.cut.generation, fork.cut.generation);
    try e.expect(!std.mem.eql(u8, &base.cut.root, &fork.cut.root));

    const private_dir = try scratch(tmp.dir);
    defer private_dir.close(io);
    const issued = try lend(tmp.dir, leaf, private_dir);
    defer issued.release();
    const adopted = try adopt(tmp.dir, leaf, issued);
    defer adopted.release();

    // Replace the selected history while leaving the archive inode in place.
    {
        const destination = try tmp.dir.openDir(io, leaf, .{});
        defer destination.close(io);
        const source = try tmp.dir.openDir(io, fork_leaf, .{});
        defer source.close(io);
        try destination.rename("arena", destination, "original-arena", io);
        try source.rename("arena", destination, "arena", io);
        for (slots.names) |name| try source.copyFile(name, destination, name, io, .{ .replace = true });
    }
    {
        var ordinary = try tx.open(a, io, tmp.dir, leaf, config);
        defer ordinary.close();
        try e.expectEqual(fork.cut.root, ordinary.directory.slot.descriptor);
        try fork.receipt.check(&ordinary);
    }
    var usage: tx.WorkUsage = undefined;
    try refuseOpen(openHandoff(tmp.dir, leaf, adopted, work, &usage));
    try expectNoFullReplay(usage);
}

test "transaction handoff fences a live store after archive withdrawal" {
    var tmp = e.tmpDir(.{});
    defer tmp.cleanup();
    const leaf = "handoff-withdrawn";
    const base = try build(tmp.dir, leaf, "reply stored before withdrawal");
    const private_dir = try scratch(tmp.dir);
    defer private_dir.close(io);
    const name, const issued = blk: {
        const keeper = try tx.certifyCheckpoint(a, io, tmp.dir, leaf, config, policy, limits);
        defer keeper.release();
        break :blk .{ keeper.archiveName(), try tx.lendCheckpoint(a, io, tmp.dir, leaf, config, keeper, private_dir) };
    };
    defer issued.release();
    const adopted = try adopt(tmp.dir, leaf, issued);
    var adopted_held = true;
    defer if (adopted_held) adopted.release();
    var usage: tx.WorkUsage = undefined;
    {
        var store = try openHandoff(tmp.dir, leaf, adopted, work, &usage);
        defer store.close();
        adopted.release();
        adopted_held = false;
        try expectNoFullReplay(usage);
        try base.receipt.check(&store);
        const selected = store.directory.slot;
        try store.directory.dir.deleteFile(io, &name);
        try e.expectError(error.CheckpointUnavailable, store.resolve(access, base.receipt.query));
        try e.expect(store.fenced);
        try e.expectError(error.OutcomeUnknown, store.stage(access, "fenced writer"));
        try e.expectEqualDeep(selected, store.directory.slot);
    }
    try refuseAdopt(tx.adoptCheckpoint(a, io, tmp.dir, leaf, config, policy, issued.ticket(), issued.file(), limits));
    try refuseOpen(openHandoff(tmp.dir, leaf, issued, work, &usage));
    try expectNoFullReplay(usage);
}

test "transaction handoff restores canonical escrow from a pin with a missing loose prefix" {
    var tmp = e.tmpDir(.{});
    defer tmp.cleanup();
    const leaf = "handoff-cold-archive";
    const value = try a.alloc(u8, large_size);
    defer a.free(value);
    for (value, 0..) |*byte, offset| byte.* = fixtureByte(0, offset);
    const value_hash = arena.blake3Multihash(value);
    const base = try build(tmp.dir, leaf, value);
    const private_dir = try scratch(tmp.dir);
    defer private_dir.close(io);
    const pin, const name, const footprint, const seal = blk: {
        const keeper = try tx.certifyCheckpoint(a, io, tmp.dir, leaf, config, policy, limits);
        defer keeper.release();
        const loan = try tx.lendCheckpoint(a, io, tmp.dir, leaf, config, keeper, private_dir);
        defer loan.release();
        break :blk .{ keeper.checkpoint(), keeper.archiveName(), keeper.stats(), loan.ticket().seal };
    };
    const tail = blk: {
        var store = try tx.open(a, io, tmp.dir, leaf, config);
        defer store.close();
        break :blk try write(&store, 2, "handoff/before-restore", "loose tail published before cold restoration");
    };
    for ([_]t.Hash{ base.cut.root, base.receipt.hash, value_hash }) |hash| try removePrimary(tmp.dir, leaf, hash);
    try e.expectError(error.Corrupt, tx.open(a, io, tmp.dir, leaf, config));

    const adopted = blk: {
        const restored = try tx.restoreHandoff(a, io, tmp.dir, leaf, config, policy, pin, footprint, private_dir);
        defer restored.release();
        try e.expectEqual(pin, restored.ticket().pin);
        try e.expectEqual(seal, restored.ticket().seal);
        try e.expectEqualDeep(footprint, restored.stats());
        const file = restored.file();
        const stat = try file.stat(io);
        try e.expectEqual(.file, stat.kind);
        try e.expectEqual(0, stat.nlink);
        var first: [1]u8 = undefined;
        try e.expectEqual(1, try file.readPositionalAll(io, &first, 0));
        try e.expectError(error.NotOpenForWriting, file.writePositionalAll(io, &first, 0));
        var files = private_dir.iterate();
        try e.expect((try files.next(io)) == null);
        break :blk try adopt(tmp.dir, leaf, restored);
    };
    defer adopted.release();
    try e.expect(try adopted.prefetch());
    try e.expect(try adopted.prefetch());
    var usage: tx.WorkUsage = undefined;
    const continued = blk: {
        var store = try openHandoff(tmp.dir, leaf, adopted, work, &usage);
        defer store.close();
        try expectNoFullReplay(usage);
        try e.expect(usage.checkpoint_replay.visits > 0);
        try e.expectEqual(tail.generation, store.head.generation);
        try base.receipt.check(&store);
        try tail.check(&store);
        const restored = try store.boundPayload(access, "handoff/base", base.receipt.generation, value_hash, value.len);
        defer a.free(restored);
        try e.expectEqualSlices(u8, value, restored);
        break :blk try write(&store, 3, "handoff/after-restore", "new decision from the restored archive");
    };
    {
        var store = try openHandoff(tmp.dir, leaf, adopted, work, &usage);
        defer store.close();
        try expectNoFullReplay(usage);
        try e.expectEqual(continued.generation, store.head.generation);
        try base.receipt.check(&store);
        try tail.check(&store);
        try continued.check(&store);
        const selected = store.directory.slot;
        try store.directory.dir.deleteFile(io, &name);
        try e.expectError(error.CheckpointUnavailable, store.resolve(access, base.receipt.query));
        try e.expectError(error.OutcomeUnknown, store.stage(access, "fenced restored writer"));
        try e.expectEqualDeep(selected, store.directory.slot);
    }
    try refuseOpen(openHandoff(tmp.dir, leaf, adopted, work, &usage));
    try expectNoFullReplay(usage);
    try e.expectError(error.FileNotFound, tx.restoreHandoff(a, io, tmp.dir, leaf, config, policy, pin, limits, private_dir));
}

test "transaction handoff restore requires exactly the reachable archive rows" {
    var tmp = e.tmpDir(.{});
    defer tmp.cleanup();
    const leaf = "handoff-exact-archive";
    const base = try build(tmp.dir, leaf, "loose payload remains available during both tests");
    const private_dir = try scratch(tmp.dir);
    defer private_dir.close(io);
    const pin, const name = blk: {
        const keeper = try tx.certifyCheckpoint(a, io, tmp.dir, leaf, config, policy, limits);
        defer keeper.release();
        break :blk .{ keeper.checkpoint(), keeper.archiveName() };
    };
    const dir = try tmp.dir.openDir(io, leaf, .{});
    defer dir.close(io);
    const pristine = try dir.readFileAlloc(io, &name, a, .limited64(limits.bytes));
    defer a.free(pristine);
    const extra = "valid content address with no role in the transaction history";
    const extra_hash = arena.blake3Multihash(extra);

    for ([_]bool{ true, false }) |remove_required| {
        {
            const original = try archive.load(a, io, dir, &pin, limits);
            defer original.backing.close(io);
            defer original.snapshot.release();
            try e.expect(original.snapshot.lookup(base.receipt.hash) != null);
            try e.expect(original.snapshot.lookup(extra_hash) == null);
            var builder = retention.Builder.init(a, limits);
            defer builder.deinit();
            var i: usize = 0;
            while (original.snapshot.at(i)) |object| : (i += 1) {
                if (remove_required and std.meta.eql(object.hash, base.receipt.hash)) continue;
                try builder.put(object.hash, object.bytes);
            }
            if (!remove_required) try builder.put(extra_hash, extra);
            const modified = try builder.finish();
            defer modified.release();
            try dir.deleteFile(io, &name);
            const backing = try archive.save(io, dir, &pin, modified);
            backing.close(io);
        }
        {
            // Both archives have a valid envelope and every included row authenticates.
            const loaded = try archive.load(a, io, dir, &pin, limits);
            defer loaded.backing.close(io);
            defer loaded.snapshot.release();
            try e.expectEqual(!remove_required, loaded.snapshot.lookup(base.receipt.hash) != null);
            try e.expectEqual(!remove_required, loaded.snapshot.lookup(extra_hash) != null);
            var store = try tx.open(a, io, tmp.dir, leaf, config);
            defer store.close();
            try base.receipt.check(&store);
        }
        const refusal = if (remove_required) error.Corrupt else error.CheckpointMismatch;
        try e.expectError(refusal, tx.restoreHandoff(a, io, tmp.dir, leaf, config, policy, pin, limits, private_dir));
        var files = private_dir.iterate();
        try e.expect((try files.next(io)) == null);
        try dir.writeFile(io, .{ .sub_path = &name, .data = pristine });
    }
    const restored = try tx.restoreHandoff(a, io, tmp.dir, leaf, config, policy, pin, limits, private_dir);
    defer restored.release();
}

test "transaction handoff restore refuses a sibling, wrong policy, tight limits and corrupt payload" {
    var tmp = e.tmpDir(.{});
    defer tmp.cleanup();
    const leaf = "handoff-restore-admission";
    const sibling_leaf = "handoff-restore-sibling";
    const base = try build(tmp.dir, leaf, "selected branch value");
    const sibling = try build(tmp.dir, sibling_leaf, "sibling branch value");
    try e.expectEqual(base.cut.generation, sibling.cut.generation);
    try e.expect(!std.meta.eql(base.cut.root, sibling.cut.root));
    const private_dir = try scratch(tmp.dir);
    defer private_dir.close(io);
    const pin, const name, const footprint = blk: {
        const keeper = try tx.certifyCheckpoint(a, io, tmp.dir, leaf, config, policy, limits);
        defer keeper.release();
        break :blk .{ keeper.checkpoint(), keeper.archiveName(), keeper.stats() };
    };
    var wrong_policy = policy;
    wrong_policy[0] ^= 1;
    try e.expectError(error.CheckpointPolicyMismatch, tx.restoreHandoff(a, io, tmp.dir, leaf, config, wrong_policy, pin, limits, private_dir));
    try e.expectError(error.RetentionLimit, tx.restoreHandoff(a, io, tmp.dir, leaf, config, policy, pin, .{
        .objects = footprint.objects - 1,
        .bytes = footprint.bytes,
    }, private_dir));
    try e.expectError(error.RetentionLimit, tx.restoreHandoff(a, io, tmp.dir, leaf, config, policy, pin, .{
        .objects = footprint.objects,
        .bytes = footprint.bytes - 1,
    }, private_dir));

    const dir = try tmp.dir.openDir(io, leaf, .{});
    defer dir.close(io);
    const other = try tmp.dir.openDir(io, sibling_leaf, .{});
    defer other.close(io);
    try dir.copyFile(&name, other, &name, io, .{});
    try e.expectError(error.CheckpointMismatch, tx.restoreHandoff(a, io, tmp.dir, sibling_leaf, config, policy, pin, limits, private_dir));

    {
        const file = try dir.openFile(io, &name, .{ .mode = .read_write });
        defer file.close(io);
        const offset = (try file.stat(io)).size - 1;
        var byte: [1]u8 = undefined;
        try e.expectEqual(1, try file.readPositionalAll(io, &byte, offset));
        byte[0] ^= 1;
        try file.writePositionalAll(io, &byte, offset);
    }
    try e.expectError(error.Corrupt, tx.restoreHandoff(a, io, tmp.dir, leaf, config, policy, pin, limits, private_dir));
    var files = private_dir.iterate();
    try e.expect((try files.next(io)) == null);
}

const small_payload = "repeat this short indexed payload";
const large_count = 10;
const small_count = 5 * t.max_keys;
const large_size = (128 << 10) + 257;

fn fixtureByte(object: usize, offset: usize) u8 {
    return @truncate((offset *% 131) ^ (offset >> 8) ^ (object *% 43));
}

fn shortValue(index: usize) [3]u8 {
    return .{ 't', 'x', @intCast(index) };
}

fn writeSmallObjects(store: *tx.Store) ![small_count]t.Hash {
    var addresses: [small_count]t.Hash = undefined;
    for (0..small_count / t.max_keys) |batch| {
        var key_buffers: [t.max_keys][32]u8 = undefined;
        var expected: [t.max_keys]t.Expected = undefined;
        var writes: [t.max_keys]t.Write = undefined;
        for (&key_buffers, &expected, &writes, 0..) |*buffer, *entry, *record, i| {
            const index = batch * t.max_keys + i;
            const key = try std.fmt.bufPrint(buffer, "handoff/small-{d:0>2}", .{index});
            addresses[index] = try store.stage(access, &shortValue(index));
            entry.* = .{ .key = key, .generation = 0 };
            record.* = .{ .key = key, .address = addresses[index] };
        }
        const result = try store.commit(access, .{
            .scope = scope,
            .epoch = access.epoch,
            .client = access.client,
            .serial = large_count + 2 + batch,
            .expected = &expected,
            .writes = &writes,
            .reply = writes[0].address.?,
        });
        defer result.deinit(a);
        try e.expect(!result.replayed);
    }
    return addresses;
}

const IndexedReader = struct {
    data: *arena.Arena,
    gate: *std.Io.Event,
    addresses: *const [large_count]t.Hash,
    small: t.Hash,
    short_addresses: *const [small_count]t.Hash,
    start: usize,
    failure: ?anyerror = null,

    fn run(self: *IndexedReader) void {
        self.gate.waitUncancelable(io);
        self.read() catch |err| {
            self.failure = err;
        };
    }

    fn read(self: *IndexedReader) !void {
        var buffer: [256]u8 = undefined;
        var local = std.heap.FixedBufferAllocator.init(&buffer);
        const allocator = local.allocator();
        for (0..large_count) |step| {
            const object = (self.start + step) % large_count;
            const size = large_size + object;
            const start = size - 37;
            {
                const end = size + 8;
                const bytes = try self.data.get(allocator, self.addresses[object], .{ .start = start, .end = end });
                defer allocator.free(bytes);
                try e.expectEqual(37, bytes.len);
                for (bytes, start..) |byte, offset| try e.expectEqual(fixtureByte(object, offset), byte);
            }
            const short = try self.data.get(allocator, self.small, null);
            defer allocator.free(short);
            try e.expectEqualStrings(small_payload, short);
            const group = small_count / large_count;
            for (step * group..(step + 1) * group) |i| {
                const index = (i + self.start * group) % small_count;
                const bytes = try self.data.get(allocator, self.short_addresses[index], null);
                defer allocator.free(bytes);
                try e.expectEqualSlices(u8, &shortValue(index), bytes);
            }
        }
    }
};

fn checkIndexedRanges(data: *arena.Arena, hash: t.Hash, size: usize, start: usize) !void {
    try data.verifyLooseBlob(hash);
    try e.expectEqual(size, try data.looseBlobSize(hash));
    const empty = try data.get(a, hash, .{ .start = size, .end = size });
    defer a.free(empty);
    try e.expectEqual(0, empty.len);
    const inside = try data.get(a, hash, .{ .start = start, .end = start });
    defer a.free(inside);
    try e.expectEqual(0, inside.len);
    try e.expectError(error.InvalidRange, data.get(a, hash, .{ .start = start, .end = start - 1 }));
    try e.expectError(error.InvalidRange, data.get(a, hash, .{ .start = size + 1, .end = size + 2 }));
}

test "transaction handoff serves concurrent indexed ranges and meters complete objects" {
    var tmp = e.tmpDir(.{});
    defer tmp.cleanup();
    const leaf = "handoff-indexed-reads";
    try tx.create(a, io, tmp.dir, leaf, config, &.{});
    const small = arena.blake3Multihash(small_payload);
    var addresses: [large_count]t.Hash = undefined;
    const short_addresses = blk: {
        const payload = try a.alloc(u8, large_size + large_count - 1);
        defer a.free(payload);
        var ordinary = try tx.open(a, io, tmp.dir, leaf, config);
        defer ordinary.close();
        _ = try write(&ordinary, 1, "handoff/small", small_payload);
        for (&addresses, 0..) |*address, object| {
            const value = payload[0 .. large_size + object];
            for (value, 0..) |*byte, offset| byte.* = fixtureByte(object, offset);
            var key_buffer: [32]u8 = undefined;
            const key = try std.fmt.bufPrint(&key_buffer, "handoff/large-{d}", .{object});
            _ = try write(&ordinary, object + 2, key, value);
            address.* = arena.blake3Multihash(value);
        }
        const short_addresses = try writeSmallObjects(&ordinary);
        _ = try checkpoint(&ordinary);
        break :blk short_addresses;
    };
    const private_dir = try scratch(tmp.dir);
    defer private_dir.close(io);
    const issued = try lend(tmp.dir, leaf, private_dir);
    var issued_held = true;
    defer if (issued_held) issued.release();
    try removePrimary(tmp.dir, leaf, small);
    for (addresses) |address| try removePrimary(tmp.dir, leaf, address);
    for (short_addresses) |address| try removePrimary(tmp.dir, leaf, address);
    const adopted = try adopt(tmp.dir, leaf, issued);
    var adopted_held = true;
    defer if (adopted_held) adopted.release();
    issued.release();
    issued_held = false;
    var usage: tx.WorkUsage = undefined;
    var store = try openHandoff(tmp.dir, leaf, adopted, work, &usage);
    defer store.close();
    adopted.release();
    adopted_held = false;
    try expectNoFullReplay(usage);

    const data = &store.directory.data;
    const loose_payload = "staged after the archive was lent";
    const loose_hash = try store.stage(access, loose_payload);
    {
        var gate: std.Io.Event = .unset;
        var readers: [12]IndexedReader = undefined;
        var threads: [readers.len]std.Thread = undefined;
        var running: usize = 0;
        {
            defer {
                gate.set(io);
                for (threads[0..running]) |thread| thread.join();
            }
            for (&readers, &threads, 0..) |*reader, *thread, i| {
                reader.* = .{
                    .data = data,
                    .gate = &gate,
                    .addresses = &addresses,
                    .small = small,
                    .short_addresses = &short_addresses,
                    .start = i,
                };
                thread.* = try std.Thread.spawn(.{}, IndexedReader.run, .{reader});
                running += 1;
            }
        }
        for (readers) |reader| if (reader.failure) |err| return err;
    }
    try checkIndexedRanges(data, small, small_payload.len, 3);
    try checkIndexedRanges(data, addresses[0], large_size, (64 << 10) - 7);
    const full = try data.get(a, addresses[0], null);
    defer a.free(full);
    try e.expectEqual(large_size, full.len);
    for (full, 0..) |byte, offset| try e.expectEqual(fixtureByte(0, offset), byte);

    var metered = data.*;
    var meter: loose.Meter = .{ .visits = 1, .bytes = large_size };
    metered.options.transaction.?.meter = &meter;
    const start = (64 << 10) - 7;
    const span = arena.Range{ .start = start, .end = start + 16 };
    const crossed = try metered.get(a, addresses[0], span);
    defer a.free(crossed);
    try e.expectEqualSlices(u8, full[start .. start + 16], crossed);
    try e.expectEqual(0, meter.visits);
    try e.expectEqual(0, meter.bytes);
    try e.expect(!meter.exhausted);

    meter = .{ .visits = 1, .bytes = large_size - 1 };
    try e.expectError(error.OverBudget, metered.get(a, addresses[0], span));
    try e.expectEqual(0, meter.visits);
    try e.expectEqual(large_size - 1, meter.bytes);
    try e.expect(meter.exhausted);

    meter = .{ .visits = 1, .bytes = loose_payload.len };
    const loose_result = try metered.get(a, loose_hash, null);
    defer a.free(loose_result);
    try e.expectEqualStrings(loose_payload, loose_result);
    try e.expectEqual(0, meter.visits);
    try e.expectEqual(0, meter.bytes);
    try e.expect(!meter.exhausted);

    meter = .{ .visits = 1, .bytes = 11 };
    const missing_hash = arena.blake3Multihash("never staged");
    try e.expectError(error.NotFound, metered.get(a, missing_hash, null));
    try e.expectEqual(0, meter.visits);
    try e.expectEqual(11, meter.bytes);
    try e.expect(!meter.exhausted);
}
