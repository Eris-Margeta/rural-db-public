const std = @import("std");
const tx = @import("storage/transaction_commit.zig");
const arena = @import("storage/arena.zig");
const outcome_codec = @import("storage/transaction_outcome.zig");
const records = @import("storage/transaction_records.zig");
const slots = @import("storage/transaction_slots.zig");

const e = std.testing;
const a = e.allocator;
const io = e.io;
const t = tx.types;
const scope: t.Scope = .{ .store_id = @splat(81), .tenant_id = @splat(82), .domain_id = @splat(83) };
const config: tx.Config = .{ .scope = scope, .epoch = 7, .authority = @splat(84), .max_replies = 32 };
const access: tx.Access = .{ .scope = scope, .authority = config.authority, .epoch = config.epoch, .client = @splat(85), .read = true, .write = true, .maintain = true };
const seed: tx.Seed = .{ .resource = .{ .account_id = @splat(86), .unit_id = @splat(87) }, .id = @splat(88), .maximum = 100 };
const reservation: t.Id = @splat(89);
const fixture_pin: t.Id = @splat(90);
const policy: t.Digest = @splat(91);
const ample: tx.WorkBudget = .{ .visits = 5000, .bytes = 8 << 20 };
const zero_work: tx.WorkBudget = .{ .visits = 0, .bytes = 0 };
const old_key = "certified/old-key";
const checkpoint_key = "certified/checkpoint-key";
const tail_key = "certified/tail-key";
const live_key = "certified/live-key";

const Receipt = struct {
    lookup: t.Resolve,
    hash: t.Hash,
    generation: u64,
    value: []const u8,
    outcome: [256]u8,
    outcome_len: usize,
};

fn submit(store: *tx.Store, q: t.Commit, expected: []const u8) !Receipt {
    const raw = try tx.wire.encode(a, .{ .commit = q });
    defer a.free(raw);
    const result = try store.commit(access, q);
    defer result.deinit(a);
    try e.expect(!result.replayed);
    var outcome: [256]u8 = undefined;
    try e.expect(result.bytes.len <= outcome.len);
    @memcpy(outcome[0..result.bytes.len], result.bytes);
    return .{
        .lookup = .{ .scope = q.scope, .client = q.client, .serial = q.serial, .digest = tx.wire.digest(raw) },
        .hash = q.reply,
        .generation = result.generation,
        .value = expected,
        .outcome = outcome,
        .outcome_len = result.bytes.len,
    };
}

fn write(store: *tx.Store, serial: u64, key: []const u8, value: []const u8) !Receipt {
    const hash = try store.stage(access, value);
    return submit(store, .{
        .scope = scope,
        .client = access.client,
        .epoch = access.epoch,
        .serial = serial,
        .expected = &.{.{ .key = key, .generation = 0 }},
        .writes = &.{.{ .key = key, .address = hash }},
        .reply = hash,
    }, value);
}

fn expectReceipt(store: *tx.Store, receipt: Receipt) !void {
    const found = (try store.resolve(access, receipt.lookup)) orelse return error.MissingFixtureReceipt;
    defer found.deinit(a);
    try e.expect(found.replayed);
    try e.expectEqual(receipt.generation, found.generation);
    try e.expectEqualSlices(u8, receipt.outcome[0..receipt.outcome_len], found.bytes);
}

fn expectKey(store: *tx.Store, key: []const u8, receipt: Receipt) !void {
    const page = try store.readAt(access, .{
        .scope = scope,
        .generation = store.head.generation,
        .keys = &.{key},
        .credit = 512,
    });
    defer page.deinit(a);
    try e.expect(page.next == null);
    try e.expectEqual(@as(usize, 1), page.entries.len);
    try e.expectEqualStrings(key, page.entries[0].key);
    const binding = page.entries[0].value;
    try e.expectEqualDeep(@as(?t.Hash, receipt.hash), binding.address);
    const value = try store.boundPayload(access, key, binding.generation, receipt.hash, receipt.value.len);
    defer a.free(value);
    try e.expectEqualStrings(receipt.value, value);
}

const Fixture = struct {
    checkpoint: tx.Checkpoint,
    retired: Receipt,
    retained: Receipt,
};

fn build(parent: std.Io.Dir, leaf: []const u8, initial: tx.Seed) !Fixture {
    return buildWithFirstValue(parent, leaf, initial, "older key with a retired reply");
}

fn buildWithFirstValue(parent: std.Io.Dir, leaf: []const u8, initial: tx.Seed, first_value: []const u8) !Fixture {
    try tx.create(a, io, parent, leaf, config, &.{initial});
    var store = try tx.open(a, io, parent, leaf, config);
    defer store.close();
    const retired = try write(&store, 1, old_key, first_value);
    _ = try store.retire(access, .{ .scope = scope, .client = access.client, .through = 1, .expected_floor = 0 });

    const value = "checkpoint key with live reply, grant and pin";
    const hash = try store.stage(access, value);
    const retained = try submit(&store, .{
        .scope = scope,
        .client = access.client,
        .epoch = access.epoch,
        .serial = 2,
        .expected = &.{.{ .key = checkpoint_key, .generation = 0 }},
        .writes = &.{.{ .key = checkpoint_key, .address = hash }},
        .allocations = &.{.{
            .scope = scope,
            .resource = seed.resource,
            .reservation_id = reservation,
            .parent_reservation_id = seed.id,
            .previous_generation = 1,
            .operation = .reserve,
            .quantity = 31,
        }},
        .pins = &.{.{ .id = fixture_pin, .kind = .blob, .root = hash, .owner = access.client, .op = .acquire }},
        .reply = hash,
    }, value);
    const cp = try store.checkpoint(access, .{ .scope = scope, .generation = store.head.generation });
    return .{ .checkpoint = cp, .retired = retired, .retained = retained };
}

fn expectPrefix(store: *tx.Store, fixture: Fixture) !void {
    try expectKey(store, old_key, fixture.retired);
    try expectKey(store, checkpoint_key, fixture.retained);
    try expectReceipt(store, fixture.retained);
    try e.expectError(error.Retired, store.resolve(access, fixture.retired.lookup));
    const window = try store.clientWindow(access);
    try e.expectEqual(@as(u64, 1), window.floor);
    const root = (try store.balance(access, seed.resource, seed.id)) orelse return error.MissingFixtureGrant;
    try e.expectEqual(@as(u64, 69), root.free);
    try e.expectEqual(@as(u64, 31), root.direct);
    const grant = (try store.balance(access, seed.resource, reservation)) orelse return error.MissingFixtureGrant;
    try e.expectEqual(@as(u64, 31), grant.free);
    try e.expect(store.finish_debt > 0);
    const pin = (try store.pin(access, fixture_pin)) orelse return error.MissingFixturePin;
    try e.expectEqualDeep(t.Pin{
        .id = fixture_pin,
        .kind = .blob,
        .root = fixture.retained.hash,
        .owner = access.client,
        .op = .acquire,
    }, pin);
    try e.expectEqual(@as(u128, 0), store.pin_debt);
}

fn openCertified(parent: std.Io.Dir, leaf: []const u8, keeper: *tx.Keeper, max_tail: u64, limits: tx.WorkBudget, usage: *tx.WorkUsage) !tx.Store {
    return tx.openCertified(a, io, parent, leaf, config, .{
        .keeper = keeper,
        .policy = policy,
        .max_tail = max_tail,
        .limits = limits,
    }, usage);
}

fn expectNoFullReplay(usage: tx.WorkUsage) !void {
    try e.expectEqualDeep(zero_work, usage.full_replay);
    try e.expect(usage.exhausted_in == null);
}

fn used(usage: tx.WorkUsage) tx.WorkBudget {
    return .{
        .visits = usage.checkpoint_replay.visits + usage.pending_parts.visits + usage.reader_pins.visits,
        .bytes = usage.checkpoint_replay.bytes + usage.pending_parts.bytes + usage.reader_pins.bytes,
    };
}

const ReplayReads = struct {
    const Fault = enum { none, fail_confirm, missing, change_stamp, repeated_read };
    threadlocal var active: ?*@This() = null;
    name: [68]u8,
    inode: std.Io.File.INode,
    file: std.Io.File,
    fault: Fault = .none,
    fired: bool = false,
    lookups: usize = 0,
    reads: usize = 0,
    opened_stats: usize = 0,

    fn statFile(ctx: ?*anyopaque, dir: std.Io.Dir, name: []const u8, options: std.Io.Dir.StatFileOptions) std.Io.Dir.StatFileError!std.Io.File.Stat {
        if (active) |self| {
            if (std.mem.eql(u8, name, &self.name)) {
                self.lookups += 1;
                self.opened_stats = 0;
                if (self.lookups == 3) switch (self.fault) {
                    .missing => {
                        self.fired = true;
                        return error.FileNotFound;
                    },
                    .change_stamp => {
                        var byte: [1]u8 = undefined;
                        if ((self.file.readPositionalAll(io, &byte, 0) catch return error.Unexpected) != 1) return error.Unexpected;
                        byte[0] ^= 1;
                        self.file.writePositionalAll(io, &byte, 0) catch return error.Unexpected;
                        self.file.setTimestamps(io, .{ .modify_timestamp = .{ .new = .{ .nanoseconds = std.time.ns_per_s } } }) catch return error.Unexpected;
                        self.fired = true;
                    },
                    else => {},
                };
            }
        }
        return io.vtable.dirStatFile(ctx, dir, name, options);
    }

    fn stat(ctx: ?*anyopaque, file: std.Io.File) std.Io.File.StatError!std.Io.File.Stat {
        const found = try io.vtable.fileStat(ctx, file);
        if (active) |self| {
            if (found.inode == self.inode) {
                self.opened_stats += 1;
                if (self.fault == .fail_confirm and self.lookups == 3 and self.opened_stats == 2) {
                    self.fired = true;
                    return error.AccessDenied;
                }
            }
        }
        return found;
    }

    fn read(ctx: ?*anyopaque, file: std.Io.File, buffers: []const []u8, offset: u64) std.Io.File.ReadPositionalError!usize {
        const n = try io.vtable.fileReadPositional(ctx, file, buffers, offset);
        if (active) |self| {
            const found = io.vtable.fileStat(ctx, file) catch return n;
            if (found.inode == self.inode and n != 0) {
                self.reads += 1;
                if (self.fault == .repeated_read and self.reads == 2) {
                    for (buffers) |buf| {
                        if (buf.len == 0) continue;
                        buf[0] ^= 1;
                        self.fired = true;
                        break;
                    }
                }
            }
        }
        return n;
    }
};

test "transaction certified replay cache saves physical suffix reads for both bindings" {
    var tmp = e.tmpDir(.{});
    defer tmp.cleanup();
    const leaf = "certified-cache-suffix";
    const fixture = try build(tmp.dir, leaf, seed);
    const keeper = try tx.certifyCheckpoint(a, io, tmp.dir, leaf, config, policy, .{ .objects = 100_000, .bytes = 64 << 20 });
    defer keeper.release();
    try tmp.dir.createDir(io, "private-scratch", .fromMode(0o700));
    const private = try tmp.dir.openDir(io, "private-scratch", .{ .iterate = true });
    defer private.close(io);
    const handoff = try tx.lendCheckpoint(a, io, tmp.dir, leaf, config, keeper, private);
    defer handoff.release();

    const suffix = committed: {
        var store = try tx.open(a, io, tmp.dir, leaf, config);
        defer store.close();
        const first = try write(&store, 3, tail_key, "first suffix record under measured open");
        const last = try write(&store, 4, live_key, "last suffix record under measured open");
        const hash = store.head.roots[@intFromEnum(records.Table.history)].?;
        const name = arena.hexName(hash);
        const path = name[4..6].* ++ "/" ++ name;
        const file = try store.directory.data.dir.openFile(io, path, .{ .mode = .read_write });
        errdefer file.close(io);
        break :committed .{ .first = first, .last = last, .hash = hash, .file = file, .inode = (try file.stat(io)).inode };
    };
    defer suffix.file.close(io);

    var table = io.vtable.*;
    table.dirStatFile = ReplayReads.statFile;
    table.fileStat = ReplayReads.stat;
    table.fileReadPositional = ReplayReads.read;
    const observed_io: std.Io = .{ .userdata = io.userdata, .vtable = &table };
    const initial_probe: ReplayReads = .{ .name = arena.hexName(suffix.hash), .inode = suffix.inode, .file = suffix.file };
    var previous: ?tx.WorkUsage = null;
    var legacy_lookups: usize = undefined;
    var legacy_reads: usize = undefined;
    for ([_]struct { indexed: bool, reuse: bool }{
        .{ .indexed = false, .reuse = false },
        .{ .indexed = false, .reuse = true },
        .{ .indexed = true, .reuse = false },
        .{ .indexed = true, .reuse = true },
    }) |mode| {
        var probe = initial_probe;
        ReplayReads.active = &probe;
        defer ReplayReads.active = null;
        var usage: tx.WorkUsage = undefined;
        const limits = if (previous) |baseline| used(baseline) else ample;
        var opened = if (mode.indexed) handed: {
            var request: tx.Handed = .{ .handoff = handoff, .policy = policy, .max_tail = 2, .limits = limits };
            if (mode.reuse) request.reuse_verified_objects = true;
            break :handed try tx.openHandoff(a, observed_io, tmp.dir, leaf, config, request, &usage);
        } else certified: {
            var request: tx.Certified = .{ .keeper = keeper, .policy = policy, .max_tail = 2, .limits = limits };
            if (mode.reuse) request.reuse_verified_objects = true;
            break :certified try tx.openCertified(a, observed_io, tmp.dir, leaf, config, request, &usage);
        };
        defer opened.close();
        try expectNoFullReplay(usage);
        if (previous) |baseline| try e.expectEqualDeep(baseline, usage);
        previous = usage;
        try e.expect(probe.lookups >= 3);
        if (mode.reuse) {
            try e.expectEqual(legacy_lookups, probe.lookups);
            try e.expect(probe.reads > 0 and probe.reads < legacy_reads);
        } else {
            try e.expectEqual(probe.lookups, probe.reads);
            legacy_lookups = probe.lookups;
            legacy_reads = probe.reads;
        }

        const profile = opened.directory.data.options.transaction.?;
        try e.expect(profile.meter == null);
        try e.expect(profile.replay_cache == null);
        {
            var live = try opened.retainRangeReader(access);
            defer live.release();
            try e.expect(live.source.options.transaction.?.replay_cache == null);
            const reads = probe.reads;
            const full = try live.source.get(a, suffix.hash, null);
            defer a.free(full);
            try e.expectEqual(reads + 1, probe.reads);
        }
        try expectPrefix(&opened, fixture);
        try expectReceipt(&opened, suffix.first);
        try expectReceipt(&opened, suffix.last);
        try expectKey(&opened, tail_key, suffix.first);
        try expectKey(&opened, live_key, suffix.last);
    }

    var stopped: tx.WorkUsage = undefined;
    const exact = used(previous.?);
    const default_request: tx.Certified = .{ .keeper = keeper, .policy = policy, .max_tail = 2, .limits = exact };
    const request: tx.Certified = .{ .keeper = keeper, .policy = policy, .max_tail = 2, .limits = exact, .reuse_verified_objects = true };
    {
        var probe = initial_probe;
        probe.fault = .repeated_read;
        ReplayReads.active = &probe;
        defer ReplayReads.active = null;
        try e.expectError(error.Corrupt, tx.openCertified(a, observed_io, tmp.dir, leaf, config, default_request, &stopped));
        try e.expect(probe.fired);
        try e.expectEqual(2, probe.reads);
        try expectNoFullReplay(stopped);
    }
    {
        var probe = initial_probe;
        ReplayReads.active = &probe;
        defer ReplayReads.active = null;
        var short = request;
        short.limits.bytes -= 1;
        try e.expectError(error.ReopenBudgetExceeded, tx.openCertified(a, observed_io, tmp.dir, leaf, config, short, &stopped));
        try e.expect(stopped.exhausted_in != null and stopped.exhausted_in.? != .full_replay);
        try e.expect(probe.reads > 0 and probe.reads < probe.lookups);
    }
    // Each third lookup follows one populated entry and one successful hit.
    for ([_]ReplayReads.Fault{ .fail_confirm, .missing, .change_stamp }) |fault| {
        var probe = initial_probe;
        probe.fault = fault;
        ReplayReads.active = &probe;
        defer ReplayReads.active = null;
        const expected = if (fault == .fail_confirm) error.AccessDenied else error.Corrupt;
        try e.expectError(expected, tx.openCertified(a, observed_io, tmp.dir, leaf, config, request, &stopped));
        try e.expect(probe.fired);
        try e.expectEqual(3, probe.lookups);
        try e.expectEqual(@as(usize, if (fault == .change_stamp) 2 else 1), probe.reads);
        try expectNoFullReplay(stopped);
    }
}

test "transaction certified restores the checkpoint and suffix, then writes with a pinned keeper" {
    var tmp = e.tmpDir(.{});
    defer tmp.cleanup();
    const leaf = "certified-roundtrip";
    const fixture = try build(tmp.dir, leaf, seed);
    const keeper = try tx.certifyCheckpoint(a, io, tmp.dir, leaf, config, policy, .{ .objects = 100_000, .bytes = 64 << 20 });
    var released = false;
    defer if (!released) keeper.release();

    var usage: tx.WorkUsage = undefined;
    const tail = blk: {
        var opened = try openCertified(tmp.dir, leaf, keeper, 2, ample, &usage);
        defer opened.close();
        try expectNoFullReplay(usage);
        try e.expectEqual(fixture.checkpoint.generation, opened.head.generation);
        try expectPrefix(&opened, fixture);
        break :blk try write(&opened, 3, tail_key, "first write through the certified handle");
    };
    const live = blk: {
        var opened = try openCertified(tmp.dir, leaf, keeper, 2, ample, &usage);
        defer opened.close();
        try expectNoFullReplay(usage);
        try e.expect(usage.checkpoint_replay.visits > 0 and usage.checkpoint_replay.bytes > 0);
        try e.expectEqual(tail.generation, opened.head.generation);
        try expectPrefix(&opened, fixture);
        try expectKey(&opened, tail_key, tail);
        try expectReceipt(&opened, tail);
        keeper.release();
        released = true;
        try expectReceipt(&opened, fixture.retained);
        const written = try write(&opened, 4, live_key, "second write after the caller released the keeper");
        try expectReceipt(&opened, written);
        try e.expectError(error.CheckpointTailExceeded, opened.stage(access, "new work beyond the certified horizon"));
        try e.expectError(error.CheckpointTailExceeded, opened.commit(access, .{
            .scope = scope,
            .client = access.client,
            .epoch = access.epoch,
            .serial = 5,
            .reply = written.hash,
        }));
        break :blk written;
    };

    var ordinary = try tx.open(a, io, tmp.dir, leaf, config);
    defer ordinary.close();
    try e.expectEqual(live.generation, ordinary.head.generation);
    try expectPrefix(&ordinary, fixture);
    try expectKey(&ordinary, tail_key, tail);
    try expectKey(&ordinary, live_key, live);
    try expectReceipt(&ordinary, tail);
    try expectReceipt(&ordinary, live);
}

test "transaction certified refuses a mismatched policy, unrelated directory and excessive tail" {
    var tmp = e.tmpDir(.{});
    defer tmp.cleanup();
    const leaf = "certified-binding";
    const fixture = try build(tmp.dir, leaf, seed);
    const keeper = try tx.certifyCheckpoint(a, io, tmp.dir, leaf, config, policy, .{ .objects = 100_000, .bytes = 64 << 20 });
    defer keeper.release();

    var usage: tx.WorkUsage = undefined;
    var wrong_policy = policy;
    wrong_policy[0] ^= 1;
    try e.expectError(error.CheckpointPolicyMismatch, tx.openCertified(a, io, tmp.dir, leaf, config, .{
        .keeper = keeper,
        .policy = wrong_policy,
        .max_tail = 4,
        .limits = ample,
    }, &usage));
    try e.expectEqualDeep(zero_work, usage.full_replay);

    const unrelated = "certified-unrelated";
    var unrelated_seed = seed;
    unrelated_seed.maximum += 1;
    const other = try build(tmp.dir, unrelated, unrelated_seed);
    try e.expectEqual(fixture.checkpoint.generation, other.checkpoint.generation);
    try e.expectError(error.CheckpointUnavailable, openCertified(tmp.dir, unrelated, keeper, 4, ample, &usage));
    try e.expectEqualDeep(zero_work, usage.full_replay);

    {
        var ordinary = try tx.open(a, io, tmp.dir, leaf, config);
        defer ordinary.close();
        _ = try write(&ordinary, 3, tail_key, "suffix above checkpoint");
    }
    try e.expectError(error.CheckpointTailExceeded, openCertified(tmp.dir, leaf, keeper, 0, ample, &usage));
    try e.expectEqualDeep(zero_work, usage.full_replay);
    var valid = try openCertified(tmp.dir, leaf, keeper, 1, ample, &usage);
    defer valid.close();
    try e.expectEqual(fixture.checkpoint.generation + 1, valid.head.generation);
    try expectReceipt(&valid, fixture.retained);
    try e.expectError(error.CheckpointTailExceeded, valid.stage(access, "new work at the tail limit"));
}

test "transaction certified refuses a missing interior tail descriptor" {
    var tmp = e.tmpDir(.{});
    defer tmp.cleanup();
    const leaf = "certified-missing-tail";
    _ = try build(tmp.dir, leaf, seed);
    const keeper = try tx.certifyCheckpoint(a, io, tmp.dir, leaf, config, policy, .{ .objects = 100_000, .bytes = 64 << 20 });
    defer keeper.release();

    {
        var ordinary = try tx.open(a, io, tmp.dir, leaf, config);
        defer ordinary.close();
        _ = try write(&ordinary, 3, tail_key, "interior suffix");
        const missing = ordinary.directory.slot.descriptor;
        _ = try write(&ordinary, 4, live_key, "second successor");
        _ = try write(&ordinary, 5, "certified/final-key", "third successor");
        const name = arena.hexName(missing);
        try ordinary.directory.data.dir.deleteFile(io, name[4..6].* ++ "/" ++ name);
    }
    var usage: tx.WorkUsage = undefined;
    try e.expectError(error.Corrupt, openCertified(tmp.dir, leaf, keeper, 4, ample, &usage));
    try e.expectEqualDeep(zero_work, usage.full_replay);
}

test "transaction certified accepts exact work budgets and refuses one visit or byte short" {
    var tmp = e.tmpDir(.{});
    defer tmp.cleanup();
    const leaf = "certified-budget";
    const fixture = try build(tmp.dir, leaf, seed);
    const keeper = try tx.certifyCheckpoint(a, io, tmp.dir, leaf, config, policy, .{ .objects = 100_000, .bytes = 64 << 20 });
    defer keeper.release();
    {
        var ordinary = try tx.open(a, io, tmp.dir, leaf, config);
        defer ordinary.close();
        _ = try write(&ordinary, 3, tail_key, "budgeted suffix");
    }

    var baseline: tx.WorkUsage = undefined;
    {
        var measured = try openCertified(tmp.dir, leaf, keeper, 4, ample, &baseline);
        defer measured.close();
        try expectNoFullReplay(baseline);
        try e.expect(baseline.checkpoint_replay.visits > 0 and baseline.checkpoint_replay.bytes > 0);
    }
    const exact = used(baseline);
    var stopped: tx.WorkUsage = undefined;
    try e.expectError(error.ReopenBudgetExceeded, openCertified(tmp.dir, leaf, keeper, 4, .{
        .visits = exact.visits - 1,
        .bytes = exact.bytes,
    }, &stopped));
    try e.expect(stopped.exhausted_in != null and stopped.exhausted_in.? != .full_replay);
    try e.expectEqualDeep(zero_work, stopped.full_replay);
    try e.expectError(error.ReopenBudgetExceeded, openCertified(tmp.dir, leaf, keeper, 4, .{
        .visits = exact.visits,
        .bytes = exact.bytes - 1,
    }, &stopped));
    try e.expect(stopped.exhausted_in != null and stopped.exhausted_in.? != .full_replay);
    try e.expectEqualDeep(zero_work, stopped.full_replay);
    var exact_usage: tx.WorkUsage = undefined;
    var opened = try openCertified(tmp.dir, leaf, keeper, 4, exact, &exact_usage);
    defer opened.close();
    try e.expectEqualDeep(baseline, exact_usage);
    try expectPrefix(&opened, fixture);
}

test "transaction certified refuses a valid private archive from a fork at the same generation" {
    var tmp = e.tmpDir(.{});
    defer tmp.cleanup();
    const original_leaf = "certified-fork-original";
    const fork_leaf = "certified-fork-other";
    const original = try buildWithFirstValue(tmp.dir, original_leaf, seed, "original first value");
    const fork = try buildWithFirstValue(tmp.dir, fork_leaf, seed, "forked first value");
    const limits: tx.RetentionLimits = .{ .objects = 10_000, .bytes = 64 << 20 };
    const keeper1 = try tx.certifyCheckpoint(a, io, tmp.dir, original_leaf, config, policy, limits);
    defer keeper1.release();
    const keeper2 = try tx.certifyCheckpoint(a, io, tmp.dir, fork_leaf, config, policy, limits);
    defer keeper2.release();

    try e.expectEqual(original.checkpoint.generation, fork.checkpoint.generation);
    try e.expectEqualDeep(keeper1.base().genesis, keeper2.base().genesis);
    try e.expect(!std.meta.eql(original.checkpoint.root, fork.checkpoint.root));
    const archive = keeper2.archiveName();
    try e.expect(!std.mem.eql(u8, &keeper1.archiveName(), &archive));
    {
        const source = try tmp.dir.openDir(io, fork_leaf, .{});
        defer source.close(io);
        const destination = try tmp.dir.openDir(io, original_leaf, .{});
        defer destination.close(io);
        try source.copyFile(&archive, destination, &archive, io, .{});
    }

    if (tx.restoreCheckpoint(a, io, tmp.dir, original_leaf, config, policy, keeper2.checkpoint(), limits)) |unexpected| {
        unexpected.release();
        return error.AcceptedForkCheckpoint;
    } else |err| try e.expectEqual(error.CheckpointMismatch, err);

    var usage: tx.WorkUsage = undefined;
    var opened = try openCertified(tmp.dir, original_leaf, keeper1, 0, ample, &usage);
    defer opened.close();
    try expectNoFullReplay(usage);
    try e.expectEqual(original.checkpoint.generation, opened.head.generation);
    try expectPrefix(&opened, original);
    try e.expectError(error.Retired, opened.resolve(access, fork.retired.lookup));
}

const LoseKeeper = struct {
    dir: std.Io.Dir,
    archive_path: []const u8,
    fired: bool = false,

    fn afterPublish(context: *anyopaque, step: slots.Step) !void {
        const self: *LoseKeeper = @ptrCast(@alignCast(context));
        if (step != .directory_sync or self.fired) return;
        try self.dir.deleteFile(io, self.archive_path);
        self.fired = true;
    }
};

test "transaction certified fences after keeper loss during publication and recovers the exact effect" {
    var tmp = e.tmpDir(.{});
    defer tmp.cleanup();
    const leaf = "certified-lost-at-slot-sync";
    const fixture = try build(tmp.dir, leaf, seed);
    const keeper = try tx.certifyCheckpoint(a, io, tmp.dir, leaf, config, policy, .{ .objects = 100_000, .bytes = 64 << 20 });
    defer keeper.release();
    const archive_path = keeper.archiveName();

    const value = "effect made durable before keeper custody was lost";
    const hash = arena.blake3Multihash(value);
    const q: t.Commit = .{
        .scope = scope,
        .client = access.client,
        .epoch = access.epoch,
        .serial = 3,
        .expected = &.{.{ .key = tail_key, .generation = 0 }},
        .writes = &.{.{ .key = tail_key, .address = hash }},
        .reply = hash,
    };
    const raw = try tx.wire.encode(a, .{ .commit = q });
    defer a.free(raw);
    const lookup: t.Resolve = .{ .scope = scope, .client = access.client, .serial = q.serial, .digest = tx.wire.digest(raw) };

    {
        var usage: tx.WorkUsage = undefined;
        var opened = try openCertified(tmp.dir, leaf, keeper, 4, ample, &usage);
        defer opened.close();
        try e.expectEqualDeep(hash, try opened.stage(access, value));
        var loss: LoseKeeper = .{ .dir = opened.directory.dir, .archive_path = &archive_path };
        opened.hook = .{ .context = &loss, .visit = LoseKeeper.afterPublish };
        if (opened.commit(access, q)) |unexpected| {
            unexpected.deinit(a);
            return error.AcknowledgedAfterKeeperLoss;
        } else |err| try e.expectEqual(error.OutcomeUnknown, err);
        try e.expect(loss.fired);
        try e.expect(opened.fenced);
        try e.expectError(error.OutcomeUnknown, opened.resolve(access, lookup));
        try e.expectError(error.OutcomeUnknown, opened.stage(access, "fenced writer"));
    }

    var ordinary = try tx.open(a, io, tmp.dir, leaf, config);
    defer ordinary.close();
    const generation = fixture.checkpoint.generation + 1;
    try e.expectEqual(generation, ordinary.head.generation);
    const saved = (try ordinary.resolve(access, lookup)) orelse return error.MissingFixtureReceipt;
    defer saved.deinit(a);
    try e.expect(saved.replayed);
    try e.expectEqual(generation, saved.generation);
    try outcome_codec.verify(saved.bytes, q, lookup.digest, generation);
    const retry = try ordinary.commit(access, q);
    defer retry.deinit(a);
    try e.expect(retry.replayed);
    try e.expectEqual(generation, ordinary.head.generation);
    try e.expectEqualSlices(u8, saved.bytes, retry.bytes);
    const bytes = try ordinary.boundPayload(access, tail_key, 1, hash, value.len);
    defer a.free(bytes);
    try e.expectEqualStrings(value, bytes);
    try expectPrefix(&ordinary, fixture);
}

// BEGIN REUSE VECTORS
const reuse_vectors =
    \\same hit 65
    \\collision miss 0
    \\mtime miss 0
    \\ctime miss 0
    \\limit hit 65
    \\too_big miss 0
    \\copy hit 65
    \\no_storage miss 0
;
// END REUSE VECTORS

test "transaction certified Bend2 replay cache matches bounded loose reuse" {
    const Cache = @import("storage/transaction_loose.zig").ReplayCache;
    const Scenario = enum { same, collision, mtime, ctime, limit, too_big, copy, no_storage };
    var predicted = std.mem.splitScalar(u8, reuse_vectors, '\n');
    for (std.enums.values(Scenario)) |scenario| {
        var refused = e.FailingAllocator.init(a, .{ .fail_index = 0 });
        var cache = Cache.init(if (scenario == .no_storage) refused.allocator() else a);
        defer cache.deinit();
        const size: usize = switch (scenario) {
            .limit => 1024,
            .too_big => 1025,
            else => 1,
        };
        var input: [1025]u8 = @splat(65);
        const hash = arena.blake3Multihash(input[0..size]);
        const stamp: std.Io.File.Stat = .{
            .inode = 9,
            .nlink = 1,
            .size = size,
            .permissions = .fromMode(0o600),
            .kind = .file,
            .atime = null,
            .mtime = .{ .nanoseconds = 1 },
            .ctime = .{ .nanoseconds = 2 },
            .block_size = 4096,
        };
        cache.remember(hash, stamp, input[0..size]);

        var looked_up = hash;
        var observed = stamp;
        switch (scenario) {
            .collision => looked_up[2] ^= 0x80, // Same bucket in the 128-entry cache.
            .mtime => observed.mtime.nanoseconds += 1,
            .ctime => observed.ctime.nanoseconds += 1,
            .copy => {
                var previous: [1]u8 = undefined;
                try e.expect(cache.copy(hash, stamp, &previous));
                try e.expectEqual(65, previous[0]);
                previous[0] = 0;
                input[0] = 0;
            },
            .no_storage => try e.expect(refused.has_induced_failure),
            else => {},
        }
        var output: [1025]u8 = @splat(0);
        const hit = cache.copy(looked_up, observed, output[0..size]);
        try e.expect(std.mem.allEqual(u8, output[0..size], output[0]));
        var row: [64]u8 = undefined;
        const actual = try std.fmt.bufPrint(&row, "{s} {s} {d}", .{ @tagName(scenario), if (hit) "hit" else "miss", output[0] });
        try e.expectEqualStrings(predicted.next() orelse return error.MissingPrediction, actual);
    }
    try e.expectEqual(null, predicted.next());
}
