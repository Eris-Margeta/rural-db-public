//! Two data directories and a third independent transaction witness.
//! Synthetic custody policy. Verifies local protocol order, not quorum or
//! physically independent recovery.
const std = @import("std");
const tx = @import("transaction_commit.zig");
const t = tx.types;
const w = @import("writer_witness.zig");
const storage = @import("arena.zig");
const copies = @import("restore_object.zig");
const loose = @import("transaction_loose.zig");
const outcome = @import("transaction_outcome.zig");
const slots = @import("transaction_slots.zig");
const e = std.testing;
const io = e.io;
const a = e.allocator;
const scope: t.Scope = .{ .store_id = @splat(1), .tenant_id = @splat(2), .domain_id = @splat(3) };
const log: tx.Config = .{ .scope = .{ .store_id = @splat(9), .tenant_id = @splat(2), .domain_id = @splat(3) }, .authority = @splat(5), .epoch = 7, .max_replies = 128 };
const data: tx.Config = .{ .scope = scope, .authority = @splat(4), .epoch = 8, .max_replies = 64 };
const resource: t.grants.ResourceKey = .{ .account_id = @splat(11), .unit_id = @splat(12) };
const seed: tx.Seed = .{ .id = @splat(13), .resource = resource, .maximum = 100 };
const client: t.Id = @splat(14);
const key = "compile/current";
const Host = struct {
    displaced: ?t.Id = null,
    refuse: ?t.Hash = null,
    revoked: bool = false,

    fn allowed(ctx: *anyopaque, attempt: w.Attempt) bool {
        const self: *Host = @ptrCast(@alignCast(ctx));
        if (self.revoked) return false;
        if (attempt.operation == .acquire and attempt.previous_life != null)
            return std.meta.eql(attempt.previous_life, self.displaced);
        return true;
    }
    fn object(ctx: *anyopaque, id: tx.writer.Identity, hash: t.Hash) bool {
        const self: *Host = @ptrCast(@alignCast(ctx));
        return id.scope.eql(scope) and !self.revoked and !std.meta.eql(self.refuse, @as(?t.Hash, hash));
    }
    fn policy(self: *Host) w.Policy {
        return .{ .context = self, .allow = allowed };
    }
};
fn access(config: tx.Config) tx.Access {
    return .{ .scope = config.scope, .epoch = config.epoch, .authority = config.authority, .client = client, .read = true, .write = true, .maintain = true };
}

test "transaction writer recovered replica needs a certified prefix and durable independent assignment before acting" {
    var tmp = e.tmpDir(.{});
    defer tmp.cleanup();
    var host: Host = .{};
    try tx.create(a, io, tmp.dir, "witness", log, &.{});
    for ([_][]const u8{ "old", "clone", "standby" }) |name|
        try tx.createProtected(a, io, tmp.dir, name, data, &.{seed});
    const origin = try tx.inspectProtected(a, io, tmp.dir, "old", data);
    try e.expectEqual(0, origin.slot.generation);
    var ledger = try tx.open(a, io, tmp.dir, "witness", log);
    var ledger_live = true;
    defer if (ledger_live) ledger.close();
    var witness = try w.Witness.init(&ledger, access(log), origin.identity, host.policy());
    var config = data;
    config.writer = witness.authority();
    try e.expectError(error.WitnessUnenrolled, tx.open(a, io, tmp.dir, "old", config));
    try witness.enroll();
    const owner = access(data);
    var first = try tx.open(a, io, tmp.dir, "old", config);
    var active = true;
    defer if (active) first.close();
    const first_life = first.life;
    try e.expectError(error.AccessDenied, tx.open(a, io, tmp.dir, "clone", config));
    const hash = try first.stage(owner, "exact request payload");
    const q: t.Commit = .{ .scope = scope, .epoch = data.epoch, .client = client, .serial = 1, .expected = &.{.{ .key = key, .generation = 0 }}, .writes = &.{.{ .key = key, .address = hash }}, .allocations = &.{.{ .operation = .reserve, .scope = scope, .resource = resource, .parent_reservation_id = seed.id, .reservation_id = @splat(15), .previous_generation = 1, .quantity = 25 }}, .reply = hash };
    const result = try first.commit(owner, q);
    defer result.deinit(a);
    _ = try first.checkpoint(owner, .{ .scope = scope, .generation = 1 });
    const expected = first.directory.slot;
    try e.expectEqual(2, expected.generation);
    const donor = try tmp.dir.openDir(io, "old/arena", .{ .follow_symlinks = false });
    defer donor.close(io);
    var budget: copies.Budget = .{ .objects = 128, .bytes = 1 << 20 };
    const inputs: tx.CatchUp = .{ .budget = &budget, .donors = &.{donor}, .context = &host, .allow = Host.object };
    config.minimum_generation = 2;
    host.refuse = hash;
    try e.expectError(error.AccessDenied, tx.openRecovering(a, io, tmp.dir, "clone", config, inputs));
    try e.expectEqual(0, (try tx.inspectProtected(a, io, tmp.dir, "clone", data)).slot.generation);
    host.refuse = null;
    var tiny = inputs;
    tiny.max_replay_bytes = 1;
    try e.expectError(error.OverBudget, tx.openRecovering(a, io, tmp.dir, "clone", config, tiny));
    try e.expectEqual(0, (try tx.inspectProtected(a, io, tmp.dir, "clone", data)).slot.generation);
    // Verified data can catch up but does not confer an active life.
    try e.expectError(error.AccessDenied, tx.openRecovering(a, io, tmp.dir, "clone", config, inputs));
    const passive = try tx.inspectProtected(a, io, tmp.dir, "clone", data);
    try e.expectEqual(expected, passive.slot);
    try e.expectEqual(1, passive.live_replies);
    try e.expectEqual(3, passive.finish_debt); // Close envelope, settle and return the direct hold.
    try e.expectEqual(first_life, (try first.describe(owner, .{ .scope = scope })).life);

    host.displaced = first_life;
    var second = try tx.open(a, io, tmp.dir, "clone", config);
    var second_live = true;
    defer if (second_live) second.close();
    try e.expectError(error.WriterFenced, first.commit(owner, q));
    try e.expectError(error.OutcomeUnknown, first.stage(owner, "old owner"));
    first.close();
    active = false;
    const retry = try second.commit(owner, q);
    defer retry.deinit(a);
    try e.expect(retry.replayed);
    try e.expectEqualSlices(u8, result.bytes, retry.bytes);
    try e.expectEqual(75, (try second.balance(owner, resource, seed.id)).?.free);
    try e.expectEqual(25, (try second.balance(owner, resource, seed.id)).?.direct);
    const active_life = second.life;
    // Simulate loss of the owner before it can durably release its life.
    host.revoked = true;
    second.close();
    second_live = false;
    ledger.close();
    ledger_live = false;
    host.revoked = false;
    ledger = try tx.open(a, io, tmp.dir, "witness", log);
    ledger_live = true;
    witness = try w.Witness.init(&ledger, access(log), origin.identity, host.policy());
    config.writer = witness.authority();
    try e.expectError(error.AccessDenied, tx.open(a, io, tmp.dir, "clone", config));
    host.displaced = active_life;
    var last = try tx.openRecovering(a, io, tmp.dir, "standby", config, inputs);
    defer last.close();
    const final = try last.commit(owner, q);
    defer final.deinit(a);
    try e.expect(final.replayed);
    try e.expectEqualSlices(u8, result.bytes, final.bytes);
    try e.expectEqual(expected, last.directory.slot);
    try e.expectEqual(storage.blake3Multihash("exact request payload"), hash);
    try e.expectEqual(75, (try last.balance(owner, resource, seed.id)).?.free);
}

const RemoteFixture = struct {
    parent: std.Io.Dir,
    host: Host = .{},
    ledger: tx.Store = undefined,
    ledger_live: bool = false,
    witness: w.Witness = undefined,
    identity: tx.writer.Identity = undefined,

    fn setup(self: *RemoteFixture) !void {
        try tx.create(a, io, self.parent, "witness", log, &.{});
        for ([_][]const u8{ "sender", "receiver" }) |name|
            try tx.createProtected(a, io, self.parent, name, data, &.{seed});
        self.identity = (try tx.inspectProtected(a, io, self.parent, "sender", data)).identity;
        try self.loadWitness();
        errdefer self.close();
        try self.witness.enroll();
    }

    fn loadWitness(self: *RemoteFixture) !void {
        self.ledger = try tx.open(a, io, self.parent, "witness", log);
        self.ledger_live = true;
        errdefer self.close();
        self.witness = try w.Witness.init(&self.ledger, access(log), self.identity, self.host.policy());
    }

    fn close(self: *RemoteFixture) void {
        if (self.ledger_live) self.ledger.close();
        self.ledger_live = false;
    }

    fn config(self: *RemoteFixture) tx.Config {
        var bound = data;
        bound.writer = self.witness.authority();
        return bound;
    }

    fn expectSlot(self: *RemoteFixture, expected: slots.Slot) !void {
        try e.expectEqualDeep(expected, (try tx.inspectProtected(a, io, self.parent, "receiver", data)).slot);
    }
};

const RemoteSource = struct {
    dir: std.Io.Dir,
    host: *Host,
    descriptor: t.Hash,
    fault: union(enum) {
        none,
        missing: t.Hash,
        corrupt: t.Hash,
        truncated: t.Hash,
        revoke_on_size: t.Hash,
        revoke_on_read: t.Hash,
    } = .none,
    probes: usize = 0,
    reads: usize = 0,
    descriptor_probes: usize = 0,
    descriptor_reads: usize = 0,
    truncated_reads: usize = 0,

    fn size(ctx: *anyopaque, hash: t.Hash) !u64 {
        const self: *RemoteSource = @ptrCast(@alignCast(ctx));
        self.probes += 1;
        if (std.meta.eql(self.descriptor, hash)) self.descriptor_probes += 1;
        switch (self.fault) {
            .missing => |address| if (std.meta.eql(hash, address)) return error.NotFound,
            .revoke_on_size => |address| if (std.meta.eql(hash, address)) {
                self.host.refuse = hash;
            },
            else => {},
        }
        const file = try loose.open(io, self.dir, hash, std.math.maxInt(u64), null);
        defer file.close(io);
        return (try file.stat(io)).size;
    }

    fn read(ctx: *anyopaque, hash: t.Hash, declared_size: u64, offset: u64, buffer: []u8) !usize {
        const self: *RemoteSource = @ptrCast(@alignCast(ctx));
        self.reads += 1;
        if (std.meta.eql(self.descriptor, hash)) self.descriptor_reads += 1;
        const file = try loose.open(io, self.dir, hash, std.math.maxInt(u64), null);
        defer file.close(io);
        try e.expectEqual((try file.stat(io)).size, declared_size);
        const count = try file.readPositionalAll(io, buffer, offset);
        switch (self.fault) {
            .corrupt => |address| if (std.meta.eql(hash, address) and count != 0) {
                buffer[0] ^= 1;
            },
            .truncated => |address| if (std.meta.eql(hash, address)) {
                self.truncated_reads += 1;
                if (offset != 0 and count != 0) return count - 1;
            },
            .revoke_on_read => |address| if (std.meta.eql(hash, address)) {
                self.host.refuse = hash;
            },
            else => {},
        }
        return count;
    }

    fn inputs(self: *RemoteSource, fixture: *RemoteFixture, target: slots.Slot, budget: *copies.Budget) tx.CatchUp {
        return .{
            .remote = .{ .identity = fixture.identity, .target = target, .source = .{ .context = self, .size = size, .read = read } },
            .budget = budget,
            .context = &fixture.host,
            .allow = Host.object,
        };
    }
};

const remote_budget: copies.Budget = .{ .objects = 128, .bytes = 1 << 20 };

test "transaction writer remote binds both identity and exact certified slot before probing" {
    var tmp = e.tmpDir(.{});
    defer tmp.cleanup();
    var fixture: RemoteFixture = .{ .parent = tmp.dir };
    try fixture.setup();
    defer fixture.close();
    const base = (try tx.inspectProtected(a, io, tmp.dir, "receiver", data)).slot;
    var sender = try tx.open(a, io, tmp.dir, "sender", fixture.config());
    defer sender.close();
    const owner = access(data);
    const payload = try sender.stage(owner, "bound reply");
    const result = try sender.commit(owner, .{ .scope = scope, .epoch = data.epoch, .client = client, .serial = 1, .reply = payload });
    defer result.deinit(a);
    const target = sender.directory.slot;
    var remote: RemoteSource = .{ .dir = sender.directory.data.dir, .host = &fixture.host, .descriptor = target.descriptor };
    var budget = remote_budget;
    const inputs = remote.inputs(&fixture, target, &budget);
    var different_identity = inputs;
    different_identity.remote.?.identity.authority[0] ^= 1;
    try e.expectError(error.WrongAuthority, tx.openRecovering(a, io, tmp.dir, "receiver", fixture.config(), different_identity));
    var different_descriptor = inputs;
    different_descriptor.remote.?.target.descriptor = storage.blake3Multihash("another descriptor at the same generation");
    try e.expectError(error.WrongAuthority, tx.openRecovering(a, io, tmp.dir, "receiver", fixture.config(), different_descriptor));
    var different_predecessor = inputs;
    different_predecessor.remote.?.target.previous = storage.blake3Multihash("another predecessor");
    try e.expectError(error.WrongAuthority, tx.openRecovering(a, io, tmp.dir, "receiver", fixture.config(), different_predecessor));
    try e.expectEqual(0, remote.probes);
    try e.expectEqual(0, remote.reads);
    try e.expectEqualDeep(remote_budget, budget);
    try fixture.expectSlot(base);

    fixture.host.displaced = sender.life;
    var receiver = try tx.openRecovering(a, io, tmp.dir, "receiver", fixture.config(), inputs);
    defer receiver.close();
    try e.expectEqualDeep(target, receiver.directory.slot);
    try e.expect(remote.probes > 0);
    try e.expect(remote.reads > 0);
}

fn failSlotWrite(_: *anyopaque, step: slots.Step) !void {
    if (step == .write) return error.TestLostReply;
}

test "transaction writer remote resumes a verified closure after transfer failures and replays the lost reply" {
    var tmp = e.tmpDir(.{});
    defer tmp.cleanup();
    var fixture: RemoteFixture = .{ .parent = tmp.dir };
    try fixture.setup();
    defer fixture.close();
    const base = (try tx.inspectProtected(a, io, tmp.dir, "receiver", data)).slot;
    const owner = access(data);
    var sender = try tx.open(a, io, tmp.dir, "sender", fixture.config());
    var sender_live = true;
    defer if (sender_live) sender.close();
    const initial = try sender.stage(owner, "first receipt");
    const accepted = try sender.commit(owner, .{ .scope = scope, .epoch = data.epoch, .client = client, .serial = 1, .reply = initial });
    defer accepted.deinit(a);
    try e.expectEqual(1, accepted.generation);
    const payload = blk: {
        const bytes = try a.alloc(u8, 3 * 64 * 1024 + 97);
        defer a.free(bytes);
        var random = std.Random.DefaultPrng.init(45);
        random.random().bytes(bytes);
        break :blk try sender.stage(owner, bytes);
    };
    const q: t.Commit = .{
        .scope = scope,
        .epoch = data.epoch,
        .client = client,
        .serial = 2,
        .reply = payload,
        .expected = &.{.{ .key = key, .generation = 0 }},
        .writes = &.{.{ .key = key, .address = payload }},
        .allocations = &.{.{ .operation = .reserve, .scope = scope, .resource = resource, .parent_reservation_id = seed.id, .reservation_id = @splat(15), .previous_generation = 1, .quantity = 25 }},
    };
    sender.hook = .{ .context = &fixture.host, .visit = failSlotWrite };
    try e.expectError(error.OutcomeUnknown, sender.commit(owner, q));
    try e.expectEqual(1, sender.directory.slot.generation);
    const displaced = sender.life;
    // The dead sender cannot acknowledge release. Restart must recover the
    // authority's original life and committed cut.
    fixture.host.revoked = true;
    sender.close();
    sender_live = false;
    fixture.host.revoked = false;
    fixture.close();
    try fixture.loadWitness();
    var config = fixture.config();
    const gate = config.writer.?;
    const target = try gate.current(gate.context, fixture.identity);
    try e.expectEqual(2, target.generation);
    config.minimum_generation = target.generation;

    const donor = try tmp.dir.openDir(io, "sender/arena", .{ .follow_symlinks = false });
    defer donor.close(io);
    const destination = try tmp.dir.openDir(io, "receiver/arena", .{ .follow_symlinks = false });
    defer destination.close(io);
    var remote: RemoteSource = .{ .dir = donor, .host = &fixture.host, .descriptor = target.descriptor };
    var budget: copies.Budget = .{ .objects = 0, .bytes = remote_budget.bytes };
    const inputs = remote.inputs(&fixture, target, &budget);
    try e.expectError(error.OverBudget, tx.openRecovering(a, io, tmp.dir, "receiver", config, inputs));
    try e.expectEqual(0, remote.probes);
    budget = .{ .objects = 1, .bytes = 1 };
    try e.expectError(error.OverBudget, tx.openRecovering(a, io, tmp.dir, "receiver", config, inputs));
    try e.expectEqual(1, remote.probes);
    try e.expectEqual(0, remote.reads);
    try fixture.expectSlot(base);

    budget = remote_budget;
    remote.fault = .{ .revoke_on_size = target.descriptor };
    try e.expectError(error.AccessDenied, tx.openRecovering(a, io, tmp.dir, "receiver", config, inputs));
    try e.expectEqual(2, remote.probes);
    try e.expectEqual(0, remote.reads);
    fixture.host.refuse = null;
    remote.fault = .{ .revoke_on_read = target.descriptor };
    try e.expectError(error.AccessDenied, tx.openRecovering(a, io, tmp.dir, "receiver", config, inputs));
    try e.expectEqual(1, remote.reads);
    try e.expectError(error.NotFound, loose.open(io, destination, target.descriptor, remote_budget.bytes, null));
    try fixture.expectSlot(base);

    fixture.host.refuse = null;
    remote.fault = .{ .missing = q.reply };
    try e.expectError(error.MissingDependency, tx.openRecovering(a, io, tmp.dir, "receiver", config, inputs));
    const descriptor = try loose.open(io, destination, target.descriptor, remote_budget.bytes, null);
    descriptor.close(io);
    const descriptor_probes = remote.descriptor_probes;
    const descriptor_reads = remote.descriptor_reads;
    try fixture.expectSlot(base);

    remote.fault = .{ .corrupt = q.reply };
    try e.expectError(error.UnverifiedDonor, tx.openRecovering(a, io, tmp.dir, "receiver", config, inputs));
    try e.expectError(error.NotFound, loose.open(io, destination, q.reply, remote_budget.bytes, null));
    try fixture.expectSlot(base);
    remote.fault = .{ .truncated = q.reply };
    try e.expectError(error.UnverifiedDonor, tx.openRecovering(a, io, tmp.dir, "receiver", config, inputs));
    try e.expect(remote.truncated_reads > 1);
    try e.expectError(error.NotFound, loose.open(io, destination, q.reply, remote_budget.bytes, null));
    try fixture.expectSlot(base);

    remote.fault = .none;
    try e.expectError(error.AccessDenied, tx.openRecovering(a, io, tmp.dir, "receiver", config, inputs));
    try fixture.expectSlot(target);
    try e.expectEqual(descriptor_probes, remote.descriptor_probes);
    try e.expectEqual(descriptor_reads, remote.descriptor_reads);

    const wire = try tx.wire.encode(a, .{ .commit = q });
    defer a.free(wire);
    const digest = tx.wire.digest(wire);
    const expected = try outcome.encode(a, q, digest, target.generation);
    defer a.free(expected);
    fixture.host.displaced = displaced;
    var receiver = try tx.open(a, io, tmp.dir, "receiver", config);
    defer receiver.close();
    const resolved = (try receiver.resolve(owner, .{ .scope = scope, .client = client, .serial = q.serial, .digest = digest })) orelse return error.TestMissingReply;
    defer resolved.deinit(a);
    try e.expectEqualSlices(u8, expected, resolved.bytes);
    const replay = try receiver.commit(owner, q);
    defer replay.deinit(a);
    try e.expect(replay.replayed);
    try e.expectEqual(target.generation, replay.generation);
    try e.expectEqualSlices(u8, expected, replay.bytes);
    try e.expectEqualDeep(target, receiver.directory.slot);
    try e.expectEqual(75, (try receiver.balance(owner, resource, seed.id)).?.free);
    try e.expectEqual(25, (try receiver.balance(owner, resource, seed.id)).?.direct);
}

const ShardSyncFault = struct {
    inode: std.Io.File.INode,
    hits: usize = 0,

    fn sync(ctx: ?*anyopaque, file: std.Io.File) std.Io.File.SyncError!void {
        const self = shard_sync_fault orelse unreachable;
        const stat = file.stat(io) catch return io.vtable.fileSync(ctx, file);
        if (stat.kind == .directory and stat.inode == self.inode) {
            self.hits += 1;
            return error.InputOutput;
        }
        return io.vtable.fileSync(ctx, file);
    }
};

threadlocal var shard_sync_fault: ?*ShardSyncFault = null;

test "transaction writer covers prepared descriptor shards on cached and same-slot reopen" {
    var tmp = e.tmpDir(.{});
    defer tmp.cleanup();
    var fixture: RemoteFixture = .{ .parent = tmp.dir };
    try fixture.setup();
    defer fixture.close();
    const config = fixture.config();
    const base = (try tx.inspectProtected(a, io, tmp.dir, "receiver", data)).slot;
    const target = blk: {
        var sender = try tx.open(a, io, tmp.dir, "sender", config);
        defer sender.close();
        const owner = access(data);
        const payload = try sender.stage(owner, "prepared reply");
        const result = try sender.commit(owner, .{
            .scope = scope,
            .epoch = data.epoch,
            .client = client,
            .serial = 1,
            .reply = payload,
        });
        defer result.deinit(a);
        const target = sender.directory.slot;
        var remote: RemoteSource = .{ .dir = sender.directory.data.dir, .host = &fixture.host, .descriptor = target.descriptor };
        var budget = remote_budget;
        try tx.prepareReplica(a, io, tmp.dir, "receiver", data, remote.inputs(&fixture, target, &budget));
        try e.expect(remote.descriptor_reads > 0);
        break :blk target;
    };
    try fixture.expectSlot(base);

    const arena = try tmp.dir.openDir(io, "receiver/arena", .{ .follow_symlinks = false });
    defer arena.close(io);
    const name = storage.hexName(target.descriptor);
    const stat = try arena.statFile(io, name[4..6], .{ .follow_symlinks = false });
    try e.expectEqual(.directory, stat.kind);
    var injected: ShardSyncFault = .{ .inode = stat.inode };
    shard_sync_fault = &injected;
    defer shard_sync_fault = null;
    var table = io.vtable.*;
    table.fileSync = ShardSyncFault.sync;
    var fault_io = io;
    fault_io.vtable = &table;

    try e.expectError(error.InputOutput, tx.open(a, fault_io, tmp.dir, "receiver", config));
    try e.expectEqual(1, injected.hits);
    try fixture.expectSlot(base);

    const alternate = try tmp.dir.createDirPathOpen(io, "unused-donor", .{});
    defer alternate.close(io);
    var budget: copies.Budget = .{ .objects = 0, .bytes = 0 };
    const inputs: tx.CatchUp = .{
        .donors = &.{alternate},
        .budget = &budget,
        .context = &fixture.host,
        .allow = Host.object,
    };
    try e.expectError(error.InputOutput, tx.openRecovering(a, fault_io, tmp.dir, "receiver", config, inputs));
    try e.expectEqual(2, injected.hits);
    try fixture.expectSlot(base);
    {
        var receiver = try tx.openRecovering(a, io, tmp.dir, "receiver", config, inputs);
        defer receiver.close();
        try e.expectEqualDeep(target, receiver.directory.slot);
    }

    try e.expectError(error.InputOutput, tx.open(a, fault_io, tmp.dir, "receiver", config));
    try e.expectEqual(3, injected.hits);
    try fixture.expectSlot(target);
    var reopened = try tx.open(a, io, tmp.dir, "receiver", config);
    defer reopened.close();
    try e.expectEqualDeep(target, reopened.directory.slot);
}
