//! A protected transaction origin and a separate durable witness. The origin
//! used by the donor is closed between committing and replaying its receipt.
const std = @import("std");
const tx = @import("transaction_commit.zig");
const t = tx.types;
const witness = @import("writer_witness.zig");
const slots = @import("transaction_slots.zig");
const copies = @import("restore_object.zig");
const loose = @import("transaction_loose.zig");
const arena = @import("arena.zig");

const e = std.testing;
const a = e.allocator;
const io = e.io;
const chunk_bytes = 64 * 1024;
const origin_leaf = "origin";
const witness_leaf = "witness";
const receiver_leaf = "receiver";
const committed_key = "build/current";
const uncommitted_content = "staged without a transaction";
const full_budget: copies.Budget = .{ .objects = 64, .bytes = 1 << 20 };

const origin_config: tx.Config = .{
    .scope = .{ .store_id = @splat(1), .tenant_id = @splat(2), .domain_id = @splat(3) },
    .authority = @splat(4),
    .epoch = 8,
    .max_replies = 64,
};
const witness_config: tx.Config = .{
    .scope = .{ .store_id = @splat(9), .tenant_id = @splat(2), .domain_id = @splat(3) },
    .authority = @splat(5),
    .epoch = 7,
    .max_replies = 128,
};

fn access(config: tx.Config) tx.Access {
    return .{
        .scope = config.scope,
        .authority = config.authority,
        .epoch = config.epoch,
        .client = @splat(14),
        .read = true,
        .write = true,
        .maintain = true,
    };
}

fn permitOwner(_: *anyopaque, attempt: witness.Attempt) bool {
    return attempt.operation != .acquire or attempt.previous_life == null;
}

const Fixture = struct {
    dir: std.Io.Dir,
    ledger: tx.Store = undefined,
    gate: witness.Witness = undefined,
    identity: tx.writer.Identity = undefined,
    target: slots.Slot = undefined,
    request: t.Commit = undefined,
    writes: [1]t.Write = undefined,
    receipt: tx.Result = undefined,
    staged: t.Hash = undefined,
    refuse: ?t.Hash = null,

    fn setup(self: *Fixture, content: []const u8) !void {
        try tx.createProtected(a, io, self.dir, origin_leaf, origin_config, &.{});
        try tx.create(a, io, self.dir, witness_leaf, witness_config, &.{});
        self.identity = (try tx.inspectProtected(a, io, self.dir, origin_leaf, origin_config)).identity;
        self.ledger = try tx.open(a, io, self.dir, witness_leaf, witness_config);
        errdefer self.ledger.close();
        self.gate = try witness.Witness.init(&self.ledger, access(witness_config), self.identity, .{
            .context = self,
            .allow = permitOwner,
        });
        try self.gate.enroll();

        var origin = try tx.open(a, io, self.dir, origin_leaf, self.config());
        defer origin.close();
        const owner = access(origin_config);
        const hash = try origin.stage(owner, content);
        self.writes = .{.{ .key = committed_key, .address = hash }};
        self.request = .{
            .scope = owner.scope,
            .epoch = owner.epoch,
            .client = owner.client,
            .serial = 1,
            .expected = &.{.{ .key = committed_key, .generation = 0 }},
            .writes = &self.writes,
            .reply = hash,
        };
        self.receipt = try origin.commit(owner, self.request);
        errdefer self.receipt.deinit(a);
        self.target = origin.directory.slot;
        self.staged = try origin.stage(owner, uncommitted_content);
    }

    fn close(self: *Fixture) void {
        self.receipt.deinit(a);
        self.ledger.close();
    }

    fn config(self: *Fixture) tx.Config {
        var cfg = origin_config;
        cfg.writer = self.gate.authority();
        return cfg;
    }

    fn plan(self: *Fixture, budget: *copies.Budget) tx.Donor.Plan {
        return .{ .identity = self.identity, .target = self.target, .context = self, .allow = allow, .budget = budget };
    }

    fn open(self: *Fixture, budget: *copies.Budget) !tx.Donor {
        return tx.Donor.open(a, io, self.dir, origin_leaf, self.config(), self.plan(budget));
    }

    fn allow(context: *anyopaque, identity: tx.writer.Identity, target: slots.Slot, hash: t.Hash) bool {
        const self: *Fixture = @ptrCast(@alignCast(context));
        return std.meta.eql(self.identity, identity) and std.meta.eql(self.target, target) and
            !std.meta.eql(self.refuse, @as(?t.Hash, hash));
    }
};

test "transaction writer donor serves a committed multichunk reply without changing the certified cut" {
    var tmp = e.tmpDir(.{});
    defer tmp.cleanup();
    const bytes = try a.alloc(u8, 2 * chunk_bytes + 17);
    defer a.free(bytes);
    var random = std.Random.DefaultPrng.init(45);
    random.random().bytes(bytes);
    var fixture: Fixture = .{ .dir = tmp.dir };
    try fixture.setup(bytes);
    defer fixture.close();
    const witness_slot = fixture.ledger.directory.slot;

    var budget = full_budget;
    {
        var sender = try fixture.open(&budget);
        defer sender.close();
        try e.expectError(error.WouldBlock, tx.open(a, io, tmp.dir, origin_leaf, fixture.config()));
        const stream = sender.stream();
        const hash = fixture.request.reply;
        const size = try stream.size(stream.context, hash);
        try e.expectEqual(bytes.len, size);
        try e.expectEqualDeep(copies.Budget{ .objects = full_budget.objects - 1, .bytes = full_budget.bytes - size }, budget);
        var buffer: [chunk_bytes]u8 = undefined;
        var offset: usize = 0;
        while (offset < bytes.len) {
            const chunk = buffer[0..@min(buffer.len, bytes.len - offset)];
            try e.expectEqual(chunk.len, try stream.read(stream.context, hash, size, offset, chunk));
            try e.expectEqualSlices(u8, bytes[offset..][0..chunk.len], chunk);
            offset += chunk.len;
        }
        try e.expectEqualDeep(copies.Budget{ .objects = full_budget.objects - 1, .bytes = full_budget.bytes - size }, budget);
    }
    try e.expectEqualDeep(witness_slot, fixture.ledger.directory.slot);
    const authority = fixture.gate.authority();
    try e.expectEqualDeep(fixture.target, try authority.current(authority.context, fixture.identity));
    const origin_slot = (try tx.inspectProtected(a, io, tmp.dir, origin_leaf, origin_config)).slot;
    try e.expectEqualDeep(fixture.target, origin_slot);

    var origin = try tx.open(a, io, tmp.dir, origin_leaf, fixture.config());
    defer origin.close();
    const raw = try tx.wire.encode(a, .{ .commit = fixture.request });
    defer a.free(raw);
    const owner = access(origin_config);
    const resolved = (try origin.resolve(owner, .{
        .scope = owner.scope,
        .client = owner.client,
        .serial = fixture.request.serial,
        .digest = tx.wire.digest(raw),
    })) orelse return error.TestMissingReply;
    defer resolved.deinit(a);
    try e.expectEqualSlices(u8, fixture.receipt.bytes, resolved.bytes);
    const retry = try origin.commit(owner, fixture.request);
    defer retry.deinit(a);
    try e.expect(retry.replayed);
    try e.expectEqual(fixture.receipt.generation, retry.generation);
    try e.expectEqualSlices(u8, fixture.receipt.bytes, retry.bytes);
    try e.expectEqualDeep(fixture.target, origin.directory.slot);
}

test "transaction writer donor denies staged content and latches policy revocation before read" {
    var tmp = e.tmpDir(.{});
    defer tmp.cleanup();
    const content = "committed";
    var fixture: Fixture = .{ .dir = tmp.dir };
    try fixture.setup(content);
    defer fixture.close();
    const physical = try tmp.dir.openDir(io, origin_leaf ++ "/arena", .{ .follow_symlinks = false });
    defer physical.close(io);
    const staged = try loose.open(io, physical, fixture.staged, uncommitted_content.len, .{});
    staged.close(io);

    var budget = full_budget;
    const reply = fixture.request.reply;
    for ([_]t.Hash{ fixture.staged, reply }) |hash| {
        var sender = try fixture.open(&budget);
        defer sender.close();
        if (std.meta.eql(hash, reply)) fixture.refuse = reply;
        const stream = sender.stream();
        try e.expectError(error.AccessDenied, stream.size(stream.context, hash));
        fixture.refuse = null;
        try e.expectError(error.DonorClosed, stream.size(stream.context, reply));
    }
    try e.expectEqualDeep(copies.Budget{ .objects = full_budget.objects - 2, .bytes = full_budget.bytes }, budget);

    var sender = try fixture.open(&budget);
    defer sender.close();
    const stream = sender.stream();
    const size = try stream.size(stream.context, reply);
    fixture.refuse = reply;
    const blank: [content.len]u8 = @splat(0);
    var buffer = blank;
    try e.expectError(error.AccessDenied, stream.read(stream.context, reply, size, 0, &buffer));
    try e.expectEqualSlices(u8, &blank, &buffer);
    fixture.refuse = null;
    try e.expectError(error.DonorClosed, stream.size(stream.context, reply));
    try e.expectEqualDeep(copies.Budget{ .objects = full_budget.objects - 3, .bytes = full_budget.bytes - size }, budget);
}

test "transaction writer donor rejects an unrequested address or invalid read range" {
    var tmp = e.tmpDir(.{});
    defer tmp.cleanup();
    const content = "committed";
    var fixture: Fixture = .{ .dir = tmp.dir };
    try fixture.setup(content);
    defer fixture.close();
    const reply = fixture.request.reply;
    const Invalid = enum { address, declared_size, offset, empty, exceeds_total, exceeds_chunk };
    var budget = full_budget;
    var buffer: [chunk_bytes + 1]u8 = undefined;
    for (std.enums.values(Invalid)) |fault| {
        var sender = try fixture.open(&budget);
        defer sender.close();
        const stream = sender.stream();
        const size = try stream.size(stream.context, reply);
        const read_hash = if (fault == .address) fixture.target.descriptor else reply;
        const read_size = if (fault == .declared_size) size + 1 else size;
        const offset: u64 = if (fault == .offset) 1 else 0;
        const count = switch (fault) {
            .empty => 0,
            .exceeds_total => content.len + 1,
            .exceeds_chunk => buffer.len,
            else => content.len,
        };
        try e.expectError(error.InvalidRange, stream.read(stream.context, read_hash, read_size, offset, buffer[0..count]));
        try e.expectError(error.DonorClosed, stream.read(stream.context, reply, size, 0, buffer[0..content.len]));
    }
}

test "transaction writer donor binds the exact authority cut and applies replay and transfer budgets" {
    var tmp = e.tmpDir(.{});
    defer tmp.cleanup();
    const content = "committed";
    var fixture: Fixture = .{ .dir = tmp.dir };
    try fixture.setup(content);
    defer fixture.close();
    const witness_slot = fixture.ledger.directory.slot;
    var budget = full_budget;
    const config = fixture.config();

    var wrong = fixture.plan(&budget);
    wrong.identity.authority[0] ^= 1;
    try e.expectError(error.WrongAuthority, tx.Donor.open(a, io, tmp.dir, origin_leaf, config, wrong));
    wrong = fixture.plan(&budget);
    wrong.target.descriptor = arena.blake3Multihash("wrong certified descriptor");
    try e.expectError(error.WrongAuthority, tx.Donor.open(a, io, tmp.dir, origin_leaf, config, wrong));
    wrong = fixture.plan(&budget);
    wrong.target.previous = arena.blake3Multihash("wrong certified predecessor");
    try e.expectError(error.WrongAuthority, tx.Donor.open(a, io, tmp.dir, origin_leaf, config, wrong));

    var small = fixture.plan(&budget);
    small.max_replay_visits = 1;
    try e.expectError(error.OverBudget, tx.Donor.open(a, io, tmp.dir, origin_leaf, config, small));
    small = fixture.plan(&budget);
    small.max_replay_bytes = 1;
    try e.expectError(error.OverBudget, tx.Donor.open(a, io, tmp.dir, origin_leaf, config, small));
    small = fixture.plan(&budget);
    small.max_objects = 1;
    try e.expectError(error.OverBudget, tx.Donor.open(a, io, tmp.dir, origin_leaf, config, small));
    try e.expectEqualDeep(full_budget, budget);

    for ([_]copies.Budget{ .{ .objects = 0, .bytes = content.len }, .{ .objects = 1, .bytes = content.len - 1 } }) |limits| {
        budget = limits;
        var sender = try fixture.open(&budget);
        defer sender.close();
        const stream = sender.stream();
        const reply = fixture.request.reply;
        try e.expectError(error.OverBudget, stream.size(stream.context, reply));
        try e.expectError(error.DonorClosed, stream.size(stream.context, reply));
        try e.expectEqualDeep(copies.Budget{ .objects = 0, .bytes = limits.bytes }, budget);
    }
    try e.expectEqualDeep(witness_slot, fixture.ledger.directory.slot);
}

const Preparation = struct {
    fixture: *Fixture,
    source: copies.Stream,
    probes: usize = 0,
    reads: usize = 0,

    fn inputs(self: *Preparation, budget: *copies.Budget) tx.CatchUp {
        return .{
            .remote = .{
                .identity = self.fixture.identity,
                .target = self.fixture.target,
                .source = .{ .context = self, .size = size, .read = read },
            },
            .budget = budget,
            .context = self,
            .allow = allow,
        };
    }

    fn allow(context: *anyopaque, identity: tx.writer.Identity, hash: t.Hash) bool {
        const self: *Preparation = @ptrCast(@alignCast(context));
        return Fixture.allow(self.fixture, identity, self.fixture.target, hash);
    }

    fn size(context: *anyopaque, hash: t.Hash) !u64 {
        const self: *Preparation = @ptrCast(@alignCast(context));
        self.probes += 1;
        return self.source.size(self.source.context, hash);
    }

    fn read(context: *anyopaque, hash: t.Hash, total: u64, offset: u64, bytes: []u8) !usize {
        const self: *Preparation = @ptrCast(@alignCast(context));
        self.reads += 1;
        return self.source.read(self.source.context, hash, total, offset, bytes);
    }
};

test "transaction writer donor stages and re-exports a proposal while the receiver stays inactive" {
    var tmp = e.tmpDir(.{});
    defer tmp.cleanup();
    const content = "proposal payload";
    var fixture: Fixture = .{ .dir = tmp.dir };
    try fixture.setup(content);
    defer fixture.close();
    const witness_slot = fixture.ledger.directory.slot;
    try tx.createProtected(a, io, tmp.dir, receiver_leaf, origin_config, &.{});
    const genesis = try tx.inspectProtected(a, io, tmp.dir, receiver_leaf, origin_config);
    try e.expectEqualDeep(fixture.identity, genesis.identity);
    try e.expectEqual(0, genesis.slot.generation);

    var sender_budget = full_budget;
    var sender = try fixture.open(&sender_budget);
    defer sender.close();
    var prepare: Preparation = .{ .fixture = &fixture, .source = sender.stream() };
    var budget: copies.Budget = .{ .objects = 0, .bytes = 0 };
    const inputs = prepare.inputs(&budget);
    const plan = fixture.plan(&budget);
    try e.expectError(error.Corrupt, tx.Donor.openStaged(a, io, tmp.dir, receiver_leaf, origin_config, plan));
    try e.expectError(error.WriterRequired, tx.open(a, io, tmp.dir, receiver_leaf, origin_config));

    var wrong = inputs;
    wrong.remote.?.identity.authority[0] ^= 1;
    try e.expectError(error.WrongAuthority, tx.prepareReplica(a, io, tmp.dir, receiver_leaf, origin_config, wrong));
    wrong = inputs;
    wrong.remote.?.target.epoch += 1;
    try e.expectError(error.WrongAuthority, tx.prepareReplica(a, io, tmp.dir, receiver_leaf, origin_config, wrong));
    wrong = inputs;
    wrong.remote.?.target.previous = arena.blake3Multihash("divergent predecessor");
    try e.expectError(error.DivergentHistory, tx.prepareReplica(a, io, tmp.dir, receiver_leaf, origin_config, wrong));
    wrong = inputs;
    wrong.remote.?.target = genesis.slot;
    try e.expectError(error.StaleGeneration, tx.prepareReplica(a, io, tmp.dir, receiver_leaf, origin_config, wrong));
    var older = plan;
    older.target = genesis.slot;
    try e.expectError(error.StaleGeneration, tx.Donor.openStaged(a, io, tmp.dir, receiver_leaf, origin_config, older));

    try e.expectError(error.OverBudget, tx.prepareReplica(a, io, tmp.dir, receiver_leaf, origin_config, inputs));
    budget = full_budget;
    fixture.refuse = fixture.target.descriptor;
    try e.expectError(error.AccessDenied, tx.prepareReplica(a, io, tmp.dir, receiver_leaf, origin_config, inputs));
    fixture.refuse = null;
    try e.expectEqual(0, prepare.probes);
    try e.expectEqual(0, prepare.reads);
    try e.expectEqualDeep(genesis, try tx.inspectProtected(a, io, tmp.dir, receiver_leaf, origin_config));

    try tx.prepareReplica(a, io, tmp.dir, receiver_leaf, origin_config, inputs);
    try e.expect(prepare.probes > 0);
    try e.expect(prepare.reads > 0);
    const probes = prepare.probes;
    const reads = prepare.reads;
    budget = .{ .objects = 0, .bytes = 0 };
    try tx.prepareReplica(a, io, tmp.dir, receiver_leaf, origin_config, inputs);
    try e.expectEqual(probes, prepare.probes);
    try e.expectEqual(reads, prepare.reads);
    try e.expectEqualDeep(genesis, try tx.inspectProtected(a, io, tmp.dir, receiver_leaf, origin_config));
    try e.expectError(error.WriterRequired, tx.open(a, io, tmp.dir, receiver_leaf, origin_config));

    budget = .{ .objects = 1, .bytes = content.len };
    {
        var staged = try tx.Donor.openStaged(a, io, tmp.dir, receiver_leaf, origin_config, plan);
        defer staged.close();
        const stream = staged.stream();
        const hash = fixture.request.reply;
        const size = try stream.size(stream.context, hash);
        var bytes: [content.len]u8 = undefined;
        try e.expectEqual(content.len, size);
        try e.expectEqual(bytes.len, try stream.read(stream.context, hash, size, 0, &bytes));
        try e.expectEqualSlices(u8, content, &bytes);
        try e.expectEqualDeep(copies.Budget{ .objects = 0, .bytes = 0 }, budget);
    }
    try e.expectEqualDeep(genesis, try tx.inspectProtected(a, io, tmp.dir, receiver_leaf, origin_config));
    try e.expectEqualDeep(witness_slot, fixture.ledger.directory.slot);
}
