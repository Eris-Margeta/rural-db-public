//! An online writer authority backed by one independently protected local
//! transaction domain. This is not a quorum and supplies no independent
//! durability or takeover evidence by itself. Use a dedicated store/client;
//! its owner must keep snapshots and competing witness homes fenced.
const std = @import("std");
const tx = @import("transaction_commit.zig");
const t = tx.types;
const f = @import("writer_fence.zig");
const slots = @import("transaction_slots.zig");
const records = @import("transaction_records.zig");
const arena = @import("arena.zig");
const Reader = @import("store_payload.zig").Reader;

const prefix = "\x00rural/writer-witness/1/";
const stream = prefix ++ "decision";
const magic = "RUWW0001";
var permit: u8 = 0;
const zero_id: t.Id = @splat(0);
const zero_hash: t.Hash = @splat(0);
const slot_bytes = 8 + 34 + 1 + 34;
const size = magic.len + 8 + 48 + 8 + 34 + 32 + 8 + 1 + 2 * slot_bytes +
    3 * (1 + 16) + 2 * (1 + slot_bytes);

pub fn authorized(q: t.Commit, token: ?*const anyopaque) bool {
    if (token == @as(?*const anyopaque, &permit)) return true;
    for (q.writes) |item| if (std.mem.startsWith(u8, item.key, prefix)) return false;
    for (q.facts) |item| if (std.mem.startsWith(u8, item.stream, prefix)) return false;
    return true;
}

pub const Operation = enum(u8) { enroll = 1, acquire = 2, check = 3, decide = 4, release = 5, conflict = 6 };

pub const Attempt = struct {
    operation: Operation,
    identity: f.Identity,
    current: slots.Slot,
    previous_life: ?t.Id = null,
    life: ?t.Id = null,
    base: ?slots.Slot = null,
    proposed: ?slots.Slot = null,
};

pub const Policy = struct {
    context: *anyopaque,
    /// Rechecked under the witness lock before publication. For takeover this
    /// must confirm the observed old life can no longer decide. For Decide it
    /// must independently confirm the successor's durable closure. This
    /// callback must be local, bounded and cannot reenter either transaction
    /// store. Recheck approval after any uncertain result.
    allow: *const fn (*anyopaque, Attempt) bool,
};

pub const Entry = struct {
    sequence: u64,
    cut: slots.Slot,
    owner: ?t.Id,
    attempt: Attempt,
};

const Loaded = struct { entry: Entry, address: t.Hash };

const Gate = struct {
    original: ?tx.Policy,
    policy: Policy,
    attempt: Attempt,

    fn allow(context: *anyopaque, client: t.Id, request_arg: t.Request) bool {
        const self: *const Gate = @ptrCast(@alignCast(context));
        if (self.original) |base| if (!base.allow(base.context, client, request_arg)) return false;
        return self.policy.allow(self.policy.context, self.attempt);
    }

    fn stage(context: *anyopaque, client: t.Id, length: usize) bool {
        const self: *const Gate = @ptrCast(@alignCast(context));
        const base = self.original orelse return true;
        const meter = base.allow_stage orelse return false;
        return meter(base.context, client, length);
    }

    fn inspect(context: *anyopaque, client: t.Id) bool {
        const self: *const Gate = @ptrCast(@alignCast(context));
        const base = self.original orelse return true;
        const enabled = base.allow_inspect orelse return false;
        return enabled(base.context, client);
    }
};

pub const Witness = struct {
    store: *tx.Store,
    access: tx.Access,
    identity: f.Identity,
    policy: Policy,
    mutex: std.Io.Mutex = .init,

    pub fn init(store: *tx.Store, access: tx.Access, identity: f.Identity, policy: Policy) !Witness {
        if (store.config.writer != null) return error.GatedWitness;
        if (std.meta.eql(identity.scope.store_id, store.config.scope.store_id)) return error.SameWitnessStore;
        if (!access.scope.eql(store.config.scope) or !access.maintain or !access.write or !access.read or
            std.meta.eql(access.client, zero_id) or !std.meta.eql(access.authority, store.config.authority))
            return error.AccessDenied;
        if (access.epoch != store.config.epoch) return error.StaleEpoch;
        if (identity.max_replies == 0) return error.WrongIdentity;
        try validCut(identity, genesis(identity));
        return .{ .store = store, .access = access, .identity = identity, .policy = policy };
    }

    /// The caller retains the witness and its store through every borrower
    /// of this callback table. Neither is owned by an attached writer.
    pub fn authority(self: *Witness) f.Authority {
        return .{ .context = self, .current = current, .acquire = acquire, .check = check, .decide = decide, .release = release };
    }

    /// Explicit, independently approved enrollment. Never infer genesis
    /// from a missing witness record during a candidate open.
    pub fn enroll(self: *Witness) !void {
        try self.mutex.lock(self.store.io);
        defer self.mutex.unlock(self.store.io);
        if (try self.load()) |_| return error.AlreadyEnrolled;
        const cut = genesis(self.identity);
        const attempt: Attempt = .{ .operation = .enroll, .identity = self.identity, .current = cut };
        try self.publish(null, cut, null, attempt);
    }

    /// Inspect historical evidence. A conflict is a retained observation,
    /// never a competing certificate or another permission to decide.
    pub fn history(self: *Witness, sequence: u64) !Entry {
        const raw = try self.store.factPayload(self.access, stream, sequence, size);
        defer self.store.a.free(raw);
        const entry = try decode(raw);
        if (entry.sequence != sequence or !std.meta.eql(entry.attempt.identity, self.identity)) return error.Corrupt;
        return entry;
    }

    fn from(context: *anyopaque, identity: f.Identity) !*Witness {
        const self: *Witness = @ptrCast(@alignCast(context));
        if (!std.meta.eql(self.identity, identity)) return error.WrongIdentity;
        return self;
    }

    fn current(context: *anyopaque, identity: f.Identity) !slots.Slot {
        const self = try from(context, identity);
        try self.mutex.lock(self.store.io);
        defer self.mutex.unlock(self.store.io);
        return (try self.required()).entry.cut;
    }

    fn acquire(context: *anyopaque, identity: f.Identity, base: slots.Slot, life: t.Id) !void {
        const self = try from(context, identity);
        try validLife(life);
        try validCut(identity, base);
        try self.mutex.lock(self.store.io);
        defer self.mutex.unlock(self.store.io);
        const old = try self.required();
        const attempt = request(old.entry, .acquire, life, base, null);
        if (!std.meta.eql(base, old.entry.cut)) return error.StaleWriterCut;
        if (isOwner(old.entry, life)) {
            if (!try self.recheck(old, attempt)) return error.WriterFenced;
            return;
        }
        try self.publish(old, base, life, attempt);
    }

    fn check(context: *anyopaque, identity: f.Identity, base: slots.Slot, life: t.Id) !bool {
        const self = try from(context, identity);
        try validLife(life);
        try validCut(identity, base);
        try self.mutex.lock(self.store.io);
        defer self.mutex.unlock(self.store.io);
        const old = try self.required();
        if (!isOwner(old.entry, life) or !std.meta.eql(base, old.entry.cut)) return false;
        return self.recheck(old, request(old.entry, .check, life, base, null));
    }

    fn decide(context: *anyopaque, identity: f.Identity, base: slots.Slot, life: t.Id, next: slots.Slot) !void {
        const self = try from(context, identity);
        try validLife(life);
        try successor(identity, base, next);
        try self.mutex.lock(self.store.io);
        defer self.mutex.unlock(self.store.io);
        const old = try self.required();
        if (!isOwner(old.entry, life)) return error.WriterFenced;
        if (std.meta.eql(base, old.entry.cut)) {
            try self.publish(old, next, life, request(old.entry, .decide, life, base, next));
            return;
        }
        const attempt = request(old.entry, .decide, life, base, next);
        if (old.entry.attempt.operation == .decide and std.meta.eql(old.entry.attempt.base, attempt.base) and
            std.meta.eql(old.entry.attempt.proposed, attempt.proposed) and std.meta.eql(old.entry.attempt.life, attempt.life))
        {
            if (!try self.recheck(old, attempt)) return error.WriterFenced;
            return;
        }

        // Retain a genuinely competing proposal only when the independent
        // host corroborates that observation. A denied claim has no effect.
        const conflict = request(old.entry, .conflict, life, base, next);
        if (!std.meta.eql(old.entry.attempt, conflict))
            self.publish(old, old.entry.cut, life, conflict) catch |err| switch (err) {
                error.AccessDenied => return error.StaleWriterCut,
                else => return err,
            };
        return error.StaleWriterCut;
    }

    fn release(context: *anyopaque, identity: f.Identity, life: t.Id) void {
        const self = from(context, identity) catch return;
        self.releaseLife(life) catch {}; // Uncertain release leaves takeover subject to host approval.
    }

    fn releaseLife(self: *Witness, life: t.Id) !void {
        try self.mutex.lock(self.store.io);
        defer self.mutex.unlock(self.store.io);
        const old = try self.required();
        if (!isOwner(old.entry, life)) return;
        try self.publish(old, old.entry.cut, null, request(old.entry, .release, life, old.entry.cut, null));
    }

    fn required(self: *Witness) !Loaded {
        return (try self.load()) orelse error.WitnessUnenrolled;
    }

    fn load(self: *Witness) !?Loaded {
        const latest = try self.store.describe(self.access, .{ .scope = self.access.scope });
        const page = try self.store.readAt(self.access, .{
            .scope = self.access.scope,
            .generation = latest.generation,
            .keys = &.{stream},
            .credit = 8192,
        });
        defer page.deinit(self.store.a);
        if (page.entries.len != 1) return error.Corrupt;
        const row = page.entries[0].value;
        const address = row.address orelse {
            if (row.generation == 0) return null;
            return error.Corrupt;
        };
        const payload = try self.store.boundPayload(self.access, stream, row.generation, address, size);
        defer self.store.a.free(payload);
        const entry = try decode(payload);
        if (entry.sequence != row.generation or !std.meta.eql(entry.attempt.identity, self.identity)) return error.WrongIdentity;
        return .{ .entry = entry, .address = address };
    }

    fn recheck(self: *Witness, old: Loaded, attempt: Attempt) !bool {
        var gate: Gate = .{ .original = self.access.policy, .policy = self.policy, .attempt = attempt };
        var caller = self.access;
        caller.policy = .{ .context = &gate, .allow = Gate.allow, .allow_inspect = Gate.inspect };
        const raw = self.store.boundPayload(caller, stream, old.entry.sequence, old.address, size) catch |err| switch (err) {
            error.AccessDenied, error.CompareFailed => return false,
            else => return err,
        };
        self.store.a.free(raw);
        return true;
    }

    fn publish(self: *Witness, old: ?Loaded, cut: slots.Slot, owner: ?t.Id, attempt: Attempt) !void {
        const previous = if (old) |record| record.entry.sequence else 0;
        const sequence = try std.math.add(u64, previous, 1);
        const raw = encode(.{ .sequence = sequence, .cut = cut, .owner = owner, .attempt = attempt });
        const address = arena.blake3Multihash(&raw);
        var gate: Gate = .{ .original = self.access.policy, .policy = self.policy, .attempt = attempt };
        var caller = self.access;
        caller.registrar = &permit;
        caller.policy = .{ .context = &gate, .allow = Gate.allow, .allow_stage = Gate.stage };
        const q: t.Commit = .{
            .scope = caller.scope,
            .epoch = caller.epoch,
            .client = caller.client,
            .serial = sequence,
            .expected = &.{.{ .key = stream, .generation = previous, .address = if (old) |record| record.address else null }},
            .writes = &.{.{ .key = stream, .address = address }},
            .facts = &.{.{ .stream = stream, .sequence = sequence, .kind = 1, .schema = 1, .payload = address }},
            .reply = address,
        };
        const accepted = self.store.commitWithReply(caller, q, &raw) catch |err| blk: {
            if (err != error.ReplayFull or previous == 0) return err;
            // Only the witness owns this client. Its durable key and fact
            // already acknowledge every earlier serial through previous.
            // Keep the entire fact history including exact decisions.
            const window = try self.store.clientWindow(self.access);
            if (window.last != previous or window.floor >= previous) return err;
            _ = try self.store.retire(caller, .{ .scope = caller.scope, .client = caller.client, .expected_floor = window.floor, .through = @min(previous, window.floor +| 64) });
            break :blk try self.store.commitWithReply(caller, q, &raw);
        };
        accepted.deinit(self.store.a);
    }
};

fn genesis(identity: f.Identity) slots.Slot {
    return .{ .scope = identity.scope, .epoch = identity.epoch, .generation = 0, .descriptor = identity.genesis, .previous = null };
}

fn validCut(identity: f.Identity, cut: slots.Slot) !void {
    if (!cut.scope.eql(identity.scope) or cut.epoch != identity.epoch or cut.epoch == 0) return error.WrongWriterCut;
    _ = try records.valid(cut.descriptor);
    _ = try records.valid(identity.genesis);
    if (cut.generation == 0) {
        if (!std.meta.eql(cut, genesis(identity))) return error.WrongWriterCut;
    } else {
        const previous = cut.previous orelse return error.WrongWriterCut;
        _ = try records.valid(previous);
        if (std.meta.eql(previous, cut.descriptor) or std.meta.eql(cut.descriptor, identity.genesis) or
            (cut.generation == 1) != std.meta.eql(previous, identity.genesis)) return error.WrongWriterCut;
    }
}

fn successor(identity: f.Identity, base: slots.Slot, next: slots.Slot) !void {
    try validCut(identity, base);
    try validCut(identity, next);
    if (next.generation == 0 or next.generation - 1 != base.generation or
        !std.meta.eql(next.previous.?, base.descriptor)) return error.WrongWriterCut;
}

fn validLife(life: t.Id) !void {
    if (std.meta.eql(life, zero_id)) return error.InvalidLife;
}

fn isOwner(entry: Entry, life: t.Id) bool {
    return std.meta.eql(entry.owner, @as(?t.Id, life));
}

fn request(entry: Entry, action: Operation, life: t.Id, base: slots.Slot, proposed: ?slots.Slot) Attempt {
    return .{ .operation = action, .identity = entry.attempt.identity, .current = entry.cut, .previous_life = entry.owner, .life = life, .base = base, .proposed = proposed };
}

fn encode(entry: Entry) [size]u8 {
    var bytes: [size]u8 = undefined;
    var w = std.Io.Writer.fixed(&bytes);
    const attempt = entry.attempt;
    const identity = attempt.identity;
    w.writeAll(magic) catch unreachable;
    w.writeInt(u64, entry.sequence, .little) catch unreachable;
    w.writeAll(&(identity.scope.store_id ++ identity.scope.tenant_id ++ identity.scope.domain_id)) catch unreachable;
    w.writeInt(u64, identity.epoch, .little) catch unreachable;
    w.writeAll(&identity.genesis) catch unreachable;
    w.writeAll(&identity.authority) catch unreachable;
    w.writeInt(u64, identity.max_replies, .little) catch unreachable;
    w.writeByte(@intFromEnum(attempt.operation)) catch unreachable;
    writeSlot(&w, entry.cut);
    writeSlot(&w, attempt.current);
    for ([_]?t.Id{ entry.owner, attempt.previous_life, attempt.life }) |life| {
        w.writeByte(@intFromBool(life != null)) catch unreachable;
        w.writeAll(&(life orelse zero_id)) catch unreachable;
    }
    for ([_]?slots.Slot{ attempt.base, attempt.proposed }) |maybe| {
        w.writeByte(@intFromBool(maybe != null)) catch unreachable;
        if (maybe) |slot| writeSlot(&w, slot) else w.writeAll(&@as([slot_bytes]u8, @splat(0))) catch unreachable;
    }
    std.debug.assert(w.buffered().len == size);
    return bytes;
}

fn writeSlot(w: *std.Io.Writer, slot: slots.Slot) void {
    w.writeInt(u64, slot.generation, .little) catch unreachable;
    w.writeAll(&slot.descriptor) catch unreachable;
    w.writeByte(@intFromBool(slot.previous != null)) catch unreachable;
    w.writeAll(&(slot.previous orelse zero_hash)) catch unreachable;
}

fn readSlot(r: *Reader, identity: f.Identity) !slots.Slot {
    const generation = try r.int(u64);
    const descriptor = (try r.hash()).*;
    const previous = try r.optionalHash();
    const result: slots.Slot = .{
        .scope = identity.scope,
        .epoch = identity.epoch,
        .generation = generation,
        .descriptor = descriptor,
        .previous = if (previous) |hash| hash.* else null,
    };
    try validCut(identity, result);
    return result;
}

fn readLife(r: *Reader) !?t.Id {
    const tag = try r.int(u8);
    const id = (try r.id()).*;
    const absent = std.meta.eql(id, zero_id);
    return switch (tag) {
        0 => if (absent) null else error.Corrupt,
        1 => if (!absent) id else error.Corrupt,
        else => error.Corrupt,
    };
}

fn readOptionalSlot(r: *Reader, identity: f.Identity) !?slots.Slot {
    return switch (try r.int(u8)) {
        0 => if (std.mem.allEqual(u8, try r.take(slot_bytes), 0)) null else error.Corrupt,
        1 => try readSlot(r, identity),
        else => error.Corrupt,
    };
}

fn decode(bytes: []const u8) !Entry {
    if (bytes.len != size or !std.mem.eql(u8, bytes[0..magic.len], magic)) return error.Corrupt;
    var r = Reader.init(bytes[magic.len..]);
    const sequence = try r.int(u64);
    const identity: f.Identity = .{
        .scope = .{ .store_id = (try r.id()).*, .tenant_id = (try r.id()).*, .domain_id = (try r.id()).* },
        .epoch = try r.int(u64),
        .genesis = (try r.hash()).*,
        .authority = (try r.take(32))[0..32].*,
        .max_replies = try r.int(u64),
    };
    const operation = std.enums.fromInt(Operation, try r.int(u8)) orelse return error.Corrupt;
    const cut = try readSlot(&r, identity);
    const old = try readSlot(&r, identity);
    const owner = try readLife(&r);
    const previous_life = try readLife(&r);
    const life = try readLife(&r);
    const base = try readOptionalSlot(&r, identity);
    const proposed = try readOptionalSlot(&r, identity);
    try r.finish();
    const entry: Entry = .{
        .sequence = sequence,
        .cut = cut,
        .owner = owner,
        .attempt = .{ .operation = operation, .identity = identity, .current = old, .previous_life = previous_life, .life = life, .base = base, .proposed = proposed },
    };
    try validateEntry(entry);
    return entry;
}

fn validateEntry(entry: Entry) !void {
    const attempt = entry.attempt;
    if (entry.sequence == 0 or attempt.identity.max_replies == 0) return error.Corrupt;
    const unchanged = std.meta.eql(entry.cut, attempt.current);
    if (attempt.operation == .enroll) {
        if (entry.sequence != 1 or !unchanged or entry.cut.generation != 0 or entry.owner != null or
            attempt.previous_life != null or attempt.life != null or attempt.base != null or attempt.proposed != null)
            return error.Corrupt;
        return;
    }
    if (entry.sequence == 1 or attempt.life == null) return error.Corrupt;
    const base = attempt.base orelse return error.Corrupt;
    const old_base = std.meta.eql(base, attempt.current);
    const keeps_owner = std.meta.eql(attempt.life, entry.owner);
    const was_owner = std.meta.eql(attempt.life, attempt.previous_life);
    switch (attempt.operation) {
        .enroll, .check => return error.Corrupt,
        .acquire => if (!unchanged or !old_base or !keeps_owner or was_owner or attempt.proposed != null)
            return error.Corrupt,
        .release => if (!unchanged or !old_base or !was_owner or entry.owner != null or attempt.proposed != null)
            return error.Corrupt,
        .decide, .conflict => {
            const proposed = attempt.proposed orelse return error.Corrupt;
            if (!keeps_owner or !was_owner) return error.Corrupt;
            try successor(attempt.identity, base, proposed);
            if (attempt.operation == .decide) {
                if (!old_base or !std.meta.eql(entry.cut, proposed)) return error.Corrupt;
            } else if (old_base or !unchanged) return error.Corrupt;
        },
    }
}

const e = std.testing;
const test_scope: t.Scope = .{ .store_id = @splat(1), .tenant_id = @splat(2), .domain_id = @splat(3) };
const config: tx.Config = .{ .scope = test_scope, .epoch = 7, .authority = @splat(4), .max_replies = 32 };
const test_access: tx.Access = .{ .scope = test_scope, .epoch = config.epoch, .client = @splat(5), .authority = config.authority, .read = true, .write = true, .maintain = true };
const life1: t.Id = @splat(31);
const life2: t.Id = @splat(32);
const test_identity: f.Identity = .{
    .scope = .{ .store_id = @splat(11), .tenant_id = @splat(12), .domain_id = @splat(13) },
    .epoch = 17,
    .genesis = .{ 0x1e, 0x20 } ++ @as([32]u8, @splat(14)),
    .authority = @splat(15),
    .max_replies = 16,
};

fn nextCut(base: slots.Slot, label: []const u8) slots.Slot {
    return .{ .scope = base.scope, .epoch = base.epoch, .generation = base.generation + 1, .descriptor = arena.blake3Multihash(label), .previous = base.descriptor };
}

const Host = struct {
    allowed: bool = true,
    takeover: bool = false,
    conflicts: bool = true,
    observed: ?Attempt = null,

    fn allow(context: *anyopaque, attempt: Attempt) bool {
        const self: *Host = @ptrCast(@alignCast(context));
        self.observed = attempt;
        if (!self.allowed) return false;
        if (attempt.operation == .acquire and attempt.previous_life != null and !std.meta.eql(attempt.previous_life, attempt.life))
            return self.takeover;
        if (attempt.operation == .conflict) return self.conflicts;
        return true;
    }

    fn policy(self: *Host) Policy {
        return .{ .context = self, .allow = allow };
    }
};

test "transaction writer witness enrollment, exclusive life, revocation and recorded divergence" {
    var tmp = e.tmpDir(.{});
    defer tmp.cleanup();
    try tx.create(e.allocator, e.io, tmp.dir, "witness", config, &.{});
    var store = try tx.open(e.allocator, e.io, tmp.dir, "witness", config);
    defer store.close();
    var host: Host = .{};
    var witness = try Witness.init(&store, test_access, test_identity, host.policy());
    const callbacks = witness.authority();
    const base = genesis(test_identity);
    const next = nextCut(base, "winner");
    const rival = nextCut(base, "competing disposition");

    try e.expectError(error.WitnessUnenrolled, callbacks.current(callbacks.context, test_identity));
    host.allowed = false;
    try e.expectError(error.AccessDenied, witness.enroll());
    host.allowed = true;
    try witness.enroll();
    try e.expectError(error.AlreadyEnrolled, witness.enroll());
    try e.expectEqualDeep(base, try callbacks.current(callbacks.context, test_identity));
    try callbacks.acquire(callbacks.context, test_identity, base, life1);
    try e.expectError(error.AccessDenied, callbacks.acquire(callbacks.context, test_identity, base, life2));
    try e.expectEqual(life1, host.observed.?.previous_life.?);
    try e.expectEqual(life2, host.observed.?.life.?);
    try e.expect(try callbacks.check(callbacks.context, test_identity, base, life1));

    host.allowed = false;
    try e.expectError(error.WriterFenced, callbacks.acquire(callbacks.context, test_identity, base, life1));
    try e.expect(!try callbacks.check(callbacks.context, test_identity, base, life1));
    try e.expectError(error.AccessDenied, callbacks.decide(callbacks.context, test_identity, base, life1, next));
    try e.expectEqualDeep(base, try callbacks.current(callbacks.context, test_identity));
    try e.expectError(error.NotFound, witness.history(3));

    host.allowed = true;
    try callbacks.decide(callbacks.context, test_identity, base, life1, next);
    try callbacks.decide(callbacks.context, test_identity, base, life1, next);
    try e.expectError(error.WriterFenced, callbacks.decide(callbacks.context, test_identity, base, life2, rival));
    host.conflicts = false;
    try e.expectError(error.StaleWriterCut, callbacks.decide(callbacks.context, test_identity, base, life1, rival));
    try e.expectError(error.NotFound, witness.history(4));
    host.conflicts = true;
    try e.expectError(error.StaleWriterCut, callbacks.decide(callbacks.context, test_identity, base, life1, rival));
    try e.expectError(error.StaleWriterCut, callbacks.decide(callbacks.context, test_identity, base, life1, rival));
    const conflict = try witness.history(4);
    try e.expectEqual(.conflict, conflict.attempt.operation);
    try e.expectEqualDeep(base, conflict.attempt.base.?);
    try e.expectEqualDeep(rival, conflict.attempt.proposed.?);
    try e.expectEqualDeep(next, conflict.cut);
    try e.expectEqualDeep(next, try callbacks.current(callbacks.context, test_identity));
    try e.expectError(error.NotFound, witness.history(5));

    host.takeover = true;
    try callbacks.acquire(callbacks.context, test_identity, next, life2);
    try e.expectEqual(life1, (try witness.history(5)).attempt.previous_life.?);
    callbacks.release(callbacks.context, test_identity, life1);
    try e.expect(try callbacks.check(callbacks.context, test_identity, next, life2));
    callbacks.release(callbacks.context, test_identity, life2);
    try e.expectEqual(null, (try witness.history(6)).owner);
    try e.expect(!try callbacks.check(callbacks.context, test_identity, next, life2));
}

test "transaction writer witness recovers a lost decision without certifying a competing branch" {
    const Cut = struct {
        fn inject(_: *anyopaque, step: slots.Step) !void {
            if (step == .directory_sync) return error.Injected;
        }
    };
    var tmp = e.tmpDir(.{});
    defer tmp.cleanup();
    try tx.create(e.allocator, e.io, tmp.dir, "witness", config, &.{});
    var host: Host = .{};
    const base = genesis(test_identity);
    const next = nextCut(base, "known decided");
    {
        var store = try tx.open(e.allocator, e.io, tmp.dir, "witness", config);
        defer store.close();
        var witness = try Witness.init(&store, test_access, test_identity, host.policy());
        const callbacks = witness.authority();
        try witness.enroll();
        try callbacks.acquire(callbacks.context, test_identity, base, life1);
        store.hook = .{ .context = &host, .visit = Cut.inject };
        try e.expectError(error.OutcomeUnknown, callbacks.decide(callbacks.context, test_identity, base, life1, next));
        try e.expectError(error.OutcomeUnknown, callbacks.current(callbacks.context, test_identity));
    }
    {
        var store = try tx.open(e.allocator, e.io, tmp.dir, "witness", config);
        defer store.close();
        var witness = try Witness.init(&store, test_access, test_identity, host.policy());
        const callbacks = witness.authority();
        try e.expectEqualDeep(next, try callbacks.current(callbacks.context, test_identity));
        try e.expectError(error.AccessDenied, callbacks.acquire(callbacks.context, test_identity, next, life2));
        try e.expectError(error.StaleWriterCut, callbacks.acquire(callbacks.context, test_identity, base, life2));
        try callbacks.decide(callbacks.context, test_identity, base, life1, next);
        try e.expectError(error.NotFound, witness.history(4));
        try e.expectEqualDeep(next, (try witness.history(3)).cut);
        callbacks.release(callbacks.context, test_identity, life1);
        host.takeover = false;
        try callbacks.acquire(callbacks.context, test_identity, next, life2);
        try e.expect(try callbacks.check(callbacks.context, test_identity, next, life2));
        try e.expect(!try callbacks.check(callbacks.context, test_identity, next, life1));
    }
}

test "transaction writer witness refuses raw namespace writes and a gated backing store" {
    var tmp = e.tmpDir(.{});
    defer tmp.cleanup();
    try tx.create(e.allocator, e.io, tmp.dir, "witness", config, &.{});
    var store = try tx.open(e.allocator, e.io, tmp.dir, "witness", config);
    defer store.close();
    var host: Host = .{};
    var witness = try Witness.init(&store, test_access, test_identity, host.policy());
    try witness.enroll();

    var gated = store; // Read only the config of this stand-in, never operate on its copied handles.
    gated.config.writer = witness.authority();
    try e.expectError(error.GatedWitness, Witness.init(&gated, test_access, test_identity, host.policy()));
    var same = test_identity;
    same.scope.store_id = config.scope.store_id;
    try e.expectError(error.SameWitnessStore, Witness.init(&store, test_access, same, host.policy()));

    const payload = arena.blake3Multihash("forged witness record");
    try e.expectError(error.AccessDenied, store.commitWithReply(test_access, .{
        .scope = test_access.scope,
        .epoch = test_access.epoch,
        .client = test_access.client,
        .serial = 2,
        .facts = &.{.{ .stream = stream, .sequence = 2, .kind = 1, .schema = 1, .payload = payload }},
        .reply = payload,
    }, "forged witness record"));
    try e.expectError(error.NotFound, witness.history(2));
}

test "transaction writer witness one reply slot preserves the entire decision history across retirement" {
    var tmp = e.tmpDir(.{});
    defer tmp.cleanup();
    var small = config;
    small.max_replies = 1;
    try tx.create(e.allocator, e.io, tmp.dir, "narrow", small, &.{});
    const base = genesis(test_identity);
    const next = nextCut(base, "single narrow slot");
    var host: Host = .{};
    {
        var store = try tx.open(e.allocator, e.io, tmp.dir, "narrow", small);
        defer store.close();
        var witness = try Witness.init(&store, test_access, test_identity, host.policy());
        try witness.enroll();
        const gate = witness.authority();
        try gate.acquire(gate.context, test_identity, base, life1);
        try gate.decide(gate.context, test_identity, base, life1, next);
        try gate.decide(gate.context, test_identity, base, life1, next);
        gate.release(gate.context, test_identity, life1);
        const window = try store.clientWindow(test_access);
        try e.expectEqual(3, window.floor);
        try e.expectEqual(4, window.last);
    }
    var store = try tx.open(e.allocator, e.io, tmp.dir, "narrow", small);
    defer store.close();
    var witness = try Witness.init(&store, test_access, test_identity, host.policy());
    const gate = witness.authority();
    try e.expectEqual(next, try gate.current(gate.context, test_identity));
    try gate.acquire(gate.context, test_identity, next, life2);
    try e.expectError(error.WriterFenced, gate.decide(gate.context, test_identity, base, life1, next));
    for ([_]Operation{ .enroll, .acquire, .decide, .release, .acquire }, 1..) |op, i|
        try e.expectEqual(op, (try witness.history(i)).attempt.operation);
    try e.expectEqual(4, (try store.clientWindow(test_access)).floor);
}
