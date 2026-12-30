//! Cooperative transfer of a single protected transaction domain. The
//! independent writer witness always orders decisions. Possessing a signed
//! offer, waiting for a timeout or copying a directory cannot grant a life.
const std = @import("std");
const tx = @import("transaction_commit.zig");
const t = tx.types;
const r = @import("transaction_records.zig");
const State = @import("transaction_state.zig").State;
const slots = @import("transaction_slots.zig");
const codec = @import("replica_codec.zig");
const replica = @import("replica_check.zig");
const arena = @import("arena.zig");
const records = @import("register_record.zig");
pub const Record = records.Record;
pub const offers = @import("register_offer.zig");
const prefix = "\x00rural/register/1/";
pub const key_name = prefix ++ "head";
var normal_token: u8 = 0;
var recipient_token: u8 = 0;

pub fn accepting(token: ?*const anyopaque) bool {
    return token == @as(?*const anyopaque, &recipient_token);
}

pub fn registrar(token: ?*const anyopaque) bool {
    return accepting(token) or token == @as(?*const anyopaque, &normal_token);
}

pub fn authorized(q: t.Commit, token: ?*const anyopaque) bool {
    if (registrar(token)) return true;
    for (q.writes) |w| if (std.mem.startsWith(u8, w.key, prefix)) return false;
    for (q.facts) |f| if (std.mem.startsWith(u8, f.stream, prefix)) return false;
    return true;
}

pub const Cut = struct {
    slot: slots.Slot,
    genesis: t.Hash,
    record: ?Record,

    fn statement(self: Cut, seal_record: Record, stamp: replica.TableStamp) !offers.Statement {
        if (seal_record.action != .seal or !std.meta.eql(self.record, @as(?Record, seal_record)))
            return error.WrongSeal;
        return .{
            .slot = self.slot,
            .genesis = self.genesis,
            .membership = stamp,
            .key = seal_record.key,
            .configuration = seal_record.configuration,
            .source = seal_record.home,
            .recipient = seal_record.recipient.?,
            .epoch = seal_record.epoch,
            .seal = try seal_record.address(),
            .index = seal_record.index,
            .generation = seal_record.generation,
            .value = seal_record.value,
        };
    }
};

fn digest(record: Record) !t.Digest {
    var preimage = record;
    preimage.digest = @splat(1);
    var hasher = std.crypto.hash.Blake3.init(.{});
    hasher.update("rural/register-action/1\x00");
    hasher.update(&try preimage.encode());
    var result: t.Digest = undefined;
    hasher.final(&result);
    return result;
}

fn load(state: State, address: t.Hash) !Record {
    const bytes = try r.object(state.data, state.a, address, records.size);
    defer state.a.free(bytes);
    const record = try Record.decode(bytes);
    if (!record.scope.eql(state.head.scope) or !std.meta.eql(record.digest, try digest(record))) return error.Corrupt;
    return record;
}

pub fn cut(state: State, genesis: t.Hash) !Cut {
    const row = try state.get(r.Key, .keys, key_name);
    var result = Cut{ .slot = .{
        .scope = state.head.scope,
        .epoch = state.head.epoch,
        .generation = state.head.generation,
        .descriptor = state.hash,
        .previous = state.head.previous,
    }, .genesis = genesis, .record = null };
    if (row) |binding| {
        const record = try load(state, binding.address orelse return error.Corrupt);
        if (record.index != binding.generation) return error.Corrupt;
        result.record = record;
    }
    return result;
}

fn facts(rec: Record, address: t.Hash) [3]t.Fact {
    return .{
        .{ .stream = prefix ++ "evidence", .sequence = rec.index, .kind = 1, .schema = 1, .payload = rec.offer orelse address },
        .{ .stream = prefix ++ "record", .sequence = rec.index, .kind = 2, .schema = 1, .payload = address },
        .{ .stream = prefix ++ "value", .sequence = rec.index, .kind = 3, .schema = 1, .payload = rec.value },
    };
}

/// Recheck the deterministic transition and the complete dependency set on
/// ordinary submission, after copying from another owner and during recovery.
/// Current membership is a live admission check. The independently certified
/// descriptor fixes the previously accepted evidence across key rotation.
pub fn reduce(state: State, request: t.Request) !bool {
    if (request != .commit or authorized(request.commit, null)) {
        if (state.home_sealed) return error.HomeSealed;
        return false;
    }
    const q = request.commit;
    if (q.writes.len != 1 or q.expected.len != 1 or q.pins.len != 0 or q.allocations.len != 0 or
        !std.mem.eql(u8, q.writes[0].key, key_name) or !std.mem.eql(u8, q.expected[0].key, key_name) or
        !std.meta.eql(q.writes[0].address, @as(?t.Hash, q.reply))) return error.Malformed;
    const rec = try load(state, q.reply);
    if (state.home_sealed != (rec.action == .accept)) return error.HomeSealed;
    if (!std.meta.eql(rec.client, q.client) or rec.serial != q.serial or rec.index - 1 != q.expected[0].generation or
        !std.meta.eql(rec.prior, q.expected[0].address) or q.facts.len != 3) return error.Malformed;
    for (q.facts, facts(rec, q.reply)) |actual, expected| {
        if (!std.mem.eql(u8, actual.stream, expected.stream) or actual.kind != expected.kind or actual.schema != expected.schema or
            actual.sequence != expected.sequence or !std.meta.eql(actual.payload, expected.payload)) return error.Malformed;
    }
    const before = try cut(state, try state.history(0));
    if (!std.meta.eql(if (before.record) |old| @as(?t.Hash, try old.address()) else null, rec.prior)) return error.CompareFailed;
    try rec.validate(before.record);
    if (rec.offer) |address| {
        const bytes = try r.object(state.data, state.a, address, offers.size);
        defer state.a.free(bytes);
        const signed = try offers.Signed.decode(bytes);
        if (!std.meta.eql(signed.statement, try before.statement(before.record.?, signed.statement.membership))) return error.WrongOffer;
    }
    return rec.action == .seal;
}

pub const Change = struct {
    record: Record,
    receipt: tx.Result,

    pub fn deinit(self: Change, a: std.mem.Allocator) void {
        self.receipt.deinit(a);
    }
};

/// Host callbacks must be local and non-reentrant. The host pins immutable
/// policy bytes for the call, binds node to the authenticated device and
/// verifies the configuration and outstanding custody obligations. The
/// independent writer authority rechecks the assignment before deciding.
pub const Policy = struct {
    context: *anyopaque,
    current: *const fn (*anyopaque) anyerror!replica.InForce,
    allow: *const fn (*anyopaque, codec.Name, t.Id, t.Digest) bool,
};

fn member(table: replica.InForce, node: codec.Name) !codec.Row {
    const row = table.find(node) orelse return error.NodeNotEnrolled;
    if (row.closing != null or row.role != .member or std.mem.allEqual(u8, &row.machine, 0)) return error.AccessDenied;
    return row;
}

const Gate = struct {
    owner: Register,
    stamp: replica.TableStamp,

    fn access(self: *Gate, acceptance: bool) tx.Access {
        var candidate = self.owner.access;
        candidate.registrar = if (acceptance) &recipient_token else &normal_token;
        candidate.policy = .{ .context = self, .allow = allow, .allow_stage = stage, .allow_inspect = inspect };
        return candidate;
    }

    fn live(self: *const Gate) bool {
        const current = self.owner.table() catch return false;
        return std.meta.eql(replica.TableStamp.fromTable(current), self.stamp);
    }

    fn allow(context: *anyopaque, client: t.Id, req: t.Request) bool {
        const self: *const Gate = @ptrCast(@alignCast(context));
        if (self.owner.access.policy) |p| if (!p.allow(p.context, client, req)) return false;
        return self.live();
    }

    fn stage(context: *anyopaque, client: t.Id, size: usize) bool {
        const self: *const Gate = @ptrCast(@alignCast(context));
        if (!self.live()) return false;
        const p = self.owner.access.policy orelse return true;
        const meter = p.allow_stage orelse return false;
        return meter(p.context, client, size);
    }

    fn inspect(context: *anyopaque, client: t.Id) bool {
        const self: *const Gate = @ptrCast(@alignCast(context));
        if (!self.live()) return false;
        const p = self.owner.access.policy orelse return true;
        const visible = p.allow_inspect orelse return false;
        return visible(p.context, client);
    }
};

pub const Register = struct {
    store: *tx.Store,
    access: tx.Access,
    configuration: t.Digest,
    key: t.Id,
    node: codec.Name,
    policy: Policy,

    fn table(self: Register) !replica.InForce {
        if (self.store.config.writer == null) return error.WriterRequired;
        if (self.store.directory.cooperative != true) return error.UnsupportedFormat;
        if (!self.access.maintain or !self.access.read or !self.access.write or
            std.mem.allEqual(u8, &self.key, 0) or std.mem.allEqual(u8, &self.configuration, 0) or
            !self.policy.allow(self.policy.context, self.node, self.key, self.configuration)) return error.AccessDenied;
        const enrollment = try self.policy.current(self.policy.context);
        if (!std.meta.eql(enrollment.table.storeId(), self.access.scope.store_id)) return error.WrongStore;
        _ = try member(enrollment, self.node);
        return enrollment;
    }

    fn checkBinding(self: Register, record: Record) !void {
        if (!record.scope.eql(self.access.scope) or !std.meta.eql(record.key, self.key) or
            !std.meta.eql(record.configuration, self.configuration)) return error.WrongRegister;
    }

    fn pair(self: Register, enrollment: replica.InForce, other: codec.Name) !void {
        const a = try member(enrollment, self.node);
        const b = try member(enrollment, other);
        if (std.meta.eql(a.machine, b.machine) or std.meta.eql(a.key, b.key)) return error.DuplicateDevice;
    }

    pub fn current(self: Register) !?Record {
        var gate = Gate{ .owner = self, .stamp = replica.TableStamp.fromTable(try self.table()) };
        const rec = (try self.store.registerCut(gate.access(false), null)).record orelse return null;
        try self.checkBinding(rec);
        if (!self.node.eql(rec.home) and !(rec.action == .seal and self.node.eql(rec.recipient.?))) return error.WrongHome;
        return rec;
    }

    pub fn create(self: Register, serial: u64, value: t.Hash) !Change {
        return self.publish(.create, serial, null, value, null, null);
    }

    pub fn write(self: Register, serial: u64, before: Record, value: t.Hash) !Change {
        return self.publish(.write, serial, before, value, null, null);
    }

    pub fn seal(self: Register, serial: u64, before: Record, recipient: codec.Name) !Change {
        return self.publish(.seal, serial, before, before.value, recipient, null);
    }

    pub fn offer(self: Register, before: Record) !offers.Statement {
        try self.checkBinding(before);
        if (before.action != .seal or !self.node.eql(before.home)) return error.WrongSeal;
        const enrollment = try self.table();
        try self.pair(enrollment, before.recipient.?);
        var gate = Gate{ .owner = self, .stamp = replica.TableStamp.fromTable(enrollment) };
        const selected = try self.store.registerCut(gate.access(false), null);
        return selected.statement(before, gate.stamp);
    }

    pub fn accept(self: Register, serial: u64, before: Record, signed: offers.Signed) !Change {
        return self.publish(.accept, serial, before, before.value, null, signed);
    }

    fn publish(self: Register, action: records.Action, serial: u64, previous: ?Record, value: t.Hash, recipient: ?codec.Name, signed: ?offers.Signed) !Change {
        const enrollment = try self.table();
        var gate = Gate{ .owner = self, .stamp = replica.TableStamp.fromTable(enrollment) };
        const caller = gate.access(action == .accept);
        if (previous) |old| try self.checkBinding(old);
        if (recipient) |destination| try self.pair(enrollment, destination);
        const prior = if (previous) |old| try old.address() else null;
        var evidence: [offers.size]u8 = undefined;
        if (signed) |s| {
            const seal_record = previous.?;
            if (seal_record.action != .seal or !seal_record.recipient.?.eql(self.node)) return error.WrongRecipient;
            const certified = try self.store.registerCut(caller, s.statement.slot.generation);
            try s.verify(try certified.statement(seal_record, gate.stamp), enrollment);
            evidence = try s.encode();
        }
        var rec = Record{
            .scope = self.access.scope,
            .key = self.key,
            .configuration = self.configuration,
            .home = self.node,
            .epoch = if (previous) |old| try std.math.add(u64, old.epoch, @intFromBool(action == .accept)) else 1,
            .index = if (previous) |old| try std.math.add(u64, old.index, 1) else 1,
            .generation = if (previous) |old| try std.math.add(u64, old.generation, @intFromBool(action == .write)) else 1,
            .value = value,
            .client = caller.client,
            .serial = serial,
            .digest = @splat(1),
            .prior = prior,
            .action = action,
            .recipient = recipient,
            .seal = if (signed != null) prior else null,
            .offer = if (signed != null) arena.blake3Multihash(&evidence) else null,
        };
        try rec.validate(previous);
        rec.digest = try digest(rec);
        const raw = try rec.encode();
        const address = arena.blake3Multihash(&raw);
        const rows = facts(rec, address);
        const q = t.Commit{
            .scope = caller.scope,
            .client = caller.client,
            .serial = serial,
            .epoch = caller.epoch,
            .expected = &.{.{ .key = key_name, .generation = rec.index - 1, .address = prior }},
            .writes = &.{.{ .key = key_name, .address = address }},
            .facts = &rows,
            .reply = address,
        };
        const receipt = if (signed != null) try self.store.acceptHome(caller, q, &raw, &evidence) else try self.store.commitWithReply(caller, q, &raw);
        return .{ .record = rec, .receipt = receipt };
    }
};
