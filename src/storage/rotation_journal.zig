//! RU-12 trusted catalog decisions. The host supplies a pinned inventory,
//! live policy and provider checks. Never put keys or plaintext in this log.
const std = @import("std");
const tx = @import("transaction_commit.zig");
const t = tx.types;
const r = @import("transaction_records.zig");
const arena = @import("arena.zig");
const codec = @import("../security/rotation_plan.zig");
pub const Plan = codec.Plan;
pub const Item = codec.Item;
pub const KeyRef = @import("../security/sealed_object.zig").KeyRef;
const guard = @import("rotation_guard.zig");
const prefix = guard.prefix;

pub const Phase = enum(u8) { staged = 1, verified = 2, promoted = 3, retired = 4, abandoned = 5 };
pub const Tip = struct {
    generation: u64 = 0,
    address: ?t.Hash = null,
};

/// An independent receipt reference. The trusted authority must verify its
/// signer, origin, exact plan, reader identity, domains and policy externally.
pub const Evidence = struct {
    source: t.Id,
    source_domain: t.Id,
    reader: t.Id,
    reader_domain: t.Id,
    receipt: t.Digest,

    fn validate(self: Evidence) !void {
        inline for (.{ self.source, self.source_domain, self.reader, self.reader_domain, self.receipt }) |field| {
            if (std.mem.allEqual(u8, &field, 0)) return error.InvalidEvidence;
        }
        if (std.meta.eql(self.source, self.reader) or std.meta.eql(self.source_domain, self.reader_domain))
            return error.NotIndependent;
    }
};

pub const Step = struct {
    phase: Phase,
    prior: Tip,
    evidence: ?Evidence = null,
};

pub const Check = struct {
    scope: t.Scope,
    catalog: t.Id,
    principal: t.Id,
    revision: u64,
    plan: t.Digest,
    policy: t.Digest,
    phase: Phase,
    expected: Tip,
    evidence: ?Evidence,
    operation: enum { advance, restore },
    /// Which wrapper the host is asked to authorize. Abandonment concerns
    /// the original version even if successor material has disappeared.
    successor: bool,
};

pub const Authority = struct {
    context: *anyopaque,
    /// Mandatory, current, local and bounded. Called under the data lock too.
    /// Must bind the complete required inventory, including recovery backups,
    /// to the exact digest and check current revocations and erasure floors.
    allow: *const fn (*anyopaque, Check) bool,
    /// Called outside the lock. The provider verifies an actual fresh recovery
    /// on the named installation. Every required item must independently pass.
    verify: *const fn (*anyopaque, Check, Item) anyerror!void,
};

fn successor(phase: Phase) bool {
    return phase == .promoted or phase == .retired;
}

fn evidenceRequired(phase: Phase) bool {
    return phase == .verified or successor(phase);
}

fn validateStep(step: Step) !void {
    if ((step.prior.generation == 0) != (step.prior.address == null)) return error.InvalidTip;
    if (step.prior.generation == std.math.maxInt(u64)) return error.InvalidTip;
    if (evidenceRequired(step.phase) != (step.evidence != null)) return error.InvalidEvidence;
    if (step.evidence) |proof| try proof.validate();
}

const header = 4 + 1 + 8 + 34 + 96;
fn encode(a: std.mem.Allocator, plan: Plan, step: Step) ![]u8 {
    try validateStep(step);
    const raw = try plan.encode(a);
    defer a.free(raw);
    const bytes = try a.alloc(u8, header + raw.len);
    bytes[0..4].* = "RKR1".*;
    bytes[4] = @intFromEnum(step.phase);
    r.number(bytes[5..13], step.prior.generation);
    bytes[13..47].* = step.prior.address orelse @as(t.Hash, @splat(0));
    if (step.evidence) |p| {
        bytes[47..header].* = p.source ++ p.source_domain ++ p.reader ++ p.reader_domain ++ p.receipt;
    } else @memset(bytes[47..header], 0);
    @memcpy(bytes[header..], raw);
    return bytes;
}

const Record = struct { plan: Plan, step: Step };
fn decode(bytes: []const u8, buffer: []Item) !Record {
    if (bytes.len < header or !std.mem.eql(u8, bytes[0..4], "RKR1")) return error.Corrupt;
    const phase = std.enums.fromInt(Phase, bytes[4]) orelse return error.Corrupt;
    const position = r.read(bytes[5..13]);
    const prior = bytes[13..47].*;
    if (position != 0 and !std.mem.eql(u8, prior[0..2], &.{ 0x1e, 0x20 })) return error.Corrupt;
    const step: Step = .{
        .prior = .{ .generation = position, .address = if (std.mem.allEqual(u8, &prior, 0)) null else prior },
        .phase = phase,
        .evidence = if (std.mem.allEqual(u8, bytes[47..header], 0)) null else .{
            .source = bytes[47..63].*,
            .source_domain = bytes[63..79].*,
            .reader = bytes[79..95].*,
            .reader_domain = bytes[95..111].*,
            .receipt = bytes[111..header].*,
        },
    };
    validateStep(step) catch return error.Corrupt;
    return .{ .step = step, .plan = codec.decode(bytes[header..], buffer) catch return error.Corrupt };
}

fn transition(previous: ?Record, plan: Plan, step: Step) !void {
    const old = previous orelse {
        if (step.phase != .staged or plan.revision != 1) return error.InvalidTransition;
        return;
    };
    if (step.phase == .staged) {
        const abandoned = old.step.phase == .abandoned;
        if (!abandoned and old.step.phase != .retired) return error.InvalidTransition;
        if (old.plan.revision == std.math.maxInt(u64) or old.plan.revision + 1 != plan.revision or
            !std.meta.eql(if (abandoned) old.plan.from_wrapper else old.plan.to_wrapper, plan.from_wrapper))
            return error.WrongPredecessor;
        // An existing protected copy cannot disappear from the inventory
        // during an ordinary rotation. Erasure is a separate workflow.
        var next: usize = 0;
        for (old.plan.items) |prior| {
            while (next < plan.items.len and std.mem.order(u8, &plan.items[next].id, &prior.id) == .lt) next += 1;
            if (next == plan.items.len) return error.IncompleteInventory;
            const item = plan.items[next];
            if (!std.meta.eql(item.id, prior.id) or item.backup != prior.backup or
                !std.meta.eql(item.before, if (abandoned) prior.before else prior.after) or
                !std.meta.eql(item.prior_ciphertext, if (abandoned) prior.prior_ciphertext else prior.next_ciphertext))
                return error.IncompleteInventory;
            next += 1;
        }
        return;
    }
    if (!std.meta.eql(try old.plan.digest(), try plan.digest())) return error.WrongPredecessor;
    const valid = switch (step.phase) {
        .staged => unreachable,
        .verified => old.step.phase == .staged,
        .promoted => old.step.phase == .verified,
        .retired => old.step.phase == .promoted,
        .abandoned => old.step.phase == .staged or old.step.phase == .verified,
    };
    if (!valid) return error.InvalidTransition;
    if (successor(step.phase) and !std.meta.eql(old.step.evidence, step.evidence)) return error.InvalidEvidence;
}

const Gate = struct {
    parent: ?tx.Policy,
    authority: Authority,
    check: Check,

    fn current(self: Gate) bool {
        return self.authority.allow(self.authority.context, self.check);
    }

    fn permit(ctx: *anyopaque, who: t.Id, request: t.Request) bool {
        const self: *Gate = @ptrCast(@alignCast(ctx));
        if (self.parent) |parent| if (!parent.allow(parent.context, who, request)) return false;
        return self.current();
    }

    fn staging(ctx: *anyopaque, who: t.Id, size: usize) bool {
        const self: *Gate = @ptrCast(@alignCast(ctx));
        if (!self.current()) return false;
        const parent = self.parent orelse return true;
        const allow = parent.allow_stage orelse return false;
        return allow(parent.context, who, size);
    }

    fn inspect(ctx: *anyopaque, who: t.Id) bool {
        const self: *Gate = @ptrCast(@alignCast(ctx));
        if (!self.current()) return false;
        const parent = self.parent orelse return true;
        const allow = parent.allow_inspect orelse return false;
        return allow(parent.context, who);
    }

    fn bind(self: *Gate, original: tx.Access) tx.Access {
        var access = original;
        access.registrar = &guard.token;
        access.policy = .{ .context = self, .allow = permit, .allow_stage = staging, .allow_inspect = inspect };
        return access;
    }

    fn complete(self: Gate, plan: Plan) !void {
        for (plan.items) |item| {
            if (!self.current()) return error.AccessDenied;
            try self.authority.verify(self.authority.context, self.check, item);
        }
        if (!self.current()) return error.AccessDenied;
    }
};

/// An isolated maintenance catalog. Keep a separately authenticated current
/// tip for restore. Replacing local files cannot authorize an older plan.
pub const Journal = struct {
    store: *tx.Store,
    access: tx.Access,
    authority: Authority,

    pub fn tip(self: Journal, id: t.Id) !Tip {
        if (!self.access.maintain or !self.access.read) return error.AccessDenied;
        const name = prefix.* ++ id;
        const position = try self.store.describe(self.access, .{ .scope = self.access.scope });
        const page = try self.store.readAt(self.access, .{
            .scope = self.access.scope,
            .generation = position.generation,
            .keys = &.{&name},
            .credit = 512,
        });
        defer page.deinit(self.store.a);
        if (page.entries.len != 1) return error.Corrupt;
        const key = page.entries[0].value;
        if ((key.generation == 0) != (key.address == null)) return error.Corrupt;
        return .{ .generation = key.generation, .address = key.address };
    }

    fn load(self: Journal, caller: tx.Access, id: t.Id, expected: Tip, items: []Item) !Record {
        const address = expected.address orelse return error.InvalidTip;
        const name = prefix.* ++ id;
        const raw = try self.store.boundPayload(caller, &name, expected.generation, address, header + codec.max_size);
        defer self.store.a.free(raw);
        const row = try decode(raw, items);
        if (!row.plan.scope.eql(caller.scope) or !std.meta.eql(row.plan.id, id) or
            row.step.prior.generation + 1 != expected.generation) return error.Corrupt;
        return row;
    }

    /// Retain the expected tip and evidence with the client serial. A lost
    /// answer is replayed without asking the provider to repeat an operation.
    /// Retirement is a durable authorization boundary, never a key deletion.
    pub fn advance(self: Journal, serial: u64, proposed: Plan, step: Step) !tx.Result {
        if (!self.access.maintain or !self.access.read or !self.access.write or
            !self.access.scope.eql(proposed.scope)) return error.AccessDenied;
        // The inventory is a borrowed slice. Freeze it before invoking any
        // host callback so the allowed digest and verified bytes stay equal.
        if (proposed.items.len > codec.max_items) return error.InvalidItemCount;
        var frozen: [codec.max_items]Item = undefined;
        @memcpy(frozen[0..proposed.items.len], proposed.items);
        var plan = proposed;
        plan.items = frozen[0..proposed.items.len];
        try plan.validate();
        try validateStep(step);
        var gate: Gate = .{
            .parent = self.access.policy,
            .authority = self.authority,
            .check = .{
                .scope = plan.scope,
                .catalog = plan.id,
                .principal = self.access.client,
                .revision = plan.revision,
                .plan = try plan.digest(),
                .policy = plan.policy,
                .phase = step.phase,
                .expected = step.prior,
                .evidence = step.evidence,
                .operation = .advance,
                .successor = step.phase != .abandoned,
            },
        };
        if (!gate.current()) return error.AccessDenied;
        const caller = gate.bind(self.access);
        const a = self.store.a;
        const payload = try encode(a, plan, step);
        defer a.free(payload);
        const address = arena.blake3Multihash(payload);
        const name = prefix.* ++ plan.id;
        const request: t.Commit = .{
            .scope = plan.scope,
            .client = caller.client,
            .epoch = caller.epoch,
            .serial = serial,
            .expected = &.{.{ .key = &name, .generation = step.prior.generation, .address = step.prior.address }},
            .writes = &.{.{ .key = &name, .address = address }},
            .facts = &.{.{ .stream = &name, .sequence = step.prior.generation + 1, .kind = @intFromEnum(step.phase), .schema = 1, .payload = address }},
            .reply = address,
        };
        const raw = try tx.wire.encode(a, .{ .commit = request });
        defer a.free(raw);
        if (try self.store.resolve(caller, .{ .scope = plan.scope, .client = caller.client, .serial = serial, .digest = tx.wire.digest(raw) })) |saved| {
            saved.deinit(a);
            // Use Commit's byte-exact check even when the digest matches.
            return self.store.commitWithReply(caller, request, payload);
        }
        try self.store.checkUnusedSerial(caller, serial);
        var items: [codec.max_items]Item = undefined;
        const prior = if (step.prior.address != null)
            try self.load(caller, plan.id, step.prior, &items)
        else
            null;
        try transition(prior, plan, step);
        if (step.evidence != null) try gate.complete(plan);
        return self.store.commitWithReply(caller, request, payload);
    }

    /// Verify the entire selected generation on an independent installation.
    /// The returned reference identifies the result of this check, never a
    /// capability. The provider rechecks access for every subsequent use.
    pub fn restore(self: Journal, id: t.Id, current: Tip, proof: Evidence) !KeyRef {
        if (!self.access.maintain or !self.access.read) return error.AccessDenied;
        try proof.validate();
        if (!std.meta.eql(try self.tip(id), current)) return error.StaleCatalog;
        var items: [codec.max_items]Item = undefined;
        const row = try self.load(self.access, id, current, &items);
        const plan = row.plan;
        const next = successor(row.step.phase);
        var gate: Gate = .{
            .parent = self.access.policy,
            .authority = self.authority,
            .check = .{
                .scope = plan.scope,
                .catalog = id,
                .principal = self.access.client,
                .revision = plan.revision,
                .plan = try plan.digest(),
                .policy = plan.policy,
                .phase = row.step.phase,
                .expected = current,
                .evidence = proof,
                .operation = .restore,
                .successor = next,
            },
        };
        try gate.complete(plan);
        const gated: Journal = .{ .store = self.store, .access = gate.bind(self.access), .authority = self.authority };
        if (!std.meta.eql(try gated.tip(id), current)) return error.StaleCatalog;
        return if (next) plan.to_wrapper else plan.from_wrapper;
    }
};
