//! RU-18 readiness and write-floor decisions in a separate control domain.
//! The operator pins the current control history and fences all participating
//! writers at the proposed cut. Collect immutable reports before cutover.
const std = @import("std");
const tx = @import("transaction_commit.zig");
const t = tx.types;
const s = @import("upgrade_statement.zig");
const r = @import("transaction_records.zig");
const codec = @import("replica_codec.zig");
const replica = @import("replica_check.zig");
const arena = @import("arena.zig");
const prefix = "\x00rural/upgrade/1/";
const floor_prefix = prefix ++ "floor/";
const readiness = prefix ++ "ready/";
const max_members = 128;
const header = 4 + s.plan_len + 16 + 8;
const max_certificate = header + max_members * 34;
var token: u8 = 0;

pub fn authorized(q: t.Commit, registrar: ?*const anyopaque) bool {
    if (registrar == @as(?*const anyopaque, &token)) return true;
    for (q.writes) |w| if (std.mem.startsWith(u8, w.key, prefix)) return false;
    for (q.facts) |f| if (std.mem.startsWith(u8, f.stream, prefix)) return false;
    return true;
}

/// The list is the independently authorized required set, never the set
/// of machines which happened to respond. Names are ordered by text bytes.
pub fn requirements(names: []const codec.Name) !t.Digest {
    if (names.len == 0 or names.len > max_members) return error.InvalidMembers;
    var hash = std.crypto.hash.Blake3.init(.{});
    hash.update("rural/upgrade-members/1\x00");
    for (names, 0..) |name, i| {
        _ = try codec.Name.decode(&name.raw);
        if (i > 0 and std.mem.order(u8, names[i - 1].slice(), name.slice()) != .lt) return error.InvalidMembers;
        hash.update(&name.raw);
    }
    var digest: t.Digest = undefined;
    hash.final(&digest);
    return digest;
}

pub const Policy = struct {
    context: *anyopaque,
    /// The table remains pinned for the call. All callbacks must be local,
    /// bounded and non-reentrant. In allow, verify the independently required
    /// set, current data cut, exclusive upgrade authority and configuration.
    current: *const fn (*anyopaque) anyerror!replica.InForce,
    allow: *const fn (*anyopaque, s.Plan) bool,
    /// Verify the actual boot, build and disposable downgrade evidence.
    attest: *const fn (*anyopaque, s.Statement) bool,
};

pub const Floor = struct { revision: u64, format: u16, cut: t.Hash };
const Stored = struct { plan: s.Plan, address: t.Hash, client: t.Id, serial: u64 };
const Gate = struct {
    journal: Journal,
    statements: []const s.Statement = &.{},

    fn live(self: *const Gate) bool {
        _ = self.journal.table() catch return false;
        const p = self.journal.policy;
        for (self.statements) |row| if (!p.attest(p.context, row)) return false;
        return true;
    }

    fn access(self: *Gate) tx.Access {
        var a = self.journal.access;
        a.registrar = &token;
        a.policy = .{ .context = self, .allow = allow, .allow_inspect = inspect, .allow_stage = stage };
        return a;
    }

    fn allow(ctx: *anyopaque, id: t.Id, q: t.Request) bool {
        const self: *const Gate = @ptrCast(@alignCast(ctx));
        if (self.journal.access.policy) |p| if (!p.allow(p.context, id, q)) return false;
        return self.live();
    }

    fn inspect(ctx: *anyopaque, id: t.Id) bool {
        const self: *const Gate = @ptrCast(@alignCast(ctx));
        if (!self.live()) return false;
        const p = self.journal.access.policy orelse return true;
        const check = p.allow_inspect orelse return false;
        return check(p.context, id);
    }

    fn stage(ctx: *anyopaque, id: t.Id, n: usize) bool {
        const self: *const Gate = @ptrCast(@alignCast(ctx));
        if (!self.live()) return false;
        const p = self.journal.access.policy orelse return true;
        const meter = p.allow_stage orelse return false;
        return meter(p.context, id, n);
    }
};

pub const Journal = struct {
    store: *tx.Store,
    access: tx.Access,
    plan: s.Plan,
    required: []const codec.Name,
    policy: Policy,

    fn table(self: Journal) !replica.InForce {
        const scope = self.access.scope;
        if (!self.access.read or !self.access.write or !self.access.maintain or
            !std.meta.eql(scope.store_id, self.plan.scope.store_id) or !std.meta.eql(scope.tenant_id, self.plan.scope.tenant_id) or
            std.meta.eql(scope.domain_id, self.plan.scope.domain_id)) return error.AccessDenied;
        try self.plan.validate();
        if (!std.meta.eql(try requirements(self.required), self.plan.requirements) or !self.policy.allow(self.policy.context, self.plan)) return error.AccessDenied;
        const active = try self.policy.current(self.policy.context);
        if (!std.meta.eql(active.table.storeId(), scope.store_id) or !std.meta.eql(replica.TableStamp.fromTable(active), self.plan.membership)) return error.StalePlan;
        return active;
    }

    fn floorName(self: Journal) [floor_prefix.len + 16]u8 {
        return floor_prefix.* ++ self.plan.scope.domain_id;
    }

    fn memberName(self: Journal, node: codec.Name) ![readiness.len + 34 + 33]u8 {
        return readiness.* ++ arena.blake3Multihash(&try self.plan.encode()) ++ node.raw;
    }

    fn latest(self: Journal, caller: tx.Access) !?Stored {
        const key = self.floorName();
        const head = try self.store.frontier(caller, &key);
        if (head.sequence == 0) return null;
        const row = try self.store.fact(caller, &key, head.sequence) orelse return error.Corrupt;
        // A concurrent advance must cause the comparison to fail, never
        // supply an earlier floor as the current one.
        const raw = try self.store.boundPayload(caller, &key, head.sequence, row.payload, max_certificate);
        defer self.store.a.free(raw);
        if (raw.len < header + 34 or (raw.len - header) % 34 != 0 or !std.mem.eql(u8, raw[0..4], "RUF1")) return error.Corrupt;
        const plan = try s.Plan.decode(raw[4..][0..s.plan_len]);
        if (!plan.scope.eql(self.plan.scope) or plan.revision != head.sequence) return error.Corrupt;
        return .{ .plan = plan, .address = row.payload, .client = raw[4 + s.plan_len ..][0..16].*, .serial = r.read(raw[header - 8 ..]) };
    }

    pub fn floor(self: Journal) !?Floor {
        _ = try self.table();
        var gate = Gate{ .journal = self };
        const stored = try self.latest(gate.access()) orelse return null;
        return .{ .revision = stored.plan.revision, .format = stored.plan.target, .cut = stored.plan.cut };
    }

    /// Full-history storage keeps every format written since the first plan.
    pub fn firstFormat(self: Journal) !u16 {
        _ = try self.table();
        var gate = Gate{ .journal = self };
        const key = self.floorName();
        const raw = try self.store.factPayload(gate.access(), &key, 1, max_certificate);
        defer self.store.a.free(raw);
        if (raw.len < header + 34 or !std.mem.eql(u8, raw[0..4], "RUF1")) return error.Corrupt;
        const first = try s.Plan.decode(raw[4..][0..s.plan_len]);
        if (!first.scope.eql(self.plan.scope) or first.revision != 1) return error.Corrupt;
        return first.current;
    }

    /// Check at negotiation and again in a serialized publication guard.
    /// The host must exclude concurrent cutover until that publication ends.
    pub fn checkWriter(self: Journal, format: u16) !void {
        _ = try self.table();
        var gate = Gate{ .journal = self };
        if (try self.latest(gate.access())) |installed| {
            if (installed.plan.revision == self.plan.revision) {
                if (!std.meta.eql(installed.plan, self.plan)) return error.StalePlan;
            } else if (installed.plan.revision != self.plan.revision - 1 or installed.plan.target != self.plan.current)
                return error.StalePlan;
            if (installed.plan.target != format) return error.WrongFloor;
        } else {
            if (self.plan.revision != 1) return error.StalePlan;
            if (self.plan.current != format) return error.WrongFloor;
        }
    }

    fn predecessor(self: Journal, caller: tx.Access, key: []const u8, installed: ?Stored) !t.Expected {
        const revision = self.plan.revision - 1;
        if (installed) |old| {
            if (old.plan.revision == self.plan.revision) {
                if (!std.meta.eql(old.plan, self.plan)) return error.StalePlan;
            } else if (old.plan.revision != revision or old.plan.target != self.plan.current) return error.StalePlan;
        } else if (revision != 0) return error.StalePlan;
        const address = if (revision == 0) null else (try self.store.fact(caller, key, revision) orelse return error.Corrupt).payload;
        return .{ .key = key, .generation = revision, .address = address };
    }

    pub fn record(self: Journal, serial: u64, proof: s.Signed) !tx.Result {
        const enrollment = try self.table();
        try proof.verify(self.plan, enrollment);
        for (self.required) |node| {
            if (node.eql(proof.statement.node)) break;
        } else return error.UnexpectedMember;
        var gate = Gate{ .journal = self, .statements = &.{proof.statement} };
        const caller = gate.access();
        const floor_key = self.floorName();
        const installed = try self.latest(caller);
        const expected = try self.predecessor(caller, &floor_key, installed);
        const raw = try proof.encode();
        const address = arena.blake3Multihash(&raw);
        // Reports never overwrite one another. A new boot can supply a
        // replacement, and an exact old request retains its original bytes.
        const key = try self.memberName(proof.statement.node) ++ address;
        const proof_key = prefix.* ++ "test/".* ++ address;
        const q = t.Commit{
            .scope = caller.scope,
            .client = caller.client,
            .epoch = caller.epoch,
            .serial = serial,
            .expected = &.{ expected, .{ .key = &key, .generation = 0 } },
            .writes = &.{.{ .key = &key, .address = address }},
            .facts = &.{
                .{ .stream = &key, .sequence = 1, .kind = 1, .schema = 1, .payload = address },
                .{ .stream = &proof_key, .sequence = 1, .kind = 2, .schema = 1, .payload = proof.statement.downgrade },
            },
            .reply = address,
        };
        return self.store.commitWithReply(caller, q, &raw);
    }

    fn select(self: Journal, caller: tx.Access, active: replica.InForce, generation: u64, node: codec.Name) !s.Signed {
        const name = try self.memberName(node);
        var cursor: [name.len + 34]u8 = undefined;
        var more = false;
        var found = false;
        while (true) {
            const page = try self.store.readAt(caller, .{ .scope = caller.scope, .generation = generation, .prefix = &name, .credit = 8192, .cursor = if (more) &cursor else null });
            defer page.deinit(self.store.a);
            for (page.entries) |entry| {
                found = true;
                const address = entry.value.address orelse return error.Corrupt;
                if (entry.value.generation != 1 or !std.mem.eql(u8, entry.key, &(name ++ address))) return error.Corrupt;
                const raw = try self.store.boundPayload(caller, entry.key, 1, address, s.size);
                defer self.store.a.free(raw);
                const proof = try s.Signed.decode(raw);
                try proof.verify(self.plan, active);
                if (!node.eql(proof.statement.node)) return error.Corrupt;
                if (self.policy.attest(self.policy.context, proof.statement)) {
                    const proof_key = prefix.* ++ "test/".* ++ address;
                    try self.store.verifyFactPayload(caller, &proof_key, 1, proof.statement.downgrade);
                    return proof;
                }
            }
            const next = page.next orelse break;
            if (next.len != cursor.len or (more and std.mem.order(u8, &cursor, next) != .lt)) return error.Corrupt;
            @memcpy(&cursor, next);
            more = true;
        }
        if (found) return error.AccessDenied;
        return error.MissingReadiness;
    }

    pub fn advance(self: Journal, serial: u64) !tx.Result {
        const active = try self.table();
        var gate = Gate{ .journal = self };
        const caller = gate.access();
        const key = self.floorName();
        const installed = try self.latest(caller);
        const expected = try self.predecessor(caller, &key, installed);
        const staged = try self.store.a.alloc(s.Statement, self.required.len);
        defer self.store.a.free(staged);
        const raw = try self.store.a.alloc(u8, header + 34 * self.required.len);
        defer self.store.a.free(raw);
        const already = if (installed) |prior| prior.plan.revision == self.plan.revision else false;
        if (already) {
            const prior = installed.?;
            if (prior.serial != serial or !std.meta.eql(prior.client, caller.client)) return error.StalePlan;
            const committed = try self.store.boundPayload(caller, &key, self.plan.revision, prior.address, max_certificate);
            defer self.store.a.free(committed);
            if (raw.len != committed.len) return error.Corrupt;
            @memcpy(raw, committed);
        } else {
            raw[0..4].* = "RUF1".*;
            raw[4..][0..s.plan_len].* = try self.plan.encode();
            raw[4 + s.plan_len ..][0..16].* = caller.client;
            r.number(raw[header - 8 ..], serial);
            const view = try self.store.describe(caller, .{ .scope = caller.scope });
            for (self.required, 0..) |node, i| {
                const accepted = try self.select(caller, active, view.generation, node);
                for (staged[0..i]) |previous| if (std.meta.eql(accepted.statement.device, previous.device)) return error.DuplicateDevice;
                staged[i] = accepted.statement;
                raw[header + i * 34 ..][0..34].* = arena.blake3Multihash(&try accepted.encode());
            }
            // Revalidate all selected boots at the serialization point.
            gate.statements = staged;
        }
        const address = arena.blake3Multihash(raw);
        const q = t.Commit{ .scope = caller.scope, .client = caller.client, .serial = serial, .epoch = caller.epoch, .expected = &.{expected}, .writes = &.{.{ .key = &key, .address = address }}, .facts = &.{.{ .stream = &key, .sequence = self.plan.revision, .kind = 3, .schema = 1, .payload = address }}, .reply = address };
        return self.store.commitWithReply(caller, q, raw);
    }
};
