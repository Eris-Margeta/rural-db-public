//! External-effect protocol built entirely from the ordinary Commit fields.
//! The application chooses a stable effect ID before reserving. Only the
//! original successful issue transition may be handed to the provider.
const std = @import("std");
const t = @import("transaction_types.zig");
const g = t.grants;
const r = @import("transaction_records.zig");
const wire = @import("transaction_wire.zig");
const arena = @import("arena.zig");
const records = @import("transaction_intent_record.zig");
pub const Record = records.Record;
pub const Phase = records.Phase;
const prefix = "\x00rural/intent/1/";
const Key = [prefix.len + 1 + 16]u8;
const ExcessKey = [prefix.len + 1 + 32]u8;
const FenceShape = enum { per_effect, legacy_account };

pub fn effect(id: t.Id) Key {
    return prefix.* ++ "e".* ++ id;
}
pub fn account(id: t.Id) Key {
    return prefix.* ++ "f".* ++ id;
}

fn excessPrefix(account_id: t.Id) Key {
    return prefix.* ++ "g".* ++ account_id;
}

fn excessKey(account_id: t.Id, effect_id: t.Id) ExcessKey {
    return excessPrefix(account_id) ++ effect_id;
}

/// A generation-three effect head holds the original excessive receipt.
/// Updating it requires maintenance authority as well as the original owner.
pub fn requiresMaintenance(q: t.Commit) bool {
    for (q.writes) |write| {
        if (write.key.len != @sizeOf(Key) or !std.mem.startsWith(u8, write.key, prefix ++ "e")) continue;
        for (q.expected) |expected| {
            if (expected.generation == 3 and std.mem.eql(u8, expected.key, write.key)) return true;
        }
    }
    return false;
}

fn protected(key: []const u8) bool {
    return std.mem.startsWith(u8, key, prefix);
}

fn operation(row: Record, op: g.Operation, generation: u64, quantity: u64) g.Allocation {
    return .{ .scope = row.scope, .resource = row.resource, .reservation_id = row.id, .parent_reservation_id = row.parent, .operation = op, .previous_generation = generation, .quantity = quantity };
}

/// Owned scratch. Keep the Plan at a stable address until the store call ends.
pub const Plan = struct {
    name: Key = undefined,
    legacy_fence: Key = undefined,
    excess_fence: ExcessKey = undefined,
    expected: [2]t.Expected = undefined,
    writes: [2]t.Write = undefined,
    facts: [1]t.Fact = undefined,
    allocations: [2]g.Allocation = undefined,

    pub fn build(self: *Plan, serial: u64, parent_generation: u64, before: ?Record, row: Record) !t.Commit {
        return self.buildWithFence(serial, parent_generation, before, row, .per_effect);
    }

    /// Reconstruct the original wire request only to match an existing
    /// receipt. Live validation refuses new legacy excess writes.
    pub fn buildLegacyExcess(self: *Plan, serial: u64, before: Record, row: Record) !t.Commit {
        if (row.phase != .excess) return error.IntentConflict;
        return self.buildWithFence(serial, 0, before, row, .legacy_account);
    }

    fn buildWithFence(self: *Plan, serial: u64, parent_generation: u64, before: ?Record, row: Record, shape: FenceShape) !t.Commit {
        const address = arena.blake3Multihash(&try row.encode());
        var previous: ?t.Hash = null;
        var generation: u64 = 0;
        if (row.phase == .reserved) {
            if (before != null or parent_generation == 0) return error.IntentConflict;
        } else {
            const prior = before orelse return error.IntentConflict;
            if (!row.sameIntent(prior) or parent_generation != 0) return error.IntentConflict;
            generation = switch (prior.phase) {
                .reserved => if (row.phase == .issued or row.phase == .refused) 1 else return error.IntentConflict,
                .issued => if (row.phase == .settled or row.phase == .refused or row.phase == .excess) 2 else return error.IntentConflict,
                .excess => if ((row.phase == .settled or row.phase == .refused) and !std.meta.eql(prior.evidence, row.evidence))
                    3
                else
                    return error.IntentConflict,
                else => return error.IntentConflict,
            };
            previous = arena.blake3Multihash(&try prior.encode());
        }
        self.name = effect(row.id);
        self.expected[0] = .{ .key = &self.name, .generation = generation, .address = previous };
        self.writes[0] = .{ .key = &self.name, .address = address };
        self.facts[0] = .{ .stream = &self.name, .sequence = generation + 1, .kind = @intFromEnum(row.phase), .schema = 1, .payload = address };
        var changes: usize = 0;
        var keys: usize = 1;
        switch (row.phase) {
            .reserved => {
                self.allocations[0] = operation(row, .reserve, parent_generation, row.maximum);
                changes = 1;
            },
            .issued => {},
            .refused => {
                self.allocations[0] = operation(row, .return_unused, 1, row.maximum);
                changes = 1;
            },
            .settled => {
                self.allocations[0] = operation(row, .spend, 1, row.actual);
                changes = 1;
                if (row.actual < row.maximum) {
                    self.allocations[1] = operation(row, .return_unused, 2, row.maximum - row.actual);
                    changes = 2;
                }
            },
            .excess => {
                const key: []const u8 = switch (shape) {
                    .per_effect => block: {
                        self.excess_fence = excessKey(row.resource.account_id, row.id);
                        break :block &self.excess_fence;
                    },
                    .legacy_account => block: {
                        self.legacy_fence = account(row.resource.account_id);
                        break :block &self.legacy_fence;
                    },
                };
                self.expected[1] = .{ .key = key, .generation = 0 };
                self.writes[1] = .{ .key = key, .address = address };
                keys = 2;
            },
        }
        return .{ .scope = row.scope, .epoch = row.epoch, .client = row.client, .serial = serial, .reply = address, .expected = self.expected[0..keys], .writes = self.writes[0..keys], .facts = &self.facts, .allocations = self.allocations[0..changes] };
    }
};

pub fn lookup(state: anytype, id: t.Id) !?Record {
    const key = try state.get(r.Key, .keys, &effect(id)) orelse return null;
    const raw = r.object(state.data, state.a, key.address orelse return error.Corrupt, records.size) catch |err| switch (err) {
        error.NotFound => return error.Corrupt,
        else => return err,
    };
    defer state.a.free(raw);
    const row = try Record.decode(raw);
    if (!std.meta.eql(row.id, id) or !row.scope.eql(state.head.scope) or row.epoch != state.head.epoch) return error.Corrupt;
    return row;
}

fn activeExcess(state: anytype, account_id: t.Id, effect_id: ?t.Id, key: r.Key) !bool {
    if (key.generation != 1) return error.Corrupt;
    const address = key.address orelse return error.Corrupt;
    const original = r.object(state.data, state.a, address, records.size) catch |err| switch (err) {
        error.NotFound => return error.Corrupt,
        else => return err,
    };
    defer state.a.free(original);
    const excess = try Record.decode(original);
    if (excess.phase != .excess or !std.meta.eql(excess.resource.account_id, account_id)) return error.Corrupt;
    if (effect_id) |id| if (!std.meta.eql(id, excess.id)) return error.Corrupt;
    const current = try lookup(state, excess.id) orelse return error.Corrupt;
    if (!current.sameIntent(excess)) return error.Corrupt;
    return switch (current.phase) {
        .excess => if (std.meta.eql(current, excess)) true else error.Corrupt,
        .settled, .refused => if (!std.meta.eql(current.evidence, excess.evidence)) false else error.Corrupt,
        else => error.Corrupt,
    };
}

pub fn fenced(state: anytype, id: t.Id) !bool {
    if (try state.get(r.Key, .keys, &account(id))) |old| {
        if (try activeExcess(state, id, null, old)) return true;
    }

    const Scan = struct {
        state: @TypeOf(state),
        start: Key,
        id: t.Id,
        active: bool = false,

        fn visit(self: *@This(), key: []const u8, value: []const u8) anyerror!bool {
            if (!std.mem.startsWith(u8, key, &self.start)) return false;
            if (key.len != @sizeOf(ExcessKey)) return error.Corrupt;
            const effect_id = key[self.start.len..][0..16].*;
            self.active = try activeExcess(self.state, self.id, effect_id, try r.Key.decode(value));
            return !self.active;
        }
    };
    var scan: Scan = .{ .state = state, .start = excessPrefix(id), .id = id };
    try state.tree(.keys).walk(state.a, &scan.start, &scan, Scan.visit);
    return scan.active;
}

fn confirmBlob(state: anytype, hash: t.Hash) !void {
    try state.data.verifyLooseBlob(hash);
}

/// Enforce the reserved encoding on every path including raw wire clients.
/// Reserve two extra decisions per new intent, for the issue record and
/// a possible overrun fence. Leave ordinary completion credit untouched.
pub fn validate(state: anytype, q: t.Commit, canonical: []const u8) !u64 {
    const upload_cancel = try @import("large_upload.zig").validateMutations(state, q);
    var special = false;
    for (q.writes) |w| special = special or protected(w.key);
    for (q.facts) |f| special = special or protected(f.stream);
    if (!special) {
        for (q.allocations) |op| {
            // A verified upload cancellation returns its existing hold and
            // releases its staging pin in the same decision.
            if (try fenced(state, op.resource.account_id) and !upload_cancel) return error.AccountFenced;
            if (try lookup(state, op.reservation_id)) |existing| {
                if (existing.resource.eql(op.resource)) return error.IntentConflict;
            }
        }
        return state.intent_debt;
    }
    const raw = try r.object(state.data, state.a, q.reply, records.size);
    defer state.a.free(raw);
    const row = records.Record.decode(raw) catch return error.IntentConflict;
    if (!row.scope.eql(q.scope) or row.epoch != q.epoch or !std.meta.eql(row.client, q.client)) return error.AccessDenied;
    // A fence stops new obligations, not durable confirmation of a result
    // for an effect which already holds its maximum.
    if ((row.phase == .reserved or row.phase == .issued) and try fenced(state, row.resource.account_id))
        return error.AccountFenced;
    const prior = try lookup(state, row.id);
    var plan: Plan = .{};
    const generation = if (row.phase == .reserved and q.allocations.len == 1) q.allocations[0].previous_generation else 0;
    const expected = try plan.build(q.serial, generation, prior, row);
    const bytes = try wire.encode(state.a, .{ .commit = expected });
    defer state.a.free(bytes);
    if (!std.mem.eql(u8, canonical, bytes)) {
        // Old published excesses used one permanent account key. Preserve
        // their exact bytes and former admission rule during replay only.
        if (!state.verify_only or row.phase != .excess or try fenced(state, row.resource.account_id))
            return error.IntentConflict;
        const old = try plan.buildLegacyExcess(q.serial, prior orelse return error.Corrupt, row);
        const old_bytes = try wire.encode(state.a, .{ .commit = old });
        defer state.a.free(old_bytes);
        if (!std.mem.eql(u8, canonical, old_bytes)) return error.IntentConflict;
    }
    try confirmBlob(state, row.plan);
    if (row.evidence) |h| try confirmBlob(state, h);
    if (row.phase == .reserved) return try std.math.add(u64, state.intent_debt, 2);
    const release: u64 = switch (prior.?.phase) {
        .reserved => if (row.phase == .refused) 2 else 1,
        .issued => 1,
        .excess => 0,
        else => unreachable,
    };
    if (state.intent_debt < release) return error.Corrupt;
    return state.intent_debt - release;
}
