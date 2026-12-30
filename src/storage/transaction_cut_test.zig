//! Exercise the real composite transaction through each publication boundary.
const std = @import("std");
const tx = @import("transaction_commit.zig");
const t = tx.types;
const g = t.grants;
const arena = @import("arena.zig");
const outcome = @import("transaction_outcome.zig");
const r = @import("transaction_records.zig");
const slots = @import("transaction_slots.zig");
const state = @import("transaction_state.zig");
const Tree = @import("transaction_tree.zig").Tree;
const testing = std.testing;
const a = testing.allocator;
const io = testing.io;

const scope: t.Scope = .{ .store_id = @splat(1), .tenant_id = @splat(2), .domain_id = @splat(3) };
const config: tx.Config = .{ .scope = scope, .epoch = 7, .authority = @splat(4), .max_replies = 16 };
const client: t.Id = @splat(5);
const access: tx.Access = .{ .scope = scope, .epoch = config.epoch, .client = client, .authority = config.authority, .read = true, .write = true, .maintain = true };
const resource: g.ResourceKey = .{ .account_id = @splat(6), .unit_id = @splat(7) };
const parent_id: t.Id = @splat(8);
const seeds = [_]tx.Seed{.{ .resource = resource, .id = parent_id, .maximum = 100 }};
const leaf = "composite-cut";
const key = "assembly/head";
const stream = "assembly/decisions";

const Plan = struct {
    expected: [1]t.Expected,
    writes: [1]t.Write,
    facts: [1]t.Fact,
    pins: [1]t.Pin,
    allocations: [1]g.Allocation,
    reply: t.Hash,
    serial: u64,

    fn stage(store: *tx.Store, serial: u64, previous: ?t.Hash) !Plan {
        const first = serial == 1;
        const value = try store.stage(access, if (first) "first key value" else "second key value");
        const payload = try store.stage(access, if (first) "first fact body" else "second fact body");
        const pinned = try store.stage(access, if (first) "first independently pinned root" else "second independently pinned root");
        return .{
            .expected = .{.{ .key = key, .generation = serial - 1, .address = previous }},
            .writes = .{.{ .key = key, .address = value }},
            .facts = .{.{ .stream = stream, .sequence = serial, .kind = 9, .schema = 1, .payload = payload }},
            .pins = .{.{
                .id = if (first) @splat(11) else @splat(12),
                .kind = .blob,
                .root = pinned,
                .owner = client,
                .op = .acquire,
            }},
            .allocations = .{.{
                .scope = scope,
                .resource = resource,
                .reservation_id = if (first) @splat(13) else @splat(14),
                .parent_reservation_id = parent_id,
                .previous_generation = serial,
                .operation = .reserve,
                .quantity = if (first) 13 else 7,
            }},
            .reply = try store.stage(access, if (first) "first durable reply payload" else "second durable reply payload"),
            .serial = serial,
        };
    }

    fn request(self: *const Plan) t.Commit {
        return .{
            .scope = scope,
            .client = client,
            .serial = self.serial,
            .epoch = config.epoch,
            .expected = &self.expected,
            .writes = &self.writes,
            .facts = &self.facts,
            .pins = &self.pins,
            .allocations = &self.allocations,
            .reply = self.reply,
        };
    }

    fn query(self: *const Plan) !t.Resolve {
        const bytes = try tx.wire.encode(a, .{ .commit = self.request() });
        defer a.free(bytes);
        return .{ .scope = scope, .client = client, .serial = self.serial, .digest = tx.wire.digest(bytes) };
    }
};

const Cut = struct {
    terminal: slots.Step,
    calls: usize = 0,

    fn inject(context: *anyopaque, step: slots.Step) !void {
        const self: *Cut = @ptrCast(@alignCast(context));
        try testing.expectEqual(self.calls, @intFromEnum(step));
        self.calls += 1;
        if (self.terminal == step) return error.InjectedCut;
    }
};

fn expectKeyAt(store: *tx.Store, plan: *const Plan) !void {
    const page = try store.readAt(access, .{ .scope = scope, .generation = plan.serial, .keys = &.{key}, .credit = 512 });
    defer page.deinit(a);
    try testing.expectEqual(plan.serial, page.generation);
    try testing.expectEqual(1, page.entries.len);
    try testing.expectEqualStrings(key, page.entries[0].key);
    try testing.expectEqual(r.Key{ .generation = plan.serial, .address = plan.writes[0].address }, page.entries[0].value);
    try testing.expectEqual(null, page.next);
}

fn expectReservation(store: *tx.Store, plan: *const Plan, committed: bool) !void {
    const allocation = plan.allocations[0];
    const found = try store.balance(access, resource, allocation.reservation_id);
    const expected: ?g.Row = if (committed) .{
        .scope = scope,
        .resource = resource,
        .reservation_id = allocation.reservation_id,
        .parent_reservation_id = parent_id,
        .kind = .direct,
        .initial = allocation.quantity,
        .free = allocation.quantity,
    } else null;
    try testing.expectEqualDeep(expected, found);
}

fn expectResolution(store: *tx.Store, plan: *const Plan, committed: bool) !void {
    const query = try plan.query();
    const found = try store.resolve(access, query);
    defer if (found) |result| result.deinit(a);
    if (!committed) {
        try testing.expectEqual(null, found);
        return;
    }
    const result = found orelse return error.TestMissingReply;
    try testing.expectEqual(plan.serial, result.generation);
    try testing.expect(result.replayed);
    try outcome.verify(result.bytes, plan.request(), query.digest, plan.serial);
}

fn expectCut(store: *tx.Store, first: *const Plan, next: *const Plan, advanced: bool) !void {
    const selected = if (advanced) next else first;
    const described = try store.describe(access, .{ .scope = scope });
    try testing.expectEqual(selected.serial, described.generation);
    try testing.expectEqual(selected.serial, described.live_replies);
    try expectKeyAt(store, selected);
    // Advancing the head must preserve the predecessor's key value.
    if (advanced) try expectKeyAt(store, first);

    const facts: Tree = .{ .arena = &store.directory.data, .root = store.head.roots[@intFromEnum(r.Table.facts)] };
    var buffer: [1 + t.max_stream + 8]u8 = undefined;
    const first_key = r.factKey(&buffer, stream, first.facts[0].sequence);
    const first_bytes = r.factBytes(first.facts[0], null);
    const first_fact = try facts.get(a, first_key) orelse return error.TestMissingFact;
    defer a.free(first_fact);
    try testing.expectEqualSlices(u8, &first_bytes, first_fact);
    const first_hash = r.factHash(scope, config.epoch, first_key, &first_bytes);
    const next_key = r.factKey(&buffer, stream, next.facts[0].sequence);
    const next_bytes = r.factBytes(next.facts[0], first_hash);
    const next_fact = try facts.get(a, next_key);
    defer if (next_fact) |bytes| a.free(bytes);
    if (advanced) {
        try testing.expectEqualSlices(u8, &next_bytes, next_fact orelse return error.TestMissingFact);
    } else {
        try testing.expectEqual(null, next_fact);
    }
    const frontier_hash = if (advanced) r.factHash(scope, config.epoch, next_key, &next_bytes) else first_hash;
    try testing.expectEqual(r.Frontier{ .sequence = selected.serial, .hash = frontier_hash }, try store.frontier(access, stream));

    try testing.expectEqual(@as(?t.Pin, first.pins[0]), try store.pin(access, first.pins[0].id));
    const new_pin: ?t.Pin = if (advanced) next.pins[0] else null;
    try testing.expectEqual(new_pin, try store.pin(access, next.pins[0].id));
    const root = try store.balance(access, resource, parent_id) orelse return error.TestMissingBalance;
    const reserved = first.allocations[0].quantity + if (advanced) next.allocations[0].quantity else 0;
    try testing.expectEqual(100 - reserved, root.free);
    try testing.expectEqual(reserved, root.direct);
    try testing.expectEqual(selected.serial + 1, root.generation);
    try expectReservation(store, first, true);
    try expectReservation(store, next, advanced);

    try expectResolution(store, first, true);
    try expectResolution(store, next, advanced);
}

fn exerciseCut(step: slots.Step, successor_visible: bool) !void {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    try tx.create(a, io, tmp.dir, leaf, config, &seeds);
    var first: Plan = undefined;
    var next: Plan = undefined;
    {
        var store = try tx.open(a, io, tmp.dir, leaf, config);
        defer store.close();
        first = try Plan.stage(&store, 1, null);
        const initial = try store.commit(access, first.request());
        defer initial.deinit(a);
        try testing.expectEqual(1, initial.generation);
        try testing.expect(!initial.replayed);
        next = try Plan.stage(&store, 2, first.writes[0].address);
        try expectCut(&store, &first, &next, false);

        var fault: Cut = .{ .terminal = step };
        store.hook = .{ .context = &fault, .visit = Cut.inject };
        try testing.expectError(error.OutcomeUnknown, store.commit(access, next.request()));
        try testing.expectEqual(@as(usize, @intFromEnum(step)) + 1, fault.calls);
        store.hook = null;
        try testing.expectError(error.OutcomeUnknown, store.commit(access, next.request()));
        try testing.expectError(error.OutcomeUnknown, store.resolve(access, try next.query()));
        try testing.expectError(error.OutcomeUnknown, store.describe(access, .{ .scope = scope }));
    }
    {
        var recovered = try tx.open(a, io, tmp.dir, leaf, config);
        defer recovered.close();
        try expectCut(&recovered, &first, &next, successor_visible);

        const retried = try recovered.commit(access, next.request());
        defer retried.deinit(a);
        try testing.expectEqual(2, retried.generation);
        try testing.expectEqual(successor_visible, retried.replayed);
        const replay = try recovered.commit(access, next.request());
        defer replay.deinit(a);
        try testing.expectEqual(2, replay.generation);
        try testing.expect(replay.replayed);
        try testing.expectEqualSlices(u8, retried.bytes, replay.bytes);
        try outcome.verify(replay.bytes, next.request(), (try next.query()).digest, replay.generation);
        try expectCut(&recovered, &first, &next, true);
    }
    var final = try tx.open(a, io, tmp.dir, leaf, config);
    defer final.close();
    try expectCut(&final, &first, &next, true);
}

test "transaction cut after staged write recovers the predecessor" {
    try exerciseCut(.write, false);
}

test "transaction cut after staged file sync recovers the predecessor" {
    try exerciseCut(.file_sync, false);
}

test "transaction cut after slot rename recovers the successor" {
    try exerciseCut(.rename, true);
}

test "transaction cut after directory sync recovers the successor" {
    try exerciseCut(.directory_sync, true);
}

fn damage(dir: std.Io.Dir, name: []const u8) !void {
    const file = try dir.openFile(io, name, .{ .mode = .read_write, .follow_symlinks = false });
    defer file.close(io);
    var byte: [1]u8 = undefined;
    try testing.expectEqual(1, try file.readPositionalAll(io, &byte, 0));
    byte[0] ^= 1;
    try file.writePositionalAll(io, &byte, 0);
    try file.sync(io);
}

fn expectCorruptOpen(parent: std.Io.Dir) !void {
    if (tx.open(a, io, parent, leaf, config)) |opened| {
        var store = opened;
        defer store.close();
        return error.TestUnexpectedOpen;
    } else |err| {
        try testing.expectEqual(error.Corrupt, err);
    }
}

fn exerciseDamage(which: enum { latest_descriptor, older_slot }) !void {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    try tx.create(a, io, tmp.dir, leaf, config, &seeds);
    {
        var store = try tx.open(a, io, tmp.dir, leaf, config);
        defer store.close();
        const first = try Plan.stage(&store, 1, null);
        const first_result = try store.commit(access, first.request());
        defer first_result.deinit(a);
        const older = store.directory.slot;
        const next = try Plan.stage(&store, 2, first.writes[0].address);
        const next_result = try store.commit(access, next.request());
        defer next_result.deinit(a);
        try expectCut(&store, &first, &next, true);

        const latest = store.directory.slot;
        switch (which) {
            .latest_descriptor => {
                const hex = arena.hexName(latest.descriptor);
                const path = hex[4..6].* ++ "/" ++ hex;
                try damage(store.directory.data.dir, path);
                try testing.expectEqual(latest, try slots.load(io, store.directory.dir, scope, config.epoch));
                _ = try state.descriptor(&store.directory.data, a, older.descriptor, scope, config.epoch, older.generation);
            },
            .older_slot => {
                try damage(store.directory.dir, slots.names[@intCast(older.generation & 1)]);
                _ = try state.descriptor(&store.directory.data, a, latest.descriptor, scope, config.epoch, latest.generation);
            },
        }
    }
    try expectCorruptOpen(tmp.dir);
    try expectCorruptOpen(tmp.dir);
}

test "transaction cut damaged newest descriptor cannot select its healthy predecessor" {
    try exerciseDamage(.latest_descriptor);
}

test "transaction cut damaged older slot cannot be ignored to reopen at the healthy successor" {
    try exerciseDamage(.older_slot);
}

test "transaction cut unavailable storage refuses recovery without a corruption verdict" {
    const recovery = @import("transaction_recovery.zig");
    const Fault = struct {
        fn denied(_: ?*anyopaque, _: std.Io.Dir, _: []const u8, _: std.Io.Dir.OpenFileOptions) std.Io.File.OpenError!std.Io.File {
            return error.PermissionDenied;
        }
        fn exhausted(_: ?*anyopaque, _: std.Io.Dir, _: []const u8, _: std.Io.Dir.OpenFileOptions) std.Io.File.OpenError!std.Io.File {
            return error.ProcessFdQuotaExceeded;
        }
        fn failed(_: ?*anyopaque, _: std.Io.File, _: []const []u8, _: u64) std.Io.File.ReadPositionalError!usize {
            return error.InputOutput;
        }
    };
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    try tx.create(a, io, tmp.dir, leaf, config, &seeds);
    var store = try tx.open(a, io, tmp.dir, leaf, config);
    defer store.close();
    const first = try Plan.stage(&store, 1, null);
    (try store.commit(access, first.request())).deinit(a);
    const chosen = store.directory.slot;
    {
        var table = io.vtable.*;
        store.directory.data.io.vtable = &table;
        defer store.directory.data.io = io;
        table.dirOpenFile = Fault.denied;
        try testing.expectError(error.PermissionDenied, recovery.recover(a, &store.directory, config));
        table.dirOpenFile = Fault.exhausted;
        try testing.expectError(error.ProcessFdQuotaExceeded, recovery.recover(a, &store.directory, config));
        table.dirOpenFile = io.vtable.dirOpenFile;
        table.fileReadPositional = Fault.failed;
        try testing.expectError(error.InputOutput, recovery.recover(a, &store.directory, config));
    }
    const cut = try recovery.recover(a, &store.directory, config);
    defer a.free(cut.rows);
    try testing.expectEqual(1, cut.head.generation);
    try testing.expectEqual(chosen, try slots.load(io, store.directory.dir, scope, config.epoch));
    try expectResolution(&store, &first, true);
}

test "transaction cut recovery opens each authenticated request and descriptor once" {
    const recovery = @import("transaction_recovery.zig");
    const Meter = struct {
        threadlocal var names: [7][68]u8 = undefined;
        threadlocal var hits: [7]usize = undefined;
        fn open(ctx: ?*anyopaque, dir: std.Io.Dir, name: []const u8, opts: std.Io.Dir.OpenFileOptions) std.Io.File.OpenError!std.Io.File {
            for (&names, 0..) |*expected, i| {
                if (std.mem.endsWith(u8, name, expected)) hits[i] += 1;
            }
            return io.vtable.dirOpenFile(ctx, dir, name, opts);
        }
    };
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    try tx.create(a, io, tmp.dir, leaf, config, &seeds);
    var store = try tx.open(a, io, tmp.dir, leaf, config);
    defer store.close();
    Meter.names[0] = arena.hexName(store.directory.genesis);
    const first = try Plan.stage(&store, 1, null);
    (try store.commit(access, first.request())).deinit(a);
    Meter.names[1] = arena.hexName(store.directory.slot.descriptor);
    Meter.names[2] = arena.hexName(store.head.request.?);
    const second = try Plan.stage(&store, 2, first.writes[0].address);
    (try store.commit(access, second.request())).deinit(a);
    Meter.names[3] = arena.hexName(store.directory.slot.descriptor);
    Meter.names[4] = arena.hexName(store.head.request.?);
    _ = try store.checkpoint(access, .{ .scope = scope, .generation = 2 });
    Meter.names[5] = arena.hexName(store.directory.slot.descriptor);
    Meter.names[6] = arena.hexName(store.head.request.?);

    var table = io.vtable.*;
    table.dirOpenFile = Meter.open;
    store.directory.data.io.vtable = &table;
    defer store.directory.data.io = io;
    Meter.hits = @splat(0);
    const cut = try recovery.recover(a, &store.directory, config);
    defer a.free(cut.rows);
    try testing.expectEqual(store.head, cut.head);
    try testing.expectEqual(store.finish_debt, cut.finish_debt);
    try testing.expectEqual(store.intent_debt, cut.intent_debt);
    try testing.expectEqualSlices(g.Row, store.rows, cut.rows);
    try testing.expectEqual([_]usize{1} ** 7, Meter.hits);
}

test "transaction cut ordinary staging fences on existing damaged bytes and preserves evidence" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    try tx.create(a, io, tmp.dir, leaf, config, &seeds);
    var store = try tx.open(a, io, tmp.dir, leaf, config);
    defer store.close();
    const first = try Plan.stage(&store, 1, null);
    (try store.commit(access, first.request())).deinit(a);
    const hex = arena.hexName(first.reply);
    const path = hex[4..6].* ++ "/".* ++ hex;
    try store.directory.data.dir.writeFile(io, .{ .sub_path = &path, .data = "damaged" });
    try testing.expectError(error.Corrupt, store.stage(access, "first durable reply payload"));
    try testing.expectError(error.OutcomeUnknown, store.describe(access, .{ .scope = scope }));
    const saved = try store.directory.data.dir.readFileAlloc(io, &path, a, .limited(64));
    defer a.free(saved);
    try testing.expectEqualStrings("damaged", saved);
}
