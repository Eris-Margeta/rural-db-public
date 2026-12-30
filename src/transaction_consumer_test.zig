//! Replay the pinned consumer vectors through embedding and the local service.
//! The test host supplies provider evidence, authority, effect handoff and
//! collection policy. Store and service reopen against real local storage.
const std = @import("std");
const builtin = @import("builtin");
const Service = @import("transaction_consumer_service.zig").Service;
const tx = @import("storage/transaction_commit.zig");
const Key = @import("storage/transaction_records.zig").Key;
const intent = @import("storage/transaction_intent.zig");
const arena = @import("storage/arena.zig");
const t = tx.types;
const testing = std.testing;
const a = testing.allocator;
const io = testing.io;

const scope: t.Scope = .{ .store_id = @splat(1), .tenant_id = @splat(2), .domain_id = @splat(3) };
const config: tx.Config = .{ .scope = scope, .epoch = 2, .authority = @splat(4), .max_replies = 32 };
const seed: tx.Seed = .{ .id = @splat(0x10), .maximum = 100, .resource = .{ .account_id = @splat(0x11), .unit_id = @splat(0x12) } };
const principal_a: t.Id = @splat(0xa1);
const principal_b: t.Id = @splat(0xb1);
const host_principal: t.Id = @splat(0xf1);
const pin_id: t.Id = @splat(0xf2);
const leaf = "store";
const place = "grove/main";
const fence = "host/home-ineligible";
const revisions = [_][]const u8{ "immutable revision A", "immutable revision B" };
const provider_plan = "synthetic provider call";
const pin_payload = "immutable retained source";
const fence_payload = "simulated authority withdrew this home's write eligibility";
const vectors_path = "docs/specs/release/consumer-vectors.json";
const vectors_sha256 = "717720b9a6a35c9452093638d8695bab2b4fd434e588238c8a07633255923239";
const vectors_columns = [_][]const u8{ "free", "reserved", "spent", "reservations", "dispatches", "generation", "fenced" };

const Case = struct { id: []const u8, consumer: []const u8, events: []const []const u8, replies: []const []const u8, final: []const std.json.Value };
const Vectors = struct { schema: []const u8, unit: []const u8, state_columns: []const []const u8, initial: []const std.json.Value, cases: []const Case };

const Actor = enum(u1) {
    alice,
    bob,

    fn parse(name: ?[]const u8) !Actor {
        const token = name orelse return error.BadFixture;
        if (std.mem.eql(u8, token, "a")) return .alice;
        if (std.mem.eql(u8, token, "b")) return .bob;
        return error.BadFixture;
    }

    fn client(actor: Actor) t.Id {
        return if (actor == .alice) principal_a else principal_b;
    }

    fn index(actor: Actor) usize {
        return @intFromEnum(actor);
    }

    fn effect(actor: Actor) t.Id {
        const byte: u8 = 0x20 + @as(u8, @intFromEnum(actor));
        return @splat(byte);
    }
};

fn access(client: t.Id) tx.Access {
    return .{ .scope = scope, .epoch = config.epoch, .client = client, .authority = config.authority, .read = true, .write = true, .maintain = true };
}

fn equals(x: []const u8, y: []const u8) bool {
    return std.mem.eql(u8, x, y);
}

fn amount(field: ?[]const u8) !u64 {
    return std.fmt.parseInt(u64, field orelse return error.BadFixture, 10);
}

const Snapshot = struct {
    free: u64,
    reserved: u64,
    spent: u64,
    reservations: u64,
    dispatches: u64,
    generation: u64,
    fenced: bool,

    fn verify(s: Snapshot, expected: []const std.json.Value) !void {
        try testing.expectEqual(7, expected.len);
        const numeric = [_]u64{ s.free, s.reserved, s.spent, s.reservations, s.dispatches, s.generation };
        for (numeric, expected[0..6]) |observed, value| {
            if (value != .integer or value.integer < 0) return error.BadFixture;
            try testing.expectEqual(@as(u64, @intCast(value.integer)), observed);
        }
        if (expected[6] != .bool) return error.BadFixture;
        try testing.expectEqual(expected[6].bool, s.fenced);
    }
};

const Mode = enum { embedded, service };

const Harness = struct {
    directory: std.Io.Dir,
    owner: ?tx.Store,
    service: ?Service,
    lose_first_landing: bool,
    connected: bool = true,
    closure: bool = true,
    dispatches: u64 = 0,
    delivered: [2]bool = @splat(false),
    attempts: [2]?intent.Record = @splat(null),
    issued_inputs: [2]?intent.Record = @splat(null),
    landed: [3]?t.Hash = @splat(null),
    intent_receipts: [2][3]?[]u8 = @splat(@splat(null)),
    land_receipts: [2]?[]u8 = @splat(null),

    fn init(directory: std.Io.Dir, mode: Mode, lose_first_landing: bool) !Harness {
        try tx.create(a, io, directory, leaf, config, &.{seed});
        var owner = try tx.open(a, io, directory, leaf, config);
        errdefer owner.close();
        return .{
            .directory = directory,
            .owner = owner,
            .service = if (mode == .service) try Service.init(.{ principal_a, principal_b, host_principal }) else null,
            .lose_first_landing = mode == .service and lose_first_landing,
        };
    }

    fn startService(self: *Harness) !void {
        if (self.service) |*service| try service.start(self.store());
    }

    fn deinit(self: *Harness) void {
        if (self.service) |*service| service.deinit();
        if (self.owner) |*owner| owner.close();
        for (self.intent_receipts) |records| for (records) |record| if (record) |bytes| a.free(bytes);
        for (self.land_receipts) |record| if (record) |bytes| a.free(bytes);
    }

    fn store(self: *Harness) *tx.Store {
        if (self.owner) |*owner| return owner;
        unreachable;
    }

    fn crash(self: *Harness) !void {
        if (self.owner == null) return error.BadFixture;
        if (self.service) |*service| service.stop();
        self.store().close();
        self.owner = null;
    }

    fn reopen(self: *Harness) !void {
        if (self.owner != null) try self.crash();
        self.owner = try tx.open(a, io, self.directory, leaf, config);
        errdefer self.crash() catch unreachable;
        try self.startService();
    }

    fn stage(self: *Harness, principal: tx.Access, bytes: []const u8) !t.Hash {
        if (self.service) |*service| return service.stage(principal, bytes);
        return self.store().stage(principal, bytes);
    }

    fn commitQuery(q: t.Commit) !t.Resolve {
        const raw = try tx.wire.encode(a, .{ .commit = q });
        defer a.free(raw);
        return .{ .scope = q.scope, .client = q.client, .serial = q.serial, .digest = tx.wire.digest(raw) };
    }

    fn commit(self: *Harness, principal: tx.Access, q: t.Commit, lose_reply: bool) !tx.Result {
        const service: *Service = if (self.service) |*service| service else return self.store().commit(principal, q);
        const owner = self.store();
        const generation = (try owner.describe(access(host_principal), .{ .scope = scope })).generation;
        const received = if (lose_reply) block: {
            try service.loseReply(principal, q);
            break :block null;
        } else try service.call(principal, .{ .commit = q });
        errdefer if (received) |bytes| a.free(bytes);

        // The socket exposes the canonical receipt without a replay or
        // dispatch flag. Compare with the host's independently selected cut.
        const durable = (try owner.resolve(principal, try commitQuery(q))) orelse return error.MissingOriginalReceipt;
        var keep_durable = false;
        defer if (!keep_durable) durable.deinit(a);
        const replayed = durable.generation <= generation;
        const afterward = (try owner.describe(access(host_principal), .{ .scope = scope })).generation;
        if (replayed) {
            try testing.expectEqual(generation, afterward);
        } else {
            try testing.expectEqual(generation + 1, durable.generation);
            try testing.expectEqual(durable.generation, afterward);
        }
        if (received) |bytes| {
            try testing.expectEqualSlices(u8, durable.bytes, bytes);
            return .{ .bytes = bytes, .generation = durable.generation, .replayed = replayed };
        }
        try testing.expect(!replayed);
        keep_durable = true;
        return .{ .bytes = durable.bytes, .generation = durable.generation, .replayed = false };
    }

    fn transition(self: *Harness, principal: tx.Access, serial: u64, parent_generation: u64, before: ?intent.Record, after: intent.Record) !tx.Transition {
        if (self.service == null) return self.store().transition(principal, serial, parent_generation, before, after);
        if (!principal.scope.eql(after.scope) or !std.meta.eql(principal.client, after.client)) return error.AccessDenied;
        if (after.phase == .issued) return error.TestIssueRequiresHost;
        var plan: intent.Plan = .{};
        const q = try plan.build(serial, parent_generation, before, after);
        try testing.expectEqual(q.reply, try self.stage(principal, &try after.encode()));
        return .{ .result = try self.commit(principal, q, false), .may_dispatch = false };
    }

    fn rpcResolve(self: *Harness, principal: tx.Access, q: t.Resolve) !?tx.Result {
        const service: *Service = if (self.service) |*service| service else return self.store().resolve(principal, q);
        const bytes = try service.call(principal, .{ .resolve = q });
        var transferred = false;
        defer if (!transferred) a.free(bytes);
        const resolved = (try self.store().resolve(principal, q)) orelse {
            const absent = "RTP1\x01\x00\x02\x01\x00";
            var serial: [8]u8 = undefined;
            std.mem.writeInt(u64, &serial, q.serial, .little);
            const expected = absent.* ++ q.client ++ serial ++ q.digest;
            try testing.expectEqualSlices(u8, &expected, bytes);
            return null;
        };
        defer resolved.deinit(a);
        try testing.expectEqualSlices(u8, resolved.bytes, bytes);
        transferred = true;
        return .{ .bytes = bytes, .generation = resolved.generation, .replayed = true };
    }

    fn retire(self: *Harness, principal: tx.Access, q: t.Retire) !void {
        if (self.service) |*service| {
            const bytes = try service.call(principal, .{ .retire = q });
            defer a.free(bytes);
            const generation = (try self.store().describe(access(host_principal), .{ .scope = scope })).generation;
            const header = "RTP1\x01\x00\x03\x01";
            var body: [16]u8 = undefined;
            std.mem.writeInt(u64, body[0..8], generation, .little);
            std.mem.writeInt(u64, body[8..16], q.through, .little);
            try testing.expectEqualSlices(u8, &(header.* ++ body), bytes);
        } else {
            _ = try self.store().retire(principal, q);
        }
    }

    fn key(self: *Harness, name: []const u8) !Key {
        // Return only the value, which is independent of page storage.
        const owner = self.store();
        const host = access(host_principal);
        const generation = (try owner.describe(host, .{ .scope = scope })).generation;
        const query: t.ReadAt = .{ .scope = scope, .generation = generation, .keys = &.{name}, .credit = 512 };
        const page = try owner.readAt(host, query);
        defer page.deinit(a);
        if (self.service) |*service| {
            const bytes = try service.call(host, .{ .read_at = query });
            defer a.free(bytes);
            const canonical = try page.encode(a);
            defer a.free(canonical);
            try testing.expectEqualSlices(u8, canonical, bytes);
        }
        try testing.expectEqual(1, page.entries.len);
        return page.entries[0].value;
    }

    fn snapshot(self: *Harness) !Snapshot {
        const owner = self.store();
        const host = access(host_principal);
        const budget = (try owner.balance(host, seed.resource, seed.id)) orelse return error.MissingFixtureGrant;
        try testing.expectEqual(seed.maximum, budget.free + budget.direct + budget.spent);
        var reservations: u64 = 0;
        for ([_]Actor{ .alice, .bob }) |actor| {
            if (try owner.intentStatus(host, actor.effect()) != null) reservations += 1;
        }
        return .{
            .free = budget.free,
            .reserved = budget.direct,
            .spent = budget.spent,
            .reservations = reservations,
            .dispatches = self.dispatches,
            .generation = (try self.key(place)).generation,
            .fenced = (try self.key(fence)).address != null,
        };
    }

    fn recordExact(result: tx.Result, slot: *?[]u8) !void {
        if (slot.*) |original| {
            try testing.expect(result.replayed);
            try testing.expectEqualSlices(u8, original, result.bytes);
        } else {
            try testing.expect(!result.replayed);
            slot.* = try a.dupe(u8, result.bytes);
        }
    }

    fn reserve(self: *Harness, actor: Actor, maximum: u64, retry: bool, stage_only: bool) ![]const u8 {
        const index = actor.index();
        if (!self.connected and !retry) return "hold";
        const owner = self.store();
        const principal = access(actor.client());
        const record: intent.Record = .{
            .scope = scope,
            .epoch = config.epoch,
            .client = actor.client(),
            .resource = seed.resource,
            .id = actor.effect(),
            .parent = seed.id,
            .plan = try self.stage(principal, provider_plan),
            .maximum = maximum,
            .phase = .reserved,
        };
        if (!retry) self.attempts[index] = record;
        if (stage_only) {
            _ = try self.stage(principal, &try record.encode());
            return "staged";
        }
        const parent = (try owner.balance(principal, seed.resource, seed.id)).?;
        const parent_generation = if (retry or actor == .alice) 1 else parent.generation;
        const result = self.transition(principal, 1, parent_generation, null, record) catch |err| switch (err) {
            error.OperationConflict => return "conflict",
            error.InsufficientBalance => return "insufficient",
            else => return err,
        };
        defer result.deinit(a);
        try testing.expect(!result.may_dispatch);
        try recordExact(result.result, &self.intent_receipts[index][0]);
        return if (result.result.replayed) "replay" else "reserved";
    }

    fn submit(self: *Harness, actor: Actor) ![]const u8 {
        const index = actor.index();
        const owner = self.store();
        const principal = access(actor.client());
        const before = self.attempts[index] orelse return "hold";
        var after = before;
        after.phase = .issued;
        // The supervisor alone obtains dispatch authority from the native
        // handoff. A service answer can confirm only the durable receipt.
        const result = try owner.transition(principal, 2, 0, before, after);
        defer result.deinit(a);
        if (self.service != null) {
            var plan: intent.Plan = .{};
            const q = try plan.build(2, 0, before, after);
            const observed = try self.commit(principal, q, false);
            defer observed.deinit(a);
            try testing.expect(observed.replayed);
            try testing.expectEqualSlices(u8, result.result.bytes, observed.bytes);
        }
        try recordExact(result.result, &self.intent_receipts[index][1]);
        if (result.may_dispatch) {
            // The test double counts only actual handoffs to the simulated
            // provider and first checks the durable intent and stable effect ID.
            const durable = (try owner.intentStatus(principal, actor.effect())).?;
            try testing.expectEqual(after, durable);
            try testing.expect(!self.delivered[index]);
            self.delivered[index] = true;
            self.dispatches += 1;
            self.issued_inputs[index] = after;
            return "issued";
        }
        try testing.expect(result.result.replayed);
        return "unknown";
    }

    fn settle(self: *Harness, actor: Actor, charged: u64) ![]const u8 {
        const index = actor.index();
        const principal = access(actor.client());
        const before = self.issued_inputs[index] orelse return error.BadFixture;
        var after = before;
        after.phase = .settled;
        after.actual = charged;
        var synthetic_receipt: [24]u8 = undefined;
        @memcpy(synthetic_receipt[0..16], &actor.effect());
        std.mem.writeInt(u64, synthetic_receipt[16..24], charged, .little);
        after.evidence = try self.stage(principal, &synthetic_receipt);
        const result = self.transition(principal, 3, 0, before, after) catch |err| switch (err) {
            error.OperationConflict => return "conflict",
            else => return err,
        };
        defer result.deinit(a);
        try testing.expect(!result.may_dispatch);
        try recordExact(result.result, &self.intent_receipts[index][2]);
        return if (result.result.replayed) "replay" else "settled";
    }

    fn reserveQuery(self: *Harness, actor: Actor) !t.Resolve {
        const original = self.attempts[actor.index()] orelse return error.BadFixture;
        var plan: intent.Plan = .{};
        const q = try plan.build(1, 1, null, original);
        return commitQuery(q);
    }

    fn resolve(self: *Harness, actor: Actor) ![]const u8 {
        const query = try self.reserveQuery(actor);
        const resolved = (try self.rpcResolve(access(actor.client()), query)) orelse return "absent";
        defer resolved.deinit(a);
        try testing.expect(resolved.replayed);
        const bytes = self.intent_receipts[actor.index()][0] orelse return error.MissingOriginalReceipt;
        try testing.expectEqualSlices(u8, bytes, resolved.bytes);
        return "committed";
    }

    fn land(self: *Harness, actor: Actor, base: u64) ![]const u8 {
        if (!self.connected) return "hold";
        if (base + 1 >= self.landed.len) return error.BadFixture;
        const revision_bytes = revisions[actor.index()];
        const principal = access(actor.client());
        // The host models old authority as a stale request epoch after
        // persisting its fence. The authenticated channel keeps its own epoch.
        const fenced = (try self.key(fence)).address != null;
        const revision = if (self.closure and !fenced)
            try self.stage(principal, revision_bytes)
        else
            arena.blake3Multihash(revision_bytes);
        const q: t.Commit = .{
            .scope = scope,
            .client = actor.client(),
            .serial = 1,
            .epoch = if (fenced) config.epoch - 1 else config.epoch,
            .expected = &.{.{ .key = place, .generation = base, .address = self.landed[base] }},
            .writes = &.{.{ .key = place, .address = revision }},
            .facts = &.{.{ .stream = place, .sequence = base + 1, .kind = 1, .schema = 1, .payload = revision }},
            .reply = revision,
        };
        const lose_reply = self.lose_first_landing;
        self.lose_first_landing = false;
        const result = self.commit(principal, q, lose_reply) catch |err| switch (err) {
            error.CompareFailed => return "stale",
            error.OperationConflict => return "conflict",
            error.NotFound => return "unavailable",
            error.StaleEpoch => return "wrong-epoch",
            else => return err,
        };
        defer result.deinit(a);
        try recordExact(result, &self.land_receipts[actor.index()]);
        if (result.replayed) return "replay";
        self.landed[base + 1] = revision;
        const selected = (try self.key(place));
        try testing.expectEqual(base + 1, selected.generation);
        try testing.expectEqual(revision, selected.address.?);
        return "landed";
    }

    fn setFence(self: *Harness) !void {
        const host = access(host_principal);
        const root = try self.stage(host, fence_payload);
        const result = try self.commit(host, .{
            .scope = scope,
            .client = host.client,
            .serial = 1,
            .epoch = config.epoch,
            .expected = &.{.{ .key = fence, .generation = 0 }},
            .writes = &.{.{ .key = fence, .address = root }},
            .reply = root,
        }, false);
        defer result.deinit(a);
        try testing.expect(!result.replayed);
    }

    fn changePin(self: *Harness, op: t.PinOp) !void {
        const owner = self.store();
        const host = access(host_principal);
        const root = try self.stage(host, pin_payload);
        const pin: t.Pin = .{ .id = pin_id, .kind = .blob, .root = root, .owner = host.client, .op = op };
        const result = try self.commit(host, .{
            .scope = scope,
            .client = host.client,
            .serial = if (op == .acquire) 1 else 2,
            .epoch = config.epoch,
            .pins = &.{pin},
            .reply = root,
        }, false);
        defer result.deinit(a);
        try testing.expectEqual(pin, (try owner.pin(host, pin_id)).?);
    }

    fn event(self: *Harness, text: []const u8) ![]const u8 {
        var tokens = std.mem.tokenizeScalar(u8, text, ' ');
        const verb = tokens.next() orelse return error.BadFixture;
        const who = tokens.next();
        const qty = tokens.next();
        if (tokens.next() != null) return error.BadFixture;
        if (equals(verb, "reserve") or equals(verb, "retry") or equals(verb, "stage")) {
            return self.reserve(try Actor.parse(who), try amount(qty), equals(verb, "retry"), equals(verb, "stage"));
        }
        if (equals(verb, "dispatch")) return self.submit(try Actor.parse(who));
        if (equals(verb, "settle")) return self.settle(try Actor.parse(who), try amount(qty));
        if (equals(verb, "resolve")) return self.resolve(try Actor.parse(who));
        if (equals(verb, "land")) return self.land(try Actor.parse(who), try amount(qty));
        if (equals(verb, "timeout")) {
            const actor = try Actor.parse(who);
            const durable = (try self.store().intentStatus(access(actor.client()), actor.effect())).?;
            try testing.expectEqual(intent.Phase.issued, durable.phase);
            return "unknown";
        }
        if (equals(verb, "disconnect")) {
            self.connected = false;
            return "offline";
        }
        if (equals(verb, "connect")) {
            if (self.service) |*service| {
                const description = try service.call(access(host_principal), .{ .describe = .{ .scope = scope } });
                a.free(description);
            } else {
                _ = try self.store().describe(access(host_principal), .{ .scope = scope });
            }
            self.connected = true;
            return "online";
        }
        if (equals(verb, "crash")) {
            try self.crash();
            return "stopped";
        }
        if (equals(verb, "reopen")) {
            try self.reopen();
            return "reopened";
        }
        if (equals(verb, "edit")) {
            _ = try self.stage(access(principal_a), revisions[0]);
            return "private";
        }
        if (equals(verb, "publish") or equals(verb, "message") or equals(verb, "move")) {
            try testing.expect(!self.connected);
            return "hold";
        }
        if (equals(verb, "missing") or equals(verb, "complete")) {
            self.closure = equals(verb, "complete");
            if (self.closure) _ = try self.stage(access(principal_b), revisions[1]);
            return if (self.closure) "verified" else "incomplete";
        }
        if (equals(verb, "pin") or equals(verb, "unpin")) {
            const acquire = equals(verb, "pin");
            try self.changePin(if (acquire) .acquire else .release);
            return if (acquire) "pinned" else "released";
        }
        if (equals(verb, "collect")) {
            const pin = (try self.store().pin(access(host_principal), pin_id)).?;
            // The embedded store records custody. Eligibility is the test
            // host's model of a collector, with no deletion or remote sweep.
            return if (pin.op == .acquire) "protected" else "eligible";
        }
        if (equals(verb, "delete-last")) return "refused"; // Host policy in the synthetic fixture.
        if (equals(verb, "fence")) {
            try self.setFence();
            return "fenced";
        }
        return error.BadFixture;
    }
};

fn exercise(consumer: []const u8, mode: Mode) !void {
    const fixture = try std.Io.Dir.cwd().readFileAlloc(io, vectors_path, a, .limited(64 << 10));
    defer a.free(fixture);
    var expected_digest: [32]u8 = undefined;
    _ = try std.fmt.hexToBytes(&expected_digest, vectors_sha256);
    var actual_digest: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash(fixture, &actual_digest, .{});
    try testing.expectEqual(expected_digest, actual_digest);
    const parsed = try std.json.parseFromSlice(Vectors, a, fixture, .{});
    defer parsed.deinit();
    const vectors = parsed.value;
    try testing.expectEqualStrings("rural-consumer-1", vectors.schema);
    try testing.expectEqualStrings("synthetic cents", vectors.unit);
    try testing.expectEqual(vectors_columns.len, vectors.state_columns.len);
    for (vectors_columns, vectors.state_columns) |expected, value| try testing.expectEqualStrings(expected, value);
    var count: usize = 0;
    for (vectors.cases) |case| {
        if (!equals(case.consumer, consumer)) continue;
        count += 1;
        var tmp = testing.tmpDir(.{});
        defer tmp.cleanup();
        var harness = try Harness.init(tmp.dir, mode, equals(case.id, "lost-reply"));
        defer harness.deinit();
        try harness.startService();
        try (try harness.snapshot()).verify(vectors.initial);
        try testing.expectEqual(case.events.len, case.replies.len);
        for (case.events, case.replies) |event, reply| {
            errdefer std.debug.print("consumer fixture {s}, event {s}\n", .{ case.id, event });
            try testing.expectEqualStrings(reply, try harness.event(event));
            if (harness.owner != null) _ = try harness.snapshot();
        }
        try (try harness.snapshot()).verify(case.final);
        try harness.reopen();
        try verifyReopenedReceipts(&harness);
        try (try harness.snapshot()).verify(case.final);
        if (equals(case.id, "admission")) try checkReorderedReceipt(&harness);
        if (equals(case.id, "ambiguous")) try checkSettlementRefusals(&harness);
    }
    try testing.expectEqual(6, count);
}

fn verifyReopenedReceipts(harness: *Harness) !void {
    for ([_]Actor{ .alice, .bob }) |actor| {
        const principal = access(actor.client());
        for (harness.intent_receipts[actor.index()], 1..) |saved, serial| {
            if (saved) |bytes| try expectReopenedReceipt(harness, principal, serial, bytes);
        }
        if (harness.land_receipts[actor.index()]) |bytes| try expectReopenedReceipt(harness, principal, 1, bytes);
    }
}

fn expectReopenedReceipt(harness: *Harness, principal: tx.Access, serial: u64, bytes: []const u8) !void {
    // All original bytes were checked against the exact Commit before use.
    // The durable outcome carries the digest needed for the reopened query.
    const digest_offset = 4 + 4 * @sizeOf(t.Id) + @sizeOf(u64);
    if (bytes.len < digest_offset + @sizeOf(t.Digest)) return error.BadFixture;
    const q: t.Resolve = .{ .scope = scope, .client = principal.client, .serial = serial, .digest = bytes[digest_offset..][0..@sizeOf(t.Digest)].* };
    const saved = (try harness.rpcResolve(principal, q)) orelse return error.MissingOriginalReceipt;
    defer saved.deinit(a);
    try testing.expectEqualSlices(u8, bytes, saved.bytes);
}

fn checkReorderedReceipt(harness: *Harness) !void {
    const principal = access(principal_a);
    const reserved = harness.attempts[Actor.alice.index()].?;
    var early = reserved;
    early.phase = .settled;
    early.evidence = try harness.stage(principal, "synthetic receipt delivered before issue");
    early.actual = 27;
    const before = try harness.snapshot();
    try testing.expectError(error.IntentConflict, harness.transition(principal, 2, 0, reserved, early));
    if (harness.service != null) {
        // Plant the early settlement as a well-formed Commit the client can
        // transmit. Its compare and sequence match the reserved cut, so only
        // the server's intent transition rule can refuse the reordered receipt.
        var claimed_issue = reserved;
        claimed_issue.phase = .issued;
        var plan: intent.Plan = .{};
        const reordered = try plan.build(2, 0, claimed_issue, early);
        plan.expected[0].generation = 1;
        plan.expected[0].address = arena.blake3Multihash(&try reserved.encode());
        plan.facts[0].sequence = 2;
        _ = try harness.stage(principal, &try early.encode());
        try testing.expectError(error.IntentConflict, harness.commit(principal, reordered, false));
    }
    try testing.expectEqual(before, try harness.snapshot());
}

fn checkSettlementRefusals(harness: *Harness) !void {
    const before = try harness.snapshot();
    try testing.expectEqualStrings("conflict", try harness.settle(.alice, 28));
    const owner = harness.store();
    const principal = access(principal_a);
    const exact = try harness.reserveQuery(.alice);
    var other_tenant = principal;
    other_tenant.scope.tenant_id[0] ^= 0x80;
    var copied_query = exact;
    copied_query.scope = other_tenant.scope;
    try testing.expectError(error.AccessDenied, owner.resolve(other_tenant, copied_query));
    var copied_intent = harness.attempts[Actor.alice.index()].?;
    copied_intent.scope = other_tenant.scope;
    try testing.expectError(error.AccessDenied, owner.transition(other_tenant, 1, 1, null, copied_intent));
    try testing.expectEqual(before, try harness.snapshot());

    if (harness.service != null) {
        try testing.expectError(error.AccessDenied, harness.rpcResolve(principal, copied_query));
        var plan: intent.Plan = .{};
        const wrong_scope = try plan.build(1, 1, null, copied_intent);
        try testing.expectError(error.AccessDenied, harness.commit(principal, wrong_scope, false));
    }
    try harness.retire(principal, .{ .scope = scope, .client = principal.client, .through = 3, .expected_floor = 0 });
    try harness.reopen();
    try testing.expectError(error.Retired, harness.rpcResolve(principal, exact));
    try testing.expectError(error.Retired, harness.transition(principal, 1, 1, null, harness.attempts[Actor.alice.index()].?));
    try testing.expectEqual(before, try harness.snapshot());
}

test "transaction consumer Factory embedded vectors and planted refusals" {
    try exercise("factory", .embedded);
}

test "transaction consumer Grove-like embedded vectors with durable places and pins" {
    try exercise("grove", .embedded);
}

test "transaction consumer Factory service vectors and planted refusals" {
    if (comptime !builtin.link_libc or (builtin.os.tag != .macos and builtin.os.tag != .linux)) return error.SkipZigTest;
    try exercise("factory", .service);
}

test "transaction consumer Grove-like service vectors and a lost landing reply" {
    if (comptime !builtin.link_libc or (builtin.os.tag != .macos and builtin.os.tag != .linux)) return error.SkipZigTest;
    try exercise("grove", .service);
}
