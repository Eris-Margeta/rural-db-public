//! Isolated admission/custody acceptance. The shell is a held-process fixture,
//! and the clock, authority, CPU charge and independent custody are synthetic.
//! No production launcher or provider is involved.
const std = @import("std");
const builtin = @import("builtin");
const tx = @import("storage/transaction_commit.zig");
const slots = @import("storage/transaction_slots.zig");
const arena = @import("storage/arena.zig");
const media = @import("storage/large_object.zig");
const t = tx.types;
const g = t.grants;
const testing = std.testing;
const a = testing.allocator;
const io = testing.io;

const scope: t.Scope = .{ .store_id = @splat(1), .tenant_id = @splat(2), .domain_id = @splat(3) };
const base_config: tx.Config = .{ .scope = scope, .epoch = 7, .authority = @splat(4), .max_replies = 32 };
const access: tx.Access = .{ .scope = scope, .epoch = base_config.epoch, .client = @splat(5), .authority = base_config.authority, .read = true, .write = true, .maintain = true };
const seed: tx.Seed = .{ .resource = .{ .account_id = @splat(6), .unit_id = @splat(7) }, .id = @splat(8), .maximum = 100 };
const grant_id: t.Id = @splat(9);
const pin_id: t.Id = @splat(10);
const key = "host/held-child";
const stream = "host/child-evidence";
const first_part = [_]u8{0x49} ** media.min_part_size;
const last_part = "small second part of the verified input";
const completion_charge = 3;
const supported = builtin.os.tag == .macos or builtin.os.tag == .linux;

// The fixed fixture cannot touch a file until it consumes the correct gate
// token. A second pipe barrier makes post-effect death deterministic as well.
const child_script =
    \\printf 'ready %s %s\n' "$1" "$$" || exit 70
    \\IFS= read -r gate || exit 71
    \\[ "$gate" = "release $1" ] || exit 72
    \\set -C
    \\printf 'effect %s\n' "$1" > effect || exit 73
    \\printf 'acted %s\n' "$1" || exit 74
    \\IFS= read -r finish || exit 75
    \\[ "$finish" = "finish $1" ] || exit 76
    \\printf 'done %s\n' "$1"
;

const Identity = struct { birth_nonce: t.Id, pid: u64 };

const Held = struct {
    process: std.process.Child,
    identity: Identity,
    sent: bool = false,

    fn spawn(dir: std.Io.Dir) !Held {
        var nonce: t.Id = undefined;
        try io.randomSecure(&nonce);
        const hex = std.fmt.bytesToHex(nonce, .lower);
        var env = std.process.Environ.Map.init(a);
        defer env.deinit();
        const process = try std.process.spawn(io, .{
            .argv = &.{ "/bin/sh", "-c", child_script, "rural-held-fixture", &hex },
            .cwd = .{ .dir = dir },
            .environ_map = &env,
            .stdin = .pipe,
            .stdout = .pipe,
            .stderr = .ignore,
        });
        var held: Held = .{ .process = process, .identity = .{ .birth_nonce = nonce, .pid = @intCast(process.id.?) } };
        errdefer held.kill();
        var expected: [128]u8 = undefined;
        try held.expectLine(try std.fmt.bufPrint(&expected, "ready {s} {d}\n", .{ &hex, held.identity.pid }));
        return held;
    }

    fn kill(self: *Held) void {
        self.process.kill(io);
    }

    fn expectLine(self: *Held, expected: []const u8) !void {
        var scratch: [128]u8 = undefined;
        var input = self.process.stdout.?.readerStreaming(io, &scratch);
        const Race = union(enum) { line: std.Io.Reader.DelimiterError![]u8, timeout: std.Io.Cancelable!void };
        var slots_buffer: [2]Race = undefined;
        var select = std.Io.Select(Race).init(io, &slots_buffer);
        defer select.cancelDiscard();
        try select.concurrent(.line, std.Io.Reader.takeDelimiterInclusive, .{ &input.interface, '\n' });
        try select.concurrent(.timeout, std.Io.Timeout.sleep, .{ .{ .duration = .{ .raw = .fromSeconds(5), .clock = .awake } }, io });
        switch (try select.await()) {
            .line => |line| try testing.expectEqualStrings(expected, try line),
            .timeout => return error.HeldChildTimeout,
        }
    }

    fn expectEvent(self: *Held, name: []const u8) !void {
        const hex = std.fmt.bytesToHex(self.identity.birth_nonce, .lower);
        var expected: [128]u8 = undefined;
        try self.expectLine(try std.fmt.bufPrint(&expected, "{s} {s}\n", .{ name, &hex }));
    }

    fn writeToken(self: *Held, verb: []const u8) !void {
        const hex = std.fmt.bytesToHex(self.identity.birth_nonce, .lower);
        var token: [128]u8 = undefined;
        const line = try std.fmt.bufPrint(&token, "{s} {s}\n", .{ verb, &hex });
        var scratch: [128]u8 = undefined;
        var writer = self.process.stdin.?.writerStreaming(io, &scratch);
        try writer.interface.writeAll(line);
        try writer.interface.flush();
    }

    fn finish(self: *Held) !void {
        try self.writeToken("finish");
        try self.expectEvent("done");
        try testing.expectEqual(std.process.Child.Term{ .exited = 0 }, try self.process.wait(io));
    }
};

const Home = struct {
    dir: std.Io.Dir,
    config: tx.Config,
    store: ?tx.Store,

    fn init(dir: std.Io.Dir, replies: u64) !Home {
        var config = base_config;
        config.max_replies = replies;
        try tx.create(a, io, dir, "home", config, &.{seed});
        return .{ .dir = dir, .config = config, .store = try tx.open(a, io, dir, "home", config) };
    }

    fn close(self: *Home) void {
        if (self.store) |*store| store.close();
        self.store = null;
    }

    fn reopen(self: *Home) !void {
        self.close();
        self.store = try tx.open(a, io, self.dir, "home", self.config);
    }

    fn get(self: *Home) *tx.Store {
        return &self.store.?;
    }
};

const Policy = struct {
    scope: t.Scope = scope,
    epoch: u64 = base_config.epoch,
    capability: u8 = 1,
    now: ?u64 = 2,
    deadline: u64 = 12,
    maximum: u64 = 128,
    occupied: u8 = 0,
    capacity: u8 = 1,

    fn authorize(self: Policy, birth: Birth) !void {
        if (!self.scope.eql(birth.scope)) return error.AccessDenied;
        if (self.epoch != birth.epoch) return error.StaleEpoch;
        if ((birth.capability & ~self.capability) != 0 or birth.maximum > self.maximum) return error.WidenedAuthority;
        const now = self.now orelse return error.ClockUnknown;
        const finish = std.math.add(u64, now, 3) catch return error.GrantExpired; // Work, cleanup and uncertainty.
        if (finish > @min(self.deadline, birth.deadline)) return error.GrantExpired;
        if (self.occupied >= self.capacity) return error.OccupancyFull;
    }
};

const Phase = enum(u16) { birth = 1, release_intent = 2, canceled = 3, completed = 4, uncertain = 5 };
const Birth = struct {
    child: Identity,
    input: t.Hash,
    scope: t.Scope = scope,
    epoch: u64 = base_config.epoch,
    capability: u8 = 1,
    maximum: u64 = 8,
    deadline: u64 = 12,

    fn evidence(self: Birth, buf: []u8, phase: Phase) ![]const u8 {
        const id = std.fmt.bytesToHex(self.child.birth_nonce, .lower);
        const input = arena.hexName(self.input);
        const store = std.fmt.bytesToHex(self.scope.store_id, .lower);
        const tenant = std.fmt.bytesToHex(self.scope.tenant_id, .lower);
        const domain = std.fmt.bytesToHex(self.scope.domain_id, .lower);
        return std.fmt.bufPrint(buf, "held/1 {s} {s} {s} {d} {s} {d} {s} {d} {d} {d} {s}", .{
            &store,          &tenant,      &domain,       self.epoch,      &id, self.child.pid, &input,
            self.capability, self.maximum, self.deadline, @tagName(phase),
        });
    }

    fn hash(self: Birth, phase: Phase) !t.Hash {
        var bytes: [320]u8 = undefined;
        return arena.blake3Multihash(try self.evidence(&bytes, phase));
    }

    fn pin(self: Birth, op: t.PinOp) t.Pin {
        return .{ .id = pin_id, .kind = .rlo1, .root = self.input, .owner = access.client, .op = op };
    }

    fn allocation(self: Birth, op: g.Operation, generation: u64, quantity: u64) g.Allocation {
        return .{ .scope = self.scope, .resource = seed.resource, .reservation_id = grant_id, .parent_reservation_id = seed.id, .operation = op, .previous_generation = generation, .quantity = quantity };
    }
};

const Plan = struct {
    birth: Birth,
    phase: Phase,
    sequence: u64,
    expected: [1]t.Expected,
    writes: [1]t.Write,
    facts: [1]t.Fact,
    pins: [1]t.Pin = undefined,
    allocations: [2]g.Allocation = undefined,
    pin_count: usize = 0,
    allocation_count: usize = 0,

    fn init(birth: Birth, phase: Phase, before: ?Phase, sequence: u64) !Plan {
        const root = try birth.hash(phase);
        var plan: Plan = .{
            .birth = birth,
            .phase = phase,
            .sequence = sequence,
            .expected = .{.{ .key = key, .generation = sequence - 1, .address = if (before) |old| try birth.hash(old) else null }},
            .writes = .{.{ .key = key, .address = root }},
            .facts = .{.{ .stream = stream, .sequence = sequence, .kind = @intFromEnum(phase), .schema = 1, .payload = root }},
        };
        switch (phase) {
            .birth => {
                plan.pins[0] = birth.pin(.acquire);
                plan.pin_count = 1;
                plan.allocations[0] = birth.allocation(.reserve, 1, birth.maximum);
                plan.allocation_count = 1;
            },
            .completed => {
                plan.pins[0] = birth.pin(.release);
                plan.pin_count = 1;
                plan.allocations = .{ birth.allocation(.spend, 1, completion_charge), birth.allocation(.return_unused, 2, birth.maximum - completion_charge) };
                plan.allocation_count = 2;
            },
            .canceled => {
                plan.pins[0] = birth.pin(.release);
                plan.pin_count = 1;
                plan.allocations[0] = birth.allocation(.return_unused, 1, birth.maximum);
                plan.allocation_count = 1;
            },
            .release_intent, .uncertain => {},
        }
        return plan;
    }

    fn request(self: *const Plan) t.Commit {
        return .{
            .scope = self.birth.scope,
            .epoch = self.birth.epoch,
            .client = access.client,
            .serial = self.sequence,
            .expected = &self.expected,
            .writes = &self.writes,
            .facts = &self.facts,
            .pins = self.pins[0..self.pin_count],
            .allocations = self.allocations[0..self.allocation_count],
            .reply = self.facts[0].payload,
        };
    }

    fn commit(self: *const Plan, store: *tx.Store) !tx.Result {
        var bytes: [320]u8 = undefined;
        const staged = try store.stage(access, try self.birth.evidence(&bytes, self.phase));
        try testing.expectEqual(self.request().reply, staged);
        return store.commit(access, self.request());
    }

    fn resolve(self: *const Plan, store: *tx.Store) !tx.Result {
        const raw = try tx.wire.encode(a, .{ .commit = self.request() });
        defer a.free(raw);
        return (try store.resolve(access, .{ .scope = scope, .client = access.client, .serial = self.sequence, .digest = tx.wire.digest(raw) })) orelse error.MissingAdmission;
    }
};

fn stageInput(store: *tx.Store, complete: bool) !t.Hash {
    const first = try store.stage(access, &first_part);
    const last = if (complete) try store.stage(access, last_part) else arena.blake3Multihash(last_part);
    var page: [media.max_page_bytes]u8 = undefined;
    const raw = try media.encode(&page, .{ .level = 0, .part_size = media.min_part_size, .length = first_part.len + last_part.len }, &.{ first, last }, .root);
    return store.stage(access, raw);
}

fn heldInput(_: *anyopaque, _: u64, _: []const u8) anyerror!void {}

fn checkClosure(store: *tx.Store, root: t.Hash) !void {
    const data = &store.directory.data;
    var source = media.ArenaSource.init(a, .{ .io = io, .dir = data.dir, .options = data.options });
    const len = try media.visitRange(a, source.source(), root, 0, null, .{ .context = &source, .visitFn = heldInput });
    try testing.expectEqual(first_part.len + last_part.len, len);
}

fn budget(store: *tx.Store, free: u64, direct: u64, spent: u64) !void {
    const row = (try store.balance(access, seed.resource, seed.id)).?;
    try testing.expectEqual(free, row.free);
    try testing.expectEqual(direct, row.direct);
    try testing.expectEqual(spent, row.spent);
    try testing.expectEqual(seed.maximum, row.free + row.direct + row.spent);
}

fn checkRecorded(store: *tx.Store, birth: Birth, phase: Phase, sequence: u64) !void {
    const latest = (try store.describe(access, .{ .scope = scope })).generation;
    const page = try store.readAt(access, .{ .scope = scope, .generation = latest, .keys = &.{key}, .credit = 512 });
    defer page.deinit(a);
    if (page.entries[0].value.generation != sequence or !std.meta.eql(page.entries[0].value.address, try birth.hash(phase))) return error.StaleAdmission;
    const fact = (try store.fact(access, stream, sequence)) orelse return error.MissingAdmission;
    try testing.expectEqual(@intFromEnum(phase), fact.kind);
    try testing.expectEqual(try birth.hash(phase), fact.payload);
    var evidence: [320]u8 = undefined;
    const saved = try store.factPayload(access, stream, sequence, evidence.len);
    defer a.free(saved);
    try testing.expectEqualSlices(u8, try birth.evidence(&evidence, phase), saved);
}

fn checkHeld(store: *tx.Store, child: *const Held, birth: Birth, policy: Policy) !void {
    try policy.authorize(birth);
    if (child.sent or child.process.id == null) return error.AlreadyReleased;
    if (!std.meta.eql(child.identity, birth.child)) return error.WrongProcess;
    const row = (try store.balance(access, seed.resource, grant_id)) orelse return error.MissingAdmission;
    if (row.status != .open or row.free != birth.maximum) return error.StaleAdmission;
    const pin = (try store.pin(access, pin_id)) orelse return error.MissingAdmission;
    if (!std.meta.eql(pin, birth.pin(.acquire))) return error.StaleAdmission;
    try checkClosure(store, birth.input);
}

fn admit(store: *tx.Store, birth: Birth, policy: Policy) !tx.Result {
    try policy.authorize(birth);
    const plan = try Plan.init(birth, .birth, null, 1);
    return plan.commit(store);
}

const Permit = struct { identity: Identity, digest: t.Hash };

fn arm(store: *tx.Store, child: *const Held, birth: Birth, policy: Policy) !Permit {
    try checkHeld(store, child, birth, policy);
    try checkRecorded(store, birth, .birth, 1);
    const plan = try Plan.init(birth, .release_intent, .birth, 2);
    const result = try plan.commit(store);
    defer result.deinit(a);
    if (result.replayed) return error.StaleAdmission;
    return .{ .identity = birth.child, .digest = try birth.hash(.release_intent) };
}

fn openGate(store: *tx.Store, child: *Held, birth: Birth, policy: Policy, permit: Permit) !void {
    try checkHeld(store, child, birth, policy);
    if (!std.meta.eql(permit.identity, birth.child) or !std.meta.eql(permit.digest, try birth.hash(.release_intent))) return error.WrongProcess;
    try checkRecorded(store, birth, .release_intent, 2);
    child.sent = true; // An ambiguous write must never be attempted a second time.
    try child.writeToken("release");
    try child.expectEvent("acted");
}

fn record(store: *tx.Store, birth: Birth, phase: Phase, before: Phase, sequence: u64) !void {
    const plan = try Plan.init(birth, phase, before, sequence);
    const result = try plan.commit(store);
    defer result.deinit(a);
    try testing.expect(!result.replayed);
    try checkRecorded(store, birth, phase, sequence);
}

fn noEffect(dir: std.Io.Dir) !void {
    try testing.expectError(error.FileNotFound, dir.statFile(io, "effect", .{ .follow_symlinks = false }));
}

fn effectObserved(dir: std.Io.Dir, identity: Identity) !void {
    const bytes = try dir.readFileAlloc(io, "effect", a, .limited(128));
    defer a.free(bytes);
    const nonce = std.fmt.bytesToHex(identity.birth_nonce, .lower);
    var expected: [128]u8 = undefined;
    try testing.expectEqualStrings(try std.fmt.bufPrint(&expected, "effect {s}\n", .{&nonce}), bytes);
}

const Drop = struct {
    fn visit(_: *anyopaque, step: slots.Step) !void {
        if (step == .directory_sync) return error.TestReplyLost;
    }
};

test "transaction admission rejects host authority, clock, occupancy, incomplete inputs, budget and finish debt" {
    if (comptime !supported) return error.SkipZigTest;
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var home = try Home.init(tmp.dir, base_config.max_replies);
    defer home.close();
    var child = try Held.spawn(tmp.dir);
    defer child.kill();
    const birth: Birth = .{ .child = child.identity, .input = try stageInput(home.get(), false) };
    const policy: Policy = .{};
    var denied = policy;
    denied.scope.tenant_id[0] ^= 0x80;
    try testing.expectError(error.AccessDenied, admit(home.get(), birth, denied));
    denied = policy;
    denied.epoch -= 1;
    try testing.expectError(error.StaleEpoch, admit(home.get(), birth, denied));
    denied = policy;
    denied.capability = 0;
    try testing.expectError(error.WidenedAuthority, admit(home.get(), birth, denied));
    denied = policy;
    denied.maximum = birth.maximum - 1;
    try testing.expectError(error.WidenedAuthority, admit(home.get(), birth, denied));
    denied = policy;
    denied.now = null;
    try testing.expectError(error.ClockUnknown, admit(home.get(), birth, denied));
    denied = policy;
    denied.now = birth.deadline - 2;
    try testing.expectError(error.GrantExpired, admit(home.get(), birth, denied));
    denied.now = std.math.maxInt(u64);
    try testing.expectError(error.GrantExpired, admit(home.get(), birth, denied));
    denied = policy;
    denied.occupied = denied.capacity;
    try testing.expectError(error.OccupancyFull, admit(home.get(), birth, denied));
    try testing.expectError(error.NotFound, admit(home.get(), birth, policy));
    try testing.expectEqual(birth.input, try stageInput(home.get(), true));

    var overspend = birth;
    overspend.maximum = seed.maximum + 1;
    try testing.expectError(error.InsufficientBalance, admit(home.get(), overspend, policy));
    try budget(home.get(), 100, 0, 0);
    try testing.expectEqual(null, try home.get().pin(access, pin_id));
    try testing.expectEqual(0, (try home.get().frontier(access, stream)).sequence);

    try tmp.dir.createDir(io, "pressure", .fromMode(0o700));
    const pressure = try tmp.dir.openDir(io, "pressure", .{});
    defer pressure.close(io);
    var shallow = try Home.init(pressure, 3);
    defer shallow.close();
    try testing.expectEqual(birth.input, try stageInput(shallow.get(), true));
    try testing.expectError(error.ReplayFull, admit(shallow.get(), birth, policy));
    try budget(shallow.get(), 100, 0, 0);
    try testing.expectEqual(null, try shallow.get().pin(access, pin_id));
    try testing.expectEqual(0, (try shallow.get().frontier(access, stream)).sequence);
    try noEffect(tmp.dir);
}

test "transaction admission resolves a lost birth reply and releases the same held process only once" {
    if (comptime !supported) return error.SkipZigTest;
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var home = try Home.init(tmp.dir, base_config.max_replies);
    defer home.close();
    var child = try Held.spawn(tmp.dir);
    defer child.kill();
    const birth: Birth = .{ .child = child.identity, .input = try stageInput(home.get(), true) };
    const policy: Policy = .{};
    var marker: u8 = 0;
    home.get().hook = .{ .context = &marker, .visit = Drop.visit };
    try testing.expectError(error.OutcomeUnknown, admit(home.get(), birth, policy));
    try noEffect(tmp.dir);
    const plan = try Plan.init(birth, .birth, null, 1);
    try testing.expectError(error.OutcomeUnknown, plan.resolve(home.get()));

    try home.reopen();
    const resolved = try plan.resolve(home.get());
    defer resolved.deinit(a);
    try testing.expect(resolved.replayed);
    try testing.expectEqual(1, resolved.generation);
    const duplicate = try admit(home.get(), birth, policy);
    defer duplicate.deinit(a);
    try testing.expect(duplicate.replayed);
    try testing.expectEqualSlices(u8, resolved.bytes, duplicate.bytes);
    try checkRecorded(home.get(), birth, .birth, 1);
    try budget(home.get(), 92, 8, 0);
    try testing.expectEqual(birth.pin(.acquire), (try home.get().pin(access, pin_id)).?);
    try noEffect(tmp.dir);

    var mismatched = birth;
    mismatched.child.birth_nonce[0] ^= 1; // Even an equal PID is not the same birth.
    try testing.expectError(error.WrongProcess, arm(home.get(), &child, mismatched, policy));
    {
        const part_hash = arena.blake3Multihash(last_part);
        const hex = arena.hexName(part_hash);
        const path = hex[4..6].* ++ "/" ++ hex;
        const data = home.get().directory.data.dir;
        try data.rename(path, data, "held-input-check", io);
        errdefer data.rename("held-input-check", data, path, io) catch {};
        try testing.expectError(error.NotFound, arm(home.get(), &child, birth, policy));
        try data.rename("held-input-check", data, path, io);
    }
    try noEffect(tmp.dir);

    const permit = try arm(home.get(), &child, birth, policy);
    var changed = policy;
    changed.now = null;
    try testing.expectError(error.ClockUnknown, openGate(home.get(), &child, birth, changed, permit));
    try noEffect(tmp.dir);
    try openGate(home.get(), &child, birth, policy, permit);
    try effectObserved(tmp.dir, child.identity);
    try testing.expectError(error.AlreadyReleased, openGate(home.get(), &child, birth, policy, permit));
    try child.finish();
    try record(home.get(), birth, .completed, .release_intent, 3);
    try budget(home.get(), 97, 0, 3);
    try testing.expectEqual(birth.pin(.release), (try home.get().pin(access, pin_id)).?);
    try home.reopen();
    try checkRecorded(home.get(), birth, .completed, 3);
    try budget(home.get(), 97, 0, 3);
    try effectObserved(tmp.dir, child.identity);
}

test "transaction admission distinguishes held death, ambiguous release and death after effect" {
    if (comptime !supported) return error.SkipZigTest;
    const Cut = enum { held, release_reply_lost, effect_written };
    for ([_]Cut{ .held, .release_reply_lost, .effect_written }) |cut| {
        var tmp = testing.tmpDir(.{});
        defer tmp.cleanup();
        var home = try Home.init(tmp.dir, base_config.max_replies);
        defer home.close();
        var child = try Held.spawn(tmp.dir);
        defer child.kill();
        const birth: Birth = .{ .child = child.identity, .input = try stageInput(home.get(), true) };
        const policy: Policy = .{};
        const admitted = try admit(home.get(), birth, policy);
        defer admitted.deinit(a);
        try testing.expect(!admitted.replayed);
        try noEffect(tmp.dir);
        var marker: u8 = 0;
        switch (cut) {
            .held => {},
            .release_reply_lost => {
                home.get().hook = .{ .context = &marker, .visit = Drop.visit };
                try testing.expectError(error.OutcomeUnknown, arm(home.get(), &child, birth, policy));
                try noEffect(tmp.dir);
                try home.reopen();
                const armed = try Plan.init(birth, .release_intent, .birth, 2);
                const saved = try armed.resolve(home.get());
                defer saved.deinit(a);
                try testing.expectEqual(2, saved.generation);
                try testing.expectError(error.StaleAdmission, arm(home.get(), &child, birth, policy));
                try noEffect(tmp.dir);
            },
            .effect_written => {
                const permit = try arm(home.get(), &child, birth, policy);
                try openGate(home.get(), &child, birth, policy, permit);
                try effectObserved(tmp.dir, child.identity);
            },
        }
        child.kill();
        try home.reopen();

        if (cut == .held) {
            // Positive local evidence of no release: the owned process died
            // while its gate was held. An explicit cancellation returns funds.
            try noEffect(tmp.dir);
            try checkRecorded(home.get(), birth, .birth, 1);
            try budget(home.get(), 92, 8, 0);
            try record(home.get(), birth, .canceled, .birth, 2);
            try budget(home.get(), 100, 0, 0);
            try testing.expectEqual(birth.pin(.release), (try home.get().pin(access, pin_id)).?);
            continue;
        }
        // A release intent survived. Neither missing local evidence nor a
        // partial effect record is a verified terminal custody statement.
        try checkRecorded(home.get(), birth, .release_intent, 2);
        try record(home.get(), birth, .uncertain, .release_intent, 3);
        try home.reopen();
        try checkRecorded(home.get(), birth, .uncertain, 3);
        try budget(home.get(), 92, 8, 0);
        try testing.expectEqual(birth.pin(.acquire), (try home.get().pin(access, pin_id)).?);
        try testing.expectError(error.Pending, home.get().retire(access, .{ .scope = scope, .client = access.client, .through = 1, .expected_floor = 0 }));
        try testing.expectError(error.AlreadyReleased, arm(home.get(), &child, birth, policy));
        if (cut == .effect_written) try effectObserved(tmp.dir, child.identity) else try noEffect(tmp.dir);
    }
}
