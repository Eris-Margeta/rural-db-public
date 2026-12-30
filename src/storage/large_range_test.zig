const std = @import("std");
const tx = @import("transaction_commit.zig");
const t = tx.types;
const ranges = @import("large_range.zig");
const rlo = @import("large_object.zig");
const slots = @import("transaction_slots.zig");
const e = std.testing;
const io = e.io;
const a = e.allocator;

const scope: t.Scope = .{ .store_id = @splat(1), .tenant_id = @splat(2), .domain_id = @splat(3) };
const config: tx.Config = .{ .scope = scope, .epoch = 7, .authority = @splat(4), .max_replies = 32 };
const key = "media/active";
const leaf = "ranges";
const part_size = rlo.min_part_size;
const seek: ranges.Range = .{ .start = part_size - 2, .end = part_size + 3 };
const timeout: std.Io.Timeout = .{ .duration = .{ .clock = .awake, .raw = .fromSeconds(5) } };

fn access(client: u8) tx.Access {
    return .{ .scope = scope, .client = @splat(client), .epoch = config.epoch, .authority = config.authority, .read = true, .write = true, .maintain = true };
}

fn stageRoot(store: *tx.Store, caller: tx.Access, first: u8, second: u8) !t.Hash {
    const full: [part_size]u8 = @splat(first);
    const tail: [13]u8 = @splat(second);
    const children = [_]t.Hash{ try store.stage(caller, &full), try store.stage(caller, &tail) };
    var buffer: [rlo.max_page_bytes]u8 = undefined;
    const manifest = try rlo.encode(&buffer, .{ .level = 0, .part_size = part_size, .length = full.len + tail.len }, &children, .root);
    return store.stage(caller, manifest);
}

fn publish(store: *tx.Store, caller: tx.Access, serial: u64, old: ?t.Hash, root: t.Hash) !void {
    const result = try store.commit(caller, .{
        .scope = scope,
        .client = caller.client,
        .epoch = config.epoch,
        .serial = serial,
        .expected = &.{.{ .key = key, .generation = if (old == null) 0 else 1, .address = old }},
        .writes = &.{.{ .key = key, .address = root }},
        .reply = root,
    });
    result.deinit(a);
}

fn acquire(root: t.Hash, id: u8, serial: u64) ranges.Acquire {
    return .{ .binding = .{ .key = key, .root = root, .generation = 1 }, .pin_id = @splat(id), .serial = serial };
}

const Rights = struct {
    live: bool = true,
    deny_delivery: bool = false,
    generation: u64 = 1,
    owner: t.Id,
    root: t.Hash,

    fn allow(ptr: *anyopaque, req: ranges.Authorization) bool {
        const self: *const Rights = @ptrCast(@alignCast(ptr));
        if (!self.live or !req.scope.eql(scope) or !std.meta.eql(req.owner, self.owner) or
            !std.mem.eql(u8, req.binding.key, key) or req.binding.generation != self.generation or !std.meta.eql(req.binding.root, self.root))
            return false;
        if (self.deny_delivery) {
            if (req.range) |range| if (range.start == seek.start and range.end == part_size) return false;
        }
        return true;
    }

    fn policy(self: *Rights) ranges.Policy {
        return .{ .context = self, .allow = allow };
    }
};

const Replacement = struct {
    store: *tx.Store,
    old: t.Hash,
    new: t.Hash,
    start: std.Io.Event = .unset,
    finished: std.Io.Event = .unset,
    failure: ?anyerror = null,

    fn run(self: *Replacement) void {
        defer self.finished.set(io);
        self.start.waitUncancelable(io);
        publish(self.store, access(5), 2, self.old, self.new) catch |err| {
            self.failure = err;
        };
    }
};

const Sink = struct {
    bytes: [16]u8 = undefined,
    len: usize = 0,
    start: u64 = seek.start,
    writer: ?*Replacement = null,
    active: ?ranges.Handle = null,
    revoke: ?*Rights = null,

    fn append(ptr: *anyopaque, offset: u64, data: []const u8) !void {
        const self: *Sink = @ptrCast(@alignCast(ptr));
        if (offset != self.start + self.len or data.len > self.bytes.len - self.len) return error.UnexpectedRange;
        if (self.len == 0) {
            if (self.active) |handle| {
                try e.expectError(error.RangeBusy, handle.release(3));
                try e.expectError(error.RangeBusy, handle.detach());
            }
            if (self.writer) |writer| {
                writer.start.set(io);
                try writer.finished.waitTimeout(io, timeout);
                if (writer.failure) |err| return err;
            }
        }
        @memcpy(self.bytes[self.len .. self.len + data.len], data);
        self.len += data.len;
        if (self.revoke) |rights| rights.live = false;
    }

    fn visitor(self: *Sink) rlo.Visitor {
        return .{ .context = self, .visitFn = append };
    }
};

fn detachOnFailure(handle: ranges.Handle) void {
    _ = handle.detach() catch {};
}

test "RLO1 range pin retains the verified generation while a callback publishes another" {
    var tmp = e.tmpDir(.{});
    defer tmp.cleanup();
    try tx.create(a, io, tmp.dir, leaf, config, &.{});
    var store = try tx.open(a, io, tmp.dir, leaf, config);
    defer store.close();
    var registrar = ranges.Registrar.init(&store);
    defer registrar.deinit() catch unreachable;

    const writer = access(5);
    const reader = access(6);
    const old = try stageRoot(&store, writer, 'a', 'b');
    const new = try stageRoot(&store, writer, 'x', 'y');
    try publish(&store, writer, 1, null, old);
    var rights: Rights = .{ .owner = reader.client, .root = old };

    var foreign = reader;
    foreign.scope.tenant_id[0] ^= 1;
    try e.expectError(error.AccessDenied, registrar.acquire(foreign, acquire(old, 9, 1), rights.policy()));
    var stale = acquire(old, 9, 1);
    stale.binding.generation = 2;
    rights.generation = 2;
    try e.expectError(error.CompareFailed, registrar.acquire(reader, stale, rights.policy()));
    rights.generation = 1;
    try e.expectEqual(null, try store.pin(reader, stale.pin_id));

    const first = try registrar.acquire(reader, acquire(old, 9, 1), rights.policy());
    defer first.receipt.deinit(a);
    defer detachOnFailure(first.handle);
    const second = try registrar.acquire(reader, acquire(old, 10, 2), rights.policy());
    defer second.receipt.deinit(a);
    defer detachOnFailure(second.handle);
    try e.expectError(error.ReaderAlreadyOpen, registrar.acquire(reader, acquire(old, 9, 1), rights.policy()));
    try e.expectError(error.ReaderAlreadyOpen, registrar.releaseRecorded(reader, first.release, 3));
    try e.expectError(error.AccessDenied, registrar.releaseRecorded(writer, first.release, 3));

    var replacement: Replacement = .{ .store = &store, .old = old, .new = new };
    const thread = try std.Thread.spawn(.{}, Replacement.run, .{&replacement});
    defer thread.join();
    defer replacement.start.set(io);
    var out: Sink = .{ .writer = &replacement, .active = first.handle };
    var budget: ranges.Budget = .{ .bytes = 8192, .operations = 3 };
    try e.expectEqual(part_size + 13, try first.handle.visit(seek, &budget, out.visitor()));
    try e.expectEqualStrings("aabbb", out.bytes[0..out.len]);
    try e.expectEqual(0, budget.operations);

    const now = try store.describe(reader, .{ .scope = scope });
    const page = try store.readAt(reader, .{ .scope = scope, .generation = now.generation, .keys = &.{key}, .credit = 512 });
    defer page.deinit(a);
    try e.expectEqual(new, page.entries[0].value.address.?);
    try e.expectEqual(2, page.entries[0].value.generation);

    const release = try first.handle.release(3);
    defer release.deinit(a);
    const duplicate = try registrar.releaseRecorded(reader, first.release, 3);
    defer duplicate.deinit(a);
    try e.expect(duplicate.replayed);
    try e.expectEqualSlices(u8, release.bytes, duplicate.bytes);
    try e.expectError(error.StaleReader, first.handle.visit(seek, &budget, out.visitor()));
    try e.expectEqual(.release, (try store.pin(reader, first.release.pin_id)).?.op);
    try e.expectEqual(.acquire, (try store.pin(reader, second.release.pin_id)).?.op);

    out = .{};
    budget = .{ .bytes = 8192, .operations = 3 };
    _ = try second.handle.visit(seek, &budget, out.visitor());
    try e.expectEqualStrings("aabbb", out.bytes[0..out.len]);
    const released_last = try second.handle.release(4);
    released_last.deinit(a);
}

test "RLO1 range pin charges whole verified parts and rechecks authorization before delivery" {
    var tmp = e.tmpDir(.{});
    defer tmp.cleanup();
    try tx.create(a, io, tmp.dir, leaf, config, &.{});
    var store = try tx.open(a, io, tmp.dir, leaf, config);
    defer store.close();
    var registrar = ranges.Registrar.init(&store);
    defer registrar.deinit() catch unreachable;

    const writer = access(5);
    const reader = access(6);
    const root = try stageRoot(&store, writer, 'a', 'b');
    try publish(&store, writer, 1, null, root);
    var rights: Rights = .{ .owner = reader.client, .root = root };
    const locked = try registrar.acquire(reader, acquire(root, 9, 1), rights.policy());
    defer locked.receipt.deinit(a);
    defer detachOnFailure(locked.handle);

    var output: Sink = .{};
    var budget: ranges.Budget = .{ .bytes = 8192, .operations = 1 };
    try e.expectError(error.OperationBudgetExceeded, locked.handle.visit(seek, &budget, output.visitor()));
    try e.expectEqual(0, output.len);
    try e.expectEqual(8192 - rlo.header_bytes - 2 * @sizeOf(t.Hash), budget.bytes);

    // A one-byte seek still requests the whole authenticated part.
    budget = .{ .bytes = rlo.header_bytes + 2 * @sizeOf(t.Hash) + part_size - 1, .operations = 3 };
    try e.expectError(error.ByteBudgetExceeded, locked.handle.visit(.{ .start = seek.start, .end = seek.start + 1 }, &budget, output.visitor()));
    try e.expectEqual(0, output.len);
    try e.expectEqual(part_size - 1, budget.bytes);

    budget = .{ .bytes = 8192, .operations = 3 };
    rights.deny_delivery = true;
    try e.expectError(error.AccessDenied, locked.handle.visit(seek, &budget, output.visitor()));
    try e.expectEqual(0, output.len);
    try e.expectEqual(1, budget.operations); // Both manifest and first part had already verified.

    rights.deny_delivery = false;
    output.revoke = &rights;
    budget = .{ .bytes = 8192, .operations = 3 };
    try e.expectError(error.AccessDenied, locked.handle.visit(seek, &budget, output.visitor()));
    try e.expectEqualStrings("aa", output.bytes[0..output.len]);
    try e.expectEqual(1, budget.operations); // Revocation stopped the second part.
    const released = try locked.handle.release(2);
    released.deinit(a);
}

const Cut = struct {
    fn inject(_: *anyopaque, step: slots.Step) !void {
        if (step == .directory_sync) return error.InjectedCut;
    }
};

test "RLO1 range pin replays lost acquire and release without leaving a native lease" {
    var tmp = e.tmpDir(.{});
    defer tmp.cleanup();
    try tx.create(a, io, tmp.dir, leaf, config, &.{});
    const writer = access(5);
    const reader = access(6);
    var old: t.Hash = undefined;
    var new: t.Hash = undefined;
    var request: ranges.Acquire = undefined;
    var release_plan: ranges.Release = undefined;
    var fault: u8 = 0;
    const hook: slots.Hook = .{ .context = &fault, .visit = Cut.inject };
    {
        var store = try tx.open(a, io, tmp.dir, leaf, config);
        defer store.close();
        var registrar = ranges.Registrar.init(&store);
        defer registrar.deinit() catch unreachable;
        old = try stageRoot(&store, writer, 'a', 'b');
        new = try stageRoot(&store, writer, 'x', 'y');
        try publish(&store, writer, 1, null, old);
        request = acquire(old, 9, 1);
        release_plan = ranges.Release.fromAcquire(reader, request);
        var rights: Rights = .{ .owner = reader.client, .root = old };
        store.hook = hook;
        try e.expectError(error.OutcomeUnknown, registrar.acquire(reader, request, rights.policy()));
    }

    var rights: Rights = .{ .owner = reader.client, .root = old };
    {
        var store = try tx.open(a, io, tmp.dir, leaf, config);
        defer store.close();
        var registrar = ranges.Registrar.init(&store);
        defer registrar.deinit() catch unreachable;
        try publish(&store, writer, 2, old, new);
        const reopened = try registrar.acquire(reader, request, rights.policy());
        defer reopened.receipt.deinit(a);
        defer detachOnFailure(reopened.handle);
        try e.expect(reopened.receipt.replayed);
        try e.expectEqualDeep(release_plan, reopened.release);
        var sink: Sink = .{};
        var budget: ranges.Budget = .{ .bytes = 8192, .operations = 3 };
        _ = try reopened.handle.visit(seek, &budget, sink.visitor());
        try e.expectEqualStrings("aabbb", sink.bytes[0..sink.len]);

        store.hook = hook;
        try e.expectError(error.OutcomeUnknown, reopened.handle.release(2));
        try e.expectError(error.StaleReader, reopened.handle.visit(seek, &budget, sink.visitor()));
    }

    var store = try tx.open(a, io, tmp.dir, leaf, config);
    defer store.close();
    var registrar = ranges.Registrar.init(&store);
    defer registrar.deinit() catch unreachable;
    const replay = try registrar.releaseRecorded(reader, release_plan, 2);
    defer replay.deinit(a);
    try e.expect(replay.replayed);
    try e.expectEqual(.release, (try store.pin(reader, release_plan.pin_id)).?.op);
    try e.expectError(error.PinUnavailable, registrar.acquire(reader, request, rights.policy()));
}

test "RLO1 range pin admission refuses when acquire has no durable release credit" {
    var tmp = e.tmpDir(.{});
    defer tmp.cleanup();
    var cfg = config;
    cfg.max_replies = 2;
    try tx.create(a, io, tmp.dir, leaf, cfg, &.{});
    var store = try tx.open(a, io, tmp.dir, leaf, cfg);
    defer store.close();
    var registrar = ranges.Registrar.init(&store);
    const writer = access(5);
    const reader = access(6);
    const root = try stageRoot(&store, writer, 'a', 'b');
    try publish(&store, writer, 1, null, root);
    const request = acquire(root, 9, 1);
    var rights: Rights = .{ .owner = reader.client, .root = root };

    const denied = registrar.acquire(reader, request, rights.policy());
    defer if (denied) |admitted| {
        detachOnFailure(admitted.handle);
        admitted.receipt.deinit(a);
    } else |_| {};
    try e.expectError(error.ReplayFull, denied);
    try registrar.deinit(); // No surviving native reader or opening reservation.
    try e.expectEqual(null, try store.pin(reader, request.pin_id));
    try store.checkUnusedSerial(reader, 1);
    const cut = try store.describe(reader, .{ .scope = scope });
    try e.expectEqual(1, cut.generation);
    try e.expectEqual(1, cut.live_replies);

    // Directly submitted RLO1 pins need the same release credit.
    const unrelated = store.commit(reader, .{
        .scope = scope,
        .client = reader.client,
        .epoch = cfg.epoch,
        .serial = 1,
        .reply = root,
        .pins = &.{.{ .id = @splat(10), .kind = .rlo1, .root = root, .owner = reader.client, .op = .acquire }},
    });
    defer if (unrelated) |admitted| admitted.deinit(a) else |_| {};
    try e.expectError(error.ReplayFull, unrelated);
    try e.expectEqual(null, try store.pin(reader, @splat(10)));
}

test "RLO1 range pin holds exact release credit through detach reopen and lost release reply" {
    var tmp = e.tmpDir(.{});
    defer tmp.cleanup();
    var cfg = config;
    cfg.max_replies = 3;
    try tx.create(a, io, tmp.dir, leaf, cfg, &.{});
    const writer = access(5);
    const reader = access(6);
    const outsider = access(7);
    var request: ranges.Acquire = undefined;
    var plan: ranges.Release = undefined;
    var competing: t.Commit = undefined;
    var first_bytes: []u8 = undefined;

    {
        var store = try tx.open(a, io, tmp.dir, leaf, cfg);
        defer store.close();
        var registrar = ranges.Registrar.init(&store);
        defer registrar.deinit() catch unreachable;
        const root = try stageRoot(&store, writer, 'a', 'b');
        try publish(&store, writer, 1, null, root);
        request = acquire(root, 9, 1);
        var rights: Rights = .{ .owner = reader.client, .root = root };
        const pinned = try registrar.acquire(reader, request, rights.policy());
        defer pinned.receipt.deinit(a);
        defer detachOnFailure(pinned.handle);
        try e.expect(!pinned.receipt.replayed);
        first_bytes = try a.dupe(u8, pinned.receipt.bytes);
        errdefer a.free(first_bytes);
        try e.expectEqual(2, pinned.receipt.generation);

        competing = .{ .scope = scope, .epoch = cfg.epoch, .client = outsider.client, .serial = 1, .reply = root };
        const other = store.commit(outsider, competing);
        defer if (other) |admitted| admitted.deinit(a) else |_| {};
        try e.expectError(error.ReplayFull, other);
        try store.checkUnusedSerial(outsider, 1);
        plan = try pinned.handle.detach();
        try e.expectEqualDeep(pinned.release, plan);
        try e.expectEqual(.acquire, (try store.pin(reader, plan.pin_id)).?.op);
    }
    defer a.free(first_bytes);

    {
        var store = try tx.open(a, io, tmp.dir, leaf, cfg);
        defer store.close();
        var registrar = ranges.Registrar.init(&store);
        defer registrar.deinit() catch unreachable;
        const other = store.commit(outsider, competing);
        defer if (other) |admitted| admitted.deinit(a) else |_| {};
        try e.expectError(error.ReplayFull, other);
        const before = try store.describe(reader, .{ .scope = scope });
        try e.expectEqual(2, before.generation);
        try e.expectEqual(2, before.live_replies);

        var rights: Rights = .{ .owner = reader.client, .root = plan.root };
        const reissued = try registrar.acquire(reader, request, rights.policy());
        defer reissued.receipt.deinit(a);
        defer detachOnFailure(reissued.handle);
        try e.expect(reissued.receipt.replayed);
        try e.expectEqual(2, reissued.receipt.generation);
        try e.expectEqualSlices(u8, first_bytes, reissued.receipt.bytes);
        try e.expectEqualDeep(plan, try reissued.handle.detach());

        var fault: u8 = 0;
        store.hook = .{ .context = &fault, .visit = Cut.inject };
        try e.expectError(error.OutcomeUnknown, registrar.releaseRecorded(reader, plan, 2));
        try e.expectError(error.OutcomeUnknown, registrar.releaseRecorded(reader, plan, 2));
    }

    var store = try tx.open(a, io, tmp.dir, leaf, cfg);
    defer store.close();
    var registrar = ranges.Registrar.init(&store);
    defer registrar.deinit() catch unreachable;
    try e.expectEqual(.release, (try store.pin(reader, plan.pin_id)).?.op);
    const release = try registrar.releaseRecorded(reader, plan, 2);
    defer release.deinit(a);
    const again = try registrar.releaseRecorded(reader, plan, 2);
    defer again.deinit(a);
    try e.expect(release.replayed and again.replayed);
    try e.expectEqual(3, release.generation);
    try e.expectEqualSlices(u8, release.bytes, again.bytes);

    // Release consumes its reserved slot. Retiring the initial publish
    // opens exactly one slot, proving no release debt remained.
    const full = store.commit(outsider, competing);
    defer if (full) |admitted| admitted.deinit(a) else |_| {};
    try e.expectError(error.ReplayFull, full);
    const before_retire = try store.describe(reader, .{ .scope = scope });
    try e.expectEqual(3, before_retire.generation);
    try e.expectEqual(3, before_retire.live_replies);
    _ = try store.retire(writer, .{ .scope = scope, .client = writer.client, .through = 1, .expected_floor = 0 });
    const admitted = try store.commit(outsider, competing);
    defer admitted.deinit(a);
    try e.expect(!admitted.replayed);
    const final = try store.describe(reader, .{ .scope = scope });
    try e.expectEqual(5, final.generation);
    try e.expectEqual(3, final.live_replies);
}
