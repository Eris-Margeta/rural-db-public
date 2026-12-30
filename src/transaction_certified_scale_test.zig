const std = @import("std");
const tx = @import("storage/transaction_commit.zig");
const records = @import("storage/transaction_records.zig");
const slots = @import("storage/transaction_slots.zig");

const e = std.testing;
const a = e.allocator;
const io = e.io;
const t = tx.types;
const scope: t.Scope = .{ .store_id = @splat(21), .tenant_id = @splat(22), .domain_id = @splat(23) };
const config: tx.Config = .{ .scope = scope, .epoch = 3, .authority = @splat(24), .max_replies = 128 };
const access: tx.Access = .{ .scope = scope, .authority = config.authority, .epoch = config.epoch, .client = @splat(25), .read = true, .write = true, .maintain = true };
const policy: t.Digest = @splat(26);
const ample: tx.WorkBudget = .{ .visits = 20_000, .bytes = 32 << 20 };
// One limit for all cases, with margin around the measured costs.
const fixed: tx.WorkBudget = .{ .visits = 320, .bytes = 56 << 10 };
const max_tail = 3;
const keys = [_][]const u8{ "scale/0", "scale/1", "scale/2", "scale/3", "scale/4", "scale/5", "scale/6", "scale/7" };

const History = struct {
    unique: u64,
    first: t.Resolve = undefined,
    last: t.Resolve = undefined,
    addresses: [keys.len]?t.Hash = @splat(null),

    fn append(self: *History, store: *tx.Store, serial: u64) !void {
        const index: usize = @intCast((serial - 1) % self.unique);
        const key = keys[index];
        var buffer: [32]u8 = undefined;
        const payload = try std.fmt.bufPrint(&buffer, "value-{d}", .{serial});
        const hash = try store.stage(access, payload);
        const q: t.Commit = .{
            .scope = scope,
            .client = access.client,
            .serial = serial,
            .epoch = access.epoch,
            .expected = &.{.{ .key = key, .generation = (serial - 1) / self.unique, .address = self.addresses[index] }},
            .writes = &.{.{ .key = key, .address = hash }},
            .reply = hash,
        };
        const raw = try tx.wire.encode(a, .{ .commit = q });
        defer a.free(raw);
        const result = try store.commit(access, q);
        defer result.deinit(a);
        try e.expect(!result.replayed);
        self.addresses[index] = hash;
        self.last = .{ .scope = scope, .client = access.client, .serial = serial, .digest = tx.wire.digest(raw) };
        if (serial == 1) self.first = self.last;
    }
};

const Visible = struct {
    head: records.Descriptor,
    slot: slots.Slot,
    first: tx.Result,
    last: tx.Result,
    page: tx.Page,

    fn observe(store: *tx.Store, history: History) !Visible {
        const first = (try store.resolve(access, history.first)) orelse return error.MissingFirstReceipt;
        errdefer first.deinit(a);
        const last = (try store.resolve(access, history.last)) orelse return error.MissingLastReceipt;
        errdefer last.deinit(a);
        const page = try store.readAt(access, .{ .scope = scope, .generation = store.head.generation, .prefix = "scale/", .credit = 4096 });
        errdefer page.deinit(a);
        try e.expect(first.replayed and last.replayed);
        try e.expectEqual(@as(u64, 1), first.generation);
        try e.expectEqual(history.unique, page.entries.len);
        try e.expect(page.next == null);
        for (page.entries, 0..) |entry, i| {
            const key_serial = @as(u64, @intCast(i)) + 1;
            const key_generation = (history.last.serial - key_serial) / history.unique;
            const latest = key_serial + key_generation * history.unique;
            try e.expectEqualStrings(keys[i], entry.key);
            try e.expectEqual(key_generation + 1, entry.value.generation);
            const hash = entry.value.address orelse return error.MissingKeyAddress;
            const payload = try store.boundPayload(access, entry.key, entry.value.generation, hash, 32);
            defer a.free(payload);
            var buffer: [32]u8 = undefined;
            try e.expectEqualStrings(try std.fmt.bufPrint(&buffer, "value-{d}", .{latest}), payload);
        }
        return .{ .head = store.head, .slot = store.directory.slot, .first = first, .last = last, .page = page };
    }

    fn deinit(self: Visible) void {
        self.page.deinit(a);
        self.last.deinit(a);
        self.first.deinit(a);
    }
};

fn openCertified(parent: std.Io.Dir, leaf: []const u8, keeper: *tx.Keeper, usage: *tx.WorkUsage) !tx.Store {
    return tx.openCertified(a, io, parent, leaf, config, .{
        .keeper = keeper,
        .policy = policy,
        .max_tail = max_tail,
        .limits = fixed,
    }, usage);
}

fn compare(parent: std.Io.Dir, leaf: []const u8, keeper: *tx.Keeper, history: History, prefix: u64, tail: u64) !void {
    var full: tx.WorkUsage = undefined;
    const ordinary = blk: {
        var store = try tx.openBudgeted(a, io, parent, leaf, config, ample, &full, null);
        defer store.close();
        break :blk try Visible.observe(&store, history);
    };
    defer ordinary.deinit();

    var certified: tx.WorkUsage = undefined;
    const accelerated = blk: {
        var store = try openCertified(parent, leaf, keeper, &certified);
        defer store.close();
        break :blk try Visible.observe(&store, history);
    };
    defer accelerated.deinit();

    try e.expectEqualDeep(ordinary, accelerated);
    try e.expectEqual(prefix + 1 + tail, accelerated.head.generation);
    try e.expectEqual(history.last.serial + @intFromBool(tail != 0), accelerated.last.generation);
    try e.expectEqualDeep(tx.WorkBudget{ .visits = 0, .bytes = 0 }, certified.full_replay);
    try e.expect(certified.exhausted_in == null and full.exhausted_in == null);

    if (e.environ.getPosix("RURAL_KEEPER_REPORT")) |report| {
        if (std.mem.eql(u8, report, "1")) {
            const retained = keeper.stats();
            const visits = certified.checkpoint_replay.visits + certified.pending_parts.visits + certified.reader_pins.visits;
            const bytes = certified.checkpoint_replay.bytes + certified.pending_parts.bytes + certified.reader_pins.bytes;
            std.debug.print("\ncertified scale prefix={d} keys={d} tail={d} certified={d} visits/{d} bytes full_replay={d} visits/{d} bytes retained={d} objects/{d} bytes budget={d} visits/{d} bytes\n", .{
                prefix, history.unique, tail, visits, bytes, full.full_replay.visits, full.full_replay.bytes, retained.objects, retained.bytes, fixed.visits, fixed.bytes,
            });
        }
    }

    try e.expect(full.full_replay.visits > fixed.visits);
    try e.expect(full.full_replay.bytes > fixed.bytes);
    var refused: tx.WorkUsage = undefined;
    if (tx.openBudgeted(a, io, parent, leaf, config, fixed, &refused, null)) |opened| {
        var store = opened;
        store.close();
        return error.OrdinaryOpenExceededBudget;
    } else |err| {
        try e.expectEqual(error.ReopenBudgetExceeded, err);
    }
    try e.expect(refused.exhausted_in == .full_replay);
}

fn runFixture(parent: std.Io.Dir, leaf: []const u8, prefix: u64, unique: u64) !void {
    var history: History = .{ .unique = unique };
    try tx.create(a, io, parent, leaf, config, &.{});
    {
        var store = try tx.open(a, io, parent, leaf, config);
        defer store.close();
        for (1..@intCast(prefix + 1)) |serial| try history.append(&store, serial);
        _ = try store.checkpoint(access, .{ .scope = scope, .generation = store.head.generation });
    }

    const keeper = try tx.certifyCheckpoint(a, io, parent, leaf, config, policy, .{ .objects = 20_000, .bytes = 32 << 20 });
    defer keeper.release();
    try compare(parent, leaf, keeper, history, prefix, 0);

    {
        var usage: tx.WorkUsage = undefined;
        var store = try openCertified(parent, leaf, keeper, &usage);
        defer store.close();
        for (@intCast(prefix + 1)..@intCast(prefix + max_tail + 1)) |serial| try history.append(&store, serial);
    }
    try compare(parent, leaf, keeper, history, prefix, max_tail);
}

test "transaction certified scale fixed budget with independent full recovery" {
    var tmp = e.tmpDir(.{});
    defer tmp.cleanup();
    try runFixture(tmp.dir, "short-single", 16, 1);
    try runFixture(tmp.dir, "short-many", 16, 8);
    try runFixture(tmp.dir, "long-single", 96, 1);
    try runFixture(tmp.dir, "long-many", 96, 8);
}
