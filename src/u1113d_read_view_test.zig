//! Property and hostile suite for src/engine/read_view.zig (RAM source,
//! staged overlay, cursor ownership and JSON/value admission bounds).
//! Root test file at src/ so relative imports stay inside the module path
//! (precedent: src/vector_binding_root_test.zig); does NOT import "rural".
//!
//! Run: zsh scripts/zig.sh test src/u1113d_read_view_test.zig
const std = @import("std");
const testing = std.testing;
const rv = @import("engine/read_view.zig");
const state = @import("engine/state.zig");
const native = @import("storage/paged_store.zig");

const Counting = struct {
    parent: std.mem.Allocator,
    allocs: usize = 0,
    frees: usize = 0,

    fn allocator(self: *Counting) std.mem.Allocator {
        return .{ .ptr = self, .vtable = &.{ .alloc = alloc, .resize = resize, .remap = std.mem.Allocator.noRemap, .free = free } };
    }
    fn alloc(ctx: *anyopaque, len: usize, alignment: std.mem.Alignment, ret: usize) ?[*]u8 {
        const self: *Counting = @ptrCast(@alignCast(ctx));
        const bytes = self.parent.rawAlloc(len, alignment, ret) orelse return null;
        self.allocs += 1;
        return bytes;
    }
    fn resize(ctx: *anyopaque, memory: []u8, alignment: std.mem.Alignment, len: usize, ret: usize) bool {
        const self: *Counting = @ptrCast(@alignCast(ctx));
        return self.parent.rawResize(memory, alignment, len, ret);
    }
    fn free(ctx: *anyopaque, memory: []u8, alignment: std.mem.Alignment, ret: usize) void {
        const self: *Counting = @ptrCast(@alignCast(ctx));
        self.frees += 1;
        self.parent.rawFree(memory, alignment, ret);
    }
    fn outstanding(self: *const Counting) usize {
        return self.allocs - self.frees;
    }
};

fn commitAll(e: *state.Engine, mutations: []const state.Mutation) !void {
    var s = try e.snapshot(1);
    defer s.deinit();
    const command: state.Command = .{ .batch = .{ .branch_id = 1, .expected_head = s.head, .mutations = mutations } };
    var id: [16]u8 = .{0} ** 16;
    std.mem.writeInt(u64, id[0..8], s.head + 1, .little);
    var prepared = try e.prepare(.{ .receipt_epoch = e.receipt_epochs.active, .context = e.currentContext(), .request_id = id, .request_hash = state.Engine.hashCommand(command), .command = command });
    defer prepared.deinit();
    _ = try e.commit(&prepared);
}

/// Keys from a 4-letter alphabet, 1..3 bytes: 84 distinct keys, many collisions.
fn randomKey(random: std.Random, buf: *[3]u8) []const u8 {
    const len = 1 + random.uintLessThan(usize, 3);
    for (buf[0..len]) |*b| b.* = 'a' + random.uintLessThan(u8, 4);
    return buf[0..len];
}

const Model = std.StringArrayHashMapUnmanaged([]const u8);

fn drain(cursor: *rv.Cursor, out: *std.ArrayList([2][]const u8), a: std.mem.Allocator) !void {
    while (try cursor.next()) |entry| {
        try testing.expect(!entry.ephemeral);
        try out.append(a, .{ try a.dupe(u8, entry.key), try a.dupe(u8, entry.value) });
    }
}

fn lessKey(_: void, x: []const u8, y: []const u8) bool {
    return std.mem.order(u8, x, y) == .lt;
}

/// One random round: base snapshot + overlay of up to 8 effects, compared
/// with a plain model for every key and for random range bounds.
fn overlayRound(seed: u64) !void {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const a = arena_state.allocator();
    var prng = std.Random.DefaultPrng.init(seed);
    const random = prng.random();
    var engine = try state.Engine.init(testing.allocator, .{});
    defer engine.deinit();

    var model: Model = .empty;
    var mutations: std.ArrayList(state.Mutation) = .empty;
    const base_count = random.uintLessThan(usize, 40);
    for (0..base_count) |i| {
        var kb: [3]u8 = undefined;
        const key = try a.dupe(u8, randomKey(random, &kb));
        if (model.contains(key)) continue;
        const value = try std.fmt.allocPrint(a, "b{d}-{d}", .{ seed, i });
        try model.put(a, key, value);
        try mutations.append(a, .{ .put = .{ .key = key, .value = value } });
    }
    if (mutations.items.len != 0) try commitAll(&engine, mutations.items);
    var snap = try engine.snapshot(1);
    defer snap.deinit();
    const base: rv.Source = .{ .ram = &snap };

    var overlay = try rv.Overlay.init(base);
    const effects = random.uintLessThan(usize, rv.Overlay.capacity + 4);
    for (0..effects) |i| {
        var kb: [3]u8 = undefined;
        const key = try a.dupe(u8, randomKey(random, &kb));
        const delete = random.boolean();
        const value: ?[]const u8 = if (delete) null else try std.fmt.allocPrint(a, "o{d}", .{i});
        const known = for (overlay.effects[0..overlay.len]) |effect| {
            if (std.mem.eql(u8, effect.key, key)) break true;
        } else false;
        if (overlay.len == rv.Overlay.capacity and !known) {
            try testing.expectError(error.MutationLimit, overlay.put(key, value, null));
            continue;
        }
        try overlay.put(key, value, null);
        if (value) |v| try model.put(a, key, v) else _ = model.orderedRemove(key);
    }
    const view = overlay.source();
    try testing.expectEqual(@as(u64, 1), view.branchId());
    try testing.expect(!view.isNative());

    // Point reads for every key in the alphabet.
    var buffer: [rv.value_capacity]u8 = undefined;
    for ([_][]const u8{ "a", "b", "c", "d", "aa", "ab", "ba", "dd", "abc", "ddd", "cab", "dca" }) |key| {
        const got = try view.getInto(key, &buffer, null);
        if (model.get(key)) |want| {
            try testing.expectEqualStrings(want, got.?.value);
            try testing.expectEqualStrings(key, got.?.key);
        } else try testing.expect(got == null);
    }

    // Range reads with random bounds.
    var sorted: std.ArrayList([]const u8) = .empty;
    for (model.keys()) |k| try sorted.append(a, k);
    std.mem.sort([]const u8, sorted.items, {}, lessKey);
    for (0..6) |_| {
        var lb: [3]u8 = undefined;
        var ub: [3]u8 = undefined;
        const lower: ?[]const u8 = if (random.boolean()) randomKey(random, &lb) else null;
        const upper: ?[]const u8 = if (random.boolean()) randomKey(random, &ub) else null;
        var got: std.ArrayList([2][]const u8) = .empty;
        var cursor = try view.range(lower, upper, null, null);
        defer cursor.deinit();
        try drain(&cursor, &got, a);
        var want: std.ArrayList([]const u8) = .empty;
        for (sorted.items) |k| {
            if (lower) |l| if (std.mem.order(u8, k, l) == .lt) continue;
            if (upper) |u| if (std.mem.order(u8, k, u) != .lt) continue;
            try want.append(a, k);
        }
        try testing.expectEqual(want.items.len, got.items.len);
        for (want.items, got.items) |k, row| {
            try testing.expectEqualStrings(k, row[0]);
            try testing.expectEqualStrings(model.get(k).?, row[1]);
        }
    }
}

test "read_view: overlay over a RAM snapshot matches a model, 64 seeds" {
    for (0..64) |seed| try overlayRound(seed);
}

test "read_view: RAM range cursors are ordered, bounded and independent" {
    var engine = try state.Engine.init(testing.allocator, .{});
    defer engine.deinit();
    try commitAll(&engine, &.{ .{ .put = .{ .key = "a", .value = "1" } }, .{ .put = .{ .key = "b", .value = "2" } }, .{ .put = .{ .key = "c", .value = "3" } } });
    var snap = try engine.snapshot(1);
    defer snap.deinit();
    const src: rv.Source = .{ .ram = &snap };
    var first = try src.range("a", "c", null, null);
    defer first.deinit();
    var second = try src.range(null, null, null, null);
    defer second.deinit();
    try testing.expectEqualStrings("a", (try first.next()).?.key);
    try testing.expectEqualStrings("a", (try second.next()).?.key);
    try testing.expectEqualStrings("b", (try second.next()).?.key);
    try testing.expectEqualStrings("b", (try first.next()).?.key);
    try testing.expect((try first.next()) == null);
    try testing.expect((try first.next()) == null);
    try testing.expectEqualStrings("c", (try second.next()).?.key);
    try testing.expect((try second.next()) == null);
    // Empty and inverted ranges yield nothing.
    var empty = try src.range("b", "b", null, null);
    defer empty.deinit();
    try testing.expect((try empty.next()) == null);
    var inverted = try src.range("c", "a", null, null);
    defer inverted.deinit();
    try testing.expect((try inverted.next()) == null);
}

test "read_view: a cursor keeps reading its pinned snapshot after later commits" {
    var engine = try state.Engine.init(testing.allocator, .{});
    defer engine.deinit();
    try commitAll(&engine, &.{.{ .put = .{ .key = "k", .value = "old" } }});
    var snap = try engine.snapshot(1);
    defer snap.deinit();
    var cursor = try (rv.Source{ .ram = &snap }).range(null, null, null, null);
    defer cursor.deinit();
    try commitAll(&engine, &.{ .{ .put = .{ .key = "k", .value = "new" } }, .{ .put = .{ .key = "z", .value = "1" } } });
    const row = (try cursor.next()).?;
    try testing.expectEqualStrings("old", row.value);
    try testing.expect((try cursor.next()) == null);
}

const Budget = struct {
    left: usize,
    reserved: usize = 0,
    calls: usize = 0,
    fn reserve(ctx: *anyopaque, bytes: usize) anyerror!void {
        const self: *Budget = @ptrCast(@alignCast(ctx));
        self.calls += 1;
        if (bytes > self.left) return error.WorkingBudgetExceeded;
        self.left -= bytes;
        self.reserved += bytes;
    }
    fn release(ctx: *anyopaque, bytes: usize) void {
        const self: *Budget = @ptrCast(@alignCast(ctx));
        self.left += bytes;
        self.reserved -= bytes;
    }
};

test "read_view: reservation refusal allocates nothing; accepted reservation is released" {
    var engine = try state.Engine.init(testing.allocator, .{});
    defer engine.deinit();
    var snap = try engine.snapshot(1);
    defer snap.deinit();
    var counting: Counting = .{ .parent = testing.allocator };
    var tight: Budget = .{ .left = 8 };
    const refuse: rv.BufferReservation = .{ .context = &tight, .allocator = counting.allocator(), .reserve = Budget.reserve, .release = Budget.release };
    try testing.expectError(error.WorkingBudgetExceeded, (rv.Source{ .ram = &snap }).range(null, null, null, refuse));
    try testing.expectEqual(@as(usize, 0), counting.allocs);
    var roomy: Budget = .{ .left = 1 << 20 };
    const ok: rv.BufferReservation = .{ .context = &roomy, .allocator = counting.allocator(), .reserve = Budget.reserve, .release = Budget.release };
    var cursor = try (rv.Source{ .ram = &snap }).range(null, null, null, ok);
    try testing.expectEqual(@as(usize, 0), roomy.reserved);
    try testing.expectEqual(@as(usize, 2), counting.outstanding());
    try testing.expect((try cursor.next()) == null);
    cursor.deinit();
    try testing.expectEqual(@as(usize, 0), counting.outstanding());
}

fn openRange(allocator: std.mem.Allocator, snap: *const state.Snapshot) !void {
    var budget: Budget = .{ .left = 1 << 20 };
    const owner: rv.BufferReservation = .{ .context = &budget, .allocator = allocator, .reserve = Budget.reserve, .release = Budget.release };
    var overlay = try rv.Overlay.init(.{ .ram = snap });
    try overlay.put("m", "x", null);
    var cursor = try overlay.source().range("a", null, null, owner);
    defer cursor.deinit();
    var n: usize = 0;
    while (try cursor.next()) |_| n += 1;
    try testing.expectEqual(@as(usize, 3), n);
}

test "read_view: every allocation failure while opening a cursor leaks nothing" {
    var engine = try state.Engine.init(testing.allocator, .{});
    defer engine.deinit();
    try commitAll(&engine, &.{ .{ .put = .{ .key = "a", .value = "1" } }, .{ .put = .{ .key = "z", .value = "2" } } });
    var snap = try engine.snapshot(1);
    defer snap.deinit();
    try testing.checkAllAllocationFailures(testing.allocator, openRange, .{&snap});
}

test "read_view: overlay refuses empty keys, nesting and a ninth distinct effect" {
    var engine = try state.Engine.init(testing.allocator, .{});
    defer engine.deinit();
    var snap = try engine.snapshot(1);
    defer snap.deinit();
    var overlay = try rv.Overlay.init(.{ .ram = &snap });
    try testing.expectError(error.LogicalKeyLimit, overlay.put("", "v", null));
    try testing.expectError(error.NestedOverlay, rv.Overlay.init(overlay.source()));
    const keys = [_][]const u8{ "k0", "k1", "k2", "k3", "k4", "k5", "k6", "k7" };
    for (keys) |k| try overlay.put(k, "v", null);
    try testing.expectError(error.MutationLimit, overlay.put("k8", "v", null));
    // Re-staging an existing key replaces in place, even when full.
    try overlay.put("k3", null, null);
    try overlay.put("k4", "w", null);
    var buffer: [16]u8 = undefined;
    try testing.expect((try overlay.source().getInto("k3", &buffer, null)) == null);
    try testing.expectEqualStrings("w", (try overlay.source().getInto("k4", &buffer, null)).?.value);
    // A hand-built nested overlay is caught at use.
    const nested: rv.Overlay = .{ .base = overlay.source() };
    var probe: [8]u8 = undefined;
    try testing.expectError(error.NestedOverlay, nested.source().getInto("k", &probe, null));
    try testing.expectError(error.NestedOverlay, nested.source().range(null, null, null, null));
}

test "read_view: work counters only grow and count overlay effect visits" {
    var engine = try state.Engine.init(testing.allocator, .{});
    defer engine.deinit();
    try commitAll(&engine, &.{.{ .put = .{ .key = "b", .value = "1" } }});
    var snap = try engine.snapshot(1);
    defer snap.deinit();
    var overlay = try rv.Overlay.init(.{ .ram = &snap });
    var work: rv.Work = .{};
    try overlay.put("a", "x", &work);
    try overlay.put("c", "y", &work);
    try overlay.put("a", "z", &work);
    const after_puts = work.overlay_effect_visits;
    try testing.expectEqual(@as(usize, 2), after_puts); // one scan step per staged effect compared
    var buffer: [8]u8 = undefined;
    _ = try overlay.source().getInto("c", &buffer, &work);
    try testing.expect(work.overlay_effect_visits > after_puts);
    const before = work.overlay_effect_visits;
    var cursor = try overlay.source().range(null, null, &work, null);
    defer cursor.deinit();
    var keys: [3][]const u8 = undefined;
    var n: usize = 0;
    while (try cursor.next()) |row| : (n += 1) keys[n] = row.key;
    try testing.expectEqual(@as(usize, 3), n);
    try testing.expectEqualStrings("a", keys[0]);
    try testing.expectEqualStrings("b", keys[1]);
    try testing.expectEqualStrings("c", keys[2]);
    try testing.expect(work.overlay_effect_visits > before);
    try testing.expectEqual(@as(usize, 0), work.envelope_keys);
}

test "read_view: overlay deletes hide base rows at range edges" {
    var engine = try state.Engine.init(testing.allocator, .{});
    defer engine.deinit();
    try commitAll(&engine, &.{ .{ .put = .{ .key = "a", .value = "1" } }, .{ .put = .{ .key = "b", .value = "2" } }, .{ .put = .{ .key = "c", .value = "3" } } });
    var snap = try engine.snapshot(1);
    defer snap.deinit();
    var overlay = try rv.Overlay.init(.{ .ram = &snap });
    try overlay.put("a", null, null);
    try overlay.put("c", null, null);
    try overlay.put("bb", null, null);
    var cursor = try overlay.source().range(null, null, null, null);
    defer cursor.deinit();
    try testing.expectEqualStrings("b", (try cursor.next()).?.key);
    try testing.expect((try cursor.next()) == null);
    try testing.expect((try cursor.next()) == null);
    // Effects outside the bounds never leak into a bounded range.
    try overlay.put("z", "late", null);
    var bounded = try overlay.source().range("b", "c", null, null);
    defer bounded.deinit();
    try testing.expectEqualStrings("b", (try bounded.next()).?.key);
    try testing.expect((try bounded.next()) == null);
}

/// checkValue/checkJson only act for native sources and never dereference the
/// view, so a dangling but aligned pointer is enough to reach the bounds.
fn nativeProbe() rv.Source {
    return .{ .disk = @ptrFromInt(@alignOf(native.NativeReadView)) };
}

fn nest(a: std.mem.Allocator, depth: usize) !std.json.Value {
    var value: std.json.Value = .null;
    for (0..depth) |_| {
        var array = std.json.Array.init(a);
        try array.append(value);
        value = .{ .array = array };
    }
    return value;
}

test "read_view: native value admission bounds depth and value count, RAM is unbounded" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const disk = nativeProbe();
    try testing.expect(disk.isNative());
    try testing.expectError(error.InvalidLimits, disk.checkValue(.null, 17));
    try disk.checkValue(try nest(a, 16), 16);
    try testing.expectError(error.TooDeep, disk.checkValue(try nest(a, 17), 16));
    try testing.expectError(error.TooDeep, disk.checkValue(try nest(a, 3), 2));
    var wide = std.json.Array.init(a);
    for (0..8191) |_| try wide.append(.null);
    try disk.checkValue(.{ .array = wide }, 1);
    try wide.append(.null);
    try testing.expectError(error.TooManyValues, disk.checkValue(.{ .array = wide }, 1));
    // RAM sources keep their defaults: no bound is applied here.
    var engine = try state.Engine.init(testing.allocator, .{});
    defer engine.deinit();
    var snap = try engine.snapshot(1);
    defer snap.deinit();
    const ram: rv.Source = .{ .ram = &snap };
    try ram.checkValue(try nest(a, 64), 64);
    try ram.checkJson(a, "[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[1]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]");
}

test "read_view: native JSON preflight refuses deep, oversized and hostile bytes without panic" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const disk = nativeProbe();
    try disk.checkJson(a, "{\"a\":[1,2,{\"b\":null}]}");
    var deep: std.ArrayList(u8) = .empty;
    for (0..17) |_| try deep.append(a, '[');
    for (0..17) |_| try deep.append(a, ']');
    if (disk.checkJson(a, deep.items)) |_| return error.TestExpectedError else |_| {}
    const big = try a.alloc(u8, rv.value_capacity + 1);
    @memset(big, ' ');
    big[0] = '1';
    if (disk.checkJson(a, big)) |_| return error.TestExpectedError else |_| {}
    var prng = std.Random.DefaultPrng.init(0xbadc0de);
    const random = prng.random();
    var buf: [256]u8 = undefined;
    const alphabet = "[]{}\",:0123456789truefalsnul\\ \x00\xff";
    for (0..5000) |_| {
        const len = random.uintLessThan(usize, buf.len);
        for (buf[0..len]) |*b| b.* = alphabet[random.uintLessThan(usize, alphabet.len)];
        disk.checkJson(a, buf[0..len]) catch {};
    }
}

test "read_view: buffer sizing constants are consistent" {
    try testing.expectEqual(rv.key_capacity + rv.value_capacity, rv.cursor_buffer_bytes);
    try testing.expectEqual(2 * rv.key_capacity, rv.range_scratch_bytes);
    try testing.expect(rv.cursor_owner_bytes >= rv.cursor_buffer_bytes);
}
