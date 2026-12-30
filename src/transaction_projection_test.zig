//! PAIR J04's local history-retaining profile: missed delivery, coalescing,
//! exact historical pages and a full verified replay after reopen.
const std = @import("std");
const tx = @import("storage/transaction_commit.zig");
const t = tx.types;
const e = std.testing;
const a = e.allocator;
const io = e.io;

const scope: t.Scope = .{ .store_id = @splat(1), .tenant_id = @splat(2), .domain_id = @splat(3) };
const config: tx.Config = .{ .scope = scope, .epoch = 7, .authority = @splat(4), .max_replies = 128 };
const access: tx.Access = .{ .scope = scope, .epoch = config.epoch, .client = @splat(5), .authority = config.authority, .read = true, .write = true, .maintain = true };
const changes = 1000;
const prefix = "project/";
const stream = "projection";
const pin_id: t.Id = @splat(6);
const key_bytes = prefix.len + 2;
const body_bytes = 12;
const kind = 7;
const schema = 1;
const historical_credit = 256;
const current_credit = 2048;

const Key = [key_bytes]u8;
const View = [changes]?t.Hash;

fn fixtureKey(index: usize) u16 {
    // Multiplication by 37 permutes the 1,000 key positions. Replay order
    // and lexical snapshot order therefore describe the same rows differently.
    return @intCast((index * 37 + 19) % changes);
}

fn fixtureValue(sequence: u64) u64 {
    return sequence * sequence + 100_000;
}

fn keyBytes(index: u16) Key {
    var key: Key = undefined;
    key[0..prefix.len].* = prefix.*;
    std.mem.writeInt(u16, key[prefix.len..][0..2], index, .big);
    return key;
}

fn bodyBytes(key: u16, sequence: u64) [body_bytes]u8 {
    var body: [body_bytes]u8 = undefined;
    body[0..2].* = "P1".*;
    std.mem.writeInt(u16, body[2..4], key, .big);
    std.mem.writeInt(u64, body[4..12], fixtureValue(sequence), .little);
    return body;
}

const Change = struct {
    key: Key,
    hash: t.Hash,

    fn lessThan(_: void, left: Change, right: Change) bool {
        return std.mem.order(u8, &left.key, &right.key) == .lt;
    }
};

fn publish(store: *tx.Store, start: usize, count: usize, serial: u64) !u64 {
    var entries: [t.max_keys]Change = undefined;
    var facts: [t.max_keys]t.Fact = undefined;
    for (entries[0..count], facts[0..count], start..) |*entry, *fact, index| {
        const key = fixtureKey(index);
        const sequence: u64 = index + 1;
        const body = bodyBytes(key, sequence);
        const hash = try store.stage(access, &body);
        entry.* = .{ .key = keyBytes(key), .hash = hash };
        fact.* = .{ .stream = stream, .sequence = sequence, .kind = kind, .schema = schema, .payload = hash };
    }

    std.mem.sort(Change, entries[0..count], {}, Change.lessThan);
    var expected: [t.max_keys]t.Expected = undefined;
    var writes: [t.max_keys]t.Write = undefined;
    for (entries[0..count], expected[0..count], writes[0..count]) |*entry, *compare, *write| {
        compare.* = .{ .key = &entry.key, .generation = 0 };
        write.* = .{ .key = &entry.key, .address = entry.hash };
    }

    const first_payload_pin: t.Pin = .{
        .id = pin_id,
        .kind = .blob,
        .root = facts[0].payload,
        .owner = access.client,
        .op = .acquire,
    };
    const result = try store.commit(access, .{
        .scope = scope,
        .client = access.client,
        .serial = serial,
        .epoch = config.epoch,
        .expected = expected[0..count],
        .writes = writes[0..count],
        .facts = facts[0..count],
        .pins = if (start == 0) (&first_payload_pin)[0..1] else &.{},
        .reply = facts[0].payload,
    });
    defer result.deinit(a);
    try e.expect(!result.replayed);
    return result.generation;
}

fn snapshotPage(store: *tx.Store, generation: u64, credit: u32, cursor: *?Key, rows: *View) !usize {
    const continuation = cursor.*;
    const page = try store.readAt(access, .{
        .scope = scope,
        .generation = generation,
        .prefix = prefix,
        .cursor = if (continuation) |*key| key else null,
        .credit = credit,
    });
    defer page.deinit(a);
    try e.expectEqual(generation, page.generation);
    const encoded = try page.encode(a);
    defer a.free(encoded);
    try e.expect(encoded.len <= credit);

    var previous = continuation;
    for (page.entries) |entry| {
        try e.expectEqual(key_bytes, entry.key.len);
        try e.expectEqualStrings(prefix, entry.key[0..prefix.len]);
        if (previous) |key| try e.expectEqual(.lt, std.mem.order(u8, &key, entry.key));
        const key = entry.key[0..key_bytes].*;
        previous = key;
        const index = std.mem.readInt(u16, key[prefix.len..][0..2], .big);
        try e.expect(index < changes);
        try e.expect(rows[index] == null);
        try e.expectEqual(1, entry.value.generation);
        rows[index] = entry.value.address orelse return error.MissingProjectionValue;
    }

    if (page.next) |next| {
        try e.expect(page.entries.len > 0);
        try e.expectEqualSlices(u8, &previous.?, next);
        cursor.* = next[0..key_bytes].*;
    } else {
        cursor.* = null;
    }
    return page.entries.len;
}

fn replay(store: *tx.Store, rows: *View) !void {
    var previous: ?t.Hash = null;
    try e.expectError(error.CreditTooSmall, store.factPayload(access, stream, 1, body_bytes - 1));
    for (1..changes + 1) |sequence| {
        const fact = (try store.fact(access, stream, sequence)) orelse return error.MissingProjectionFact;
        try e.expectEqual(sequence, fact.sequence);
        try e.expectEqual(kind, fact.kind);
        try e.expectEqual(schema, fact.schema);
        try e.expectEqual(previous, fact.previous);

        const body = try store.factPayload(access, stream, sequence, body_bytes);
        defer a.free(body);
        try e.expectEqual(body_bytes, body.len);
        try e.expectEqualStrings("P1", body[0..2]);
        const key = std.mem.readInt(u16, body[2..4], .big);
        try e.expect(key < changes);
        try e.expectEqual(fixtureValue(sequence), std.mem.readInt(u64, body[4..12], .little));
        try e.expect(rows[key] == null);
        var address: t.Hash = undefined;
        address[0..2].* = .{ 0x1e, 0x20 };
        std.crypto.hash.Blake3.hash(body, address[2..34], .{});
        try e.expectEqual(fact.payload, address);
        rows[key] = address;
        previous = fact.hash;
    }
    const frontier = try store.frontier(access, stream);
    try e.expectEqual(changes, frontier.sequence);
    try e.expectEqual(previous, frontier.hash);
    try e.expectEqual(null, try store.fact(access, stream, changes + 1));
}

fn expectAdvanced(event: tx.Event, generation: u64) !void {
    switch (event) {
        .advanced => |observed| try e.expectEqual(generation, observed),
        else => return error.ExpectedAdvanced,
    }
}

test "transaction projection repairs missed delivery across 1000 durable changes" {
    var tmp = e.tmpDir(.{});
    defer tmp.cleanup();
    const leaf = "projection";
    try tx.create(a, io, tmp.dir, leaf, config, &.{});

    var pinned: View = @splat(null);
    var pinned_cursor: ?Key = null;
    var pinned_count: usize = 0;
    var recorded_life: t.Id = undefined;
    var pinned_generation: u64 = undefined;
    var checkpoint_generation: u64 = undefined;
    var last_serial: u64 = 1;

    {
        var store = try tx.open(a, io, tmp.dir, leaf, config);
        defer store.close();
        const baseline = try store.describe(access, .{ .scope = scope });
        recorded_life = baseline.life;
        const notification_cursor: t.Watch = .{ .scope = scope, .life = baseline.life, .after = baseline.generation, .interests = &.{}, .credit = 17 };
        pinned_generation = try publish(&store, 0, t.max_keys, last_serial);
        try e.expectEqual(baseline.generation + 1, pinned_generation);

        // Deliberately discard the notification after observing it. Keep the
        // subscription cursor at baseline while later commits coalesce.
        try expectAdvanced(try store.watch(access, notification_cursor), pinned_generation);
        try e.expectError(error.CreditTooSmall, store.readAt(access, .{
            .scope = scope,
            .generation = pinned_generation,
            .prefix = prefix,
            .credit = 21,
        }));
        pinned_count = try snapshotPage(&store, pinned_generation, historical_credit, &pinned_cursor, &pinned);
        try e.expect(pinned_count > 0 and pinned_count < t.max_keys);
        try e.expect(pinned_cursor != null);

        var generation = pinned_generation;
        var start: usize = t.max_keys;
        while (start < changes) {
            const count = @min(t.max_keys, changes - start);
            last_serial += 1;
            const committed = try publish(&store, start, count, last_serial);
            try e.expectEqual(generation + 1, committed);
            generation = committed;
            start += count;
        }
        try e.expectEqual(@as(u64, (changes + t.max_keys - 1) / t.max_keys), last_serial);
        try expectAdvanced(try store.watch(access, notification_cursor), generation);

        const retired = try store.retire(access, .{ .scope = scope, .client = access.client, .through = last_serial, .expected_floor = 0 });
        try e.expectEqual(generation + 1, retired);
        const checkpoint = try store.checkpoint(access, .{
            .scope = scope,
            .generation = retired,
            .floors = &.{.{ .client = access.client, .through = last_serial }},
        });
        checkpoint_generation = checkpoint.generation;
        try e.expectEqual(retired + 1, checkpoint_generation);
        try e.expect(checkpoint.streams != null and checkpoint.clients != null);
    }

    var reopen = config;
    reopen.minimum_generation = checkpoint_generation;
    var store = try tx.open(a, io, tmp.dir, leaf, reopen);
    defer store.close();
    const current = try store.describe(access, .{ .scope = scope });
    try e.expectEqual(checkpoint_generation, current.generation);
    try e.expectEqual(0, current.live_replies);
    try e.expect(!std.mem.eql(u8, &recorded_life, &current.life));
    const refresh = try store.watch(access, .{ .scope = scope, .life = recorded_life, .after = pinned_generation, .credit = 17 });
    switch (refresh) {
        .refresh => |generation| try e.expectEqual(current.generation, generation),
        else => return error.ExpectedRefresh,
    }
    try e.expectError(error.Retired, store.resolve(access, .{ .scope = scope, .client = access.client, .serial = last_serial, .digest = @splat(0) }));

    // Keep using the exact generation and cursor captured before the flood,
    // even across reopen. Complete retained history still admits the read.
    while (pinned_cursor != null) {
        pinned_count += try snapshotPage(&store, pinned_generation, historical_credit, &pinned_cursor, &pinned);
    }
    try e.expectEqual(t.max_keys, pinned_count);

    var projected: View = @splat(null);
    try replay(&store, &projected);
    var expected_pinned: View = @splat(null);
    for (0..t.max_keys) |index| {
        const key = fixtureKey(index);
        expected_pinned[key] = projected[key];
    }
    try e.expectEqual(expected_pinned, pinned);
    const retained_pin = (try store.pin(access, pin_id)) orelse return error.MissingProjectionPin;
    try e.expectEqual(projected[fixtureKey(0)].?, retained_pin.root);

    var current_snapshot: View = @splat(null);
    var cursor: ?Key = null;
    var count = try snapshotPage(&store, current.generation, current_credit, &cursor, &current_snapshot);
    try e.expect(cursor != null);
    while (cursor != null) count += try snapshotPage(&store, current.generation, current_credit, &cursor, &current_snapshot);
    try e.expectEqual(changes, count);
    try e.expectEqual(projected, current_snapshot);
}
