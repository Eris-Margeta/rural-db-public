const std = @import("std");
const tx = @import("transaction_commit.zig");
const wire = @import("transaction_wire.zig");
const t = tx.types;
const testing = std.testing;
const a = testing.allocator;
const io = testing.io;

const scope: t.Scope = .{ .store_id = @splat(1), .tenant_id = @splat(2), .domain_id = @splat(3) };
const config: tx.Config = .{ .scope = scope, .epoch = 1, .authority = @splat(4), .max_replies = 16 };
const admin: tx.Access = .{
    .scope = scope,
    .epoch = config.epoch,
    .client = @splat(5),
    .authority = config.authority,
    .read = true,
    .write = true,
    .maintain = true,
};
const leaf = "transactions";
const serial = 1;
// The ordinary names sort before both reserved namespaces in canonical order.
const ordinary_key = "\x00app/key";
const ordinary_stream = "\x00app/events";

fn expectDenied(store: *tx.Store, q: t.Commit) !void {
    try wire.validate(.{ .commit = q });
    const result = store.commit(admin, q);
    defer if (result) |ok| ok.deinit(a) else |_| {};
    try testing.expectError(error.AccessDenied, result);
}

fn expectUnpublished(store: *tx.Store, generation: u64, reserved: []const u8) !void {
    try testing.expectEqual(generation, (try store.describe(admin, .{ .scope = scope })).generation);
    const page = try store.readAt(admin, .{ .scope = scope, .generation = generation, .keys = &.{ ordinary_key, reserved }, .credit = 512 });
    defer page.deinit(a);
    try testing.expectEqual(2, page.entries.len);
    for (page.entries) |entry| {
        try testing.expectEqual(0, entry.value.generation);
        try testing.expectEqual(null, entry.value.address);
    }
    try testing.expectEqual(null, try store.fact(admin, ordinary_stream, 1));
    try testing.expectEqual(null, try store.fact(admin, reserved, 1));
}

fn exerciseReservedName(reserved: []const u8) !void {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    try tx.create(a, io, tmp.dir, leaf, config, &.{});
    var generation: u64 = undefined;
    var address: t.Hash = undefined;
    {
        var store = try tx.open(a, io, tmp.dir, leaf, config);
        defer store.close();
        generation = (try store.describe(admin, .{ .scope = scope })).generation;
        address = try store.stage(admin, "transaction payload");
        var q: t.Commit = .{ .scope = scope, .client = admin.client, .epoch = admin.epoch, .serial = serial, .reply = address };
        const expected = [_]t.Expected{ .{ .key = ordinary_key, .generation = 0 }, .{ .key = reserved, .generation = 0 } };
        const writes = [_]t.Write{ .{ .key = ordinary_key, .address = address }, .{ .key = reserved, .address = address } };
        const facts = [_]t.Fact{
            .{ .stream = ordinary_stream, .sequence = 1, .kind = 1, .schema = 1, .payload = address },
            .{ .stream = reserved, .sequence = 1, .kind = 1, .schema = 1, .payload = address },
        };
        q.expected = expected[1..];
        q.writes = writes[1..];
        try expectDenied(&store, q);
        q.expected = &expected;
        q.writes = &writes;
        try expectDenied(&store, q);

        q.expected = &.{};
        q.writes = &.{};
        q.facts = facts[1..];
        try expectDenied(&store, q);
        q.facts = &facts;
        try expectDenied(&store, q);
        try expectUnpublished(&store, generation, reserved);
    }
    var store = try tx.open(a, io, tmp.dir, leaf, config);
    defer store.close();
    try expectUnpublished(&store, generation, reserved);

    const result = try store.commit(admin, .{
        .scope = scope,
        .client = admin.client,
        .epoch = admin.epoch,
        .serial = serial,
        .reply = address,
        .expected = &.{.{ .key = ordinary_key, .generation = 0 }},
        .writes = &.{.{ .key = ordinary_key, .address = address }},
        .facts = &.{.{ .stream = ordinary_stream, .sequence = 1, .kind = 1, .schema = 1, .payload = address }},
    });
    defer result.deinit(a);
    try testing.expect(!result.replayed);
    try testing.expectEqual(generation + 1, result.generation);
    const page = try store.readAt(admin, .{ .scope = scope, .generation = result.generation, .keys = &.{ ordinary_key, reserved }, .credit = 512 });
    defer page.deinit(a);
    try testing.expectEqual(address, page.entries[0].value.address.?);
    try testing.expectEqual(0, page.entries[1].value.generation);
    try testing.expectEqual(null, page.entries[1].value.address);
    try testing.expectEqual(address, (try store.fact(admin, ordinary_stream, 1)).?.payload);
    try testing.expectEqual(null, try store.fact(admin, reserved, 1));
}

test "transaction reserved import names deny direct writes and facts atomically" {
    const name = "\x00rural/import/1/a".* ++ [_]u8{6} ** 33 ++ "\x00\x00\x00\x00\x00\x00\x00\x01".*;
    try exerciseReservedName(&name);
}

test "transaction reserved upload names deny direct writes and facts atomically" {
    const name = "\x00rural/upload/1/h".* ++ [_]u8{6} ** 16;
    try exerciseReservedName(&name);
}
