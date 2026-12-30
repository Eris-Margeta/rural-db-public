//! RLO1 pin lifecycle through the transaction store's commit and recovery paths.
const std = @import("std");
const tx = @import("transaction_commit.zig");
const t = tx.types;
const media = @import("large_object.zig");
const arena = @import("arena.zig");
const testing = std.testing;

const scope: t.Scope = .{ .store_id = @splat(1), .tenant_id = @splat(2), .domain_id = @splat(3) };
const config: tx.Config = .{ .scope = scope, .epoch = 1, .authority = @splat(4), .max_replies = 16 };
const owner_a: t.Id = @splat(0xa1);
const owner_b: t.Id = @splat(0xb1);

fn ownerAccess(client: t.Id) tx.Access {
    return .{ .scope = scope, .epoch = config.epoch, .client = client, .authority = config.authority, .read = true, .write = true, .maintain = true };
}

fn commitRequest(owner: t.Id, serial: u64, reply: t.Hash, pins: []const t.Pin) t.Commit {
    return .{ .scope = scope, .client = owner, .serial = serial, .epoch = config.epoch, .pins = pins, .reply = reply };
}

fn expectPin(expected: t.Pin, actual: ?t.Pin) !void {
    try testing.expectEqual(expected, actual orelse return error.TestExpectedPin);
}

test "transaction media multipart acquisition, owner isolation, release and recovery" {
    const a = testing.allocator;
    const io = testing.io;
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const leaf = "transaction-media";
    try tx.create(a, io, tmp.dir, leaf, config, &.{});

    const access_a = ownerAccess(owner_a);
    const access_b = ownerAccess(owner_b);
    const first = [_]u8{0x41} ** media.min_part_size;
    const second = "the right-hand part";
    const second_hash = arena.blake3Multihash(second);
    const newest_part = "a different right-hand part";
    const newest_hash = arena.blake3Multihash(newest_part);
    var root_a: t.Pin = undefined;
    var root_b: t.Pin = undefined;
    var released: t.Pin = undefined;
    var newest: t.Pin = undefined;

    {
        var store = try tx.open(a, io, tmp.dir, leaf, config);
        defer store.close();
        const initial = try store.describe(access_a, .{ .scope = scope });
        try testing.expectEqual(0, initial.generation);
        const reply = try store.stage(access_a, "immutable commit reply");
        const first_hash = try store.stage(access_a, &first);
        var manifest: [media.max_page_bytes]u8 = undefined;
        const bytes = try media.encode(&manifest, .{
            .level = 0,
            .part_size = media.min_part_size,
            .length = first.len + second.len,
        }, &.{ first_hash, second_hash }, .root);
        const root = try store.stage(access_a, bytes);
        const first_blob: t.Pin = .{ .id = @splat(0x31), .kind = .blob, .root = first_hash, .owner = owner_a, .op = .acquire };
        root_a = .{ .id = @splat(0x32), .kind = .rlo1, .root = root, .owner = owner_a, .op = .acquire };
        root_b = .{ .id = @splat(0x33), .kind = .rlo1, .root = root, .owner = owner_b, .op = .acquire };
        released = root_a;
        released.op = .release;

        const first_request = commitRequest(owner_a, 1, reply, &.{ first_blob, root_a });
        try testing.expectError(error.NotFound, store.commit(access_a, first_request));
        try testing.expectEqual(0, (try store.describe(access_a, .{ .scope = scope })).generation);
        try testing.expectEqual(null, try store.pin(access_a, first_blob.id));
        try testing.expectEqual(null, try store.pin(access_a, root_a.id));

        try testing.expectEqual(second_hash, try store.stage(access_a, second));
        const first_commit = try store.commit(access_a, first_request);
        defer first_commit.deinit(a);
        try testing.expect(!first_commit.replayed);
        try testing.expectEqual(1, first_commit.generation);
        try expectPin(first_blob, try store.pin(access_a, first_blob.id));
        try expectPin(root_a, try store.pin(access_a, root_a.id));

        const second_commit = try store.commit(access_b, commitRequest(owner_b, 1, reply, &.{root_b}));
        defer second_commit.deinit(a);
        try testing.expect(!second_commit.replayed);
        try testing.expectEqual(2, second_commit.generation);
        try expectPin(root_a, try store.pin(access_a, root_a.id));
        try expectPin(root_b, try store.pin(access_b, root_b.id));

        try testing.expectError(error.AccessDenied, store.commit(access_b, commitRequest(owner_b, 2, reply, &.{released})));
        var other_owner = released;
        other_owner.owner = owner_b;
        try testing.expectError(error.PinConflict, store.commit(access_b, commitRequest(owner_b, 2, reply, &.{other_owner})));
        var wrong_type = released;
        wrong_type.kind = .blob;
        try testing.expectError(error.PinConflict, store.commit(access_a, commitRequest(owner_a, 2, reply, &.{wrong_type})));
        try testing.expectEqual(2, (try store.describe(access_a, .{ .scope = scope })).generation);
        try expectPin(root_a, try store.pin(access_a, root_a.id));
        try expectPin(root_b, try store.pin(access_b, root_b.id));

        const release_request = commitRequest(owner_a, 2, reply, &.{released});
        const applied = try store.commit(access_a, release_request);
        defer applied.deinit(a);
        try testing.expect(!applied.replayed);
        try testing.expectEqual(3, applied.generation);
        const replay = try store.commit(access_a, release_request);
        defer replay.deinit(a);
        try testing.expect(replay.replayed);
        try testing.expectEqual(3, replay.generation);
        try testing.expectEqualSlices(u8, applied.bytes, replay.bytes);
        try testing.expectError(error.PinConflict, store.commit(access_a, commitRequest(owner_a, 3, reply, &.{released})));
        try testing.expectError(error.PinConflict, store.commit(access_a, commitRequest(owner_a, 3, reply, &.{root_a})));
        try testing.expectEqual(3, (try store.describe(access_a, .{ .scope = scope })).generation);
        try expectPin(released, try store.pin(access_a, root_a.id));
        try expectPin(root_b, try store.pin(access_b, root_b.id));

        // Only the newest slot needs this independently staged closure.
        try testing.expectEqual(newest_hash, try store.stage(access_b, newest_part));
        const newest_manifest = try media.encode(&manifest, .{
            .level = 0,
            .part_size = media.min_part_size,
            .length = first.len + newest_part.len,
        }, &.{ first_hash, newest_hash }, .root);
        newest = .{ .id = @splat(0x34), .kind = .rlo1, .root = try store.stage(access_b, newest_manifest), .owner = owner_b, .op = .acquire };
        const newest_commit = try store.commit(access_b, commitRequest(owner_b, 2, reply, &.{newest}));
        defer newest_commit.deinit(a);
        try testing.expectEqual(4, newest_commit.generation);
    }

    {
        var store = try tx.open(a, io, tmp.dir, leaf, config);
        defer store.close();
        const recovered = try store.describe(access_a, .{ .scope = scope });
        try testing.expectEqual(4, recovered.generation);
        try expectPin(released, try store.pin(access_a, root_a.id));
        try expectPin(root_b, try store.pin(access_b, root_b.id));
        try expectPin(newest, try store.pin(access_b, newest.id));

        // Remove the interior of a live RLO1 closure, leaving its root and
        // the earlier slot intact. Neither open may return a usable store.
        const hex = arena.hexName(newest_hash);
        const path = hex[4..6].* ++ "/" ++ hex;
        try store.directory.data.dir.deleteFile(io, path);
    }
    try testing.expectError(error.Corrupt, tx.open(a, io, tmp.dir, leaf, config));
    try testing.expectError(error.Corrupt, tx.open(a, io, tmp.dir, leaf, config));
}
