//! Shared RTX1 dispatch for embedded and service hosts. Authorization comes
//! from the host's Access, independently of the untrusted wire bytes.
//! See transaction_wire.zig for the response layouts.
const std = @import("std");
const tx = @import("transaction_commit.zig");
const t = tx.types;
const Allocator = std.mem.Allocator;

const magic = "RTP1";
const header_bytes = 4 + 2 + 2;
const absent_bytes = header_bytes + 1 + @sizeOf(t.Id) + @sizeOf(u64) + @sizeOf(t.Digest);
const retire_bytes = header_bytes + 2 * @sizeOf(u64);
const watch_bytes = header_bytes + 1 + @sizeOf(u64);
const checkpoint_bytes = header_bytes + @sizeOf(u64) + 3 * @sizeOf(t.Hash) + @sizeOf(t.Digest);
const zero_hash: t.Hash = @splat(0);

/// The allocator must be the one used to open the store. The caller owns the
/// returned bytes and frees them with that allocator. Refusals are Zig errors.
pub fn dispatch(a: Allocator, store: *tx.Store, access: tx.Access, bytes: []const u8) ![]u8 {
    if (!std.meta.eql(a, store.a)) return error.AllocatorMismatch;
    var region = std.heap.ArenaAllocator.init(a);
    defer region.deinit();
    const request = try tx.wire.decode(region.allocator(), bytes);
    return switch (request) {
        .describe => |q| encodeDescription(a, try store.describe(access, q)),
        .commit => |q| (try store.commit(access, q)).bytes,
        .resolve => |q| if (try store.resolve(access, q)) |result| result.bytes else encodeAbsent(a, q),
        .retire => |q| retire(a, store, access, q),
        .watch => |q| watch(a, store, access, q),
        .read_at => |q| read(a, store, access, q),
        .checkpoint => |q| checkpoint(a, store, access, q),
    };
}

fn encodeDescription(a: Allocator, d: tx.Description) ![]u8 {
    const fixed_bytes = header_bytes + 4 * @sizeOf(t.Id) + 4 * @sizeOf(u64) +
        5 * @sizeOf(u16) + 3 * @sizeOf(u32) + 1;
    var size: usize = fixed_bytes;
    for (d.accepted) |feature| size += @sizeOf(u32) + feature.len;
    const window = t.windowFeature(d.public_window);
    if (d.public_window != 0) size += @sizeOf(u32) + window.len;
    const bytes = try a.alloc(u8, size);
    var w = Writer.start(bytes, .describe);
    w.bytes(&d.scope.store_id);
    w.bytes(&d.scope.tenant_id);
    w.bytes(&d.scope.domain_id);
    w.bytes(&d.life);
    w.int(u64, d.epoch);
    w.int(u64, d.generation);
    w.int(u64, d.max_replies);
    w.int(u64, d.live_replies);
    w.int(u16, d.format);
    w.int(u32, d.max_request);
    w.int(u32, t.max_credit);
    w.int(u16, d.max_keys);
    w.int(u16, d.max_facts);
    w.int(u16, d.max_pins);
    w.int(u16, d.max_allocations);
    w.int(u8, @intFromBool(d.durable));
    w.int(u32, @intCast(d.accepted.len + @as(usize, @intFromBool(d.public_window != 0))));
    for (d.accepted) |feature| {
        w.int(u32, @intCast(feature.len));
        w.bytes(feature);
    }
    if (d.public_window != 0) {
        w.int(u32, window.len);
        w.bytes(&window);
    }
    w.finish();
    return bytes;
}

fn encodeAbsent(a: Allocator, q: t.Resolve) ![]u8 {
    const bytes = try a.alloc(u8, absent_bytes);
    var w = Writer.start(bytes, .resolve);
    w.int(u8, 0);
    w.bytes(&q.client);
    w.int(u64, q.serial);
    w.bytes(&q.digest);
    w.finish();
    return bytes;
}

fn retire(a: Allocator, store: *tx.Store, access: tx.Access, q: t.Retire) ![]u8 {
    // Allocate before publication. Encoding the outcome afterward is infallible.
    const bytes = try a.alloc(u8, retire_bytes);
    errdefer a.free(bytes);
    const generation = try store.retire(access, q);
    var w = Writer.start(bytes, .retire);
    w.int(u64, generation);
    w.int(u64, q.through);
    w.finish();
    return bytes;
}

fn watch(a: Allocator, store: *tx.Store, access: tx.Access, q: t.Watch) ![]u8 {
    if (q.credit < watch_bytes) return error.CreditTooSmall;
    const bytes = try a.alloc(u8, watch_bytes);
    errdefer a.free(bytes);
    const event = try store.watch(access, q);
    var w = Writer.start(bytes, .watch);
    const Tag = enum(u8) { advanced = 1, refresh = 2, closed = 3 };
    const tag: Tag = switch (event) {
        .advanced => .advanced,
        .refresh => .refresh,
        .closed => .closed,
    };
    w.int(u8, @intFromEnum(tag));
    w.int(u64, switch (event) {
        .advanced, .refresh => |generation| generation,
        .closed => 0,
    });
    w.finish();
    return bytes;
}

fn read(a: Allocator, store: *tx.Store, access: tx.Access, q: t.ReadAt) ![]u8 {
    const page = try store.readAt(access, q);
    defer page.deinit(a);
    return page.encode(a);
}

fn checkpoint(a: Allocator, store: *tx.Store, access: tx.Access, q: t.Checkpoint) ![]u8 {
    const bytes = try a.alloc(u8, checkpoint_bytes);
    errdefer a.free(bytes);
    const saved = try store.checkpoint(access, q);
    var w = Writer.start(bytes, .checkpoint);
    w.int(u64, saved.generation);
    w.bytes(&saved.root);
    w.bytes(&(saved.streams orelse zero_hash));
    w.bytes(&(saved.clients orelse zero_hash));
    w.bytes(&saved.request_digest);
    w.finish();
    return bytes;
}

const Writer = struct {
    rest: []u8,

    fn start(out: []u8, op: t.Operation) Writer {
        var w: Writer = .{ .rest = out };
        w.bytes(magic);
        w.int(u16, t.version);
        w.int(u16, @intFromEnum(op));
        return w;
    }

    fn finish(w: Writer) void {
        std.debug.assert(w.rest.len == 0);
    }

    fn bytes(w: *Writer, value: []const u8) void {
        @memcpy(w.rest[0..value.len], value);
        w.rest = w.rest[value.len..];
    }

    fn int(w: *Writer, comptime T: type, value: T) void {
        std.mem.writeInt(T, w.rest[0..@sizeOf(T)], value, .little);
        w.rest = w.rest[@sizeOf(T)..];
    }
};

const testing = std.testing;
const outcome = @import("transaction_outcome.zig");
const test_scope: t.Scope = .{ .store_id = @splat(1), .tenant_id = @splat(2), .domain_id = @splat(3) };
const test_config: tx.Config = .{ .scope = test_scope, .epoch = 1, .authority = @splat(4), .max_replies = 16 };
const test_access: tx.Access = .{ .scope = test_scope, .epoch = 1, .client = @splat(5), .authority = @splat(4), .read = true, .write = true, .maintain = true };

fn send(store: *tx.Store, access: tx.Access, request: t.Request) ![]u8 {
    const source = try tx.wire.encode(testing.allocator, request);
    defer testing.allocator.free(source);
    return dispatch(store.a, store, access, source);
}

test "transaction dispatch all operations, exact responses and reopen" {
    const a = testing.allocator;
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    try tx.create(a, testing.io, tmp.dir, "dispatch", test_config, &.{});
    var resolve: t.Resolve = .{ .scope = test_scope, .client = test_access.client, .serial = 1, .digest = @splat(0) };
    {
        var store = try tx.open(a, testing.io, tmp.dir, "dispatch", test_config);
        defer store.close();
        const desc = try send(&store, test_access, .{ .describe = .{ .scope = test_scope, .required = &.{ "pins", "read-at" } } });
        defer a.free(desc);
        try testing.expectEqualSlices(u8, "RTP1\x01\x00\x00\x01", desc[0..8]);
        try testing.expectEqualSlices(u8, &test_scope.domain_id, desc[40..56]);
        const life = desc[56..72].*;
        try testing.expectEqual(0, std.mem.readInt(u64, desc[80..88], .little));
        try testing.expectEqual(t.max_credit, std.mem.readInt(u32, desc[110..114], .little));
        try testing.expectEqual(1, desc[122]);
        try testing.expectEqual(tx.features.len, std.mem.readInt(u32, desc[123..127], .little));
        try testing.expectEqualSlices(u8, "\x0d\x00\x00\x00atomic-commit", desc[127..144]);

        const absent = try send(&store, test_access, .{ .resolve = resolve });
        defer a.free(absent);
        try testing.expectEqualSlices(u8, "RTP1\x01\x00\x02\x01\x00" ++ test_access.client ++ "\x01\x00\x00\x00\x00\x00\x00\x00" ++ @as(t.Digest, @splat(0)), absent);
        const staged = try store.stage(test_access, "test reply and value");
        const q: t.Commit = .{
            .scope = test_scope,
            .client = test_access.client,
            .serial = 1,
            .epoch = 1,
            .expected = &.{.{ .key = "k", .generation = 0 }},
            .writes = &.{.{ .key = "k", .address = staged }},
            .reply = staged,
        };
        const raw_commit = try tx.wire.encode(a, .{ .commit = q });
        defer a.free(raw_commit);
        const malformed = try std.mem.concat(a, u8, &.{ raw_commit, "\x00" });
        defer a.free(malformed);
        try testing.expectError(error.Malformed, dispatch(a, &store, test_access, malformed));
        var wrong_client = test_access;
        wrong_client.client = @splat(0x10);
        try testing.expectError(error.AccessDenied, dispatch(a, &store, wrong_client, raw_commit));
        try testing.expectEqual(0, (try store.describe(test_access, .{ .scope = test_scope })).generation);
        const committed = try dispatch(a, &store, test_access, raw_commit);
        defer a.free(committed);
        resolve.digest = tx.wire.digest(raw_commit);
        try outcome.verify(committed, q, resolve.digest, 1);
        const resolved = try send(&store, test_access, .{ .resolve = resolve });
        defer a.free(resolved);
        try testing.expectEqualSlices(u8, committed, resolved);
        const repeated = try dispatch(a, &store, test_access, raw_commit);
        defer a.free(repeated);
        try testing.expectEqualSlices(u8, committed, repeated);

        const read_at = try send(&store, test_access, .{ .read_at = .{ .scope = test_scope, .generation = 1, .keys = &.{"k"}, .credit = 69 } });
        defer a.free(read_at);
        try testing.expectEqualSlices(u8, "RTR1\x01\x00\x05\x01", read_at[0..8]);
        try testing.expectEqual(69, read_at.len);
        try testing.expectEqualSlices(u8, &staged, read_at[34..68]);

        // The equal position would park a watcher if the credit check were late.
        try testing.expectError(error.CreditTooSmall, send(&store, test_access, .{ .watch = .{ .scope = test_scope, .life = life, .after = 1, .credit = 16 } }));
        const watched = try send(&store, test_access, .{ .watch = .{ .scope = test_scope, .life = life, .after = 0, .credit = 17 } });
        defer a.free(watched);
        try testing.expectEqualSlices(u8, "RTP1\x01\x00\x04\x01\x01\x01\x00\x00\x00\x00\x00\x00\x00", watched);

        const retired = try send(&store, test_access, .{ .retire = .{ .scope = test_scope, .client = test_access.client, .through = 1, .expected_floor = 0 } });
        defer a.free(retired);
        try testing.expectEqualSlices(u8, "RTP1\x01\x00\x03\x01\x02\x00\x00\x00\x00\x00\x00\x00\x01\x00\x00\x00\x00\x00\x00\x00", retired);
        try testing.expectError(error.Retired, send(&store, test_access, .{ .resolve = resolve }));
        const checkpoint_request: t.Request = .{ .checkpoint = .{ .scope = test_scope, .generation = 2, .floors = &.{.{ .client = test_access.client, .through = 1 }} } };
        const raw_checkpoint = try tx.wire.encode(a, checkpoint_request);
        defer a.free(raw_checkpoint);
        const checked = try dispatch(a, &store, test_access, raw_checkpoint);
        defer a.free(checked);
        try testing.expectEqual(150, checked.len);
        try testing.expectEqualSlices(u8, "RTP1\x01\x00\x06\x01\x03\x00\x00\x00\x00\x00\x00\x00", checked[0..16]);
        try testing.expectEqualSlices(u8, &store.directory.slot.descriptor, checked[16..50]);
        try testing.expectEqualSlices(u8, &zero_hash, checked[50..84]);
        try testing.expectEqualSlices(u8, "\x1e\x20", checked[84..86]);
        try testing.expectEqualSlices(u8, &tx.wire.digest(raw_checkpoint), checked[118..150]);
        try testing.expectError(error.StaleGeneration, dispatch(a, &store, test_access, raw_checkpoint));
    }

    var reopened = try tx.open(a, testing.io, tmp.dir, "dispatch", test_config);
    defer reopened.close();
    try testing.expectEqual(3, (try reopened.describe(test_access, .{ .scope = test_scope })).generation);
    try testing.expectError(error.Retired, send(&reopened, test_access, .{ .resolve = resolve }));
    const history = try send(&reopened, test_access, .{ .read_at = .{ .scope = test_scope, .generation = 0, .keys = &.{"k"}, .credit = 35 } });
    defer a.free(history);
    try testing.expectEqualSlices(u8, "RTR1\x01\x00\x05\x01\x00\x00\x00\x00\x00\x00\x00\x00\x01\x00\x00\x00\x01\x00\x00\x00k\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00", history);
    const desc = try reopened.describe(test_access, .{ .scope = test_scope });
    const refreshed = try send(&reopened, test_access, .{ .watch = .{ .scope = test_scope, .life = desc.life, .after = desc.generation + 1, .credit = 17 } });
    defer a.free(refreshed);
    try testing.expectEqualSlices(u8, "RTP1\x01\x00\x04\x01\x02\x03\x00\x00\x00\x00\x00\x00\x00", refreshed);
    reopened.stop();
    const closed = try send(&reopened, test_access, .{ .watch = .{ .scope = test_scope, .life = desc.life, .after = desc.generation, .credit = 17 } });
    defer a.free(closed);
    try testing.expectEqualSlices(u8, "RTP1\x01\x00\x04\x01\x03\x00\x00\x00\x00\x00\x00\x00\x00", closed);
}

test "transaction dispatch reserves durable control reply buffers and checks allocator ownership" {
    const a = testing.allocator;
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    try tx.create(a, testing.io, tmp.dir, "dispatch-allocation", test_config, &.{});
    var failing = testing.FailingAllocator.init(a, .{});
    var store = try tx.open(failing.allocator(), testing.io, tmp.dir, "dispatch-allocation", test_config);
    defer store.close();
    const checkpoint_request: t.Request = .{ .checkpoint = .{ .scope = test_scope, .generation = 0 } };
    const raw = try tx.wire.encode(a, checkpoint_request);
    defer a.free(raw);
    try testing.expectError(error.AllocatorMismatch, dispatch(a, &store, test_access, raw));
    failing.fail_index = failing.alloc_index;
    try testing.expectError(error.OutOfMemory, dispatch(store.a, &store, test_access, raw));
    try testing.expectEqual(0, (try store.describe(test_access, .{ .scope = test_scope })).generation);
    failing.fail_index = std.math.maxInt(usize);
    const reply = try dispatch(store.a, &store, test_access, raw);
    defer store.a.free(reply);
    try testing.expectEqual(1, (try store.describe(test_access, .{ .scope = test_scope })).generation);
}
