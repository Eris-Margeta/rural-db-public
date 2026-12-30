const std = @import("std");
const tx = @import("transaction_commit.zig");
const t = tx.types;
const media = @import("large_object.zig");
const up = @import("large_upload.zig");
const arena = @import("arena.zig");
const State = @import("transaction_state.zig").State;

const testing = std.testing;
const a = testing.allocator;
const io = testing.io;
const scope: t.Scope = .{ .store_id = @splat(1), .tenant_id = @splat(2), .domain_id = @splat(3) };
const config: tx.Config = .{ .scope = scope, .epoch = 7, .authority = @splat(4), .max_replies = 16 };
const uploader: tx.Access = .{ .scope = scope, .epoch = config.epoch, .client = @splat(5), .authority = config.authority, .read = true, .write = true, .maintain = true };
const effect_owner: tx.Access = .{ .scope = scope, .epoch = config.epoch, .client = @splat(6), .authority = config.authority, .read = true, .write = true, .maintain = true };
const seed: tx.Seed = .{ .resource = .{ .account_id = @splat(7), .unit_id = @splat(8) }, .id = @splat(9), .maximum = 100 };
const upload_id: t.Id = @splat(10);
const result_pin: t.Id = @splat(11);
const source: up.Source = .{ .identity = @splat(12), .revision = 1 };
const input = "still uploading";
const effect_limit = 20;
const leaf = "cancel";

fn bind(store: *tx.Store) up.Upload {
    var hash: t.Digest = undefined;
    std.crypto.hash.Blake3.hash(input, &hash, .{});
    return .{
        .store = store,
        .access = uploader,
        .spec = .{ .id = upload_id, .result_pin = result_pin, .source = source, .length = input.len, .part_size = media.min_part_size, .raw_blake3 = hash, .class = .file, .resource = seed.resource, .parent = seed.id },
    };
}

fn check(store: *tx.Store, generation: u64, free: u64, status: t.grants.Status, pin: t.PinOp) !void {
    const description = try store.describe(uploader, .{ .scope = scope });
    try testing.expectEqual(generation, description.generation);
    const parent = (try store.balance(uploader, seed.resource, seed.id)).?;
    try testing.expectEqual(free, parent.free);
    try testing.expectEqual(seed.maximum - free, parent.direct);
    try testing.expectEqual(0, parent.spent);
    try testing.expectEqual(status, (try store.balance(uploader, seed.resource, upload_id)).?.status);
    try testing.expectEqual(pin, (try store.pin(uploader, upload_id)).?.op);
    try testing.expect((try store.pin(uploader, result_pin)) == null);
    try testing.expect(try store.accountFenced(uploader, seed.resource.account_id));
    const effect = (try store.intentStatus(effect_owner, @splat(13))).?;
    try testing.expectEqual(tx.intent.Phase.excess, effect.phase);
}

fn checkMalformedCancel(store: *tx.Store) !void {
    // Exercise the state validator with a well-framed request that the typed
    // registrar would never issue. The public raw API also rejects the namespace.
    const snapshot: State = .{
        .a = a,
        .data = &store.directory.data,
        .rows = store.rows,
        .head = store.head,
        .hash = store.directory.slot.descriptor,
        .max_replies = config.max_replies,
        .intent_debt = store.intent_debt,
    };
    const previous = (try store.pin(uploader, upload_id)).?;
    var release = previous;
    release.op = .release;
    const name = "\x00rural/upload/1/h".* ++ upload_id;
    var operation: t.grants.Allocation = .{
        .scope = scope,
        .resource = seed.resource,
        .reservation_id = upload_id,
        .parent_reservation_id = seed.id,
        .previous_generation = 1,
        .operation = .return_unused,
        .quantity = input.len - 1,
    };
    const expected = [_]t.Expected{.{ .key = &name, .generation = 1, .address = previous.root }};
    const writes = [_]t.Write{.{ .key = &name, .address = null }};
    const facts = [_]t.Fact{.{ .stream = &name, .sequence = 2, .kind = 3, .schema = 1, .payload = previous.root }};
    var q: t.Commit = .{
        .scope = scope,
        .epoch = config.epoch,
        .client = uploader.client,
        .serial = 3,
        .reply = previous.root,
        .expected = &expected,
        .writes = &writes,
        .facts = &facts,
        .pins = (&release)[0..1],
        .allocations = (&operation)[0..1],
    };
    {
        const raw = try tx.wire.encode(a, .{ .commit = q });
        defer a.free(raw);
        try testing.expectError(error.AccessDenied, tx.intent.validate(snapshot, q, raw));
        try testing.expectError(error.AccessDenied, store.commit(uploader, q));
    }
    operation.quantity = input.len;
    {
        const raw = try tx.wire.encode(a, .{ .commit = q });
        defer a.free(raw);
        try testing.expectEqual(store.intent_debt, try tx.intent.validate(snapshot, q, raw));
        try testing.expectError(error.AccessDenied, store.commit(uploader, q));
    }
    q.pins = &.{};
    const raw = try tx.wire.encode(a, .{ .commit = q });
    defer a.free(raw);
    try testing.expectError(error.AccessDenied, tx.intent.validate(snapshot, q, raw));
}

test "transaction cancel releases only its durable upload hold under an account fence" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    try tx.create(a, io, tmp.dir, leaf, config, &.{seed});
    var reply: ?[]const u8 = null;
    defer if (reply) |bytes| a.free(bytes);
    {
        var store = try tx.open(a, io, tmp.dir, leaf, config);
        defer store.close();
        const upload = bind(&store);
        (try upload.begin(source, 1, 1)).deinit(a);
        const part = try upload.writePart(source, 2, 0, arena.blake3Multihash(input), input);
        part.receipt.?.deinit(a);
        const plan = try store.stage(effect_owner, "effect plan");
        const held: tx.intent.Record = .{ .scope = scope, .epoch = config.epoch, .client = effect_owner.client, .resource = seed.resource, .parent = seed.id, .id = @splat(13), .maximum = effect_limit, .plan = plan, .phase = .reserved };
        (try store.transition(effect_owner, 1, 2, null, held)).deinit(a);
        var issued = held;
        issued.phase = .issued;
        (try store.transition(effect_owner, 2, 0, held, issued)).deinit(a);
        var excess = issued;
        excess.phase = .excess;
        excess.actual = effect_limit + 1;
        excess.evidence = try store.stage(effect_owner, "confirmed overrun");
        (try store.transition(effect_owner, 3, 0, issued, excess)).deinit(a);
        try check(&store, 5, seed.maximum - effect_limit - input.len, .open, .acquire);
    }
    {
        var store = try tx.open(a, io, tmp.dir, leaf, config);
        defer store.close();
        const upload = bind(&store);
        var fresh = upload;
        fresh.spec.id = @splat(14);
        fresh.spec.result_pin = @splat(15);
        const parent = (try store.balance(uploader, seed.resource, seed.id)).?;
        try testing.expectError(error.AccountFenced, fresh.begin(source, 3, parent.generation));
        try testing.expectError(error.AccountFenced, upload.finish(source, 3));
        const op: t.grants.Allocation = .{ .scope = scope, .resource = seed.resource, .reservation_id = @splat(16), .parent_reservation_id = seed.id, .previous_generation = parent.generation, .operation = .reserve, .quantity = 1 };
        const proposal: t.Commit = .{ .scope = scope, .epoch = config.epoch, .client = uploader.client, .serial = 3, .reply = try store.stage(uploader, "raw reply"), .allocations = &.{op} };
        try testing.expectError(error.AccountFenced, store.commit(uploader, proposal));
        try checkMalformedCancel(&store);
        try check(&store, 5, seed.maximum - effect_limit - input.len, .open, .acquire);
        const canceled = try upload.cancel(source, 3);
        defer canceled.deinit(a);
        try testing.expect(!canceled.replayed);
        try testing.expectEqual(6, canceled.generation);
        reply = try a.dupe(u8, canceled.bytes);
        try check(&store, 6, seed.maximum - effect_limit, .returned, .release);
    }
    {
        var store = try tx.open(a, io, tmp.dir, leaf, config);
        defer store.close();
        try check(&store, 6, seed.maximum - effect_limit, .returned, .release);
        const upload = bind(&store);
        const replay = try upload.cancel(source, 3);
        defer replay.deinit(a);
        try testing.expect(replay.replayed);
        try testing.expectEqual(6, replay.generation);
        try testing.expectEqualSlices(u8, reply.?, replay.bytes);
        try check(&store, 6, seed.maximum - effect_limit, .returned, .release);
    }
}
