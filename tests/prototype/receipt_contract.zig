const std = @import("std");
const rural = @import("rural");

const options: rural.database.Options = .{
    .journal = .{ .max_payload = 64 * 1024, .max_log_bytes = 1024 * 1024 },
    .state = .{ .max_receipts = rural.store_limits.min_max_receipts },
};

test "receipt-contract persists optional logical identity with engine command identity" {
    const state = rural.state_engine;
    var engine = try state.Engine.init(std.testing.allocator, options.state);
    defer engine.deinit();
    const mutations = [_]state.Mutation{.{ .create = .{ .key = "project", .value = "river" } }};
    const command: state.Command = .{ .batch = .{ .branch_id = 1, .expected_head = 0, .mutations = &mutations } };
    var request: state.Request = .{
        .receipt_epoch = engine.receipt_epochs.active,
        .context = engine.currentContext(),
        .request_id = .{7} ** 16,
        .request_hash = state.Engine.hashCommand(command),
        .logical_request_hash = .{9} ** 32,
        .command = command,
    };
    var prepared = try engine.prepare(request);
    defer prepared.deinit();
    const first = try engine.commit(&prepared);
    try std.testing.expectEqual(@as(?state.Hash, .{9} ** 32), first.logical_request_hash);
    try std.testing.expectEqual(first, (try engine.receipt(request.receipt_epoch, request.request_id)).?);
    request.context = engine.currentContext();
    var retry = try engine.prepare(request);
    defer retry.deinit();
    try std.testing.expect(retry.isReplay());

    var versions = try engine.prepare(.{
        .receipt_epoch = engine.receipt_epochs.active,
        .context = engine.currentContext(),
        .request_id = .{6} ** 16,
        .request_hash = state.Engine.hashCommand(.{ .advance_versions = .{ .authorization_epoch = 2, .catalog_version = 2 } }),
        .command = .{ .advance_versions = .{ .authorization_epoch = 2, .catalog_version = 2 } },
    });
    defer versions.deinit();
    _ = try engine.commit(&versions);
    request.context = engine.currentContext();
    var historical_retry = try engine.prepare(request);
    defer historical_retry.deinit();
    try std.testing.expect(historical_retry.isReplay());
    request.logical_request_hash = .{8} ** 32;
    try std.testing.expectError(error.IdempotencyConflict, engine.prepare(request));
}

test "receipt-contract zero logical hash remains present through lookup and retry" {
    const state = rural.state_engine;
    var engine = try state.Engine.init(std.testing.allocator, options.state);
    defer engine.deinit();
    const command: state.Command = .{ .batch = .{ .branch_id = 1, .expected_head = 0, .mutations = &.{.{ .put = .{ .key = "key", .value = "value" } }} } };
    var request: state.Request = .{ .receipt_epoch = engine.receipt_epochs.active, .context = engine.currentContext(), .request_id = .{4} ** 16, .request_hash = state.Engine.hashCommand(command), .logical_request_hash = .{0} ** 32, .command = command };
    var prepared = try engine.prepare(request);
    defer prepared.deinit();
    const receipt = try engine.commit(&prepared);
    try std.testing.expectEqual(@as(?state.Hash, .{0} ** 32), receipt.logical_request_hash);
    try std.testing.expectEqual(@as(?state.Hash, .{0} ** 32), (try engine.receipt(request.receipt_epoch, request.request_id)).?.logical_request_hash);
    request.context = engine.currentContext();
    var repeated = try engine.prepare(request);
    defer repeated.deinit();
    try std.testing.expect(repeated.isReplay());
    request.logical_request_hash = null;
    try std.testing.expectError(error.IdempotencyConflict, engine.prepare(request));
}

test "receipt-contract absent and zero hashes survive actual database reopen distinctly" {
    const state = rural.state_engine;
    const Database = rural.database.Database;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const command: state.Command = .{ .batch = .{ .branch_id = 1, .expected_head = 0, .mutations = &.{.{ .put = .{ .key = "key", .value = "value" } }} } };
    for ([_]?state.Hash{ null, .{0} ** 32 }, 0..) |hash, index| {
        const name = if (index == 0) "absent" else "zero";
        var request: state.Request = undefined;
        const store_id = blk: {
            var db = try Database.open(std.testing.allocator, std.testing.io, tmp.dir, name, options);
            defer db.close();
            const status = try db.status();
            request = .{
                .receipt_epoch = status.receipt_epoch,
                .context = status.context,
                .request_id = .{5} ** 16,
                .request_hash = state.Engine.hashCommand(command),
                .logical_request_hash = hash,
                .command = command,
            };
            const first = try db.transact(status.store_id, request);
            try std.testing.expectEqual(hash, first.receipt.logical_request_hash);
            break :blk status.store_id;
        };
        var reopened = try Database.open(std.testing.allocator, std.testing.io, tmp.dir, name, options);
        defer reopened.close();
        request.context = (try reopened.status()).context;
        const found = (try reopened.receipt(store_id, request.receipt_epoch, request.request_id, request.context)).?;
        try std.testing.expectEqual(hash, found.logical_request_hash);
        const repeated = try reopened.transact(store_id, request);
        try std.testing.expect(repeated.replayed);
        try std.testing.expectEqual(hash, repeated.receipt.logical_request_hash);
        request.logical_request_hash = if (hash == null) .{0} ** 32 else null;
        try std.testing.expectError(error.IdempotencyConflict, reopened.transact(store_id, request));
    }
}

const codec_limits: rural.intent_codec.Limits = .{ .max_encoded_bytes = 65536, .max_mutations = 20, .max_key_bytes = 1024, .max_value_bytes = 65536 };
const codec_command: rural.state_engine.Command = .{ .batch = .{ .branch_id = 1, .expected_head = 0, .mutations = &.{.{ .put = .{ .key = "key", .value = "value" } }} } };
fn codecRequest() rural.state_engine.Request {
    return .{ .receipt_epoch = 1, .context = .{ .authorization_epoch = 1, .catalog_version = 1 }, .request_id = .{8} ** 16, .request_hash = rural.state_engine.Engine.hashCommand(codec_command), .logical_request_hash = .{0} ** 32, .command = codec_command };
}
test "receipt-contract TX3 presence and malformed headers" {
    const bytes = try rural.intent_codec.encode(std.testing.allocator, codecRequest(), codec_limits);
    defer std.testing.allocator.free(bytes);
    try std.testing.expectEqualStrings("RURALTX4", bytes[0..8]);
    try std.testing.expectEqual(@as(u8, 1), bytes[105]);
    var decoded = try rural.intent_codec.decode(std.testing.allocator, bytes, codec_limits);
    defer decoded.deinit();
    try std.testing.expectEqual(@as(?rural.state_engine.Hash, .{0} ** 32), decoded.request.logical_request_hash);
    bytes[105] = 2;
    try expectOldIntentRefusal(bytes);
    bytes[105] = 1;
    bytes[114] = 1;
    try std.testing.expectError(error.NonZeroReserved, rural.intent_codec.decode(std.testing.allocator, bytes, codec_limits));
    bytes[114] = 0;
    bytes[105] = 0;
    bytes[72] = 1;
    try expectOldIntentRefusal(bytes);
    // TX3 had the presence byte but reserved the bytes now used for the epoch.
    @memcpy(bytes[0..8], "RURALTX3");
    bytes[72] = 0;
    bytes[105] = 1;
    @memset(bytes[106..120], 0);
    try expectOldIntentRefusal(bytes);
    @memcpy(bytes[0..8], "RURALTX2");
    bytes[72] = 1;
    try expectOldIntentRefusal(bytes);
}

test "receipt-contract refuses TX2 journal without rewriting journal or current limits" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var empty = try rural.database.Database.open(std.testing.allocator, std.testing.io, tmp.dir, "old", options);
    empty.close();
    var request = codecRequest();
    request.logical_request_hash = null;
    const fixture = try rural.intent_codec.encode(std.testing.allocator, request, codec_limits);
    defer std.testing.allocator.free(fixture);
    setTx2Header(fixture);
    {
        var journal = try rural.journal.Journal.open(std.testing.allocator, std.testing.io, tmp.dir, "old", options.journal);
        defer journal.close();
        _ = try journal.append(.transaction, fixture);
    }
    const before = try tmp.dir.readFileAlloc(std.testing.io, "old/journal.log", std.testing.allocator, .limited(1024 * 1024));
    defer std.testing.allocator.free(before);
    const limits = try tmp.dir.readFileAlloc(std.testing.io, "old/table.limits", std.testing.allocator, .limited(64));
    defer std.testing.allocator.free(limits);
    if (rural.database.Database.open(std.testing.allocator, std.testing.io, tmp.dir, "old", options)) |value| {
        var accepted = value;
        accepted.close();
        return error.ExpectedInvalidHeader;
    } else |err| try std.testing.expectEqual(error.InvalidHeader, err);
    const after = try tmp.dir.readFileAlloc(std.testing.io, "old/journal.log", std.testing.allocator, .limited(1024 * 1024));
    defer std.testing.allocator.free(after);
    const after_limits = try tmp.dir.readFileAlloc(std.testing.io, "old/table.limits", std.testing.allocator, .limited(64));
    defer std.testing.allocator.free(after_limits);
    try std.testing.expectEqualSlices(u8, before, after);
    try std.testing.expectEqualSlices(u8, limits, after_limits);
}

test "receipt-contract refuses TX2 even when old logical hash is nonzero" {
    const bytes = try rural.intent_codec.encode(std.testing.allocator, codecRequest(), codec_limits);
    defer std.testing.allocator.free(bytes);
    setTx2Header(bytes);
    try expectOldIntentRefusal(bytes);
    bytes[72] = 7;
    try expectOldIntentRefusal(bytes);
}

fn setTx2Header(bytes: []u8) void {
    @memcpy(bytes[0..8], "RURALTX2");
    // TX2 reserved the whole header tail, including TX3 presence and TX4 epoch.
    @memset(bytes[105..120], 0);
}

fn expectOldIntentRefusal(bytes: []const u8) !void {
    var decoded = rural.intent_codec.decode(std.testing.allocator, bytes, codec_limits) catch |err| {
        try std.testing.expectEqual(error.InvalidHeader, err);
        return;
    };
    decoded.deinit();
    return error.ExpectedInvalidHeader;
}
