//! Bounded lowering of validated Sky events into the journal-backed engine.
//! It is a service primitive: transport queues and analytics projections stay
//! outside this module, while accepted event identities become durable keys.
const std = @import("std");
const Database = @import("../engine/database.zig").Database;
const state = @import("../engine/state.zig");
const intake = @import("intake.zig");
const sources = @import("sources.zig");

pub const max_events = 1000;
pub const Result = struct { receipt: state.Receipt, replayed: bool, accepted: usize };

pub fn commit(allocator: std.mem.Allocator, database: *Database, registry: *const sources.Registry, request_id: state.RequestId, expected_head: u64, events: []const intake.Event) !Result {
    if (events.len == 0 or events.len > max_events) return error.BatchLimit;
    var arena = std.heap.ArenaAllocator.init(allocator);
    defer arena.deinit();
    const scratch = arena.allocator();
    const mutations = try scratch.alloc(state.Mutation, events.len);
    const status = try database.status();
    const context = status.context;
    const prior = try database.receipt(status.store_id, status.receipt_epoch, request_id, context);
    var snapshot = try database.snapshot(1, context);
    defer snapshot.deinit();
    for (events, 0..) |event, index| {
        if (registry.islandFor(event.source_id) == null or !sources.validId(event.event_id) or !sources.validId(event.metric)) return error.InvalidEvent;
        const key = try std.fmt.allocPrint(scratch, "__rural/event/{s}/{s}", .{ event.source_id, event.event_id });
        if (prior == null and snapshot.get(key) != null) return error.DuplicateEvent;
        // Length-prefix-free opaque value is deliberately not parsed by the
        // engine. Analytics decoders own their versioned representation.
        const value = try std.fmt.allocPrint(scratch, "v1\n{s}\n{s}\n{d}\n{d}\n{d}", .{ event.source_id, event.metric, event.units, event.event_time_ms, @intFromEnum(event.kind) });
        mutations[index] = .{ .create = .{ .key = key, .value = value } };
    }
    const command: state.Command = .{ .batch = .{ .branch_id = 1, .expected_head = expected_head, .mutations = mutations } };
    const committed = try database.transact(status.store_id, .{ .receipt_epoch = status.receipt_epoch, .context = context, .request_id = request_id, .request_hash = state.Engine.hashCommand(command), .command = command });
    return .{ .receipt = committed.receipt, .replayed = committed.replayed, .accepted = events.len };
}

test "durable Sky batch survives journal reopen and replays its request identity" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var registry: sources.Registry = .{};
    try registry.add(.{ .source_id = "site", .island_id = "rural" });
    const events = [_]intake.Event{
        .{ .source_id = "site", .event_id = "visit-1", .metric = "visits", .units = 1, .event_time_ms = 1 },
        .{ .source_id = "site", .event_id = "visit-2", .metric = "visits", .units = 1, .event_time_ms = 2 },
    };
    const options: @import("../engine/database.zig").Options = .{ .journal = .{ .max_payload = 64 * 1024, .max_log_bytes = 1024 * 1024 } };
    var database = try Database.open(std.testing.allocator, std.testing.io, tmp.dir, "events", options);
    const first = try commit(std.testing.allocator, &database, &registry, .{9} ** 16, 0, &events);
    const replay = try commit(std.testing.allocator, &database, &registry, .{9} ** 16, 0, &events);
    try std.testing.expect(!first.replayed);
    try std.testing.expect(replay.replayed);
    database.close();
    var reopened = try Database.open(std.testing.allocator, std.testing.io, tmp.dir, "events", options);
    defer reopened.close();
    var snapshot = try reopened.snapshot(1, (try reopened.status()).context);
    defer snapshot.deinit();
    try std.testing.expectEqual(@as(usize, 2), snapshot.count());
}

test "durable Sky batch rejects an unbound source before journal admission" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var registry: sources.Registry = .{};
    try registry.add(.{ .source_id = "known", .island_id = "rural" });
    const options: @import("../engine/database.zig").Options = .{ .journal = .{ .max_payload = 64 * 1024, .max_log_bytes = 1024 * 1024 } };
    var database = try Database.open(std.testing.allocator, std.testing.io, tmp.dir, "reject", options);
    defer database.close();
    const events = [_]intake.Event{.{ .source_id = "unknown", .event_id = "visit-1", .metric = "visits", .units = 1, .event_time_ms = 1 }};
    try std.testing.expectError(error.InvalidEvent, commit(std.testing.allocator, &database, &registry, .{8} ** 16, 0, &events));
    try std.testing.expectEqual(@as(u64, 0), (try database.status()).sequence);
}

test "durable Sky batch rejects an existing event under a different request identity" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var registry: sources.Registry = .{};
    try registry.add(.{ .source_id = "site", .island_id = "rural" });
    const options: @import("../engine/database.zig").Options = .{ .journal = .{ .max_payload = 64 * 1024, .max_log_bytes = 1024 * 1024 } };
    var database = try Database.open(std.testing.allocator, std.testing.io, tmp.dir, "duplicate", options);
    defer database.close();
    const events = [_]intake.Event{.{ .source_id = "site", .event_id = "visit-1", .metric = "visits", .units = 1, .event_time_ms = 1 }};
    _ = try commit(std.testing.allocator, &database, &registry, .{1} ** 16, 0, &events);
    try std.testing.expectError(error.DuplicateEvent, commit(std.testing.allocator, &database, &registry, .{2} ** 16, 1, &events));
    try std.testing.expectEqual(@as(u64, 1), (try database.status()).sequence);
}

test "durable Sky batch rejects a delimiter-bearing metric before journal admission" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var registry: sources.Registry = .{};
    try registry.add(.{ .source_id = "site", .island_id = "rural" });
    const options: @import("../engine/database.zig").Options = .{ .journal = .{ .max_payload = 64 * 1024, .max_log_bytes = 1024 * 1024 } };
    var database = try Database.open(std.testing.allocator, std.testing.io, tmp.dir, "metric", options);
    defer database.close();
    const events = [_]intake.Event{.{ .source_id = "site", .event_id = "visit-1", .metric = "visits\nforged", .units = 1, .event_time_ms = 1 }};
    try std.testing.expectError(error.InvalidEvent, commit(std.testing.allocator, &database, &registry, .{3} ** 16, 0, &events));
    try std.testing.expectEqual(@as(u64, 0), (try database.status()).sequence);
}
