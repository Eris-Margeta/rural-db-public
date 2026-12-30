//! Profile evidence for the rebuilt browser demo and the native local Sky owner.
const std = @import("std");
const db = @import("engine/database.zig");
const state = @import("engine/state.zig");
const Application = @import("service/application.zig").Application;
const profile = @import("service/profile.zig");
const catalog = @import("sky/catalog.zig");
const events = @import("sky/events.zig");
const format = @import("storage/grove_format.zig");
const t = std.testing;
const a = t.allocator;
const io = t.io;

const wasm = @embedFile("bembe_wasm");
const wasm_header = "\x00asm\x01\x00\x00\x00";
const wasm_max_bytes = 128 * 1024 * 1024;

fn wasmSection(id: u8) !?[]const u8 {
    var sections: std.Io.Reader = .fixed(wasm[wasm_header.len..]);
    while (sections.bufferedLen() != 0) {
        const section_id = try sections.takeByte();
        const len = try sections.takeLeb128(u32);
        const bytes = try sections.take(len);
        if (section_id == id) return bytes;
    }
    return null;
}

test "profile claim: Bembe builds as a version-one WebAssembly artifact under 4 MiB" {
    try t.expect(std.mem.startsWith(u8, wasm, wasm_header));
    try t.expect(wasm.len <= 4 * 1024 * 1024);
    try t.expect((try wasmSection(10)) != null); // Code section.
}

test "profile claim: Bembe has one linear memory with a maximum of 128 MiB" {
    var memory: std.Io.Reader = .fixed((try wasmSection(5)) orelse return error.MissingMemory);
    try t.expectEqual(@as(u32, 1), try memory.takeLeb128(u32));
    try t.expectEqual(@as(u32, 1), try memory.takeLeb128(u32)); // wasm32, unshared, explicit maximum.
    const initial_pages = try memory.takeLeb128(u32);
    const max_pages = try memory.takeLeb128(u32);
    try t.expect(initial_pages > 0 and initial_pages <= max_pages);
    try t.expectEqual(@as(u32, wasm_max_bytes / (64 * 1024)), max_pages);
    try t.expectEqual(@as(usize, 0), memory.bufferedLen());
}

test "profile claim: Bembe uses no host imports for native-style local durability" {
    if (try wasmSection(2)) |section| {
        var imports: std.Io.Reader = .fixed(section);
        try t.expectEqual(@as(u32, 0), try imports.takeLeb128(u32));
        try t.expectEqual(@as(usize, 0), imports.bufferedLen());
    }
}

const options: db.Options = .{
    .journal = .{ .max_payload = 256 * 1024, .max_log_bytes = 4 * 1024 * 1024 },
};
const Event = @import("client/producer.zig").Event;
const visit: Event = .{
    .event_id = "visit",
    .metric_id = "views",
    .metric_version = "1",
    .units = "7",
    .event_time_ms = "50",
    .kind = "raw",
};

const Fixture = struct {
    owner: db.Database,
    app: Application,
    arena: std.heap.ArenaAllocator,

    fn open(self: *Fixture, parent: std.Io.Dir) !void {
        self.owner = try db.Database.open(a, io, parent, "store", options);
        self.app = .{ .database = &self.owner, .session_id = @splat(1), .checkpoint_options = .{ .enabled = false } };
        self.arena = std.heap.ArenaAllocator.init(a);
    }

    fn init(self: *Fixture, parent: std.Io.Dir) !void {
        try self.open(parent);
        errdefer self.deinit();
        try profile.bootstrap(&self.owner);
        _ = try success(try self.send(.command, 1, "register_source", 2, .{ .source_id = "site", .island_id = "local" }));
        _ = try success(try self.send(.command, 2, "define_metric", 2, .{ .id = "views", .version = "1", .source_metric = "raw", .aggregation = "count" }));
    }

    fn deinit(self: *Fixture) void {
        self.app.deinitLeases();
        self.owner.close();
        self.arena.deinit();
    }

    fn send(self: *Fixture, route: @import("transport/loopback.zig").Route, id: u8, operation: []const u8, branch: u64, args: anytype) !std.json.Value {
        const scratch = self.arena.allocator();
        const status = try self.owner.status();
        const head = if (branch == 2) (try self.owner.branchInfo(branch, status.context)).head else null;
        const body = try std.json.Stringify.valueAlloc(scratch, .{
            .protocol = "rural.prototype/2",
            .store_id = std.fmt.bytesToHex(status.store_id, .lower),
            .session_id = std.fmt.bytesToHex(self.app.session_id, .lower),
            .receipt_epoch = try decimal(scratch, status.receipt_epoch),
            .request_id = std.fmt.bytesToHex([_]u8{id} ** 16, .lower),
            .branch_id = try decimal(scratch, branch),
            .expected_head = if (head) |value| try decimal(scratch, value) else null,
            .operation = operation,
            .arguments = args,
        }, .{ .emit_null_optional_fields = false });
        const response = try Application.dispatch(&self.app, .{
            .allocator = scratch,
            .io = io,
            .body = body,
            .route = route,
            .principal_id = "owner",
            .can_write = true,
            .deadline = std.Io.Clock.Timestamp.now(io, .awake).addDuration(.{ .clock = .awake, .raw = .fromSeconds(10) }),
        });
        return std.json.parseFromSliceLeaky(std.json.Value, scratch, response.body, .{});
    }

    fn ingest(self: *Fixture, id: u8, rows: []const Event) !std.json.Value {
        return self.send(.command, id, "ingest_events", 1, .{ .source_id = "site", .events = rows });
    }

    fn analytics(self: *Fixture) !std.json.Value {
        return success(try self.send(.query, 9, "analytics", 1, .{
            .metric_id = "views",
            .metric_version = "1",
            .island_id = "local",
            .required_sources = &.{"site"},
            .as_of_ms = "300",
            .start_ms = "0",
            .end_ms = "100",
        }));
    }
};

fn decimal(scratch: std.mem.Allocator, value: u64) ![]const u8 {
    return std.fmt.allocPrint(scratch, "{d}", .{value});
}

fn field(value: std.json.Value, key: []const u8) !std.json.Value {
    if (value != .object) return error.ExpectedObject;
    return value.object.get(key) orelse error.MissingField;
}

fn success(reply: std.json.Value) !std.json.Value {
    try t.expectEqual(std.json.Value{ .bool = true }, try field(reply, "ok"));
    return field(reply, "result");
}

fn number(value: std.json.Value, key: []const u8) !u64 {
    const encoded = try field(value, key);
    if (encoded != .string) return error.ExpectedDecimalString;
    return std.fmt.parseUnsigned(u64, encoded.string, 10);
}

fn receiptPosition(reply: std.json.Value) !u64 {
    return number(try field(reply, "receipt"), "durable_position");
}

const SyncProbe = struct {
    action: format.FaultAction,
    calls: usize = 0,

    fn visitHook(raw: *anyopaque, point: format.FaultPoint, _: u64) format.FaultAction {
        const self: *SyncProbe = @ptrCast(@alignCast(raw));
        if (point != .file_sync) return .proceed;
        self.calls += 1;
        return self.action;
    }

    fn hook(self: *SyncProbe) format.FaultHook {
        return .{ .context = self, .visit = visitHook };
    }
};

test "profile claim: native Sky returns no success receipt when journal sync fails" {
    var tmp = t.tmpDir(.{});
    defer tmp.cleanup();
    var f: Fixture = undefined;
    try f.init(tmp.dir);
    defer f.deinit();
    const previous = try f.owner.status();
    var probe: SyncProbe = .{ .action = .sync_failure };
    var hook = probe.hook();
    f.owner.backend.wal.journal.fault.attach(format, &hook);
    defer f.owner.backend.wal.journal.fault = .{};
    const reply = try f.ingest(3, &.{visit});
    try t.expectEqual(@as(usize, 1), probe.calls);
    try t.expectEqual(std.json.Value{ .bool = false }, try field(reply, "ok"));
    try t.expectEqualStrings("outcome_unknown", (try field(try field(reply, "error"), "code")).string);
    try t.expect(reply.object.get("receipt") == null);
    const current = try f.owner.status();
    try t.expect(current.recovery_required);
    try t.expectEqual(previous.sequence, current.sequence);
    try t.expectEqual(previous.receipts, current.receipts);
}

test "profile claim: native Sky syncs before success and reopens with the same receipt" {
    var tmp = t.tmpDir(.{});
    defer tmp.cleanup();
    const original = blk: {
        var f: Fixture = undefined;
        try f.init(tmp.dir);
        defer f.deinit();
        var probe: SyncProbe = .{ .action = .proceed };
        var hook = probe.hook();
        const before = try f.owner.status();
        f.owner.backend.wal.journal.fault.attach(format, &hook);
        defer f.owner.backend.wal.journal.fault = .{};
        const reply = try f.ingest(3, &.{visit});
        try t.expectEqual(@as(usize, 1), probe.calls);
        try t.expectEqual(@as(u64, 1), try number(try success(reply), "accepted"));
        const receipt = try field(reply, "receipt");
        const hash = try field(receipt, "engine_command_hash");
        try t.expectEqual(before.sequence + 1, try receiptPosition(reply));
        break :blk .{
            .position = try receiptPosition(reply),
            .head = try number(receipt, "committed_head"),
            .hash = hash.string[0..64].*,
        };
    };

    var recovered: Fixture = undefined;
    try recovered.open(tmp.dir);
    defer recovered.deinit();
    const replay = try recovered.ingest(3, &.{visit});
    try t.expectEqual(std.json.Value{ .bool = true }, try field(try success(replay), "replayed"));
    try t.expectEqual(original.position, try receiptPosition(replay));
    try t.expectEqual(original.head, try number(try field(replay, "receipt"), "committed_head"));
    try t.expectEqualStrings(&original.hash, (try field(try field(replay, "receipt"), "engine_command_hash")).string);
    try t.expectEqual(original.position, (try recovered.owner.status()).sequence);
    try t.expectEqual(@as(u64, 1), try number(try recovered.analytics(), "value"));
}

test "profile claim: native Sky counts a repeated source event ID once across distinct requests" {
    var tmp = t.tmpDir(.{});
    defer tmp.cleanup();
    var f: Fixture = undefined;
    try f.init(tmp.dir);
    defer f.deinit();
    const first = try success(try f.ingest(3, &.{ visit, visit }));
    try t.expectEqual(@as(u64, 1), try number(first, "accepted"));
    try t.expectEqual(@as(u64, 1), try number(first, "duplicates"));
    const again = try success(try f.ingest(4, &.{visit}));
    try t.expectEqual(@as(u64, 0), try number(again, "accepted"));
    try t.expectEqual(@as(u64, 1), try number(again, "duplicates"));
    try t.expectEqual(@as(u64, 1), try number(try f.analytics(), "value"));
}

test "profile claim: native Sky receipt, query visibility, and warehouse coverage can diverge" {
    var tmp = t.tmpDir(.{});
    defer tmp.cleanup();
    var f: Fixture = undefined;
    try f.init(tmp.dir);
    defer f.deinit();
    const first = try f.ingest(3, &.{visit});
    _ = try success(first);
    const first_position = try receiptPosition(first);

    const scratch = f.arena.allocator();
    var config: catalog.Catalog = .{};
    try config.sources.add(.{ .source_id = "site", .island_id = "local" });
    try config.metrics.add(.{ .id = "views", .version = 1, .source_metric = "raw", .aggregation = .count });
    const status = try f.owner.status();
    var snapshots = try f.owner.snapshotPair(1, 2, status.context);
    defer snapshots.deinit();
    const query: events.ViewQuery = .{
        .metric_id = "views",
        .metric_version = 1,
        .required_sources = &.{"site"},
        .bounds = .{ .start_ms = 0, .end_ms = 100 },
        .as_of_ms = 300,
    };
    try t.expectError(error.ProjectionUnavailable, events.projectedView(a, &snapshots.first, snapshots.second.head, &config, "views", query, null));
    const plan = try events.lowerProjection(scratch, &snapshots.first, &config, "views", null);
    try commit(&f.owner, 8, plan.expected_head, plan.mutations);

    var another = visit;
    another.event_id = "another-visit";
    const second = try f.ingest(4, &.{another});
    _ = try success(second);
    const second_position = try receiptPosition(second);
    // An unrelated write advances the observed snapshot without accepting another event.
    const main_head = try number(try field(second, "receipt"), "committed_head");
    try commit(&f.owner, 7, main_head, &.{.{ .create = .{ .key = "unrelated", .value = "value" } }});
    const query_reply = try f.analytics();
    const visible = try number(query_reply, "processed_position");
    try t.expectEqual(@as(u64, 2), try number(query_reply, "value"));

    const latest = try f.owner.status();
    var main = try f.owner.snapshot(1, latest.context);
    defer main.deinit();
    var projected = try events.projectedView(a, &main, snapshots.second.head, &config, "views", query, null);
    defer projected.deinit();
    try t.expectEqual(@as(?u64, first_position), projected.warehouse_position);
    try t.expectEqual(visible, projected.query_visible_position);
    try t.expectEqual(@as(i64, 2), projected.result.rows.items[0].value);
    try t.expect(first_position < second_position);
    try t.expect(second_position < visible);
}

fn commit(owner: *db.Database, id: u8, expected_head: u64, mutations: []const state.Mutation) !void {
    const status = try owner.status();
    const command: state.Command = .{ .batch = .{ .branch_id = 1, .expected_head = expected_head, .mutations = mutations } };
    _ = try owner.transact(status.store_id, .{
        .receipt_epoch = status.receipt_epoch,
        .context = status.context,
        .request_id = @splat(id),
        .request_hash = state.Engine.hashCommand(command),
        .command = command,
    });
}

test "number: rejects non-string decimal input" {
    const parsed = try std.json.parseFromSlice(std.json.Value, a, "{\"test\":123.45}", .{});
    defer parsed.deinit();
    try t.expectError(error.ExpectedDecimalString, number(parsed.value, "test"));
}
