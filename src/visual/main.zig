//! Native P11 application loop plus the renderer-independent packet seam.
const merge_ui = @import("merge.zig");
const branch_ui = @import("branches.zig");
const contracts = @import("../product/contracts.zig");
const std = @import("std");
const rl = @import("native.zig");
const Painter = @import("font.zig").Painter;
const Database = @import("../engine/database.zig").Database;
const wiring = @import("../service/wiring.zig");
const schema = @import("../model/schema.zig");
const document = @import("../model/document.zig");
const render2d = @import("render2d.zig");
const lens3d = @import("lens3d.zig");
const record_lens = @import("record_lens.zig");
const service_view = @import("../client/view.zig");
const pending_store = @import("../client/pending.zig");
const mutation = @import("../client/mutation.zig");
const mutation_worker = @import("mutation_worker.zig");
const text_input = @import("input.zig");
const service_worker = @import("service_worker.zig");
const compass_native = @import("compass_native.zig");
const mandate_native = @import("mandate_native.zig");
const proposal_native = @import("proposal_native.zig");
const wallet_native = @import("wallet_native.zig");
const sky_ui = @import("sky.zig");
const relation_ui = @import("relations.zig");
const schema_editor = @import("editor.zig");
const wire = @import("../product/wire.zig");
const visual_telemetry = @import("telemetry.zig");

pub fn acceptsPacket(packet: contracts.ViewPacket) bool {
    return packet.generation > 0;
}

test "visual packets require an explicit generation" {
    const packet: contracts.ViewPacket = .{
        .stamp = .{ .store_id = .{0} ** 16, .branch_id = 1, .snapshot = 0, .schema_version = 1, .metric_version = 1, .authority_epoch = 1, .coverage_position = 0 },
        .generation = 1,
        .selected_id = null,
        .records = &.{},
        .diagnostics = &.{},
    };
    try @import("std").testing.expect(acceptsPacket(packet));
}

const project_schema = schema.Definition{ .id = "project", .version = 1, .fields = &.{.{ .name = "title", .primitive = .string, .required = true, .unique = true, .max_len = 80 }} };
const task_schema = schema.Definition{ .id = "task", .version = 1, .fields = &.{.{ .name = "title", .primitive = .string, .required = true, .unique = true, .max_len = 80 }} };
const note_schema = schema.Definition{ .id = "note", .version = 1, .fields = &.{.{ .name = "title", .primitive = .string, .required = true, .unique = true, .max_len = 80 }} };

const Collection = enum { projects, tasks, notes };
const Lens = enum { floor, world, record };

fn collectionName(collection: Collection) []const u8 {
    return switch (collection) {
        .projects => "projects",
        .tasks => "tasks",
        .notes => "notes",
    };
}

fn collectionSchema(collection: Collection) schema.Definition {
    return switch (collection) {
        .projects => project_schema,
        .tasks => task_schema,
        .notes => note_schema,
    };
}

fn schemaForName(name: []const u8) schema.Definition {
    if (std.mem.eql(u8, name, "tasks")) return task_schema;
    if (std.mem.eql(u8, name, "notes")) return note_schema;
    return project_schema;
}

const default_telemetry_path = "docs/prototype/evidence/native-telemetry.txt";

const Launch = struct {
    mode: union(enum) {
        store: []const u8,
        connect: struct { directory: []const u8, collection: []const u8 },
    },
    telemetry_path: []const u8,
    run_id: []const u8 = "",
    baseline_id: []const u8 = "",
};

fn parseLaunch(args: []const []const u8) !Launch {
    if (args.len < 1) return error.InvalidArguments;
    var telemetry_path: []const u8 = default_telemetry_path;
    var run_id: []const u8 = "";
    var baseline_id: []const u8 = "";
    var i: usize = 1;
    var store: ?[]const u8 = null;
    var connect_dir: ?[]const u8 = null;
    var collection: []const u8 = "projects";
    while (i < args.len) : (i += 1) {
        if (std.mem.eql(u8, args[i], "--telemetry")) {
            i += 1;
            if (i >= args.len) return error.InvalidArguments;
            telemetry_path = args[i];
        } else if (std.mem.eql(u8, args[i], "--run-id")) {
            i += 1;
            if (i >= args.len or args[i].len == 0 or args[i].len > 64) return error.InvalidArguments;
            run_id = args[i];
        } else if (std.mem.eql(u8, args[i], "--baseline-id")) {
            i += 1;
            if (i >= args.len or args[i].len == 0 or args[i].len > 64) return error.InvalidArguments;
            baseline_id = args[i];
        } else if (std.mem.eql(u8, args[i], "--store")) {
            i += 1;
            if (i >= args.len or connect_dir != null) return error.InvalidArguments;
            store = args[i];
        } else if (std.mem.eql(u8, args[i], "--connect")) {
            i += 1;
            if (i >= args.len or store != null) return error.InvalidArguments;
            connect_dir = args[i];
        } else if (std.mem.eql(u8, args[i], "--collection")) {
            i += 1;
            if (i >= args.len or connect_dir == null) return error.InvalidArguments;
            try document.validateAddress(args[i], "query");
            collection = args[i];
        } else return error.InvalidArguments;
    }
    if (connect_dir) |directory| {
        return .{ .mode = .{ .connect = .{ .directory = directory, .collection = collection } }, .telemetry_path = telemetry_path, .run_id = run_id, .baseline_id = baseline_id };
    }
    return .{ .mode = .{ .store = store orelse "rural-local-store" }, .telemetry_path = telemetry_path, .run_id = run_id, .baseline_id = baseline_id };
}

/// A local, durable native client. It intentionally owns no second store: all
/// displayed records are read from the same journal-backed RURAL profile that
/// command-line callers can reopen. N creates a project, Delete tombstones the
/// selected project, and R reloads the durable snapshot.
pub fn main(init: std.process.Init) !void {
    const args = try init.minimal.args.toSlice(init.arena.allocator());
    const launch = parseLaunch(args) catch {
        std.debug.print("usage: rural-visual [--store <name> | --connect <service-profile-directory> [--collection <name>]] [--telemetry <path>] [--run-id <id>] [--baseline-id <id>]\n", .{});
        return error.InvalidArguments;
    };
    switch (launch.mode) {
        .connect => |c| return connected(init, c.directory, c.collection, launch.telemetry_path, launch.run_id, launch.baseline_id),
        .store => |store_name| try runStore(init, store_name, launch.telemetry_path, launch.run_id, launch.baseline_id),
    }
}

fn runStore(init: std.process.Init, store_name: []const u8, telemetry_path: []const u8, run_id: []const u8, baseline_id: []const u8) !void {
    // Registered before workers: their later defers drain before window disposal.
    defer rl.closeWindow();
    const allocator = init.gpa;
    const io = init.io;
    const parent = try std.Io.Dir.cwd().openDir(io, ".", .{});
    defer parent.close(io);
    var database = try Database.open(allocator, io, parent, store_name, .{ .journal = .{ .max_payload = 1024 * 1024, .max_log_bytes = 64 * 1024 * 1024 } });
    defer database.close();
    var service = wiring.LocalDocumentService.init(allocator, &database);
    try ensureSeed(&service);

    rl.setConfigFlags(.{ .window_resizable = true });
    rl.initWindow(1180, 720, "RURAL — durable local world");
    rl.setWindowMinSize(@intFromFloat(render2d.minimum_viewport_width), @intFromFloat(render2d.minimum_viewport_height));
    var painter = try Painter.init();
    defer painter.deinit();
    rl.setTargetFPS(60);
    var collection: Collection = .projects;
    var lens: Lens = .floor;
    var selected: usize = 0;
    var records = std.array_list.Managed([]u8).init(allocator);
    defer freeRecords(allocator, &records);
    try reload(&service, collection, &records);
    var telemetry: visual_telemetry.Collector = .{ .run_id = run_id, .baseline_id = baseline_id };
    var rendered_frames: u8 = 0;

    while (!rl.windowShouldClose()) {
        const frame_started = std.Io.Clock.Timestamp.now(io, .awake);
        if (rl.isKeyPressed(.f1)) {
            collection = .projects;
            try reload(&service, collection, &records);
            selected = 0;
        }
        if (rl.isKeyPressed(.f2)) {
            collection = .tasks;
            try reload(&service, collection, &records);
            selected = 0;
        }
        if (rl.isKeyPressed(.f3)) {
            collection = .notes;
            try reload(&service, collection, &records);
            selected = 0;
        }
        if (rl.isKeyPressed(.f4)) lens = .floor;
        if (rl.isKeyPressed(.f5)) lens = .world;
        if (rl.isKeyPressed(.f6)) lens = .record;
        if (rl.isKeyPressed(.f7)) writeTelemetry(allocator, io, telemetry_path, &telemetry) catch {};
        if (rl.isKeyPressed(.r)) {
            try reload(&service, collection, &records);
            selected = 0;
        }
        if (rl.isKeyPressed(.n)) {
            try createRecord(&service, collection);
            try reload(&service, collection, &records);
            selected = if (records.items.len == 0) 0 else records.items.len - 1;
        }
        if (rl.isKeyPressed(.e) and records.items.len > 0) {
            try editRecord(&service, records.items[selected]);
            try reload(&service, collection, &records);
        }
        if (rl.isKeyPressed(.delete) and records.items.len > 0) {
            try deleteRecord(&service, records.items[selected]);
            try reload(&service, collection, &records);
            if (selected >= records.items.len and selected > 0) selected -= 1;
        }
        if (rl.isKeyPressed(.down) and selected + 1 < records.items.len) selected += 1;
        if (rl.isKeyPressed(.up) and selected > 0) selected -= 1;
        if (rl.isMouseButtonPressed(.left)) {
            const mouse = rl.getMousePosition();
            if (lens == .world) {
                if (worldSelection(&database, records.items, selected, mouse)) |index| selected = index;
            } else if (lens == .floor and mouse.x >= 42 and mouse.x <= 720 and mouse.y >= 170) {
                const index: usize = @intFromFloat((mouse.y - 170) / 72);
                if (index < records.items.len) selected = index;
            }
        }
        draw(&painter, &database, store_name, collection, lens, records.items, selected);
        const visible_applied = std.Io.Clock.Timestamp.now(io, .awake);
        telemetry.sink().record(telemetry.sink().context, .{
            .input_started_ns = @intCast(frame_started.raw.nanoseconds),
            .visible_applied_ns = @intCast(visible_applied.raw.nanoseconds),
            .frame_duration_ns = @intCast(frame_started.durationTo(visible_applied).raw.nanoseconds),
        });
        rendered_frames +|= 1;
        if (rendered_frames == 10) lens = .world;
        if (rendered_frames == 20) lens = .record;
        if (rendered_frames == 30) lens = .floor;
        if (rendered_frames == 240) {
            writeTelemetry(allocator, io, telemetry_path, &telemetry) catch {};
        }
    }
}

test "connected native launch selects an explicit safe collection" {
    const testing = std.testing;
    const plain = try parseLaunch(&.{ "rural-visual", "--connect", "profile" });
    try testing.expectEqualStrings("projects", plain.mode.connect.collection);
    const named = try parseLaunch(&.{ "rural-visual", "--connect", "profile", "--collection", "universe_records" });
    try testing.expectEqualStrings("universe_records", named.mode.connect.collection);
    const telem = try parseLaunch(&.{ "rural-visual", "--connect", "profile", "--telemetry", "/tmp/t.txt" });
    try testing.expectEqualStrings("/tmp/t.txt", telem.telemetry_path);
    try testing.expectError(error.InvalidArguments, parseLaunch(&.{ "rural-visual", "--connect", "profile", "--other", "records" }));
}

fn writeTelemetry(allocator: std.mem.Allocator, io: std.Io, path: []const u8, collector: *const visual_telemetry.Collector) !void {
    var output: std.Io.Writer.Allocating = .init(allocator);
    defer output.deinit();
    try collector.writeMetadata(&output.writer);
    if (std.fs.path.dirname(path)) |dir| {
        try std.Io.Dir.cwd().createDirPath(io, dir);
    }
    var file = try std.Io.Dir.cwd().createFile(io, path, .{ .truncate = true, .permissions = .fromMode(0o600) });
    defer file.close(io);
    try file.writeStreamingAll(io, output.written());
    try file.sync(io);
}

/// Resolves a native click through the same packet/model used by the world
/// renderer, then maps its selected durable identity back to packet order.
fn worldSelection(database: *Database, records: []const []const u8, selected: usize, mouse: rl.Vector2) ?usize {
    const status = database.status() catch return null;
    var arena = std.heap.ArenaAllocator.init(database.allocator);
    defer arena.deinit();
    const selected_id = if (records.len > 0 and selected < records.len) blk: {
        const decoded = document.decode(arena.allocator(), records[selected]) catch break :blk null;
        break :blk decoded.header.id;
    } else null;
    const packet: contracts.ViewPacket = .{
        .stamp = .{ .store_id = status.store_id, .branch_id = 1, .snapshot = status.sequence, .schema_version = 1, .metric_version = 1, .authority_epoch = status.context.authorization_epoch, .coverage_position = status.sequence },
        .generation = status.sequence + 1,
        .selected_id = selected_id,
        .records = records,
        .diagnostics = &.{},
    };
    return pickRecord(database.allocator, packet, mouse);
}

fn pickRecord(allocator: std.mem.Allocator, packet: contracts.ViewPacket, mouse: rl.Vector2) ?usize {
    var arena = std.heap.ArenaAllocator.init(allocator);
    defer arena.deinit();
    var model = lens3d.build(allocator, packet) catch return null;
    defer model.deinit(allocator);
    const picked = lens3d.pick(&model, mouse.x, mouse.y, @floatFromInt(rl.getScreenWidth()), @floatFromInt(rl.getScreenHeight())) orelse return null;
    for (packet.records, 0..) |encoded, index| {
        const decoded = document.decode(arena.allocator(), encoded) catch continue;
        if (std.mem.eql(u8, decoded.header.id, picked)) return index;
    }
    return null;
}

fn ensureSeed(service: *wiring.LocalDocumentService) !void {
    try ensureRecord(service, .projects, "rural", "RURAL local world", 1);
    try ensureRecord(service, .tasks, "first-task", "Inspect durable records", 2);
    try ensureRecord(service, .notes, "first-note", "Local evidence survives restart", 3);
    const status = try service.database.status();
    _ = service.createRelation(.{ .incarnation = status.store_id, .receipt_epoch = status.receipt_epoch }, .{4} ** 16, 1, status.sequence, .{ .id = "rural-first-task", .from = "document/projects/rural", .to = "document/tasks/first-task", .kind = "contains" }) catch |err| switch (err) {
        error.RelationExists => {},
        else => return err,
    };
}

fn ensureRecord(service: *wiring.LocalDocumentService, collection: Collection, id: []const u8, title: []const u8, request_byte: u8) !void {
    if (try service.get(1, collectionName(collection), id)) |existing| {
        service.allocator.free(existing);
        return;
    }
    const status = try service.database.status();
    var body: [160]u8 = undefined;
    const value = try std.fmt.bufPrint(&body, "{{\"title\":\"{s}\"}}", .{title});
    _ = try service.create(.{ .incarnation = status.store_id, .receipt_epoch = status.receipt_epoch }, .{ .request_id = .{request_byte} ** 16, .branch_id = 1, .expected_head = status.sequence, .collection = collectionName(collection), .id = id, .schema = collectionSchema(collection), .owner_id = "local-owner", .scope_id = "main-floor", .body_json = value });
}

fn createRecord(service: *wiring.LocalDocumentService, collection: Collection) !void {
    const status = try service.database.status();
    var id: [64]u8 = undefined;
    var body: [128]u8 = undefined;
    const name = collectionName(collection);
    const key = try std.fmt.bufPrint(&id, "{s}-{d}", .{ name, status.sequence + 1 });
    const value = try std.fmt.bufPrint(&body, "{{\"title\":\"{s} {d}\"}}", .{ name, status.sequence + 1 });
    var request_id: [16]u8 = .{0} ** 16;
    request_id[0] = @truncate(status.sequence + 1);
    _ = try service.create(.{ .incarnation = status.store_id, .receipt_epoch = status.receipt_epoch }, .{ .request_id = request_id, .branch_id = 1, .expected_head = status.sequence, .collection = name, .id = key, .schema = collectionSchema(collection), .owner_id = "local-owner", .scope_id = "main-floor", .body_json = value });
}

fn deleteRecord(service: *wiring.LocalDocumentService, encoded: []const u8) !void {
    var arena = std.heap.ArenaAllocator.init(service.allocator);
    defer arena.deinit();
    const decoded = try document.decode(arena.allocator(), encoded);
    const status = try service.database.status();
    var request_id: [16]u8 = .{0} ** 16;
    request_id[0] = @truncate(status.sequence + 1);
    _ = try service.delete(.{ .incarnation = status.store_id, .receipt_epoch = status.receipt_epoch }, .{ .request_id = request_id, .branch_id = 1, .expected_head = status.sequence, .expected_revision = decoded.header.revision, .collection = decoded.header.collection, .id = decoded.header.id, .schema = schemaForName(decoded.header.collection), .owner_id = decoded.header.owner_id, .scope_id = decoded.header.scope_id, .body_json = "{\"title\":\"deleted\"}" });
}

fn editRecord(service: *wiring.LocalDocumentService, encoded: []const u8) !void {
    var arena = std.heap.ArenaAllocator.init(service.allocator);
    defer arena.deinit();
    const decoded = try document.decode(arena.allocator(), encoded);
    const status = try service.database.status();
    var request_id: [16]u8 = .{0} ** 16;
    request_id[0] = @truncate(status.sequence + 1);
    var body: [128]u8 = undefined;
    const value = try std.fmt.bufPrint(&body, "{{\"title\":\"Edited {d}\"}}", .{status.sequence + 1});
    _ = try service.replace(.{ .incarnation = status.store_id, .receipt_epoch = status.receipt_epoch }, .{ .request_id = request_id, .branch_id = 1, .expected_head = status.sequence, .expected_revision = decoded.header.revision, .collection = decoded.header.collection, .id = decoded.header.id, .schema = schemaForName(decoded.header.collection), .owner_id = decoded.header.owner_id, .scope_id = decoded.header.scope_id, .body_json = value });
}

fn reload(service: *wiring.LocalDocumentService, collection: Collection, records: *std.array_list.Managed([]u8)) !void {
    freeRecords(service.allocator, records);
    records.* = std.array_list.Managed([]u8).init(service.allocator);
    try service.list(1, collectionName(collection), records);
}

fn freeRecords(allocator: std.mem.Allocator, records: *std.array_list.Managed([]u8)) void {
    for (records.items) |record| allocator.free(record);
    records.deinit();
}

fn draw(painter: *const Painter, database: *Database, store_name: []const u8, collection: Collection, lens: Lens, records: []const []const u8, selected: usize) void {
    const status = database.status() catch return;
    var arena = std.heap.ArenaAllocator.init(database.allocator);
    defer arena.deinit();
    const selected_id = if (records.len > 0 and selected < records.len) blk: {
        const decoded = document.decode(arena.allocator(), records[selected]) catch break :blk null;
        break :blk decoded.header.id;
    } else null;
    const packet: contracts.ViewPacket = .{
        .stamp = .{ .store_id = status.store_id, .branch_id = 1, .snapshot = status.sequence, .schema_version = 1, .metric_version = 1, .authority_epoch = status.context.authorization_epoch, .coverage_position = status.sequence },
        .generation = status.sequence + 1,
        .selected_id = selected_id,
        .records = records,
        .diagnostics = &.{},
    };
    switch (lens) {
        .floor => drawFloor(painter, database.allocator, store_name, collectionName(collection), records, selected, packet, null),
        .world => drawWorld(painter, database.allocator, collectionName(collection), packet, null),
        .record => drawRecord(painter, database.allocator, collectionName(collection), packet, null),
    }
}

fn drawFloor(painter: *const Painter, allocator: std.mem.Allocator, store_name: []const u8, collection: []const u8, records: []const []const u8, selected: usize, packet: contracts.ViewPacket, notice: ?Overlay) void {
    // Build the renderer-independent model before rendering its native adapter.
    // The direct card details below intentionally remain the platform adapter.
    var model = render2d.build(allocator, packet, @floatFromInt(rl.getScreenWidth()), @floatFromInt(rl.getScreenHeight())) catch return;
    defer model.deinit(allocator);
    rl.beginDrawing();
    defer rl.endDrawing();
    defer if (notice) |text| drawNotice(painter, text);
    rl.clearBackground(.{ .r = 14, .g = 24, .b = 34, .a = 255 });
    painter.draw("RURAL", 40, 34, 38, .ray_white);
    var subtitle: [128:0]u8 = undefined;
    const subtitle_text = std.fmt.bufPrintZ(&subtitle, "{s} · durable local world · {s} are journal-backed", .{ store_name, collection }) catch return;
    painter.draw(subtitle_text, 42, 80, 20, .light_gray);
    painter.draw("F1 projects · F2 tasks · F3 notes · F4 floor · F5 world · F6 record", 42, 112, 18, .sky_blue);
    rl.drawRectangle(32, 152, 710, 510, .{ .r = 28, .g = 43, .b = 54, .a = 255 });
    rl.drawRectangle(766, 152, 382, 510, .{ .r = 25, .g = 34, .b = 45, .a = 255 });
    for (records, 0..) |encoded, index| {
        if (index == 6) break;
        var arena = std.heap.ArenaAllocator.init(allocator);
        defer arena.deinit();
        const decoded = document.decode(arena.allocator(), encoded) catch continue;
        const y: i32 = 170 + @as(i32, @intCast(index)) * 72;
        const color: rl.Color = if (index == selected) .{ .r = 236, .g = 185, .b = 82, .a = 255 } else .{ .r = 48, .g = 92, .b = 82, .a = 255 };
        rl.drawRectangleRounded(.{ .x = 42, .y = @floatFromInt(y), .width = 680, .height = 56 }, 0.1, 8, color);
        var id: [128:0]u8 = undefined;
        const id_text = std.fmt.bufPrintZ(&id, "{s}", .{decoded.header.id}) catch continue;
        painter.draw(id_text, 58, y + 10, 20, .ray_white);
        const title = decoded.body.object.get("title") orelse .null;
        if (title == .string) {
            var title_text_buf: [128:0]u8 = undefined;
            const title_text = std.fmt.bufPrintZ(&title_text_buf, "{s}", .{title.string}) catch continue;
            painter.draw(title_text, 58, y + 33, 18, .ray_white);
        }
    }
    if (records.len > 0 and selected < records.len) {
        var arena = std.heap.ArenaAllocator.init(allocator);
        defer arena.deinit();
        const decoded = document.decode(arena.allocator(), records[selected]) catch return;
        painter.draw("INSPECTOR", 790, 180, 22, .sky_blue);
        var collection_buf: [128:0]u8 = undefined;
        const collection_text = std.fmt.bufPrintZ(&collection_buf, "{s}", .{decoded.header.collection}) catch return;
        painter.draw(collection_text, 790, 222, 20, .ray_white);
        var id: [128:0]u8 = undefined;
        const id_text = std.fmt.bufPrintZ(&id, "{s}", .{decoded.header.id}) catch return;
        painter.draw(id_text, 790, 250, 16, .gold);
        var revision: [64:0]u8 = undefined;
        const text = std.fmt.bufPrintZ(&revision, "revision {d}", .{decoded.header.revision}) catch return;
        painter.draw(text, 790, 290, 18, .light_gray);
    }
    var receipt: [160:0]u8 = undefined;
    const receipt_text = std.fmt.bufPrintZ(&receipt, "Document view: store {x} · branch {d} · head {d} · observed {d}", .{ packet.stamp.store_id, packet.stamp.branch_id, packet.stamp.snapshot, packet.stamp.coverage_position }) catch return;
    painter.draw(receipt_text, 42, rl.getScreenHeight() - 52, 17, .light_gray);
}

fn drawWorld(painter: *const Painter, allocator: std.mem.Allocator, collection: []const u8, packet: contracts.ViewPacket, notice: ?Overlay) void {
    var model = lens3d.build(allocator, packet) catch return;
    defer model.deinit(allocator);
    rl.beginDrawing();
    defer rl.endDrawing();
    defer if (notice) |text| drawNotice(painter, text);
    rl.clearBackground(.{ .r = 8, .g = 17, .b = 31, .a = 255 });
    painter.draw("RURAL / WORLD LENS", 40, 34, 34, .ray_white);
    var subtitle: [160:0]u8 = undefined;
    const text = std.fmt.bufPrintZ(&subtitle, "same durable {s} records, projected as a navigable local world", .{collection}) catch return;
    painter.draw(text, 42, 80, 19, .light_gray);
    painter.draw("F4 floor · F5 world · F6 record · Up/Down selects the same record", 42, 112, 18, .sky_blue);
    const width: f32 = @floatFromInt(rl.getScreenWidth());
    const height: f32 = @floatFromInt(rl.getScreenHeight());
    const scale = 110 / model.camera.distance;
    const cosine = @cos(model.camera.yaw);
    const sine = @sin(model.camera.yaw);
    for (model.nodes) |node| {
        const x = width / 2 + (node.center.x * cosine - node.center.z * sine) * scale;
        const y = height / 2 + (node.center.x * sine + node.center.z * cosine) * scale;
        const center: rl.Vector2 = .{ .x = x, .y = y };
        const color: rl.Color = if (node.selected) .gold else .sky_blue;
        rl.drawCircleV(center, if (node.selected) 31 else 25, color);
    }
    // Draw the selected identity after geometry so later nodes cannot cover it.
    for (model.nodes) |node| {
        if (!node.selected) continue;
        var label: [128:0]u8 = undefined;
        const label_text = std.fmt.bufPrintZ(&label, "Selected: {s}", .{node.id}) catch continue;
        painter.draw(label_text, 42, 160, 18, .ray_white);
    }
    var stamp: [128:0]u8 = undefined;
    const stamp_text = std.fmt.bufPrintZ(&stamp, "Document view: head {d} · {d} projected records · click a node to inspect", .{ packet.stamp.snapshot, model.nodes.len }) catch return;
    painter.draw(stamp_text, 42, rl.getScreenHeight() - 52, 17, .light_gray);
}

fn drawRecord(painter: *const Painter, allocator: std.mem.Allocator, collection: []const u8, packet: contracts.ViewPacket, notice: ?Overlay) void {
    var model = record_lens.build(allocator, packet) catch return;
    defer model.deinit(allocator);
    rl.beginDrawing();
    defer rl.endDrawing();
    defer if (notice) |text| drawNotice(painter, text);
    rl.clearBackground(.{ .r = 18, .g = 19, .b = 32, .a = 255 });
    painter.draw("RURAL / RECORD LENS", 40, 34, 34, .ray_white);
    painter.draw("F4 floor · F5 world · F6 record · operational values remain owned data", 42, 82, 18, .sky_blue);
    const inspected = model.selected() orelse {
        painter.draw("No selected record in this collection.", 42, 158, 22, .light_gray);
        return;
    };
    var heading: [200:0]u8 = undefined;
    const heading_text = std.fmt.bufPrintZ(&heading, "{s} / {s} / revision {d}", .{ collection, inspected.id, inspected.revision }) catch return;
    painter.draw(heading_text, 42, 150, 26, .gold);
    for (inspected.values, 0..) |value, index| {
        const y: i32 = 210 + @as(i32, @intCast(index)) * 52;
        rl.drawRectangle(42, y - 8, 820, 42, .{ .r = 37, .g = 45, .b = 64, .a = 255 });
        var field: [160:0]u8 = undefined;
        const field_text = std.fmt.bufPrintZ(&field, "{s}: {s}", .{ value.name, value.rendered }) catch continue;
        painter.draw(field_text, 58, y, 21, .ray_white);
    }
    var stamp: [128:0]u8 = undefined;
    const stamp_text = std.fmt.bufPrintZ(&stamp, "Document view: journal-backed record · snapshot {d}", .{packet.stamp.snapshot}) catch return;
    painter.draw(stamp_text, 42, rl.getScreenHeight() - 52, 17, .light_gray);
}

const Modal = enum { collection, schema_collection, schema_json, document, delete_confirm };

/// Connected mode never opens the writer store. One retained intent and one
/// read job keep transport ownership separate from bounded modal drafts.
fn connected(init: std.process.Init, directory: []const u8, initial_collection: []const u8, telemetry_path: []const u8, run_id: []const u8, baseline_id: []const u8) !void {
    // All later worker defers drain before the window owner is disposed.
    defer rl.closeWindow();
    const allocator = init.gpa;
    var worker = try service_worker.Worker.init(allocator, init.io, directory);
    var snapshot: ?service_view.Snapshot = null;
    defer if (snapshot) |*value| value.deinit(allocator);
    defer worker.deinit();
    var proposals = try proposal_native.State.init(allocator, init.io, directory);
    defer proposals.deinit();
    var wallet = try wallet_native.State.init(allocator, init.io, directory);
    defer wallet.deinit();
    var mandates = try mandate_native.State.init(allocator, init.io, directory);
    defer mandates.deinit();
    var compass = try compass_native.State.init(allocator, init.io, directory);
    defer compass.deinit();
    var sky = try SkyState.init(allocator, init.io, directory);
    defer sky.deinit();
    var writer = try mutation_worker.Worker.init(allocator, init.io, directory);
    defer writer.deinit();
    var pending = try pending_store.load(allocator, init.io, directory);
    defer if (pending) |*command| command.deinit(allocator);
    if (pending) |command| if (command.pending_version == 5) {
        compass.panel.principal = command.principal;
    };
    if (pending) |command| if (command.pending_version == 6) {
        mandates.panel.principal = command.principal;
    };
    if (pending) |command| if (command.pending_version == 7) {
        wallet.panel.principal = command.principal;
    };
    var branches = try BranchState.init(allocator, init.io, directory);
    defer branches.deinit();
    if (pending) |command| if (command.pending_version == 8) {
        proposals.panel.principal = command.principal;
    };
    branches.panel.active = if (pending) |command| (if (command.pending_version == 6 or command.pending_version == 7 or command.pending_version == 8) 1 else command.branch_id) else 1;
    var writing = false;
    var ready = false;
    var receipt: ?mutation.Receipt = null;
    var modal: ?Modal = null;
    var draft: ?schema_editor.Editor = null;
    defer if (draft) |*value| value.deinit();
    var panel: ?relation_ui.Panel = null;
    defer if (panel) |*p| p.deinit(allocator);
    var edit_operation: mutation.Operation = .create;
    var modal_storage: [64 * 1024]u8 = undefined;
    var input = text_input.Buffer.init(&modal_storage);
    var schema_name_storage: [160]u8 = undefined;
    var schema_name = text_input.Buffer.init(&schema_name_storage);
    var collection_storage: [160]u8 = undefined;
    var collection = text_input.Buffer.init(&collection_storage);
    _ = try collection.insert(initial_collection);
    var requested_storage: [160]u8 = undefined;
    var requested = text_input.Buffer.init(&requested_storage);
    _ = try requested.insert(initial_collection);
    var expected_store: ?[16]u8 = if (pending) |command| command.store_id else null;
    var selected: usize = 0;
    var lens: Lens = .floor;
    var busy = true;
    var message: [:0]const u8 = "Connecting to local service...";
    var error_buffer: [200:0]u8 = undefined;
    try worker.start(expected_store, branches.panel.active, requested.bytes());
    rl.setConfigFlags(.{ .window_resizable = true });
    rl.initWindow(1180, 720, "RURAL - connected service lenses");
    rl.setWindowMinSize(@intFromFloat(render2d.minimum_viewport_width), @intFromFloat(render2d.minimum_viewport_height));
    rl.setExitKey(.f12);
    var painter = try Painter.init();
    defer painter.deinit();
    rl.setTargetFPS(60);
    var telemetry: visual_telemetry.Collector = .{ .run_id = run_id, .baseline_id = baseline_id };
    var rendered_frames: u16 = 0;
    while (!rl.windowShouldClose()) {
        const frame_started = std.Io.Clock.Timestamp.now(init.io, .awake);
        if (try proposals.frame(allocator, init.io, &expected_store, !wallet.panel.visible and !mandates.panel.visible and !compass.panel.visible and modal == null and panel == null and !branches.panel.visible and !sky.panel.visible, pending != null or writing, readInput)) |command| {
            pending = command;
            writer.start(&pending.?) catch |err| {
                message = std.fmt.bufPrintZ(&error_buffer, "Proposal send uncertain: {s}. R retries saved principal.", .{@errorName(err)}) catch "Proposal unresolved; R retries";
                continue;
            };
            writing = true;
            receipt = null;
            message = "Committing local proposal with authenticated fixture identity...";
        }
        if (try wallet.frame(allocator, init.io, &expected_store, !proposals.panel.visible and !mandates.panel.visible and !compass.panel.visible and modal == null and panel == null and !branches.panel.visible and !sky.panel.visible, pending != null or writing, readInput)) |command| {
            pending = command;
            writer.start(&pending.?) catch |err| {
                message = std.fmt.bufPrintZ(&error_buffer, "Wallet send uncertain: {s}. R retries saved principal.", .{@errorName(err)}) catch "Wallet unresolved; R retries";
                continue;
            };
            writing = true;
            receipt = null;
            message = "Committing TEST_CREDIT transaction with authenticated fixture identity...";
        }
        if (try mandates.frame(allocator, init.io, &expected_store, !proposals.panel.visible and !wallet.panel.visible and !compass.panel.visible and modal == null and panel == null and !branches.panel.visible and !sky.panel.visible, pending != null or writing, readInput)) |command| {
            pending = command;
            writer.start(&pending.?) catch |err| {
                message = std.fmt.bufPrintZ(&error_buffer, "Mandate send uncertain: {s}. R retries saved principal.", .{@errorName(err)}) catch "Mandate unresolved; R retries";
                continue;
            };
            writing = true;
            receipt = null;
            message = "Committing mandate with authenticated fixture identity...";
        }
        if (try compass.frame(allocator, init.io, &expected_store, !proposals.panel.visible and !wallet.panel.visible and !mandates.panel.visible and modal == null and panel == null and !branches.panel.visible and !sky.panel.visible, pending != null or writing, readInput)) |command| {
            pending = command;
            writer.start(&pending.?) catch |err| {
                message = std.fmt.bufPrintZ(&error_buffer, "Compass send uncertain: {s}. R retries saved principal.", .{@errorName(err)}) catch "Compass unresolved; R retries";
                continue;
            };
            writing = true;
            receipt = null;
            message = "Committing Compass with authenticated fixture identity...";
        }
        try sky.frame(allocator, init.io, &expected_store, !proposals.panel.visible and !wallet.panel.visible and !mandates.panel.visible and !compass.panel.visible and modal == null and panel == null and !branches.panel.visible);
        const branch_action = try branches.frame(allocator, &expected_store, !proposals.panel.visible and !wallet.panel.visible and !mandates.panel.visible and !compass.panel.visible and modal == null and panel == null and !sky.panel.visible, pending != null or writing or busy, ready and !branches.panel.activeDeleted() and snapshot != null and snapshot.?.stamp.branch_id == branches.panel.active, if (snapshot) |value| value.stamp else null, collection.bytes());
        if (branches.panel.activeDeleted()) {
            ready = false;
            message = "Active branch deleted; retained document view is historical/read-only. B explicitly switches.";
        }
        switch (branch_action) {
            .none => {},
            .switched => {
                ready = false;
                try worker.start(expected_store, branches.panel.active, requested.bytes());
                busy = true;
                message = "Requested branch changed; retained document view is historical until refreshed.";
            },
            .merge => {
                const comparison = &branches.merge_panel.snapshot.?;
                const epoch = comparison.receipt_epoch orelse {
                    message = "Receipt epoch unavailable; refresh before preparing a merge.";
                    branches.message = message;
                    continue;
                };
                var decisions: [128]mutation.MergeResolution = undefined;
                const resolutions = try branches.merge_panel.resolutions(&decisions);
                var request: [16]u8 = undefined;
                try init.io.randomSecure(&request);
                pending = mutation.prepareMerge(allocator, comparison.stamp, .{ .receipt_epoch = epoch, .request_id = request }, comparison.query.source_branch_id, comparison.query.source_head, comparison.query.collection, comparison.plan_hash, resolutions) catch |err| blk: {
                    branches.message = "Merge preparation failed; choices retained, no request sent.";
                    message = std.fmt.bufPrintZ(&error_buffer, "Merge preparation failed: {s}", .{@errorName(err)}) catch "Merge preparation failed";
                    break :blk null;
                };
                if (pending == null) continue;
                branches.merge_panel.invalidate();
                ready = false;
                writer.start(&pending.?) catch {
                    branches.message = "Merge unresolved; B closes panel, R retries original intention.";
                    message = branches.message;
                    continue;
                };
                writing = true;
                message = "Committing target merge; active source remains selected.";
            },
            .fork, .drop => {
                const epoch = snapshot.?.receipt_epoch orelse {
                    message = "Receipt epoch unavailable; refresh before preparing a branch command.";
                    continue;
                };
                var request: [16]u8 = undefined;
                try init.io.randomSecure(&request);
                pending = (if (branch_action == .fork) mutation.prepareFork(allocator, snapshot.?.stamp, .{ .receipt_epoch = epoch, .request_id = request }, branch_action.fork) else mutation.prepareDrop(allocator, snapshot.?.stamp, .{ .receipt_epoch = epoch, .request_id = request })) catch |err| blk: {
                    message = std.fmt.bufPrintZ(&error_buffer, "Branch command invalid: {s}", .{@errorName(err)}) catch "Branch command invalid";
                    break :blk null;
                };
                if (pending != null) {
                    ready = false;
                    writer.start(&pending.?) catch {
                        message = "Branch outcome unresolved; close panel and R retries original identity.";
                        continue;
                    };
                    writing = true;
                    message = "Committing branch intention; source stays selected until verified receipt.";
                }
            },
        }
        if (writing) {
            const received = writer.poll() catch |err| blk: {
                writing = false;
                if (pending != null and pending.?.pending_version == 4) branches.message = "Merge outcome uncertain: B closes; R retries exact saved identity (no recompare).";
                message = std.fmt.bufPrintZ(&error_buffer, "Outcome uncertain for {s}: {s}. R retries same request.", .{ @tagName(pending.?.principal), @errorName(err) }) catch "Outcome uncertain. R retries same request.";
                break :blk null;
            };
            if (received) |value| {
                var response = value;
                defer response.deinit();
                writing = false;
                if (response.ok) {
                    receipt = mutation.receipt(&pending.?, &response) catch |err| blk: {
                        if (pending.?.pending_version == 4) branches.message = "Merge receipt unverified: B closes; R retries exact saved identity.";
                        message = std.fmt.bufPrintZ(&error_buffer, "Receipt unverified: {s}. R retries same request.", .{@errorName(err)}) catch "Receipt unverified; R retries.";
                        break :blk null;
                    };
                    if (receipt != null) {
                        if (pending.?.pending_version == 5) compass.refresh();
                        if (pending.?.pending_version == 6) mandates.refresh();
                        if (pending.?.pending_version == 7) wallet.refresh();
                        if (pending.?.pending_version == 8) proposals.refresh();
                        branches.merge_panel.invalidate();
                        branches.panel.active = branch_ui.afterReceipt(branches.panel.active, pending.?.pending_version, pending.?.branch_id, receipt.?.branch_id);
                        // Recover intended collection from exact retained bytes,
                        // including schema creation retried after process restart.
                        var parsed = std.json.parseFromSlice(std.json.Value, allocator, pending.?.body, .{}) catch null;
                        if (parsed) |*p| {
                            defer p.deinit();
                            if (p.value.object.get("arguments")) |arguments| if (arguments.object.get("collection")) |name| {
                                requested.clear();
                                _ = try requested.insert(name.string);
                            };
                        }
                        if (branches.panel.visible) branches.panel.refresh();
                        pending.?.deinit(allocator);
                        pending = null;
                        worker.start(expected_store, branches.panel.active, requested.bytes()) catch |err| {
                            message = std.fmt.bufPrintZ(&error_buffer, "Committed; refresh failed: {s}. R refreshes.", .{@errorName(err)}) catch "Committed; refresh failed.";
                            continue;
                        };
                        busy = true;
                        message = "Committed with receipt; refreshing snapshot...";
                    }
                } else {
                    const code = response.errorCode() orelse "invalid_response";
                    if (pending_store.definitiveRejection(&response)) {
                        if (pending.?.pending_version == 5) compass.refresh();
                        if (pending.?.pending_version == 6) mandates.refresh();
                        if (pending.?.pending_version == 7) wallet.refresh();
                        if (pending.?.pending_version == 8) proposals.refresh();
                        branches.merge_panel.invalidate();
                        if (pending.?.pending_version == 4) branches.message = "Merge rejected: B closes; R refreshes active view; B then M compares again.";
                        pending.?.deinit(allocator);
                        pending = null;
                        message = std.fmt.bufPrintZ(&error_buffer, "Rejected: {s}. R refreshes before another edit.", .{code}) catch "Rejected; R refreshes.";
                    } else {
                        if (pending.?.pending_version == 4) branches.message = "Merge unresolved: B closes; R retries exact saved identity.";
                        message = std.fmt.bufPrintZ(&error_buffer, "Request unresolved: {s}. R retries same identity.", .{code}) catch "Request unresolved; R retries.";
                    }
                }
            }
        }
        if (!branches.panel.visible and !sky.panel.visible and !busy and !writing and pending != null and rl.isKeyPressed(.r)) {
            writer.start(&pending.?) catch |err| {
                message = std.fmt.bufPrintZ(&error_buffer, "Retry not started: {s}", .{@errorName(err)}) catch "Retry not started";
                continue;
            };
            writing = true;
            message = std.fmt.bufPrintZ(&error_buffer, "Retrying saved principal {s} and original request identity...", .{@tagName(pending.?.principal)}) catch "Retrying original identity";
        }
        if (busy and !writing and pending == null and panel != null and rl.isKeyPressed(.escape)) {
            panel.?.deinit(allocator);
            panel = null;
            message = "Relation panel closed; finishing read in background.";
        }
        if (busy) {
            const received = worker.poll() catch |err| blk: {
                busy = false;
                ready = false;
                if (panel) |*p| p.fresh = false;
                message = std.fmt.bufPrintZ(&error_buffer, "Disconnected/stale: {s}. R retries; C selects; S defines schema.", .{@errorName(err)}) catch "Service unavailable. R retries; writes disabled.";
                break :blk null;
            };
            if (received) |result| switch (result) {
                .relations => |value| {
                    busy = false;
                    if (panel) |*p| {
                        p.accept(value, expected_store.?, branches.panel.active) catch {
                            var rejected = value;
                            rejected.deinit();
                            p.fresh = false;
                            message = "Relation selection mismatch; R refreshes.";
                            continue;
                        };
                        message = "G outgoing / N relation / Delete edge / R refresh / Escape close";
                    } else {
                        var unused = value;
                        unused.deinit();
                    }
                },
                .documents => |value| {
                    if (value.stamp.branch_id != branches.panel.active) {
                        var discarded = value;
                        discarded.deinit(allocator);
                        busy = false;
                        ready = false;
                        message = "Discarded document result for a different branch; R refreshes.";
                        continue;
                    }
                    sky_ui.pinStore(&expected_store, value.stamp.store_id) catch {
                        var rejected = value;
                        rejected.deinit(allocator);
                        busy = false;
                        ready = false;
                        message = "Document response belongs to another store; refresh cannot repin.";
                        continue;
                    };
                    if (snapshot) |*old| old.deinit(allocator);
                    snapshot = value;
                    if (value.schema_json) |encoded| {
                        var schema_arena = std.heap.ArenaAllocator.init(allocator);
                        defer schema_arena.deinit();
                        const definition = @import("../model/catalog.zig").decode(schema_arena.allocator(), encoded) catch null;
                        if (definition) |d| {
                            schema.requireWritable(d) catch {
                                snapshot.?.schema_error = "Unsupported critical semantics; all document writes disabled.";
                            };
                        } else snapshot.?.schema_error = "Invalid schema; all document writes disabled.";
                    }
                    collection.clear();
                    _ = try collection.insert(requested.bytes());
                    selected = 0;
                    busy = false;
                    ready = !branches.panel.activeDeleted();
                    message = if (branches.panel.activeDeleted()) "Active branch deleted; historical read-only view. B switches explicitly." else if (pending) |saved| std.fmt.bufPrintZ(&error_buffer, "Recovered pending {s}. R retries this saved principal/request; no new writes.", .{@tagName(saved.principal)}) catch "Recovered pending; no new writes." else if (snapshot.?.schema_error) |reason| std.fmt.bufPrintZ(&error_buffer, "Read-only: {s}; document writes disabled. C collection / S schema", .{reason}) catch "Schema unavailable; document writes disabled" else "N create / E edit / Delete / G relations / B branches / K Sky / U Compass / J mandates / W wallet / P proposals / C collection / S schema / R refresh / F12 close";
                    if (panel) |*p| {
                        var found = false;
                        var arena = std.heap.ArenaAllocator.init(allocator);
                        defer arena.deinit();
                        for (value.records) |encoded| {
                            const d = document.decode(arena.allocator(), encoded) catch continue;
                            const key = try document.key(arena.allocator(), d.header.collection, d.header.id);
                            if (std.mem.eql(u8, key, p.source)) {
                                found = true;
                                break;
                            }
                        }
                        if (found) {
                            p.fresh = false;
                            worker.startRelations(expected_store, branches.panel.active, p.source) catch {
                                message = "Relation refresh failed; R retries.";
                                continue;
                            };
                            busy = true;
                        } else {
                            p.deinit(allocator);
                            panel = null;
                            message = "Source not in refreshed page; panel closed.";
                        }
                    }
                },
                else => {
                    var unused = result;
                    unused.deinit(allocator);
                    busy = false;
                },
            };
        }
        if (!proposals.panel.visible and !wallet.panel.visible and !mandates.panel.visible and !compass.panel.visible and !branches.panel.visible and !sky.panel.visible and !busy and !writing and pending == null and panel != null) {
            const p = &panel.?;
            if (rl.isKeyPressed(.escape)) {
                if (p.mode != .list) p.mode = .list else {
                    p.deinit(allocator);
                    panel = null;
                }
            } else if (p.mode == .list) {
                if (rl.isKeyPressed(.r)) {
                    p.fresh = false;
                    worker.startRelations(expected_store, branches.panel.active, p.source) catch {
                        message = "Cannot refresh relations";
                        continue;
                    };
                    busy = true;
                } else if (p.fresh) {
                    if (rl.isKeyPressed(.down) and p.selected + 1 < p.snapshot.?.edges.len) p.selected += 1;
                    if (rl.isKeyPressed(.up) and p.selected > 0) p.selected -= 1;
                    if (rl.isKeyPressed(.n)) p.beginCreate();
                    if (rl.isKeyPressed(.delete) and p.snapshot.?.edges.len > 0) p.mode = .delete_confirm;
                }
                while (rl.getCharPressed() != 0) {}
            } else {
                if (p.mode == .create) {
                    if (rl.isKeyPressed(.tab)) p.focus = (p.focus + 1) % 3;
                    var field = p.buffer();
                    _ = readInput(&field) catch |err| blk: {
                        message = std.fmt.bufPrintZ(&error_buffer, "Input unchanged: {s}", .{@errorName(err)}) catch "Invalid input";
                        break :blk false;
                    };
                    p.lengths[p.focus] = field.len;
                }
                if (rl.isKeyPressed(.enter)) {
                    var arena = std.heap.ArenaAllocator.init(allocator);
                    defer arena.deinit();
                    var request: [16]u8 = undefined;
                    var identity: [16]u8 = undefined;
                    try init.io.randomSecure(&request);
                    try init.io.randomSecure(&identity);
                    const edge_id = std.fmt.bytesToHex(identity, .lower);
                    pending = p.prepare(allocator, arena.allocator(), request, &edge_id) catch |err| blk: {
                        message = std.fmt.bufPrintZ(&error_buffer, "Invalid relation: {s}; draft retained", .{@errorName(err)}) catch "Invalid relation";
                        break :blk null;
                    };
                    if (pending != null) {
                        p.mode = .list;
                        p.fresh = false;
                        ready = false;
                        writer.start(&pending.?) catch {
                            message = "Not sent; R retries original relation identity.";
                            continue;
                        };
                        writing = true;
                        receipt = null;
                        message = "Committing relation; retaining request identity...";
                    }
                }
            }
        } else if (!proposals.panel.visible and !wallet.panel.visible and !mandates.panel.visible and !compass.panel.visible and !branches.panel.visible and !sky.panel.visible and !busy and !writing and pending == null) {
            if (modal == null) {
                var refresh = rl.isKeyPressed(.r);
                const shortcut: ?[]const u8 = if (rl.isKeyPressed(.f1)) "projects" else if (rl.isKeyPressed(.f2)) "tasks" else if (rl.isKeyPressed(.f3)) "notes" else null;
                if (shortcut) |name| {
                    requested.clear();
                    _ = try requested.insert(name);
                    refresh = true;
                }
                if (refresh) {
                    worker.start(expected_store, branches.panel.active, requested.bytes()) catch |err| {
                        message = std.fmt.bufPrintZ(&error_buffer, "Cannot refresh: {s}", .{@errorName(err)}) catch "Cannot refresh";
                        continue;
                    };
                    busy = true;
                    ready = false;
                    message = "Refreshing... previous snapshot / writes disabled";
                } else if (rl.isKeyPressed(.g) and ready and snapshot != null and selected < snapshot.?.records.len) {
                    var arena = std.heap.ArenaAllocator.init(allocator);
                    defer arena.deinit();
                    const d = try document.decode(arena.allocator(), snapshot.?.records[selected]);
                    const source = try document.key(arena.allocator(), d.header.collection, d.header.id);
                    panel = try relation_ui.Panel.init(allocator, source);
                    worker.startRelations(expected_store, branches.panel.active, panel.?.source) catch {
                        panel.?.deinit(allocator);
                        panel = null;
                        message = "Cannot read relations";
                        continue;
                    };
                    busy = true;
                    message = "Reading authoritative outgoing relations...";
                } else if (rl.isKeyPressed(.c)) {
                    modal = .collection;
                    input.clear();
                } else if (rl.isKeyPressed(.s) and ready and snapshot != null) {
                    modal = .schema_collection;
                    input.clear();
                } else if (ready and snapshot != null and (rl.isKeyPressed(.n) or rl.isKeyPressed(.e) or rl.isKeyPressed(.delete))) {
                    const value = snapshot.?;
                    if (value.schema_json == null or value.schema_error != null) {
                        message = "Schema unavailable or unsupported; all document mutations disabled.";
                    } else {
                        edit_operation = if (rl.isKeyPressed(.n)) .create else if (rl.isKeyPressed(.delete)) .delete else .replace;
                        if (edit_operation == .create or selected < value.records.len) {
                            if (edit_operation == .delete) {
                                modal = .delete_confirm;
                            } else {
                                var arena = std.heap.ArenaAllocator.init(allocator);
                                defer arena.deinit();
                                const doc = if (edit_operation == .create) null else try document.decode(arena.allocator(), value.records[selected]);
                                draft = schema_editor.Editor.init(allocator, value.schema_json.?, if (doc) |d| d.body else null) catch |err| blk: {
                                    message = std.fmt.bufPrintZ(&error_buffer, "Editor disabled: {s}", .{@errorName(err)}) catch "Editor disabled";
                                    break :blk null;
                                };
                                if (draft != null) modal = .document;
                            }
                        }
                    }
                }
                while (rl.getCharPressed() != 0) {}
            } else if (rl.isKeyPressed(.escape)) {
                if (draft) |*value| value.deinit();
                draft = null;
                modal = null;
            } else {
                if (modal == .document) {
                    if (rl.isKeyPressed(.tab)) draft.?.advance();
                    if (rl.isKeyPressed(.f8)) draft.?.cyclePresence();
                    if (draft.?.current()) |field| {
                        if (rl.isKeyPressed(.f10)) {
                            field.text.clear();
                            field.presence = .value;
                        }
                        if (rl.isKeyPressed(.f9) and field.spec.primitive == .boolean) {
                            const yes = std.mem.eql(u8, field.text.bytes(), "true");
                            field.text.clear();
                            _ = try field.text.insert(if (yes) "false" else "true");
                            field.presence = .value;
                        }
                        const before = field.text.len;
                        const changed = readInput(&field.text) catch |err| blk: {
                            message = std.fmt.bufPrintZ(&error_buffer, "Input unchanged: {s}", .{@errorName(err)}) catch "Invalid input";
                            break :blk false;
                        };
                        if (changed or field.text.len != before) field.presence = .value;
                    }
                } else if (modal != .delete_confirm) {
                    _ = readInput(&input) catch |err| blk: {
                        message = std.fmt.bufPrintZ(&error_buffer, "Input unchanged: {s}", .{@errorName(err)}) catch "Invalid input";
                        break :blk false;
                    };
                }
                if (rl.isKeyPressed(.enter)) submit: {
                    if (modal == .collection or modal == .schema_collection) {
                        wire.validateIdentifier(input.bytes()) catch {
                            message = "Invalid collection identifier";
                            break :submit;
                        };
                        if (input.len > 160) {
                            message = "Collection exceeds 160 bytes";
                            break :submit;
                        }
                        if (modal == .schema_collection) {
                            schema_name.clear();
                            _ = try schema_name.insert(input.bytes());
                            input.clear();
                            modal = .schema_json;
                            message = "Paste canonical schema JSON; Enter validates and creates.";
                        } else {
                            requested.clear();
                            _ = try requested.insert(input.bytes());
                            worker.start(expected_store, branches.panel.active, requested.bytes()) catch {
                                message = "Cannot start collection read";
                                break :submit;
                            };
                            busy = true;
                            ready = false;
                            modal = null;
                            message = "Loading collection...";
                        }
                        break :submit;
                    }
                    var arena = std.heap.ArenaAllocator.init(allocator);
                    defer arena.deinit();
                    var request_id: [16]u8 = undefined;
                    try init.io.randomSecure(&request_id);
                    const new_id = std.fmt.bytesToHex(request_id, .lower);
                    pending = prepareModal(allocator, arena.allocator(), snapshot.?, modal.?, &draft, edit_operation, collection.bytes(), schema_name.bytes(), input.bytes(), selected, request_id, &new_id) catch |err| blk: {
                        message = std.fmt.bufPrintZ(&error_buffer, "Invalid edit: {s}; draft retained", .{@errorName(err)}) catch "Invalid edit; draft retained";
                        break :blk null;
                    };
                    if (pending != null) {
                        if (draft) |*value| value.deinit();
                        draft = null;
                        modal = null;
                        writer.start(&pending.?) catch |err| {
                            message = std.fmt.bufPrintZ(&error_buffer, "Not sent: {s}. R retries same request.", .{@errorName(err)}) catch "Not sent; R retries.";
                            ready = false;
                            continue;
                        };
                        writing = true;
                        ready = false;
                        receipt = null;
                        message = "Committing; retaining request identity...";
                    }
                }
            }
        }
        if (modal == null) {
            if (rl.isKeyPressed(.f4)) lens = .floor;
            if (rl.isKeyPressed(.f5)) lens = .world;
            if (rl.isKeyPressed(.f6)) lens = .record;
        }
        const overlay: Overlay = .{ .proposals = if (proposals.panel.visible) &proposals else null, .wallet = if (wallet.panel.visible) &wallet else null, .mandates = if (mandates.panel.visible) &mandates else null, .compass = if (compass.panel.visible) &compass else null, .branches = if (branches.panel.visible) &branches else null, .sky = if (sky.panel.visible) &sky.panel else null, .panel = if (panel) |*p| p else null, .message = if (proposals.panel.visible and pending == null) proposals.message else if (wallet.panel.visible and pending == null) wallet.message else if (mandates.panel.visible and pending == null) mandates.message else if (compass.panel.visible and pending == null) compass.message else message, .modal = modal, .draft = if (draft) |*d| d else null, .text = input.bytes(), .receipt = receipt };
        if (snapshot) |value| {
            if (!proposals.panel.visible and !wallet.panel.visible and !mandates.panel.visible and !compass.panel.visible and !branches.panel.visible and !sky.panel.visible and panel == null and modal == null and rl.isKeyPressed(.down) and selected + 1 < value.records.len) selected += 1;
            if (!proposals.panel.visible and !wallet.panel.visible and !mandates.panel.visible and !compass.panel.visible and !branches.panel.visible and !sky.panel.visible and panel == null and modal == null and rl.isKeyPressed(.up) and selected > 0) selected -= 1;
            var arena = std.heap.ArenaAllocator.init(allocator);
            defer arena.deinit();
            const id = if (value.records.len > selected) (try document.decode(arena.allocator(), value.records[selected])).header.id else null;
            var packet: contracts.ViewPacket = .{ .stamp = value.stamp, .generation = 1, .records = value.records, .selected_id = id, .diagnostics = &.{} };
            if (!proposals.panel.visible and !wallet.panel.visible and !mandates.panel.visible and !compass.panel.visible and !branches.panel.visible and !sky.panel.visible and panel == null and modal == null and rl.isMouseButtonPressed(.left)) {
                const mouse = rl.getMousePosition();
                if (lens == .world) {
                    if (pickRecord(allocator, packet, mouse)) |index| selected = index;
                } else if (lens == .floor and mouse.x >= 42 and mouse.x <= 720 and mouse.y >= 170 and mouse.y < 602) {
                    const index: usize = @intFromFloat((mouse.y - 170) / 72);
                    if (index < value.records.len) selected = index;
                }
            }
            packet.selected_id = if (value.records.len > selected) (try document.decode(arena.allocator(), value.records[selected])).header.id else null;
            switch (lens) {
                .floor => drawFloor(&painter, allocator, "service", collection.bytes(), value.records, selected, packet, overlay),
                .world => drawWorld(&painter, allocator, collection.bytes(), packet, overlay),
                .record => drawRecord(&painter, allocator, collection.bytes(), packet, overlay),
            }
        } else {
            rl.beginDrawing();
            rl.clearBackground(.{ .r = 14, .g = 24, .b = 34, .a = 255 });
            painter.draw("RURAL / SERVICE", 40, 40, 36, .ray_white);
            painter.draw("C collection / F1 projects / F2 tasks / F3 notes / R retry", 42, 100, 20, .sky_blue);
            drawNotice(&painter, overlay);
            rl.endDrawing();
        }
        const visible_applied = std.Io.Clock.Timestamp.now(init.io, .awake);
        telemetry.sink().record(telemetry.sink().context, .{
            .input_started_ns = @intCast(frame_started.raw.nanoseconds),
            .visible_applied_ns = @intCast(visible_applied.raw.nanoseconds),
            .frame_duration_ns = @intCast(frame_started.durationTo(visible_applied).raw.nanoseconds),
        });
        rendered_frames +|= 1;
        if (rl.isKeyPressed(.f7) or rendered_frames == 240 or (rendered_frames > 240 and rendered_frames % 120 == 0)) {
            writeTelemetry(allocator, init.io, telemetry_path, &telemetry) catch {};
        }
    }
    writeTelemetry(allocator, init.io, telemetry_path, &telemetry) catch {};
}

fn prepareModal(a: std.mem.Allocator, scratch: std.mem.Allocator, snapshot: service_view.Snapshot, modal: Modal, draft: *?schema_editor.Editor, operation: mutation.Operation, collection: []const u8, schema_name: []const u8, input: []const u8, selected: usize, request_id: [16]u8, new_id: []const u8) !mutation.Command {
    if (modal == .schema_json) {
        const definition = try schema_editor.parseDefinition(scratch, input);
        return mutation.prepareSchema(a, snapshot.stamp, .{ .receipt_epoch = snapshot.receipt_epoch orelse return error.ReceiptEpochUnavailable, .request_id = request_id }, schema_name, definition);
    }
    const doc = if (operation == .create) null else try document.decode(scratch, snapshot.records[selected]);
    const values: schema_editor.Values = if (operation == .delete) .{ .body_or_set = .null, .unset = &.{} } else try draft.*.?.values(scratch);
    return mutation.prepareDocument(a, snapshot.stamp, .{ .receipt_epoch = snapshot.receipt_epoch orelse return error.ReceiptEpochUnavailable, .request_id = request_id }, operation, collection, if (doc) |d| d.header.id else new_id, values.body_or_set, values.unset, if (doc) |d| d.header.revision else null);
}

fn readInput(buffer: *text_input.Buffer) !bool {
    const shortcut = rl.isKeyDown(.left_super) or rl.isKeyDown(.right_super) or rl.isKeyDown(.left_control) or rl.isKeyDown(.right_control);
    const clipboard: ?[]const u8 = if (shortcut and rl.isKeyPressed(.v)) rl.getClipboardText() else null;
    var typed_storage: [256]u8 = undefined;
    var typed = text_input.Buffer.init(&typed_storage);
    var overflow = false;
    var codepoint = rl.getCharPressed();
    while (codepoint != 0) : (codepoint = rl.getCharPressed()) {
        if (!shortcut and codepoint >= 32 and codepoint <= 0x10ffff) {
            var encoded: [4]u8 = undefined;
            const len = std.unicode.utf8Encode(@intCast(codepoint), &encoded) catch continue;
            if (!(try typed.insert(encoded[0..len]))) overflow = true;
        }
    }
    if (overflow) return error.InputTooLarge;
    const erase = rl.isKeyPressed(.backspace);
    return (try buffer.applyFrameChanged(typed.bytes(), clipboard, shortcut, erase)) orelse error.InputTooLarge;
}

const Overlay = struct { proposals: ?*const proposal_native.State = null, wallet: ?*const wallet_native.State = null, mandates: ?*const mandate_native.State = null, compass: ?*const compass_native.State = null, branches: ?*const BranchState = null, sky: ?*sky_ui.Panel = null, panel: ?*relation_ui.Panel = null, message: [:0]const u8, modal: ?Modal = null, draft: ?*schema_editor.Editor = null, text: []const u8 = "", receipt: ?mutation.Receipt = null };
fn drawNotice(painter: *const Painter, overlay: Overlay) void {
    rl.drawRectangle(0, rl.getScreenHeight() - 30, rl.getScreenWidth(), 30, .{ .r = 50, .g = 40, .b = 25, .a = 255 });
    painter.draw(overlay.message, 16, rl.getScreenHeight() - 23, 15, .gold);
    if (overlay.receipt) |receipt| {
        var buffer: [160:0]u8 = undefined;
        const label = std.fmt.bufPrintZ(&buffer, "Receipt {x} / head {d} / replay {any}", .{ receipt.request_id, receipt.committed_head, receipt.replayed }) catch return;
        rl.drawRectangle(30, 125, rl.getScreenWidth() - 60, 26, .{ .r = 14, .g = 24, .b = 34, .a = 255 });
        painter.draw(label, 42, 129, 15, .light_gray);
    }
    if (overlay.proposals) |p| p.draw(painter);
    if (overlay.wallet) |p| p.draw(painter);
    if (overlay.mandates) |p| p.draw(painter);
    if (overlay.compass) |p| p.draw(painter);
    if (overlay.branches) |p| drawBranches(painter, p);
    if (overlay.sky) |p| drawSky(painter, p);
    if (overlay.panel) |p| drawRelations(painter, p);
    const modal = overlay.modal orelse return;
    const x: i32 = 80;
    const y: i32 = 180;
    rl.drawRectangle(x, y, 1020, 440, .{ .r = 45, .g = 55, .b = 70, .a = 255 });
    painter.draw(switch (modal) {
        .collection => "Collection identifier",
        .schema_collection => "New collection identifier",
        .schema_json => "Schema JSON (64 KiB maximum; clipboard paste)",
        .document => "Schema fields (4096 UTF-8 bytes per field)",
        .delete_confirm => "Delete selected record? Enter confirms / Escape cancels",
    }, x + 20, y + 15, 22, .gold);
    if (modal == .document) {
        const draft = overlay.draft.?;
        const first = draft.selected / 6 * 6;
        const last = @min(first + 6, draft.fields.len);
        for (draft.fields[first..last], first..) |field, i| {
            var label: [600:0]u8 = undefined;
            const text = std.fmt.bufPrintZ(&label, "{d}. {s} [{s}{s}{s}] {s}: {s}", .{ i + 1, field.spec.name, @tagName(field.spec.primitive), if (field.spec.required) " required" else "", if (field.spec.nullable) " nullable" else "", @tagName(field.presence), preview(field.text.bytes(), 100) }) catch "Field preview too long";
            painter.draw(text, x + 20, y + 70 + @as(i32, @intCast(i - first)) * 43, 16, if (i == draft.selected) .gold else .ray_white);
        }
        painter.draw("Tab next / F8 absent-value-null / F9 boolean / F10 clear field", x + 20, y + 345, 17, .sky_blue);
    } else if (modal != .delete_confirm) {
        var label: [600:0]u8 = undefined;
        const text = std.fmt.bufPrintZ(&label, "{s}", .{preview(overlay.text, 150)}) catch "Preview unavailable";
        painter.draw(text, x + 20, y + 85, 18, .ray_white);
    }
    painter.draw("Enter submits / Escape cancels / Backspace edits / Cmd+V paste", x + 20, y + 390, 17, .sky_blue);
}
fn preview(bytes: []const u8, max: usize) []const u8 {
    return relation_ui.preview(bytes, max);
}

fn drawRelations(painter: *const Painter, panel: *const relation_ui.Panel) void {
    rl.drawRectangle(30, 160, 1120, 470, .{ .r = 28, .g = 39, .b = 55, .a = 255 });
    var heading: [512:0]u8 = undefined;
    painter.draw(std.fmt.bufPrintZ(&heading, "Outgoing: {s} / {s}", .{ panel.source, if (panel.fresh) "current" else "stale / writes disabled" }) catch "Outgoing relations", 48, 176, 18, .gold);
    if (panel.mode == .create) {
        painter.draw("New relation / Tab field / Enter submit / Escape cancel", 48, 212, 20, .sky_blue);
        const labels = [_][]const u8{ "Destination document/collection/id", "Kind (160 bytes)", "Properties JSON object (4096 bytes)" };
        for (labels, 0..) |label, i| {
            const y: i32 = 258 + @as(i32, @intCast(i)) * 94;
            var line: [2500:0]u8 = undefined;
            painter.draw(std.fmt.bufPrintZ(&line, "{s}{s}", .{ if (panel.focus == i) "> " else "  ", label }) catch "Field", 48, y, 18, .sky_blue);
            painter.draw(relation_ui.display(&line, preview(panel.text(i), 400)) catch "Value too long to display", 64, y + 30, 17, .ray_white);
        }
    } else if (panel.mode == .delete_confirm) {
        painter.draw("Delete selected authoritative relation? Enter confirms / Escape cancels", 48, 230, 20, .gold);
        if (panel.snapshot) |s| if (panel.selected < s.edges.len) {
            var identity: [1024]u8 = undefined;
            const quoted = relation_ui.display(&identity, s.edges[panel.selected].id) catch "Identity unavailable";
            // At most 160 graph bytes -> 962 quoted bytes; wrap without truncation.
            var offset: usize = 0;
            var row: i32 = 0;
            while (offset < quoted.len) : (row += 1) {
                const part = preview(quoted[offset..], 100);
                var line: [110:0]u8 = undefined;
                painter.draw(std.fmt.bufPrintZ(&line, "{s}", .{part}) catch "Identity unavailable", 48, 280 + row * 26, 15, .ray_white);
                offset += part.len;
            }
        };
    } else {
        painter.draw("N create / Delete selected edge / Up Down / R refresh / Escape close", 48, 212, 18, .sky_blue);
        if (panel.snapshot) |s| {
            const first = (panel.selected / 5) * 5;
            for (s.edges[first..@min(first + 5, s.edges.len)], first..) |edge, i| {
                const y: i32 = 258 + @as(i32, @intCast(i - first)) * 62;
                var line: [2100:0]u8 = undefined;
                var kind: [1024]u8 = undefined;
                var target: [1024]u8 = undefined;
                var identity: [1024]u8 = undefined;
                const quoted_kind = relation_ui.display(&kind, edge.kind) catch "Invalid kind";
                const quoted_target = relation_ui.display(&target, edge.to) catch "Invalid destination";
                const quoted_id = relation_ui.display(&identity, edge.id) catch "Invalid identity";
                painter.draw(std.fmt.bufPrintZ(&line, "{s}{s} -> {s}", .{ if (i == panel.selected) "> " else "  ", quoted_kind, quoted_target }) catch "Relation", 48, y, 18, if (i == panel.selected) .gold else .ray_white);
                painter.draw(std.fmt.bufPrintZ(&line, "id: {s}", .{quoted_id}) catch "Identity", 64, y + 26, 15, .light_gray);
            }
            if (s.edges.len == 0) painter.draw("No outgoing relations.", 48, 268, 20, .light_gray);
        }
    }
}

const SkyState = struct {
    panel: sky_ui.Panel = .{},
    worker: service_worker.Worker,
    busy: bool = false,
    generation: u64 = 0,
    next_refresh: i96 = 0,
    error_buffer: [180:0]u8 = undefined,
    fn init(a: std.mem.Allocator, io: std.Io, directory: []const u8) !SkyState {
        return .{ .worker = try service_worker.Worker.init(a, io, directory) };
    }
    fn deinit(self: *SkyState) void {
        self.worker.deinit();
        self.panel.deinit();
    }
    fn failed(self: *SkyState, err: anyerror) void {
        self.panel.historical = true;
        self.panel.message = std.fmt.bufPrintZ(&self.error_buffer, "Sky historical/unavailable: {s}. R refreshes same store.", .{@errorName(err)}) catch "Sky unavailable; R refreshes.";
    }
    fn frame(self: *SkyState, a: std.mem.Allocator, io: std.Io, expected: *?[16]u8, controls: bool) !void {
        const now = std.Io.Clock.Timestamp.now(io, .awake).raw.nanoseconds;
        if (controls and rl.isKeyPressed(.k)) {
            if (self.panel.visible) self.panel.close() else self.panel.open();
        }
        if (self.panel.visible and controls) {
            if (rl.isKeyPressed(.escape)) self.panel.close() else {
                if (rl.isKeyPressed(.tab)) self.panel.focus = (self.panel.focus + 1) % 3;
                if (rl.isKeyPressed(.left) or rl.isKeyPressed(.up)) self.panel.cycle(-1);
                if (rl.isKeyPressed(.right) or rl.isKeyPressed(.down)) self.panel.cycle(1);
                if (rl.isKeyPressed(.enter)) self.panel.apply();
                if (rl.isKeyPressed(.r)) self.panel.refresh();
            }
        }
        self.panel.tick(now);
        if (self.busy) {
            const result = self.worker.poll() catch |err| blk: {
                self.busy = false;
                if (self.panel.accepts(self.generation)) self.failed(err);
                self.next_refresh = now + sky_ui.refresh_ns;
                break :blk null;
            };
            if (result) |received| {
                self.busy = false;
                if (!self.panel.accepts(self.generation)) {
                    var discarded = received;
                    discarded.deinit(a);
                } else switch (received) {
                    .sky_catalog => |value| {
                        sky_ui.pinStore(expected, value.stamp.store_id) catch |err| {
                            var rejected = value;
                            rejected.deinit();
                            self.failed(err);
                            return;
                        };
                        self.panel.acceptCatalog(value);
                    },
                    .sky_analytics => |value| {
                        sky_ui.pinStore(expected, value.stamp.store_id) catch |err| {
                            var rejected = value;
                            rejected.deinit();
                            self.failed(err);
                            return;
                        };
                        self.panel.acceptSnapshot(value, now) catch |err| {
                            var rejected = value;
                            rejected.deinit();
                            self.failed(err);
                            return;
                        };
                    },
                    else => {
                        var discarded = received;
                        discarded.deinit(a);
                        self.failed(error.UnexpectedSkyResult);
                    },
                }
            }
        }
        if (!self.panel.visible) return;
        if (!self.busy and self.panel.requested == .none and !self.panel.dirty and now >= self.next_refresh) self.panel.refresh();
        if (self.busy or self.panel.requested == .none) return;
        const job = self.panel.requested;
        self.panel.requested = .none;
        self.generation = self.panel.generation;
        self.next_refresh = now + sky_ui.refresh_ns;
        if (job == .catalog) {
            self.worker.startSkyCatalog(expected.*) catch |err| {
                self.failed(err);
                return;
            };
        } else {
            var arena = std.heap.ArenaAllocator.init(a);
            defer arena.deinit();
            const real = std.Io.Clock.Timestamp.now(io, .real).raw.toMilliseconds();
            const time = std.math.cast(i64, real) orelse {
                self.failed(error.Overflow);
                return;
            };
            const query = self.panel.query(arena.allocator(), time) catch |err| {
                self.failed(err);
                return;
            };
            self.worker.startSkyAnalytics(expected.* orelse {
                self.failed(error.NoStoreIdentity);
                return;
            }, query) catch |err| {
                self.failed(err);
                return;
            };
        }
        self.busy = true;
    }
};

fn drawSky(painter: *const Painter, panel: *const sky_ui.Panel) void {
    rl.drawRectangle(30, 152, 1120, 494, .{ .r = 24, .g = 37, .b = 53, .a = 255 });
    skyText(painter, "SKY / exact captured analytics", 48, 166, 24, .gold);
    skyText(painter, "Tab field / arrows choose / Enter apply / R refresh / K or Escape close", 48, 201, 17, .sky_blue);
    var line: [2500:0]u8 = undefined;
    var label: [1024]u8 = undefined;
    if (panel.catalog) |c| {
        if (panel.metric < c.config.metrics.count) {
            const m = c.config.metrics.entries[panel.metric];
            const escaped = sky_ui.label(&label, m.id, 48) catch "Unavailable";
            skyText(painter, std.fmt.bufPrintZ(&line, "{s}Metric {s} / version {d}", .{ if (panel.focus == 0) "> " else "", escaped, m.version }) catch "Metric", 48, 236, 18, .ray_white);
        }
        if (panel.island < panel.island_count) {
            const escaped = sky_ui.label(&label, panel.islands[panel.island], 48) catch "Unavailable";
            skyText(painter, std.fmt.bufPrintZ(&line, "{s}Island {s}", .{ if (panel.focus == 1) "> " else "", escaped }) catch "Island", 48, 266, 18, .ray_white);
        }
    }
    skyText(painter, std.fmt.bufPrintZ(&line, "{s}Rolling window: {s}", .{ if (panel.focus == 2) "> " else "", if (panel.day) "24 hours" else "60 minutes" }) catch "Window", 48, 296, 18, .ray_white);
    if (panel.snapshot) |s| {
        skyText(painter, if (panel.historical) "HISTORICAL CAPTURE / selection, expiry or connection changed" else "CURRENT CAPTURE / refresh every 30 seconds", 48, 334, 18, if (panel.historical) .orange else .green);
        skyText(painter, std.fmt.bufPrintZ(&line, "Exact value: {d}", .{s.summary.value}) catch "Value", 48, 368, 28, .gold);
        const metric = sky_ui.label(&label, s.query.metric_id, 24) catch "Unavailable";
        var island_buffer: [1024]u8 = undefined;
        const island = sky_ui.label(&island_buffer, s.query.island_id, 24) catch "Unavailable";
        skyText(painter, std.fmt.bufPrintZ(&line, "Captured metric {s} / v{d} / island {s}", .{ metric, s.query.metric_version, island }) catch "Captured selection", 48, 410, 17, .ray_white);
        if (s.summary.definition.unit) |u| {
            const asset = sky_ui.label(&label, u.asset, 48) catch "Unavailable";
            skyText(painter, std.fmt.bufPrintZ(&line, "Aggregation {s} / asset {s} / scale {d} (integer units)", .{ @tagName(s.summary.definition.aggregation), asset, u.scale }) catch "Unit", 48, 436, 16, .ray_white);
        } else skyText(painter, std.fmt.bufPrintZ(&line, "Aggregation {s} / no asset", .{@tagName(s.summary.definition.aggregation)}) catch "Aggregation", 48, 436, 16, .ray_white);
        skyText(painter, std.fmt.bufPrintZ(&line, "UTC ms [{d}, {d}) / as_of {d} (window provenance)", .{ s.query.start_ms, s.query.end_ms, s.query.as_of_ms }) catch "Window", 48, 462, 16, .light_gray);
        skyText(painter, std.fmt.bufPrintZ(&line, "Main {d} / control {d} / observed {d} / processed {d}", .{ s.summary.main_head, s.summary.control_head, s.summary.observed_sequence, s.summary.processed_position }) catch "Positions", 48, 488, 16, .light_gray);
        skyText(painter, std.fmt.bufPrintZ(&line, "Observed sources {d}/{d} / all configured island sources; coverage only, not a filter", .{ s.summary.coverage.covered_sources, s.summary.coverage.expected_sources }) catch "Observed coverage", 48, 514, 16, .sky_blue);
    } else skyText(painter, "No successful capture yet. No synthetic zero is shown.", 48, 368, 20, .light_gray);
    skyText(painter, "External completeness UNKNOWN. Missing observations do not prove no events.", 48, 554, 17, .orange);
    skyText(painter, panel.message, 48, 594, 16, .gold);
}

fn skyText(painter: *const Painter, text: [:0]const u8, x: i32, y: i32, size: i32, color: rl.Color) void {
    const width: f32 = @floatFromInt(@max(80, @min(1060, rl.getScreenWidth() - x - 40)));
    if (rl.measureTextEx(painter.font, text, @floatFromInt(size), 1).x <= width) {
        painter.draw(text, x, y, size, color);
        return;
    }
    var storage: [2500:0]u8 = undefined;
    var end = text.len;
    while (end > 0) {
        end = preview(text, end - 1).len;
        const fitted = std.fmt.bufPrintZ(&storage, "{s}... [truncated]", .{text[0..end]}) catch continue;
        if (rl.measureTextEx(painter.font, fitted, @floatFromInt(size), 1).x <= width) {
            painter.draw(fitted, x, y, size, color);
            return;
        }
    }
}

const BranchState = struct {
    panel: branch_ui.Panel = .{},
    merge_panel: merge_ui.Panel = .{},
    merge_job: bool = false,
    worker: service_worker.Worker,
    busy: bool = false,
    generation: u64 = 0,
    text: [20]u8 = undefined,
    length: usize = 0,
    message: [:0]const u8 = "B branches / Enter switch / F fork active / Delete drop active / R refresh",
    const Action = union(enum) { none, switched, fork: u64, drop, merge };
    fn init(a: std.mem.Allocator, io: std.Io, directory: []const u8) !BranchState {
        return .{ .worker = try service_worker.Worker.init(a, io, directory) };
    }
    fn deinit(self: *BranchState) void {
        self.worker.deinit();
        self.panel.deinit();
        self.merge_panel.deinit();
    }
    fn frame(self: *BranchState, a: std.mem.Allocator, expected: *?[16]u8, controls: bool, blocked: bool, fresh: bool, document_stamp: ?contracts.ViewStamp, collection: []const u8) !Action {
        if (controls and rl.isKeyPressed(.b)) {
            if (self.panel.visible) {
                self.panel.close();
                self.merge_panel.close();
            } else self.panel.open();
        }
        if (self.busy) {
            const result = self.worker.poll() catch blk: {
                self.busy = false;
                if (self.merge_job) self.merge_panel.invalidate();
                self.message = "Read unavailable; retained data historical. Escape then M explicitly recomputes.";
                break :blk null;
            };
            if (result) |received| {
                self.busy = false;
                if (if (self.merge_job) !self.merge_panel.accepts(self.generation) else !self.panel.accepts(self.generation)) {
                    var discarded = received;
                    discarded.deinit(a);
                } else switch (received) {
                    .merge => |value| {
                        sky_ui.pinStore(expected, value.stamp.store_id) catch {
                            var rejected = value;
                            rejected.deinit();
                            self.merge_panel.invalidate();
                            self.message = "Foreign comparison rejected.";
                            return .none;
                        };
                        self.merge_panel.accept(self.generation, value) catch {
                            var rejected = value;
                            rejected.deinit();
                            self.merge_panel.invalidate();
                            self.message = "Stale comparison rejected.";
                            return .none;
                        };
                        self.message = "Captured comparison / 1 base / 2 source / 3 target / Enter review confirmation";
                    },
                    .branches => |value| {
                        sky_ui.pinStore(expected, value.stamp.store_id) catch {
                            var rejected = value;
                            rejected.deinit();
                            self.message = "Foreign store rejected; pin unchanged.";
                            return .none;
                        };
                        self.panel.accept(value);
                        self.message = "Enter switches / M compares active source to highlighted ancestor / F fork / Delete drop";
                    },
                    else => {
                        var discarded = received;
                        discarded.deinit(a);
                    },
                }
            }
        }
        if (!self.panel.visible) return .none;
        if (self.merge_panel.mode != .closed) {
            if (rl.isKeyPressed(.escape)) {
                if (self.merge_panel.mode == .confirm) {
                    self.merge_panel.mode = .compare;
                    self.message = "Review choices; Enter opens target confirmation.";
                } else self.merge_panel.close();
                return .none;
            }
            if (self.merge_panel.mode == .compare) {
                if (self.merge_panel.snapshot) |value| {
                    if (rl.isKeyPressed(.up) and self.merge_panel.selected > 0) self.merge_panel.selected -= 1;
                    if (rl.isKeyPressed(.down) and self.merge_panel.selected + 1 < value.changes.len) self.merge_panel.selected += 1;
                }
                const choice: ?mutation.MergeChoice = if (rl.isKeyPressed(.one)) .base else if (rl.isKeyPressed(.two)) .source else if (rl.isKeyPressed(.three)) .target else null;
                if (choice) |value| {
                    if (self.merge_panel.choose(value)) |_| {
                        self.message = "Choice saved; choose every conflict, then Enter reviews target confirmation.";
                    } else |_| {
                        self.message = "Only conflicts take explicit choices; updates use source.";
                    }
                }
            }
            if (rl.isKeyPressed(.enter)) {
                const guard = self.mergeGuard(expected.*, document_stamp, collection, blocked or self.busy or !fresh);
                if (!self.merge_panel.ready(guard)) self.message = "Commit disabled: choose every conflict and recompare stale/deleted selections." else if (self.merge_panel.mode == .confirm) return .merge else {
                    try self.merge_panel.confirm(guard);
                    self.message = "Review the target below; Enter confirms commit, Escape returns to choices.";
                }
            }
            return .none;
        }
        if (self.panel.mode == .list and rl.isKeyPressed(.m)) {
            if (blocked or self.busy or !fresh or self.panel.activeDeleted() or document_stamp == null or self.panel.snapshot == null) {
                self.message = "Compare requires fresh active view, live inventory and no pending work.";
                return .none;
            }
            const query = merge_ui.queryFor(document_stamp.?, collection, &self.panel.snapshot.?, self.panel.selected) catch {
                self.message = "Highlight a distinct live ancestor of active source.";
                return .none;
            };
            try self.merge_panel.begin(query);
            self.merge_job = true;
            self.generation = self.merge_panel.generation;
            self.worker.startMerge(expected.*, self.merge_panel.query()) catch {
                self.merge_panel.invalidate();
                self.message = "Comparison not started; Escape then M retries.";
                return .none;
            };
            self.busy = true;
            self.message = "Comparing captured heads; Escape closes without waiting.";
            return .none;
        }
        if (rl.isKeyPressed(.escape)) {
            self.panel.close();
            return .none;
        }
        if (self.panel.mode == .list) {
            if (rl.isKeyPressed(.r)) self.panel.refresh();
            if (self.panel.snapshot) |s| {
                if (rl.isKeyPressed(.up) and self.panel.selected > 0) self.panel.selected -= 1;
                if (rl.isKeyPressed(.down) and self.panel.selected + 1 < s.entries.len) self.panel.selected += 1;
                if (rl.isKeyPressed(.enter)) {
                    _ = self.panel.choose(blocked) catch {
                        self.message = "Switch blocked: pending command or deleted row.";
                        return .none;
                    };
                    return .switched;
                }
            }
            if (rl.isKeyPressed(.f) or rl.isKeyPressed(.delete)) {
                if (blocked or !self.panel.canMutate(self.panel.active, fresh, blocked)) self.message = "Refresh active document view first; pending commands block fork/drop." else if (rl.isKeyPressed(.f)) {
                    self.panel.mode = .fork;
                    self.length = 0;
                } else if (self.panel.active >= 3) self.panel.mode = .drop else self.message = "Main cannot be dropped.";
            }
        } else {
            if (self.panel.mode == .fork) {
                var input = text_input.Buffer{ .storage = &self.text, .len = self.length };
                _ = readInput(&input) catch false;
                self.length = input.len;
            }
            if (rl.isKeyPressed(.enter) and self.panel.canMutate(self.panel.active, fresh, blocked)) {
                if (self.panel.mode == .drop) {
                    self.panel.mode = .list;
                    return .drop;
                }
                const target = branch_ui.Panel.target(self.text[0..self.length], self.panel.active) catch {
                    self.message = "Enter a canonical numeric branch ID >=3, different from active.";
                    return .none;
                };
                self.panel.mode = .list;
                return .{ .fork = target };
            }
        }
        if (!self.busy and self.panel.requested) {
            self.panel.requested = false;
            self.generation = self.panel.generation;
            self.merge_job = false;
            self.worker.startBranches(expected.*) catch {
                self.message = "Cannot start branch read; R retries.";
                return .none;
            };
            self.busy = true;
            self.message = "Loading inventory; retained rows are historical captured state.";
        }
        return .none;
    }
    fn mergeGuard(self: *const BranchState, store: ?[16]u8, stamp: ?contracts.ViewStamp, collection: []const u8, blocked: bool) merge_ui.Guard {
        var target_head: u64 = 0;
        var target_deleted = true;
        if (self.panel.snapshot) |inventory| for (inventory.entries) |entry| {
            if (entry.id == self.merge_panel.target) {
                target_head = entry.head;
                target_deleted = entry.deleted;
                break;
            }
        };
        return .{ .store = store, .source = self.panel.active, .source_head = if (stamp) |value| value.snapshot else 0, .target = self.merge_panel.target, .target_head = target_head, .collection = collection, .blocked = blocked or stamp == null or (stamp != null and stamp.?.branch_id != self.panel.active), .source_deleted = self.panel.activeDeleted(), .target_deleted = target_deleted };
    }
};
fn drawBranches(painter: *const Painter, state: *const BranchState) void {
    if (state.merge_panel.mode != .closed) {
        drawMerge(painter, state);
        return;
    }
    rl.drawRectangle(30, 150, rl.getScreenWidth() - 60, 480, .{ .r = 25, .g = 44, .b = 60, .a = 255 });
    var buffer: [300:0]u8 = undefined;
    painter.draw(std.fmt.bufPrintZ(&buffer, "BRANCHES / active document branch {d} / Sky remains main", .{state.panel.active}) catch return, 48, 168, 23, .gold);
    painter.draw(state.message, 48, 205, 16, .sky_blue);
    if (state.panel.mode == .fork) {
        painter.draw("Fork ACTIVE branch: type explicit numeric target, Enter confirms, Escape cancels", 48, 255, 18, .ray_white);
        painter.draw(std.fmt.bufPrintZ(&buffer, "Target: {s}", .{state.text[0..state.length]}) catch return, 48, 295, 22, .gold);
    } else if (state.panel.mode == .drop) {
        painter.draw(std.fmt.bufPrintZ(&buffer, "DROP ACTIVE branch {d}? Enter confirms; Escape cancels. Main selected after receipt.", .{state.panel.active}) catch return, 48, 255, 18, .gold);
    } else if (state.panel.snapshot) |s| {
        painter.draw(std.fmt.bufPrintZ(&buffer, "Captured inventory observed sequence {d}; live/deleted labels describe that capture", .{s.observed_sequence}) catch return, 48, 228, 14, .light_gray);
        const first = state.panel.selected / 9 * 9;
        const end = @min(s.entries.len, first + 9);
        for (s.entries[first..end], first..) |entry, i| {
            const label = std.fmt.bufPrintZ(&buffer, "{s} {d}  parent {d}  fork {d}  head {d}  records {d}  {s}", .{ if (i == state.panel.selected) ">" else " ", entry.id, entry.parent_id orelse 0, entry.base_head, entry.head, entry.record_count, if (entry.deleted) "DELETED" else "live" }) catch continue;
            skyText(painter, label, 48, 248 + @as(i32, @intCast(i - first)) * 34, 17, if (entry.id == state.panel.active) .gold else .ray_white);
        }
    }
    painter.draw("Escape closes immediately / pending commands retain their source and block switching", 48, 605, 15, .sky_blue);
}

fn drawMerge(painter: *const Painter, state: *const BranchState) void {
    const p = &state.merge_panel;
    rl.drawRectangle(30, 150, rl.getScreenWidth() - 60, 485, .{ .r = 25, .g = 44, .b = 60, .a = 255 });
    var buffer: [1200:0]u8 = undefined;
    skyText(painter, std.fmt.bufPrintZ(&buffer, "MERGE requested source {d} -> target {d} / active selection unchanged", .{ p.source, p.target }) catch return, 48, 165, 21, .gold);
    skyText(painter, state.message, 48, 197, 16, .sky_blue);
    if (p.mode == .loading) {
        painter.draw("Loading comparison... Escape returns to inventory / B closes", 48, 240, 18, .ray_white);
        return;
    }
    const snapshot = p.snapshot orelse {
        painter.draw("No usable comparison. Escape then M explicitly recomputes.", 48, 240, 18, .gold);
        return;
    };
    skyText(painter, std.fmt.bufPrintZ(&buffer, "Captured {s} / base {d} / source branch {d} head {d} / target branch {d} head {d}", .{ snapshot.query.collection, snapshot.base_head, snapshot.query.source_branch_id, snapshot.query.source_head, snapshot.query.target_branch_id, snapshot.query.target_head }) catch return, 48, 228, 17, .ray_white);
    const hash = std.fmt.bytesToHex(snapshot.plan_hash, .lower);
    skyText(painter, std.fmt.bufPrintZ(&buffer, "Plan {s}", .{hash}) catch return, 48, 254, 15, .light_gray);
    if (p.mode == .confirm) {
        skyText(painter, std.fmt.bufPrintZ(&buffer, "Confirm replacing selected bodies in TARGET branch {d}?", .{snapshot.query.target_branch_id}) catch return, 48, 315, 23, .gold);
        painter.draw("Enter commits / Escape returns to choices. Source remains active.", 48, 365, 19, .ray_white);
        painter.draw("Captured plan is revalidated by the service. No automatic rebase.", 48, 405, 17, .sky_blue);
        return;
    }
    if (p.mode == .stale) painter.draw("HISTORICAL / commit disabled / follow recovery instructions above", 48, 282, 17, .gold);
    if (snapshot.changes.len == 0) {
        painter.draw("No target-visible changes; commit disabled.", 48, 325, 20, .ray_white);
        return;
    }
    const change = snapshot.changes[p.selected];
    var escaped: [1000]u8 = undefined;
    const id = relation_ui.display(&escaped, change.id) catch "[invalid ID]";
    const decision = if (change.kind == .update) "automatic source update" else if (p.choices[p.selected]) |choice| @tagName(choice) else "UNRESOLVED";
    skyText(painter, std.fmt.bufPrintZ(&buffer, "{d}/{d} {s} / {s} / choice {s}", .{ p.selected + 1, snapshot.changes.len, id, @tagName(change.kind), decision }) catch return, 48, 315, 18, .gold);
    const bodies = [_]std.json.Value{ change.base_body, change.source_body, change.target_body };
    const names = [_][]const u8{ "BASE", "SOURCE", "TARGET" };
    for (bodies, names, 0..) |body, name, i| {
        var storage: [2048]u8 = undefined;
        var writer = std.Io.Writer.fixed(&storage);
        std.json.Stringify.value(body, .{}, &writer) catch {};
        const body_preview = relation_ui.preview(writer.buffered(), 800);
        const y = 370 + @as(i32, @intCast(i)) * 68;
        skyText(painter, std.fmt.bufPrintZ(&buffer, "{s} body preview (may be truncated)", .{name}) catch return, 48, y, 16, .sky_blue);
        skyText(painter, std.fmt.bufPrintZ(&buffer, "{s}", .{body_preview}) catch return, 48, y + 25, 16, .ray_white);
    }
    painter.draw("Up/down rows / 1 base / 2 source / 3 target / Enter review / Escape inventory / B close", 48, 610, 15, .sky_blue);
}
