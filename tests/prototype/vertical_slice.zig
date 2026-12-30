const std = @import("std");
const rural = @import("rural");

const Database = rural.database.Database;
const state = rural.state_engine;
const documents = rural.documents;

const project_schema = rural.document_schema.Definition{
    .id = "project",
    .version = 1,
    .fields = &.{.{ .name = "title", .primitive = .string, .required = true, .unique = true, .max_len = 80 }},
};

fn write(id: u8, head: u64, collection: []const u8, record_id: []const u8, body: []const u8) documents.Write {
    return .{
        .request_id = .{id} ** 16,
        .branch_id = 1,
        .expected_head = head,
        .collection = collection,
        .id = record_id,
        .schema = project_schema,
        .owner_id = "local-owner",
        .scope_id = "main-floor",
        .body_json = body,
    };
}

test "vertical slice persists project task note and produces a shared view packet" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const options: rural.database.Options = .{ .journal = .{ .max_payload = 1024 * 1024, .max_log_bytes = 4 * 1024 * 1024 } };
    var database = try Database.open(std.testing.allocator, std.testing.io, tmp.dir, "vertical", options);
    defer database.close();
    var service = rural.service_wiring.LocalDocumentService.init(std.testing.allocator, &database);

    const initial_status = try database.status();
    const namespace: documents.Namespace = .{ .incarnation = initial_status.store_id, .receipt_epoch = initial_status.receipt_epoch };

    _ = try service.create(namespace, write(1, 0, "projects", "river", "{\"title\":\"RIVER\"}"));
    _ = try service.create(namespace, write(2, 1, "tasks", "native-window", "{\"title\":\"Render durable records\"}"));
    _ = try service.replace(namespace, .{ .request_id = .{3} ** 16, .branch_id = 1, .expected_head = 2, .expected_revision = 1, .collection = "tasks", .id = "native-window", .schema = project_schema, .owner_id = "local-owner", .scope_id = "main-floor", .body_json = "{\"title\":\"Inspect edited durable record\"}" });
    _ = try service.create(namespace, write(4, 3, "notes", "receipt", "{\"title\":\"Receipt survives restart\"}"));
    const relation = try service.createRelation(namespace, .{5} ** 16, 1, 4, .{ .id = "river-window", .from = "document/projects/river", .to = "document/tasks/native-window", .kind = "contains" });
    try std.testing.expectEqual(@as(u64, 5), relation.head);
    const deleted = try service.delete(namespace, write(6, 5, "notes", "receipt", "{\"title\":\"Receipt survives restart\"}"));
    try std.testing.expectEqual(@as(u64, 6), deleted.receipt.head);

    var project_records = std.array_list.Managed([]u8).init(std.testing.allocator);
    defer {
        for (project_records.items) |item| std.testing.allocator.free(item);
        project_records.deinit();
    }
    try service.list(1, "projects", &project_records);
    const status = try database.status();
    const packet: rural.product_contracts.ViewPacket = .{
        .stamp = .{ .store_id = status.store_id, .branch_id = 1, .snapshot = status.sequence, .schema_version = 1, .metric_version = 1, .authority_epoch = status.context.authorization_epoch, .coverage_position = status.sequence },
        .generation = 1,
        .selected_id = "river",
        .records = project_records.items,
        .diagnostics = &.{},
    };
    var lens = try rural.visual_record_lens.build(std.testing.allocator, packet);
    defer lens.deinit(std.testing.allocator);
    try std.testing.expectEqual(@as(usize, 1), lens.records.len);
    try std.testing.expectEqualStrings("river", lens.records[0].id);

    var task_records = std.array_list.Managed([]u8).init(std.testing.allocator);
    defer {
        for (task_records.items) |item| std.testing.allocator.free(item);
        task_records.deinit();
    }
    try service.list(1, "tasks", &task_records);
    const task_packet = rural.product_contracts.ViewPacket{
        .stamp = packet.stamp,
        .generation = 2,
        .selected_id = "native-window",
        .records = task_records.items,
        .diagnostics = &.{},
    };
    var floor = try rural.visual_render2d.build(std.testing.allocator, task_packet, 1180, 720);
    defer floor.deinit(std.testing.allocator);
    var world = try rural.visual_lens3d.build(std.testing.allocator, task_packet);
    defer world.deinit(std.testing.allocator);
    var record = try rural.visual_record_lens.build(std.testing.allocator, task_packet);
    defer record.deinit(std.testing.allocator);
    try std.testing.expectEqualStrings("native-window", floor.cards[0].id);
    try std.testing.expectEqualStrings(floor.cards[0].id, world.nodes[0].id);
    try std.testing.expectEqualStrings(world.nodes[0].id, record.selected().?.id);
    try std.testing.expectEqual(@as(u64, 2), world.nodes[0].revision);
    try std.testing.expectEqual(@as(u64, 2), record.selected().?.revision);
    database.close();

    var reopened = try Database.open(std.testing.allocator, std.testing.io, tmp.dir, "vertical", options);
    defer reopened.close();
    var reopened_service = rural.service_wiring.LocalDocumentService.init(std.testing.allocator, &reopened);
    const stored = (try reopened_service.get(1, "projects", "river")).?;
    defer std.testing.allocator.free(stored);
    try std.testing.expect(std.mem.indexOf(u8, stored, "RIVER") != null);
    const edited_task = (try reopened_service.get(1, "tasks", "native-window")).?;
    defer std.testing.allocator.free(edited_task);
    var task_arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer task_arena.deinit();
    const decoded_task = try rural.document.decode(task_arena.allocator(), edited_task);
    try std.testing.expectEqualStrings("local-owner", decoded_task.header.owner_id);
    try std.testing.expectEqualStrings("main-floor", decoded_task.header.scope_id);
    try std.testing.expectEqual(@as(u64, 2), decoded_task.header.revision);
    try std.testing.expectEqualStrings("Inspect edited durable record", decoded_task.body.object.get("title").?.string);
    const deleted_note = try reopened_service.get(1, "notes", "receipt");
    defer if (deleted_note) |value| std.testing.allocator.free(value);
    var deleted_arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer deleted_arena.deinit();
    try std.testing.expect(deleted_note == null);
    // Public reads hide deletion; storage still retains its durable tombstone.
    var deletion_snapshot = try reopened.snapshot(1, (try reopened.status()).context);
    defer deletion_snapshot.deinit();
    const tombstone = deletion_snapshot.get("document/notes/receipt").?;
    const decoded_deleted = try rural.document.decode(deleted_arena.allocator(), tombstone);
    try std.testing.expect(decoded_deleted.header.deleted);
    var listed_notes = std.array_list.Managed([]u8).init(std.testing.allocator);
    defer {
        for (listed_notes.items) |item| std.testing.allocator.free(item);
        listed_notes.deinit();
    }
    try reopened_service.list(1, "notes", &listed_notes);
    try std.testing.expectEqual(@as(usize, 0), listed_notes.items.len);
    _ = state;
}
