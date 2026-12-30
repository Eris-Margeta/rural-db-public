//! Directory-edition CRUD, query, branch, and backup walk. No listener.
//! Main-file edition, acceptance, and measurement are not claimed.
//! A returned receipt may be committed or replayed for these exact request
//! bytes, including the fresh-directory heads below. A different head is a
//! different command and is not a replay of this walk.
const std = @import("std");
const rural = @import("rural");
const embedded = rural.embedded;
const state = rural.state_engine;
const documents = rural.documents;
const group = rural.database.commit_group;

const options: rural.database.Options = .{ .journal = .{ .max_payload = 1024 * 1024, .max_log_bytes = 8 * 1024 * 1024 } };
const definition: rural.document_schema.Definition = .{
    .id = "note",
    .version = 1,
    .fields = &.{.{ .name = "title", .primitive = .string, .required = true, .max_len = 80 }},
};

pub fn main(init: std.process.Init) !void {
    const allocator = init.gpa;
    const io = init.io;
    const args = try init.minimal.args.toSlice(init.arena.allocator());
    if (args.len != 3) return error.Usage;
    try embedded.checkVersion(embedded.api_major, embedded.api_minor);
    var parent = try std.Io.Dir.cwd().openDir(io, args[1], .{});
    defer parent.close(io);
    var diagnostic: embedded.Diagnostic = .{};
    var slot: embedded.Handle = undefined;
    try embedded.open(&slot, allocator, io, parent, args[2], options, embedded.api_major, embedded.api_minor, &diagnostic);
    defer embedded.close(&slot);
    var held: ?state.Snapshot = null;
    defer if (held) |*snap| snap.deinit();
    try walk(&slot, allocator, parent, &held);
    embedded.drain(&slot);
    embedded.close(&slot);
    embedded.close(&slot);
    if (held) |snap| if (snap.get("document/projects/project") == null) return error.SnapshotLost;
}

fn walk(slot: *embedded.Handle, allocator: std.mem.Allocator, parent: std.Io.Dir, held: *?state.Snapshot) !void {
    const context = try contextOf(slot);
    var status_out: embedded.Read(rural.database.Status) = undefined;
    embedded.status(slot, &status_out);
    if (status_out != .success) return error.Status;
    _ = try mustCommit(slot, write(1, 0, null, "projects", "project", "{\"title\":\"Project\"}"), .create);
    _ = try mustCommit(slot, write(2, 1, null, "tasks", "task", "{\"title\":\"Task\"}"), .create);
    _ = try mustCommit(slot, write(3, 2, null, "notes", "note", "{\"title\":\"Note\"}"), .create);
    var got: embedded.Read(?[]u8) = undefined;
    embedded.get(slot, 1, "projects", "project", &got);
    const project = switch (got) {
        .success => |value| value orelse return error.MissingProject,
        .failure => return error.Get,
    };
    defer allocator.free(project);
    var listed: std.array_list.Managed([]u8) = .init(allocator);
    defer {
        for (listed.items) |item| allocator.free(item);
        listed.deinit();
    }
    var list_out: embedded.ListResult = undefined;
    embedded.list(slot, 1, "tasks", &listed, &list_out);
    if (list_out != .success or listed.items.len != 1) return error.List;
    var queried: embedded.Read(embedded.Cursor) = undefined;
    embedded.query(slot, context, .{ .branch_id = 1, .collection = "tasks", .limit = 10 }, .{}, &queried);
    switch (queried) {
        .success => |*cursor| {
            var step: embedded.Step = undefined;
            embedded.cursorNext(cursor, &step);
            if (step != .row) return error.Cursor;
            embedded.cursorCancel(cursor);
            embedded.cursorDeinit(cursor);
        },
        .failure => return error.Query,
    }
    var relation: embedded.Mutation = undefined;
    embedded.createRelation(slot, .{4} ** 16, 1, 3, .{ .id = "project-task", .from = "document/projects/project", .to = "document/tasks/task", .kind = "contains" }, &relation);
    _ = try requireReceipt(relation);
    _ = try mustCommit(slot, write(5, 4, 1, "tasks", "task", "{\"title\":\"Edited\"}"), .replace);
    _ = try mustCommit(slot, write(6, 5, 1, "notes", "note", "{\"title\":\"Note\"}"), .delete);
    var fork_out: embedded.Mutation = undefined;
    embedded.fork(slot, context, .{7} ** 16, null, .{ .source_branch_id = 1, .target_branch_id = 3, .expected_source_head = 6 }, null, &fork_out);
    const forked = try requireReceipt(fork_out);
    var info: embedded.Read(state.BranchInfo) = undefined;
    embedded.branchInfo(slot, 3, context, &info);
    if (info != .success) return error.BranchInfo;
    var pair: embedded.Read(rural.database.SnapshotPair) = undefined;
    embedded.snapshotPair(slot, 1, 3, context, &pair);
    switch (pair) {
        .success => |*roots| roots.deinit(),
        .failure => return error.SnapshotPair,
    }
    var inventory: embedded.Read(rural.database.Database.BranchInventory) = undefined;
    embedded.branchInventory(slot, allocator, context, 8, &inventory);
    switch (inventory) {
        .success => |value| allocator.free(value.infos),
        .failure => return error.Inventory,
    }
    var backup_out: embedded.BackupResult = undefined;
    embedded.backupCreate(slot, allocator, parent, "example.ruralbk", .{ .max_backup_bytes = 1024 * 1024 }, &backup_out);
    if (backup_out != .published) return error.Backup;
    var snap: embedded.Read(state.Snapshot) = undefined;
    embedded.snapshot(slot, 1, context, &snap);
    held.* = switch (snap) {
        .success => |value| value,
        .failure => return error.Snapshot,
    };
    var manual: embedded.Mutation = undefined;
    const mutation: state.Mutation = .{ .create = .{ .key = "example/manual", .value = "row" } };
    const command: state.Command = .{ .batch = .{ .branch_id = 1, .expected_head = 6, .mutations = &.{mutation} } };
    embedded.transact(slot, .{ .context = context, .request_id = .{8} ** 16, .request_hash = state.Engine.hashCommand(command), .command = command }, null, &manual);
    const manual_receipt = try requireReceipt(manual);
    var spec = GroupSpec{ .id = 9, .key = "example/group", .expected_head = manual_receipt.head };
    var members = [_]embedded.MemberOutcome{undefined};
    var grouped: embedded.GroupResult = undefined;
    embedded.transactGroup(slot, &.{.{ .payload = "grouped", .context = &spec, .prepare = prepareGroup }}, null, &members, &grouped);
    if (grouped.batch != null) return error.Group;
    _ = try requireMember(members[0]);
    var dropped: embedded.Mutation = undefined;
    embedded.drop(slot, context, .{10} ** 16, null, .{ .branch_id = 3, .expected_head = forked.head }, null, &dropped);
    _ = try requireReceipt(dropped);
}

const GroupSpec = struct { id: u8, key: []const u8, expected_head: u64 };

fn prepareGroup(context: ?*anyopaque, allocator: std.mem.Allocator, engine: *const state.Engine, payload: []const u8) anyerror!group.Decision {
    const spec: *GroupSpec = @ptrCast(@alignCast(context.?));
    const mutations = try allocator.alloc(state.Mutation, 1);
    mutations[0] = .{ .create = .{ .key = spec.key, .value = payload } };
    const command: state.Command = .{ .batch = .{ .branch_id = 1, .expected_head = spec.expected_head, .mutations = mutations } };
    return .{ .request = .{
        .context = engine.currentContext(),
        .request_id = .{spec.id} ** 16,
        .request_hash = state.Engine.hashCommand(command),
        .command = command,
    } };
}

const Mode = enum { create, replace, delete };

fn requireReceipt(mutation: embedded.Mutation) !state.Receipt {
    return switch (mutation) {
        .committed, .replayed => |receipt| receipt,
        else => error.Mutation,
    };
}

fn requireMember(outcome: embedded.MemberOutcome) !state.Receipt {
    return switch (outcome) {
        .committed, .replayed => |receipt| receipt,
        else => error.Group,
    };
}

fn mustCommit(slot: *embedded.Handle, document: documents.Write, mode: Mode) !state.Receipt {
    var out: embedded.Mutation = undefined;
    switch (mode) {
        .create => embedded.create(slot, document, &out),
        .replace => embedded.replace(slot, document, &out),
        .delete => embedded.delete(slot, document, &out),
    }
    return switch (out) {
        .committed => |receipt| receipt,
        .replayed => |receipt| receipt,
        else => error.Mutation,
    };
}

fn contextOf(slot: *embedded.Handle) !state.Context {
    var out: embedded.Read(rural.database.Status) = undefined;
    embedded.status(slot, &out);
    return switch (out) {
        .success => |value| value.context,
        .failure => error.Status,
    };
}

fn write(id: u8, head: u64, revision: ?u64, collection: []const u8, name: []const u8, body: []const u8) documents.Write {
    return .{
        .request_id = .{id} ** 16,
        .branch_id = 1,
        .expected_head = head,
        .expected_revision = revision,
        .collection = collection,
        .id = name,
        .schema = definition,
        .owner_id = "owner",
        .scope_id = "local",
        .body_json = body,
    };
}
