//! PF11 directory-edition adapter. Caller allocator and Io own every buffer.
//! Clocks wrap embedded calls only. No listener and no LocalDocumentService use.
//! Expected heads follow one sequence per committed command, not a second call.
const std = @import("std");
const rural = @import("rural");
const embedded = rural.embedded;
const state = rural.state_engine;
const documents = rural.documents;
const group = rural.database.commit_group;

const options: rural.database.Options = .{ .journal = .{ .max_payload = 256 * 1024, .max_log_bytes = 4 * 1024 * 1024 } };
const schema: rural.document_schema.Definition = .{
    .id = "benchmark",
    .version = 1,
    .fields = &.{.{ .name = "value", .primitive = .integer, .required = true }},
};

pub const Result = struct {
    format: []const u8 = "rural-embedded-adapter/1",
    measurement: []const u8 = rural.performance_contract.measurement_version,
    boundary: []const u8 = "native_kernel_call",
    fixture_descriptor: []const u8 = "embedded/one|value=1|open,snapshot,transact,create,get|query,group,fork,backup",
    open_ns: u64,
    snapshot_ns: u64,
    transact_ns: u64,
    create_ns: u64,
    get_ns: u64,
    query_ns: u64,
    group_ns: u64,
    fork_ns: u64,
    backup_ns: u64,
    signatures: u32,
    verified: bool,
};

const Sig = enum(u5) {
    check_version,
    open,
    close,
    drain,
    status,
    snapshot,
    snapshot_pair,
    get,
    list,
    query,
    cursor_next,
    cursor_cancel,
    cursor_deinit,
    create,
    replace,
    delete,
    create_relation,
    transact,
    transact_group,
    fork,
    drop,
    branch_info,
    branch_inventory,
    backup_create,
};

const GroupSpec = struct { id: u8, key: []const u8, value: []const u8, expected_head: u64 };

fn mark(mask: *u32, sig: Sig) void {
    mask.* |= @as(u32, 1) << @intFromEnum(sig);
}

fn elapsed(start: std.Io.Clock.Timestamp, io: std.Io) u64 {
    return @intCast(@max(0, start.durationTo(std.Io.Clock.Timestamp.now(io, .awake)).raw.nanoseconds));
}

fn writeDoc(id: u8, head: u64, revision: ?u64, name: []const u8, body: []const u8) documents.Write {
    return .{
        .request_id = .{id} ** 16,
        .branch_id = 1,
        .expected_head = head,
        .expected_revision = revision,
        .collection = "bench",
        .id = name,
        .schema = schema,
        .owner_id = "benchmark",
        .scope_id = "synthetic",
        .body_json = body,
    };
}

fn batchRequest(context: state.Context, id: u8, head: u64, key: []const u8, value: []const u8, logical: ?state.Hash) state.Request {
    const command: state.Command = .{ .batch = .{ .branch_id = 1, .expected_head = head, .mutations = &.{.{ .create = .{ .key = key, .value = value } }} } };
    return .{
        .context = context,
        .request_id = .{id} ** 16,
        .request_hash = state.Engine.hashCommand(command),
        .logical_request_hash = logical,
        .command = command,
    };
}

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

fn expectFailure(actual: embedded.Failure, category: embedded.Category, operation: embedded.Operation, name: ?[:0]const u8, no_effect: embedded.Fact, attempt: embedded.Fact) !void {
    if (actual.category != category or actual.operation != operation or actual.no_effect != no_effect or actual.attempt_admitted != attempt) return error.Envelope;
    if (name) |expected| {
        const got = actual.diagnostic.static_name orelse return error.Envelope;
        if (!std.mem.eql(u8, got, expected)) return error.Envelope;
    } else if (actual.diagnostic.static_name != null or actual.diagnostic.inline_len != 0) return error.Envelope;
}

fn expectReceipt(receipt: state.Receipt, seq: u64, head: u64, branch: u64, kind: state.CommandKind, id: u8, logical: ?state.Hash) !void {
    if (receipt.sequence != seq or receipt.head != head or receipt.branch_id != branch or receipt.kind != kind) return error.Receipt;
    if (!std.mem.eql(u8, &receipt.request_id, &(.{id} ** 16))) return error.Receipt;
    if (logical) |hash| {
        const stored = receipt.logical_request_hash orelse return error.Receipt;
        if (!std.mem.eql(u8, &stored, &hash)) return error.Receipt;
    }
}

fn committed(mutation: embedded.Mutation) !state.Receipt {
    return switch (mutation) {
        .committed => |receipt| receipt,
        else => error.Receipt,
    };
}

fn contains(hay: []const u8, needle: []const u8) bool {
    return std.mem.indexOf(u8, hay, needle) != null;
}

fn negotiate(mask: *u32) !void {
    mark(mask, .check_version);
    embedded.checkVersion(embedded.api_major, embedded.api_minor) catch return error.Version;
    const rejected = [_][2]u16{ .{ 1, 1 }, .{ 0, 0 }, .{ 2, 0 } };
    for (rejected) |pair| {
        if (embedded.checkVersion(pair[0], pair[1])) |_| return error.Version else |err| if (err != error.UnsupportedApiVersion) return error.Version;
    }
}

fn rejectVersion(allocator: std.mem.Allocator, io: std.Io, parent: std.Io.Dir, mask: *u32) !void {
    mark(mask, .open);
    var storage: [@sizeOf(embedded.Handle)]u8 align(@alignOf(embedded.Handle)) = [_]u8{0x5A} ** @sizeOf(embedded.Handle);
    var diagnostic: embedded.Diagnostic = .{};
    if (embedded.open(@ptrCast(&storage), allocator, io, parent, "version-reject", options, 2, 0, &diagnostic)) |_| return error.Version else |err| if (err != error.UnsupportedApiVersion) return error.Version;
    if (diagnostic.static_name == null or !std.mem.eql(u8, diagnostic.static_name.?, "UnsupportedApiVersion")) return error.Version;
    for (storage) |byte| if (byte != 0x5A) return error.SlotPublished;
}

fn openChild(slot: *embedded.Handle, allocator: std.mem.Allocator, io: std.Io, parent: std.Io.Dir, name: []const u8) !void {
    try parent.createDir(io, name, .fromMode(0o700));
    var diagnostic: embedded.Diagnostic = .{};
    try embedded.open(slot, allocator, io, parent, name, options, embedded.api_major, embedded.api_minor, &diagnostic);
}

fn contextOf(slot: *embedded.Handle, mask: ?*u32) !state.Context {
    if (mask) |bits| mark(bits, .status);
    var out: embedded.Read(rural.database.Status) = undefined;
    embedded.status(slot, &out);
    return switch (out) {
        .success => |value| value.context,
        .failure => error.Envelope,
    };
}

fn freeGet(allocator: std.mem.Allocator, value: ?[]u8) void {
    if (value) |bytes| allocator.free(bytes);
}

/// Every embedded signature, checked against sequence/body/envelope constants.
pub fn conform(allocator: std.mem.Allocator, io: std.Io, parent: std.Io.Dir) !u32 {
    var mask: u32 = 0;
    try negotiate(&mask);
    try rejectVersion(allocator, io, parent, &mask);
    var slot: embedded.Handle = undefined;
    try openChild(&slot, allocator, io, parent, "conform");
    var closed = false;
    defer if (!closed) embedded.close(&slot);

    var status_out: embedded.Read(rural.database.Status) = undefined;
    mark(&mask, .status);
    embedded.status(&slot, &status_out);
    const opened = switch (status_out) {
        .success => |value| value,
        .failure => return error.Envelope,
    };
    if (opened.recovery_required or opened.sequence != 0) return error.Envelope;
    if (opened.context.authorization_epoch != 1 or opened.context.catalog_version != 1) return error.Envelope;
    const context = opened.context;

    var forbidden: embedded.Mutation = undefined;
    mark(&mask, .create);
    var denied = writeDoc(1, 0, null, "one", "{\"value\":1}");
    denied.branch_id = 0;
    embedded.create(&slot, denied, &forbidden);
    switch (forbidden) {
        .rejected => |failure| try expectFailure(failure, .invalid, .create, "ForbiddenBranch", .yes, .no),
        else => return error.Envelope,
    }

    var bad_snap: embedded.Read(state.Snapshot) = undefined;
    mark(&mask, .snapshot);
    embedded.snapshot(&slot, 1, .{ .authorization_epoch = 0, .catalog_version = 1 }, &bad_snap);
    switch (bad_snap) {
        .failure => |failure| try expectFailure(failure, .freshness, .snapshot, "AuthorizationEpochMismatch", .yes, .unproven),
        .success => |*root| {
            root.deinit();
            return error.Envelope;
        },
    }

    var absent: embedded.Read(?[]u8) = undefined;
    mark(&mask, .get);
    embedded.get(&slot, 1, "bench", "absent", &absent);
    switch (absent) {
        .success => |value| if (value != null) return error.Present,
        .failure => return error.Missing,
    }

    var created: embedded.Mutation = undefined;
    embedded.create(&slot, writeDoc(1, 0, null, "one", "{\"value\":1}"), &created);
    try expectReceipt(try committed(created), 1, 1, 1, .batch, 1, null);
    embedded.create(&slot, writeDoc(2, 1, null, "two", "{\"value\":2}"), &created);
    try expectReceipt(try committed(created), 2, 2, 1, .batch, 2, null);

    var got: embedded.Read(?[]u8) = undefined;
    embedded.get(&slot, 1, "bench", "one", &got);
    const one = switch (got) {
        .success => |value| value orelse return error.Missing,
        .failure => return error.Missing,
    };
    defer allocator.free(one);
    if (!contains(one, "\"value\":1")) return error.Body;

    var listed: std.array_list.Managed([]u8) = .init(allocator);
    defer {
        for (listed.items) |item| allocator.free(item);
        listed.deinit();
    }
    var list_out: embedded.ListResult = undefined;
    mark(&mask, .list);
    embedded.list(&slot, 1, "bench", &listed, &list_out);
    if (list_out != .success or listed.items.len != 2) return error.Body;

    var queried: embedded.Read(embedded.Cursor) = undefined;
    mark(&mask, .query);
    embedded.query(&slot, context, .{ .branch_id = 1, .collection = "bench", .limit = 10 }, .{}, &queried);
    switch (queried) {
        .failure => return error.Cursor,
        .success => |*cursor| {
            defer {
                mark(&mask, .cursor_deinit);
                embedded.cursorDeinit(cursor);
            }
            var seen_one = false;
            var seen_two = false;
            for (0..2) |_| {
                var step: embedded.Step = undefined;
                mark(&mask, .cursor_next);
                embedded.cursorNext(cursor, &step);
                switch (step) {
                    .row => |row| {
                        if (std.mem.eql(u8, row.id, "one")) seen_one = true else if (std.mem.eql(u8, row.id, "two")) seen_two = true else return error.Cursor;
                        if (!contains(row.encoded, "\"value\":")) return error.Body;
                    },
                    else => return error.Cursor,
                }
            }
            if (!seen_one or !seen_two) return error.Cursor;
            var end: embedded.Step = undefined;
            embedded.cursorNext(cursor, &end);
            if (end != .end) return error.Cursor;
            mark(&mask, .cursor_cancel);
            embedded.cursorCancel(cursor);
            var released: embedded.Step = undefined;
            embedded.cursorNext(cursor, &released);
            switch (released) {
                .failure => |failure| try expectFailure(failure, .unknown, .cursor_next, "CursorReleased", .yes, .no),
                else => return error.Cursor,
            }
        },
    }

    embedded.create(&slot, writeDoc(3, 2, null, "gone", "{\"value\":9}"), &created);
    try expectReceipt(try committed(created), 3, 3, 1, .batch, 3, null);
    var relation: embedded.Mutation = undefined;
    mark(&mask, .create_relation);
    embedded.createRelation(&slot, .{4} ** 16, 1, 3, .{ .id = "link", .from = "document/bench/one", .to = "document/bench/two", .kind = "contains" }, &relation);
    try expectReceipt(try committed(relation), 4, 4, 1, .batch, 4, null);
    embedded.replace(&slot, writeDoc(5, 4, 1, "two", "{\"value\":3}"), &created);
    mark(&mask, .replace);
    try expectReceipt(try committed(created), 5, 5, 1, .batch, 5, null);
    embedded.delete(&slot, writeDoc(6, 5, 1, "gone", "{\"value\":9}"), &created);
    mark(&mask, .delete);
    try expectReceipt(try committed(created), 6, 6, 1, .batch, 6, null);
    embedded.get(&slot, 1, "bench", "gone", &absent);
    switch (absent) {
        .success => |value| if (value != null) return error.Present,
        .failure => return error.Missing,
    }
    embedded.get(&slot, 1, "bench", "two", &got);
    const two = switch (got) {
        .success => |value| value orelse return error.Missing,
        .failure => return error.Missing,
    };
    defer allocator.free(two);
    if (!contains(two, "\"value\":3")) return error.Body;

    const logical: state.Hash = .{4} ** 32;
    const request = batchRequest(context, 7, 6, "raw/one", "row", logical);
    var manual: embedded.Mutation = undefined;
    mark(&mask, .transact);
    embedded.transact(&slot, request, null, &manual);
    const first = try committed(manual);
    try expectReceipt(first, 7, 7, 1, .batch, 7, logical);
    if (!std.mem.eql(u8, &first.request_hash, &request.request_hash)) return error.Receipt;
    var replay: embedded.Mutation = undefined;
    embedded.transact(&slot, request, null, &replay);
    switch (replay) {
        .replayed => |receipt| if (!std.meta.eql(receipt, first)) return error.Receipt,
        else => return error.Receipt,
    }

    var spec = GroupSpec{ .id = 8, .key = "raw/group", .value = "grouped", .expected_head = 7 };
    var member_storage = [_]embedded.MemberOutcome{undefined};
    var grouped: embedded.GroupResult = undefined;
    mark(&mask, .transact_group);
    embedded.transactGroup(&slot, &.{.{ .payload = spec.value, .context = &spec, .prepare = prepareGroup }}, null, &member_storage, &grouped);
    if (grouped.batch != null) return error.Receipt;
    switch (member_storage[0]) {
        .committed => |receipt| try expectReceipt(receipt, 8, 8, 1, .batch, 8, null),
        else => return error.Receipt,
    }
    var unequal_storage: [0]embedded.MemberOutcome = .{};
    const unequal = [_]group.Member{.{ .payload = "x", .context = null, .prepare = prepareGroup }};
    embedded.transactGroup(&slot, &unequal, null, &unequal_storage, &grouped);
    try expectFailure(grouped.batch orelse return error.Envelope, .unknown, .transact_group, null, .yes, .no);
    if (grouped.members.len != 0) return error.Envelope;
    var empty_members: [0]group.Member = .{};
    var empty_storage: [0]embedded.MemberOutcome = .{};
    embedded.transactGroup(&slot, &empty_members, null, &empty_storage, &grouped);
    try expectFailure(grouped.batch orelse return error.Envelope, .budget, .transact_group, "InvalidGroupSize", .yes, .no);

    var fork_out: embedded.Mutation = undefined;
    mark(&mask, .fork);
    embedded.fork(&slot, context, .{9} ** 16, null, .{ .source_branch_id = 1, .target_branch_id = 3, .expected_source_head = 8 }, null, &fork_out);
    try expectReceipt(try committed(fork_out), 9, 9, 3, .fork, 9, null);
    var info: embedded.Read(state.BranchInfo) = undefined;
    mark(&mask, .branch_info);
    embedded.branchInfo(&slot, 1, context, &info);
    switch (info) {
        .success => |value| if (value.id != 1 or value.parent_id != null or value.head != 8 or value.deleted) return error.Inventory,
        .failure => return error.Inventory,
    }
    embedded.branchInfo(&slot, 3, context, &info);
    switch (info) {
        .success => |value| if ((value.parent_id orelse return error.Inventory) != 1 or value.base_head != 8 or value.head != 9 or value.deleted or value.created_sequence != 9) return error.Inventory,
        .failure => return error.Inventory,
    }
    var pair: embedded.Read(rural.database.SnapshotPair) = undefined;
    mark(&mask, .snapshot_pair);
    embedded.snapshotPair(&slot, 1, 3, context, &pair);
    switch (pair) {
        .success => |*roots| {
            defer roots.deinit();
            if (roots.first.head != 8 or roots.second.head != 9) return error.Snapshot;
            const linked = roots.first.get("relation/link") orelse return error.Missing;
            if (!contains(linked, "link")) return error.Body;
            const forward = roots.first.get("relation-forward/document/bench/one/link") orelse return error.Missing;
            if (!std.mem.eql(u8, forward, "link")) return error.Body;
        },
        .failure => return error.Snapshot,
    }
    var inventory: embedded.Read(rural.database.Database.BranchInventory) = undefined;
    mark(&mask, .branch_inventory);
    embedded.branchInventory(&slot, allocator, context, 8, &inventory);
    switch (inventory) {
        .success => |value| {
            defer allocator.free(value.infos);
            if (value.observed_sequence != 9 or value.infos.len < 2) return error.Inventory;
            var main_seen = false;
            var child_seen = false;
            for (value.infos) |item| {
                if (item.id == 1) main_seen = true;
                if (item.id == 3) child_seen = true;
            }
            if (!main_seen or !child_seen) return error.Inventory;
        },
        .failure => return error.Inventory,
    }

    var dropped: embedded.Mutation = undefined;
    mark(&mask, .drop);
    embedded.drop(&slot, context, .{10} ** 16, null, .{ .branch_id = 3, .expected_head = 9 }, null, &dropped);
    try expectReceipt(try committed(dropped), 10, 10, 3, .drop, 10, null);
    embedded.branchInfo(&slot, 3, context, &info);
    switch (info) {
        .success => |value| if (!value.deleted or value.head != 10) return error.Inventory,
        .failure => return error.Inventory,
    }

    var backup_out: embedded.BackupResult = undefined;
    mark(&mask, .backup_create);
    embedded.backupCreate(&slot, allocator, parent, "..", .{ .max_backup_bytes = 1 }, &backup_out);
    switch (backup_out) {
        .rejected => |failure| try expectFailure(failure, .invalid, .backup_create, "InvalidPath", .yes, .no),
        else => return error.Backup,
    }
    embedded.backupCreate(&slot, allocator, parent, "too-small.ruralbk", .{ .max_backup_bytes = rural.backup.header_size - 1 }, &backup_out);
    switch (backup_out) {
        .rejected => |failure| try expectFailure(failure, .budget, .backup_create, "BackupLimitExceeded", .yes, .no),
        else => return error.Backup,
    }
    embedded.backupCreate(&slot, allocator, parent, "conform.ruralbk", .{ .max_backup_bytes = 4 * 1024 * 1024 }, &backup_out);
    switch (backup_out) {
        .published => |manifest| if (manifest.last_sequence != 10 or manifest.journal_bytes == 0) return error.Backup,
        else => return error.Backup,
    }
    var backup_file = try parent.openFile(io, "conform.ruralbk", .{});
    defer backup_file.close(io);
    var magic: [8]u8 = undefined;
    if (try backup_file.readPositionalAll(io, &magic, 0) != magic.len or !std.mem.eql(u8, &magic, "RURALBK1")) return error.Backup;

    var snap: embedded.Read(state.Snapshot) = undefined;
    embedded.snapshot(&slot, 1, context, &snap);
    var held = switch (snap) {
        .success => |value| value,
        .failure => return error.Snapshot,
    };
    defer held.deinit();
    mark(&mask, .drain);
    embedded.drain(&slot);
    var closed_get: embedded.Read(?[]u8) = undefined;
    embedded.get(&slot, 1, "bench", "one", &closed_get);
    switch (closed_get) {
        .failure => |failure| try expectFailure(failure, .closed, .get, "Closed", .yes, .no),
        .success => |value| {
            freeGet(allocator, value);
            return error.Closed;
        },
    }
    mark(&mask, .close);
    embedded.close(&slot);
    embedded.close(&slot);
    closed = true;
    const raw = held.get("raw/one") orelse return error.Missing;
    if (!std.mem.eql(u8, raw, "row")) return error.Body;
    const grouped_row = held.get("raw/group") orelse return error.Missing;
    if (!std.mem.eql(u8, grouped_row, "grouped")) return error.Body;
    const document = held.get("document/bench/one") orelse return error.Missing;
    if (!contains(document, "\"value\":1") or held.head != 8) return error.Body;
    if (@popCount(mask) != 24) return error.Signatures;
    return 24;
}

pub fn measure(allocator: std.mem.Allocator, io: std.Io, parent: std.Io.Dir) !Result {
    try parent.createDir(io, "bench", .fromMode(0o700));
    var slot: embedded.Handle = undefined;
    var diagnostic: embedded.Diagnostic = .{};
    var start = std.Io.Clock.Timestamp.now(io, .awake);
    try embedded.open(&slot, allocator, io, parent, "bench", options, embedded.api_major, embedded.api_minor, &diagnostic);
    const open_ns = elapsed(start, io);
    defer embedded.close(&slot);
    const context = try contextOf(&slot, null);

    const created_write = writeDoc(1, 0, null, "one", "{\"value\":1}");
    var created: embedded.Mutation = undefined;
    start = std.Io.Clock.Timestamp.now(io, .awake);
    embedded.create(&slot, created_write, &created);
    const create_ns = elapsed(start, io);
    try expectReceipt(try committed(created), 1, 1, 1, .batch, 1, null);

    var got: embedded.Read(?[]u8) = undefined;
    start = std.Io.Clock.Timestamp.now(io, .awake);
    embedded.get(&slot, 1, "bench", "one", &got);
    const get_ns = elapsed(start, io);
    const body = switch (got) {
        .success => |value| value orelse return error.Missing,
        .failure => return error.Missing,
    };
    defer allocator.free(body);
    if (!contains(body, "\"value\":1")) return error.Body;

    var snap: embedded.Read(state.Snapshot) = undefined;
    start = std.Io.Clock.Timestamp.now(io, .awake);
    embedded.snapshot(&slot, 1, context, &snap);
    const snapshot_ns = elapsed(start, io);
    switch (snap) {
        .success => |*root| {
            defer root.deinit();
            if (root.head != 1) return error.Snapshot;
            const stored = root.get("document/bench/one") orelse return error.Missing;
            if (!contains(stored, "\"value\":1")) return error.Body;
        },
        .failure => return error.Snapshot,
    }

    const request = batchRequest(context, 2, 1, "raw/bench", "row", null);
    var manual: embedded.Mutation = undefined;
    start = std.Io.Clock.Timestamp.now(io, .awake);
    embedded.transact(&slot, request, null, &manual);
    const transact_ns = elapsed(start, io);
    const transacted = try committed(manual);
    try expectReceipt(transacted, 2, 2, 1, .batch, 2, null);
    if (!std.mem.eql(u8, &transacted.request_hash, &request.request_hash)) return error.Receipt;

    var queried: embedded.Read(embedded.Cursor) = undefined;
    start = std.Io.Clock.Timestamp.now(io, .awake);
    embedded.query(&slot, context, .{ .branch_id = 1, .collection = "bench", .limit = 10 }, .{}, &queried);
    const query_ns = elapsed(start, io);
    switch (queried) {
        .failure => return error.Cursor,
        .success => |*cursor| {
            defer embedded.cursorDeinit(cursor);
            var step: embedded.Step = undefined;
            embedded.cursorNext(cursor, &step);
            switch (step) {
                .row => |row| if (!std.mem.eql(u8, row.id, "one") or !contains(row.encoded, "\"value\":1")) return error.Cursor,
                else => return error.Cursor,
            }
            embedded.cursorNext(cursor, &step);
            if (step != .end) return error.Cursor;
        },
    }

    var spec = GroupSpec{ .id = 3, .key = "raw/group", .value = "grouped", .expected_head = 2 };
    var member_storage = [_]embedded.MemberOutcome{undefined};
    var grouped: embedded.GroupResult = undefined;
    start = std.Io.Clock.Timestamp.now(io, .awake);
    embedded.transactGroup(&slot, &.{.{ .payload = spec.value, .context = &spec, .prepare = prepareGroup }}, null, &member_storage, &grouped);
    const group_ns = elapsed(start, io);
    if (grouped.batch != null) return error.Receipt;
    switch (member_storage[0]) {
        .committed => |receipt| try expectReceipt(receipt, 3, 3, 1, .batch, 3, null),
        else => return error.Receipt,
    }

    var fork_out: embedded.Mutation = undefined;
    start = std.Io.Clock.Timestamp.now(io, .awake);
    embedded.fork(&slot, context, .{4} ** 16, null, .{ .source_branch_id = 1, .target_branch_id = 3, .expected_source_head = 3 }, null, &fork_out);
    const fork_ns = elapsed(start, io);
    try expectReceipt(try committed(fork_out), 4, 4, 3, .fork, 4, null);

    var backup_out: embedded.BackupResult = undefined;
    start = std.Io.Clock.Timestamp.now(io, .awake);
    embedded.backupCreate(&slot, allocator, parent, "bench.ruralbk", .{ .max_backup_bytes = 4 * 1024 * 1024 }, &backup_out);
    const backup_ns = elapsed(start, io);
    switch (backup_out) {
        .published => |manifest| if (manifest.last_sequence != 4 or manifest.journal_bytes == 0) return error.Backup,
        else => return error.Backup,
    }

    return .{
        .open_ns = open_ns,
        .snapshot_ns = snapshot_ns,
        .transact_ns = transact_ns,
        .create_ns = create_ns,
        .get_ns = get_ns,
        .query_ns = query_ns,
        .group_ns = group_ns,
        .fork_ns = fork_ns,
        .backup_ns = backup_ns,
        .signatures = 0,
        .verified = true,
    };
}

pub fn run(allocator: std.mem.Allocator, io: std.Io, parent: std.Io.Dir) !Result {
    const signatures = try conform(allocator, io, parent);
    var result = try measure(allocator, io, parent);
    result.signatures = signatures;
    return result;
}

pub fn main(init: std.process.Init) !void {
    const args = try init.minimal.args.toSlice(init.arena.allocator());
    if (args.len != 3 or !std.mem.eql(u8, args[1], "--profile")) {
        std.debug.print("usage: rural-embedded-adapter --profile DISPOSABLE_DIRECTORY\n", .{});
        return error.InvalidArguments;
    }
    const parent = try std.Io.Dir.cwd().openDir(init.io, args[2], .{ .follow_symlinks = false });
    defer parent.close(init.io);
    const report = try run(init.gpa, init.io, parent);
    var output: [768]u8 = undefined;
    const line = try std.fmt.bufPrint(&output,
        "{{\"format\":\"{s}\",\"measurement\":\"{s}\",\"boundary\":\"{s}\",\"fixture_descriptor\":\"{s}\",\"open_ns\":{d},\"snapshot_ns\":{d},\"transact_ns\":{d},\"create_ns\":{d},\"get_ns\":{d},\"query_ns\":{d},\"group_ns\":{d},\"fork_ns\":{d},\"backup_ns\":{d},\"signatures\":{d},\"verified\":{}}}\n",
        .{ report.format, report.measurement, report.boundary, report.fixture_descriptor, report.open_ns, report.snapshot_ns, report.transact_ns, report.create_ns, report.get_ns, report.query_ns, report.group_ns, report.fork_ns, report.backup_ns, report.signatures, report.verified });
    try std.Io.File.stdout().writeStreamingAll(init.io, line);
}
