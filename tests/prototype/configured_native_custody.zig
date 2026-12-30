//! Nonempty native custody. Empty-list tests do not reach this charge.
const std = @import("std");
const rural = @import("rural");
const a = std.testing.allocator;
const state = rural.state_engine;
const secondary = rural.document_index.secondary;
const docs = rural.documents;
const custody = rural.index_custody;
const Database = rural.database.Database;

// Current native fixture caps from the configured equality and compound tests.
const native_options: rural.native_backend.Options = .{
    .mode = .create,
    .store_id = .{ 41 } ** 16,
    .incarnation = .{ 42 } ** 16,
    .receipt_cap = 16,
    .limits = .{ .max_records = 16, .max_file_bytes = 256 * 1024, .max_read_bytes = 1024 * 1024, .max_write_bytes = 256 * 1024 },
    .max_total_read_bytes = 64 * 1024 * 1024,
    .max_total_write_bytes = 8 * 1024 * 1024,
};
// Store caps: four slots and 65536 definition bytes. Admission: 2048 visits,
// 16 documents, 128 entries, and 65536 key bytes.
const definition_cap: usize = 65536;
const slot_cap: usize = 4;
// Frozen name charge. An empty list is 0. A nonempty list is 8 plus, for each
// name, 8 plus its length. "group" is 5, so 8 + (8 + 5) = 21. "rank" is 4, so
// "group","rank" is 8 + (8 + 5) + (8 + 4) = 33.
const group_field_bytes: usize = 21;
const pair_field_bytes: usize = 33;

const equality_definition: rural.document_schema.Definition = .{ .id = "item", .version = 1, .fields = &.{
    .{ .name = "group", .primitive = .string, .nullable = true },
    .{ .name = "rank", .primitive = .integer, .required = true },
} };
const equality_names = [_][]const u8{"group"};
const equality_selected: docs.MaintainedIndex = .{
    .collection = "items",
    .generation = 7,
    .equality_fields = &equality_names,
    .audit_limits = secondary.native_admission_limits,
};

const compound_definition: rural.document_schema.Definition = .{ .id = "item", .version = 1, .fields = &.{
    .{ .name = "group", .primitive = .string, .required = true },
    .{ .name = "rank", .primitive = .integer, .required = true },
} };
const compound_names = [_][]const u8{ "group", "rank" };
const compound_selected: docs.MaintainedIndex = .{
    .collection = "items",
    .generation = 7,
    .compound_fields = &compound_names,
    .audit_limits = secondary.native_admission_limits,
};
const bare_selected: docs.MaintainedIndex = .{
    .collection = "items",
    .generation = 7,
    .audit_limits = secondary.native_admission_limits,
};

fn expectCaps(vault: *const custody.Store) !void {
    const limits = secondary.native_admission_limits;
    try std.testing.expectEqual(@as(usize, 2048), limits.max_visited);
    try std.testing.expectEqual(@as(?usize, 16), limits.max_documents);
    try std.testing.expectEqual(@as(?usize, 65536), limits.max_audited_key_bytes);
    try std.testing.expectEqual(@as(usize, 128), limits.max_entries);
    try std.testing.expectEqual(@as(usize, 65536), limits.max_key_bytes);
    try std.testing.expect(vault.active <= slot_cap);
    try std.testing.expect(vault.definition_bytes < definition_cap);
}

fn expectNames(actual: []const []const u8, expected: []const []const u8) !void {
    try std.testing.expectEqual(expected.len, actual.len);
    for (expected, actual) |want, got| try std.testing.expectEqualStrings(want, got);
}

fn expectFields(proof: *const secondary.NativeVerifiedGeneration, equality: []const []const u8, compound: []const []const u8) !void {
    try std.testing.expectEqualStrings("items", proof.collection);
    try std.testing.expectEqual(@as(u64, 7), proof.generation);
    try expectNames(proof.equality_fields, equality);
    try expectNames(proof.compound_fields, compound);
}

fn unchanged(vault: *const custody.Store, bytes: usize, active: usize) !void {
    try std.testing.expectEqual(bytes, vault.definition_bytes);
    try std.testing.expectEqual(active, vault.active);
}

fn drop(borrow: *?custody.Store.NativeBorrow) void {
    if (borrow.*) |*owned| owned.deinit();
    borrow.* = null;
}

fn scopeOf(db: *const Database) custody.Scope {
    return .{ .store_id = db.store_id, .open_id = db.open_id, .authority = .{ 7 } ** 32 };
}

fn nativeCommit(db: *Database, id: u8, command: state.Command) !void {
    const current = try db.status();
    const request: state.Request = .{
        .receipt_epoch = current.receipt_epoch,
        .context = current.context,
        .request_id = .{id} ** 16,
        .request_hash = state.Engine.hashCommand(command),
        .command = command,
    };
    _ = try db.transact(db.store_id, request);
}

fn commitSchema(db: *Database, definition: rural.document_schema.Definition) !void {
    var arena = std.heap.ArenaAllocator.init(a);
    defer arena.deinit();
    const command: state.Command = .{ .batch = .{ .branch_id = 1, .expected_head = 0, .mutations = &.{.{ .create = .{
        .key = try rural.schema_catalog.key(arena.allocator(), "items"),
        .value = try rural.schema_catalog.encode(arena.allocator(), definition),
    } }} } };
    try nativeCommit(db, 1, command);
}

fn commitDocument(db: *Database, definition: rural.document_schema.Definition, selected: docs.MaintainedIndex, body: []const u8) !void {
    const status = try db.status();
    const head = (try db.branchInfo(1, status.context)).head;
    var arena = std.heap.ArenaAllocator.init(a);
    defer arena.deinit();
    const item: docs.BatchItem = .{ .mode = .create, .write = .{
        .request_id = .{ 2 } ** 16,
        .branch_id = 1,
        .expected_head = head,
        .collection = "items",
        .id = "a",
        .schema = definition,
        .owner_id = "owner",
        .scope_id = "local",
        .body_json = body,
    } };
    var command: state.Command = undefined;
    {
        var handle = try db.nativeRead(1);
        defer handle.deinit();
        var work: secondary.AuditWork = .{};
        command = try docs.lowerNativeBatchObserved(arena.allocator(), &handle.view, .{ .max_mutations = 8 }, &.{item}, selected, &work, null, handle.reservation);
    }
    try nativeCommit(db, 2, command);
}

fn take(db: *Database, vault: *custody.Store, selected: docs.MaintainedIndex, scope: custody.Scope, work: ?*secondary.AuditWork) !custody.Store.NativeBorrow {
    var handle = try db.nativeRead(1);
    defer handle.deinit();
    try std.testing.expectEqual(@as(u64, 16), handle.view.limits().max_records);
    try std.testing.expect(handle.view.recordCount() <= 16);
    return vault.acquireNative(handle.allocator, std.testing.io, &handle.view, selected, scope, work, null, handle.reservation);
}

const Publish = struct {
    vault: *custody.Store,
    selected: docs.MaintainedIndex,
    scope: custody.Scope,
    lowered: custody.NativeLowered,
    prepared: bool = false,
    bound: bool = false,
    published: bool = false,

    fn prepare(raw: *anyopaque, before: *const rural.paged_store.NativeReadView, request: *const state.Request) anyerror!?rural.native_backend.Candidate {
        const self: *Publish = @ptrCast(@alignCast(raw));
        const token = try self.vault.prepareNativeSuccessor(a, std.testing.io, before, self.selected, self.scope, self.lowered, request);
        const value = token orelse return null;
        self.prepared = true;
        return .{ .context = value.context, .nonce = value.nonce };
    }
    fn bind(raw: *anyopaque, token: rural.native_backend.Candidate, sealed: *?rural.paged_store.NativeReadView) anyerror!bool {
        const self: *Publish = @ptrCast(@alignCast(raw));
        const accepted = try self.vault.bindNative(std.testing.io, .{ .context = token.context, .nonce = token.nonce }, sealed);
        self.bound = accepted;
        return accepted;
    }
    fn publish(raw: *anyopaque, token: rural.native_backend.Candidate) void {
        const self: *Publish = @ptrCast(@alignCast(raw));
        self.published = self.vault.publish(std.testing.io, .{ .context = token.context, .nonce = token.nonce });
    }
    fn cancel(raw: *anyopaque, token: rural.native_backend.Candidate) void {
        const self: *Publish = @ptrCast(@alignCast(raw));
        _ = self.vault.cancel(std.testing.io, .{ .context = token.context, .nonce = token.nonce });
    }
    fn observer(self: *Publish) rural.native_backend.PublicationObserver {
        return .{ .context = self, .prepare = prepare, .bind = bind, .publish = publish, .cancel = cancel };
    }
};

fn publishSuccessor(db: *Database, vault: *custody.Store, selected: docs.MaintainedIndex, scope: custody.Scope) !void {
    var handle = try db.nativeRead(1);
    defer handle.deinit();
    const root = handle.view.identity();
    const mutations = [_]state.Mutation{.{ .put = .{ .key = "unrelated", .value = "next" } }};
    const command: state.Command = .{ .batch = .{ .branch_id = root.branch_id, .expected_head = root.head, .mutations = &mutations } };
    const request: state.Request = .{
        .receipt_epoch = root.receipt_epoch,
        .context = handle.context,
        .request_id = .{ 3 } ** 16,
        .request_hash = state.Engine.hashCommand(command),
        .command = command,
    };
    var owner: Publish = .{
        .vault = vault,
        .selected = selected,
        .scope = scope,
        .lowered = .{ .command_hash = request.request_hash, .before_root = handle.selected_root, .branch = root.branch_id },
    };
    _ = try db.transactNativeLowered(db.store_id, request, handle.selected_root, owner.observer());
    try std.testing.expect(owner.prepared);
    try std.testing.expect(owner.bound);
    try std.testing.expect(owner.published);
}

fn prepareMiss(db: *Database, vault: *custody.Store, selected: docs.MaintainedIndex, scope: custody.Scope) !?custody.Candidate {
    var handle = try db.nativeRead(1);
    defer handle.deinit();
    const root = handle.view.identity();
    const mutations = [_]state.Mutation{.{ .put = .{ .key = "unrelated", .value = "miss" } }};
    const command: state.Command = .{ .batch = .{ .branch_id = root.branch_id, .expected_head = root.head, .mutations = &mutations } };
    const request: state.Request = .{
        .receipt_epoch = root.receipt_epoch,
        .context = handle.context,
        .request_id = .{ 4 } ** 16,
        .request_hash = state.Engine.hashCommand(command),
        .command = command,
    };
    const lowered: custody.NativeLowered = .{ .command_hash = request.request_hash, .before_root = handle.selected_root, .branch = root.branch_id };
    return vault.prepareNativeSuccessor(handle.allocator, std.testing.io, &handle.view, selected, scope, lowered, &request);
}

fn openStore(tmp: *std.testing.TmpDir, name: []const u8) !Database {
    try tmp.dir.createDir(std.testing.io, name, .fromMode(0o700));
    return Database.openNative(a, std.testing.io, tmp.dir, name, native_options);
}

test "native equality group custody keeps the 21-byte name charge and refuses the wrong proof" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var db = try openStore(&tmp, "eq-custody");
    defer db.close();
    var vault: custody.Store = .{};
    defer vault.deinit();
    const scope = scopeOf(&db);
    try commitSchema(&db, equality_definition);
    try commitDocument(&db, equality_definition, equality_selected, "{\"group\":\"A\",\"rank\":1}");

    var group_name = [_]u8{ 'g', 'r', 'o', 'u', 'p' };
    const owned_names = [_][]const u8{&group_name};
    var owned = equality_selected;
    owned.equality_fields = &owned_names;
    var fresh: secondary.AuditWork = .{};
    var group: ?custody.Store.NativeBorrow = try take(&db, &vault, owned, scope, &fresh);
    defer drop(&group);
    try std.testing.expect(fresh.schema_loads != 0);
    group_name[0] = 'x';
    try expectFields(group.?.proof, &.{"group"}, &.{});
    const group_charge = group.?.proof.definitionBytes();
    try std.testing.expectEqual(group_charge, vault.definition_bytes);
    try expectCaps(&vault);
    const held: usize = 1;
    try unchanged(&vault, group_charge, held);

    var again: secondary.AuditWork = .{};
    var repeat: ?custody.Store.NativeBorrow = try take(&db, &vault, equality_selected, scope, &again);
    defer drop(&repeat);
    try std.testing.expectEqual(@as(usize, 0), again.schema_loads);
    try std.testing.expectEqual(@as(usize, 0), again.document_visits);
    try unchanged(&vault, group_charge, 2);
    drop(&repeat);

    var rank = equality_selected;
    rank.equality_fields = &.{"rank"};
    try std.testing.expectError(error.MissingDerivedEntry, take(&db, &vault, rank, scope, null));
    try unchanged(&vault, group_charge, held);
    try expectFields(group.?.proof, &.{"group"}, &.{});
    // "label" is five bytes, the same width as "group", and is not that name.
    var same_width = equality_selected;
    same_width.equality_fields = &.{"label"};
    try std.testing.expectError(error.UnknownIndexField, take(&db, &vault, same_width, scope, null));
    try unchanged(&vault, group_charge, held);

    var omitted = equality_selected;
    omitted.equality_fields = &.{};
    var empty: ?custody.Store.NativeBorrow = try take(&db, &vault, omitted, scope, null);
    defer drop(&empty);
    try expectFields(empty.?.proof, &.{}, &.{});
    try expectFields(group.?.proof, &.{"group"}, &.{});
    try std.testing.expect(group.?.proof != empty.?.proof);
    try std.testing.expectEqual(group.?.proof.canonical_definition.len, empty.?.proof.canonical_definition.len);
    try std.testing.expectEqual(group_charge, empty.?.proof.definitionBytes() + group_field_bytes);
    const both = group_charge + empty.?.proof.definitionBytes();
    try unchanged(&vault, both, 2);

    var invalid = equality_selected;
    invalid.equality_fields = &.{ "a", "b", "c", "d", "e" };
    try std.testing.expectError(error.InvalidEqualityFields, take(&db, &vault, invalid, scope, null));
    invalid.equality_fields = &.{ "rank", "group" };
    try std.testing.expectError(error.InvalidEqualityFields, take(&db, &vault, invalid, scope, null));
    try std.testing.expectError(error.Busy, vault.invalidateNative(std.testing.io));
    try unchanged(&vault, both, 2);
    try expectFields(group.?.proof, &.{"group"}, &.{});

    drop(&group);
    drop(&empty);
    try unchanged(&vault, both, 0);
    var reused: secondary.AuditWork = .{};
    group = try take(&db, &vault, equality_selected, scope, &reused);
    try std.testing.expectEqual(@as(usize, 0), reused.schema_loads);
    try expectFields(group.?.proof, &.{"group"}, &.{});
    try unchanged(&vault, both, 1);
    drop(&group);

    try std.testing.expect((try prepareMiss(&db, &vault, rank, scope)) == null);
    // The admitted empty proof matches omitted lists, so prepare returns a pending clone.
    const omitted_pending = (try prepareMiss(&db, &vault, omitted, scope)).?;
    try std.testing.expect(vault.cancel(std.testing.io, omitted_pending));
    try std.testing.expectError(error.InvalidEqualityFields, prepareMiss(&db, &vault, invalid, scope));
    try unchanged(&vault, both, 0);

    try publishSuccessor(&db, &vault, equality_selected, scope);
    try unchanged(&vault, both + group_charge, 0);
    var successor_work: secondary.AuditWork = .{};
    group = try take(&db, &vault, equality_selected, scope, &successor_work);
    try std.testing.expectEqual(@as(usize, 0), successor_work.schema_loads);
    try std.testing.expectEqual(@as(usize, 0), successor_work.document_visits);
    try expectFields(group.?.proof, &.{"group"}, &.{});
    try std.testing.expectEqual(group_charge, group.?.proof.definitionBytes());
    // acquireNative retires each unborrowed non-match before reuse. The old
    // root and the omitted proof are gone; the successor charge remains.
    try unchanged(&vault, group_charge, 1);
    try std.testing.expectError(error.InvalidEqualityFields, take(&db, &vault, invalid, scope, null));
    try std.testing.expectError(error.Busy, vault.invalidateNative(std.testing.io));
    try unchanged(&vault, group_charge, 1);
    drop(&group);

    try std.testing.expectError(error.MissingDerivedEntry, take(&db, &vault, rank, scope, null));
    try unchanged(&vault, 0, 0);
}

test "native compound group rank custody keeps the 33-byte name charge and refuses the wrong proof" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var db = try openStore(&tmp, "pair-custody");
    defer db.close();
    var vault: custody.Store = .{};
    defer vault.deinit();
    const scope = scopeOf(&db);
    try commitSchema(&db, compound_definition);

    var bare_work: secondary.AuditWork = .{};
    var bare: ?custody.Store.NativeBorrow = try take(&db, &vault, bare_selected, scope, &bare_work);
    defer drop(&bare);
    try std.testing.expect(bare_work.schema_loads != 0);
    try expectFields(bare.?.proof, &.{}, &.{});
    const empty_charge = bare.?.proof.definitionBytes();
    const canonical_len = bare.?.proof.canonical_definition.len;
    drop(&bare);
    try vault.invalidateNative(std.testing.io);
    try unchanged(&vault, 0, 0);

    try commitDocument(&db, compound_definition, compound_selected, "{\"group\":\"A\",\"rank\":1}");
    var group_name = [_]u8{ 'g', 'r', 'o', 'u', 'p' };
    var rank_name = [_]u8{ 'r', 'a', 'n', 'k' };
    const owned_names = [_][]const u8{ &group_name, &rank_name };
    var owned = compound_selected;
    owned.compound_fields = &owned_names;
    var fresh: secondary.AuditWork = .{};
    var pair: ?custody.Store.NativeBorrow = try take(&db, &vault, owned, scope, &fresh);
    defer drop(&pair);
    try std.testing.expect(fresh.schema_loads != 0);
    group_name[0] = 'x';
    rank_name[0] = 'x';
    try expectFields(pair.?.proof, &.{}, &.{ "group", "rank" });
    try std.testing.expectEqual(canonical_len, pair.?.proof.canonical_definition.len);
    const pair_charge = pair.?.proof.definitionBytes();
    try std.testing.expectEqual(empty_charge + pair_field_bytes, pair_charge);
    try std.testing.expectEqual(pair_charge, vault.definition_bytes);
    try expectCaps(&vault);
    const held: usize = 1;
    try unchanged(&vault, pair_charge, held);

    var omitted = compound_selected;
    omitted.compound_fields = &.{};
    try std.testing.expectError(error.ExtraDerivedEntry, take(&db, &vault, omitted, scope, null));
    try unchanged(&vault, pair_charge, held);
    try expectFields(pair.?.proof, &.{}, &.{ "group", "rank" });
    // "group","slot" has the same 5+4 name widths and is not "group","rank".
    var same_width = compound_selected;
    same_width.compound_fields = &.{ "group", "slot" };
    try std.testing.expectError(error.InvalidCompoundFields, take(&db, &vault, same_width, scope, null));
    var invalid = compound_selected;
    invalid.compound_fields = &.{"group"};
    try std.testing.expectError(error.InvalidCompoundFields, take(&db, &vault, invalid, scope, null));
    try std.testing.expectError(error.Busy, vault.invalidateNative(std.testing.io));
    try unchanged(&vault, pair_charge, held);

    drop(&pair);
    try unchanged(&vault, pair_charge, 0);
    var reused: secondary.AuditWork = .{};
    pair = try take(&db, &vault, compound_selected, scope, &reused);
    try std.testing.expectEqual(@as(usize, 0), reused.schema_loads);
    try expectFields(pair.?.proof, &.{}, &.{ "group", "rank" });
    try unchanged(&vault, pair_charge, held);
    drop(&pair);

    try std.testing.expect((try prepareMiss(&db, &vault, omitted, scope)) == null);
    try std.testing.expect((try prepareMiss(&db, &vault, same_width, scope)) == null);
    try std.testing.expectError(error.InvalidCompoundFields, prepareMiss(&db, &vault, invalid, scope));
    try unchanged(&vault, pair_charge, 0);

    try publishSuccessor(&db, &vault, compound_selected, scope);
    try unchanged(&vault, pair_charge + pair_charge, 0);
    var successor_work: secondary.AuditWork = .{};
    pair = try take(&db, &vault, compound_selected, scope, &successor_work);
    try std.testing.expectEqual(@as(usize, 0), successor_work.schema_loads);
    try std.testing.expectEqual(@as(usize, 0), successor_work.document_visits);
    try expectFields(pair.?.proof, &.{}, &.{ "group", "rank" });
    try std.testing.expectEqual(pair_charge, pair.?.proof.definitionBytes());
    // The predecessor occupies an earlier slot and does not match the new root.
    try unchanged(&vault, pair_charge, held);
    try std.testing.expectError(error.InvalidCompoundFields, take(&db, &vault, invalid, scope, null));
    try std.testing.expectError(error.Busy, vault.invalidateNative(std.testing.io));
    try unchanged(&vault, pair_charge, held);
    drop(&pair);

    try std.testing.expectError(error.ExtraDerivedEntry, take(&db, &vault, omitted, scope, null));
    try unchanged(&vault, 0, 0);
}
