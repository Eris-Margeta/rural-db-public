const std = @import("std");
const rural = @import("rural");
const a = std.testing.allocator;
const state = rural.state_engine;
const docs = rural.documents;
const definition: rural.document_schema.Definition = .{ .id = "item", .version = 1, .fields = &.{.{ .name = "n", .primitive = .integer, .unique = true }} };
const options: rural.database.Options = .{ .state = .{ .max_receipts = 1024 }, .journal = .{ .max_payload = 1024 * 1024, .max_log_bytes = 4 * 1024 * 1024 } };

fn write(id: u8, head: u64, record_id: []const u8, body: []const u8, revision: ?u64) docs.Write {
    return .{ .request_id = .{id} ** 16, .branch_id = 1, .expected_head = head, .expected_revision = revision, .collection = "items", .id = record_id, .schema = definition, .owner_id = "o", .scope_id = "i", .body_json = body };
}
fn commit(engine: *state.Engine, id: u8, command: state.Command) !state.Receipt {
    var prepared = try engine.prepare(.{ .context = engine.currentContext(), .receipt_epoch = engine.receipt_epochs.active, .request_id = .{id} ** 16, .request_hash = state.Engine.hashCommand(command), .command = command });
    defer prepared.deinit();
    return try engine.commit(&prepared);
}

test "pure lowerer leaves source unchanged and staged predecessor is authoritative" {
    var engine = try state.Engine.init(a, .{ .max_receipts = 32, .max_records_per_branch = 16, .max_mutations = 32, .max_branches = 2 });
    defer engine.deinit();
    var first_root = try engine.snapshot(1);
    defer first_root.deinit();
    var arena = std.heap.ArenaAllocator.init(a);
    defer arena.deinit();
    const create_a = try docs.lowerBatch(arena.allocator(), &first_root, .{}, &.{.{ .write = write(1, 0, "a", "{\"n\":1}", null), .mode = .create }}, null);
    try std.testing.expectEqual(@as(u64, 0), engine.lastSequence());
    try std.testing.expectEqual(@as(usize, 0), first_root.count());
    try std.testing.expectEqual(@as(u64, 1), (try commit(&engine, 1, create_a)).head);
    var second_root = try engine.snapshot(1);
    defer second_root.deinit();
    const create_b = try docs.lowerBatch(arena.allocator(), &second_root, .{}, &.{.{ .write = write(2, 1, "b", "{\"n\":2}", null), .mode = .create }}, null);
    try std.testing.expectEqual(@as(u64, 2), (try commit(&engine, 2, create_b)).head);
    var current = try engine.snapshot(1);
    defer current.deinit();
    try std.testing.expect(current.get("document/items/a") != null);
    try std.testing.expect(current.get("document/items/b") != null);
    // Lowering preserves domain-order checks; Engine enforces stale expected head.
    const stale = try docs.lowerBatch(arena.allocator(), &current, .{}, &.{.{ .write = write(3, 1, "c", "{\"n\":3}", null), .mode = .create }}, null);
    try std.testing.expectError(error.HeadConflict, commit(&engine, 3, stale));
    try std.testing.expectError(error.UniqueViolation, docs.lowerBatch(arena.allocator(), &current, .{}, &.{.{ .write = write(4, 1, "c", "{\"n\":1}", null), .mode = .create }}, null));
    _ = try commit(&engine, 6, .{ .fork = .{ .source_branch_id = 1, .target_branch_id = 2, .expected_source_head = 2 } });
    var other = try engine.snapshot(2);
    defer other.deinit();
    try std.testing.expectError(error.InvalidBranch, docs.lowerBatch(arena.allocator(), &other, .{}, &.{.{ .write = write(5, 2, "c", "{\"n\":3}", null), .mode = .create }}, null));
}

test "returned generation delete key and document bytes outlive source root" {
    var engine = try state.Engine.init(a, .{ .max_receipts = 32, .max_records_per_branch = 16, .max_mutations = 32, .max_branches = 2 });
    var engine_live = true;
    defer if (engine_live) engine.deinit();
    var setup_arena = std.heap.ArenaAllocator.init(a);
    defer setup_arena.deinit();
    const sa = setup_arena.allocator();
    const schema_bytes = try rural.schema_catalog.encode(sa, definition);
    const body = try std.json.parseFromSliceLeaky(std.json.Value, sa, "{\"n\":1}", .{});
    const document_bytes = try rural.document.encode(sa, .{ .id = "a", .collection = "items", .schema_id = "item", .schema_version = 1, .revision = 1, .owner_id = "o", .scope_id = "i" }, body);
    const derived_key = try rural.document_index.secondary.generationEntryKey(sa, 9, "items", "n", .{ .integer = 1 }, "a");
    const setup: state.Command = .{ .batch = .{ .branch_id = 1, .expected_head = 0, .mutations = &.{
        .{ .create = .{ .key = "schema/items", .value = schema_bytes } },
        .{ .create = .{ .key = "document/items/a", .value = document_bytes } },
        .{ .create = .{ .key = derived_key, .value = "" } },
    } } };
    _ = try commit(&engine, 1, setup);
    var root = try engine.snapshot(1);
    var root_live = true;
    defer if (root_live) root.deinit();
    var lower_arena = std.heap.ArenaAllocator.init(a);
    defer lower_arena.deinit();
    const command = try docs.lowerBatch(lower_arena.allocator(), &root, .{}, &.{.{ .write = write(2, 1, "a", "ignored", 1), .mode = .delete }}, 9);
    root.deinit();
    root_live = false;
    engine.deinit();
    engine_live = false;
    try std.testing.expectEqual(@as(usize, 2), command.batch.mutations.len);
    try std.testing.expectEqualStrings(derived_key, command.batch.mutations[0].delete);
    try std.testing.expect(std.mem.indexOf(u8, command.batch.mutations[1].put.value, "\"deleted\":true") != null);
    _ = state.Engine.hashCommand(command);
}

test "ordered create replace delete maintains generation and counts derived mutations" {
    var engine = try state.Engine.init(a, .{ .max_receipts = 32, .max_records_per_branch = 16, .max_mutations = 32, .max_branches = 2 });
    defer engine.deinit();
    var setup_arena = std.heap.ArenaAllocator.init(a);
    defer setup_arena.deinit();
    const schema_bytes = try rural.schema_catalog.encode(setup_arena.allocator(), definition);
    _ = try commit(&engine, 30, .{ .batch = .{ .branch_id = 1, .expected_head = 0, .mutations = &.{.{ .create = .{ .key = "schema/items", .value = schema_bytes } }} } });
    var root = try engine.snapshot(1);
    defer root.deinit();
    var arena = std.heap.ArenaAllocator.init(a);
    defer arena.deinit();
    const items: []const docs.BatchItem = &.{
        .{ .write = write(31, 1, "a", "{\"n\":1}", null), .mode = .create },
        .{ .write = write(31, 1, "a", "{\"n\":2}", 1), .mode = .replace },
        .{ .write = write(31, 1, "a", "ignored", 2), .mode = .delete },
    };
    var tight: state.Limits = .{};
    tight.max_mutations = 6;
    try std.testing.expectError(error.MutationLimit, docs.lowerBatch(arena.allocator(), &root, tight, items, 9));
    const command = try docs.lowerBatch(arena.allocator(), &root, .{}, items, 9);
    try std.testing.expectEqual(@as(usize, 7), command.batch.mutations.len);
    _ = try commit(&engine, 31, command);
    var resulting = try engine.snapshot(1);
    defer resulting.deinit();
    const first = try rural.document_index.secondary.generationEntryKey(arena.allocator(), 9, "items", "n", .{ .integer = 1 }, "a");
    const second = try rural.document_index.secondary.generationEntryKey(arena.allocator(), 9, "items", "n", .{ .integer = 2 }, "a");
    try std.testing.expect(resulting.get(first) == null);
    try std.testing.expect(resulting.get(second) == null);
    try std.testing.expect(std.mem.indexOf(u8, resulting.get("document/items/a").?, "\"deleted\":true") != null);
}

test "wrapper and pure command produce identical durable bytes and hashes" {
    var first_tmp = std.testing.tmpDir(.{});
    defer first_tmp.cleanup();
    var second_tmp = std.testing.tmpDir(.{});
    defer second_tmp.cleanup();
    var wrapper = try rural.database.Database.open(a, std.testing.io, first_tmp.dir, "db", options);
    defer wrapper.close();
    const wrapper_namespace = try wrapper.status();
    var direct = try rural.database.Database.open(a, std.testing.io, second_tmp.dir, "db", options);
    defer direct.close();
    const direct_namespace = try direct.status();
    const item: docs.BatchItem = .{ .write = write(8, 0, "a", "{\"n\":1}", null), .mode = .create };
    const wrapper_result = try docs.batchWithOptions(a, &wrapper, .{8} ** 16, &.{item}, .{ .incarnation = wrapper_namespace.store_id, .receipt_epoch = wrapper_namespace.receipt_epoch, .logical_request_hash = .{0x44} ** 32 });
    var snapshot = try direct.snapshot(1, (try direct.status()).context);
    defer snapshot.deinit();
    var arena = std.heap.ArenaAllocator.init(a);
    defer arena.deinit();
    const command = try docs.lowerBatch(arena.allocator(), &snapshot, direct.options.state, &.{item}, null);
    const direct_result = try direct.transact(direct_namespace.store_id, .{ .context = (try direct.status()).context, .receipt_epoch = direct_namespace.receipt_epoch, .request_id = .{8} ** 16, .request_hash = state.Engine.hashCommand(command), .logical_request_hash = .{0x44} ** 32, .command = command });
    try std.testing.expectEqual(wrapper_result.receipt.request_hash, direct_result.receipt.request_hash);
    const left = (try docs.get(a, &wrapper, 1, "items", "a")).?;
    defer a.free(left);
    const right = (try docs.get(a, &direct, 1, "items", "a")).?;
    defer a.free(right);
    try std.testing.expectEqualSlices(u8, left, right);
}

test "logical replay precedes stale invalid lowering and proof tracks rejection boundary" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var db = try rural.database.Database.open(a, std.testing.io, tmp.dir, "db", options);
    defer db.close();
    const namespace = try db.status();
    const original = try docs.batchWithOptions(a, &db, .{1} ** 16, &.{.{ .write = write(1, 0, "a", "{\"n\":1}", null), .mode = .create }}, .{ .incarnation = namespace.store_id, .receipt_epoch = namespace.receipt_epoch, .logical_request_hash = .{0x44} ** 32 });
    var proof = true;
    const retry = try docs.batchWithOptions(a, &db, .{1} ** 16, &.{.{ .write = write(1, 0, "a", "bad JSON", null), .mode = .create }}, .{ .incarnation = namespace.store_id, .receipt_epoch = namespace.receipt_epoch, .logical_request_hash = .{0x44} ** 32, .rejection_proven = &proof });
    try std.testing.expect(retry.replayed);
    try std.testing.expectEqual(original.receipt.sequence, retry.receipt.sequence);
    try std.testing.expect(!proof);
    proof = true;
    try std.testing.expectError(error.IdempotencyConflict, docs.batchWithOptions(a, &db, .{1} ** 16, &.{.{ .write = write(1, 0, "a", "bad JSON", null), .mode = .create }}, .{ .incarnation = namespace.store_id, .receipt_epoch = namespace.receipt_epoch, .logical_request_hash = .{0x55} ** 32, .rejection_proven = &proof }));
    try std.testing.expect(!proof);
    proof = true;
    try std.testing.expectError(error.UniqueViolation, docs.batchWithOptions(a, &db, .{2} ** 16, &.{.{ .write = write(2, 1, "b", "{\"n\":1}", null), .mode = .create }}, .{ .incarnation = namespace.store_id, .receipt_epoch = namespace.receipt_epoch, .logical_request_hash = .{0x55} ** 32, .rejection_proven = &proof }));
    try std.testing.expect(proof);
    proof = true;
    try std.testing.expectError(error.HeadConflict, docs.batchWithOptions(a, &db, .{3} ** 16, &.{.{ .write = write(3, 0, "b", "{\"n\":2}", null), .mode = .create }}, .{ .incarnation = namespace.store_id, .receipt_epoch = namespace.receipt_epoch, .logical_request_hash = .{0x66} ** 32, .rejection_proven = &proof }));
    try std.testing.expect(!proof);
}

test "raw receipt keeps legacy lowering error and cannot certify rejection" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var db = try rural.database.Database.open(a, std.testing.io, tmp.dir, "db", options);
    defer db.close();
    const namespace = try db.status();
    const raw: state.Command = .{ .batch = .{ .branch_id = 1, .expected_head = 0,
        .mutations = &.{.{ .create = .{ .key = "raw/key", .value = "stored" } }} } };
    _ = try db.transact(namespace.store_id, .{ .context = (try db.status()).context, .receipt_epoch = namespace.receipt_epoch, .request_id = .{9} ** 16,
        .request_hash = state.Engine.hashCommand(raw), .command = raw });
    const invalid: docs.BatchItem = .{ .write = write(9, 1, "a", "ignored", null), .mode = .replace };
    var proof = true;
    try std.testing.expectError(error.MissingExpectedRevision, docs.batchWithOptions(a, &db, .{9} ** 16, &.{invalid}, .{ .incarnation = namespace.store_id, .receipt_epoch = namespace.receipt_epoch, .rejection_proven = &proof }));
    try std.testing.expect(!proof);
    try std.testing.expectError(error.MissingExpectedRevision, docs.batchWithOptions(a, &db, .{9} ** 16, &.{invalid}, .{ .incarnation = namespace.store_id, .receipt_epoch = namespace.receipt_epoch }));
    proof = true;
    try std.testing.expectError(error.MissingExpectedRevision, docs.batchWithOptions(a, &db, .{10} ** 16, &.{invalid}, .{ .incarnation = namespace.store_id, .receipt_epoch = namespace.receipt_epoch, .rejection_proven = &proof }));
    try std.testing.expect(proof);
}

test "all lowerer allocation failures release temporary state" {
    var engine = try state.Engine.init(a, .{ .max_receipts = 32, .max_records_per_branch = 16, .max_mutations = 32, .max_branches = 2 });
    defer engine.deinit();
    var snapshot = try engine.snapshot(1);
    defer snapshot.deinit();
    try std.testing.checkAllAllocationFailures(a, struct {
        fn run(allocator: std.mem.Allocator, source: *const state.Snapshot) !void {
            var arena = std.heap.ArenaAllocator.init(allocator);
            defer arena.deinit();
            _ = try docs.lowerBatch(arena.allocator(), source, .{}, &.{
                .{ .write = write(1, 0, "a", "{\"n\":1}", null), .mode = .create },
                .{ .write = write(1, 0, "b", "{\"n\":2}", null), .mode = .create },
            }, null);
        }
    }.run, .{&snapshot});
}

const AppendProbe = struct {
    threadlocal var active: ?*AppendProbe = null;

    database: *rural.database.Database,
    proof: *bool,
    target: ?std.Io.File.Handle = null,
    fires: usize = 0,
    size_at_fire: u64 = 0,
    sequence_at_fire: u64 = 0,
    writes: usize = 0,
    syncs: usize = 0,
    writes_at_fire: usize = 0,
    syncs_at_fire: usize = 0,
    proof_at_fire: bool = true,

    fn observe(context: *anyopaque) void {
        const self: *AppendProbe = @ptrCast(@alignCast(context));
        self.fires += 1;
        self.size_at_fire = self.database.backend.wal.journal.size;
        self.sequence_at_fire = self.database.backend.wal.journal.lastSequence();
        self.proof_at_fire = self.proof.*;
        self.writes_at_fire = self.writes;
        self.syncs_at_fire = self.syncs;
    }

    fn write(userdata: ?*anyopaque, file: std.Io.File, header: []const u8, data: []const []const u8, splat: usize, offset: u64) std.Io.File.WritePositionalError!usize {
        if (active) |self| {
            if (self.target != null and self.target.? == file.handle) self.writes += 1;
        }
        return std.testing.io.vtable.fileWritePositional(userdata, file, header, data, splat, offset);
    }

    fn sync(userdata: ?*anyopaque, file: std.Io.File) std.Io.File.SyncError!void {
        if (active) |self| {
            if (self.target != null and self.target.? == file.handle) self.syncs += 1;
        }
        return std.testing.io.vtable.fileSync(userdata, file);
    }

    fn hook(self: *AppendProbe) rural.database.BeforeAppendHook {
        return .{ .context = self, .run = observe };
    }
};

test "before-append hook fires once for a fresh batch and skips replay rejection and lowering failure" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var vtable = std.testing.io.vtable.*;
    vtable.fileWritePositional = AppendProbe.write;
    vtable.fileSync = AppendProbe.sync;
    const io: std.Io = .{ .userdata = std.testing.io.userdata, .vtable = &vtable };
    var db = try rural.database.Database.open(a, io, tmp.dir, "db", options);
    defer db.close();
    const namespace = try db.status();
    var head: u64 = 0;
    var proof = true;
    var probe = AppendProbe{ .database = &db, .proof = &proof, .target = db.backend.wal.journal.file.handle };
    const previous = AppendProbe.active;
    AppendProbe.active = &probe;
    defer AppendProbe.active = previous;

    const omitted = try docs.batchWithOptions(a, &db, .{1} ** 16, &.{.{ .write = write(1, head, "n", "{\"n\":7}", null), .mode = .create }}, .{ .incarnation = namespace.store_id, .receipt_epoch = namespace.receipt_epoch });
    try std.testing.expect(!omitted.replayed);
    head += 1;
    const explicit_null = try docs.batchWithOptions(a, &db, .{2} ** 16, &.{.{ .write = write(2, head, "m", "{\"n\":8}", null), .mode = .create }}, .{ .incarnation = namespace.store_id, .receipt_epoch = namespace.receipt_epoch, .before_append_hook = null });
    try std.testing.expect(!explicit_null.replayed);
    head += 1;
    try std.testing.expectEqual(@as(usize, 0), probe.fires);
    const omitted_bytes = (try docs.get(a, &db, 1, "items", "n")).?;
    defer a.free(omitted_bytes);
    const null_bytes = (try docs.get(a, &db, 1, "items", "m")).?;
    defer a.free(null_bytes);
    try std.testing.expect(omitted_bytes.len > 0 and null_bytes.len > 0);

    const size_before = db.backend.wal.journal.size;
    const sequence_before = db.backend.wal.journal.lastSequence();
    const writes_before = probe.writes;
    const syncs_before = probe.syncs;
    const admitted = try docs.batchWithOptions(a, &db, .{3} ** 16, &.{.{ .write = write(3, head, "a", "{\"n\":1}", null), .mode = .create }}, .{ .incarnation = namespace.store_id, .receipt_epoch = namespace.receipt_epoch, .logical_request_hash = .{0x44} ** 32, .rejection_proven = &proof, .before_append_hook = probe.hook() });
    try std.testing.expect(!admitted.replayed);
    try std.testing.expect(!proof);
    try std.testing.expectEqual(@as(usize, 1), probe.fires);
    try std.testing.expect(!probe.proof_at_fire);
    try std.testing.expectEqual(writes_before, probe.writes_at_fire);
    try std.testing.expectEqual(syncs_before, probe.syncs_at_fire);
    try std.testing.expect(probe.writes > writes_before);
    try std.testing.expect(probe.syncs > syncs_before);
    try std.testing.expectEqual(size_before, probe.size_at_fire);
    try std.testing.expectEqual(sequence_before, probe.sequence_at_fire);
    const grown = (try db.backend.wal.journal.file.stat(std.testing.io)).size;
    try std.testing.expect(grown > size_before);
    try std.testing.expectEqual(grown, db.backend.wal.journal.size);
    try std.testing.expectEqual(sequence_before + 1, db.backend.wal.journal.lastSequence());
    try std.testing.expectEqual(sequence_before + 1, (try db.status()).sequence);
    head += 1;

    proof = true;
    const replay = try docs.batchWithOptions(a, &db, .{3} ** 16, &.{.{ .write = write(3, head, "a", "bad JSON", null), .mode = .create }}, .{ .incarnation = namespace.store_id, .receipt_epoch = namespace.receipt_epoch, .logical_request_hash = .{0x44} ** 32, .rejection_proven = &proof, .before_append_hook = probe.hook() });
    try std.testing.expect(replay.replayed);
    try std.testing.expectEqual(admitted.receipt.sequence, replay.receipt.sequence);
    try std.testing.expect(!proof);
    proof = true;
    try std.testing.expectError(error.IdempotencyConflict, docs.batchWithOptions(a, &db, .{3} ** 16, &.{.{ .write = write(3, head, "a", "bad JSON", null), .mode = .create }}, .{ .incarnation = namespace.store_id, .receipt_epoch = namespace.receipt_epoch, .logical_request_hash = .{0x55} ** 32, .rejection_proven = &proof, .before_append_hook = probe.hook() }));
    try std.testing.expect(!proof);
    proof = true;
    try std.testing.expectError(error.UniqueViolation, docs.batchWithOptions(a, &db, .{4} ** 16, &.{.{ .write = write(4, head, "b", "{\"n\":1}", null), .mode = .create }}, .{ .incarnation = namespace.store_id, .receipt_epoch = namespace.receipt_epoch, .logical_request_hash = .{0x55} ** 32, .rejection_proven = &proof, .before_append_hook = probe.hook() }));
    try std.testing.expect(proof);
    proof = true;
    try std.testing.expectError(error.HeadConflict, docs.batchWithOptions(a, &db, .{5} ** 16, &.{.{ .write = write(5, 0, "c", "{\"n\":2}", null), .mode = .create }}, .{ .incarnation = namespace.store_id, .receipt_epoch = namespace.receipt_epoch, .logical_request_hash = .{0x66} ** 32, .rejection_proven = &proof, .before_append_hook = probe.hook() }));
    try std.testing.expect(!proof);
    proof = true;
    const stale_revision: docs.BatchItem = .{ .write = write(6, head, "a", "ignored", null), .mode = .replace };
    try std.testing.expectError(error.MissingExpectedRevision, docs.batchWithOptions(a, &db, .{6} ** 16, &.{stale_revision}, .{ .incarnation = namespace.store_id, .receipt_epoch = namespace.receipt_epoch, .rejection_proven = &proof, .before_append_hook = probe.hook() }));
    try std.testing.expect(proof);
    try std.testing.expectError(error.InvalidDocument, docs.batchWithOptions(a, &db, .{7} ** 16, &.{.{ .write = write(7, head, "d", "[]", null), .mode = .create }}, .{ .incarnation = namespace.store_id, .receipt_epoch = namespace.receipt_epoch, .before_append_hook = probe.hook() }));
    try std.testing.expectEqual(@as(usize, 1), probe.fires);

    const raw: state.Command = .{ .batch = .{ .branch_id = 1, .expected_head = head, .mutations = &.{.{ .create = .{ .key = "raw/key", .value = "stored" } }} } };
    _ = try db.transact(namespace.store_id, .{ .context = (try db.status()).context, .receipt_epoch = namespace.receipt_epoch, .request_id = .{8} ** 16, .request_hash = state.Engine.hashCommand(raw), .command = raw });
    head += 1;
    const invalid: docs.BatchItem = .{ .write = write(8, head, "e", "ignored", null), .mode = .replace };
    proof = true;
    try std.testing.expectError(error.MissingExpectedRevision, docs.batchWithOptions(a, &db, .{8} ** 16, &.{invalid}, .{ .incarnation = namespace.store_id, .receipt_epoch = namespace.receipt_epoch, .rejection_proven = &proof, .before_append_hook = probe.hook() }));
    try std.testing.expect(!proof);
    proof = true;
    try std.testing.expectError(error.MissingExpectedRevision, docs.batchWithOptions(a, &db, .{9} ** 16, &.{invalid}, .{ .incarnation = namespace.store_id, .receipt_epoch = namespace.receipt_epoch, .rejection_proven = &proof, .before_append_hook = probe.hook() }));
    try std.testing.expect(proof);
    try std.testing.expectEqual(@as(usize, 1), probe.fires);
    try std.testing.expectEqual(head, (try db.status()).sequence);

    var failing = std.testing.FailingAllocator.init(a, .{ .fail_index = 0 });
    const bytes_before_oom = (try db.backend.wal.journal.file.stat(std.testing.io)).size;
    proof = true;
    try std.testing.expectError(error.OutOfMemory, docs.batchWithOptions(failing.allocator(), &db, .{10} ** 16, &.{.{ .write = write(10, head, "alloc", "{\"n\":30}", null), .mode = .create }}, .{ .incarnation = namespace.store_id, .receipt_epoch = namespace.receipt_epoch, .logical_request_hash = .{10} ** 32, .rejection_proven = &proof, .before_append_hook = probe.hook() }));
    try std.testing.expectEqual(@as(usize, 1), probe.fires);
    try std.testing.expectEqual(bytes_before_oom, db.backend.wal.journal.size);
    try std.testing.expectEqual(bytes_before_oom, (try db.backend.wal.journal.file.stat(std.testing.io)).size);
    try std.testing.expect(db.backend.wal.journal.recovery == .clean);
    try std.testing.expect(!(try db.status()).recovery_required);
    const allocated = try docs.batchWithOptions(a, &db, .{10} ** 16, &.{.{ .write = write(10, head, "alloc", "{\"n\":30}", null), .mode = .create }}, .{ .incarnation = namespace.store_id, .receipt_epoch = namespace.receipt_epoch, .logical_request_hash = .{10} ** 32, .rejection_proven = &proof, .before_append_hook = probe.hook() });
    try std.testing.expect(!allocated.replayed);
    try std.testing.expectEqual(@as(usize, 2), probe.fires);
    head += 1;

    const fires_before_journal_oom = probe.fires;
    const journal_bytes = db.backend.wal.journal.size;
    const journal_sequence = db.backend.wal.journal.lastSequence();
    const writes_before_journal_oom = probe.writes;
    const syncs_before_journal_oom = probe.syncs;
    proof = true;
    var tiny_storage: [1]u8 = undefined;
    var tiny = std.heap.FixedBufferAllocator.init(&tiny_storage);
    const saved_allocator = db.backend.wal.journal.allocator;
    {
        db.backend.wal.journal.allocator = tiny.allocator();
        defer db.backend.wal.journal.allocator = saved_allocator;
        try std.testing.expectError(error.OutOfMemory, docs.batchWithOptions(a, &db, .{11} ** 16, &.{.{ .write = write(11, head, "oom", "{\"n\":31}", null), .mode = .create }}, .{ .incarnation = namespace.store_id, .receipt_epoch = namespace.receipt_epoch, .logical_request_hash = .{11} ** 32, .rejection_proven = &proof, .before_append_hook = probe.hook() }));
    }
    try std.testing.expectEqual(fires_before_journal_oom + 1, probe.fires);
    try std.testing.expect(!probe.proof_at_fire);
    try std.testing.expect(!proof);
    try std.testing.expectEqual(writes_before_journal_oom, probe.writes_at_fire);
    try std.testing.expectEqual(syncs_before_journal_oom, probe.syncs_at_fire);
    try std.testing.expectEqual(writes_before_journal_oom, probe.writes);
    try std.testing.expectEqual(syncs_before_journal_oom, probe.syncs);
    try std.testing.expectEqual(journal_bytes, probe.size_at_fire);
    try std.testing.expectEqual(journal_sequence, probe.sequence_at_fire);
    try std.testing.expectEqual(journal_bytes, db.backend.wal.journal.size);
    try std.testing.expectEqual(journal_bytes, (try db.backend.wal.journal.file.stat(std.testing.io)).size);
    try std.testing.expectEqual(journal_sequence, db.backend.wal.journal.lastSequence());
    try std.testing.expectEqual(journal_sequence, (try db.status()).sequence);
    try std.testing.expect(db.backend.wal.journal.recovery == .clean);
    try std.testing.expect(!(try db.status()).recovery_required);
    const retried = try docs.batchWithOptions(a, &db, .{11} ** 16, &.{.{ .write = write(11, head, "oom", "{\"n\":31}", null), .mode = .create }}, .{ .incarnation = namespace.store_id, .receipt_epoch = namespace.receipt_epoch, .logical_request_hash = .{11} ** 32, .rejection_proven = &proof, .before_append_hook = probe.hook() });
    try std.testing.expect(!retried.replayed);
    try std.testing.expect(!proof);
    try std.testing.expectEqual(fires_before_journal_oom + 2, probe.fires);
    try std.testing.expect(probe.writes > writes_before_journal_oom);
    try std.testing.expect(probe.syncs > syncs_before_journal_oom);
    try std.testing.expect((try db.backend.wal.journal.file.stat(std.testing.io)).size > journal_bytes);
}
