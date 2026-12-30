//! Exact-root index custody across RAM admission and native publication.
const std = @import("std");
const builtin = @import("builtin");
const catalog = @import("model/catalog.zig");
const custody = @import("service/index_custody.zig");
const database = @import("engine/database.zig");
const docs = @import("commands/documents.zig");
const document = @import("model/document.zig");
const execute = @import("query/execute.zig");
const fault_io = @import("storage/grove_fault_io.zig");
const format = @import("storage/grove_format.zig");
const native = @import("storage/native_backend.zig");
const plan = @import("query/plan.zig");
const secondary = @import("model/secondary_index.zig");
const state = @import("engine/state.zig");
const vector_binding = @import("service/vector_binding.zig");
const vector_search = @import("query/vector_search.zig");

const t = std.testing;
const a = t.allocator;
const io = t.io;
const selected: docs.MaintainedIndex = .{ .collection = "items", .generation = 7 };
const native_selected: docs.MaintainedIndex = .{
    .collection = selected.collection,
    .generation = selected.generation,
    .audit_limits = secondary.native_admission_limits,
};
const scope: custody.Scope = .{ .store_id = @splat(1), .open_id = 1, .authority = @splat(2) };
const definition = @as(@import("model/schema.zig").Definition, .{
    .id = "item",
    .version = 1,
    .fields = &.{.{ .name = "rank", .primitive = .integer, .required = true, .unique = true }},
});

const Records = struct {
    schema_key: []const u8,
    schema_bytes: []const u8,
    doc_key: []const u8,
    doc_bytes: [2][]const u8,
    index_key: [2][]const u8,

    fn init(allocator: std.mem.Allocator) !Records {
        var result: Records = .{
            .schema_key = try catalog.key(allocator, selected.collection),
            .schema_bytes = try catalog.encode(allocator, definition),
            .doc_key = try document.key(allocator, selected.collection, "one"),
            .doc_bytes = undefined,
            .index_key = undefined,
        };
        for (0..2) |i| {
            const rank: i64 = @intCast(i + 1);
            var body: std.json.ObjectMap = .{};
            try body.put(allocator, "rank", .{ .integer = rank });
            result.doc_bytes[i] = try document.encode(allocator, .{
                .id = "one",
                .collection = selected.collection,
                .schema_id = definition.id,
                .schema_version = 1,
                .revision = @intCast(i + 1),
                .owner_id = "owner",
                .scope_id = "items",
            }, .{ .object = body });
            result.index_key[i] = try secondary.generationEntryKey(allocator, selected.generation, selected.collection, "rank", .{ .integer = rank }, "one");
        }
        return result;
    }

    fn initial(self: Records) [3]state.Mutation {
        return .{
            .{ .create = .{ .key = self.schema_key, .value = self.schema_bytes } },
            .{ .create = .{ .key = self.doc_key, .value = self.doc_bytes[0] } },
            .{ .create = .{ .key = self.index_key[0], .value = "" } },
        };
    }

    fn replacement(self: Records) [3]state.Mutation {
        return .{
            .{ .put = .{ .key = self.doc_key, .value = self.doc_bytes[1] } },
            .{ .delete = self.index_key[0] },
            .{ .create = .{ .key = self.index_key[1], .value = "" } },
        };
    }
};

fn request(context: state.Context, head: u64, id: u8, mutations: []const state.Mutation) state.Request {
    const command: state.Command = .{ .batch = .{ .branch_id = 1, .expected_head = head, .mutations = mutations } };
    return .{
        .receipt_epoch = 1,
        .context = context,
        .request_id = @splat(id),
        .request_hash = state.Engine.hashCommand(command),
        .command = command,
    };
}

fn apply(engine: *state.Engine, intent: state.Request) !void {
    var prepared = try engine.prepare(intent);
    defer prepared.deinit();
    _ = try engine.commit(&prepared);
}

fn query(allocator: std.mem.Allocator, snapshot: *const state.Snapshot, proof: *const secondary.VerifiedGeneration, rank: i64) !usize {
    const predicate: plan.Predicate = .{ .compare = .{ .field = "rank", .operator = .eq, .value = .{ .integer = rank } } };
    var rows = try execute.run(allocator, snapshot, .{
        .branch_id = 1,
        .collection = selected.collection,
        .limit = 2,
        .predicates = &.{predicate},
    }, .{ .qualified_generation = proof });
    return countRows(&rows);
}

fn countRows(rows: *std.array_list.Managed(execute.Result)) !usize {
    defer rows.deinit();
    defer for (rows.items) |row| {
        rows.allocator.free(row.id);
        rows.allocator.free(row.encoded);
    };
    for (rows.items) |row| try t.expectEqualStrings("one", row.id);
    return rows.items.len;
}

fn vectorFor(snapshot: *const state.Snapshot) !vector_search.Binding {
    return vector_binding.ramBinding(.{
        .store_id = scope.store_id,
        .session_id = @splat(3),
        .open_id = scope.open_id,
        .branch_id = snapshot.branch_id,
        .head = snapshot.head,
        .observed_sequence = snapshot.observed_sequence,
        .authority_head = 0,
    }, .{ .space = 1, .generation = selected.generation, .dimension = 1, .metric = .dot });
}

test "index custody refuses the old proof at the new root and rebuilds from that root" {
    var arena = std.heap.ArenaAllocator.init(a);
    defer arena.deinit();
    const records = try Records.init(arena.allocator());
    var engine = try state.Engine.init(a, .{});
    defer engine.deinit();
    try apply(&engine, request(engine.currentContext(), 0, 1, &records.initial()));
    var before = try engine.snapshot(1);
    defer before.deinit();
    var vault: custody.Store = .{};
    defer vault.deinit();
    var old = try vault.acquire(a, io, &before, selected, scope, null);
    defer old.deinit();
    try t.expectEqual(1, try query(a, &before, old.proof, 1));

    const changes = records.replacement();
    try apply(&engine, request(engine.currentContext(), before.head, 2, changes[0..2]));
    var stale = try engine.snapshot(1);
    defer stale.deinit();
    try t.expectError(error.StaleSnapshot, query(a, &stale, old.proof, 1));
    try t.expectError(error.IndexNotReady, vault.acquire(a, io, &stale, selected, scope, null));
    try t.expectEqual(1, try query(a, &before, old.proof, 1));

    const old_vector = try vectorFor(&before);
    const current_vector = try vectorFor(&stale);
    const vectors: []const vector_search.Candidate = &.{.{ .id = "one", .revision = 2, .coordinates = &.{2} }};
    try t.expectError(error.RootMismatch, vector_search.search(old_vector, current_vector, &.{1}, vectors, 1));
    const result = try vector_search.search(current_vector, current_vector, &.{1}, vectors, 1);
    try t.expectEqual(1, result.count);
    try t.expectEqual(2, result.hits[0].revision);

    var rebuild = try secondary.planBackfillPage(a, &stale, selected.collection, selected.generation, null, .{}, 1024);
    defer rebuild.deinit();
    try t.expect(rebuild.complete);
    try t.expectEqual(stale.head, rebuild.head);
    try t.expectEqual(1, rebuild.mutations.len);
    try t.expectEqualSlices(u8, records.index_key[1], rebuild.mutations[0].create.key);
    try apply(&engine, request(engine.currentContext(), rebuild.head, 3, rebuild.mutations));
    var repaired = try engine.snapshot(1);
    defer repaired.deinit();
    var work: secondary.AuditWork = .{};
    var fresh = try vault.acquire(a, io, &repaired, selected, scope, &work);
    defer fresh.deinit();
    try t.expect(work.document_decodes > 0);
    try t.expectEqual(0, try query(a, &repaired, fresh.proof, 1));
    try t.expectEqual(1, try query(a, &repaired, fresh.proof, 2));
}

const native_options: native.Options = .{
    .mode = .create,
    .store_id = @splat(5),
    .incarnation = @splat(6),
    .receipt_cap = 16,
    .limits = .{ .max_records = 16, .max_file_bytes = 256 * 1024, .max_read_bytes = 1024 * 1024, .max_write_bytes = 256 * 1024 },
    .max_total_read_bytes = 64 * 1024 * 1024,
    .max_total_write_bytes = 8 * 1024 * 1024,
};

fn openNative(parent: std.Io.Dir, mode: native.OpenMode, fault: ?native.PublicationFault) !database.Database {
    var options = native_options;
    options.mode = mode;
    options.publication_fault = fault;
    if (mode == .create) try parent.createDir(io, "store", .fromMode(0o700));
    return database.Database.openNative(a, io, parent, "store", options);
}

fn install(db: *database.Database, records: Records) !void {
    const status = try db.status();
    _ = try db.transact(db.store_id, request(status.context, 0, 1, &records.initial()));
}

fn nativeQuery(db: *database.Database, vault: *custody.Store, rank: i64, work: ?*secondary.AuditWork) !usize {
    var handle = try db.nativeRead(1);
    defer handle.deinit();
    var proof = try vault.acquireNative(handle.allocator, io, &handle.view, native_selected, .{ .store_id = db.store_id, .open_id = db.open_id, .authority = scope.authority }, work, null, handle.reservation);
    defer proof.deinit();
    const predicate: plan.Predicate = .{ .compare = .{ .field = "rank", .operator = .eq, .value = .{ .integer = rank } } };
    var rows = try execute.runSource(handle.allocator, .{ .disk = &handle.view }, .{
        .branch_id = 1,
        .collection = selected.collection,
        .limit = 2,
        .predicates = &.{predicate},
    }, .{ .qualified_native_generation = proof.proof, .read_reservation = handle.reservation });
    return countRows(&rows);
}

fn durableValue(db: *database.Database, key: []const u8) !?[]u8 {
    var handle = try db.nativeRead(1);
    defer handle.deinit();
    const source: @import("engine/read_view.zig").Source = .{ .disk = &handle.view };
    var buffer: [8192]u8 = undefined;
    const entry = try source.getInto(key, &buffer, null) orelse return null;
    return try a.dupe(u8, entry.value);
}

const Crash = struct {
    fault: fault_io.State = .{},

    fn visit(_: *anyopaque, point: format.FaultPoint, ordinal: u64) format.FaultAction {
        return if (point == .metadata_rename and ordinal == 1) .crash else .proceed;
    }

    fn inject(ctx: *anyopaque, point: native.PublicationPoint) anyerror!void {
        const self: *Crash = @ptrCast(@alignCast(ctx));
        if (point == .before_replace) fault_io.observe(fault_io.link(&self.fault), .metadata_rename);
    }

    fn replace(parent: std.Io.Dir, records: Records) !void {
        var cut: Crash = .{};
        const hook: format.FaultHook = .{ .context = &cut, .visit = visit };
        cut.fault.attach(format, &hook);
        var db = try openNative(parent, .existing, .{ .context = &cut, .inject = inject });
        defer db.close();
        const status = try db.status();
        _ = try db.transact(db.store_id, request(status.context, status.sequence, 2, &records.replacement()));
    }
};

test "index custody crash before CURRENT swap keeps the old index queryable" {
    if (builtin.os.tag != .linux) return error.SkipZigTest;
    var tmp = t.tmpDir(.{});
    defer tmp.cleanup();
    var arena = std.heap.ArenaAllocator.init(a);
    defer arena.deinit();
    const records = try Records.init(arena.allocator());
    {
        var db = try openNative(tmp.dir, .create, null);
        defer db.close();
        try install(&db, records);
    }
    const store = try tmp.dir.openDir(io, "store", .{});
    defer store.close(io);
    const before = try store.readFileAlloc(io, "CURRENT", a, .limited(1024));
    defer a.free(before);

    const linux = std.os.linux;
    const pid = linux.fork();
    try t.expectEqual(.SUCCESS, std.posix.errno(pid));
    if (pid == 0) {
        Crash.replace(tmp.dir, records) catch |err| {
            std.debug.print("index replacement child failed: {s}\n", .{@errorName(err)});
            linux.exit_group(91);
        };
        linux.exit_group(92);
    }
    var status: u32 = undefined;
    while (true) {
        const waited = linux.waitpid(@intCast(pid), &status, 0);
        if (std.posix.errno(waited) == .INTR) continue;
        try t.expectEqual(pid, waited);
        break;
    }
    try t.expect(linux.W.IFSIGNALED(status));
    try t.expectEqual(linux.SIG.KILL, linux.W.TERMSIG(status));
    const after = try store.readFileAlloc(io, "CURRENT", a, .limited(1024));
    defer a.free(after);
    try t.expectEqualSlices(u8, before, after);

    var db = try openNative(tmp.dir, .existing, null);
    defer db.close();
    var vault: custody.Store = .{};
    defer vault.deinit();
    try t.expectEqual(1, try nativeQuery(&db, &vault, 1, null));
    try t.expectEqual(0, try nativeQuery(&db, &vault, 2, null));
    const root = try db.status();
    try t.expectEqual(1, root.sequence);

    const mutations = records.replacement();
    _ = db.transact(db.store_id, request(root.context, root.sequence, 2, &mutations)) catch |err| retry: {
        // An identical retry can collide with the unselected run left by the crash.
        try t.expectEqual(error.PathAlreadyExists, err);
        try t.expectEqual(root.sequence, (try db.status()).sequence);
        try t.expectEqual(1, try nativeQuery(&db, &vault, 1, null));
        break :retry try db.transact(db.store_id, request(root.context, root.sequence, 3, &mutations));
    };
    try t.expectEqual(root.sequence + 1, (try db.status()).sequence);
    try t.expectEqual(0, try nativeQuery(&db, &vault, 1, null));
    try t.expectEqual(1, try nativeQuery(&db, &vault, 2, null));
}

test "index custody retirement refuses a live borrow and a retired generation refuses queries" {
    var tmp = t.tmpDir(.{});
    defer tmp.cleanup();
    var arena = std.heap.ArenaAllocator.init(a);
    defer arena.deinit();
    const records = try Records.init(arena.allocator());
    var db = try openNative(tmp.dir, .create, null);
    defer db.close();
    var vault: custody.Store = .{};
    defer vault.deinit();
    try install(&db, records);
    {
        var handle = try db.nativeRead(1);
        defer handle.deinit();
        var borrowed = try vault.acquireNative(handle.allocator, io, &handle.view, native_selected, .{ .store_id = db.store_id, .open_id = db.open_id, .authority = scope.authority }, null, null, handle.reservation);
        defer borrowed.deinit();
        try t.expectError(error.Busy, vault.invalidateNative(io));
    }
    try vault.invalidateNative(io);
    try t.expectEqual(0, vault.definition_bytes);
    const root = try db.status();
    _ = try db.transact(db.store_id, request(root.context, root.sequence, 2, &.{.{ .delete = records.index_key[0] }}));
    try t.expectError(error.MissingDerivedEntry, nativeQuery(&db, &vault, 1, null));
    try t.expectEqual(0, vault.definition_bytes);
}

const Builder = struct {
    db: *database.Database,
    root: @import("storage/paged_store.zig").RootId,
    intent: state.Request,
    start: *std.Io.Event,
    ready: std.Io.Event = .unset,
    result: anyerror!void = undefined,

    fn run(self: *Builder) void {
        self.ready.set(io);
        self.start.waitUncancelable(io);
        self.result = self.build();
    }

    fn build(self: *Builder) !void {
        _ = try self.db.transactNativeLowered(self.db.store_id, self.intent, self.root, null);
    }
};

test "index custody lets one of two builders publish a generation from the same root" {
    var tmp = t.tmpDir(.{});
    defer tmp.cleanup();
    var arena = std.heap.ArenaAllocator.init(a);
    defer arena.deinit();
    const records = try Records.init(arena.allocator());
    var db = try openNative(tmp.dir, .create, null);
    defer db.close();
    const initial = records.initial();
    const empty = try db.status();
    _ = try db.transact(db.store_id, request(empty.context, 0, 1, initial[0..2]));
    var root = try db.nativeRead(1);
    defer root.deinit();
    var start: std.Io.Event = .unset;
    var first: Builder = .{ .db = &db, .root = root.selected_root, .intent = request(root.context, root.branch.head, 2, initial[2..]), .start = &start };
    var second: Builder = .{ .db = &db, .root = root.selected_root, .intent = request(root.context, root.branch.head, 3, initial[2..]), .start = &start };
    {
        const left = try std.Thread.spawn(.{}, Builder.run, .{&first});
        defer left.join();
        errdefer start.set(io);
        const right = try std.Thread.spawn(.{}, Builder.run, .{&second});
        defer right.join();
        first.ready.waitUncancelable(io);
        second.ready.waitUncancelable(io);
        start.set(io);
    }
    var winners: usize = 0;
    for ([_]anyerror!void{ first.result, second.result }) |outcome| {
        if (outcome) |_| winners += 1 else |err| try t.expectEqual(error.StaleLoweringRoot, err);
    }
    try t.expectEqual(1, winners);
    try t.expectEqual(2, (try db.status()).sequence);
    var vault: custody.Store = .{};
    defer vault.deinit();
    try t.expectEqual(1, try nativeQuery(&db, &vault, 1, null));
}

test "index custody preserves durable definition and derived record bytes on reopen" {
    var tmp = t.tmpDir(.{});
    defer tmp.cleanup();
    var arena = std.heap.ArenaAllocator.init(a);
    defer arena.deinit();
    const records = try Records.init(arena.allocator());
    const keys = [_][]const u8{ records.schema_key, records.index_key[0] };
    var original: [keys.len][]const u8 = undefined;
    {
        var db = try openNative(tmp.dir, .create, null);
        defer db.close();
        var vault: custody.Store = .{};
        defer vault.deinit();
        try install(&db, records);
        try t.expectEqual(1, try nativeQuery(&db, &vault, 1, null));
        for (keys, &original) |key, *value| {
            const bytes = (try durableValue(&db, key)) orelse return error.MissingRecord;
            defer a.free(bytes);
            value.* = try arena.allocator().dupe(u8, bytes);
        }
    }
    var reopened = try openNative(tmp.dir, .existing, null);
    defer reopened.close();
    for (keys, original) |key, bytes| {
        const actual = (try durableValue(&reopened, key)) orelse return error.MissingRecord;
        defer a.free(actual);
        try t.expectEqualSlices(u8, bytes, actual);
    }
    var vault: custody.Store = .{};
    defer vault.deinit();
    var work: secondary.AuditWork = .{};
    try t.expectEqual(1, try nativeQuery(&reopened, &vault, 1, &work));
    try t.expect(work.document_decodes > 0);
    work = .{};
    try t.expectEqual(1, try nativeQuery(&reopened, &vault, 1, &work));
    try t.expectEqual(0, work.document_decodes);
}

test "index custody refuses malformed and alternate collection ids" {
    var arena = std.heap.ArenaAllocator.init(a);
    defer arena.deinit();
    const records = try Records.init(arena.allocator());
    var engine = try state.Engine.init(a, .{});
    defer engine.deinit();
    try apply(&engine, request(engine.currentContext(), 0, 1, &records.initial()));
    var snapshot = try engine.snapshot(1);
    defer snapshot.deinit();
    var vault: custody.Store = .{};
    defer vault.deinit();
    var held = try vault.acquire(a, io, &snapshot, selected, scope, null);
    defer held.deinit();
    const bytes = vault.definition_bytes;
    const oversized = [_]u8{'a'} ** 4096;
    for ([_]struct { id: []const u8, refusal: anyerror }{
        .{ .id = "", .refusal = error.InvalidIdentifier },
        .{ .id = "../", .refusal = error.SchemaNotFound }, // Escaped as a logical key component.
        .{ .id = "items\x00", .refusal = error.InvalidIdentifier },
        .{ .id = &oversized, .refusal = error.InvalidIdentifier },
        .{ .id = "Items", .refusal = error.SchemaNotFound },
        .{ .id = "ITEMS", .refusal = error.SchemaNotFound },
    }) |case| {
        var candidate = selected;
        candidate.collection = case.id;
        try t.expectError(case.refusal, vault.acquire(a, io, &snapshot, candidate, scope, null));
        try t.expectEqual(1, vault.active);
        try t.expectEqual(bytes, vault.definition_bytes);
    }
    try t.expectEqual(1, try query(a, &snapshot, held.proof, 1));
}

const Model = enum { cold, pending, published };

test "index custody matches a three-state reference for 320 seeded traces" {
    const seed: u64 = 0x1118_c057_0d7;
    errdefer std.debug.print("index custody seed=0x{x}\n", .{seed});
    var prng = std.Random.DefaultPrng.init(seed);
    const random = prng.random();
    var arena = std.heap.ArenaAllocator.init(a);
    defer arena.deinit();
    const records = try Records.init(arena.allocator());
    var engine = try state.Engine.init(a, .{});
    defer engine.deinit();
    try apply(&engine, request(engine.currentContext(), 0, 1, &records.initial()));
    var before = try engine.snapshot(1);
    defer before.deinit();
    const replacement = records.replacement();
    const intent = request(engine.currentContext(), before.head, 2, &replacement);
    try apply(&engine, intent);
    var after = try engine.snapshot(1);
    defer after.deinit();
    const lowered: custody.Lowered = .{ .command_hash = intent.request_hash, .before_nonce = before.root_nonce, .branch = 1 };
    var wrong_scope = scope;
    wrong_scope.authority[0] ^= 1;
    var wrong_lowering = lowered;
    wrong_lowering.command_hash[0] ^= 1;

    var terminal: [3]usize = @splat(0);
    for (0..320) |trial| {
        errdefer std.debug.print("index custody trial={d}\n", .{trial});
        var vault: custody.Store = .{};
        defer vault.deinit();
        var held = try vault.acquire(a, io, &before, selected, scope, null);
        defer held.deinit();
        const charge = vault.definition_bytes;
        var model: Model = .cold;
        var token: ?custody.Candidate = null;
        for (0..12) |step| {
            const action = random.enumValue(enum { stage, foreign, stale, publish, cancel, read_old });
            errdefer std.debug.print("step={d} state={s} action={s}\n", .{ step, @tagName(model), @tagName(action) });
            switch (action) {
                .stage => if (model == .cold) {
                    const previous = token;
                    token = (try vault.prepareSuccessor(a, io, &before, &after, selected, scope, lowered, &intent, null)) orelse
                        return error.ExpectedCandidate;
                    if (previous != null) {
                        try t.expect(!vault.publish(io, previous));
                        try t.expect(!vault.cancel(io, previous));
                    }
                    model = .pending;
                },
                .foreign => try t.expectEqual(null, try vault.prepareSuccessor(a, io, &before, &after, selected, wrong_scope, lowered, &intent, null)),
                .stale => try t.expectError(error.StaleSnapshot, vault.prepareSuccessor(a, io, &before, &after, selected, scope, wrong_lowering, &intent, null)),
                .publish => {
                    try t.expectEqual(model == .pending, vault.publish(io, token));
                    if (model == .pending) model = .published;
                },
                .cancel => {
                    try t.expectEqual(model == .pending, vault.cancel(io, token));
                    if (model == .pending) model = .cold;
                },
                .read_old => {
                    try t.expectEqual(1, try query(a, &before, held.proof, 1));
                    try t.expectError(error.StaleSnapshot, query(a, &after, held.proof, 1));
                },
            }
            try t.expectEqual(if (model == .cold) charge else charge * 2, vault.definition_bytes);
            try t.expectEqual(1, vault.active);
        }
        terminal[@intFromEnum(model)] += 1;
        var work: secondary.AuditWork = .{};
        var current = try vault.acquire(a, io, &after, selected, scope, &work);
        defer current.deinit();
        try t.expectEqual(model == .published, work.document_decodes == 0);
        try t.expectEqual(0, try query(a, &after, current.proof, 1));
        try t.expectEqual(1, try query(a, &after, current.proof, 2));
    }
    for (terminal) |count| if (count == 0) {
        std.debug.print("index custody terminal counts={any}\n", .{terminal});
        return error.UncoveredModelState;
    };
}
