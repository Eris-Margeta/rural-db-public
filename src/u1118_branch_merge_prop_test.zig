//! Seeded properties for record merge, document publication and branch identity.
const std = @import("std");
const rural = @import("rural");
const testing = std.testing;
const a = testing.allocator;
const Allocator = std.mem.Allocator;
const catalog = rural.branch_catalog;
const document = rural.document;
const documents = rural.document_merge;
const merge = rural.branch_merge;
const pins = rural.branch_pins;
const state = rural.state_engine;

const seeds = [_]u64{
    0, 1, 0x6272_616e_6368, 0x6d65_7267_65, 0x7069_6e73, 0xdead_beef, 0x9e37_79b9_7f4a_7c15, ~@as(u64, 0),
};
const cases_per_seed = 32;

fn runCases(comptime name: []const u8, comptime run: fn (std.Random) anyerror!void) !void {
    for (seeds) |seed| {
        var prng = std.Random.DefaultPrng.init(seed);
        for (0..cases_per_seed) |case| {
            run(prng.random()) catch |err| {
                std.debug.print("{s}: seed=0x{x}, case={d}, error={s}\n", .{ name, seed, case, @errorName(err) });
                return err;
            };
        }
    }
    std.debug.print("{s}: {d} cases ({d} seeds x {d})\n", .{ name, seeds.len * cases_per_seed, seeds.len, cases_per_seed });
}

const record_ids = [_][]const u8{ "a", "b", "c", "d", "e", "f", "g", "h", "i", "j", "k", "l" };
const RecordSet = std.ArrayList(merge.Record);

const Disjoint = struct {
    base: RecordSet = .empty,
    branches: [3]RecordSet = @splat(.empty),
    first_two: RecordSet = .empty,
    combined: RecordSet = .empty,

    fn init(arena: Allocator, random: std.Random) !Disjoint {
        var owners = [record_ids.len]usize{ 0, 1, 2, 3, 0, 1, 2, 3, 0, 1, 2, 3 };
        random.shuffle(usize, &owners);
        var used = [4]usize{ 0, 0, 0, 0 };
        var fixture: Disjoint = .{};
        for (record_ids, owners) |id, owner| {
            const ordinal = used[owner];
            used[owner] += 1;
            const before = if (owner != 3 and ordinal == 0) null else try std.fmt.allocPrint(arena, "base-{x}", .{random.int(u64)});
            const after = if (owner == 3) before else if (ordinal == 1) null else try std.fmt.allocPrint(arena, "edit-{x}", .{random.int(u64)});
            if (before) |value| try fixture.base.append(arena, .{ .id = id, .value = value });
            if (after) |value| try fixture.combined.append(arena, .{ .id = id, .value = value });
            if (if (owner < 2) after else before) |value| try fixture.first_two.append(arena, .{ .id = id, .value = value });
            for (&fixture.branches, 0..) |*branch, i| {
                if (if (i == owner) after else before) |value| try branch.append(arena, .{ .id = id, .value = value });
            }
        }
        return fixture;
    }
};

fn merged(base: merge.Snapshot, source: merge.Snapshot, target: merge.Snapshot) !merge.Result {
    var plan = try merge.diff(a, .{}, base, source, target);
    defer plan.deinit();
    for (plan.changes) |change| try testing.expect(change != .conflict);
    return merge.resolve(a, .{}, &plan, source.head, target.head, &.{});
}

fn recordSnapshot(id: u64, head: u64, records: []const merge.Record) merge.Snapshot {
    return .{ .branch_id = id, .head = head, .records = records };
}

fn expectRecords(expected: []const merge.Record, actual: []const merge.Record) !void {
    try testing.expectEqual(expected.len, actual.len);
    for (expected, actual) |want, got| {
        try testing.expectEqualStrings(want.id, got.id);
        try testing.expectEqualStrings(want.value, got.value);
    }
}

fn commutative(random: std.Random) !void {
    var arena = std.heap.ArenaAllocator.init(a);
    defer arena.deinit();
    const f = try Disjoint.init(arena.allocator(), random);
    const base = recordSnapshot(1, 1, f.base.items);
    const left = recordSnapshot(3, 2, f.branches[0].items);
    const right = recordSnapshot(4, 3, f.branches[1].items);

    var lr = try merged(base, left, right);
    defer lr.deinit();
    var rl = try merged(base, right, left);
    defer rl.deinit();
    try expectRecords(f.first_two.items, lr.records);
    try expectRecords(lr.records, rl.records);
}

fn associative(random: std.Random) !void {
    var arena = std.heap.ArenaAllocator.init(a);
    defer arena.deinit();
    const f = try Disjoint.init(arena.allocator(), random);
    const base = recordSnapshot(1, 1, f.base.items);
    const x = recordSnapshot(3, 2, f.branches[0].items);
    const y = recordSnapshot(4, 3, f.branches[1].items);
    const z = recordSnapshot(5, 4, f.branches[2].items);

    var xy = try merged(base, x, y);
    defer xy.deinit();
    var yz = try merged(base, y, z);
    defer yz.deinit();
    var left = try merged(base, recordSnapshot(y.branch_id, 5, xy.records), z);
    defer left.deinit();
    var right = try merged(base, x, recordSnapshot(z.branch_id, 6, yz.records));
    defer right.deinit();
    try expectRecords(f.combined.items, left.records);
    try expectRecords(left.records, right.records);
}

const collection = "notes";
const store_id: [16]u8 = @splat(1);
const doc_ids = [_][]const u8{ "a", "b", "c" };
const doc_keys = [_][]const u8{ "document/notes/a", "document/notes/b", "document/notes/c" };
const main = catalog.main_branch;
const child = catalog.first_data_branch;
const grandchild = child + 1;

fn commit(engine: *state.Engine, command: state.Command) !void {
    var request_id: state.RequestId = @splat(0);
    std.mem.writeInt(u64, request_id[0..8], engine.sequence + 1, .little);
    var prepared = try engine.prepare(.{
        .receipt_epoch = engine.receipt_epochs.active,
        .context = engine.currentContext(),
        .request_id = request_id,
        .request_hash = state.Engine.hashCommand(command),
        .command = command,
    });
    defer prepared.deinit();
    _ = try engine.commit(&prepared);
}

fn encodedDoc(arena: Allocator, index: usize, revision: u64, value: u32) ![]u8 {
    const body = try std.fmt.allocPrint(arena, "{{\"value\":\"{x}\"}}", .{value});
    return document.encode(arena, .{
        .collection = collection,
        .id = doc_ids[index],
        .schema_id = "note",
        .schema_version = 1,
        .revision = revision,
        .owner_id = "owner",
        .scope_id = collection,
    }, try document.parseBody(arena, body));
}

fn newEngine(arena: Allocator, values: [doc_ids.len]u32) !state.Engine {
    var engine = try state.Engine.init(a, .{ .max_receipts = 16, .max_branches = 8 });
    errdefer engine.deinit();
    const schema = try rural.schema_catalog.encode(arena, .{
        .id = "note",
        .version = 1,
        .fields = &.{.{ .name = "value", .primitive = .string }},
    });
    var mutations: [doc_ids.len + 1]state.Mutation = undefined;
    mutations[0] = .{ .create = .{ .key = try rural.schema_catalog.key(arena, collection), .value = schema } };
    for (values, 0..) |value, i| {
        mutations[i + 1] = .{ .create = .{ .key = doc_keys[i], .value = try encodedDoc(arena, i, 1, value) } };
    }
    try commit(&engine, .{ .batch = .{ .branch_id = main, .expected_head = 0, .mutations = &mutations } });
    return engine;
}

fn fork(engine: *state.Engine, parent: u64, branch: u64) !void {
    try commit(engine, .{ .fork = .{ .source_branch_id = parent, .target_branch_id = branch, .expected_source_head = try engine.branchHead(parent) } });
}

fn edit(arena: Allocator, engine: *state.Engine, branch: u64, index: usize, value: u32) !void {
    try commit(engine, .{ .batch = .{
        .branch_id = branch,
        .expected_head = try engine.branchHead(branch),
        .mutations = &.{.{ .put = .{ .key = doc_keys[index], .value = try encodedDoc(arena, index, 2, value) } }},
    } });
}

fn compare(arena: Allocator, engine: *const state.Engine, base: *const state.Snapshot, source: *const state.Snapshot, target: *const state.Snapshot) !documents.Plan {
    const lineage = try engine.branchInfos(arena, 8);
    try testing.expectEqual(base.head, try documents.baseHead(lineage, source.branch_id, target.branch_id));
    return documents.compare(arena, store_id, collection, base, source, target, null);
}

fn applyMerge(arena: Allocator, engine: *state.Engine, plan: *const documents.Plan, target: *const state.Snapshot) !void {
    const items = try documents.resolve(arena, plan, .{1} ** 16, &.{});
    try commit(engine, try rural.documents.lowerBatch(arena, target, engine.limits, items, null));
}

fn expectSameBranch(engine: *const state.Engine, before: *const state.Snapshot) !void {
    var after = try engine.snapshot(before.branch_id);
    defer after.deinit();
    try testing.expectEqual(before.head, after.head);
    try testing.expectEqual(before.count(), after.count());
    var entries = before.iterator();
    defer entries.deinit();
    while (entries.next()) |entry| try testing.expectEqualStrings(entry.value, after.get(entry.key) orelse return error.MissingRecord);
}

fn selfNoOp(random: std.Random) !void {
    var arena = std.heap.ArenaAllocator.init(a);
    defer arena.deinit();
    const owned = arena.allocator();
    var engine = try newEngine(owned, randomValues(random));
    defer engine.deinit();
    try fork(&engine, main, child);
    const index = random.uintLessThan(usize, doc_ids.len);
    try edit(owned, &engine, child, index, random.int(u32));
    var before = try engine.snapshot(child);
    defer before.deinit();
    const sequence = engine.sequence;
    const lineage = try engine.branchInfos(owned, 8);
    try testing.expectError(error.UnsupportedMerge, documents.baseHead(lineage, child, child));
    try testing.expectError(error.UnsupportedMerge, documents.compare(owned, store_id, collection, &before, &before, &before, null));
    try expectSameBranch(&engine, &before);
    try testing.expectEqual(sequence, engine.sequence);
}

fn ancestorNoOp(random: std.Random) !void {
    var arena = std.heap.ArenaAllocator.init(a);
    defer arena.deinit();
    const owned = arena.allocator();
    const values = randomValues(random);
    var engine = try newEngine(owned, values);
    defer engine.deinit();
    var base = try engine.snapshot(main);
    defer base.deinit();
    try fork(&engine, main, child);
    try fork(&engine, child, grandchild);
    const index = random.uintLessThan(usize, doc_ids.len);
    const updated = values[index] ^ random.intRangeAtMost(u32, 1, std.math.maxInt(u32));
    const already_applied = random.boolean();
    if (already_applied) try edit(owned, &engine, grandchild, index, updated);
    try edit(owned, &engine, main, index, updated);
    var source = try engine.snapshot(grandchild);
    defer source.deinit();
    var target = try engine.snapshot(main);
    defer target.deinit();
    const sequence = engine.sequence;

    const plan = try compare(owned, &engine, &base, &source, &target);
    try testing.expectEqual(@as(usize, 0), plan.changes.len);
    try testing.expectError(error.NoChanges, documents.resolve(owned, &plan, .{1} ** 16, &.{}));
    try expectSameBranch(&engine, &source);
    try expectSameBranch(&engine, &target);
    try testing.expectEqual(sequence, engine.sequence);
}

fn randomValues(random: std.Random) [doc_ids.len]u32 {
    var values: [doc_ids.len]u32 = undefined;
    for (&values) |*value| value.* = random.int(u32);
    return values;
}

fn conflictIsAtomic(random: std.Random) !void {
    var arena = std.heap.ArenaAllocator.init(a);
    defer arena.deinit();
    const owned = arena.allocator();
    const values = randomValues(random);
    var engine = try newEngine(owned, values);
    defer engine.deinit();
    var base = try engine.snapshot(main);
    defer base.deinit();
    try fork(&engine, main, child);

    // An independent update sorts before the conflict and must not be applied.
    const index = random.intRangeAtMost(usize, 1, doc_ids.len - 1);
    const variant = random.int(u30);
    try edit(owned, &engine, child, 0, values[0] ^ 1);
    try edit(owned, &engine, child, index, values[index] ^ (@as(u32, variant) | 0x4000_0000));
    try edit(owned, &engine, main, index, values[index] ^ (@as(u32, variant) | 0x8000_0000));
    var source = try engine.snapshot(child);
    defer source.deinit();
    var target = try engine.snapshot(main);
    defer target.deinit();
    const sequence = engine.sequence;

    const plan = try compare(owned, &engine, &base, &source, &target);
    try testing.expectEqual(@as(usize, 2), plan.changes.len);
    try testing.expectEqual(.update, plan.changes[0].kind);
    try testing.expectEqualStrings(doc_ids[0], plan.changes[0].id);
    const conflict = plan.changes[1];
    try testing.expectEqual(.conflict, conflict.kind);
    try testing.expectEqualStrings(doc_ids[index], conflict.id);
    for ([_]std.json.Value{ conflict.base_body, conflict.source_body, conflict.target_body }, [_]*const state.Snapshot{ &base, &source, &target }) |body, snapshot| {
        const original = try document.decode(owned, snapshot.get(doc_keys[index]).?);
        try testing.expectEqualStrings(original.body.object.get("value").?.string, body.object.get("value").?.string);
    }
    try testing.expectError(error.UnresolvedConflict, documents.resolve(owned, &plan, .{1} ** 16, &.{}));
    try expectSameBranch(&engine, &source);
    try expectSameBranch(&engine, &target);
    try testing.expectEqual(sequence, engine.sequence);
}

fn pinKey(random: std.Random, root: pins.Root, kind: pins.OwnerKind) pins.Key {
    var owner: pins.OwnerId = undefined;
    random.bytes(&owner);
    return .{ .root = root, .kind = kind, .owner = owner };
}

fn pinSurvivesDropAndMerge(random: std.Random) !void {
    var arena = std.heap.ArenaAllocator.init(a);
    defer arena.deinit();
    const owned = arena.allocator();
    const values = randomValues(random);
    var engine = try newEngine(owned, values);
    defer engine.deinit();
    var base = try engine.snapshot(main);
    defer base.deinit();
    try fork(&engine, main, child);
    var parent = try engine.snapshot(child);
    defer parent.deinit();
    try fork(&engine, child, grandchild);

    var retained = try pins.Pins.init(a, 3);
    defer retained.deinit();
    const ancestor_pin = pinKey(random, .{ .branch_id = main, .head = base.head }, .merge_base);
    const parent_pin = pinKey(random, .{ .branch_id = child, .head = parent.head }, .merge_base);
    const cursor_pin = pinKey(random, parent_pin.root, .cursor);
    try retained.retain(ancestor_pin);
    try retained.retain(parent_pin);
    try retained.retain(cursor_pin);
    try commit(&engine, .{ .drop = .{ .branch_id = child, .expected_head = parent.head } });
    try testing.expect((try engine.branchInfo(child)).deleted);
    try testing.expect(retained.retains(parent_pin.root));

    const index = random.uintLessThan(usize, doc_ids.len);
    const updated = values[index] ^ random.intRangeAtMost(u32, 1, std.math.maxInt(u32));
    try edit(owned, &engine, grandchild, index, updated);
    var source = try engine.snapshot(grandchild);
    defer source.deinit();
    const plan = try compare(owned, &engine, &base, &source, &base);
    try testing.expectEqual(@as(usize, 1), plan.changes.len);
    try applyMerge(owned, &engine, &plan, &base);
    var target = try engine.snapshot(main);
    defer target.deinit();
    try testing.expect(target.head > base.head);
    try testing.expectEqualStrings(source.get(doc_keys[index]).?, target.get(doc_keys[index]).?);
    try testing.expectEqualStrings(try encodedDoc(owned, index, 1, values[index]), parent.get(doc_keys[index]).?);
    try testing.expectEqualStrings(parent.get(doc_keys[index]).?, base.get(doc_keys[index]).?);
    try expectSameBranch(&engine, &source);
    try testing.expect(retained.retains(ancestor_pin.root));
    try testing.expect(retained.retains(parent_pin.root));
    try testing.expect(!retained.retains(.{ .branch_id = main, .head = target.head }));
    try retained.release(parent_pin);
    try testing.expect(retained.retains(parent_pin.root));
    try retained.release(cursor_pin);
    try testing.expect(!retained.retains(parent_pin.root));
    try testing.expect(retained.retains(ancestor_pin.root));
}

fn recreateName(random: std.Random) !void {
    const limits: catalog.Limits = .{ .max_live = 3, .max_lifetime = 6, .max_depth = 2 };
    var branches = try catalog.Catalog.init(a, limits);
    defer branches.deinit();
    const head = random.int(u64);
    const old_id = random.intRangeAtMost(u64, child, std.math.maxInt(u32));
    var buffer: [24]u8 = undefined;
    const name = try std.fmt.bufPrint(&buffer, "topic-{x}", .{random.int(u64)});
    try branches.registerMain("main");
    try branches.registerFork(old_id, main, head, name);
    var retained = try pins.Pins.init(a, 2);
    defer retained.deinit();
    const old_pin = pinKey(random, .{ .branch_id = old_id, .head = head }, .snapshot);
    try retained.retain(old_pin);

    try testing.expectError(error.NameExists, branches.registerFork(old_id + 1, main, head, name));
    try branches.registerDrop(old_id);
    try testing.expectError(error.UnknownBranch, branches.byName(name));
    try testing.expectError(error.BranchExists, branches.registerFork(old_id, main, head, name));
    var recreation = try branches.forkPlan(old_id + 1, main, head, name);
    defer recreation.deinit(a);
    try testing.expectEqual(old_id + 1, recreation.engine_command.fork.target_branch_id);
    try branches.registerFork(old_id + 1, main, head, name);
    // The planned catalog record preserves both identities on reload.
    var restored = try catalog.Catalog.deserialize(a, limits, recreation.catalog_mutation.value);
    defer restored.deinit();
    const live = try restored.byName(name);
    try testing.expectEqual((try branches.byName(name)).id, live.id);
    try testing.expect(!live.deleted);
    const tombstone = try restored.byId(old_id);
    try testing.expect(tombstone.deleted);
    try testing.expectEqualStrings(name, tombstone.name);
    try testing.expectEqual(@as(usize, 2), restored.live_count);
    try testing.expectError(error.BranchDeleted, restored.registerDrop(old_id));
    try testing.expectEqual(live.id, (try restored.byName(name)).id);

    // Same head, owner and kind, differing only by branch identity.
    var new_pin = old_pin;
    new_pin.root.branch_id = live.id;
    try testing.expect(retained.retains(old_pin.root));
    try testing.expect(!retained.retains(new_pin.root));
    try testing.expectError(error.UnknownPin, retained.release(new_pin));
    try retained.retain(new_pin);
    try retained.release(old_pin);
    try testing.expect(!retained.retains(old_pin.root));
    try testing.expect(retained.retains(new_pin.root));
}

test "branch merge property: disjoint record edits commute" {
    try runCases("commutativity", commutative);
}

test "branch merge property: disjoint record edits associate" {
    try runCases("associativity", associative);
}

test "branch merge property: self-merge has no effects" {
    try runCases("self-merge", selfNoOp);
}

test "branch merge property: an ancestor merge with no new edits has no effects" {
    try runCases("ancestor no-op", ancestorNoOp);
}

test "branch merge property: an unresolved conflict leaves both branches unchanged" {
    try runCases("conflict atomicity", conflictIsAtomic);
}

test "branch merge property: exact root pins survive branch drop and merge" {
    try runCases("pin retention", pinSurvivesDropAndMerge);
}

test "branch merge property: a recreated name does not inherit pins" {
    try runCases("name recreation", recreateName);
}
