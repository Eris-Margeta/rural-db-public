const std = @import("std");
const rural = @import("rural");
const secondary = rural.document_index.secondary;

test "typed scalar keys preserve integer and byte-string order" {
    const a = std.testing.allocator;
    const inputs = [_]std.json.Value{
        .null,
        .{ .bool = false },
        .{ .bool = true },
        .{ .integer = std.math.minInt(i64) },
        .{ .integer = -1 },
        .{ .integer = 0 },
        .{ .integer = std.math.maxInt(i64) },
        .{ .string = "" },
        .{ .string = "a" },
        .{ .string = "a\x00" },
        .{ .string = "a\x00b" },
        .{ .string = "b" },
    };
    var previous: ?[]u8 = null;
    defer if (previous) |bytes| a.free(bytes);
    for (inputs) |value| {
        const encoded = try secondary.scalarKey(a, value);
        if (previous) |bytes| {
            try std.testing.expect(std.mem.order(u8, bytes, encoded) == .lt);
            a.free(bytes);
        }
        previous = encoded;
    }
    const zero = try secondary.scalarKey(a, .{ .integer = 0 });
    defer a.free(zero);
    const negative_zero = try secondary.scalarKey(a, .{ .number_string = "-0" });
    defer a.free(negative_zero);
    try std.testing.expectEqualSlices(u8, zero, negative_zero);
}

test "tuple boundaries distinguish slash and zero byte inputs" {
    const a = std.testing.allocator;
    const left = try secondary.entryKey(a, "a/b", "c", .{ .string = "x\x00y" }, "d");
    defer a.free(left);
    const right = try secondary.entryKey(a, "a", "b/c", .{ .string = "x\x00y" }, "d");
    defer a.free(right);
    const other = try secondary.entryKey(a, "a/b", "c", .{ .string = "x\x00" }, "yd");
    defer a.free(other);
    try std.testing.expect(!std.mem.eql(u8, left, right));
    try std.testing.expect(!std.mem.eql(u8, left, other));
    const null_key = try secondary.uniqueKey(a, "a", "f", .null);
    defer a.free(null_key);
    const missing_is_not_encoded: ?std.json.Value = null;
    try std.testing.expect(missing_is_not_encoded == null);
}

const definition: rural.document_schema.Definition = .{ .id = "s", .version = 1, .fields = &.{.{ .name = "n", .primitive = .integer, .unique = true }} };

fn add(engine: *rural.state_engine.Engine, ordinal: u8, id: []const u8, n: i64) !void {
    const a = std.testing.allocator;
    const key = try rural.document.key(a, "items", id);
    defer a.free(key);
    const body_json = try std.fmt.allocPrint(a, "{{\"n\":{d}}}", .{n});
    defer a.free(body_json);
    var parsed = try std.json.parseFromSlice(std.json.Value, a, body_json, .{});
    defer parsed.deinit();
    const bytes = try rural.document.encode(a, .{ .id = id, .collection = "items", .schema_id = "s", .schema_version = 1, .revision = 1, .owner_id = "o", .scope_id = "i" }, parsed.value);
    defer a.free(bytes);
    const command: rural.state_engine.Command = .{ .batch = .{ .branch_id = 1, .expected_head = try engine.branchHead(1), .mutations = &.{.{ .put = .{ .key = key, .value = bytes } }} } };
    var prepared = try engine.prepare(.{ .receipt_epoch = engine.receipt_epochs.active, .context = engine.currentContext(), .request_id = .{ordinal} ** 16, .request_hash = rural.state_engine.Engine.hashCommand(command), .command = command });
    defer prepared.deinit();
    _ = try engine.commit(&prepared);
}

test "verified view binds a pinned root while a raw mutation advances another root" {
    const a = std.testing.allocator;
    var engine = try rural.state_engine.Engine.init(a, .{});
    defer engine.deinit();
    try add(&engine, 1, "a", 1);
    var old = try engine.snapshot(1);
    defer old.deinit();
    var view = try secondary.View.init(a, &old, definition, "items", .{});
    defer view.deinit();
    var parsed = try std.json.parseFromSlice(std.json.Value, a, "{\"n\":2}", .{});
    defer parsed.deinit();
    try view.validate("document/items/c", parsed.value);
    try add(&engine, 2, "b", 2);
    // A fresh view must see the raw write; the older view stays tied to its root.
    var current = try engine.snapshot(1);
    defer current.deinit();
    var fresh = try secondary.View.init(a, &current, definition, "items", .{});
    defer fresh.deinit();
    try std.testing.expectError(error.UniqueViolation, fresh.validate("document/items/c", parsed.value));
    try std.testing.expect(view.snapshot != null);
    try std.testing.expectEqual(@as(u64, 1), view.snapshot.?.head);
    try std.testing.expect(fresh.snapshot != null);
    try std.testing.expectEqual(@as(u64, 2), fresh.snapshot.?.head);
}

test "view audits once and updates sequential unique overlay" {
    const a = std.testing.allocator;
    var engine = try rural.state_engine.Engine.init(a, .{});
    defer engine.deinit();
    try add(&engine, 1, "a", 1);
    var snapshot = try engine.snapshot(1);
    defer snapshot.deinit();
    var view = try secondary.View.init(a, &snapshot, definition, "items", .{});
    defer view.deinit();
    try std.testing.expectEqual(@as(usize, 1), view.visited);
    var one = try std.json.parseFromSlice(std.json.Value, a, "{\"n\":1}", .{});
    defer one.deinit();
    var two = try std.json.parseFromSlice(std.json.Value, a, "{\"n\":2}", .{});
    defer two.deinit();
    try std.testing.expectError(error.UniqueViolation, view.validate("document/items/b", one.value));
    try view.apply("document/items/a", one.value, null);
    try view.validate("document/items/b", one.value);
    try view.apply("document/items/b", null, one.value);
    try std.testing.expectError(error.UniqueViolation, view.validate("document/items/c", one.value));
    try view.apply("document/items/b", one.value, two.value);
    try view.validate("document/items/c", one.value);
}

fn exerciseView(allocator: std.mem.Allocator) !void {
    var engine = try rural.state_engine.Engine.init(std.testing.allocator, .{});
    defer engine.deinit();
    try add(&engine, 1, "a", 1);
    var snapshot = try engine.snapshot(1);
    defer snapshot.deinit();
    var view = try secondary.View.init(allocator, &snapshot, definition, "items", .{});
    defer view.deinit();
    var parsed = try std.json.parseFromSlice(std.json.Value, std.testing.allocator, "{\"n\":2}", .{});
    defer parsed.deinit();
    try view.validate("document/items/b", parsed.value);
}

test "verified view releases owned state at every allocation failure" {
    try std.testing.checkAllAllocationFailures(std.testing.allocator, exerciseView, .{});
}

test "branch-local views do not inherit later source writes" {
    const a = std.testing.allocator;
    var engine = try rural.state_engine.Engine.init(a, .{});
    defer engine.deinit();
    try add(&engine, 1, "a", 1);
    const fork: rural.state_engine.Command = .{ .fork = .{ .source_branch_id = 1, .target_branch_id = 2, .expected_source_head = 1 } };
    var prepared = try engine.prepare(.{ .receipt_epoch = engine.receipt_epochs.active, .context = engine.currentContext(), .request_id = .{2} ** 16, .request_hash = rural.state_engine.Engine.hashCommand(fork), .command = fork });
    _ = try engine.commit(&prepared);
    prepared.deinit();
    try add(&engine, 3, "b", 2);
    var branch = try engine.snapshot(2);
    defer branch.deinit();
    var source = try engine.snapshot(1);
    defer source.deinit();
    var fork_view = try secondary.View.init(a, &branch, definition, "items", .{});
    defer fork_view.deinit();
    var source_view = try secondary.View.init(a, &source, definition, "items", .{});
    defer source_view.deinit();
    var parsed = try std.json.parseFromSlice(std.json.Value, a, "{\"n\":2}", .{});
    defer parsed.deinit();
    try fork_view.validate("document/items/c", parsed.value);
    try std.testing.expectError(error.UniqueViolation, source_view.validate("document/items/c", parsed.value));
    try std.testing.expect(fork_view.snapshot != null);
    try std.testing.expectEqual(@as(u64, 2), fork_view.snapshot.?.branch_id);
    try std.testing.expect(source_view.snapshot != null);
    try std.testing.expectEqual(@as(u64, 1), source_view.snapshot.?.branch_id);
}

test "derived plan replaces an old scalar atomically and skips unchanged or missing values" {
    const a = std.testing.allocator;
    var one = try std.json.parseFromSlice(std.json.Value, a, "{\"n\":1}", .{});
    defer one.deinit();
    var same = try std.json.parseFromSlice(std.json.Value, a, "{\"n\":1}", .{});
    defer same.deinit();
    var two = try std.json.parseFromSlice(std.json.Value, a, "{\"n\":2}", .{});
    defer two.deinit();
    var unchanged = try secondary.planDelta(a, definition, "items", "a", one.value, same.value, 4096);
    defer unchanged.deinit();
    try std.testing.expectEqual(@as(usize, 0), unchanged.mutations.len);
    var replaced = try secondary.planDelta(a, definition, "items", "a", one.value, two.value, 4096);
    defer replaced.deinit();
    try std.testing.expectEqual(@as(usize, 2), replaced.mutations.len);
    try std.testing.expect(replaced.mutations[0] == .delete);
    try std.testing.expect(replaced.mutations[1] == .create);
    try std.testing.expect(!std.mem.eql(u8, replaced.mutations[0].delete, replaced.mutations[1].create.key));
    try std.testing.expectError(error.KeyTooLarge, secondary.planDelta(a, definition, "items", "a", one.value, two.value, 1));
    var absent = try std.json.parseFromSlice(std.json.Value, a, "{}", .{});
    defer absent.deinit();
    var missing = try secondary.planDelta(a, definition, "items", "a", absent.value, absent.value, 4096);
    defer missing.deinit();
    try std.testing.expectEqual(@as(usize, 0), missing.mutations.len);
}

fn exerciseDelta(allocator: std.mem.Allocator) !void {
    var one = try std.json.parseFromSlice(std.json.Value, std.testing.allocator, "{\"n\":1}", .{});
    defer one.deinit();
    var two = try std.json.parseFromSlice(std.json.Value, std.testing.allocator, "{\"n\":2}", .{});
    defer two.deinit();
    var delta = try secondary.planDelta(allocator, definition, "items", "a", one.value, two.value, 4096);
    defer delta.deinit();
}

test "derived delta releases owners at allocation failure" {
    try std.testing.checkAllAllocationFailures(std.testing.allocator, exerciseDelta, .{});
}

test "repeated lookups reclaim scratch in a fixed buffer allocator" {
    var engine = try rural.state_engine.Engine.init(std.testing.allocator, .{});
    defer engine.deinit();
    try add(&engine, 1, "a", 1);
    var snapshot = try engine.snapshot(1);
    defer snapshot.deinit();
    // The initial audit needs 128 KiB of parse scratch alongside the index.
    var buffer: [256 * 1024]u8 = undefined;
    var fixed = std.heap.FixedBufferAllocator.init(&buffer);
    var view = try secondary.View.init(fixed.allocator(), &snapshot, definition, "items", .{});
    defer view.deinit();
    var parsed = try std.json.parseFromSlice(std.json.Value, std.testing.allocator, "{\"n\":2}", .{});
    defer parsed.deinit();
    const before_lookups = fixed.end_index;
    for (0..5000) |_| try view.validate("document/items/other", parsed.value);
    try std.testing.expectEqual(before_lookups, fixed.end_index);
}

test "verified uniqueness agrees with independent full-scan oracle" {
    const a = std.testing.allocator;
    var engine = try rural.state_engine.Engine.init(a, .{});
    defer engine.deinit();
    try add(&engine, 1, "a", -3);
    try add(&engine, 2, "b", 0);
    try add(&engine, 3, "c", 7);
    var snapshot = try engine.snapshot(1);
    defer snapshot.deinit();
    var view = try secondary.View.init(a, &snapshot, definition, "items", .{});
    defer view.deinit();
    var candidate: i64 = -5;
    while (candidate < 12) : (candidate += 1) {
        const body_json = try std.fmt.allocPrint(a, "{{\"n\":{d}}}", .{candidate});
        defer a.free(body_json);
        var parsed = try std.json.parseFromSlice(std.json.Value, a, body_json, .{});
        defer parsed.deinit();
        const expected = rural.document_index.validateUnique(a, &snapshot, definition, "items", "new", parsed.value);
        const actual = view.validate("document/items/new", parsed.value);
        if (expected) |_| {
            try actual;
        } else |err| {
            try std.testing.expectEqual(error.UniqueViolation, err);
            try std.testing.expectError(error.UniqueViolation, actual);
        }
    }
}

test "missing unique fields skip while explicit null conflicts" {
    const a = std.testing.allocator;
    const nullable: rural.document_schema.Definition = .{ .id = "s", .version = 1, .fields = &.{.{ .name = "n", .primitive = .integer, .nullable = true, .unique = true }} };
    var engine = try rural.state_engine.Engine.init(a, .{});
    defer engine.deinit();
    var snapshot = try engine.snapshot(1);
    defer snapshot.deinit();
    var view = try secondary.View.init(a, &snapshot, nullable, "items", .{});
    defer view.deinit();
    var null_body = try std.json.parseFromSlice(std.json.Value, a, "{\"n\":null}", .{});
    defer null_body.deinit();
    var missing = try std.json.parseFromSlice(std.json.Value, a, "{}", .{});
    defer missing.deinit();
    try view.apply("document/items/a", null, null_body.value);
    try view.validate("document/items/b", missing.value);
    try std.testing.expectError(error.UniqueViolation, view.validate("document/items/b", null_body.value));
}

test "audited view reuses parse scratch under a 4 MiB fixed buffer" {
    const a = std.testing.allocator;
    var engine = try rural.state_engine.Engine.init(a, .{});
    defer engine.deinit();
    for (0..8) |batch| {
        var arena = std.heap.ArenaAllocator.init(a);
        defer arena.deinit();
        const scratch = arena.allocator();
        const mutations = try scratch.alloc(rural.state_engine.Mutation, 512);
        for (mutations, 0..) |*mutation, offset| {
            const ordinal = batch * 512 + offset;
            const id = try std.fmt.allocPrint(scratch, "d{d}", .{ordinal});
            const key = try rural.document.key(scratch, "items", id);
            const body_json = try std.fmt.allocPrint(scratch, "{{\"n\":{d}}}", .{ordinal});
            const body = try rural.document.parseBody(scratch, body_json);
            const encoded = try rural.document.encode(scratch, .{ .id = id, .collection = "items", .schema_id = "s", .schema_version = 1, .revision = 1, .owner_id = "o", .scope_id = "i" }, body);
            mutation.* = .{ .put = .{ .key = key, .value = encoded } };
        }
        const command: rural.state_engine.Command = .{ .batch = .{ .branch_id = 1, .expected_head = try engine.branchHead(1), .mutations = mutations } };
        var prepared = try engine.prepare(.{ .receipt_epoch = engine.receipt_epochs.active, .context = engine.currentContext(), .request_id = .{@as(u8, @intCast(batch + 1))} ** 16, .request_hash = rural.state_engine.Engine.hashCommand(command), .command = command });
        defer prepared.deinit();
        _ = try engine.commit(&prepared);
    }
    var snapshot = try engine.snapshot(1);
    defer snapshot.deinit();
    var buffer: [4 * 1024 * 1024]u8 = undefined;
    var fixed = std.heap.FixedBufferAllocator.init(&buffer);
    var view = try secondary.View.init(fixed.allocator(), &snapshot, definition, "items", .{});
    defer view.deinit();
    try std.testing.expectEqual(@as(usize, 4096), view.visited);
    try std.testing.expect(fixed.end_index < 2 * 1024 * 1024);
}

fn apply(engine: *rural.state_engine.Engine, ordinal: u8, mutations: []const rural.state_engine.Mutation) !void {
    const command: rural.state_engine.Command = .{ .batch = .{ .branch_id = 1, .expected_head = try engine.branchHead(1), .mutations = mutations } };
    var prepared = try engine.prepare(.{ .receipt_epoch = engine.receipt_epochs.active, .context = engine.currentContext(), .request_id = .{ordinal} ** 16, .request_hash = rural.state_engine.Engine.hashCommand(command), .command = command });
    defer prepared.deinit();
    _ = try engine.commit(&prepared);
}

test "generation backfill remains unverified until every authoritative entry matches" {
    const a = std.testing.allocator;
    var engine = try rural.state_engine.Engine.init(a, .{});
    defer engine.deinit();
    const encoded = try rural.schema_catalog.encode(a, definition);
    defer a.free(encoded);
    try apply(&engine, 90, &.{.{ .create = .{ .key = "schema/items", .value = encoded } }});
    try add(&engine, 91, "a", 1);
    try add(&engine, 92, "b", 2);
    var source = try engine.snapshot(1);
    defer source.deinit();
    try std.testing.expectError(error.MissingDerivedEntry, secondary.verifyGeneration(a, &source, "items", 7, .{}));
    var first = try secondary.planBackfillPage(a, &source, "items", 7, null, .{ .max_entries = 1 }, 4096);
    defer first.deinit();
    try std.testing.expect(!first.complete);
    try std.testing.expectEqual(@as(usize, 1), first.mutations.len);
    var second = try secondary.planBackfillPage(a, &source, "items", 7, first.cursor, .{ .max_entries = 1 }, 4096);
    defer second.deinit();
    try std.testing.expectEqual(@as(usize, 1), second.mutations.len);
    try apply(&engine, 93, first.mutations);
    var partial = try engine.snapshot(1);
    defer partial.deinit();
    try std.testing.expectError(error.MissingDerivedEntry, secondary.verifyGeneration(a, &partial, "items", 7, .{}));
    var resumed = try secondary.planBackfillPage(a, &partial, "items", 7, null, .{ .max_entries = 1 }, 4096);
    defer resumed.deinit();
    try std.testing.expectEqual(@as(usize, 1), resumed.mutations.len);
    try std.testing.expectEqualSlices(u8, second.mutations[0].create.key, resumed.mutations[0].create.key);
    try apply(&engine, 94, second.mutations);
    var complete = try engine.snapshot(1);
    defer complete.deinit();
    var verified = try secondary.verifyGeneration(a, &complete, "items", 7, .{});
    defer verified.deinit();
    try std.testing.expect(try verified.contains(a, "n", .{ .integer = 1 }, "a"));
    try std.testing.expect(!(try verified.contains(a, "n", .{ .integer = 3 }, "a")));
    // The independent authoritative scan must agree for both present and
    // absent scalar candidates, including exact integer number strings.
    for ([_]struct { text: []const u8, id: []const u8 }{
        .{ .text = "1", .id = "a" }, .{ .text = "2", .id = "b" }, .{ .text = "3", .id = "c" },
    }) |candidate| {
        const body_json = try std.fmt.allocPrint(a, "{{\"n\":{s}}}", .{candidate.text});
        defer a.free(body_json);
        var body = try std.json.parseFromSlice(std.json.Value, a, body_json, .{});
        defer body.deinit();
        const expected = rural.document_index.validateUnique(a, &complete, definition, "items", "new", body.value);
        const actual = try verified.contains(a, "n", .{ .number_string = candidate.text }, candidate.id);
        if (expected) |_| try std.testing.expect(!actual) else |err| {
            try std.testing.expectEqual(error.UniqueViolation, err);
            try std.testing.expect(actual);
        }
    }
    const present_key = try secondary.generationEntryKey(a, 7, "items", "n", .{ .integer = 1 }, "a");
    defer a.free(present_key);
    try apply(&engine, 99, &.{.{ .put = .{ .key = present_key, .value = "wrong" } }});
    var corrupt = try engine.snapshot(1);
    defer corrupt.deinit();
    try std.testing.expectError(error.InvalidDerivedEntry, secondary.verifyGeneration(a, &corrupt, "items", 7, .{}));
    try apply(&engine, 100, &.{.{ .put = .{ .key = present_key, .value = "" } }});
    const extra = try secondary.generationEntryKey(a, 7, "items", "n", .{ .integer = 9 }, "ghost");
    defer a.free(extra);
    try apply(&engine, 95, &.{.{ .create = .{ .key = extra, .value = "" } }});
    var damaged = try engine.snapshot(1);
    defer damaged.deinit();
    try std.testing.expectError(error.ExtraDerivedEntry, secondary.verifyGeneration(a, &damaged, "items", 7, .{}));
    try std.testing.expect(try verified.contains(a, "n", .{ .integer = 2 }, "b"));
}

test "generation delta repairs missing legacy keys and refuses corrupt values" {
    const a = std.testing.allocator;
    var engine = try rural.state_engine.Engine.init(a, .{});
    defer engine.deinit();
    var snapshot = try engine.snapshot(1);
    defer snapshot.deinit();
    var old = try std.json.parseFromSlice(std.json.Value, a, "{\"n\":1}", .{});
    defer old.deinit();
    var same = try std.json.parseFromSlice(std.json.Value, a, "{\"n\":1}", .{});
    defer same.deinit();
    var repair = try secondary.planGenerationDelta(a, &snapshot, definition, 2, "items", "a", old.value, same.value, 4096);
    defer repair.deinit();
    try std.testing.expectEqual(@as(usize, 1), repair.mutations.len);
    try std.testing.expect(repair.mutations[0] == .create);
    const key = try secondary.generationEntryKey(a, 2, "items", "n", .{ .integer = 1 }, "a");
    defer a.free(key);
    try apply(&engine, 96, &.{.{ .create = .{ .key = key, .value = "corrupt" } }});
    var corrupt = try engine.snapshot(1);
    defer corrupt.deinit();
    try std.testing.expectError(error.InvalidDerivedEntry, secondary.planGenerationDelta(a, &corrupt, definition, 2, "items", "a", old.value, null, 4096));
}

fn exerciseGenerationDelta(allocator: std.mem.Allocator) !void {
    var engine = try rural.state_engine.Engine.init(std.testing.allocator, .{});
    defer engine.deinit();
    var snapshot = try engine.snapshot(1);
    defer snapshot.deinit();
    var body = try std.json.parseFromSlice(std.json.Value, std.testing.allocator, "{\"n\":1}", .{});
    defer body.deinit();
    var delta = try secondary.planGenerationDelta(allocator, &snapshot, definition, 1, "items", "a", null, body.value, 4096);
    defer delta.deinit();
    try std.testing.expectEqual(@as(usize, 1), delta.mutations.len);
}

test "generation delta rolls back every allocation failure" {
    try std.testing.checkAllAllocationFailures(std.testing.allocator, exerciseGenerationDelta, .{});
}

test "verified generation stays on its root across fork and raw write" {
    const a = std.testing.allocator;
    var engine = try rural.state_engine.Engine.init(a, .{});
    defer engine.deinit();
    const encoded = try rural.schema_catalog.encode(a, definition);
    defer a.free(encoded);
    try apply(&engine, 101, &.{.{ .create = .{ .key = "schema/items", .value = encoded } }});
    try add(&engine, 102, "a", 1);
    var source = try engine.snapshot(1);
    defer source.deinit();
    var page = try secondary.planBackfillPage(a, &source, "items", 3, null, .{}, 4096);
    defer page.deinit();
    try apply(&engine, 103, page.mutations);
    const fork: rural.state_engine.Command = .{ .fork = .{ .source_branch_id = 1, .target_branch_id = 2, .expected_source_head = try engine.branchHead(1) } };
    var prepared = try engine.prepare(.{ .receipt_epoch = engine.receipt_epochs.active, .context = engine.currentContext(), .request_id = .{104} ** 16, .request_hash = rural.state_engine.Engine.hashCommand(fork), .command = fork });
    defer prepared.deinit();
    _ = try engine.commit(&prepared);
    var branch = try engine.snapshot(2);
    defer branch.deinit();
    var pinned = try secondary.verifyGeneration(a, &branch, "items", 3, .{});
    defer pinned.deinit();
    try add(&engine, 105, "b", 2);
    var changed = try engine.snapshot(1);
    defer changed.deinit();
    try std.testing.expectError(error.MissingDerivedEntry, secondary.verifyGeneration(a, &changed, "items", 3, .{}));
    try std.testing.expect(try pinned.contains(a, "n", .{ .integer = 1 }, "a"));
    try std.testing.expect(!(try pinned.contains(a, "n", .{ .integer = 2 }, "b")));
}

test "generation envelopes isolate verification and pinned lookups" {
    const a = std.testing.allocator;
    var engine = try rural.state_engine.Engine.init(a, .{});
    defer engine.deinit();
    const encoded = try rural.schema_catalog.encode(a, definition);
    defer a.free(encoded);
    try apply(&engine, 106, &.{.{ .create = .{ .key = "schema/items", .value = encoded } }});
    try add(&engine, 107, "a", 1);
    var source = try engine.snapshot(1);
    defer source.deinit();
    var first = try secondary.planBackfillPage(a, &source, "items", 3, null, .{}, 4096);
    defer first.deinit();
    try apply(&engine, 108, first.mutations);
    var first_root = try engine.snapshot(1);
    defer first_root.deinit();
    var generation_three = try secondary.verifyGeneration(a, &first_root, "items", 3, .{});
    defer generation_three.deinit();
    try std.testing.expectError(error.MissingDerivedEntry, secondary.verifyGeneration(a, &first_root, "items", 4, .{}));
    var second = try secondary.planBackfillPage(a, &first_root, "items", 4, null, .{}, 4096);
    defer second.deinit();
    try apply(&engine, 109, second.mutations);
    var both = try engine.snapshot(1);
    defer both.deinit();
    var generation_four = try secondary.verifyGeneration(a, &both, "items", 4, .{});
    defer generation_four.deinit();
    try std.testing.expect(try generation_four.contains(a, "n", .{ .integer = 1 }, "a"));
    const old_key = try secondary.generationEntryKey(a, 3, "items", "n", .{ .integer = 1 }, "a");
    defer a.free(old_key);
    try apply(&engine, 115, &.{.{ .delete = old_key }});
    var only_four = try engine.snapshot(1);
    defer only_four.deinit();
    try std.testing.expectError(error.MissingDerivedEntry, secondary.verifyGeneration(a, &only_four, "items", 3, .{}));
    var still_four = try secondary.verifyGeneration(a, &only_four, "items", 4, .{});
    defer still_four.deinit();
    try std.testing.expect(try still_four.contains(a, "n", .{ .integer = 1 }, "a"));
    try std.testing.expect(try generation_three.contains(a, "n", .{ .integer = 1 }, "a"));
}

test "verified generation agrees with null missing and exact integer oracle" {
    const a = std.testing.allocator;
    const nullable: rural.document_schema.Definition = .{ .id = "s", .version = 1, .fields = &.{.{ .name = "n", .primitive = .integer, .nullable = true, .unique = true }} };
    var engine = try rural.state_engine.Engine.init(a, .{});
    defer engine.deinit();
    const encoded = try rural.schema_catalog.encode(a, nullable);
    defer a.free(encoded);
    try apply(&engine, 110, &.{.{ .create = .{ .key = "schema/items", .value = encoded } }});
    for ([_]struct { ordinal: u8, id: []const u8, json: []const u8 }{
        .{ .ordinal = 111, .id = "null", .json = "{\"n\":null}" },
        .{ .ordinal = 112, .id = "missing", .json = "{}" },
        .{ .ordinal = 113, .id = "one", .json = "{\"n\":1}" },
    }) |row| {
        var row_arena = std.heap.ArenaAllocator.init(a);
        defer row_arena.deinit();
        const key = try rural.document.key(a, "items", row.id);
        defer a.free(key);
        const body = try rural.document.parseBody(row_arena.allocator(), row.json);
        const bytes = try rural.document.encode(a, .{ .id = row.id, .collection = "items", .schema_id = "s", .schema_version = 1, .revision = 1, .owner_id = "o", .scope_id = "i" }, body);
        defer a.free(bytes);
        try apply(&engine, row.ordinal, &.{.{ .create = .{ .key = key, .value = bytes } }});
    }
    var source = try engine.snapshot(1);
    defer source.deinit();
    var page = try secondary.planBackfillPage(a, &source, "items", 5, null, .{}, 4096);
    defer page.deinit();
    try std.testing.expectEqual(@as(usize, 2), page.mutations.len);
    try apply(&engine, 114, page.mutations);
    var indexed = try engine.snapshot(1);
    defer indexed.deinit();
    var verified = try secondary.verifyGeneration(a, &indexed, "items", 5, .{});
    defer verified.deinit();
    try std.testing.expect(try verified.contains(a, "n", .null, "null"));
    try std.testing.expect(try verified.contains(a, "n", .{ .number_string = "1" }, "one"));
    try std.testing.expect(!(try verified.contains(a, "n", .null, "missing")));
    try rural.document_index.validateUnique(a, &indexed, nullable, "items", "new", .{ .object = .{} });
    var explicit_null = try std.json.parseFromSlice(std.json.Value, a, "{\"n\":null}", .{});
    defer explicit_null.deinit();
    try std.testing.expectError(error.UniqueViolation, rural.document_index.validateUnique(a, &indexed, nullable, "items", "new", explicit_null.value));
    var exact_integer: std.json.ObjectMap = .{};
    defer exact_integer.deinit(a);
    try exact_integer.put(a, "n", .{ .number_string = "1" });
    try std.testing.expectError(error.UniqueViolation, rural.document_index.validateUnique(a, &indexed, nullable, "items", "new", .{ .object = exact_integer }));
}

test "catch-up plan binds captured heads and repairs a raw document transition" {
    const a = std.testing.allocator;
    var engine = try rural.state_engine.Engine.init(a, .{});
    defer engine.deinit();
    const encoded = try rural.schema_catalog.encode(a, definition);
    defer a.free(encoded);
    try apply(&engine, 120, &.{.{ .create = .{ .key = "schema/items", .value = encoded } }});
    var before = try engine.snapshot(1);
    defer before.deinit();
    try add(&engine, 121, "a", 1);
    var after = try engine.snapshot(1);
    defer after.deinit();
    var catch_up = try secondary.planCatchUp(a, &before, &after, "items", "a", 6, 4096);
    defer catch_up.deinit();
    try std.testing.expectEqual(before.head, catch_up.from_head);
    try std.testing.expectEqual(after.head, catch_up.to_head);
    try std.testing.expectEqual(@as(usize, 1), catch_up.delta.mutations.len);
    try apply(&engine, 122, catch_up.delta.mutations);
    var repaired = try engine.snapshot(1);
    defer repaired.deinit();
    var verified = try secondary.verifyGeneration(a, &repaired, "items", 6, .{});
    defer verified.deinit();
    try std.testing.expect(try verified.contains(a, "n", .{ .integer = 1 }, "a"));
}
