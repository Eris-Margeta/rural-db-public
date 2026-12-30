//! Literal effect/lifetime proof, not canonical native Application qualification.
const std = @import("std");
const rural = @import("rural");
const adapter = rural.read_view;
const disk = rural.paged_store;
const io = std.testing.io;
const a = std.testing.allocator;
const Working = struct {
    used: usize = 0,
    max: usize,
    fn reserve(raw: *anyopaque, bytes: usize) !void {
        const self: *Working = @ptrCast(@alignCast(raw));
        if (bytes > self.max - self.used) return error.Capacity;
        self.used += bytes;
    }
    fn release(raw: *anyopaque, bytes: usize) void {
        const self: *Working = @ptrCast(@alignCast(raw));
        std.debug.assert(bytes <= self.used);
        self.used -= bytes;
    }
    fn allocator(self: *Working) std.mem.Allocator {
        return .{ .ptr = self, .vtable = &.{ .alloc = alloc, .resize = resize, .remap = std.mem.Allocator.noRemap, .free = free } };
    }
    fn alloc(raw: *anyopaque, len: usize, alignment: std.mem.Alignment, ret: usize) ?[*]u8 {
        const self: *Working = @ptrCast(@alignCast(raw));
        reserve(raw, len) catch return null;
        const bytes = a.rawAlloc(len, alignment, ret) orelse { release(raw, len); return null; };
        _ = self;
        return bytes;
    }
    fn resize(raw: *anyopaque, memory: []u8, alignment: std.mem.Alignment, len: usize, ret: usize) bool {
        const self: *Working = @ptrCast(@alignCast(raw));
        const extra = len -| memory.len;
        if (extra > self.max - self.used or !a.rawResize(memory, alignment, len, ret)) return false;
        self.used = self.used - memory.len + len;
        return true;
    }
    fn free(raw: *anyopaque, memory: []u8, alignment: std.mem.Alignment, ret: usize) void {
        a.rawFree(memory, alignment, ret);
        release(raw, memory.len);
    }
    fn hooks(self: *Working) adapter.BufferReservation {
        return .{ .context = self, .allocator = self.allocator(), .reserve = reserve, .release = release };
    }
};
fn root() disk.RootId {
    return .{ .store_id = .{1} ** 16, .incarnation = .{2} ** 16, .generation = 1, .digest = .{0} ** 32,
        .branch_id = 1, .head = 1, .sequence = 1, .receipt_epoch = 1, .receipt_floor = 1, .receipt_sequence_floor = 1 };
}

test "independent native cursor buffers remain valid across another cursor and bounded refusal" {
    var tmp = std.testing.tmpDir(.{}); defer tmp.cleanup();
    var cache = try rural.paged_cache.Cache.init(a, 2); defer cache.deinit();
    var pins: disk.PinBudget = .{};
    var writer = try disk.Writer.create(io, tmp.dir, "literal", root(), .{}); defer writer.deinit();
    const key_a = [_]u8{ 1, 0, 0, 0, 0, 0, 0, 0, 1, 'a' };
    const key_b = [_]u8{ 1, 0, 0, 0, 0, 0, 0, 0, 1, 'b' };
    try writer.append(.{ .key = &key_a, .value = "one" });
    try writer.append(.{ .key = &key_b, .value = "two" });
    try writer.append(.{ .key = &.{2}, .value = "private metadata" });
    const descriptor = try writer.finish();
    var view = try disk.openRun(a, io, tmp.dir, "literal", descriptor, .{}, &cache, &pins, 1, null);
    var view_live = true;
    defer if (view_live) view.deinit();
    const source: adapter.Source = .{ .disk = &view };
    var work: adapter.Work = .{};
    var working: Working = .{ .max = 2 * adapter.cursor_owner_bytes + adapter.range_scratch_bytes };
    try std.testing.expectError(error.WorkingBudgetRequired, source.range("a", "c", &work, null));
    try std.testing.expectEqual(@as(u64, 0), work.native.seeks);
    var left = try source.range("a", null, &work, working.hooks());
    var left_live = true;
    defer if (left_live) left.deinit();
    var right = try source.range("b", "c", &work, working.hooks());
    var right_live = true;
    defer if (right_live) right.deinit();
    const before_refusal = work.native.seeks;
    try std.testing.expectError(error.Capacity, source.range("a", "b", &work, working.hooks()));
    try std.testing.expectEqual(before_refusal, work.native.seeks);
    try std.testing.expectEqual(2 * adapter.cursor_owner_bytes, working.used);
    try std.testing.expect((try source.getInto(&.{2}, &.{}, &work)) == null); // Logical key cannot address metadata tag02.
    view.deinit(); view_live = false; // Both cursors independently retain the native owner.
    const first = (try left.next()).?;
    try std.testing.expectEqualStrings("a", first.key);
    try std.testing.expectEqualStrings("one", first.value);
    try std.testing.expect(first.ephemeral);
    const other = (try right.next()).?;
    try std.testing.expectEqualStrings("b", other.key);
    try std.testing.expectEqualStrings("two", other.value);
    try std.testing.expectEqualStrings("a", first.key);
    try std.testing.expectEqualStrings("one", first.value); // Another cursor cannot overwrite it.
    try std.testing.expect((try right.next()) == null);
    right.deinit(); right_live = false;
    try std.testing.expectEqual(adapter.cursor_owner_bytes, working.used);
    const second = (try left.next()).?;
    try std.testing.expectEqualStrings("b", second.key);
    try std.testing.expectEqualStrings("two", second.value);
    try std.testing.expect((try left.next()) == null);
    // Tag02 metadata was physically present, but cannot cross logical bounds.
    try std.testing.expect(work.envelope_keys >= 4);
    try std.testing.expectEqual(@as(usize, 30), work.observed_physical_key_bytes);
    left.deinit(); left_live = false;
    try std.testing.expectEqual(@as(usize, 0), working.used);
    try std.testing.expectEqual(@as(usize, 0), pins.count.load(.acquire));
    try std.testing.expectEqual(@as(usize, 0), pins.iterators.load(.acquire));
}

test "larger native value profile refuses before cursor effects" {
    var tmp = std.testing.tmpDir(.{}); defer tmp.cleanup();
    var cache = try rural.paged_cache.Cache.init(a, 1); defer cache.deinit();
    var pins: disk.PinBudget = .{};
    const profile: disk.Limits = .{ .max_value_bytes = 8193 };
    var writer = try disk.Writer.create(io, tmp.dir, "larger", root(), profile); defer writer.deinit();
    try writer.append(.{ .key = "a", .value = "one" });
    const descriptor = try writer.finish();
    var view = try disk.openRun(a, io, tmp.dir, "larger", descriptor, profile, &cache, &pins, 1, null); defer view.deinit();
    const source: adapter.Source = .{ .disk = &view };
    var work: adapter.Work = .{};
    var working: Working = .{ .max = adapter.cursor_owner_bytes + adapter.range_scratch_bytes };
    try std.testing.expectError(error.ReadProfileUnsupported, source.range("a", "b", &work, working.hooks()));
    try std.testing.expectEqual(@as(usize, 0), working.used);
    try std.testing.expectEqual(@as(u64, 0), work.native.seeks);
    try std.testing.expectEqual(@as(usize, 0), pins.iterators.load(.acquire));
}

const secondary = rural.document_index.secondary;
fn physicalKey(allocator: std.mem.Allocator, logical: []const u8) ![]u8 {
    const bytes = try allocator.alloc(u8, logical.len + 9);
    bytes[0] = 1;
    std.mem.writeInt(u64, bytes[1..9], 1, .big);
    @memcpy(bytes[9..], logical);
    return bytes;
}
fn rowLess(_: void, left: disk.Entry, right: disk.Entry) bool { return std.mem.order(u8, left.key, right.key) == .lt; }

test "shared native safety audit counts unrelated data and refuses the seventeenth document" {
    var arena = std.heap.ArenaAllocator.init(a); defer arena.deinit();
    const owned = arena.allocator();
    var tmp = std.testing.tmpDir(.{}); defer tmp.cleanup();
    var cache = try rural.paged_cache.Cache.init(a, 2); defer cache.deinit();
    var pins: disk.PinBudget = .{};
    const definition: rural.document_schema.Definition = .{ .id = "note", .version = 1, .fields = &.{ .{ .name = "rank", .primitive = .integer, .required = true, .unique = true } } };
    const schema_bytes = try rural.schema_catalog.encode(owned, definition);
    var rows = std.array_list.Managed(disk.Entry).init(owned);
    try rows.append(.{ .key = try physicalKey(owned, try rural.schema_catalog.key(owned, "notes")), .value = schema_bytes });
    const ids = [_][]const u8{ "a", "b", "c", "d" };
    for (ids, 1..) |id, rank| {
        var object: std.json.ObjectMap = .empty;
        try object.put(owned, "rank", .{ .integer = @intCast(rank) });
        const body: std.json.Value = .{ .object = object };
        const encoded = try rural.document.encode(owned, .{ .id = id, .collection = "notes", .schema_id = "note", .schema_version = 1, .revision = 1, .owner_id = "owner", .scope_id = "scope" }, body);
        try rows.append(.{ .key = try physicalKey(owned, try rural.document.key(owned, "notes", id)), .value = encoded });
        try rows.append(.{ .key = try physicalKey(owned, try secondary.generationEntryKey(owned, 7, "notes", "rank", .{ .integer = @intCast(rank) }, id)), .value = "" });
    }
    for (0..20) |i| {
        const key = try std.fmt.allocPrint(owned, "raw/{d:0>2}", .{i});
        try rows.append(.{ .key = try physicalKey(owned, key), .value = "unrelated raw data" });
    }
    std.mem.sort(disk.Entry, rows.items, {}, rowLess);
    var writer = try disk.Writer.create(io, tmp.dir, "qualified", root(), .{}); defer writer.deinit();
    for (rows.items) |row| try writer.append(row);
    const descriptor = try writer.finish();
    var view = try disk.openRun(a, io, tmp.dir, "qualified", descriptor, .{}, &cache, &pins, 101, null); defer view.deinit();
    var working: Working = .{ .max = 512 * 1024 };
    var audit: secondary.AuditWork = .{};
    var physical: adapter.Work = .{};
    var proof = try secondary.verifyNativeGenerationObserved(a, &view, "notes", 7, &audit, &physical, working.hooks());
    defer proof.deinit();
    try std.testing.expectEqual(@as(usize, 29), audit.map_visits);
    try std.testing.expectEqual(@as(usize, 8), audit.document_decodes);
    try std.testing.expectEqual(@as(usize, 4), audit.derived_visits);
    try std.testing.expectEqual(@as(usize, 0), working.used);
    try proof.validateRoot(&view);
    var lookup: secondary.LookupWork = .{};
    var query_work: rural.performance_contract.QueryCounters = .{};
    const predicates = [_]rural.query_plan.Predicate{ .{ .compare = .{ .operator = .eq, .field = "rank", .value = .{ .integer = 2 } } } };
    const query: rural.query_plan.Plan = .{ .branch_id = 1, .collection = "notes", .limit = 4, .predicates = &predicates };
    const limits: rural.query_execute.Limits = .{ .qualified_native_generation = &proof, .lookup_work = &lookup, .counters = &query_work, .read_work = &physical, .read_reservation = working.hooks(), .max_candidate_bytes = 64 * 1024 };
    var hit_rows = try rural.query_execute.runSource(a, .{ .disk = &view }, query, limits);
    defer rural.query_execute.deinitResults(a, &hit_rows);
    try std.testing.expectEqual(@as(usize, 1), hit_rows.items.len);
    try std.testing.expectEqualStrings("b", hit_rows.items[0].id);
    const literal = try rural.document.decode(owned, hit_rows.items[0].encoded);
    try std.testing.expectEqual(@as(i64, 2), try rural.document_schema.integerValue(literal.body.object.get("rank").?));
    try std.testing.expectEqual(@as(usize, 1), query_work.visited_keys);
    try std.testing.expectEqual(@as(usize, 1), lookup.index_seeks);
    try std.testing.expectEqual(@as(usize, 2), lookup.index_entries);
    try std.testing.expectEqual(@as(usize, 1), lookup.document_gets);
    try std.testing.expectEqual(@as(usize, 29), audit.map_visits);
    var missing_query = query;
    missing_query.predicates = &.{ .{ .compare = .{ .operator = .eq, .field = "rank", .value = .{ .integer = 9 } } } };
    var missing_rows = try rural.query_execute.runSource(a, .{ .disk = &view }, missing_query, limits);
    defer rural.query_execute.deinitResults(a, &missing_rows);
    try std.testing.expectEqual(@as(usize, 0), missing_rows.items.len);
    try std.testing.expectEqual(@as(usize, 0), query_work.visited_keys);
    var residual_query = query;
    residual_query.predicates = &.{ predicates[0], .{ .compare = .{ .operator = .ne, .field = "rank", .value = .{ .integer = 2 } } } };
    var residual_rows = try rural.query_execute.runSource(a, .{ .disk = &view }, residual_query, limits);
    defer rural.query_execute.deinitResults(a, &residual_rows);
    try std.testing.expectEqual(@as(usize, 0), residual_rows.items.len);
    try std.testing.expectEqual(@as(usize, 1), query_work.visited_keys);
    // Full scan uses the same evaluator; every retained winner owns its bytes.
    var scan_query = query; scan_query.predicates = &.{};
    var scan_limits = limits; scan_limits.qualified_native_generation = null;
    var scan_rows = try rural.query_execute.runSource(a, .{ .disk = &view }, scan_query, scan_limits);
    defer rural.query_execute.deinitResults(a, &scan_rows);
    try std.testing.expectEqual(@as(usize, 4), scan_rows.items.len);
    for (scan_rows.items, ids) |row, id| try std.testing.expectEqualStrings(id, row.id);
    try std.testing.expectEqual(@as(usize, 0), working.used);
    // Aggregate modes enter the same evaluator and preserve literal semantics.
    var aggregate_query = query; aggregate_query.limit = 0; aggregate_query.aggregate = .count;
    try std.testing.expectEqual(@as(u64, 1), try rural.query_execute.countSource(a, .{ .disk = &view }, aggregate_query, limits));
    try std.testing.expectEqual(@as(usize, 1), query_work.visited_keys);
    aggregate_query.aggregate = .sum; aggregate_query.aggregate_field = "rank";
    try std.testing.expectEqual(@as(?i64, 2), try rural.query_execute.sumSource(a, .{ .disk = &view }, aggregate_query, limits));
    aggregate_query.aggregate = .group_count; aggregate_query.aggregate_field = null; aggregate_query.group_field = "rank";
    var selected_groups = try rural.query_execute.groupCountSource(a, .{ .disk = &view }, aggregate_query, limits); defer selected_groups.deinit();
    try std.testing.expectEqual(@as(usize, 1), selected_groups.groups.items.len);
    try std.testing.expectEqual(@as(i64, 2), selected_groups.groups.items[0].key.integer);
    try std.testing.expectEqual(@as(u64, 1), selected_groups.groups.items[0].count);
    aggregate_query.predicates = &.{}; aggregate_query.aggregate = .count; aggregate_query.group_field = null;
    try std.testing.expectEqual(@as(u64, 4), try rural.query_execute.countSource(a, .{ .disk = &view }, aggregate_query, scan_limits));
    aggregate_query.aggregate = .sum; aggregate_query.aggregate_field = "rank";
    try std.testing.expectEqual(@as(?i64, 10), try rural.query_execute.sumSource(a, .{ .disk = &view }, aggregate_query, scan_limits));
    aggregate_query.aggregate = .group_count; aggregate_query.aggregate_field = null; aggregate_query.group_field = "rank";
    var all_groups = try rural.query_execute.groupCountSource(a, .{ .disk = &view }, aggregate_query, scan_limits); defer all_groups.deinit();
    try std.testing.expectEqual(@as(usize, 4), all_groups.groups.items.len);
    for (all_groups.groups.items, 1..) |group, rank| {
        try std.testing.expectEqual(@as(i64, @intCast(rank)), group.key.integer);
        try std.testing.expectEqual(@as(u64, 1), group.count);
    }
    try std.testing.expectEqual(@as(usize, 0), working.used);
    var narrow_aggregate_limits = scan_limits; narrow_aggregate_limits.max_groups = 1;
    try std.testing.expectError(error.LimitExceeded, rural.query_execute.groupCountSource(a, .{ .disk = &view }, aggregate_query, narrow_aggregate_limits));
    aggregate_query.aggregate = .count; aggregate_query.group_field = null;
    narrow_aggregate_limits = scan_limits; narrow_aggregate_limits.max_visited = 1;
    try std.testing.expectError(error.LimitExceeded, rural.query_execute.countSource(a, .{ .disk = &view }, aggregate_query, narrow_aggregate_limits));
    try std.testing.expectEqual(@as(usize, 0), working.used);
    // Ordered maintained lowering sees the earlier deletion of rank 2 before
    // admitting a new owner. The immutable source remains unchanged.
    const write_b: rural.documents.Write = .{ .request_id = .{91} ** 16, .branch_id = 1, .expected_head = 1,
        .expected_revision = 1, .collection = "notes", .id = "b", .schema = definition,
        .owner_id = "owner", .scope_id = "scope", .body_json = "{\"rank\":8}" };
    var write_e = write_b; write_e.id = "e"; write_e.expected_revision = null; write_e.body_json = "{\"rank\":2}";
    const maintained: rural.documents.MaintainedIndex = .{ .collection = "notes", .generation = 7, .audit_limits = secondary.native_admission_limits };
    var lowering_work: secondary.AuditWork = .{};
    const lowered = try rural.documents.lowerNativeBatchObserved(owned, &view, .{}, &.{
        .{ .write = write_b, .mode = .replace }, .{ .write = write_e, .mode = .create },
    }, maintained, &lowering_work, &physical, working.hooks());
    try std.testing.expectEqual(@as(usize, 5), lowered.batch.mutations.len);
    try std.testing.expectEqual(@as(usize, 0), working.used);
    var staged = try adapter.Overlay.init(.{ .disk = &view });
    for (lowered.batch.mutations) |mutation| switch (mutation) {
        .create, .put => |entry| try staged.put(entry.key, entry.value, &physical),
        .delete => |key| try staged.put(key, null, &physical),
    };
    var point_buffer: [adapter.value_capacity]u8 = undefined;
    const staged_b = (try staged.source().getInto(try rural.document.key(owned, "notes", "b"), &point_buffer, &physical)).?;
    const decoded_b = try rural.document.decode(owned, staged_b.value);
    try std.testing.expectEqual(@as(i64, 8), try rural.document_schema.integerValue(decoded_b.body.object.get("rank").?));
    const staged_e = (try staged.source().getInto(try rural.document.key(owned, "notes", "e"), &point_buffer, &physical)).?;
    const decoded_e = try rural.document.decode(owned, staged_e.value);
    try std.testing.expectEqual(@as(i64, 2), try rural.document_schema.integerValue(decoded_e.body.object.get("rank").?));
    try std.testing.expect((try staged.source().getInto(try secondary.generationEntryKey(owned, 7, "notes", "rank", .{ .integer = 2 }, "b"), &point_buffer, &physical)) == null);
    // Original literal b=2 and absence of e prove no private effects published.
    const original_b = (try adapter.Source.getInto(.{ .disk = &view }, try rural.document.key(owned, "notes", "b"), &point_buffer, &physical)).?;
    const original_decoded = try rural.document.decode(owned, original_b.value);
    try std.testing.expectEqual(@as(i64, 2), try rural.document_schema.integerValue(original_decoded.body.object.get("rank").?));
    try std.testing.expect((try adapter.Source.getInto(.{ .disk = &view }, try rural.document.key(owned, "notes", "e"), &point_buffer, &physical)) == null);
    var negative_lowering_work: secondary.AuditWork = .{};
    var duplicate = write_e; duplicate.body_json = "{\"rank\":3}";
    try std.testing.expectError(error.UniqueViolation, rural.documents.lowerNativeBatchObserved(owned, &view, .{}, &.{
        .{ .write = write_b, .mode = .replace }, .{ .write = duplicate, .mode = .create },
    }, maintained, &negative_lowering_work, &physical, working.hooks()));
    try std.testing.expectEqual(@as(usize, 0), working.used);
    var write_c = write_b; write_c.id = "c"; write_c.body_json = "{\"rank\":9}";
    const at_cap = try rural.documents.lowerNativeBatchObserved(owned, &view, .{}, &.{
        .{ .write = write_b, .mode = .replace }, .{ .write = write_c, .mode = .replace }, .{ .write = write_e, .mode = .create },
    }, maintained, &negative_lowering_work, &physical, working.hooks());
    try std.testing.expectEqual(@as(usize, 8), at_cap.batch.mutations.len);
    var write_d = write_b; write_d.id = "d"; write_d.body_json = "{\"rank\":10}";
    try std.testing.expectError(error.MutationLimit, rural.documents.lowerNativeBatchObserved(owned, &view, .{}, &.{
        .{ .write = write_b, .mode = .replace }, .{ .write = write_c, .mode = .replace }, .{ .write = write_d, .mode = .replace },
    }, maintained, &negative_lowering_work, &physical, working.hooks()));
    try std.testing.expectEqual(@as(usize, 0), working.used);
    const disk_source: adapter.Source = .{ .disk = &view };
    var nested: std.json.Value = .null;
    for (0..16) |_| {
        var array = std.array_list.Managed(std.json.Value).init(owned);
        try array.append(nested); nested = .{ .array = array };
    }
    try disk_source.checkValue(nested, 16);
    try std.testing.expectError(error.TooDeep, disk_source.checkValue(nested, 15));
    try std.testing.expectError(error.InvalidLimits, disk_source.checkValue(nested, 17));
    try disk_source.checkJson(owned, "[[[[[[[[[[[[[[[[0]]]]]]]]]]]]]]]]");
    try std.testing.expectError(error.TooDeep, disk_source.checkJson(owned, "[[[[[[[[[[[[[[[[[0]]]]]]]]]]]]]]]]]") );
    // Native endpoint deletion must propagate the existing incident-edge refusal.
    var edge_list = std.array_list.Managed(disk.Entry).init(owned);
    try edge_list.appendSlice(rows.items);
    try edge_list.append(.{ .key = try physicalKey(owned, "relation/edge"),
        .value = "{\"id\":\"edge\",\"from\":\"document/notes/b\",\"to\":\"document/notes/a\",\"kind\":\"linked\"}" });
    std.mem.sort(disk.Entry, edge_list.items, {}, rowLess);
    var edge_writer = try disk.Writer.create(io, tmp.dir, "incident", root(), .{}); defer edge_writer.deinit();
    for (edge_list.items) |row| try edge_writer.append(row);
    const edge_descriptor = try edge_writer.finish();
    var edge_view = try disk.openRun(a, io, tmp.dir, "incident", edge_descriptor, .{}, &cache, &pins, 104, null); defer edge_view.deinit();
    try std.testing.expectError(error.IncidentEdges, rural.documents.lowerNativeBatchObserved(owned, &edge_view, .{}, &.{
        .{ .write = write_b, .mode = .delete },
    }, maintained, &negative_lowering_work, &physical, working.hooks()));
    try std.testing.expectEqual(@as(usize, 0), working.used);
    var foreign_open = try disk.openRun(a, io, tmp.dir, "qualified", descriptor, .{}, &cache, &pins, 102, null); defer foreign_open.deinit();
    try std.testing.expectError(error.StaleSnapshot, proof.validateRoot(&foreign_open));
    var vault: rural.index_custody.Store = .{}; defer vault.deinit();
    const selected: rural.documents.MaintainedIndex = .{ .collection = "notes", .generation = 7, .audit_limits = secondary.native_admission_limits };
    const scope: rural.index_custody.Scope = .{ .store_id = root().incarnation, .open_id = 1, .authority = .{5} ** 32 };
    var first_work: secondary.AuditWork = .{};
    var first = try vault.acquireNative(a, io, &view, selected, scope, &first_work, &physical, working.hooks());
    first.deinit();
    try std.testing.expectEqual(@as(usize, 29), first_work.map_visits);
    var repeat_work: secondary.AuditWork = .{};
    var repeat_physical: adapter.Work = .{};
    var second = try vault.acquireNative(a, io, &view, selected, scope, &repeat_work, &repeat_physical, working.hooks());
    second.deinit();
    try std.testing.expectEqual(@as(usize, 0), repeat_work.map_visits);
    try std.testing.expectEqual(@as(u64, 0), repeat_physical.native.seeks);
    var borrowers: [4]rural.index_custody.Store.NativeBorrow = undefined;
    var borrowed_count: usize = 0;
    defer { while (borrowed_count != 0) { borrowed_count -= 1; borrowers[borrowed_count].deinit(); } }
    for (&borrowers) |*borrower| { borrower.* = try vault.acquireNative(a, io, &view, selected, scope, null, &repeat_physical, working.hooks()); borrowed_count += 1; }
    try std.testing.expectEqual(@as(usize, 4), vault.active);
    const retained_definition_bytes = vault.definition_bytes;
    try std.testing.expectError(error.Busy, vault.invalidateNative(io));
    try std.testing.expectEqual(retained_definition_bytes, vault.definition_bytes);
    try std.testing.expectError(error.Busy, vault.acquireNative(a, io, &view, selected, scope, null, &repeat_physical, working.hooks()));
    while (borrowed_count != 0) { borrowed_count -= 1; borrowers[borrowed_count].deinit(); }
    try std.testing.expectEqual(@as(usize, 0), vault.active);
    try vault.invalidateNative(io);
    try std.testing.expectEqual(@as(usize, 0), vault.definition_bytes);
    var readmit_work: secondary.AuditWork = .{};
    var readmitted = try vault.acquireNative(a, io, &foreign_open, selected, scope, &readmit_work, &physical, working.hooks());
    readmitted.deinit();
    try std.testing.expectEqual(@as(usize, 29), readmit_work.map_visits);
    try std.testing.expectEqual(@as(usize, 0), working.used);

    const base_rows = rows.items.len;
    // Baseline decodes foreign envelopes, but does not impose global foreign
    // key/schema equivalence. RAM and native preserve that exact boundary.
    for (0..3) |case| {
        const id = "truth";
        const foreign_bytes = if (case == 0) "{}" else try rural.document.encode(owned,
            .{ .id = id, .collection = "other", .schema_id = if (case == 2) "mismatched-schema" else "other", .schema_version = 1, .revision = 1, .owner_id = "owner", .scope_id = "scope" }, .{ .object = std.json.ObjectMap.empty });
        const foreign_key = try rural.document.key(owned, "other", if (case == 1) "wrong-address" else id);
        try rows.append(.{ .key = try physicalKey(owned, foreign_key), .value = foreign_bytes });
        std.mem.sort(disk.Entry, rows.items, {}, rowLess);
        const name = try std.fmt.allocPrint(owned, "foreign-{d}", .{case});
        var foreign_writer = try disk.Writer.create(io, tmp.dir, name, root(), .{}); defer foreign_writer.deinit();
        var map = rural.persistent_map.Map.init(a); defer map.deinit();
        for (rows.items) |row| {
            try foreign_writer.append(row);
            const next_map = try map.put(row.key[9..], row.value);
            map.deinit(); map = next_map;
        }
        const foreign_descriptor = try foreign_writer.finish();
        var disk_view = try disk.openRun(a, io, tmp.dir, name, foreign_descriptor, .{}, &cache, &pins, 110 + case, null); defer disk_view.deinit();
        var ram_view = try rural.state_engine.Snapshot.fromMap(a, &map, 1); defer ram_view.deinit();
        if (case == 0) {
            try std.testing.expectError(error.InvalidDocumentRecord, secondary.verifyGeneration(a, &ram_view, "notes", 7, .{}));
            try std.testing.expectError(error.InvalidDocumentRecord, secondary.verifyNativeGenerationObserved(a, &disk_view, "notes", 7, null, &physical, working.hooks()));
        } else {
            var ram_proof = try secondary.verifyGeneration(a, &ram_view, "notes", 7, .{}); defer ram_proof.deinit();
            var disk_proof = try secondary.verifyNativeGenerationObserved(a, &disk_view, "notes", 7, null, &physical, working.hooks()); defer disk_proof.deinit();
        }
        try std.testing.expectEqual(@as(usize, 0), working.used);
        // Remove just this foreign entry after sort, keeping original29 rows.
        var index: usize = 0;
        while (index < rows.items.len) : (index += 1) if (std.mem.eql(u8, rows.items[index].key[9..], foreign_key)) { _ = rows.orderedRemove(index); break; };
        try std.testing.expectEqual(base_rows, rows.items.len);
    }

    // Complete audit counts all document records, including another collection.
    for (0..13) |i| {
        const id = try std.fmt.allocPrint(owned, "other-{d:0>2}", .{i});
        const encoded = try rural.document.encode(owned, .{ .id = id, .collection = "other", .schema_id = "other", .schema_version = 1, .revision = 1, .owner_id = "owner", .scope_id = "scope" }, .{ .object = std.json.ObjectMap.empty });
        try rows.append(.{ .key = try physicalKey(owned, try rural.document.key(owned, "other", id)), .value = encoded });
    }
    std.mem.sort(disk.Entry, rows.items, {}, rowLess);
    var excess = try disk.Writer.create(io, tmp.dir, "seventeen", root(), .{}); defer excess.deinit();
    for (rows.items) |row| try excess.append(row);
    const excess_descriptor = try excess.finish();
    var excess_view = try disk.openRun(a, io, tmp.dir, "seventeen", excess_descriptor, .{}, &cache, &pins, 103, null); defer excess_view.deinit();
    var refused: secondary.AuditWork = .{};
    try std.testing.expectError(error.LimitExceeded, secondary.verifyNativeGenerationObserved(a, &excess_view, "notes", 7, &refused, &physical, working.hooks()));
    try std.testing.expectEqual(@as(usize, 16), refused.document_decodes);
    try std.testing.expectEqual(@as(usize, 0), working.used);
    // Key-work cap includes unrelated raw keys, independent of four retained
    // unique entries. The fixture is bounded correctness, not a speed run.
    rows.items.len = 0;
    // Rebuild from the known original qualified disk root with owned copies.
    {
        var base_cursor = try (adapter.Source{ .disk = &view }).range(null, null, &physical, working.hooks());
        defer base_cursor.deinit();
        while (try base_cursor.next()) |entry| try rows.append(.{ .key = try physicalKey(owned, entry.key), .value = try owned.dupe(u8, entry.value) });
    }
    const padding: [200]u8 = @splat('x');
    for (0..350) |i| {
        const key = try std.fmt.allocPrint(owned, "raw/quota/{d:0>3}/{s}", .{ i, padding[0..] });
        try rows.append(.{ .key = try physicalKey(owned, key), .value = "quota" });
    }
    std.mem.sort(disk.Entry, rows.items, {}, rowLess);
    var quota_writer = try disk.Writer.create(io, tmp.dir, "key-quota", root(), .{}); defer quota_writer.deinit();
    for (rows.items) |row| try quota_writer.append(row);
    const quota_descriptor = try quota_writer.finish();
    var quota_view = try disk.openRun(a, io, tmp.dir, "key-quota", quota_descriptor, .{}, &cache, &pins, 120, null); defer quota_view.deinit();
    var key_work: secondary.AuditWork = .{};
    try std.testing.expectError(error.LimitExceeded, secondary.verifyNativeGenerationObserved(a, &quota_view, "notes", 7, &key_work, &physical, working.hooks()));
    try std.testing.expect(key_work.input_key_bytes > 64 * 1024);
    try std.testing.expect(key_work.input_key_bytes <= 64 * 1024 + 247);
    try std.testing.expectEqual(@as(usize, 4), key_work.document_decodes);
    try std.testing.expectEqual(@as(usize, 0), working.used);
}
