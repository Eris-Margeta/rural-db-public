const std = @import("std");
const rural = @import("rural");
const a = std.testing.allocator;

const PayloadFreeTracker = struct {
    value_address: ?usize = null,
    frees: usize = 0,

    fn allocator(self: *@This()) std.mem.Allocator {
        return .{ .ptr = self, .vtable = &.{
            .alloc = alloc,
            .resize = std.mem.Allocator.noResize,
            .remap = std.mem.Allocator.noRemap,
            .free = free,
        } };
    }

    fn alloc(_: *anyopaque, len: usize, alignment: std.mem.Alignment, ra: usize) ?[*]u8 {
        return a.rawAlloc(len, alignment, ra);
    }

    fn free(ctx: *anyopaque, memory: []u8, alignment: std.mem.Alignment, ra: usize) void {
        const self: *@This() = @ptrCast(@alignCast(ctx));
        if (self.value_address) |address| {
            const start = @intFromPtr(memory.ptr);
            if (start <= address and address - start < memory.len) self.frees += 1;
        }
        a.rawFree(memory, alignment, ra);
    }
};

test "C0116 last live reader releases payload" {
    const key = "branch/private";
    const value = "private\n\x1b\"bytes";
    const hash = [_]u8{5} ** 32;
    const Reader = enum { snapshot, cursor };

    for ([_]Reader{ .snapshot, .cursor }) |first| {
        // Measure the RAM allocation containing this branch's stored value.
        // Cursor metadata uses a separate allocator path. Disk reclamation is outside this test.
        var tracker: PayloadFreeTracker = .{};
        var session = try rural.ram.Session.init(tracker.allocator(), .{});
        defer session.deinit();
        var cursors = rural.query_cursor.Store.init(a, 1);
        defer cursors.deinit();

        _ = try session.fork(1, .{1} ** 16, .{ .source_branch_id = 1, .target_branch_id = 3, .expected_source_head = 0 });
        _ = try session.transact(1, .{2} ** 16, .{ .batch = .{
            .branch_id = 3,
            .expected_head = try session.head(3),
            .mutations = &.{.{ .create = .{ .key = key, .value = value } }},
        } }, null);

        var cursor_root = try session.snapshot(3);
        const token = cursors.retain(cursor_root, hash, "owner", null, 0, 100) catch |err| {
            cursor_root.deinit();
            return err;
        };
        {
            var snapshot = try session.snapshot(3);
            defer snapshot.deinit();
            const stored = snapshot.get(key) orelse return error.MissingPrivateValue;
            const borrowed = try cursors.borrow(token, hash, "owner", null, 0, 0);
            const cursor_value = borrowed.get(key) orelse return error.MissingPrivateValue;
            try std.testing.expect(stored.ptr == cursor_value.ptr);
            tracker.value_address = @intFromPtr(stored.ptr);

            _ = try session.drop(1, .{3} ** 16, .{ .branch_id = 3, .expected_head = snapshot.head });
            if (session.snapshot(3)) |live| {
                var unexpected = live;
                defer unexpected.deinit();
                return error.DroppedBranchStillReadable;
            } else |err| try std.testing.expectEqual(error.BranchDeleted, err);
            try std.testing.expectEqual(0, tracker.frees);

            if (first == .cursor) {
                try cursors.release(token, hash, "owner", null, 0, 0);
                try std.testing.expectEqual(0, tracker.frees);
                try std.testing.expect(std.mem.eql(u8, value, snapshot.get(key) orelse return error.MissingPrivateValue));
            }
        }
        if (first == .snapshot) {
            try std.testing.expectEqual(0, tracker.frees);
            const survivor = try cursors.borrow(token, hash, "owner", null, 0, 0);
            try std.testing.expect(std.mem.eql(u8, value, survivor.get(key) orelse return error.MissingPrivateValue));
            try cursors.release(token, hash, "owner", null, 0, 0);
        }
        try std.testing.expectEqual(1, tracker.frees);
    }
}

test "retained cursor borrow preserves root until explicit release at expiry equality" {
    var map = rural.persistent_map.Map.init(a);
    defer map.deinit();
    const next = try map.put("proof", "old");
    map.deinit();
    map = next;
    const captured = try rural.state_engine.Snapshot.fromMap(a, &map, 1);
    var roots = rural.query_cursor.Store.init(a, 8);
    defer roots.deinit();
    const hash = [_]u8{3} ** 32;
    const token = try roots.retain(captured, hash, "owner", null, 7, 30_000);
    const newer = try map.put("proof", "new");
    map.deinit();
    map = newer;
    const borrowed = try roots.borrow(token, hash, "owner", null, 7, 30_000);
    try std.testing.expectEqualStrings("old", borrowed.data.get("proof").?);
    try std.testing.expectEqual(@as(usize, 1), roots.entries.items.len);
    try std.testing.expectError(error.StaleCursor, roots.borrow(token, hash, "other", null, 7, 30_000));
    try std.testing.expectError(error.StaleCursor, roots.borrow(token, hash, "owner", null, 8, 30_000));
    try roots.release(token, hash, "owner", null, 7, 30_000);
    try std.testing.expectEqual(@as(usize, 0), roots.entries.items.len);
    try std.testing.expectError(error.StaleCursor, roots.borrow(token, hash, "owner", null, 7, 30_000));
}

test "retained cursor strict-after expiry and owner discard release exactly once" {
    var map = rural.persistent_map.Map.init(a);
    defer map.deinit();
    var roots = rural.query_cursor.Store.init(a, 8);
    defer roots.deinit();
    const hash = [_]u8{4} ** 32;
    const first = try roots.retain(try rural.state_engine.Snapshot.fromMap(a, &map, 1), hash, "owner", null, 0, 100);
    try std.testing.expectError(error.StaleCursor, roots.borrow(first, hash, "owner", null, 0, 101));
    try std.testing.expect(!roots.discard(first));
    const second = try roots.retain(try rural.state_engine.Snapshot.fromMap(a, &map, 1), hash, "owner", null, 0, 100);
    try std.testing.expect(roots.discard(second));
    try std.testing.expect(!roots.discard(second));
    try std.testing.expectEqual(@as(usize, 0), roots.entries.items.len);
}

test "document continuation maximum is derived from both escaped identifiers" {
    const slashes = [_]u8{'/'} ** 160;
    const key = try rural.document.key(a, &slashes, &slashes);
    defer a.free(key);
    try std.testing.expectEqual(@as(usize, 970), key.len);
    try rural.document.validateKey(a, key);
    const schema = try rural.schema_catalog.key(a, &slashes);
    defer a.free(schema);
    try std.testing.expectEqual(@as(usize, 487), schema.len);
}

test "relation key maximum derives from existing unescaped relation identifier" {
    const id = [_]u8{'x'} ** 160;
    const key = try rural.graph_relations.key(a, &id);
    defer a.free(key);
    try std.testing.expectEqual(@as(usize, 169), key.len);
}

const Public = rural.service_application.public_inventory;
const request_id = "11111111111111111111111111111111";
fn binding(now: u64) Public.Binding { return .{ .store_id = .{1} ** 16, .open_incarnation = 7, .branch_id = 1, .authority_epoch = 3, .connection_id = 9, .now_ms = now }; }
fn result(bytes: []const u8) !std.json.Parsed(std.json.Value) {
    return std.json.parseFromSlice(std.json.Value, a, bytes, .{ .allocate = .alloc_always, .parse_numbers = false });
}
fn handle(bytes: []const u8) !u64 {
    const parsed = try result(bytes); defer parsed.deinit();
    return std.fmt.parseInt(u64, parsed.value.object.get("result").?.object.get("handle").?.string, 10);
}
fn documentIn(map: *rural.persistent_map.Map, collection: []const u8, id: []const u8, body: std.json.Value, deleted: bool) !void {
    const key = try rural.document.key(a, collection, id); defer a.free(key);
    const encoded = try rural.document.encode(a, .{ .collection = collection, .id = id, .schema_id = "s", .schema_version = 1, .revision = 1, .owner_id = "owner", .scope_id = "local", .deleted = deleted }, body); defer a.free(encoded);
    const next = try map.put(key, encoded); map.deinit(); map.* = next;
}
fn openMap(store: *Public.Store, map: *rural.persistent_map.Map, current: Public.Binding) !u64 {
    var snapshot = try rural.state_engine.Snapshot.fromMap(a, map, 1);
    const bytes = store.open(a, current, snapshot, request_id) catch |err| { snapshot.deinit(); return err; }; defer a.free(bytes);
    return handle(bytes);
}

test "public complete document enumeration and retained lost-response retry use one old snapshot" {
    var map = rural.persistent_map.Map.init(a); defer map.deinit();
    for (0..205) |i| {
        const id = try std.fmt.allocPrint(a, "id-{d:0>3}", .{i}); defer a.free(id);
        try documentIn(&map, "notes", id, .{ .object = .{} }, i == 204);
    }
    var store = Public.Store.init(a); defer store.deinit();
    const token = try openMap(&store, &map, binding(0));
    try documentIn(&map, "notes", "new-after-open", .{ .object = .{} }, false);
    const first = try store.page(a, binding(1), .{ .handle = token, .kind = .documents, .collection = "notes" }, request_id, null); defer a.free(first);
    const retry = try store.page(a, binding(1), .{ .handle = token, .kind = .documents, .collection = "notes" }, request_id, null); defer a.free(retry);
    try std.testing.expectEqualStrings(first, retry);
    const parsed = try result(first); defer parsed.deinit();
    const initial = parsed.value.object.get("result").?.object;
    const continuation = try std.fmt.parseInt(u64, initial.get("continuation").?.string, 10);
    var count = initial.get("rows").?.array.items.len;
    var cursor_token: ?u64 = continuation;
    while (cursor_token) |next| {
        const bytes = try store.page(a, binding(2), .{ .handle = token, .kind = .documents, .collection = "notes", .continuation = next }, request_id, null); defer a.free(bytes);
        const decoded = try result(bytes); defer decoded.deinit();
        const page = decoded.value.object.get("result").?.object;
        count += page.get("rows").?.array.items.len;
        const raw = page.get("continuation").?;
        cursor_token = if (raw == .null) null else try std.fmt.parseInt(u64, raw.string, 10);
    }
    try std.testing.expectEqual(@as(usize, 205), count);
    const released = try store.release(a, binding(3), token, request_id); defer a.free(released);
    try std.testing.expectEqual(@as(usize, 0), store.retained_bytes);
    try std.testing.expectEqual(@as(usize, 0), store.roots.entries.items.len);
}

test "public inventory owner incarnation branch epoch expiry and per-connection session bounds" {
    var map = rural.persistent_map.Map.init(a); defer map.deinit();
    var store = Public.Store.init(a); defer store.deinit();
    const token = try openMap(&store, &map, binding(10));
    _ = try openMap(&store, &map, binding(10));
    try std.testing.expectError(error.InventoryLimit, openMap(&store, &map, binding(10)));
    var wrong = binding(11); wrong.principal = "other";
    try std.testing.expectError(error.Forbidden, store.page(a, wrong, .{ .handle = token, .kind = .collections }, request_id, null));
    wrong = binding(11); wrong.open_incarnation += 1;
    try std.testing.expectError(error.StaleInventory, store.page(a, wrong, .{ .handle = token, .kind = .collections }, request_id, null));
    wrong = binding(11); wrong.branch_id = 3;
    try std.testing.expectError(error.StaleInventory, store.page(a, wrong, .{ .handle = token, .kind = .collections }, request_id, null));
    wrong = binding(11); wrong.authority_epoch += 1;
    try std.testing.expectError(error.StaleInventory, store.page(a, wrong, .{ .handle = token, .kind = .collections }, request_id, null));
    const at_boundary = try store.page(a, binding(30_010), .{ .handle = token, .kind = .collections }, request_id, null); defer a.free(at_boundary);
    try std.testing.expectError(error.StaleInventory, store.page(a, binding(30_011), .{ .handle = token, .kind = .collections }, request_id, null));
    try std.testing.expectEqual(@as(usize, 0), store.retained_bytes);
    try std.testing.expectEqual(@as(usize, 0), store.roots.entries.items.len);
}

test "public base64 transport preserves importer record and chunk envelope shapes at finite sizes" {
    var map = rural.persistent_map.Map.init(a); defer map.deinit();
    var body: std.json.Value = .{ .object = .{} }; defer body.object.deinit(a);
    const raw = try a.alloc(u8, 40_000); defer a.free(raw); @memset(raw, 'A');
    try body.object.put(a, "source_id", .{ .string = "synthetic:source" });
    try body.object.put(a, "kind", .{ .string = "document" });
    try body.object.put(a, "title", .{ .string = "fixture" });
    try body.object.put(a, "lifecycle", .{ .string = "active" });
    try body.object.put(a, "source_sequence", .{ .string = "9007199254740993" });
    try body.object.put(a, "envelope_b64", .{ .string = raw });
    try body.object.put(a, "revision", .{ .string = "9007199254740993" });
    try body.object.put(a, "chunk_count", .{ .integer = 0 });
    try documentIn(&map, "examples_documents", "r_fixture", body, false);
    var chunk: std.json.Value = .{ .object = .{} }; defer chunk.object.deinit(a);
    try chunk.object.put(a, "source_id", .{ .string = "synthetic:source" });
    try chunk.object.put(a, "part", .{ .integer = 0 });
    try chunk.object.put(a, "raw_b64", .{ .string = raw[0..16_000] });
    try documentIn(&map, "examples_record_chunks", "c_fixture_0000", chunk, false);
    var store = Public.Store.init(a); defer store.deinit();
    const token = try openMap(&store, &map, binding(0));
    for ([_][]const u8{ "examples_documents", "examples_record_chunks" }) |collection| {
        const bytes = try store.page(a, binding(1), .{ .handle = token, .kind = .documents, .collection = collection }, request_id, null); defer a.free(bytes);
        try std.testing.expect(bytes.len <= 65_536);
        const parsed = try result(bytes); defer parsed.deinit();
        const page = parsed.value.object.get("result").?.object;
        try std.testing.expect(page.get("complete").?.bool);
        const rows = page.get("rows").?.array.items;
        try std.testing.expectEqual(@as(usize, 1), rows.len);
        const row = rows[0].object;
        const encoded = row.get("encoded_base64").?.string;
        const length = try std.fmt.parseInt(usize, row.get("raw_length").?.string, 10);
        const decoded = try a.alloc(u8, try std.base64.standard.Decoder.calcSizeForSlice(encoded)); defer a.free(decoded);
        try std.base64.standard.Decoder.decode(decoded, encoded);
        try std.testing.expectEqual(length, decoded.len);
        const key = try rural.document.key(a, collection, if (std.mem.eql(u8, collection, "examples_documents")) "r_fixture" else "c_fixture_0000"); defer a.free(key);
        try std.testing.expectEqualStrings(map.get(key).?, decoded);
    }
}

test "public page refuses oversize single row without advancing and can release" {
    var map = rural.persistent_map.Map.init(a); defer map.deinit();
    var body: std.json.Value = .{ .object = .{} }; defer body.object.deinit(a);
    const raw = try a.alloc(u8, 50_000); defer a.free(raw); @memset(raw, 'x');
    try body.object.put(a, "title", .{ .string = raw });
    try documentIn(&map, "notes", "oversize", body, false);
    var store = Public.Store.init(a); defer store.deinit();
    const token = try openMap(&store, &map, binding(0));
    try std.testing.expectError(error.ResponseTooLarge, store.page(a, binding(1), .{ .handle = token, .kind = .documents, .collection = "notes" }, request_id, null));
    try std.testing.expectEqual(@as(usize, 0), store.retained_bytes);
    const bytes = try store.release(a, binding(2), token, request_id); defer a.free(bytes);
    try std.testing.expectEqual(@as(usize, 0), store.roots.entries.items.len);
}

test "malformed release request cannot consume a live root or retained page" {
    var map = rural.persistent_map.Map.init(a); defer map.deinit();
    var store = Public.Store.init(a); defer store.deinit();
    const token = try openMap(&store, &map, binding(0));
    const first = try store.page(a, binding(1), .{ .handle = token, .kind = .collections }, request_id, null); defer a.free(first);
    const retained = store.retained_bytes;
    try std.testing.expectError(error.InvalidRequestId, store.release(a, binding(2), token, "\"not-an-id"));
    try std.testing.expectEqual(retained, store.retained_bytes);
    try std.testing.expectEqual(@as(usize, 1), store.roots.entries.items.len);
    const retry = try store.page(a, binding(3), .{ .handle = token, .kind = .collections }, request_id, null); defer a.free(retry);
    try std.testing.expectEqualStrings(first, retry);
}

test "fixed TTL overflow refuses before transfer and owner binding retains no caller slice" {
    var map = rural.persistent_map.Map.init(a); defer map.deinit();
    var store = Public.Store.init(a); defer store.deinit();
    var snapshot = try rural.state_engine.Snapshot.fromMap(a, &map, 1);
    if (store.open(a, binding(std.math.maxInt(u64) - 29_999), snapshot, request_id)) |bytes| {
        // On unexpected success the store owns the root. Keep the failing test
        // ownership-safe, so its failure cannot double-deinit the snapshot.
        a.free(bytes);
        try std.testing.expect(false);
    } else |err| {
        defer snapshot.deinit();
        try std.testing.expectEqual(error.InventoryLimit, err);
        try std.testing.expectEqual(@as(usize, 0), store.roots.entries.items.len);
        var clone = snapshot.clone(); defer clone.deinit();
    }
    const principal = try a.dupe(u8, "owner");
    var current = binding(0); current.principal = principal;
    _ = try openMap(&store, &map, current);
    a.free(principal);
    for (store.sessions) |slot| if (slot) |session| try std.testing.expectEqualStrings("owner", session.binding.principal);
}

test "public inventory finite last-delivery byte and visit boundaries refuse without growth" {
    var map = rural.persistent_map.Map.init(a); defer map.deinit();
    try documentIn(&map, "notes", "one", .{ .object = .{} }, false);
    try documentIn(&map, "notes", "two", .{ .object = .{} }, false);
    var store = Public.Store.init(a); defer store.deinit();
    const token = try openMap(&store, &map, binding(0));
    const first = try store.page(a, binding(1), .{ .handle = token, .kind = .collections }, request_id, null); defer a.free(first);
    const live = &store.sessions[0].?;
    live.deliveries = 4095;
    const last = try store.page(a, binding(2), .{ .handle = token, .kind = .collections }, request_id, null); defer a.free(last);
    try std.testing.expectEqual(@as(usize, 4096), live.deliveries);
    const retained = store.retained_bytes;
    try std.testing.expectError(error.InventoryBudgetExhausted, store.page(a, binding(3), .{ .handle = token, .kind = .collections }, request_id, null));
    try std.testing.expectEqual(retained, store.retained_bytes);
    // Inject only the finite counter boundary, never a timing/load loop.
    live.deliveries = 1;
    live.delivered_bytes = 64 * 1024 * 1024 - first.len;
    const exact = try store.page(a, binding(4), .{ .handle = token, .kind = .collections }, request_id, null); defer a.free(exact);
    try std.testing.expectEqual(@as(usize, 64 * 1024 * 1024), live.delivered_bytes);
    try std.testing.expectError(error.InventoryBudgetExhausted, store.page(a, binding(5), .{ .handle = token, .kind = .collections }, request_id, null));
    live.delivered_bytes = 0;
    live.visits = 9_999_999;
    try std.testing.expectError(error.LimitExceeded, store.page(a, binding(6), .{ .handle = token, .kind = .documents, .collection = "notes" }, request_id, null));
    try std.testing.expectEqual(@as(usize, 10_000_000), live.visits);
    try std.testing.expectError(error.InventoryBudgetExhausted, store.page(a, binding(7), .{ .handle = token, .kind = .documents, .collection = "notes" }, request_id, null));
    const released = try store.release(a, binding(8), token, request_id); defer a.free(released);
    try std.testing.expectEqual(@as(usize, 0), store.retained_bytes);
}

const CancelBudget = struct {
    left: usize,
    fn check(raw: ?*anyopaque) !void {
        const self: *CancelBudget = @ptrCast(@alignCast(raw.?));
        if (self.left == 0) return error.Canceled;
        self.left -= 1;
    }
};
test "public page deterministic cancellation before publication preserves root and progression" {
    var map = rural.persistent_map.Map.init(a); defer map.deinit();
    try documentIn(&map, "notes", "one", .{ .object = .{} }, false);
    var reached_success = false;
    for (0..64) |boundary| {
        var store = Public.Store.init(a); defer store.deinit();
        const token = try openMap(&store, &map, binding(0));
        var control: CancelBudget = .{ .left = boundary };
        const attempt = store.page(a, binding(1), .{ .handle = token, .kind = .documents, .collection = "notes" }, request_id, .{ .context = &control, .checkpoint = CancelBudget.check });
        if (attempt) |bytes| {
            a.free(bytes); reached_success = true; break;
        } else |err| {
            try std.testing.expectEqual(error.Canceled, err);
            try std.testing.expectEqual(@as(usize, 0), store.retained_bytes);
            try std.testing.expectEqual(@as(u64, 1), store.sessions[0].?.next_page);
            try std.testing.expectEqual(@as(usize, 1), store.roots.entries.items.len);
        }
    }
    try std.testing.expect(reached_success);
}

test "public open and page allocation-site sweep returns every owned byte after drain" {
    var map = rural.persistent_map.Map.init(a); defer map.deinit();
    try documentIn(&map, "notes", "one", .{ .object = .{} }, false);
    var reached_success = false;
    for (0..64) |site| {
        var failing = std.testing.FailingAllocator.init(a, .{ .fail_index = site });
        const allocator = failing.allocator();
        var store = Public.Store.init(allocator);
        var snapshot = try rural.state_engine.Snapshot.fromMap(a, &map, 1);
        const opened = store.open(allocator, binding(0), snapshot, request_id);
        if (opened) |bytes| {
            const token = try handle(bytes);
            allocator.free(bytes);
            const page = store.page(allocator, binding(1), .{ .handle = token, .kind = .documents, .collection = "notes" }, request_id, null);
            if (page) |output| {
                allocator.free(output); reached_success = true;
            } else |err| {
                try std.testing.expectEqual(error.OutOfMemory, err);
                try std.testing.expectEqual(@as(usize, 0), store.retained_bytes);
                try std.testing.expectEqual(@as(u64, 1), store.sessions[0].?.next_page);
            }
        } else |err| {
            snapshot.deinit();
            try std.testing.expectEqual(error.OutOfMemory, err);
            try std.testing.expectEqual(@as(usize, 0), store.roots.entries.items.len);
        }
        store.deinit();
        try std.testing.expectEqual(failing.allocated_bytes, failing.freed_bytes);
        if (reached_success) break;
    }
    try std.testing.expect(reached_success);
}

const App = rural.service_application.Application;
const Database = rural.database.Database;
fn appEnvelope(app: *App, id: u8, head: ?u64, operation: []const u8, args: []const u8) ![]u8 {
    const expected = if (head) |value| try std.fmt.allocPrint(a, ",\"receipt_epoch\":\"1\",\"expected_head\":\"{d}\"", .{value}) else try a.dupe(u8, ""); defer a.free(expected);
    return std.fmt.allocPrint(a, "{{\"protocol\":\"rural.prototype/2\",\"store_id\":\"{s}\",\"session_id\":\"{s}\",\"request_id\":\"{s}\",\"branch_id\":\"1\"{s},\"operation\":\"{s}\",\"arguments\":{s}}}", .{ std.fmt.bytesToHex(app.database.store_id, .lower), std.fmt.bytesToHex(app.session_id, .lower), std.fmt.bytesToHex([_]u8{id} ** 16, .lower), expected, operation, args });
}
fn appSend(app: *App, id: u8, operation: []const u8, args: []const u8, command: bool) !std.json.Parsed(std.json.Value) {
    const head: ?u64 = if (command) (try app.database.branchInfo(1, (try app.database.status()).context)).head else null;
    const bytes = try appEnvelope(app, id, head, operation, args); defer a.free(bytes);
    var arena = std.heap.ArenaAllocator.init(a); defer arena.deinit();
    const reply = try App.dispatch(app, .{ .allocator = arena.allocator(), .io = app.database.io, .body = bytes, .deadline = std.Io.Clock.Timestamp.now(app.database.io, .awake).addDuration(.{ .clock = .awake, .raw = .fromSeconds(10) }), .route = if (command) .command else .query, .principal_id = "owner", .can_write = true });
    return result(reply.body);
}
fn appChange(app: *App, id: u8, operation: []const u8, args: []const u8) !void {
    const reply = try appSend(app, id, operation, args, true); defer reply.deinit();
    try std.testing.expect(reply.value.object.get("ok").?.bool);
}
fn decodedRow(row: std.json.ObjectMap) !struct { key: []u8, encoded: []u8 } {
    const text = row.get("key_hex").?.string;
    const key = try a.alloc(u8, text.len / 2); errdefer a.free(key);
    _ = try std.fmt.hexToBytes(key, text);
    const base64 = row.get("encoded_base64").?.string;
    const encoded = try a.alloc(u8, try std.base64.standard.Decoder.calcSizeForSlice(base64)); errdefer a.free(encoded);
    try std.base64.standard.Decoder.decode(encoded, base64);
    try std.testing.expectEqual(encoded.len, try std.fmt.parseInt(usize, row.get("raw_length").?.string, 10));
    return .{ .key = key, .encoded = encoded };
}

test "Application real HTTP public inventory traverses205 source rows and all terminal kinds without mixed heads" {
    var runtime: std.Io.Threaded = .init(a, .{ .concurrent_limit = .limited(16) }); defer runtime.deinit();
    const io = runtime.io();
    var tmp = std.testing.tmpDir(.{}); defer tmp.cleanup();
    var db = try Database.open(a, io, tmp.dir, "inventory", .{ .journal = .{ .max_payload = 256 * 1024, .max_log_bytes = 8 * 1024 * 1024 } }); defer db.close();
    try rural.service_profile.bootstrap(&db);
    var app: App = .{ .database = &db, .session_id = .{7} ** 16 }; defer app.deinitLeases();
    try appChange(&app, 1, "define_schema", "{\"collection\":\"notes\",\"schema\":{\"format\":\"3\",\"id\":\"note\",\"version\":\"1\",\"fields\":[{\"name\":\"title\",\"primitive\":\"string\",\"required\":true},{\"name\":\"data\",\"primitive\":\"object\"}]}}");
    try appChange(&app, 2, "define_schema", "{\"collection\":\"empty\",\"schema\":{\"format\":\"3\",\"id\":\"empty\",\"version\":\"1\",\"fields\":[]}}");
    for (0..2) |wave| {
        var items: std.array_list.Managed([]u8) = .init(a); defer { for (items.items) |item| a.free(item); items.deinit(); }
        const begin = wave * 128; const end = @min(begin + 128, 205);
        for (begin..end) |i| try items.append(try std.fmt.allocPrint(a, "{{\"operation\":\"create\",\"arguments\":{{\"collection\":\"notes\",\"id\":\"n{d:0>3}\",\"body\":{{\"title\":\"n{d:0>3}\",\"data\":{{\"integer\":9007199254740993,\"fraction\":0.100000000000000005}}}}}}}}", .{ i, i }));
        const joined = try std.mem.join(a, ",", items.items); defer a.free(joined);
        const args = try std.fmt.allocPrint(a, "{{\"items\":[{s}]}}", .{joined}); defer a.free(args);
        try appChange(&app, @intCast(3 + wave), "batch", args);
    }
    try appChange(&app, 5, "delete", "{\"collection\":\"notes\",\"id\":\"n204\",\"expected_revision\":\"1\"}");
    try appChange(&app, 6, "create_relation", "{\"id\":\"edge\",\"from\":\"document/notes/n000\",\"to\":\"document/notes/n001\",\"kind\":\"link\",\"properties\":{\"precise\":9007199254740993,\"fraction\":0.100000000000000005}}");
    var original = try db.snapshot(1, (try db.status()).context); defer original.deinit();
    var token = [_]u8{'a'} ** 64;
    var server = try rural.service_loopback.Server.start(a, io, .{ .token = &token, .max_connections = 2, .max_requests_per_connection = 32 }); defer server.close();
    var serving = try io.concurrent(rural.service_loopback.Server.run, .{ &server, rural.service_loopback.Handler{ .context = &app, .function = App.dispatch } }); defer serving.cancel(io) catch {};
    var session: rural.client_session.Session = .{ .descriptor = .{ .endpoint_port = server.port(), .store_id = db.store_id, .session_id = app.session_id, .owner_token_file = "in-process" }, .token = token };
    var remote = try session.connect(a, io, 2000); defer remote.close();
    const open_body = try appEnvelope(&app, 20, null, "inventory_open", "{}"); defer a.free(open_body);
    var opened = try remote.send(a, .query, open_body, 2000); defer opened.deinit(); try std.testing.expect(opened.ok);
    const opened_result = opened.parsed.value.object.get("result").?.object;
    const inventory_handle = opened_result.get("handle").?.string;
    try std.testing.expectEqual(original.head, try std.fmt.parseInt(u64, opened_result.get("view").?.object.get("head").?.string, 10));
    try appChange(&app, 7, "create", "{\"collection\":\"notes\",\"id\":\"after-open\",\"body\":{\"title\":\"new head\"}}");
    const streams = [_]struct { kind: []const u8, collection: ?[]const u8, expected: usize }{
        .{ .kind = "collections", .collection = null, .expected = 2 },
        .{ .kind = "schemas", .collection = "empty", .expected = 1 },
        .{ .kind = "documents", .collection = "empty", .expected = 0 },
        .{ .kind = "schemas", .collection = "notes", .expected = 1 },
        .{ .kind = "documents", .collection = "notes", .expected = 205 },
        .{ .kind = "relations", .collection = null, .expected = 1 },
    };
    for (streams) |stream| {
        var continuation: ?[]u8 = null; defer if (continuation) |value| a.free(value);
        var seen: usize = 0;
        var last_key: ?[]u8 = null; defer if (last_key) |value| a.free(value);
        while (true) {
            const collection_json = if (stream.collection) |name| try std.json.Stringify.valueAlloc(a, name, .{}) else try a.dupe(u8, "null"); defer a.free(collection_json);
            const cursor_json = if (continuation) |value| try std.json.Stringify.valueAlloc(a, value, .{}) else try a.dupe(u8, "null"); defer a.free(cursor_json);
            const args = if (stream.collection != null)
                try std.fmt.allocPrint(a, "{{\"handle\":\"{s}\",\"kind\":\"{s}\",\"collection\":{s},\"continuation\":{s}}}", .{ inventory_handle, stream.kind, collection_json, cursor_json })
            else
                try std.fmt.allocPrint(a, "{{\"handle\":\"{s}\",\"kind\":\"{s}\",\"continuation\":{s}}}", .{ inventory_handle, stream.kind, cursor_json }); defer a.free(args);
            const body = try appEnvelope(&app, 21, null, "inventory_page", args); defer a.free(body);
            var page = try remote.send(a, .query, body, 2000); defer page.deinit(); try std.testing.expect(page.ok);
            const value = page.parsed.value.object.get("result").?.object;
            try std.testing.expectEqual(original.head, try std.fmt.parseInt(u64, value.get("view").?.object.get("head").?.string, 10));
            const rows = value.get("rows").?.array.items;
            for (rows) |row| {
                if (std.mem.eql(u8, stream.kind, "collections")) {
                    const name = row.object.get("collection").?.string;
                    try std.testing.expectEqualStrings(if (seen == 0) "empty" else "notes", name);
                } else {
                    const bytes = try decodedRow(row.object); defer { a.free(bytes.key); a.free(bytes.encoded); }
                    if (last_key) |prior| try std.testing.expect(std.mem.order(u8, prior, bytes.key) == .lt);
                    if (last_key) |prior| a.free(prior);
                    last_key = try a.dupe(u8, bytes.key);
                    try std.testing.expectEqualStrings(original.data.get(bytes.key).?, bytes.encoded);
                    if (std.mem.eql(u8, stream.kind, "documents")) {
                        const expected_key = try std.fmt.allocPrint(a, "document/notes/n{d:0>3}", .{seen}); defer a.free(expected_key);
                        try std.testing.expectEqualStrings(expected_key, bytes.key);
                    }
                }
                seen += 1;
            }
            if (value.get("complete").?.bool) { try std.testing.expect(value.get("continuation").? == .null); break; }
            try std.testing.expect(rows.len != 0);
            if (continuation) |prior| a.free(prior);
            continuation = try a.dupe(u8, value.get("continuation").?.string);
        }
        try std.testing.expectEqual(stream.expected, seen);
    }
    const release_args = try std.fmt.allocPrint(a, "{{\"handle\":\"{s}\"}}", .{inventory_handle}); defer a.free(release_args);
    const release_body = try appEnvelope(&app, 22, null, "inventory_release", release_args); defer a.free(release_body);
    var released = try remote.send(a, .query, release_body, 2000); defer released.deinit(); try std.testing.expect(released.ok);
    var stale = try remote.send(a, .query, release_body, 2000); defer stale.deinit(); try std.testing.expect(!stale.ok);
    const error_object = stale.parsed.value.object.get("error").?.object;
    try std.testing.expectEqualStrings("stale_cursor", error_object.get("code").?.string);
    try std.testing.expectEqualStrings("rural.inventory/1", error_object.get("inventory").?.object.get("codec").?.string);
    try std.testing.expectEqualStrings("stale_inventory", error_object.get("inventory").?.object.get("code").?.string);
    try std.testing.expectEqual(@as(usize, 0), app.inventories.?.retained_bytes);
    try std.testing.expectEqual(@as(usize, 0), app.inventories.?.roots.entries.items.len);
}

var injected_now: std.atomic.Value(u64) = .init(0);
fn inventoryClock(io: std.Io) !u64 { _ = io; return injected_now.load(.monotonic); }
test "Application inventory detail refusal and expiry equality preserve legacy error shapes" {
    var tmp = std.testing.tmpDir(.{}); defer tmp.cleanup();
    var db = try Database.open(a, std.testing.io, tmp.dir, "inventory-errors", .{ .journal = .{ .max_payload = 256 * 1024, .max_log_bytes = 8 * 1024 * 1024 } }); defer db.close();
    try rural.service_profile.bootstrap(&db);
    injected_now.store(100, .monotonic);
    var app: App = .{ .database = &db, .session_id = .{8} ** 16, .clock_fn = inventoryClock }; defer app.deinitLeases();
    const opened = try appSend(&app, 30, "inventory_open", "{}", false); defer opened.deinit();
    try std.testing.expect(opened.value.object.get("ok").?.bool);
    const token = opened.value.object.get("result").?.object.get("handle").?.string;
    const invalid_args = try std.fmt.allocPrint(a, "{{\"handle\":\"{s}\",\"kind\":\"collections\",\"collection\":\"notes\",\"continuation\":null}}", .{token}); defer a.free(invalid_args);
    const invalid = try appSend(&app, 31, "inventory_page", invalid_args, false); defer invalid.deinit();
    const bad = invalid.value.object.get("error").?.object;
    try std.testing.expectEqualStrings("invalid_request", bad.get("code").?.string);
    try std.testing.expectEqualStrings("invalid_inventory_stream", bad.get("inventory").?.object.get("code").?.string);
    const null_args = try std.fmt.allocPrint(a, "{{\"handle\":\"{s}\",\"kind\":\"collections\",\"collection\":null,\"continuation\":null}}", .{token}); defer a.free(null_args);
    const null_field = try appSend(&app, 35, "inventory_page", null_args, false); defer null_field.deinit();
    try std.testing.expect(!null_field.value.object.get("ok").?.bool);
    try std.testing.expectEqualStrings("invalid_inventory_stream", null_field.value.object.get("error").?.object.get("inventory").?.object.get("code").?.string);
    const page_args = try std.fmt.allocPrint(a, "{{\"handle\":\"{s}\",\"kind\":\"collections\",\"continuation\":null}}", .{token}); defer a.free(page_args);
    injected_now.store(30_100, .monotonic);
    const equality = try appSend(&app, 32, "inventory_page", page_args, false); defer equality.deinit();
    try std.testing.expect(equality.value.object.get("ok").?.bool);
    injected_now.store(30_101, .monotonic);
    const expired = try appSend(&app, 33, "inventory_page", page_args, false); defer expired.deinit();
    const stale = expired.value.object.get("error").?.object;
    try std.testing.expectEqualStrings("stale_cursor", stale.get("code").?.string);
    try std.testing.expectEqualStrings("stale_inventory", stale.get("inventory").?.object.get("code").?.string);
    try std.testing.expectEqual(@as(usize, 0), app.inventories.?.retained_bytes);
    try std.testing.expectEqual(@as(usize, 0), app.inventories.?.roots.entries.items.len);
    const legacy = try appSend(&app, 34, "unknown_operation", "{\"collection\":\"notes\"}", false); defer legacy.deinit();
    try std.testing.expect(!legacy.value.object.get("ok").?.bool);
    try std.testing.expect(!legacy.value.object.get("error").?.object.contains("inventory"));
}

var post_open_calls: std.atomic.Value(u64) = .init(0);
var post_open_mode: enum { clock_failure, cancellation, expiry } = .clock_failure;
fn postOpenClock(io: std.Io) !u64 {
    _ = io;
    if (post_open_calls.fetchAdd(1, .monotonic) == 0) return 100;
    return switch (post_open_mode) { .clock_failure => error.ClockUnavailable, .cancellation => error.Canceled, .expiry => 30_101 };
}
test "Application post-open delivery failure and cancellation reclaim undisclosed root immediately" {
    var tmp = std.testing.tmpDir(.{}); defer tmp.cleanup();
    var db = try Database.open(a, std.testing.io, tmp.dir, "open-rollback", .{ .journal = .{ .max_payload = 256 * 1024, .max_log_bytes = 8 * 1024 * 1024 } }); defer db.close();
    try rural.service_profile.bootstrap(&db);
    for ([_]@TypeOf(post_open_mode){ .clock_failure, .cancellation, .expiry }) |mode| {
        post_open_mode = mode; post_open_calls.store(0, .monotonic);
        var app: App = .{ .database = &db, .session_id = .{9} ** 16, .clock_fn = postOpenClock }; defer app.deinitLeases();
        const bytes = try appEnvelope(&app, 40, null, "inventory_open", "{}"); defer a.free(bytes);
        var arena = std.heap.ArenaAllocator.init(a); defer arena.deinit();
        const call = App.dispatch(&app, .{ .allocator = arena.allocator(), .io = std.testing.io, .body = bytes, .deadline = std.Io.Clock.Timestamp.now(std.testing.io, .awake).addDuration(.{ .clock = .awake, .raw = .fromSeconds(10) }), .route = .query, .principal_id = "owner", .can_write = true });
        if (mode == .cancellation) try std.testing.expectError(error.Canceled, call) else {
            const response = try call;
            const parsed = try result(response.body); defer parsed.deinit();
            try std.testing.expect(!parsed.value.object.get("ok").?.bool);
        }
        try std.testing.expectEqual(@as(usize, 0), app.inventories.?.roots.entries.items.len);
        try std.testing.expectEqual(@as(usize, 0), app.inventories.?.retained_bytes);
        for (app.inventories.?.sessions) |slot| try std.testing.expect(slot == null);
    }
}

test "Application inventory open allocation sweep preserves transfer ownership at every failed site" {
    var tmp = std.testing.tmpDir(.{}); defer tmp.cleanup();
    var db = try Database.open(a, std.testing.io, tmp.dir, "manager-oom", .{ .journal = .{ .max_payload = 256 * 1024, .max_log_bytes = 8 * 1024 * 1024 } }); defer db.close();
    try rural.service_profile.bootstrap(&db);
    var reached_success = false;
    for (0..64) |site| {
        var failing = std.testing.FailingAllocator.init(a, .{ .fail_index = site });
        const allocator = failing.allocator();
        var app: App = .{ .database = &db, .session_id = .{10} ** 16, .inventories = Public.Store.init(allocator) };
        const bytes = try appEnvelope(&app, 41, null, "inventory_open", "{}"); defer a.free(bytes);
        var arena = std.heap.ArenaAllocator.init(allocator);
        const call = App.dispatch(&app, .{ .allocator = arena.allocator(), .io = std.testing.io, .body = bytes, .deadline = std.Io.Clock.Timestamp.now(std.testing.io, .awake).addDuration(.{ .clock = .awake, .raw = .fromSeconds(10) }), .route = .query, .principal_id = "owner", .can_write = true });
        if (call) |response| {
            const parsed = try result(response.body); defer parsed.deinit();
            try std.testing.expect(parsed.value.object.get("ok").?.bool);
            try std.testing.expectEqual(@as(usize, 1), app.inventories.?.roots.entries.items.len);
            reached_success = true;
        } else |err| {
            try std.testing.expectEqual(error.OutOfMemory, err);
            try std.testing.expectEqual(@as(usize, 0), app.inventories.?.roots.entries.items.len);
        }
        app.deinitLeases(); arena.deinit();
        try std.testing.expectEqual(failing.allocated_bytes, failing.freed_bytes);
        if (reached_success) break;
    }
    try std.testing.expect(reached_success);
}
