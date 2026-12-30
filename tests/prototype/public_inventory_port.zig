const std = @import("std");
const assertions = @import("port_assertions.zig");
const rural = @import("rural");
const a = std.testing.allocator;
const C = rural.product_contracts;
const App = rural.service_application.Application;
const Adapter = rural.service_application_port.Adapter;
const Database = rural.database.Database;
fn owner() C.CredentialScope { return .{ .principal = .{ .id = "owner", .capability_epoch = 1, .can_write = true } }; }
fn request(id: u8, operation: C.InventoryOperation) C.InventoryRequest { return .{ .request_id = .{id} ** 16, .branch_id = 1, .operation = operation }; }
fn buffer(outcome: C.InventoryOutcome) !C.InventoryBuffer { try std.testing.expect(outcome == .buffer); return outcome.buffer; }
fn parsed(bytes: []const u8) !std.json.Parsed(std.json.Value) { return std.json.parseFromSlice(std.json.Value, a, bytes, .{ .allocate = .alloc_always, .parse_numbers = false }); }
fn token(bytes: []const u8) !u64 { const value = try parsed(bytes); defer value.deinit(); return std.fmt.parseInt(u64, value.value.object.get("result").?.object.get("handle").?.string, 10); }
const CommandAdmission = struct { head: u64, receipt_epoch: u64 };
fn envelope(app: *App, id: u8, operation: []const u8, args: []const u8, admission: ?CommandAdmission) ![]u8 {
    const expected = if (admission) |command_fields|
        try std.fmt.allocPrint(a, ",\"expected_head\":\"{d}\",\"receipt_epoch\":\"{d}\"", .{ command_fields.head, command_fields.receipt_epoch })
    else "";
    defer if (admission != null) a.free(expected);
    return std.fmt.allocPrint(a, "{{\"protocol\":\"{s}\",\"store_id\":\"{s}\",\"session_id\":\"{s}\",\"request_id\":\"{s}\",\"branch_id\":\"1\"{s},\"operation\":\"{s}\",\"arguments\":{s}}}", .{
        C.protocol, std.fmt.bytesToHex(app.database.store_id, .lower), std.fmt.bytesToHex(app.session_id, .lower),
        std.fmt.bytesToHex([_]u8{id} ** 16, .lower), expected, operation, args,
    });
}
fn command(app: *App, id: u8, operation: []const u8, args: []const u8) !void {
    const status = try app.database.status();
    const head = (try app.database.branchInfo(1, status.context)).head;
    const bytes = try envelope(app, id, operation, args, .{ .head = head, .receipt_epoch = status.receipt_epoch }); defer a.free(bytes);
    var arena = std.heap.ArenaAllocator.init(a); defer arena.deinit();
    const reply = try App.dispatch(app, .{ .allocator = arena.allocator(), .io = app.database.io, .body = bytes, .deadline = std.Io.Clock.Timestamp.now(app.database.io, .awake).addDuration(.{ .clock = .awake, .raw = .fromSeconds(10) }), .route = .command, .principal_id = "owner", .can_write = true });
    const decoded = try parsed(reply.body); defer decoded.deinit(); try std.testing.expect(decoded.value.object.get("ok").?.bool);
}
const Fixture = struct {
    tmp: std.testing.TmpDir, db: Database, app: App, adapter: Adapter,
    fn init(self: *Fixture, io: std.Io, count: usize) !void {
        self.tmp = std.testing.tmpDir(.{}); errdefer self.tmp.cleanup();
        self.db = try Database.open(a, io, self.tmp.dir, "port", .{ .journal = .{ .max_payload = 256 * 1024, .max_log_bytes = 8 * 1024 * 1024 } }); errdefer self.db.close();
        try rural.service_profile.bootstrap(&self.db);
        var session_id: [16]u8 = undefined;
        io.random(&session_id);
        self.app = .{ .database = &self.db, .session_id = session_id }; errdefer self.app.deinitLeases();
        self.adapter = Adapter.init(&self.app); errdefer self.adapter.deinit();
        try command(&self.app, 1, "define_schema", "{\"collection\":\"notes\",\"schema\":{\"format\":\"3\",\"id\":\"note\",\"version\":\"1\",\"fields\":[{\"name\":\"title\",\"primitive\":\"string\"}]}}");
        for (0..((count + 127) / 128)) |wave| {
            var rows: std.array_list.Managed([]u8) = .init(a); defer { for (rows.items) |row| a.free(row); rows.deinit(); }
            for (wave * 128..@min(wave * 128 + 128, count)) |i| try rows.append(try std.fmt.allocPrint(a, "{{\"operation\":\"create\",\"arguments\":{{\"collection\":\"notes\",\"id\":\"n{d:0>3}\",\"body\":{{\"title\":\"literal-{d}\"}}}}}}", .{ i, i }));
            const joined = try std.mem.join(a, ",", rows.items); defer a.free(joined);
            const args = try std.fmt.allocPrint(a, "{{\"items\":[{s}]}}", .{joined}); defer a.free(args);
            try command(&self.app, @intCast(wave + 2), "batch", args);
        }
    }
    fn deinit(self: *Fixture) void { self.adapter.deinit(); self.app.deinitLeases(); self.db.close(); self.tmp.cleanup(); }
};
fn normalized(value: std.json.Value) ![]u8 {
    const encoded = try std.json.Stringify.valueAlloc(a, value, .{}); defer a.free(encoded);
    const owned = try parsed(encoded); defer owned.deinit();
    var clone = owned.value;
    _ = clone.object.swapRemove("request_id");
    if (clone.object.getPtr("result")) |result| if (result.* == .object) try result.object.put(a, "handle", .{ .string = "transport-handle" });
    return std.json.Stringify.valueAlloc(a, clone, .{});
}

test "additive inventory capability real HTTP parity complete205 and stable same-page retry" {
    var runtime: std.Io.Threaded = .init(a, .{ .concurrent_limit = .limited(16) }); defer runtime.deinit();
    const io = runtime.io();
    var fixture: Fixture = undefined; try fixture.init(io, 205); defer fixture.deinit();
    fixture.app.clock_fn = fixedInventoryClock;
    const port = fixture.adapter.inventoryPort();
    try std.testing.expectEqual(@as(u32, 1), port.interface_version);
    try std.testing.expectEqualStrings("rural-inventory-port-v1", port.interface_marker);
    const opened = try buffer(port.execute(port.context, owner(), request(10, .{ .open = {} }))); defer port.releaseBuffer(port.context, opened);
    const local_handle = try token(opened.bytes);
    var owner_token = [_]u8{'a'} ** 64;
    var server = try rural.service_loopback.Server.start(a, io, .{ .token = &owner_token, .max_connections = 2, .max_requests_per_connection = 32 }); defer server.close();
    var serving = try io.concurrent(rural.service_loopback.Server.run, .{ &server, rural.service_loopback.Handler{ .context = &fixture.app, .function = App.dispatch } }); defer serving.cancel(io) catch {};
    var session: rural.client_session.Session = .{ .descriptor = .{ .endpoint_port = server.port(), .store_id = fixture.db.store_id, .session_id = fixture.app.session_id, .owner_token_file = "in-process" }, .token = owner_token };
    var remote = try session.connect(a, io, 2000); defer remote.close();
    const open_body = try envelope(&fixture.app, 10, "inventory_open", "{}", null); defer a.free(open_body);
    var http_open = try remote.send(a, .query, open_body, 2000); defer http_open.deinit(); try std.testing.expect(http_open.ok);
    const remote_handle = try std.fmt.parseInt(u64, http_open.parsed.value.object.get("result").?.object.get("handle").?.string, 10);
    const local_open = try parsed(opened.bytes); defer local_open.deinit();
    const x = try normalized(local_open.value); defer a.free(x);
    const y = try normalized(http_open.parsed.value); defer a.free(y);
    try std.testing.expectEqualStrings(x, y);
    var continuation: ?u64 = null;
    var seen: usize = 0;
    var first = true;
    while (true) {
        const local = try buffer(port.execute(port.context, owner(), request(11, .{ .page = .{ .handle = local_handle, .kind = .documents, .collection = "notes", .continuation = continuation } }))); defer port.releaseBuffer(port.context, local);
        const cursor = if (continuation) |c| try std.fmt.allocPrint(a, "\"{d}\"", .{c}) else try a.dupe(u8, "null"); defer a.free(cursor);
        const args = try std.fmt.allocPrint(a, "{{\"handle\":\"{d}\",\"kind\":\"documents\",\"collection\":\"notes\",\"continuation\":{s}}}", .{ remote_handle, cursor }); defer a.free(args);
        const body = try envelope(&fixture.app, 11, "inventory_page", args, null); defer a.free(body);
        var http = try remote.send(a, .query, body, 2000); defer http.deinit(); try std.testing.expect(http.ok);
        const decoded = try parsed(local.bytes); defer decoded.deinit();
        const left = try normalized(decoded.value); defer a.free(left);
        const right = try normalized(http.parsed.value); defer a.free(right);
        try std.testing.expectEqualStrings(left, right);
        const logical = decoded.value.object.get("result").?.object;
        const rows = logical.get("rows").?.array.items;
        for (rows) |row| {
            const encoded_key = row.object.get("key_hex").?.string;
            const key = try a.alloc(u8, encoded_key.len / 2); defer a.free(key); _ = try std.fmt.hexToBytes(key, encoded_key);
            const expected = try std.fmt.allocPrint(a, "document/notes/n{d:0>3}", .{seen}); defer a.free(expected);
            try std.testing.expectEqualStrings(expected, key); seen += 1;
        }
        if (first) {
            const retry = try buffer(port.execute(port.context, owner(), request(11, .{ .page = .{ .handle = local_handle, .kind = .documents, .collection = "notes" } }))); defer port.releaseBuffer(port.context, retry);
            try std.testing.expectEqualStrings(local.bytes, retry.bytes);
            var http_retry = try remote.send(a, .query, body, 2000); defer http_retry.deinit();
            const retry_right = try normalized(http_retry.parsed.value); defer a.free(retry_right);
            try std.testing.expectEqualStrings(left, retry_right); first = false;
        }
        if (logical.get("complete").?.bool) { try std.testing.expect(logical.get("continuation").? == .null); break; }
        continuation = try std.fmt.parseInt(u64, logical.get("continuation").?.string, 10);
    }
    try std.testing.expectEqual(@as(usize, 205), seen);
    const release = try buffer(port.execute(port.context, owner(), request(12, .{ .release = local_handle }))); defer port.releaseBuffer(port.context, release);
    const stale = port.execute(port.context, owner(), request(13, .{ .release = local_handle }));
    try std.testing.expect(stale == .refusal);
    try std.testing.expectEqual(C.RefusalCode.stale_cursor, stale.refusal.base.code);
    try std.testing.expectEqual(C.InventoryDetailCode.stale_inventory, stale.refusal.detail.?);
    const args = try std.fmt.allocPrint(a, "{{\"handle\":\"{d}\"}}", .{remote_handle}); defer a.free(args);
    const body = try envelope(&fixture.app, 12, "inventory_release", args, null); defer a.free(body);
    var http_release = try remote.send(a, .query, body, 2000); defer http_release.deinit(); try std.testing.expect(http_release.ok);
    try std.testing.expectEqual(@as(usize, 0), fixture.app.inventories.?.roots.entries.items.len);
}

test "inventory close reclaims only own session and preserves buffers across mixed release callbacks" {
    var fixture: Fixture = undefined; try fixture.init(std.testing.io, 1); defer fixture.deinit();
    fixture.app.clock_fn = fixedInventoryClock;
    const port = fixture.adapter.inventoryPort();
    const opened = try buffer(port.execute(port.context, owner(), request(20, .{ .open = {} }))); defer port.releaseBuffer(port.context, opened);
    const saved = try a.dupe(u8, opened.bytes); defer a.free(saved);
    const old = assertions.adapter(&fixture.adapter);
    const held = try old.query(old.context, owner(), .{ .branch_id = 1, .collection = "notes", .predicates = &.{}, .limit = 1 }); defer old.release(old.context, held);
    // Same actual ownership address/generation: wrong capability still refuses.
    const node = fixture.adapter.packets.?;
    port.releaseBuffer(port.context, .{ .bytes = held.records[0], .generation = held.generation });
    try std.testing.expectEqual(@as(usize, 2), fixture.adapter.retained_packets);
    const inventory_node = node.next.?;
    old.release(old.context, .{ .stamp = held.stamp, .generation = opened.generation, .selected_id = null, .records = inventory_node.records, .diagnostics = &.{} });
    try std.testing.expectEqual(@as(usize, 2), fixture.adapter.retained_packets);
    // Both adapters share the owner and connection quota but own distinct captures.
    var peer = Adapter.init(&fixture.app); defer peer.deinit();
    const peer_port = peer.inventoryPort();
    const peer_open = try buffer(peer_port.execute(peer_port.context, owner(), request(21, .{ .open = {} })));
    defer peer_port.releaseBuffer(peer_port.context, peer_open);
    const peer_handle = try token(peer_open.bytes);
    try std.testing.expect(peer_handle != try token(opened.bytes));
    try std.testing.expectEqual(@as(usize, 2), fixture.app.inventories.?.roots.entries.items.len);
    fixture.adapter.close();
    try std.testing.expectEqual(@as(usize, 1), fixture.app.inventories.?.roots.entries.items.len);
    try std.testing.expectEqualStrings(saved, opened.bytes);
    try std.testing.expectError(error.ResultsOutstanding, fixture.adapter.tryDeinit());
    port.releaseBuffer(port.context, .{ .bytes = opened.bytes, .generation = opened.generation + 1 });
    port.releaseBuffer(port.context, .{ .bytes = opened.bytes[0 .. opened.bytes.len - 1], .generation = opened.generation });
    try std.testing.expectEqual(@as(usize, 2), fixture.adapter.retained_packets);
    old.release(old.context, held);
    port.releaseBuffer(port.context, opened);
    port.releaseBuffer(port.context, opened);
    try fixture.adapter.tryDeinit();
    const denied = port.execute(port.context, owner(), request(22, .{ .open = {} }));
    try std.testing.expect(denied == .refusal); try std.testing.expectEqual(C.RefusalCode.port_closed, denied.refusal.base.code);
    const page = try buffer(peer_port.execute(peer_port.context, owner(), request(23, .{ .page = .{
        .handle = peer_handle, .kind = .documents, .collection = "notes",
    } })));
    defer peer_port.releaseBuffer(peer_port.context, page);
    const decoded = try parsed(page.bytes); defer decoded.deinit();
    const result = decoded.value.object.get("result").?.object;
    try std.testing.expect(result.get("complete").?.bool);
    const rows = result.get("rows").?.array.items;
    try std.testing.expectEqual(@as(usize, 1), rows.len);
    const expected_key = std.fmt.bytesToHex("document/notes/n000".*, .lower);
    try std.testing.expect(std.mem.eql(u8, &expected_key, rows[0].object.get("key_hex").?.string));

    // Exercise the same handle through in-process Application dispatch.
    var arena = std.heap.ArenaAllocator.init(a); defer arena.deinit();
    const args = try std.fmt.allocPrint(a, "{{\"handle\":\"{d}\"}}", .{peer_handle}); defer a.free(args);
    const direct_release = try envelope(&fixture.app, 24, "inventory_release", args, null); defer a.free(direct_release);
    const reply = try App.dispatch(&fixture.app, .{ .allocator = arena.allocator(), .io = std.testing.io, .body = direct_release, .deadline = std.Io.Clock.Timestamp.now(std.testing.io, .awake).addDuration(.{ .clock = .awake, .raw = .fromSeconds(10) }), .route = .query, .principal_id = "owner", .can_write = true });
    const released = try parsed(reply.body); defer released.deinit();
    try std.testing.expect(released.value.object.get("ok").?.bool);
    try std.testing.expect(released.value.object.get("result").?.object.get("released").?.bool);
    try std.testing.expectEqual(@as(usize, 0), fixture.app.inventories.?.roots.entries.items.len);
}

test "inventory typed scope and buffer cap refuse without retained opening" {
    var fixture: Fixture = undefined; try fixture.init(std.testing.io, 1); defer fixture.deinit();
    const port = fixture.adapter.inventoryPort();
    var scopes = [_]C.CredentialScope{ owner(), owner(), owner(), owner(), owner() };
    scopes[0].principal.id = "reader";
    scopes[1].principal.can_write = false;
    scopes[2].branch_id = 2;
    scopes[3].collection = "notes";
    scopes[4].expires_at_unix_ms = 0;
    for (scopes, 0..) |scope, index| {
        const refused = port.execute(port.context, scope, request(@intCast(30 + index), .{ .open = {} }));
        try std.testing.expect(refused == .refusal);
        try std.testing.expectEqual(if (index == 4) C.RefusalCode.credential_expired else C.RefusalCode.forbidden, refused.refusal.base.code);
        try std.testing.expectEqual(C.DispatchPhase.before_dispatch, refused.refusal.base.phase);
        try std.testing.expectEqual(@as(usize, 0), fixture.adapter.retained_packets);
    }
    fixture.adapter.result_limits.max_projection_bytes = 1;
    const limited = port.execute(port.context, owner(), request(35, .{ .open = {} }));
    try std.testing.expect(limited == .refusal);
    try std.testing.expectEqual(C.RefusalCode.limit_exceeded, limited.refusal.base.code);
    try std.testing.expectEqual(@as(usize, 0), fixture.app.inventories.?.roots.entries.items.len);
    try std.testing.expectEqual(@as(usize, 0), fixture.adapter.retained_packets);
    try std.testing.expectEqual(@as(usize, 0), fixture.adapter.owned_record_bytes);
    for (fixture.adapter.inventory_handles) |slot| try std.testing.expect(slot == null);
}

test "inventory typed open bounded allocation sweep rolls back buffer reservation and root custody" {
    var fixture: Fixture = undefined; try fixture.init(std.testing.io, 1); defer fixture.deinit();
    const before = try fixture.db.status();
    var success = false;
    for (0..64) |site| {
        var failing = std.testing.FailingAllocator.init(a, .{ .fail_index = site });
        var adapter = Adapter.init(&fixture.app);
        adapter.allocator = failing.allocator();
        const port = adapter.inventoryPort();
        const outcome = port.execute(port.context, owner(), request(40, .{ .open = {} }));
        switch (outcome) {
            .buffer => |held| { port.releaseBuffer(port.context, held); success = true; },
            .refusal => |refused| {
                try std.testing.expectEqual(C.RefusalCode.out_of_memory, refused.base.code);
                if (fixture.app.inventories) |*store| try std.testing.expectEqual(@as(usize, 0), store.roots.entries.items.len);
                for (adapter.inventory_handles) |slot| try std.testing.expect(slot == null);
            },
        }
        try std.testing.expectEqual(@as(usize, 0), adapter.retained_packets);
        try std.testing.expectEqual(@as(usize, 0), adapter.owned_record_bytes);
        adapter.deinit();
        if (fixture.app.inventories) |*store| try std.testing.expectEqual(@as(usize, 0), store.roots.entries.items.len);
        try std.testing.expectEqual(failing.allocated_bytes, failing.freed_bytes);
        const after = try fixture.db.status();
        try std.testing.expectEqual(before.sequence, after.sequence);
        try std.testing.expectEqual(before.receipts, after.receipts);
        if (success) break;
    }
    try std.testing.expect(success);
}

var typed_delivery_clock_calls: usize = 0;
fn typedDeliveryClock(_: std.Io) !u64 {
    typed_delivery_clock_calls += 1;
    return if (typed_delivery_clock_calls <= 2) 100 else 30_101;
}
test "inventory typed delivery revalidates expiry after owned buffer allocation" {
    var fixture: Fixture = undefined; try fixture.init(std.testing.io, 1); defer fixture.deinit();
    typed_delivery_clock_calls = 0;
    fixture.app.clock_fn = typedDeliveryClock;
    const port = fixture.adapter.inventoryPort();
    const refused = port.execute(port.context, owner(), request(50, .{ .open = {} }));
    try std.testing.expect(refused == .refusal);
    try std.testing.expectEqual(C.RefusalCode.stale_cursor, refused.refusal.base.code);
    try std.testing.expectEqual(C.InventoryDetailCode.stale_inventory, refused.refusal.detail.?);
    try std.testing.expectEqual(@as(usize, 0), fixture.app.inventories.?.roots.entries.items.len);
    try std.testing.expectEqual(@as(usize, 0), fixture.adapter.retained_packets);
    try std.testing.expectEqual(@as(usize, 0), fixture.adapter.owned_record_bytes);
    for (fixture.adapter.inventory_handles) |slot| try std.testing.expect(slot == null);
}

var inventory_reclamation_now: u64 = 100;
fn inventoryReclamationClock(_: std.Io) !u64 { return inventory_reclamation_now; }
test "inventory typed expiry reclaims custody metadata beyond all eight slots without close" {
    var fixture: Fixture = undefined; try fixture.init(std.testing.io, 1); defer fixture.deinit();
    inventory_reclamation_now = 100;
    fixture.app.clock_fn = inventoryReclamationClock;
    const port = fixture.adapter.inventoryPort();
    var prior: ?u64 = null;
    for (0..10) |cycle| {
        const opened = try buffer(port.execute(port.context, owner(), request(@intCast(60 + cycle), .{ .open = {} })));
        const current = try token(opened.bytes);
        port.releaseBuffer(port.context, opened);
        if (prior) |stale| {
            try std.testing.expect(current != stale);
            const denied = port.execute(port.context, owner(), request(80, .{ .page = .{ .handle = stale, .kind = .collections } }));
            try std.testing.expect(denied == .refusal);
            try std.testing.expectEqual(C.InventoryDetailCode.stale_inventory, denied.refusal.detail.?);
        }
        try std.testing.expectEqual(@as(usize, 1), fixture.app.inventories.?.roots.entries.items.len);
        prior = current;
        inventory_reclamation_now += 30_001;
    }
    const live = try buffer(port.execute(port.context, owner(), request(81, .{ .open = {} })));
    const live_handle = try token(live.bytes);
    port.releaseBuffer(port.context, live);
    const page = try buffer(port.execute(port.context, owner(), request(82, .{ .page = .{ .handle = live_handle, .kind = .collections } })));
    port.releaseBuffer(port.context, page);
    fixture.adapter.close();
    try std.testing.expectEqual(@as(usize, 0), fixture.app.inventories.?.roots.entries.items.len);
}

fn fixedInventoryClock(_: std.Io) !u64 { return 100; }
test "canonical wired inventory owner drains captures and preserves held bytes until release" {
    var fixture: Fixture = undefined; try fixture.init(std.testing.io, 1); defer fixture.deinit();
    var wired = rural.service_wiring.ApplicationServicePort.init(&fixture.app);
    defer wired.deinit();
    const port = try rural.service_wiring.inventoryApplicationServicePort(&wired);
    const held = try buffer(port.execute(port.context, owner(), request(90, .{ .open = {} })));
    defer port.releaseBuffer(port.context, held);
    const saved = try a.dupe(u8, held.bytes); defer a.free(saved);
    wired.close();
    try std.testing.expectEqual(@as(usize, 0), fixture.app.inventories.?.roots.entries.items.len);
    try std.testing.expectEqualStrings(saved, held.bytes);
    try std.testing.expectError(error.ResultsOutstanding, wired.tryDeinit());
    try std.testing.expectError(error.PortClosed, wired.inventoryPort());
    try std.testing.expectError(error.PortClosed, rural.service_wiring.inventoryApplicationServicePort(&wired));
    const denied = port.execute(port.context, owner(), request(91, .{ .open = {} }));
    try std.testing.expect(denied == .refusal);
    try std.testing.expectEqual(C.RefusalCode.port_closed, denied.refusal.base.code);
    port.releaseBuffer(port.context, held);
    try wired.tryDeinit();
}

test "inventory custody sweep preserves valid capture on another branch" {
    var fixture: Fixture = undefined; try fixture.init(std.testing.io, 1); defer fixture.deinit();
    fixture.app.clock_fn = fixedInventoryClock;
    try command(&fixture.app, 92, "fork", "{\"target_branch_id\":\"3\"}");
    const port = fixture.adapter.inventoryPort();
    var other = request(93, .{ .open = {} }); other.branch_id = 3;
    const opened = try buffer(port.execute(port.context, owner(), other)); defer port.releaseBuffer(port.context, opened);
    const other_handle = try token(opened.bytes);
    const main = try buffer(port.execute(port.context, owner(), request(94, .{ .open = {} }))); defer port.releaseBuffer(port.context, main);
    var tracked = false;
    for (fixture.adapter.inventory_handles) |entry| if (entry) |value| if (value.handle == other_handle and value.branch == 3) { tracked = true; };
    try std.testing.expect(tracked);
    other.operation = .{ .page = .{ .handle = other_handle, .kind = .collections } };
    const page = try buffer(port.execute(port.context, owner(), other)); defer port.releaseBuffer(port.context, page);
    try std.testing.expectEqual(@as(usize, 2), fixture.app.inventories.?.roots.entries.items.len);
}
