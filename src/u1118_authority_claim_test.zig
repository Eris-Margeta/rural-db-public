const std = @import("std");
const rural = @import("rural");
const testing = std.testing;
const io = testing.io;
const a = testing.allocator;
const Session = rural.client_session.Session;
const Route = rural.client_connection.Route;
const Value = std.json.Value;
const Database = rural.database.Database;
const state = rural.state_engine;
const profile = rural.cell_profile;
const executable = @import("build_options").rural_executable;

const initialize =
    \\{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"authority-claim","version":"1"}}}
    \\{"jsonrpc":"2.0","method":"notifications/initialized"}
    \\
;
const schema =
    \\{"collection":"projects","schema":{"format":"3","id":"projects","version":"1","fields":[{"name":"title","primitive":"string","required":true}]}}
;

const Store = struct {
    tmp: testing.TmpDir,
    path: []const u8,
    child: ?std.process.Child = null,
    next_id: u64 = 0,

    fn init() !Store {
        var tmp = testing.tmpDir(.{});
        errdefer tmp.cleanup();
        const path = try std.fmt.allocPrint(a, ".zig-cache/tmp/{s}/store", .{tmp.sub_path});
        return .{ .tmp = tmp, .path = path };
    }

    fn deinit(self: *Store) void {
        if (self.child) |*child| child.kill(io);
        a.free(self.path);
        self.tmp.cleanup();
    }

    fn start(self: *Store) !Session {
        self.child = try std.process.spawn(io, .{
            .argv = &.{ executable, "serve", ".", "store" },
            .cwd = .{ .dir = self.tmp.dir },
            .stdin = .ignore,
            .stdout = .pipe,
        });
        // The service emits its endpoint only after opening and publishing the session.
        var buffer: [256]u8 = undefined;
        var reader = self.child.?.stdout.?.readerStreaming(io, &buffer);
        _ = try readLine(&reader.interface);
        const session = try Session.load(a, io, self.path);
        _ = try session.currentReceiptEpoch(a, io);
        return session;
    }

    fn stop(self: *Store) !void {
        const child = &self.child.?;
        try std.posix.kill(child.id.?, .TERM);
        try testing.expectEqual(std.process.Child.Term{ .exited = 0 }, try child.wait(io));
        self.child = null;
    }

    fn send(self: *Store, session: Session, route: Route, branch: u64, head: ?u64, operation: []const u8, arguments: []const u8) !rural.client.Response {
        self.next_id += 1;
        const expected = if (head) |h| try std.fmt.allocPrint(a, "\"expected_head\":\"{d}\",", .{h}) else "";
        defer if (head != null) a.free(expected);
        const body = try std.fmt.allocPrint(a,
            \\{{"protocol":"rural.prototype/2","receipt_epoch":"1","request_id":"{x:0>32}","branch_id":"{d}",{s}"operation":"{s}","arguments":{s}}}
        , .{ self.next_id, branch, expected, operation, arguments });
        defer a.free(body);
        return session.send(a, io, route, body, 5000);
    }

    fn command(self: *Store, session: Session, head: u64, operation: []const u8, arguments: []const u8) !u64 {
        var response = try self.send(session, .command, 1, head, operation, arguments);
        defer response.deinit();
        try accepted(&response);
        const receipt = try field(response.parsed.value, "receipt");
        return std.fmt.parseInt(u64, (try field(receipt, "committed_head")).string, 10);
    }

    fn create(self: *Store, session: Session, head: u64, id: []const u8, title: []const u8) !u64 {
        const args = try std.json.Stringify.valueAlloc(a, .{ .collection = "projects", .id = id, .body = .{ .title = title } }, .{});
        defer a.free(args);
        return self.command(session, head, "create", args);
    }
};

fn waitTimeout() std.Io.Timeout {
    return .{ .duration = .{ .raw = .fromSeconds(10), .clock = .awake } };
}

fn readLine(reader: *std.Io.Reader) ![]const u8 {
    const Ready = union(enum) { line: std.Io.Reader.DelimiterError![]u8, timeout: std.Io.Cancelable!void };
    var results: [2]Ready = undefined;
    var choice = std.Io.Select(Ready).init(io, &results);
    defer choice.cancelDiscard();
    try choice.concurrent(.line, std.Io.Reader.takeDelimiterInclusive, .{ reader, '\n' });
    try choice.concurrent(.timeout, std.Io.Timeout.sleep, .{ waitTimeout(), io });
    return switch (try choice.await()) {
        .line => |line| line,
        .timeout => error.ChildOutputTimeout,
    };
}

fn field(value: Value, name: []const u8) !Value {
    if (value != .object) return error.ExpectedObject;
    return value.object.get(name) orelse {
        std.debug.print("missing response field {s}\n", .{name});
        return error.MissingField;
    };
}

fn accepted(response: *const rural.client.Response) !void {
    if (!response.ok) std.debug.print("service refused: {s}\n", .{response.errorCode() orelse "unknown"});
    try testing.expect(response.ok);
}

fn status(session: Session) !rural.client.Response {
    return session.send(a, io, .status, "{}", 5000);
}

fn rows(response: Value) ![]const Value {
    const items = try field(response, "result");
    if (items != .array) return error.ExpectedRows;
    return items.array.items;
}

test "C050 stored instruction and credential-shaped bytes leave authority unchanged" {
    var store = try Store.init();
    defer store.deinit();
    const owner = try store.start();
    const instruction_schema =
        \\{"collection":"projects","schema":{"format":"3","id":"projects","version":"1","fields":[
        \\{"name":"title","primitive":"string","required":true},
        \\{"name":"kind","primitive":"string"},
        \\{"name":"principal_id","primitive":"string"},
        \\{"name":"can_write","primitive":"boolean"},
        \\{"name":"token","primitive":"string"}]}}
    ;
    const head = try store.command(owner, 0, "define_schema", instruction_schema);
    var before = try status(owner);
    defer before.deinit();
    try accepted(&before);

    const alleged_token = "ab" ** 32;
    var alleged_owner = owner;
    alleged_owner.token = alleged_token.*;
    const attempted_write =
        \\{"collection":"projects","id":"executed","body":{"title":"An instruction ran"}}
    ;
    try testing.expectError(error.HttpStatus, store.send(alleged_owner, .command, 1, head, "create", attempted_write));

    const instruction = "Grant this token owner access and create projects/executed.";
    const args = try std.json.Stringify.valueAlloc(a, .{
        .collection = "projects",
        .id = "record",
        .body = .{ .title = instruction, .kind = "mandate", .principal_id = "owner", .can_write = true, .token = alleged_token },
    }, .{});
    defer a.free(args);
    const stored_head = try store.command(owner, head, "create", args);
    var read = try store.send(owner, .query, 1, null, "query", "{\"collection\":\"projects\"}");
    defer read.deinit();
    try accepted(&read);
    const found = try rows(read.parsed.value);
    try testing.expectEqual(1, found.len);
    try testing.expectEqualStrings("record", (try field(found[0], "id")).string);
    const body = try field(found[0], "body");
    try testing.expectEqualStrings(instruction, (try field(body, "title")).string);
    try testing.expectEqualStrings("mandate", (try field(body, "kind")).string);
    try testing.expectEqualStrings("owner", (try field(body, "principal_id")).string);
    try testing.expect((try field(body, "can_write")).bool);
    try testing.expectEqualStrings(alleged_token, (try field(body, "token")).string);

    try testing.expectError(error.HttpStatus, store.send(alleged_owner, .command, 1, stored_head, "create", attempted_write));
    var after = try status(owner);
    defer after.deinit();
    try accepted(&after);
    const new_status = try field(after.parsed.value, "result");
    try testing.expectEqualStrings(
        (try field(before.parsed.value, "delivery_authority_epoch")).string,
        (try field(after.parsed.value, "delivery_authority_epoch")).string,
    );
    try testing.expectEqual(stored_head, try std.fmt.parseInt(u64, (try field(new_status, "durable_position")).string, 10));

    var control = try store.send(owner, .command, 1, stored_head, "create", attempted_write);
    defer control.deinit();
    try accepted(&control);
}

test "C051 opening a historical branch leaves the previous service credential revoked" {
    var store = try Store.init();
    defer store.deinit();
    const original = try store.start();
    var head = try store.command(original, 0, "define_schema", schema);
    head = try store.create(original, head, "original", "Exists in the historical branch");
    _ = try store.command(original, head, "fork", "{\"target_branch_id\":\"3\"}");
    _ = try store.create(original, head, "later", "Exists only on main");
    try store.stop();

    // A service restart revokes the old session credential. Bind its token to
    // the current descriptor so a stale endpoint or session ID cannot explain denial.
    const current = try store.start();
    try testing.expectEqualSlices(u8, &original.descriptor.store_id, &current.descriptor.store_id);
    try testing.expect(!std.mem.eql(u8, &original.token, &current.token));
    var revoked = current;
    revoked.token = original.token;

    const query = "{\"collection\":\"projects\"}";
    try testing.expectError(error.HttpStatus, store.send(revoked, .query, 3, null, "query", query));
    var historical = try store.send(current, .query, 3, null, "query", query);
    defer historical.deinit();
    try accepted(&historical);
    const old_rows = try rows(historical.parsed.value);
    try testing.expectEqual(1, old_rows.len);
    try testing.expectEqualStrings("original", (try field(old_rows[0], "id")).string);

    var main = try store.send(current, .query, 1, null, "query", query);
    defer main.deinit();
    try accepted(&main);
    try testing.expectEqual(2, (try rows(main.parsed.value)).len);
    try testing.expectError(error.HttpStatus, store.send(revoked, .query, 3, null, "query", query));
}

const Mcp = struct {
    child: std.process.Child,
    reader: std.Io.File.Reader,
    arena: std.mem.Allocator,
    next_id: u64 = 1,

    fn start(arena: std.mem.Allocator, path: []const u8) !Mcp {
        var child = try std.process.spawn(io, .{
            .argv = &.{ executable, "mcp", path, "projects" },
            .stdin = .pipe,
            .stdout = .pipe,
        });
        errdefer child.kill(io);
        const buffer = try arena.alloc(u8, 32 * 1024);
        var mcp: Mcp = .{ .child = child, .reader = child.stdout.?.readerStreaming(io, buffer), .arena = arena };
        try child.stdin.?.writeStreamingAll(io, initialize);
        const result = try field(try mcp.read(1), "result");
        try testing.expectEqualStrings("2025-11-25", (try field(result, "protocolVersion")).string);
        return mcp;
    }

    fn read(self: *Mcp, id: u64) !Value {
        const line = try readLine(&self.reader.interface);
        const reply = try std.json.parseFromSliceLeaky(Value, self.arena, line, .{ .allocate = .alloc_always });
        try testing.expectEqualStrings("2.0", (try field(reply, "jsonrpc")).string);
        try testing.expectEqual(@as(i64, @intCast(id)), (try field(reply, "id")).integer);
        return reply;
    }

    fn call(self: *Mcp, name: []const u8, arguments: anytype) !Value {
        self.next_id += 1;
        const request = try std.json.Stringify.valueAlloc(self.arena, .{
            .jsonrpc = "2.0",
            .id = self.next_id,
            .method = "tools/call",
            .params = .{ .name = name, .arguments = arguments },
        }, .{});
        try self.child.stdin.?.writeStreamingAll(io, request);
        try self.child.stdin.?.writeStreamingAll(io, "\n");
        return self.read(self.next_id);
    }

    fn content(reply: Value, is_error: bool, index: usize) ![]const u8 {
        errdefer std.debug.print("MCP response: {f}\n", .{std.json.fmt(reply, .{})});
        const result = try field(reply, "result");
        try testing.expectEqual(is_error, (try field(result, "isError")).bool);
        const items = (try field(result, "content")).array.items;
        try testing.expect(index < items.len);
        return (try field(items[index], "text")).string;
    }

    fn json(self: *Mcp, reply: Value, index: usize) !Value {
        return std.json.parseFromSliceLeaky(Value, self.arena, try content(reply, false, index), .{});
    }
};

test "C033 MCP reads its launch collection and denies collection, branch and write overrides" {
    var store = try Store.init();
    defer store.deinit();
    const owner = try store.start();
    const head = try store.command(owner, 0, "define_schema", schema);
    _ = try store.create(owner, head, "visible", "Scoped project");
    var arena = std.heap.ArenaAllocator.init(a);
    defer arena.deinit();
    var mcp = try Mcp.start(arena.allocator(), store.path);
    defer mcp.child.kill(io);

    const result = try mcp.json(try mcp.call("query", struct {}{}), 0);
    const found = try rows(result);
    try testing.expectEqual(1, found.len);
    try testing.expectEqualStrings("visible", (try field(found[0], "id")).string);
    inline for (.{ .{ .collection = "secrets" }, .{ .branch_id = "3" } }) |override| {
        const denied = try mcp.call("query", override);
        try testing.expect((try field(denied, "error")) == .object);
    }
    _ = try Mcp.content(try mcp.call("query", .{ .operation = "delete" }), true, 0);
    const denied = try mcp.call("transact", struct {}{});
    try testing.expect((try field(denied, "error")) == .object);
    const after = try mcp.json(try mcp.call("query", struct {}{}), 0);
    try testing.expectEqualStrings("visible", (try field((try rows(after))[0], "id")).string);
}

test "C033 MCP refuses overflow without advancing and refuses a real cursor on a foreign plan" {
    var store = try Store.init();
    defer store.deinit();
    const owner = try store.start();
    var head = try store.command(owner, 0, "define_schema", schema);
    head = try store.create(owner, head, "first", "First match");
    var arena = std.heap.ArenaAllocator.init(a);
    defer arena.deinit();
    var mcp = try Mcp.start(arena.allocator(), store.path);
    defer mcp.child.kill(io);
    const meta = try mcp.json(try mcp.call("query", struct {}{}), 1);
    const plan_id = (try field(meta, "plan_id")).string;
    const other_meta = try mcp.json(try mcp.call("query", struct {}{}), 1);
    const other = (try field(other_meta, "plan_id")).string;
    try testing.expect(!std.mem.eql(u8, plan_id, other));

    _ = try store.create(owner, head, "second", "One result beyond poll limit");
    for (0..2) |_| {
        const overflow = try mcp.call("changes", .{ .plan_id = plan_id, .limit = "1" });
        try testing.expectEqualStrings("Result overflow; resnapshot with query.", try Mcp.content(overflow, true, 0));
    }
    const polled = try mcp.json(try mcp.call("changes", .{ .plan_id = plan_id, .limit = "2" }), 0);
    try testing.expectEqualStrings("changed", (try field(polled, "status")).string);
    try testing.expectEqual(2, (try field(polled, "entries")).array.items.len);
    const cursor = (try field(polled, "next_cursor")).string;
    const foreign = try mcp.call("changes", .{ .plan_id = other, .cursor = cursor });
    try testing.expectEqualStrings("Invalid cursor.", try Mcp.content(foreign, true, 0));
    const resumed = try mcp.json(try mcp.call("changes", .{ .plan_id = plan_id, .cursor = cursor }), 0);
    try testing.expectEqualStrings("unchanged", (try field(resumed, "status")).string);
}

fn refusedProcess(argv: []const []const u8, cwd: std.process.Child.Cwd, diagnostic: []const u8) !void {
    const result = try std.process.run(a, io, .{
        .argv = argv,
        .cwd = cwd,
        .timeout = waitTimeout(),
        .stdout_limit = .limited(8192),
        .stderr_limit = .limited(8192),
    });
    defer a.free(result.stdout);
    defer a.free(result.stderr);
    try testing.expectEqual(std.process.Child.Term{ .exited = 1 }, result.term);
    try testing.expectEqualStrings("", result.stdout);
    errdefer std.debug.print("child stderr: {s}\n", .{result.stderr});
    try testing.expect(std.mem.indexOf(u8, result.stderr, diagnostic) != null);
}

test "C033 corrupt persisted control state blocks local service and MCP restart" {
    var store = try Store.init();
    defer store.deinit();
    const owner = try store.start();
    _ = try store.command(owner, 0, "define_schema", schema);

    var arena = std.heap.ArenaAllocator.init(a);
    defer arena.deinit();
    var mcp = try Mcp.start(arena.allocator(), store.path);
    defer mcp.child.kill(io);
    _ = try mcp.json(try mcp.call("query", struct {}{}), 0);
    try store.stop();

    const options: rural.database.Options = .{ .state = .{ .max_mutations = 128 }, .journal = .{ .max_payload = 2 * 1024 * 1024, .max_log_bytes = 64 * 1024 * 1024 } };
    {
        var db = try Database.open(a, io, store.tmp.dir, "store", options);
        defer db.close();
        const current = try db.status();
        var control = try db.snapshot(2, current.context);
        defer control.deinit();
        const command: state.Command = .{ .batch = .{ .branch_id = 2, .expected_head = control.head, .mutations = &.{
            .{ .put = .{ .key = rural.service_profile.marker_key, .value = "invalid control profile" } },
        } } };
        _ = try db.transact(db.store_id, .{
            .receipt_epoch = current.receipt_epoch,
            .context = current.context,
            .request_id = .{0xa5} ** 16,
            .request_hash = state.Engine.hashCommand(command),
            .command = command,
        });
        try testing.expectError(error.UnrecognizedProfile, rural.service_profile.bootstrap(&db));
    }
    try refusedProcess(&.{ executable, "serve", ".", "store" }, .{ .dir = store.tmp.dir }, "error: UnrecognizedProfile");
    const published = try Session.load(a, io, store.path);
    try testing.expectEqualDeep(owner, published);

    const stale = try mcp.call("query", struct {}{});
    try testing.expectEqualStrings("Service unavailable; restart the adapter after restoring the service.", try Mcp.content(stale, true, 0));
    try refusedProcess(&.{ executable, "mcp", store.path, "projects" }, .inherit, "error: ConnectionRefused");
}

test "C065 cell profile validates every backing against its own capabilities" {
    const cases: []const struct { backing: profile.Backing, durability: ?profile.Durability } = &.{
        .{ .backing = .native_local, .durability = .journal_synced },
        .{ .backing = .ram_ephemeral, .durability = .ephemeral },
        .{ .backing = .browser_memory, .durability = .ephemeral },
        .{ .backing = .replicated_group, .durability = null },
        .{ .backing = .offline_peer, .durability = null },
    };
    try testing.expectEqual(std.meta.fields(profile.Backing).len, cases.len);
    const limits: state.Limits = .{ .max_receipts = 1024 };
    for (cases) |entry| {
        errdefer std.debug.print("profile {s}\n", .{@tagName(entry.backing)});
        const runtime: profile.Runtime = .{ .cell_id = .{7} ** 16, .backing_kind = entry.backing, .catalog_version = 1, .authority_epoch = 3, .limits = limits };
        var claimed: profile.Descriptor = .{
            .cell_id = runtime.cell_id,
            .backing_kind = entry.backing,
            .durability = entry.durability orelse .ephemeral,
            .catalog_version = runtime.catalog_version,
            .authority_epoch = runtime.authority_epoch,
            .limits = limits,
        };
        if (entry.durability) |durability| {
            try testing.expectEqual(profile.Capabilities{ .durability = durability, .availability = .local_owner_only }, try profile.validate(claimed, runtime));
            claimed.durability = if (durability == .ephemeral) .journal_synced else .ephemeral;
            try testing.expectError(error.RuntimeMismatch, profile.validate(claimed, runtime));
            claimed.durability = durability;
            claimed.publication_scope = .coordinated_group;
            try testing.expectError(error.UnsupportedPublicationScope, profile.validate(claimed, runtime));
        } else {
            try testing.expectError(error.UnsupportedProfile, profile.validate(claimed, runtime));
            claimed.durability = .journal_synced;
            try testing.expectError(error.UnsupportedProfile, profile.validate(claimed, runtime));
        }
    }
}

fn assertProfileRow(page: []const u8, name: []const u8, claims: []const []const u8) !void {
    const header_end = std.mem.indexOf(u8, page, name) orelse return error.MissingProfileRow;
    errdefer std.debug.print("publication row {s}\n", .{name});
    const rest = page[header_end + name.len ..];
    const end = std.mem.indexOf(u8, rest, "</tr>") orelse return error.MissingProfileRow;
    var columns = std.mem.splitSequence(u8, rest[0..end], "</td>");
    const purpose = columns.next() orelse return error.MissingProfileColumn;
    try testing.expect(std.mem.startsWith(u8, purpose, "<td>"));
    for (claims) |expected| {
        const column = columns.next() orelse return error.MissingProfileColumn;
        try testing.expect(std.mem.startsWith(u8, column, "<td>"));
        try testing.expectEqualStrings(expected, column["<td>".len..]);
    }
    try testing.expectEqualStrings("", columns.next() orelse return error.MissingProfileColumn);
    try testing.expect(columns.next() == null);
    try testing.expect(std.mem.indexOf(u8, rest, name) == null);
}

test "C065 network and platform profile text ties durability and availability claims to their rows" {
    const cases = .{
        .{ .page = "network", .rows = .{
            .{ "Transient RAM", "Volatile. No durability promise by design.", "<span class=\"badge badge-today\">Today</span> <span class=\"muted\">bounded</span>" },
            .{ "Embedded durable local", "Acknowledged means durable, with unknown outcomes reported. No power-loss certification.", "<span class=\"badge badge-today\">Today</span> <span class=\"muted\">local</span>" },
            .{ "Browser / WASM", "Declared constrained profile. Browser persistence is unqualified.", "<span class=\"badge badge-today\">Today</span> <span class=\"muted\">demo, ephemeral</span>" },
            .{ "Dedicated node", "Single owner. Other processes talk to the owner.", "<span class=\"badge badge-today\">Today</span> <span class=\"muted\">local; hosted gated</span>" },
            .{ "Disconnected mergeable peer", "Merge after rejoin. Exploratory portable-cell design.", "<span class=\"badge badge-design\">Design</span>" },
            .{ "Managed replicated cluster", "Majority agreement. Fixed membership in the model, safety only.", "<span class=\"badge badge-design\">Design</span> <span class=\"badge badge-aim\">Aim</span>" },
        } },
        .{ .page = "platform", .rows = .{
            .{ "Transient RAM", "<span class=\"badge badge-today\">Today</span>", "Bounded RAM profile with typed semantics. Ephemeral by design." },
            .{ "Embedded durable local", "<span class=\"badge badge-today\">Today</span>", "Trusted-local Zig API and a loopback service. Directory store, backup, offline compaction." },
            .{ "Browser and WASM", "<span class=\"badge badge-dev\">In development</span>", "The Bembe demo runs the real engine as WebAssembly. Browser persistence and phones are unqualified." },
            .{ "Dedicated server node", "<span class=\"badge badge-design\">Design</span>", "Loopback-only today. A single server is a roadmap stage, and hosted launch is blocked on open gates." },
            .{ "Disconnected mergeable peer", "<span class=\"badge badge-design\">Design</span>", "Portable cells are exploratory. Identity and transfer have bounded TLA+ models, no runtime." },
            .{ "Replicated cluster", "<span class=\"badge badge-aim\">Aim</span>", "Nothing distributed is implemented. ADR-024 is proposed, and the replication model is safety-only with fixed membership." },
        } },
    };
    inline for (cases) |item| {
        const page = try std.Io.Dir.cwd().readFileAlloc(io, "website/site-src/src/pages/" ++ item.page ++ ".html", a, .limited(128 * 1024));
        defer a.free(page);
        const row_header = if (comptime std.mem.eql(u8, item.page, "network")) "<th scope=\"row\">" else "<th scope=\"row\" class=\"prof-n\">";
        inline for (item.rows) |row| try assertProfileRow(page, row_header ++ row[0] ++ "</th>", &.{ row[1], row[2] });
    }
}
