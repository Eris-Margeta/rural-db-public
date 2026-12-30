const std = @import("std");
const rural = @import("rural");
const authority = rural.service_authority;
const runtime = rural.service_runtime;

test "P07 authority and runtime descriptor contracts" {
    var gate = try authority.Authority.init(.{ .token = "owner", .principal_id = "owner", .capability = .{ .can_write = true, .epoch = 1 } });
    try gate.issueReadOnly(.{ .token = "reader", .principal_id = "oracle", .capability = .{ .can_write = false, .epoch = 1 } });
    try std.testing.expect(!(gate.resolve("reader", 0).?).capability.can_write);
    const descriptor: runtime.Descriptor = .{ .endpoint_port = 8080, .store_id = .{1} ** 16, .session_id = .{2} ** 16, .owner_token_file = "owner.token" };
    try descriptor.validateFor(.{1} ** 16, .{2} ** 16);
}

const Service = rural.service_wiring.LocalDocumentService;
const documents = rural.documents;

fn serviceNamespace(db: *rural.database.Database) !documents.Namespace {
    const status = try db.status();
    return .{ .incarnation = status.store_id, .receipt_epoch = status.receipt_epoch };
}

fn serviceWrite(id: u8, head: u64, revision: ?u64, body: []const u8) documents.Write {
    return .{ .request_id = .{id} ** 16, .logical_request_hash = .{id} ** 32, .branch_id = 1, .expected_head = head, .expected_revision = revision, .collection = "notes", .id = "shared", .schema = .{ .id = "note", .version = 1, .fields = &.{.{ .name = "title", .primitive = .string, .required = true }} }, .owner_id = "owner", .scope_id = "local", .body_json = body };
}

const ConcurrentCreate = struct {
    service: *Service,
    namespace: documents.Namespace,
    start: *std.Io.Event,
    result: ?documents.Result = null,
    failure: ?anyerror = null,
    fn run(self: *ConcurrentCreate) void {
        self.start.waitUncancelable(std.testing.io);
        self.result = self.service.create(self.namespace, serviceWrite(1, 0, null, "{\"title\":\"old\"}")) catch |err| {
            self.failure = err;
            return;
        };
    }
};

test "shared service serializes concurrent logical retries and releases failed admission" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var db = try rural.database.Database.open(std.testing.allocator, std.testing.io, tmp.dir, "db", .{ .journal = .{ .max_payload = 1024 * 1024, .max_log_bytes = 4 * 1024 * 1024 } });
    defer db.close();
    var service = Service.init(std.testing.allocator, &db);
    const namespace = try serviceNamespace(&db);
    var start: std.Io.Event = .unset;
    var first: ConcurrentCreate = .{ .service = &service, .namespace = namespace, .start = &start };
    var second: ConcurrentCreate = .{ .service = &service, .namespace = namespace, .start = &start };
    const a = try std.Thread.spawn(.{}, ConcurrentCreate.run, .{&first});
    // Ensure the first thread can always leave its wait if the second spawn fails.
    const b = std.Thread.spawn(.{}, ConcurrentCreate.run, .{&second}) catch |err| {
        start.set(std.testing.io);
        a.join();
        return err;
    };
    start.set(std.testing.io);
    b.join();
    a.join();
    if (first.failure) |err| return err;
    if (second.failure) |err| return err;
    try std.testing.expectEqualDeep(first.result.?.receipt, second.result.?.receipt);
    try std.testing.expect(first.result.?.replayed != second.result.?.replayed);
    try std.testing.expectEqual(@as(u64, 1), (try db.status()).sequence);
    var conflicting = serviceWrite(1, 0, null, "{\"title\":\"other\"}");
    conflicting.logical_request_hash = .{9} ** 32;
    try std.testing.expectError(error.IdempotencyConflict, service.create(namespace, conflicting));
    _ = try service.replace(namespace, serviceWrite(2, 1, 1, "{\"title\":\"new\"}"));
    try std.testing.expectEqual(@as(u64, 2), (try db.status()).sequence);
}

const QueryBudget = struct {
    service: *Service,
    namespace: documents.Namespace,
    replace_on_check: bool = false,
    cancel: bool = false,
    calls: usize = 0,
    fn check(raw: ?*anyopaque) anyerror!void {
        const self: *QueryBudget = @ptrCast(@alignCast(raw.?));
        self.calls += 1;
        if (self.cancel) return error.Canceled;
        if (self.replace_on_check) {
            self.replace_on_check = false;
            _ = try self.service.replace(self.namespace, serviceWrite(2, 1, 1, "{\"title\":\"new\"}"));
        }
    }
};

test "service query owns a stable snapshot outside mutation admission and forwards budget" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var db = try rural.database.Database.open(std.testing.allocator, std.testing.io, tmp.dir, "db", .{ .journal = .{ .max_payload = 1024 * 1024, .max_log_bytes = 4 * 1024 * 1024 } });
    defer db.close();
    var service = Service.init(std.testing.allocator, &db);
    const namespace = try serviceNamespace(&db);
    _ = try service.create(namespace, serviceWrite(1, 0, null, "{\"title\":\"old\"}"));
    const plan: rural.query_plan.Plan = .{ .branch_id = 1, .collection = "notes", .limit = 10 };
    var budget: QueryBudget = .{ .service = &service, .namespace = namespace, .replace_on_check = true };
    var old = try service.query(plan, .{ .budget = .{ .context = &budget, .checkpoint = QueryBudget.check } });
    defer rural.query_execute.deinitResults(std.testing.allocator, &old);
    try std.testing.expectEqual(@as(usize, 1), old.items.len);
    try std.testing.expect(std.mem.indexOf(u8, old.items[0].encoded, "\"title\":\"old\"") != null);
    try std.testing.expect(budget.calls > 0);
    var fresh = try service.query(plan, .{});
    defer rural.query_execute.deinitResults(std.testing.allocator, &fresh);
    try std.testing.expect(std.mem.indexOf(u8, fresh.items[0].encoded, "\"title\":\"new\"") != null);
    try std.testing.expectError(error.LimitExceeded, service.query(plan, .{ .max_visited = 0 }));
    budget.cancel = true;
    try std.testing.expectError(error.Canceled, service.query(plan, .{ .budget = .{ .context = &budget, .checkpoint = QueryBudget.check } }));
    _ = try service.replace(namespace, serviceWrite(3, 2, 2, "{\"title\":\"after cancel\"}"));
    try std.testing.expectEqual(@as(u64, 3), (try db.status()).sequence);
}

test "canceled mutation admission preserves gate ownership and allows later writes" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const io = std.testing.io;
    var db = try rural.database.Database.open(std.testing.allocator, io, tmp.dir, "db", .{ .journal = .{ .max_payload = 1024 * 1024, .max_log_bytes = 4 * 1024 * 1024 } });
    defer db.close();
    var service = Service.init(std.testing.allocator, &db);
    const namespace = try serviceNamespace(&db);
    {
        try service.mutation_gate.lock(io);
        defer service.mutation_gate.unlock(io);
        var waiting = try io.concurrent(Service.create, .{ &service, namespace, serviceWrite(1, 0, null, "{\"title\":\"old\"}") });
        try std.testing.expectError(error.Canceled, waiting.cancel(io));
        try std.testing.expect(!service.mutation_gate.tryLock());
        try std.testing.expectEqual(@as(u64, 0), (try db.status()).sequence);
    }
    _ = try service.create(namespace, serviceWrite(1, 0, null, "{\"title\":\"old\"}"));
    try std.testing.expectEqual(@as(u64, 1), (try db.status()).sequence);
}
