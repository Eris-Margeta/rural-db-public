const std = @import("std");
const rural = @import("rural");
const mutation = rural.client_mutation;
const a = std.testing.allocator;
fn titleDocument(allocator: std.mem.Allocator, view: rural.product_contracts.ViewStamp, identity: [16]u8, operation: mutation.Operation, collection: []const u8, id: []const u8, title: ?[]const u8, revision: ?u64) !mutation.Command {
    var value: std.json.Value = .null;
    var object: std.json.ObjectMap = .empty;
    defer object.deinit(allocator);
    if (title) |text| { try object.put(allocator, "title", .{ .string = text }); value = .{ .object = object }; }
    return mutation.prepareDocument(allocator, view, .{ .receipt_epoch = 1, .request_id = identity }, operation, collection, id, value, &.{}, revision);
}
const stamp: rural.product_contracts.ViewStamp = .{ .store_id = .{0} ** 16, .branch_id = 1, .snapshot = 7, .schema_version = 1, .metric_version = 0, .authority_epoch = 1, .coverage_position = 999 };
fn allocationCase(allocator: std.mem.Allocator) !void {
    var cmd = try titleDocument(allocator, stamp, .{0} ** 16, .replace, "projects", "a", "a\"\\\nž", 4);
    defer cmd.deinit(allocator);
    try std.testing.expectEqualStrings("{\"protocol\":\"rural.prototype/2\",\"store_id\":\"00000000000000000000000000000000\",\"receipt_epoch\":\"1\",\"request_id\":\"00000000000000000000000000000000\",\"branch_id\":\"1\",\"expected_head\":\"7\",\"operation\":\"merge_patch\",\"arguments\":{\"collection\":\"projects\",\"id\":\"a\",\"set\":{\"title\":\"a\\\"\\\\\\nž\"},\"unset\":[],\"expected_revision\":\"4\"}}", cmd.body);
}
test "mutation canonical escaping uses snapshot independent of coverage and rolls back OOM" {
    try allocationCase(a);
    try std.testing.checkAllAllocationFailures(a, allocationCase, .{});
}
test "mutation preserves more than 256 caller identities without collisions" {
    for (0..513) |index| {
        var id = [_]u8{0} ** 16;
        std.mem.writeInt(u64, id[0..8], @intCast(index), .big);
        var cmd = try titleDocument(a, stamp, id, .create, "projects", "a", "Title", null);
        defer cmd.deinit(a);
        const hex = std.fmt.bytesToHex(id, .lower);
        try std.testing.expectEqualSlices(u8, &id, &cmd.request_id);
        try std.testing.expect(std.mem.indexOf(u8, cmd.body, &hex) != null);
    }
}
test "mutation validates native limits and edit guards" {
    for ([_]u64{ 0, 2 }) |branch| {
        var invalid = stamp;
        invalid.branch_id = branch;
        try std.testing.expectError(error.InvalidBranch, titleDocument(a, invalid, .{0} ** 16, .create, "projects", "a", "Title", null));
    }
    try std.testing.expectError(error.RevisionRequired, titleDocument(a, stamp, .{0} ** 16, .delete, "projects", "a", null, null));
    var cmd = try titleDocument(a, stamp, .{0} ** 16, .delete, "projects", "a", null, 4);
    defer cmd.deinit(a);
    try std.testing.expect(std.mem.indexOf(u8, cmd.body, "\"body\"") == null);
}
fn response() !rural.client.Response {
    return rural.client.decode(a, "{\"protocol\":\"rural.prototype/2\",\"request_id\":\"" ++ "0" ** 32 ++ "\",\"ok\":true,\"result\":{\"replayed\":true},\"receipt\":{\"receipt_epoch\":\"1\",\"store_id\":\"" ++ "0" ** 32 ++ "\",\"request_id\":\"" ++ "0" ** 32 ++ "\",\"branch_id\":\"1\",\"committed_head\":\"8\",\"durable_position\":\"1000\",\"logical_request_hash\":\"" ++ "0" ** 64 ++ "\",\"engine_command_hash\":\"" ++ "0" ** 64 ++ "\"}}", "0" ** 32);
}
test "mutation receipt checks identities and canonical counters" {
    var cmd = try titleDocument(a, stamp, .{0} ** 16, .create, "projects", "a", "Title", null);
    defer cmd.deinit(a);
    var reply = try response();
    defer reply.deinit();
    const accepted = try mutation.receipt(&cmd, &reply);
    try std.testing.expect(accepted.replayed);
    try std.testing.expectEqual(@as(u64, 8), accepted.committed_head);
    try std.testing.expectEqual(@as(u64, 1000), accepted.durable_position);
    const obj = &reply.parsed.value.object.getPtr("receipt").?.object;
    const cases = .{ .{ "store_id", "1" ** 32, error.StoreIdentityMismatch }, .{ "request_id", "1" ** 32, error.ResponseIdentityMismatch }, .{ "branch_id", "3", error.BranchIdentityMismatch }, .{ "committed_head", "08", error.InvalidDecimal }, .{ "durable_position", "18446744073709551616", error.InvalidDecimal } };
    inline for (cases) |case| {
        const ptr = obj.getPtr(case[0]).?;
        const saved = ptr.*;
        ptr.* = .{ .string = case[1] };
        try std.testing.expectError(case[2], mutation.receipt(&cmd, &reply));
        ptr.* = saved;
    }
}
test "mutation rejects unsupported schema invalid address and service rejection" {
    try std.testing.expectError(error.InvalidIdentifier, titleDocument(a, stamp, .{0} ** 16, .create, "projects", "bad id", "Title", null));
    try std.testing.expectError(error.RevisionRequired, titleDocument(a, stamp, .{0} ** 16, .replace, "projects", "a", "Title", null));
    var cmd = try titleDocument(a, stamp, .{0} ** 16, .create, "projects", "a", "Title", null);
    defer cmd.deinit(a);
    var rejected = try rural.client.decode(a, "{\"protocol\":\"rural.prototype/2\",\"request_id\":\"" ++ "0" ** 32 ++ "\",\"ok\":false,\"error\":{\"code\":\"RevisionConflict\"}}", "0" ** 32);
    defer rejected.deinit();
    try std.testing.expectError(error.ServiceRejected, mutation.receipt(&cmd, &rejected));
    try std.testing.expectEqualStrings("RevisionConflict", rejected.errorCode().?);
}

test "general native document intent uses version two and preserves patch shape" {
    var parsed = try std.json.parseFromSlice(std.json.Value, a, "{\"count\":9007199254740993,\"active\":true}", .{ .parse_numbers = false });
    defer parsed.deinit();
    var cmd = try mutation.prepareDocument(a, stamp, .{ .receipt_epoch = 1, .request_id = @splat(7) }, .replace, "custom", "one", parsed.value, &.{"old"}, 2);
    defer cmd.deinit(a);
    try std.testing.expectEqual(@as(u8, 2), cmd.pending_version);
    try std.testing.expect(std.mem.indexOf(u8, cmd.body, "9007199254740993") != null);
    try std.testing.expect(std.mem.indexOf(u8, cmd.body, "\"unset\":[\"old\"]") != null);
}

fn generalAllocations(allocator: std.mem.Allocator) !void {
    var value = try std.json.parseFromSlice(std.json.Value, allocator, "{\"format\":\"3\",\"id\":\"custom\",\"version\":\"1\",\"fields\":[]}", .{});
    defer value.deinit();
    var schema_command = try mutation.prepareSchema(allocator, stamp, .{ .receipt_epoch = 1, .request_id = @splat(7) }, "custom", value.value);
    defer schema_command.deinit(allocator);
    var relation = try mutation.prepareRelation(allocator, stamp, .{ .receipt_epoch = 1, .request_id = @splat(7) }, .create, "edge", "document/custom/a", "document/custom/b", "relates", .{ .object = .{} });
    defer relation.deinit(allocator);
    var doc = try mutation.prepareDocument(allocator, stamp, .{ .receipt_epoch = 1, .request_id = @splat(7) }, .create, "custom", "a", .{ .object = .{} }, &.{}, null);
    defer doc.deinit(allocator);
    try std.testing.expectEqual(@as(u8, 2), schema_command.pending_version);
    try std.testing.expectEqual(@as(u8, 2), relation.pending_version);
}
test "general native builders roll back every allocation" {
    try generalAllocations(a);
    try std.testing.checkAllAllocationFailures(a, generalAllocations, .{});
}
test "general native builders reject protected endpoints and conflicting patch fields" {
    try std.testing.expectError(error.ReservedNamespace, mutation.prepareRelation(a, stamp, .{ .receipt_epoch = 1, .request_id = @splat(7) }, .create, "edge", "document/ledger/a", "document/custom/b", "relates", .{ .object = .{} }));
    var value = try std.json.parseFromSlice(std.json.Value, a, "{\"title\":\"set\"}", .{});
    defer value.deinit();
    try std.testing.expectError(error.InvalidUnset, mutation.prepareDocument(a, stamp, .{ .receipt_epoch = 1, .request_id = @splat(7) }, .replace, "custom", "a", value.value, &.{"title"}, 1));
    try std.testing.expectError(error.InvalidDocument, mutation.prepareDocument(a, stamp, .{ .receipt_epoch = 1, .request_id = @splat(7) }, .delete, "custom", "a", value.value, &.{}, 1));
}

test "relation builder accepts canonical slash-escaped document endpoints" {
    const from = try rural.document.key(a, "custom/group", "one/a");
    defer a.free(from);
    const to = try rural.document.key(a, "custom/group", "two/b");
    defer a.free(to);
    var cmd = try mutation.prepareRelation(a, stamp, .{ .receipt_epoch = 1, .request_id = @splat(7) }, .create, "edge", from, to, "relates", .{ .object = .{} });
    defer cmd.deinit(a);
}

test "relation deletion accepts authoritative historical graph identities" {
    var cmd = try mutation.prepareRelation(a, stamp, .{ .receipt_epoch = 1, .request_id = @splat(7) }, .delete, "legacy / edge!?", null, null, null, .null);
    defer cmd.deinit(a);
    try std.testing.expect(std.mem.indexOf(u8, cmd.body, "legacy / edge!?") != null);
}

test "relation deletion retains graph bounds and create identifier policy" {
    try std.testing.expectError(error.InvalidRelation, mutation.prepareRelation(a, stamp, .{ .receipt_epoch = 1, .request_id = @splat(7) }, .delete, "", null, null, null, .null));
    try std.testing.expectError(error.InvalidRelation, mutation.prepareRelation(a, stamp, .{ .receipt_epoch = 1, .request_id = @splat(7) }, .delete, &(.{'x'} ** 161), null, null, null, .null));
    try std.testing.expectError(error.InvalidIdentifier, mutation.prepareRelation(a, stamp, .{ .receipt_epoch = 1, .request_id = @splat(7) }, .create, "legacy / edge!?", "document/items/a", "document/items/b", "relates", .{ .object = .{} }));
}
fn mergeAllocation(allocator: std.mem.Allocator) !void {
    var command = try mutation.prepareMerge(allocator, stamp, .{ .receipt_epoch = 1, .request_id = @splat(0) }, 3, 11, "notes", @splat(0xab), &.{.{ .id = "a", .choice = .source }});
    defer command.deinit(allocator);
    var recovered = try mutation.fromMergeBody(allocator, stamp.store_id, command.body);
    defer recovered.deinit(allocator);
    try std.testing.expectEqualStrings(command.body, recovered.body);
    try std.testing.expectEqual(@as(u64, 1), try mutation.receiptBranch(&recovered));
}
test "merge builder copies exact captured target source heads plan and choices with OOM cleanup" {
    try std.testing.checkAllAllocationFailures(a, mergeAllocation, .{});
    var identifier = [_]u8{'a'};
    var command = try mutation.prepareMerge(a, stamp, .{ .receipt_epoch = 1, .request_id = @splat(0) }, 3, 11, "notes", @splat(0xab), &.{.{ .id = &identifier, .choice = .source }});
    defer command.deinit(a);
    identifier[0] = 'b';
    try std.testing.expectEqual(@as(u8, 4), command.pending_version);
    var parsed = try std.json.parseFromSlice(std.json.Value, a, command.body, .{});
    defer parsed.deinit();
    const root = parsed.value.object;
    const args = root.get("arguments").?.object;
    try std.testing.expectEqualStrings("7", root.get("expected_head").?.string);
    try std.testing.expectEqualStrings("3", args.get("source_branch_id").?.string);
    try std.testing.expectEqualStrings("11", args.get("source_head").?.string);
    try std.testing.expectEqualStrings("ab" ** 32, args.get("plan_hash").?.string);
    try std.testing.expectEqualStrings("a", args.get("resolutions").?.array.items[0].object.get("id").?.string);
    var reply = try response();
    defer reply.deinit();
    _ = try mutation.receipt(&command, &reply);
    reply.parsed.value.object.getPtr("receipt").?.object.getPtr("branch_id").?.* = .{ .string = "3" };
    try std.testing.expectError(error.BranchIdentityMismatch, mutation.receipt(&command, &reply));
    command.branch_id = 3;
    try std.testing.expectError(error.InvalidBranchCommand, mutation.receiptBranch(&command));
}
test "merge builder refuses protected or identical branches duplicate IDs and over128 choices" {
    for ([_]u64{ 0, 1, 2 }) |source| try std.testing.expectError(error.InvalidBranch, mutation.prepareMerge(a, stamp, .{ .receipt_epoch = 1, .request_id = @splat(0) }, source, 4, "notes", @splat(0), &.{}));
    try std.testing.expectError(error.InvalidResolution, mutation.prepareMerge(a, stamp, .{ .receipt_epoch = 1, .request_id = @splat(0) }, 3, 4, "notes", @splat(0), &.{ .{ .id = "a", .choice = .base }, .{ .id = "a", .choice = .target } }));
    const too_many = [_]mutation.MergeResolution{.{ .id = "a", .choice = .source }} ** 129;
    try std.testing.expectError(error.InvalidResolution, mutation.prepareMerge(a, stamp, .{ .receipt_epoch = 1, .request_id = @splat(0) }, 3, 4, "notes", @splat(0), &too_many));
    var ids: [128][160]u8 = undefined;
    var choices: [128]mutation.MergeResolution = undefined;
    for (&choices, &ids, 0..) |*choice, *storage, index| choice.* = .{ .id = try std.fmt.bufPrint(storage, "{s}{d}", .{ "x" ** 157, index }), .choice = .target };
    var command = try mutation.prepareMerge(a, stamp, .{ .receipt_epoch = 1, .request_id = @splat(0) }, 3, 4, "notes", @splat(0), &choices);
    defer command.deinit(a);
    var checked = try mutation.fromMergeBody(a, stamp.store_id, command.body);
    defer checked.deinit(a);
}

test "obsolete pending edition cannot select a public receipt branch" {
    var cmd = try titleDocument(a, stamp, .{0} ** 16, .create, "projects", "a", "Title", null);
    defer cmd.deinit(a);
    try std.testing.expectEqual(@as(u64, 1), try mutation.receiptBranch(&cmd));
    cmd.pending_version = 1;
    try std.testing.expectError(error.InvalidBranchCommand, mutation.receiptBranch(&cmd));
    var reply = try response();
    defer reply.deinit();
    try std.testing.expectError(error.InvalidBranchCommand, mutation.receipt(&cmd, &reply));
}

test "explicit receipt epochs preserve exact safe boundary and u64 identities" {
    for ([_]u64{ 1, 9007199254740991, 9007199254740992, 9007199254740993, std.math.maxInt(u64) }) |epoch| {
        var command = try mutation.prepareDocument(a, stamp, .{ .receipt_epoch = epoch, .request_id = @splat(4) }, .create, "items", "one", .{ .object = .{} }, &.{}, null);
        defer command.deinit(a);
        var decoded = try rural.client_pending.fromBodyVersion(a, stamp.store_id, command.body, 2); defer decoded.deinit(a);
        try std.testing.expectEqual(epoch, command.receipt_epoch);
        try std.testing.expectEqual(epoch, decoded.receipt_epoch);
        try std.testing.expectEqualStrings(command.body, decoded.body);
        var buffer: [80]u8 = undefined;
        const literal = try std.fmt.bufPrint(&buffer, "\"receipt_epoch\":\"{d}\"", .{epoch});
        try std.testing.expect(std.mem.indexOf(u8, command.body, literal) != null);
    }
    try std.testing.expectError(error.InvalidReceiptEpoch, mutation.prepareDocument(a, stamp, .{ .receipt_epoch = 0, .request_id = @splat(4) }, .create, "items", "one", .{ .object = .{} }, &.{}, null));
    for ([_][]const u8{ "0", "01", "18446744073709551616", "-1", "1.0" }) |text| {
        if (std.mem.eql(u8, text, "0")) continue;
        try std.testing.expectError(error.InvalidDecimal, rural.product_wire.parseDecimal(text));
    }
}

test "actual rotation new client intent captures epoch while retained old intent cannot rebase" {
    const io = std.testing.io;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var db = try rural.database.Database.open(a, io, tmp.dir, "client-rotation", .{ .journal = .{ .max_payload = 65536, .max_log_bytes = 1024 * 1024 } });
    defer db.close();
    try rural.service_profile.bootstrap(&db);
    var app: rural.service_application.Application = .{ .database = &db, .session_id = @splat(7) };
    defer app.deinitLeases();
    var view = stamp;
    view.store_id = db.store_id; view.snapshot = 0;
    var definition = try std.json.parseFromSlice(std.json.Value, a, "{\"format\":\"3\",\"id\":\"note\",\"version\":\"1\",\"fields\":[{\"name\":\"title\",\"primitive\":\"string\",\"required\":true}]}", .{});
    defer definition.deinit();
    const before = try db.status();
    var original = try mutation.prepareSchema(a, view, .{ .receipt_epoch = before.receipt_epoch, .request_id = @splat(31) }, "notes", definition.value);
    defer original.deinit(a);
    const rotate: rural.state_engine.Command = .{ .rotate_receipts = .{ .expected_active = before.receipt_epoch, .new_floor = 1 } };
    _ = try db.transact(db.store_id, .{ .receipt_epoch = before.receipt_epoch, .context = before.context, .request_id = @splat(32), .request_hash = rural.state_engine.Engine.hashCommand(rotate), .command = rotate });
    const current = try db.status();
    try std.testing.expectEqual(@as(u64, 2), current.receipt_epoch);
    const path = try tmp.parent_dir.realPathFileAlloc(io, &tmp.sub_path, a);
    defer a.free(path);
    try rural.client_pending.save(a, io, path, &original);
    var retained = (try rural.client_pending.load(a, io, path)).?;
    defer retained.deinit(a);
    try std.testing.expectEqual(@as(u64, 1), retained.receipt_epoch);
    try std.testing.expectEqualStrings(original.body, retained.body);
    var fresh = try mutation.prepareSchema(a, view, .{ .receipt_epoch = current.receipt_epoch, .request_id = @splat(33) }, "notes", definition.value);
    defer fresh.deinit(a);
    const session: rural.client_session.Session = .{ .descriptor = .{ .endpoint_port = 1, .store_id = db.store_id, .session_id = app.session_id, .owner_token_file = "runtime-owner-token" }, .token = @splat('a') };
    for ([_]*const mutation.Command{ &retained, &fresh }, 0..) |intent, index| {
        var prepared = try session.prepare(a, .command, intent.body);
        defer prepared.deinit(a);
        var arena = std.heap.ArenaAllocator.init(a);
        defer arena.deinit();
        const reply = try rural.service_application.Application.dispatch(&app, .{ .allocator = arena.allocator(), .io = io, .body = prepared.body, .deadline = std.Io.Clock.Timestamp.now(io, .awake).addDuration(.{ .clock = .awake, .raw = .fromSeconds(10) }), .route = .command, .principal_id = "owner", .can_write = true });
        var decoded_response = try rural.client.decode(a, reply.body, &prepared.request_id);
        defer decoded_response.deinit();
        if (index == 0) {
            try std.testing.expect(!decoded_response.ok);
            try std.testing.expectEqualStrings("sealed_receipt_epoch", decoded_response.errorCode().?);
            try std.testing.expectEqual(current.sequence, (try db.status()).sequence);
            try std.testing.expectEqual(@as(u64, 1), retained.receipt_epoch);
        } else {
            _ = try mutation.receipt(&fresh, &decoded_response);
            try std.testing.expectEqual(current.sequence + 1, (try db.status()).sequence);
        }
    }
    try rural.client_pending.clear(a, io, path, &retained);
}
