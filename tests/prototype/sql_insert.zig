const std = @import("std");
const rural = @import("rural");
const a = std.testing.allocator;
const sql = rural.sql_select;
const schema = rural.document_schema;
const definition: schema.Definition = .{ .id = "inserted", .version = 1, .fields = &.{
    .{ .name = "tag", .primitive = .string, .required = true, .unique = true },
    .{ .name = "rank", .primitive = .integer, .required = true },
    .{ .name = "active", .primitive = .boolean, .required = true },
    .{ .name = "note", .primitive = .string, .nullable = true },
} };
const statement = "INSERT INTO items (tag,rank,active,note) VALUES ('it''s',-9223372036854775808,TRUE,NULL);";
fn request(text: []const u8) sql.InsertRequest { return .{ .sql = text, .version = sql.insert_version, .collection = "items", .id = "first" }; }
fn lower(allocator: std.mem.Allocator, text: []const u8) !sql.OwnedInsert { return sql.lowerInsert(allocator, request(text), &definition, .{}); }

test "single SQL insertion owns metadata and typed literal body after caller release" {
    var owned: sql.OwnedInsert = undefined;
    {
        const text = try a.dupe(u8, statement); defer a.free(text);
        const collection = try a.dupe(u8, "items"); defer a.free(collection);
        const id = try a.dupe(u8, "first"); defer a.free(id);
        const tag = try a.dupe(u8, "tag"); defer a.free(tag);
        const local_fields = [_]schema.Field{ .{ .name = tag, .primitive = .string, .required = true }, definition.fields[1], definition.fields[2], definition.fields[3] };
        const local: schema.Definition = .{ .id = "temporary", .version = 1, .fields = &local_fields };
        owned = try sql.lowerInsert(a, .{ .sql = text, .version = sql.insert_version, .collection = collection, .id = id }, &local, .{});
    }
    defer owned.deinit();
    try std.testing.expectEqualStrings("items", owned.collection); try std.testing.expectEqualStrings("first", owned.id);
    var body = try std.json.parseFromSlice(std.json.Value, a, owned.body_json, .{}); defer body.deinit();
    try std.testing.expectEqualStrings("it's", body.value.object.get("tag").?.string);
    try std.testing.expectEqual(std.math.minInt(i64), body.value.object.get("rank").?.integer);
    try std.testing.expect(body.value.object.get("active").?.bool); try std.testing.expect(body.value.object.get("note").? == .null);
    var other = try lower(a, "insert into items (tag,rank,active) values ('\x00z',9223372036854775807,false)"); defer other.deinit();
    var parsed = try std.json.parseFromSlice(std.json.Value, a, other.body_json, .{}); defer parsed.deinit();
    try std.testing.expectEqualStrings("\x00z", parsed.value.object.get("tag").?.string);
    try std.testing.expectEqual(std.math.maxInt(i64), parsed.value.object.get("rank").?.integer);
    try std.testing.expect(parsed.value.object.get("note") == null);
}
test "SQL insertion refuses undeclared syntax types and fixed admission bounds" {
    for ([_]struct { text: []const u8, err: anyerror }{
        .{ .text = "INSERT INTO other (tag,rank,active) VALUES ('x',1,true)", .err = error.InvalidSql },
        .{ .text = "INSERT INTO Items (tag,rank,active) VALUES ('x',1,true)", .err = error.InvalidSql },
        .{ .text = "INSERT INTO items (Tag,rank,active) VALUES ('x',1,true)", .err = error.UnsupportedSqlSemantics },
        .{ .text = "INSERT INTO items (tag,tag,rank,active) VALUES ('x','y',1,true)", .err = error.InvalidSql },
        .{ .text = "INSERT INTO items (unknown) VALUES ('x')", .err = error.UnsupportedSqlSemantics },
        .{ .text = "INSERT INTO items (tag,rank,active) VALUES (NULL,1,true)", .err = error.NullNotAllowed },
        .{ .text = "INSERT INTO items (tag,rank,active) VALUES ('x','1',true)", .err = error.UnsupportedSqlSemantics },
        .{ .text = "INSERT INTO items (tag) VALUES ('x')", .err = error.MissingRequired },
        .{ .text = "INSERT INTO items (tag,rank,active) VALUES ('x',9223372036854775808,true)", .err = error.UnsupportedNumber },
        .{ .text = "INSERT INTO items (tag,rank,active) VALUES ('x',1.5,true)", .err = error.InvalidSql },
        .{ .text = "INSERT INTO items (tag,rank,active) VALUES ('x',1,true),('y',2,true)", .err = error.InvalidSql },
        .{ .text = "INSERT INTO items (tag,rank,active) VALUES ('x',1,true);DELETE FROM items", .err = error.InvalidSql },
        .{ .text = "INSERT INTO items SELECT * FROM other", .err = error.InvalidSql },
    }) |item| try std.testing.expectError(item.err, lower(a, item.text));
    for ([_]sql.Limits{ .{ .max_sql_bytes = 8 }, .{ .max_tokens = 8 } }) |limits|
        try std.testing.expectError(error.LimitExceeded, sql.lowerInsert(a, request(statement), &definition, limits));
    var bad = request(statement); bad.version = sql.version;
    try std.testing.expectError(error.UnsupportedSqlVersion, sql.lowerInsert(a, bad, &definition, .{}));
    bad = request(statement); bad.id = "invalid%id";
    var failing = std.testing.FailingAllocator.init(a, .{ .fail_index = 0 });
    try std.testing.expectError(error.InvalidIdentifier, sql.lowerInsert(failing.allocator(), bad, &definition, .{}));
    try std.testing.expectEqual(@as(usize, 0), failing.alloc_index);
    const big_id: [1024]u8 = @splat('a'); bad.id = &big_id;
    try std.testing.expectError(error.InvalidIdentifier, sql.lowerInsert(failing.allocator(), bad, &definition, .{}));
}
fn allocationParse(allocator: std.mem.Allocator, attempts: *usize) !void {
    attempts.* += 1; var owned = try lower(allocator, statement); defer owned.deinit();
    try std.testing.expect(owned.body_json.len != 0);
}
test "SQL insertion allocation failures drain the frontend arena" {
    var attempts: usize = 0; try std.testing.checkAllAllocationFailures(a, allocationParse, .{&attempts});
    try std.testing.expect(attempts > 1 and attempts <= 64);
}

test "SQL insertion field and encoded-body caps refuse complete statements" {
    var arena = std.heap.ArenaAllocator.init(a); defer arena.deinit();
    const alloc = arena.allocator();
    var names: [33][]const u8 = undefined; var fields: [33]schema.Field = undefined;
    var values: [33][]const u8 = undefined;
    for (&names, &fields, &values, 0..) |*name, *field, *value, index| {
        name.* = try std.fmt.allocPrint(alloc, "f{d}", .{index});
        field.* = .{ .name = name.*, .primitive = .string }; value.* = "'x'";
    }
    const wide: schema.Definition = .{ .id = "wide", .version = 1, .fields = &fields };
    const text = try std.fmt.allocPrint(alloc, "INSERT INTO items ({s}) VALUES ({s})", .{try std.mem.join(alloc, ",", &names), try std.mem.join(alloc, ",", &values)});
    try std.testing.expectError(error.LimitExceeded, sql.lowerInsert(a, request(text), &wide, .{}));
    const nul: [4000]u8 = @splat(0);
    const expanding = try std.fmt.allocPrint(alloc, "INSERT INTO items (tag,rank,active) VALUES ('{s}',1,true)", .{&nul});
    try std.testing.expect(expanding.len < 8192);
    try std.testing.expectError(error.LimitExceeded, lower(a, expanding));
}

fn envelope(app: *rural.service_application.Application, id: u8, store: [16]u8, session: [16]u8, operation: []const u8, args: []const u8) ![]u8 {
    const current = try app.database.status(); const head = (try app.database.branchInfo(1, current.context)).head;
    return std.fmt.allocPrint(a, "{{\"protocol\":\"{s}\",\"store_id\":\"{s}\",\"session_id\":\"{s}\",\"request_id\":\"{s}\",\"branch_id\":\"1\",\"expected_head\":\"{d}\",\"receipt_epoch\":\"{d}\",\"operation\":\"{s}\",\"arguments\":{s}}}",
        .{rural.product_contracts.protocol,std.fmt.bytesToHex(store,.lower),std.fmt.bytesToHex(session,.lower),std.fmt.bytesToHex([_]u8{id} ** 16,.lower),head,current.receipt_epoch,operation,args});
}
fn dispatch(app: *rural.service_application.Application, body: []const u8) !std.json.Parsed(std.json.Value) {
    var arena = std.heap.ArenaAllocator.init(a); defer arena.deinit();
    const response = try rural.service_application.Application.dispatch(app, .{ .allocator = arena.allocator(), .io = std.testing.io,
        .body = body, .deadline = std.Io.Clock.Timestamp.now(std.testing.io,.awake).addDuration(.{ .clock = .awake, .raw = .fromSeconds(10) }),
        .route = .command, .principal_id = "owner", .can_write = true });
    return std.json.parseFromSlice(std.json.Value,a,response.body,.{ .allocate = .alloc_always });
}
fn send(app: *rural.service_application.Application, id: u8, operation: []const u8, args: []const u8) !std.json.Parsed(std.json.Value) {
    const body = try envelope(app,id,(try app.database.status()).store_id,app.session_id,operation,args); defer a.free(body);
    return dispatch(app,body);
}
fn refused(reply: std.json.Parsed(std.json.Value), code: []const u8) !void {
    try std.testing.expect(!reply.value.object.get("ok").?.bool);
    try std.testing.expectEqualStrings(code,reply.value.object.get("error").?.object.get("code").?.string);
}
const insertion_args = "{\"collection\":\"items\",\"id\":\"first\",\"sql_version\":\"rural.sql-insert/1\",\"sql\":\"INSERT INTO items (tag,rank,active,note) VALUES ('alpha',1,true,NULL)\"}";
const schema_args = "{\"collection\":\"items\",\"schema\":{\"format\":\"3\",\"id\":\"inserted\",\"version\":\"1\",\"fields\":[{\"name\":\"tag\",\"primitive\":\"string\",\"required\":true,\"unique\":true},{\"name\":\"rank\",\"primitive\":\"integer\",\"required\":true},{\"name\":\"active\",\"primitive\":\"boolean\",\"required\":true},{\"name\":\"note\",\"primitive\":\"string\",\"nullable\":true}]}}";
fn maintained() rural.documents.MaintainedIndex { return .{ .collection = "items", .generation = 7, .equality_fields = &.{"tag"} }; }
test "authenticated WAL SQL INSERT preserves constraints indexes original replay and caller admission" {
    var tmp = std.testing.tmpDir(.{}); defer tmp.cleanup();
    const options: rural.database.Options = .{ .journal = .{ .max_payload = 16384, .max_log_bytes = 1024*1024 },
        .state = .{ .max_receipts = 1024, .max_mutations = 16, .max_records_per_branch = 32, .max_branches = 2,
            .max_key_bytes = 1024, .max_value_bytes = 4096, .max_request_bytes = 16384 } };
    var db = try rural.database.Database.open(a,std.testing.io,tmp.dir,"insert",options);
    var live = true; defer if(live) db.close(); try rural.service_profile.bootstrap(&db);
    var app: rural.service_application.Application = .{ .database = &db, .session_id = .{51} ** 16, .maintained_index = maintained() };
    defer app.deinitLeases();
    { const defined = try send(&app,60,"define_schema",schema_args); defer defined.deinit(); try std.testing.expect(defined.value.object.get("ok").?.bool); }
    const original_body = try envelope(&app,61,(try db.status()).store_id,app.session_id,"create",insertion_args); defer a.free(original_body);
    const created = try dispatch(&app,original_body); defer created.deinit(); try std.testing.expect(created.value.object.get("ok").?.bool);
    const persisted = try db.status(); const head = (try db.branchInfo(1,persisted.context)).head;
    {
        var root = try db.snapshot(1,persisted.context); defer root.deinit();
        var proof = try rural.documents.qualifyMaintained(a,&root,maintained()); defer proof.deinit();
        var rows = try rural.query_execute.run(a,&root,.{ .branch_id = 1, .collection = "items", .limit = 4,
            .predicates = &.{.{ .compare = .{ .field = "tag", .operator = .eq, .value = .{ .string = "alpha" } } }} },.{ .qualified_generation = &proof });
        defer rural.query_execute.deinitResults(a,&rows); try std.testing.expectEqual(@as(usize,1),rows.items.len);
        try std.testing.expectEqualStrings("first",rows.items[0].id);
        var body = try std.json.parseFromSlice(std.json.Value,a,rows.items[0].encoded,.{}); defer body.deinit();
        try std.testing.expectEqualStrings("alpha",body.value.object.get("body").?.object.get("tag").?.string);
        try std.testing.expectEqual(@as(i64,1),try schema.integerValue(body.value.object.get("body").?.object.get("rank").?));
        try std.testing.expect(body.value.object.get("body").?.object.get("active").?.bool); try std.testing.expect(body.value.object.get("body").?.object.get("note").? == .null);
    }
    for ([_]struct{args:[]const u8,code:[]const u8}{
        .{ .args = insertion_args, .code = "conflict" },
        .{ .args = "{\"collection\":\"items\",\"id\":\"second\",\"sql_version\":\"rural.sql-insert/1\",\"sql\":\"INSERT INTO items (tag,rank,active) VALUES ('alpha',2,true)\"}", .code = "unique_violation" },
        .{ .args = "{\"collection\":\"items\",\"id\":\"second\",\"body\":{},\"sql_version\":\"rural.sql-insert/1\",\"sql\":\"INSERT INTO items (tag,rank,active) VALUES ('beta',2,true)\"}", .code = "invalid_request" },
        .{ .args = "{\"collection\":\"items\",\"id\":\"second\",\"expected_revision\":\"1\",\"sql_version\":\"rural.sql-insert/1\",\"sql\":\"INSERT INTO items (tag,rank,active) VALUES ('beta',2,true)\"}", .code = "invalid_request" },
        .{ .args = "{\"collection\":\"items\",\"id\":\"second\",\"sql_version\":\"rural.sql-insert/1\",\"sql\":\"INSERT INTO other (tag,rank,active) VALUES ('beta',2,true)\"}", .code = "invalid_request" },
        .{ .args = "{\"collection\":\"items\",\"id\":\"second\",\"sql_version\":\"rural.sql-insert/1\",\"sql\":\"INSERT INTO items (tag,rank,active) VALUES ('beta',9223372036854775808,true)\"}", .code = "invalid_request" },
    },0..) |bad,index| {
        const reply = try send(&app,@intCast(70+index),"create",bad.args); defer reply.deinit(); try refused(reply,bad.code);
        try std.testing.expectEqual(persisted.sequence,(try db.status()).sequence); try std.testing.expectEqual(persisted.receipts,(try db.status()).receipts);
        try std.testing.expectEqual(head,(try db.branchInfo(1,(try db.status()).context)).head); try std.testing.expectEqual(@as(usize,0),app.index_proofs.active);
    }
    const nested = try std.fmt.allocPrint(a,"{{\"items\":[{{\"operation\":\"create\",\"arguments\":{s}}}]}}",.{insertion_args}); defer a.free(nested);
    { const reply = try send(&app,80,"batch",nested); defer reply.deinit(); try refused(reply,"invalid_request"); }
    for ([_]bool{false,true},0..) |wrong_session,index| {
        const body = try envelope(&app,@intCast(81+index),if(wrong_session) persisted.store_id else .{99} ** 16,if(wrong_session) .{98} ** 16 else app.session_id,"create",insertion_args); defer a.free(body);
        const reply = try dispatch(&app,body); defer reply.deinit(); try refused(reply,if(wrong_session) "stale_session" else "wrong_store");
    }
    // Same admitted tuple, different SQL bytes yielding the same body: logical
    // envelope identity must conflict before any schema lowering or mutation.
    const changed = try a.dupe(u8,original_body); defer a.free(changed);
    const sql_offset = std.mem.indexOf(u8,changed,"INSERT INTO").?; @memcpy(changed[sql_offset..][0..11],"insert into");
    { const reply = try dispatch(&app,changed); defer reply.deinit(); try refused(reply,"idempotency_conflict"); }
    try std.testing.expectEqual(persisted.sequence,(try db.status()).sequence);
    try std.testing.expectEqual(persisted.receipts,(try db.status()).receipts);
    try std.testing.expectEqual(head,(try db.branchInfo(1,(try db.status()).context)).head);
    try std.testing.expectEqual(@as(usize,0),app.index_proofs.active);
    app.deinitLeases(); try db.closeChecked(); live = false;
    db = try rural.database.Database.open(a,std.testing.io,tmp.dir,"insert",options); live = true;
    const replay = try dispatch(&app,original_body); defer replay.deinit(); try std.testing.expect(replay.value.object.get("ok").?.bool);
    const actual = try std.json.Stringify.valueAlloc(a,replay.value.object.get("receipt").?,.{}); defer a.free(actual);
    const expected = try std.json.Stringify.valueAlloc(a,created.value.object.get("receipt").?,.{}); defer a.free(expected);
    try std.testing.expectEqualStrings(expected,actual);
    try std.testing.expect(replay.value.object.get("result").?.object.get("replayed").?.bool);
    try std.testing.expectEqual(persisted.sequence,(try db.status()).sequence); try std.testing.expectEqual(persisted.receipts,(try db.status()).receipts);
    try std.testing.expectEqual(@as(usize,0),app.index_proofs.active);
}

const SavedFile = struct { name: [96]u8 = undefined, len: usize, size: u64, hash: [32]u8 };
const Inventory = struct {
    files: [18]SavedFile = undefined,
    count: usize = 0,
    fn capture(dir: std.Io.Dir) !Inventory {
        var saved: Inventory = .{};
        var entries = dir.iterate();
        while (try entries.next(std.testing.io)) |entry| {
            if (std.mem.eql(u8, entry.name, "owner.lock")) continue;
            if (saved.count == saved.files.len or entry.name.len > 96) return error.InvalidInventory;
            const file = try dir.openFile(std.testing.io, entry.name, .{ .follow_symlinks = false });
            defer file.close(std.testing.io);
            const stat = try file.stat(std.testing.io);
            var hash = std.crypto.hash.sha2.Sha256.init(.{});
            var offset: u64 = 0;
            var buffer: [4096]u8 = undefined;
            while (offset < stat.size) {
                const n = try file.readPositionalAll(std.testing.io, buffer[0..@intCast(@min(buffer.len, stat.size - offset))], offset);
                if (n == 0) return error.InvalidInventory;
                hash.update(buffer[0..n]); offset += n;
            }
            var item: SavedFile = .{ .len = entry.name.len, .size = stat.size, .hash = undefined };
            @memcpy(item.name[0..item.len], entry.name); hash.final(&item.hash);
            saved.files[saved.count] = item; saved.count += 1;
        }
        return saved;
    }
    fn unchanged(self: Inventory, dir: std.Io.Dir) !void {
        const after = try capture(dir);
        try std.testing.expectEqual(self.count, after.count);
        for (self.files[0..self.count]) |before| {
            var found = false;
            for (after.files[0..after.count]) |later| {
                if (std.mem.eql(u8, before.name[0..before.len], later.name[0..later.len])) {
                    found = true;
                    try std.testing.expectEqual(before.size, later.size);
                    try std.testing.expectEqual(before.hash, later.hash);
                }
            }
            try std.testing.expect(found);
        }
    }
};

test "native SQL create and nested oversized SQL batches refuse before index ownership" {
    var tmp = std.testing.tmpDir(.{}); defer tmp.cleanup();
    try tmp.dir.createDir(std.testing.io,"native",.fromMode(0o700));
    var dir = try tmp.dir.openDir(std.testing.io,"native",.{ .iterate = true }); defer dir.close(std.testing.io);
    var db = try rural.database.Database.openNative(a,std.testing.io,tmp.dir,"native",.{
        .mode = .create, .store_id = .{151} ** 16, .incarnation = .{152} ** 16, .receipt_cap = 16,
        .limits = .{ .max_records = 16, .max_file_bytes = 256*1024, .max_read_bytes = 1024*1024, .max_write_bytes = 256*1024 },
        .max_total_read_bytes = 64*1024*1024, .max_total_write_bytes = 16*1024*1024 });
    defer db.close(); try rural.service_profile.bootstrap(&db);
    { var captured = try db.nativeRead(1); defer captured.deinit();
        try std.testing.expectEqual(@as(u64,8),captured.view.recordCount());
        var buffer: [4096]u8 = undefined;
        for ([_]u64{1,2}) |sequence| {
            const first = rural.paged_history.key(sequence,0); const extra = rural.paged_history.key(sequence,1);
            try std.testing.expect((try captured.view.getInto(&first,&buffer,null)) != null);
            try std.testing.expect((try captured.view.getInto(&extra,&buffer,null)) == null);
        }
    }
    var audit: rural.document_index.secondary.AuditWork = .{};
    var lookup: rural.document_index.secondary.LookupWork = .{};
    var work: rural.performance_contract.QueryCounters = .{};
    var app: rural.service_application.Application = .{ .database = &db, .session_id = .{153} ** 16,
        .index_work = &audit, .index_lookup_work = &lookup, .index_query_work = &work }; defer app.deinitLeases();
    const before = try db.status(); const head = (try db.branchInfo(1,before.context)).head;
    const dynamic = db.native_budget.?.dynamic; const scratch = db.native_budget.?.scratch; const leases = db.native_budget.?.owner_leases;
    const inventory = try Inventory.capture(dir);
    const row = try std.fmt.allocPrint(a,"{{\"operation\":\"create\",\"arguments\":{s}}}",.{insertion_args}); defer a.free(row);
    const one = try std.fmt.allocPrint(a,"{{\"items\":[{s}]}}",.{row}); defer a.free(one);
    const repeated: [129][]const u8 = @splat(row);
    const joined = try std.mem.join(a,",",&repeated); defer a.free(joined);
    const oversized = try std.fmt.allocPrint(a,"{{\"items\":[{s}]}}",.{joined}); defer a.free(oversized);
    for ([_]struct { operation: []const u8, args: []const u8, code: []const u8 }{
        .{ .operation = "create", .args = insertion_args, .code = "unsupported_operation" },
        .{ .operation = "batch", .args = one, .code = "unsupported_operation" },
        .{ .operation = "batch", .args = oversized, .code = "limit_exceeded" },
    },0..) |item,index| {
        const reply = try send(&app,@intCast(90+index),item.operation,item.args); defer reply.deinit(); try refused(reply,item.code);
        try std.testing.expectEqual(@as(usize,0),audit.map_visits);
        try std.testing.expectEqual(@as(usize,0),lookup.index_seeks); try std.testing.expectEqual(@as(usize,0),lookup.document_gets);
        try std.testing.expectEqual(@as(usize,0),work.visited_keys); try std.testing.expectEqual(@as(usize,0),app.index_proofs.active);
        const after = try db.status(); try std.testing.expectEqual(before.sequence,after.sequence); try std.testing.expectEqual(before.receipts,after.receipts);
        try std.testing.expectEqual(head,(try db.branchInfo(1,after.context)).head);
        try std.testing.expectEqual(dynamic,db.native_budget.?.dynamic); try std.testing.expectEqual(scratch,db.native_budget.?.scratch);
        try std.testing.expectEqual(leases,db.native_budget.?.owner_leases); try inventory.unchanged(dir);
    }
}
