const std = @import("std");
const rural = @import("rural");
const a = std.testing.allocator;
const sql = rural.sql_select;
const schema = rural.document_schema;
const definition: schema.Definition = .{ .id = "updated", .version = 1, .fields = &.{
    .{ .name = "tag", .primitive = .string, .required = true, .unique = true },
    .{ .name = "rank", .primitive = .integer, .required = true },
    .{ .name = "active", .primitive = .boolean, .required = true },
    .{ .name = "note", .primitive = .string, .nullable = true },
    .{ .name = "id", .primitive = .string, .required = true },
    .{ .name = "document_id", .primitive = .string, .required = true },
} };
const statement = "UPDATE items SET rank = 2, id = 'body-id', document_id = 'body-selector', note = NULL WHERE DOCUMENT_ID() = 'first';";
fn request(text: []const u8) sql.UpdateRequest { return .{ .sql = text, .version = sql.update_version, .collection = "items", .id = "first" }; }
fn lower(allocator: std.mem.Allocator,text: []const u8) !sql.OwnedUpdate { return sql.lowerUpdate(allocator,request(text),&definition,.{}); }

test "exact-ID SQL UPDATE owns partial SET and separates metadata selector from body ids" {
    var owned: sql.OwnedUpdate = undefined;
    { const text = try a.dupe(u8,statement); defer a.free(text);
      const collection = try a.dupe(u8,"items"); defer a.free(collection);
      const id = try a.dupe(u8,"first"); defer a.free(id);
      const field_name = try a.dupe(u8,"rank"); defer a.free(field_name);
      var fields = [_]schema.Field{definition.fields[0],definition.fields[1],definition.fields[2],definition.fields[3],definition.fields[4],definition.fields[5]};
      fields[1].name = field_name; const local: schema.Definition = .{ .id = "temporary", .version = 1, .fields = &fields };
      owned = try sql.lowerUpdate(a,.{ .sql = text, .version = sql.update_version, .collection = collection, .id = id },&local,.{});
    }
    defer owned.deinit(); try std.testing.expectEqualStrings("first",owned.id);
    var body = try std.json.parseFromSlice(std.json.Value,a,owned.set_json,.{}); defer body.deinit();
    try std.testing.expectEqual(@as(i64,2),body.value.object.get("rank").?.integer);
    try std.testing.expectEqualStrings("body-id",body.value.object.get("id").?.string);
    try std.testing.expectEqualStrings("body-selector",body.value.object.get("document_id").?.string);
    try std.testing.expect(body.value.object.get("note").? == .null);
    try std.testing.expect(body.value.object.get("tag") == null and body.value.object.get("active") == null);
}
test "exact-ID SQL UPDATE refuses general selectors expressions types and bounded input" {
    for ([_]struct { text: []const u8, err: anyerror }{
        .{ .text = "UPDATE other SET rank = 2 WHERE DOCUMENT_ID() = 'first'", .err = error.InvalidSql },
        .{ .text = "UPDATE items SET rank = 2 WHERE DOCUMENT_ID() = 'other'", .err = error.InvalidSql },
        .{ .text = "UPDATE items SET rank = 2 WHERE id = 'first'", .err = error.InvalidSql },
        .{ .text = "UPDATE items SET rank = 2", .err = error.InvalidSql },
        .{ .text = "UPDATE items SET rank = 2 WHERE DOCUMENT_ID() = 'first' OR true", .err = error.InvalidSql },
        .{ .text = "UPDATE items SET rank = 2, rank = 3 WHERE DOCUMENT_ID() = 'first'", .err = error.InvalidSql },
        .{ .text = "UPDATE items SET missing = 2 WHERE DOCUMENT_ID() = 'first'", .err = error.UnsupportedSqlSemantics },
        .{ .text = "UPDATE items SET rank = '2' WHERE DOCUMENT_ID() = 'first'", .err = error.UnsupportedSqlSemantics },
        .{ .text = "UPDATE items SET rank = NULL WHERE DOCUMENT_ID() = 'first'", .err = error.NullNotAllowed },
        .{ .text = "UPDATE items SET rank = rank + 1 WHERE DOCUMENT_ID() = 'first'", .err = error.InvalidSql },
        .{ .text = "UPDATE items SET rank = 9223372036854775808 WHERE DOCUMENT_ID() = 'first'", .err = error.UnsupportedNumber },
        .{ .text = "UPDATE items SET rank = 2 WHERE DOCUMENT_ID() = 'first'; DELETE FROM items", .err = error.InvalidSql },
    }) |item| try std.testing.expectError(item.err,lower(a,item.text));
    for ([_]sql.Limits{.{ .max_sql_bytes = 8 },.{ .max_tokens = 8 }}) |limits| try std.testing.expectError(error.LimitExceeded,sql.lowerUpdate(a,request(statement),&definition,limits));
    var bad = request(statement); bad.version = sql.insert_version;
    try std.testing.expectError(error.UnsupportedSqlVersion,sql.lowerUpdate(a,bad,&definition,.{}));
    bad = request(statement); bad.id = "invalid%id";
    var failing = std.testing.FailingAllocator.init(a,.{ .fail_index = 0 });
    try std.testing.expectError(error.InvalidIdentifier,sql.lowerUpdate(failing.allocator(),bad,&definition,.{}));
    try std.testing.expectEqual(@as(usize,0),failing.alloc_index);
}
fn allocationParse(allocator: std.mem.Allocator,attempts: *usize) !void {
    attempts.* += 1; var owned = try lower(allocator,statement); defer owned.deinit();
}
test "exact-ID SQL UPDATE allocation failure and encoded SET bounds drain" {
    var attempts: usize = 0; try std.testing.checkAllAllocationFailures(a,allocationParse,.{&attempts});
    try std.testing.expect(attempts > 1 and attempts <= 64);
    const nul: [4000]u8 = @splat(0);
    const text = try std.fmt.allocPrint(a,"UPDATE items SET tag = '{s}' WHERE DOCUMENT_ID() = 'first'",.{&nul}); defer a.free(text);
    try std.testing.expect(text.len < 8192); try std.testing.expectError(error.LimitExceeded,lower(a,text));
    var arena = std.heap.ArenaAllocator.init(a); defer arena.deinit(); const alloc = arena.allocator();
    var fields: [33]schema.Field = undefined; var assignments: [33][]const u8 = undefined;
    for (&fields,&assignments,0..) |*field,*assignment,index| {
        const name = try std.fmt.allocPrint(alloc,"f{d}",.{index}); field.* = .{ .name = name, .primitive = .integer };
        assignment.* = try std.fmt.allocPrint(alloc,"{s} = 1",.{name});
    }
    const wide: schema.Definition = .{ .id = "wide", .version = 1, .fields = &fields };
    const many = try std.fmt.allocPrint(alloc,"UPDATE items SET {s} WHERE DOCUMENT_ID() = 'first'",.{try std.mem.join(alloc,",",&assignments)});
    try std.testing.expectError(error.LimitExceeded,sql.lowerUpdate(a,request(many),&wide,.{}));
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

const update_args = "{\"collection\":\"items\",\"id\":\"first\",\"expected_revision\":\"1\",\"sql_version\":\"rural.sql-update-id/1\",\"sql\":\"UPDATE items SET rank = 2, id = 'body-id', document_id = 'body-selector' WHERE DOCUMENT_ID() = 'first'\"}";
const schema_args = "{\"collection\":\"items\",\"schema\":{\"format\":\"3\",\"id\":\"updated\",\"version\":\"1\",\"fields\":[{\"name\":\"tag\",\"primitive\":\"string\",\"required\":true,\"unique\":true},{\"name\":\"rank\",\"primitive\":\"integer\",\"required\":true},{\"name\":\"active\",\"primitive\":\"boolean\",\"required\":true},{\"name\":\"note\",\"primitive\":\"string\",\"nullable\":true},{\"name\":\"id\",\"primitive\":\"string\",\"required\":true},{\"name\":\"document_id\",\"primitive\":\"string\",\"required\":true}]}}";
fn maintained() rural.documents.MaintainedIndex { return .{ .collection = "items", .generation = 7, .equality_fields = &.{"rank"} }; }
fn inspectBody(db: *rural.database.Database) !void {
    const encoded = (try rural.documents.get(a,db,1,"items","first")).?; defer a.free(encoded);
    var parsed = try std.json.parseFromSlice(std.json.Value,a,encoded,.{}); defer parsed.deinit();
    const body = parsed.value.object.get("body").?.object;
    try std.testing.expectEqualStrings("alpha",body.get("tag").?.string);
    try std.testing.expectEqual(@as(i64,2),try schema.integerValue(body.get("rank").?));
    try std.testing.expect(body.get("active").?.bool);
    try std.testing.expectEqualStrings("keep",body.get("note").?.string);
    try std.testing.expectEqualStrings("body-id",body.get("id").?.string);
    try std.testing.expectEqualStrings("body-selector",body.get("document_id").?.string);
    var arena = std.heap.ArenaAllocator.init(a); defer arena.deinit();
    const decoded = try rural.document.decode(arena.allocator(),encoded);
    try std.testing.expectEqual(@as(u64,2),decoded.header.revision);
    try std.testing.expectEqualStrings("first",decoded.header.id);
}
test "authenticated WAL SQL UPDATE preserves omitted fields revision index and original replay" {
    var tmp = std.testing.tmpDir(.{}); defer tmp.cleanup();
    const options: rural.database.Options = .{ .journal = .{ .max_payload = 16384, .max_log_bytes = 1024*1024 },
        .state = .{ .max_receipts = 1024, .max_mutations = 16, .max_records_per_branch = 32, .max_branches = 2,
            .max_key_bytes = 1024, .max_value_bytes = 4096, .max_request_bytes = 16384 } };
    var db = try rural.database.Database.open(a,std.testing.io,tmp.dir,"update",options);
    var live = true; defer if(live) db.close(); try rural.service_profile.bootstrap(&db);
    var app: rural.service_application.Application = .{ .database = &db, .session_id = .{51} ** 16, .maintained_index = maintained() }; defer app.deinitLeases();
    { const reply = try send(&app,60,"define_schema",schema_args); defer reply.deinit(); try std.testing.expect(reply.value.object.get("ok").?.bool); }
    for ([_][]const u8{
        "{\"collection\":\"items\",\"id\":\"first\",\"body\":{\"tag\":\"alpha\",\"rank\":1,\"active\":true,\"note\":\"keep\",\"id\":\"old-body-id\",\"document_id\":\"old-body-selector\"}}",
        "{\"collection\":\"items\",\"id\":\"second\",\"body\":{\"tag\":\"beta\",\"rank\":3,\"active\":false,\"id\":\"other-id\",\"document_id\":\"other-selector\"}}",
    },0..) |args,index| { const reply = try send(&app,@intCast(61+index),"create",args); defer reply.deinit(); try std.testing.expect(reply.value.object.get("ok").?.bool); }
    const original = try envelope(&app,63,(try db.status()).store_id,app.session_id,"merge_patch",update_args); defer a.free(original);
    const committed = try dispatch(&app,original); defer committed.deinit(); try std.testing.expect(committed.value.object.get("ok").?.bool);
    try inspectBody(&db);
    { var arena = std.heap.ArenaAllocator.init(a); defer arena.deinit();
      const encoded = (try rural.documents.get(a,&db,1,"items","first")).?; defer a.free(encoded);
      const decoded = try rural.document.decode(arena.allocator(),encoded);
      try std.testing.expectEqual(@as(u64,2),decoded.header.revision);
      try std.testing.expectEqualStrings("first",decoded.header.id);
    }
    const persisted = try db.status(); const head = (try db.branchInfo(1,persisted.context)).head;
    var wal_dir = try tmp.dir.openDir(std.testing.io,"update",.{ .iterate = true }); defer wal_dir.close(std.testing.io);
    const saved = try Inventory.capture(wal_dir);
    { var root = try db.snapshot(1,persisted.context); defer root.deinit();
      var proof = try rural.documents.qualifyMaintained(a,&root,maintained()); defer proof.deinit();
      for ([_]i64{1,2},0..) |rank,index| {
        const predicates = [_]rural.query_plan.Predicate{.{ .compare = .{ .field = "rank", .operator = .eq, .value = .{ .integer = rank } } }};
        var rows = try rural.query_execute.run(a,&root,.{ .branch_id = 1, .collection = "items", .limit = 4, .predicates = &predicates },.{ .qualified_generation = &proof });
        defer rural.query_execute.deinitResults(a,&rows); try std.testing.expectEqual(index,rows.items.len);
        if(index == 1) try std.testing.expectEqualStrings("first",rows.items[0].id);
      }
    }
    for ([_][]const u8{
        "{\"collection\":\"items\",\"id\":\"first\",\"expected_revision\":\"1\",\"sql_version\":\"rural.sql-update-id/1\",\"sql\":\"UPDATE items SET rank = 4 WHERE DOCUMENT_ID() = 'first'\"}",
        "{\"collection\":\"items\",\"id\":\"first\",\"sql_version\":\"rural.sql-update-id/1\",\"sql\":\"UPDATE items SET rank = 4 WHERE DOCUMENT_ID() = 'first'\"}",
        "{\"collection\":\"items\",\"id\":\"first\",\"expected_revision\":\"2\",\"sql_version\":\"rural.sql-update-id/1\",\"sql\":\"UPDATE items SET tag = 'beta' WHERE DOCUMENT_ID() = 'first'\"}",
        "{\"collection\":\"items\",\"id\":\"missing\",\"expected_revision\":\"1\",\"sql_version\":\"rural.sql-update-id/1\",\"sql\":\"UPDATE items SET rank = 4 WHERE DOCUMENT_ID() = 'missing'\"}",
        "{\"collection\":\"items\",\"id\":\"first\",\"expected_revision\":\"2\",\"set\":{},\"sql_version\":\"rural.sql-update-id/1\",\"sql\":\"UPDATE items SET rank = 4 WHERE DOCUMENT_ID() = 'first'\"}",
    },0..) |args,index| {
      const codes = [_][]const u8{"conflict","invalid_request","unique_violation","not_found","invalid_request"};
      const reply = try send(&app,@intCast(70+index),"merge_patch",args); defer reply.deinit(); try refused(reply,codes[index]);
      try std.testing.expectEqual(persisted.sequence,(try db.status()).sequence); try std.testing.expectEqual(persisted.receipts,(try db.status()).receipts);
      try std.testing.expectEqual(head,(try db.branchInfo(1,(try db.status()).context)).head); try std.testing.expectEqual(@as(usize,0),app.index_proofs.active); try saved.unchanged(wal_dir);
    }
    const changed = try a.dupe(u8,original); defer a.free(changed);
    const offset = std.mem.indexOf(u8,changed,"UPDATE items").?; @memcpy(changed[offset..][0..6],"update");
    { const reply = try dispatch(&app,changed); defer reply.deinit(); try refused(reply,"idempotency_conflict"); }
    try std.testing.expectEqual(persisted.sequence,(try db.status()).sequence); try std.testing.expectEqual(persisted.receipts,(try db.status()).receipts);
    try saved.unchanged(wal_dir);
    app.deinitLeases(); try db.closeChecked(); live = false;
    db = try rural.database.Database.open(a,std.testing.io,tmp.dir,"update",options); live = true;
    const replay = try dispatch(&app,original); defer replay.deinit(); try std.testing.expect(replay.value.object.get("ok").?.bool);
    const expected = try std.json.Stringify.valueAlloc(a,committed.value.object.get("receipt").?,.{}); defer a.free(expected);
    const actual = try std.json.Stringify.valueAlloc(a,replay.value.object.get("receipt").?,.{}); defer a.free(actual);
    try std.testing.expectEqualStrings(expected,actual); try inspectBody(&db);
    try std.testing.expectEqual(persisted.sequence,(try db.status()).sequence); try std.testing.expectEqual(persisted.receipts,(try db.status()).receipts);
    try std.testing.expectEqual(head,(try db.branchInfo(1,(try db.status()).context)).head); try std.testing.expectEqual(@as(usize,0),app.index_proofs.active); try saved.unchanged(wal_dir);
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

test "native SQL exact-ID UPDATE and nested oversized SQL batches refuse before index ownership" {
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
    const row = try std.fmt.allocPrint(a,"{{\"operation\":\"merge_patch\",\"arguments\":{s}}}",.{update_args}); defer a.free(row);
    const one = try std.fmt.allocPrint(a,"{{\"items\":[{s}]}}",.{row}); defer a.free(one);
    const repeated: [129][]const u8 = @splat(row);
    const joined = try std.mem.join(a,",",&repeated); defer a.free(joined);
    const oversized = try std.fmt.allocPrint(a,"{{\"items\":[{s}]}}",.{joined}); defer a.free(oversized);
    for ([_]struct { operation: []const u8, args: []const u8, code: []const u8 }{
        .{ .operation = "merge_patch", .args = update_args, .code = "unsupported_operation" },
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
