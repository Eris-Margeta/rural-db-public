const std = @import("std");
const rural = @import("rural");
const a = std.testing.allocator;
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

const schema_args = "{\"collection\":\"items\",\"schema\":{\"format\":\"3\",\"id\":\"batch\",\"version\":\"1\",\"fields\":[{\"name\":\"rank\",\"primitive\":\"integer\",\"required\":true,\"unique\":true},{\"name\":\"id\",\"primitive\":\"string\",\"required\":true},{\"name\":\"document_id\",\"primitive\":\"string\",\"required\":true}]}}";
const tomb_args = "{\"items\":[{\"operation\":\"create\",\"arguments\":{\"collection\":\"items\",\"id\":\"first\",\"sql\":\"INSERT INTO items (rank,id,document_id) VALUES (1,'other','other')\",\"sql_version\":\"rural.sql-insert/1\"}},{\"operation\":\"merge_patch\",\"arguments\":{\"collection\":\"items\",\"id\":\"first\",\"sql\":\"UPDATE items SET rank=2,id='body-id',document_id='body-doc' WHERE DOCUMENT_ID()='first'\",\"sql_version\":\"rural.sql-update-id/1\",\"expected_revision\":\"1\"}},{\"operation\":\"delete\",\"arguments\":{\"collection\":\"items\",\"id\":\"first\",\"sql\":\"DELETE FROM items WHERE DOCUMENT_ID()='first'\",\"sql_version\":\"rural.sql-delete-id/1\",\"expected_revision\":\"2\"}}],\"sql_batch_version\":\"rural.sql-batch-dml/1\"}";
const live_args = "{\"items\":[{\"operation\":\"create\",\"arguments\":{\"collection\":\"items\",\"id\":\"second\",\"sql\":\"INSERT INTO items (rank,id,document_id) VALUES (4,'first','first')\",\"sql_version\":\"rural.sql-insert/1\"}},{\"operation\":\"merge_patch\",\"arguments\":{\"collection\":\"items\",\"id\":\"second\",\"sql\":\"UPDATE items SET rank=5 WHERE DOCUMENT_ID()='second'\",\"sql_version\":\"rural.sql-update-id/1\",\"expected_revision\":\"1\"}}],\"sql_batch_version\":\"rural.sql-batch-dml/1\"}";
const late_args = "{\"items\":[{\"operation\":\"create\",\"arguments\":{\"collection\":\"items\",\"id\":\"early\",\"sql\":\"INSERT INTO items (rank,id,document_id) VALUES (3,'e','e')\",\"sql_version\":\"rural.sql-insert/1\"}},{\"operation\":\"create\",\"arguments\":{\"collection\":\"items\",\"id\":\"late\",\"sql\":\"INSERT INTO items (rank,id,document_id) VALUES (5,'l','l')\",\"sql_version\":\"rural.sql-insert/1\"}}],\"sql_batch_version\":\"rural.sql-batch-dml/1\"}";
const legacy_args = "{\"items\":[{\"operation\":\"create\",\"arguments\":{\"collection\":\"items\",\"id\":\"legacy\",\"body\":{\"rank\":8,\"id\":\"second\",\"document_id\":\"second\"}}},{\"operation\":\"merge_patch\",\"arguments\":{\"collection\":\"items\",\"id\":\"legacy\",\"expected_revision\":\"1\",\"set\":{\"rank\":9}}}]}";
fn maintained() rural.documents.MaintainedIndex { return .{ .collection="items", .generation=7, .equality_fields=&.{"rank"} }; }
fn assertUnchanged(app: *rural.service_application.Application, before: rural.database.Status, head: u64, saved: Inventory, dir: std.Io.Dir) !void {
    const now=try app.database.status();
    try std.testing.expectEqual(before.sequence,now.sequence); try std.testing.expectEqual(before.receipts,now.receipts);
    try std.testing.expectEqual(head,(try app.database.branchInfo(1,now.context)).head);
    try std.testing.expectEqual(@as(usize,0),app.index_proofs.active); try saved.unchanged(dir);
}
fn expectMissing(db: *rural.database.Database, id: []const u8) !void {
    const found=try rural.documents.get(a,db,1,"items",id); defer if(found) |bytes| a.free(bytes);
    try std.testing.expect(found==null);
}
fn expectDocument(db: *rural.database.Database, id: []const u8, revision: u64, rank: i64, body_id: []const u8, body_document_id: []const u8, deleted: bool) !void {
    var snapshot=try db.snapshot(1,(try db.status()).context); defer snapshot.deinit();
    const key=try rural.document.key(a,"items",id); defer a.free(key);
    var arena=std.heap.ArenaAllocator.init(a); defer arena.deinit();
    const decoded=try rural.document.decode(arena.allocator(),snapshot.get(key).?);
    try std.testing.expectEqual(revision,decoded.header.revision); try std.testing.expectEqual(deleted,decoded.header.deleted);
    try std.testing.expectEqualStrings(id,decoded.header.id);
    try std.testing.expectEqual(rank,try rural.document_schema.integerValue(decoded.body.object.get("rank").?));
    try std.testing.expectEqualStrings(body_id,decoded.body.object.get("id").?.string);
    try std.testing.expectEqualStrings(body_document_id,decoded.body.object.get("document_id").?.string);
}
test "authenticated SQL DML batch stages ordered live and tombstone effects with one immutable receipt" {
    var tmp=std.testing.tmpDir(.{}); defer tmp.cleanup();
    const options:rural.database.Options=.{ .journal=.{ .max_payload=16384,.max_log_bytes=1024*1024 },
        .state=.{ .max_receipts=1024,.max_mutations=16,.max_records_per_branch=16,.max_branches=2,.max_key_bytes=1024,.max_value_bytes=4096,.max_request_bytes=16384 } };
    var db=try rural.database.Database.open(a,std.testing.io,tmp.dir,"batch",options);
    var db_live=true; defer if(db_live) db.close(); try rural.service_profile.bootstrap(&db);
    var app:rural.service_application.Application=.{ .database=&db,.session_id=.{71} ** 16,.maintained_index=maintained() }; defer app.deinitLeases();
    { const reply=try send(&app,1,"define_schema",schema_args); defer reply.deinit(); try std.testing.expect(reply.value.object.get("ok").?.bool); }
    const before=try db.status(); const head=(try db.branchInfo(1,before.context)).head;
    const original=try envelope(&app,2,before.store_id,app.session_id,"batch",tomb_args); defer a.free(original);
    const committed=try dispatch(&app,original); defer committed.deinit(); try std.testing.expect(committed.value.object.get("ok").?.bool);
    try std.testing.expect(!committed.value.object.get("result").?.object.get("replayed").?.bool);
    const receipt=try std.json.Stringify.valueAlloc(a,committed.value.object.get("receipt").?,.{}); defer a.free(receipt);
    const after=try db.status(); try std.testing.expectEqual(before.sequence+1,after.sequence); try std.testing.expectEqual(before.receipts+1,after.receipts);
    try std.testing.expectEqual(head+1,(try db.branchInfo(1,after.context)).head);
    try expectDocument(&db,"first",3,2,"body-id","body-doc",true);
    try expectMissing(&db,"first");
    { var snapshot=try db.snapshot(1,after.context); defer snapshot.deinit();
      try std.testing.expectEqual(@as(usize,2),snapshot.count());
      for([_]i64{1,2}) |rank| {
        const unique=try rural.document_index.secondary.generationEntryKey(a,7,"items","rank",.{ .integer=rank },"first"); defer a.free(unique);
        const equality=try rural.document_index.secondary.equalityEntryKey(a,7,"items","rank",.{ .integer=rank },"first"); defer a.free(equality);
        try std.testing.expect(snapshot.get(unique)==null and snapshot.get(equality)==null);
      }
    }
    { const reply=try send(&app,3,"batch",live_args); defer reply.deinit(); try std.testing.expect(reply.value.object.get("ok").?.bool); }
    try expectDocument(&db,"second",2,5,"first","first",false);
    { const reply=try send(&app,4,"batch",legacy_args); defer reply.deinit(); try std.testing.expect(reply.value.object.get("ok").?.bool); }
    try expectDocument(&db,"legacy",2,9,"second","second",false);
    var dir=try tmp.dir.openDir(std.testing.io,"batch",.{ .iterate=true }); defer dir.close(std.testing.io);
    const stable=try db.status(); const stable_head=(try db.branchInfo(1,stable.context)).head; const saved=try Inventory.capture(dir);
    { const reply=try send(&app,5,"batch",late_args); defer reply.deinit(); try refused(reply,"unique_violation"); try assertUnchanged(&app,stable,stable_head,saved,dir); }
    try expectMissing(&db,"early");
    try expectMissing(&db,"late");
    const changed=try a.dupe(u8,original); defer a.free(changed);
    const spelling=std.mem.indexOf(u8,changed,"INSERT INTO").?; @memcpy(changed[spelling..spelling+11],"insert into");
    { const reply=try dispatch(&app,changed); defer reply.deinit(); try refused(reply,"idempotency_conflict"); try assertUnchanged(&app,stable,stable_head,saved,dir); }
    app.deinitLeases(); try db.closeChecked(); db_live=false;
    db=try rural.database.Database.open(a,std.testing.io,tmp.dir,"batch",options); db_live=true;
    const reopened=try db.status(); const reopened_head=(try db.branchInfo(1,reopened.context)).head; const reopened_files=try Inventory.capture(dir);
    const replay=try dispatch(&app,original); defer replay.deinit(); try std.testing.expect(replay.value.object.get("ok").?.bool);
    try std.testing.expect(replay.value.object.get("result").?.object.get("replayed").?.bool);
    const replay_receipt=try std.json.Stringify.valueAlloc(a,replay.value.object.get("receipt").?,.{}); defer a.free(replay_receipt);
    try std.testing.expectEqualStrings(receipt,replay_receipt); try assertUnchanged(&app,reopened,reopened_head,reopened_files,dir);
    try expectDocument(&db,"first",3,2,"body-id","body-doc",true); try expectDocument(&db,"second",2,5,"first","first",false);
}

test "SQL DML batch refuses malformed marked and legacy nesting without partial effects" {
    var tmp=std.testing.tmpDir(.{}); defer tmp.cleanup();
    var db=try rural.database.Database.open(a,std.testing.io,tmp.dir,"refusal",.{ .journal=.{ .max_payload=16384,.max_log_bytes=1024*1024 }, .state=.{ .max_receipts=1024,.max_mutations=16,.max_records_per_branch=16,.max_branches=2,.max_request_bytes=16384,.max_value_bytes=4096 } });
    defer db.close(); try rural.service_profile.bootstrap(&db);
    var app:rural.service_application.Application=.{ .database=&db,.session_id=.{72} ** 16,.maintained_index=maintained() }; defer app.deinitLeases();
    { const reply=try send(&app,1,"define_schema",schema_args); defer reply.deinit(); try std.testing.expect(reply.value.object.get("ok").?.bool); }
    var dir=try tmp.dir.openDir(std.testing.io,"refusal",.{ .iterate=true }); defer dir.close(std.testing.io);
    const before=try db.status(); const head=(try db.branchInfo(1,before.context)).head; const saved=try Inventory.capture(dir);
    for([_]struct { args:[]const u8,code:[]const u8 }{
        .{ .args="{\"sql_batch_version\": \"rural.sql-batch-dml/1\"}", .code="invalid_request" },
        .{ .args="{\"sql_batch_version\":\"rural.sql-batch-dml/1\",\"items\":[]}", .code="limit_exceeded" },
        .{ .args="{\"sql_batch_version\":\"rural.sql-batch-dml/1\",\"items\":{}}", .code="limit_exceeded" },
        .{ .args="{\"sql_batch_version\":\"other\",\"items\":[{\"operation\": \"create\", \"arguments\": {\"collection\": \"items\", \"id\": \"new\", \"sql_version\": \"rural.sql-insert/1\", \"sql\": \"INSERT INTO items (rank,id,document_id) VALUES (10,'x','x')\"}}]}", .code="unsupported_format" },
        .{ .args="{\"sql_batch_version\":1,\"items\":[{\"operation\": \"create\", \"arguments\": {\"collection\": \"items\", \"id\": \"new\", \"sql_version\": \"rural.sql-insert/1\", \"sql\": \"INSERT INTO items (rank,id,document_id) VALUES (10,'x','x')\"}}]}", .code="unsupported_format" },
        .{ .args="{\"sql_batch_version\":\"rural.sql-batch-dml/1\",\"items\":[{\"operation\":\"create\",\"arguments\":{\"collection\":\"items\",\"id\":\"typed\",\"body\":{\"rank\":11,\"id\":\"x\",\"document_id\":\"x\"}}}]}", .code="invalid_request" },
        .{ .args="{\"sql_batch_version\":\"rural.sql-batch-dml/1\",\"items\":[{\"operation\":\"create\",\"arguments\":{\"collection\":\"items\",\"id\":\"new\",\"sql_version\":\"rural.sql-insert/1\",\"sql\":\"INSERT INTO items (rank,id,document_id) VALUES (10,'x','x')\"}},{\"operation\":\"create\",\"arguments\":{\"collection\":\"items\",\"id\":\"typed\",\"body\":{\"rank\":11,\"id\":\"x\",\"document_id\":\"x\"}}}]}", .code="invalid_request" },
        .{ .args="{\"sql_batch_version\":\"rural.sql-batch-dml/1\",\"items\":[{\"operation\":\"replace\",\"arguments\":{\"collection\":\"items\",\"id\":\"new\",\"sql_version\":\"rural.sql-insert/1\",\"sql\":\"INSERT INTO items (rank,id,document_id) VALUES (10,'x','x')\"}}]}", .code="unsupported_operation" },
        .{ .args="{\"sql_batch_version\":\"rural.sql-batch-dml/1\",\"items\":[{\"operation\":\"merge_patch\",\"arguments\":{\"collection\":\"items\",\"id\":\"first\",\"sql_version\":\"rural.sql-update-id/1\",\"sql\":\"UPDATE items SET rank=2 WHERE DOCUMENT_ID()='first'\"}}]}", .code="invalid_request" },
        .{ .args="{\"items\":[{\"operation\":\"create\",\"arguments\":{\"collection\":\"items\",\"id\":\"new\",\"sql_version\":\"rural.sql-insert/1\",\"sql\":\"INSERT INTO items (rank,id,document_id) VALUES (10,'x','x')\"}}]}", .code="invalid_request" },
        .{ .args="{\"sql_batch_version\":\"rural.sql-batch-dml/1\",\"items\":[{\"operation\":\"create\",\"arguments\":{\"collection\":\"items\",\"id\":\"new\",\"sql_version\":\"rural.sql-insert/1\",\"sql\":\"INSERT INTO items (rank,id,document_id) VALUES (10,'x','x')\"}},{\"operation\":\"create\",\"arguments\":{\"collection\":\"items\",\"id\":\"bad\",\"sql_version\":\"rural.sql-insert/1\",\"sql\":\"INSERT malformed\"}}]}", .code="invalid_request" },
    },0..) |item,index| {
        const reply=try send(&app,@intCast(20+index),"batch",item.args); defer reply.deinit(); try refused(reply,item.code);
        try assertUnchanged(&app,before,head,saved,dir);
    }
    try expectMissing(&db,"new");
    try expectMissing(&db,"bad");
    { const reply=try send(&app,50,"batch",live_args); defer reply.deinit(); try std.testing.expect(reply.value.object.get("ok").?.bool); }
    try expectDocument(&db,"second",2,5,"first","first",false);
}

test "native SQL DML batch marker alltyped and oversized envelopes refuse before index ownership" {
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
    const row = "{\"operation\":\"create\",\"arguments\":{\"collection\":\"items\",\"id\":\"typed\",\"body\":{\"rank\":11,\"id\":\"x\",\"document_id\":\"x\"}}}";
    const one=try std.fmt.allocPrint(a,"{{\"sql_batch_version\":\"rural.sql-batch-dml/1\",\"items\":[{s}]}}",.{row}); defer a.free(one);
    const repeated:[129][]const u8=@splat(row); const joined=try std.mem.join(a,",",&repeated); defer a.free(joined);
    const oversized=try std.fmt.allocPrint(a,"{{\"sql_batch_version\":\"wrong\",\"items\":[{s}]}}",.{joined}); defer a.free(oversized);
    for ([_]struct { operation: []const u8, args: []const u8, code: []const u8 }{
        .{ .operation = "batch", .args = tomb_args, .code = "unsupported_operation" },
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
