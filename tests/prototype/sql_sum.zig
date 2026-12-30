//! Independent SQL SUM workflow; four publications including bootstrap/schema.
const std=@import("std");
const rural=@import("rural");
const a=std.testing.allocator;
const App=rural.service_application.Application;
const Reply=std.json.Parsed(std.json.Value);
const options: rural.database.Options=.{ .journal=.{ .max_payload=8192,.max_log_bytes=65536 },
    .state=.{ .max_receipts=1024,.max_records_per_branch=16,.max_mutations=16,.max_branches=2,.max_key_bytes=1024,.max_value_bytes=4096,.max_request_bytes=8192 } };
fn request(app:*App,id:u8,head:?u64,args:[]const u8,operation:[]const u8,principal:[]const u8) !Reply {
    const captured=try app.database.status();
    const expected=if(head) |h| try std.fmt.allocPrint(a,",\"expected_head\":\"{d}\",\"receipt_epoch\":\"{d}\"",.{h,captured.receipt_epoch}) else try a.dupe(u8,""); defer a.free(expected);
    const body=try std.fmt.allocPrint(a,"{{\"protocol\":\"{s}\",\"store_id\":\"{s}\",\"session_id\":\"{s}\",\"request_id\":\"{s}\",\"branch_id\":\"1\"{s},\"operation\":\"{s}\",\"arguments\":{s}}}",.{rural.product_contracts.protocol,std.fmt.bytesToHex(captured.store_id,.lower),std.fmt.bytesToHex(app.session_id,.lower),std.fmt.bytesToHex([_]u8{id} ** 16,.lower),expected,operation,args}); defer a.free(body);
    var arena=std.heap.ArenaAllocator.init(a); defer arena.deinit();
    const io=app.database.io;
    const raw=try App.dispatch(app,.{ .allocator=arena.allocator(),.io=io,.body=body,.route=if(head==null) .query else .command,.principal_id=principal,.can_write=true,
        .deadline=std.Io.Clock.Timestamp.now(io,.awake).addDuration(.{ .clock=.awake,.raw=.fromSeconds(10) }) });
    const reply=try std.json.parseFromSlice(std.json.Value,a,raw.body,.{ .allocate=.alloc_always });
    return reply;
}
fn cancel(_: ?*anyopaque) anyerror!void { return error.Canceled; }
fn ok(reply:Reply) !void {
    if(!reply.value.object.get("ok").?.bool) std.debug.print("SUM unexpected non-ok response request={s}\n",.{reply.value.object.get("request_id").?.string});
    try std.testing.expect(reply.value.object.get("ok").?.bool);
}
fn denied(reply:Reply,code:[]const u8) !void {
    if(reply.value.object.get("ok").?.bool) std.debug.print("SUM expected refusal {s}, observed success\n",.{code});
    try std.testing.expect(!reply.value.object.get("ok").?.bool);
    const observed=reply.value.object.get("error").?.object.get("code").?.string;
    if(!std.mem.eql(u8,code,observed)) std.debug.print("SUM expected refusal={s} observed={s}\n",.{code,observed});
    try std.testing.expectEqualStrings(code,observed);
    try std.testing.expect(reply.value.object.get("result")==null);
}
fn write(app:*App,id:u8,head:u64,operation:[]const u8,args:[]const u8) !void {
    const reply=try request(app,id,head,args,operation,"owner"); defer reply.deinit(); try ok(reply);
}

fn sqlReply(app:*App,text:[]const u8,principal:[]const u8) !Reply {
    const encoded=try std.json.Stringify.valueAlloc(a,text,.{}); defer a.free(encoded);
    const args=try std.fmt.allocPrint(a,"{{\"collection\":\"facts\",\"sql_version\":\"rural.sql-select/1\",\"sql\":{s}}}",.{encoded}); defer a.free(args);
    return request(app,90,null,args,"query",principal);
}
fn total(reply:Reply,expected:?[]const u8) !void {
    try ok(reply); const result=reply.value.object.get("result").?.object;
    try std.testing.expectEqual(@as(usize,2),result.count());
    try std.testing.expectEqualStrings("sum",result.get("aggregate").?.string);
    if(expected) |value| try std.testing.expectEqualStrings(value,result.get("sum").?.string)
    else try std.testing.expect(result.get("sum").?==.null);
}
test "SQL SUM actual workflow preserves ordinary column named sum and typed owner" {
    var tmp=std.testing.tmpDir(.{}); defer tmp.cleanup();
    var db=try rural.database.Database.open(a,std.testing.io,tmp.dir,"sql-sum",options); defer db.close();
    try rural.service_profile.bootstrap(&db);
    var app:App=.{ .database=&db,.session_id=.{1} ** 16 }; defer app.deinitLeases();
    try write(&app,1,0,"define_schema","{\"collection\":\"facts\",\"schema\":{\"format\":\"3\",\"id\":\"fact\",\"version\":\"1\",\"fields\":[{\"name\":\"name\",\"primitive\":\"string\",\"required\":true,\"unique\":true},{\"name\":\"sum\",\"primitive\":\"integer\",\"required\":true}]}}");
    app.maintained_index=.{ .collection="facts",.generation=7,.audit_limits=.{ .max_visited=16,.max_entries=128,.max_key_bytes=65536 } };
    try write(&app,2,3,"batch","{\"items\":[{\"operation\":\"create\",\"arguments\":{\"collection\":\"facts\",\"id\":\"a\",\"body\":{\"name\":\"a\",\"sum\":3}}},{\"operation\":\"create\",\"arguments\":{\"collection\":\"facts\",\"id\":\"b\",\"body\":{\"name\":\"b\",\"sum\":-2}}},{\"operation\":\"create\",\"arguments\":{\"collection\":\"facts\",\"id\":\"c\",\"body\":{\"name\":\"c\",\"sum\":0}}}]}");
    {
        const ordinary=try sqlReply(&app,"SELECT sum FROM facts WHERE sum >= 0 ORDER BY sum DESC","owner"); defer ordinary.deinit(); try ok(ordinary);
        const rows=ordinary.value.object.get("result").?.array.items;
        try std.testing.expectEqual(@as(usize,2),rows.len);
        try std.testing.expectEqualStrings("a",rows[0].object.get("id").?.string);
        try std.testing.expectEqualStrings("c",rows[1].object.get("id").?.string);
        try std.testing.expectEqual(@as(i64,3),try rural.query_plan.integerValue(rows[0].object.get("body").?.object.get("sum").?));
        try std.testing.expectEqual(@as(i64,0),try rural.query_plan.integerValue(rows[1].object.get("body").?.object.get("sum").?));
        const count=try sqlReply(&app,"SELECT COUNT(*) FROM facts","owner"); defer count.deinit(); try ok(count);
        try std.testing.expectEqualStrings("3",count.value.object.get("result").?.object.get("count").?.string);
        const typed=try request(&app,91,null,"{\"collection\":\"facts\",\"aggregate\":{\"operator\":\"sum\",\"field\":\"sum\"}}","query","owner"); defer typed.deinit(); try total(typed,"1");
    }
    const selected=try sqlReply(&app,"SELECT SUM(sum) FROM facts","owner"); defer selected.deinit();
    if(!selected.value.object.get("ok").?.bool) {
        try denied(selected,"unsupported_operation");
        try std.testing.expectEqual(@as(u64,4),(try db.status()).sequence);
        return error.SqlSumNotSupported;
    }
    try total(selected,"1");
    for([_]struct{sql:[]const u8,value:?[]const u8}{
        .{ .sql="select sum(sum) from facts where sum < 0",.value="-2" },
        .{ .sql="SELECT SUM(sum) FROM facts WHERE sum = 0",.value="0" },
        .{ .sql="SELECT SUM(sum) FROM facts WHERE name = 'absent'",.value=null },
    }) |item| { const reply=try sqlReply(&app,item.sql,"owner"); defer reply.deinit(); try total(reply,item.value); }
    for([_] []const u8{"SELECT SUM(*) FROM facts","SELECT SUM(sum) FROM facts ORDER BY sum","SELECT SUM(sum) FROM facts LIMIT 1","SELECT SUM(sum) FROM other"}) |text| {
        const reply=try sqlReply(&app,text,"owner"); defer reply.deinit(); try denied(reply,"invalid_request");
    }
    const incompatible=try sqlReply(&app,"SELECT SUM(name) FROM facts","owner"); defer incompatible.deinit(); try denied(incompatible,"unsupported_operation");
    const stranger=try sqlReply(&app,"SELECT SUM(sum) FROM facts","stranger"); defer stranger.deinit(); try denied(stranger,"forbidden");
    app.maintained_index=null;
    const unready=try sqlReply(&app,"SELECT SUM(sum) FROM facts","owner"); defer unready.deinit(); try denied(unready,"index_not_ready");
    app.maintained_index=.{ .collection="facts",.generation=7,.audit_limits=.{ .max_visited=16,.max_entries=128,.max_key_bytes=65536 } };
    db.close(); db=try rural.database.Database.open(a,std.testing.io,tmp.dir,"sql-sum",options); app.database=&db;
    const reopened=try sqlReply(&app,"SELECT SUM(sum) FROM facts","owner"); defer reopened.deinit(); try total(reopened,"1");
    try std.testing.expectEqual(@as(u64,4),(try db.status()).sequence);
    try std.testing.expectEqual(@as(u64,4),(try db.branchInfo(1,(try db.status()).context)).head);
}

const strict:rural.document_schema.Definition=.{ .id="fact",.version=1,.fields=&.{
    .{ .name="sum",.primitive=.integer,.required=true },.{ .name="name",.primitive=.string,.required=true } } };
fn allocationSum(allocator:std.mem.Allocator,attempts:*usize) !void {
    attempts.*+=1;
    if(attempts.*>32) return error.AllocationOracleBudget;
    var owned=try rural.sql_select.lower(allocator,.{ .sql="SELECT SUM(sum) FROM facts WHERE name = 'it''s'",.version="rural.sql-select/1",.collection="facts",.branch_id=1 },&strict,.{});
    defer owned.deinit();
    try std.testing.expectEqualStrings("sum",owned.plan.aggregate_field.?);
    try std.testing.expectEqualStrings("it's",owned.plan.predicates[0].compare.value.string);
}
test "SQL SUM contextual grammar schema owned lifetime and bounded allocation" {
    const frontend=rural.sql_select;
    for([_]struct{text:[]const u8,err:anyerror}{
        .{ .text="SELECT SUM(*) FROM facts",.err=error.InvalidSql },
        .{ .text="SELECT SUM(sum, sum) FROM facts",.err=error.InvalidSql },
        .{ .text="SELECT SUM(sum) FROM facts LIMIT 1",.err=error.InvalidSql },
        .{ .text="SELECT SUM(sum) FROM facts ORDER BY sum",.err=error.InvalidSql },
        .{ .text="SELECT SUM(name) FROM facts",.err=error.UnsupportedSqlSemantics },
        .{ .text="SELECT SUM(missing) FROM facts",.err=error.UnsupportedSqlSemantics },
        .{ .text="SELECT SUM(sum) FROM facts WHERE sum = 9223372036854775808",.err=error.UnsupportedNumber },
        .{ .text="SELECT SUM(sum) FROM facts WHERE sum = -9223372036854775809",.err=error.UnsupportedNumber },
    }) |item| try std.testing.expectError(item.err,frontend.lower(a,.{ .sql=item.text,.version="rural.sql-select/1",.collection="facts",.branch_id=1 },&strict,.{}));
    const optional:rural.document_schema.Definition=.{ .id="optional",.version=1,.fields=&.{.{ .name="sum",.primitive=.integer }} };
    const nullable:rural.document_schema.Definition=.{ .id="nullable",.version=1,.fields=&.{.{ .name="sum",.primitive=.integer,.required=true,.nullable=true }} };
    for([_]*const rural.document_schema.Definition{&optional,&nullable}) |definition|
        try std.testing.expectError(error.UnsupportedSqlSemantics,frontend.lower(a,.{ .sql="SELECT SUM(sum) FROM facts",.version="rural.sql-select/1",.collection="facts",.branch_id=1 },definition,.{}));
    try std.testing.expectError(error.LimitExceeded,frontend.lower(a,.{ .sql="SELECT SUM(sum) FROM facts",.version="rural.sql-select/1",.collection="facts",.branch_id=1 },&strict,.{ .max_tokens=2 }));
    // Independent literal ordinary Plan preserves column sum and old hash domain.
    var ordinary=try frontend.lower(a,.{ .sql="SELECT sum, name FROM facts WHERE sum >= 0 ORDER BY sum DESC LIMIT 2",.version="rural.sql-select/1",.collection="facts",.branch_id=1 },&strict,.{}); defer ordinary.deinit();
    const reference:rural.query_plan.Plan=.{ .branch_id=1,.collection="facts",.projection=&.{"sum","name"},.predicates=&.{.{ .compare=.{ .field="sum",.operator=.gte,.value=.{ .integer=0 } } }},.sort=.{ .field="sum",.descending=true },.limit=2 };
    try std.testing.expectEqualSlices(u8,&rural.query_plan.hash(reference),&rural.query_plan.hash(ordinary.plan));
    try std.testing.expect(ordinary.plan.aggregate==null);
    var text="SELECT SUM(sum) FROM facts WHERE name = 'it''s'".*;
    var scope="facts".*;
    var name="sum".*;
    const temporary:rural.document_schema.Definition=.{ .id="temporary",.version=1,.fields=&.{.{ .name=&name,.primitive=.integer,.required=true },.{ .name="name",.primitive=.string,.required=true }} };
    var owned=try frontend.lower(a,.{ .sql=&text,.version="rural.sql-select/1",.collection=&scope,.branch_id=1 },&temporary,.{}); defer owned.deinit();
    @memset(&text,'x'); @memset(&scope,'x'); @memset(&name,'x');
    try std.testing.expectEqualStrings("facts",owned.plan.collection);
    try std.testing.expectEqualStrings("sum",owned.plan.aggregate_field.?);
    try std.testing.expectEqualStrings("name",owned.plan.predicates[0].compare.field);
    try std.testing.expectEqualStrings("it's",owned.plan.predicates[0].compare.value.string);
    try std.testing.expectEqual(@as(usize,0),owned.plan.limit);
    try std.testing.expect(owned.plan.aggregate==.sum);
    var attempts:usize=0;
    try std.testing.checkAllAllocationFailures(a,allocationSum,.{&attempts});
    try std.testing.expect(attempts>1 and attempts<=32);
}
