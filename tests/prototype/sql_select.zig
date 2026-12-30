//! Independent bounded SQL consumer; six native publications, no SQL driver claim.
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
    if(!reply.value.object.get("ok").?.bool) std.debug.print("SQL unexpected non-ok response request={s}\n",.{reply.value.object.get("request_id").?.string});
    try std.testing.expect(reply.value.object.get("ok").?.bool);
}
fn denied(reply:Reply,code:[]const u8) !void {
    if(reply.value.object.get("ok").?.bool) std.debug.print("SQL expected refusal {s}, observed success\n",.{code});
    try std.testing.expect(!reply.value.object.get("ok").?.bool);
    const observed=reply.value.object.get("error").?.object.get("code").?.string;
    if(!std.mem.eql(u8,code,observed)) std.debug.print("SQL expected refusal={s} observed={s}\n",.{code,observed});
    try std.testing.expectEqualStrings(code,observed);
    try std.testing.expect(reply.value.object.get("result")==null);
}
fn write(app:*App,id:u8,head:u64,operation:[]const u8,args:[]const u8) !void {
    const reply=try request(app,id,head,args,operation,"owner"); defer reply.deinit(); try ok(reply);
}
fn membershipMatches(rows:[]const std.json.Value,expected:[]const []const u8) bool {
    if(rows.len!=expected.len) return false;
    for(rows,expected) |row,id| if(!std.mem.eql(u8,id,row.object.get("id").?.string)) return false;
    return true;
}
fn membership(app:*App,expected:[]const []const u8) !void {
    const reply=try request(app,100,null,"{\"collection\":\"facts\"}","query","owner"); defer reply.deinit(); try ok(reply);
    const rows=reply.value.object.get("result").?.array.items;
    if(!membershipMatches(rows,expected)) {
        std.debug.print("SQL membership expected={d} observed={d} IDs:",.{expected.len,rows.len});
        for(rows) |row| std.debug.print(" {s}",.{row.object.get("id").?.string});
        std.debug.print("\n",.{});
    }
    try std.testing.expect(membershipMatches(rows,expected));
    const wrong: []const []const u8=if(expected.len==3) &.{"a","b","wrong"} else &.{"a","wrong"};
    try std.testing.expect(!membershipMatches(rows,wrong));
    try std.testing.expect(!membershipMatches(rows,&.{"a"}));
}

fn integerLiteral(value:std.json.Value,expected:i64) !void {
    try std.testing.expect(value==.integer);
    try std.testing.expectEqual(expected,value.integer);
}
fn sql(app:*App,text:[]const u8,expected:[]const []const u8) !Reply {
    const encoded=try std.json.Stringify.valueAlloc(a,text,.{}); defer a.free(encoded);
    const args=try std.fmt.allocPrint(a,"{{\"collection\":\"facts\",\"sql_version\":\"rural.sql-select/1\",\"sql\":{s}}}",.{encoded}); defer a.free(args);
    const reply=try request(app,110,null,args,"query","owner"); errdefer reply.deinit(); try ok(reply);
    try std.testing.expectEqualStrings(&std.fmt.bytesToHex([_]u8{110} ** 16,.lower),reply.value.object.get("request_id").?.string);
    try std.testing.expect(membershipMatches(reply.value.object.get("result").?.array.items,expected));
    return reply;
}
fn sqlCount(app:*App,text:[]const u8,expected:[]const u8) !void {
    const encoded=try std.json.Stringify.valueAlloc(a,text,.{}); defer a.free(encoded);
    const args=try std.fmt.allocPrint(a,"{{\"collection\":\"facts\",\"sql_version\":\"rural.sql-select/1\",\"sql\":{s}}}",.{encoded}); defer a.free(args);
    const reply=try request(app,111,null,args,"query","owner"); defer reply.deinit(); try ok(reply);
    const result=reply.value.object.get("result").?.object;
    try std.testing.expectEqualStrings("count",result.get("aggregate").?.string);
    try std.testing.expectEqualStrings(expected,result.get("count").?.string);
    try std.testing.expectEqual(@as(usize,2),result.count());
}

test "SQL actual authorized SELECT lowers to canonical literal row and count results" {
    var tmp=std.testing.tmpDir(.{}); defer tmp.cleanup();
    var db=try rural.database.Database.open(a,std.testing.io,tmp.dir,"sql",options); defer db.close();
    try rural.service_profile.bootstrap(&db);
    var app:App=.{ .database=&db,.session_id=.{1} ** 16 }; defer app.deinitLeases();
    try write(&app,1,0,"define_schema","{\"collection\":\"facts\",\"schema\":{\"format\":\"3\",\"id\":\"fact\",\"version\":\"1\",\"fields\":[{\"name\":\"name\",\"primitive\":\"string\",\"required\":true,\"unique\":true},{\"name\":\"n\",\"primitive\":\"integer\",\"required\":true},{\"name\":\"active\",\"primitive\":\"boolean\",\"required\":true}]}}");
    if(comptime @hasField(App,"maintained_index")) app.maintained_index=.{ .collection="facts",.generation=7,.audit_limits=.{ .max_visited=16,.max_entries=128,.max_key_bytes=65536 } };
    try write(&app,2,3,"create","{\"collection\":\"facts\",\"id\":\"a\",\"body\":{\"name\":\"alpha\",\"n\":1,\"active\":true}}");
    try write(&app,3,4,"create","{\"collection\":\"facts\",\"id\":\"b\",\"body\":{\"name\":\"beta\",\"n\":2,\"active\":false}}");
    try write(&app,4,5,"create","{\"collection\":\"facts\",\"id\":\"c\",\"body\":{\"name\":\"it's\",\"n\":3,\"active\":true}}");
    try membership(&app,&.{"a","b","c"});
    if(comptime !@hasDecl(rural,"sql_select")) {
        const absent=try request(&app,110,null,"{\"collection\":\"facts\",\"sql_version\":\"rural.sql-select/1\",\"sql\":\"SELECT * FROM facts\"}","query","owner"); defer absent.deinit();
        try denied(absent,"invalid_request");
        return error.SqlNotSupported;
    }
    if(comptime @hasDecl(rural,"sql_select")) {
        var all=try sql(&app,"SELECT * FROM facts;",&.{"a","b","c"}); defer all.deinit();
        const all_rows=all.value.object.get("result").?.array.items;
        try std.testing.expectEqualStrings("alpha",all_rows[0].object.get("body").?.object.get("name").?.string);
        try integerLiteral(all_rows[0].object.get("body").?.object.get("n").?,1);
        try std.testing.expect(all_rows[0].object.get("body").?.object.get("active").?.bool);
        var selected=try sql(&app,"SELECT n FROM facts ORDER BY n DESC LIMIT 2",&.{"c","b"}); defer selected.deinit();
        const rows=selected.value.object.get("result").?.array.items;
        try std.testing.expectEqual(@as(usize,1),rows[0].object.get("body").?.object.count());
        try integerLiteral(rows[0].object.get("body").?.object.get("n").?,3);
        try integerLiteral(rows[1].object.get("body").?.object.get("n").?,2);
        var conjunction=try sql(&app,"SELECT name FROM facts WHERE active = TRUE AND n >= 2",&.{"c"}); defer conjunction.deinit();
        try std.testing.expectEqualStrings("it's",conjunction.value.object.get("result").?.array.items[0].object.get("body").?.object.get("name").?.string);
        var escaped=try sql(&app,"select name from facts where name = 'it''s'",&.{"c"}); defer escaped.deinit();
        var empty=try sql(&app,"SELECT name FROM facts WHERE n < -1",&.{}); defer empty.deinit();
        try sqlCount(&app,"SELECT COUNT(*) FROM facts WHERE n > 1","2");
        try sqlCount(&app,"SELECT COUNT(*) FROM facts WHERE name = 'absent'","0");
        var root=try db.snapshot(1,(try db.status()).context); defer root.deinit();
        // Independent typed plan uses fixed literals, never SQL parser output.
        const plan:rural.query_plan.Plan=.{ .branch_id=1,.collection="facts",.projection=&.{"n"},.sort=.{ .field="n",.descending=true },.limit=2 };
        var reference=try rural.query_execute.run(a,&root,plan,.{ .max_visited=16 }); defer rural.query_execute.deinitResults(a,&reference);
        try std.testing.expectEqual(@as(usize,2),reference.items.len);
        try std.testing.expectEqualStrings("c",reference.items[0].id);
        try std.testing.expectEqualStrings("b",reference.items[1].id);
        for([_]struct{args:[]const u8,code:[]const u8}{
            .{ .args="{\"collection\":\"facts\",\"sql_version\":\"future\",\"sql\":\"SELECT * FROM facts\"}",.code="unsupported_format" },
            .{ .args="{\"collection\":\"facts\",\"sql_version\":\"rural.sql-select/1\",\"sql\":\"SELECT * FROM other\"}",.code="invalid_request" },
            .{ .args="{\"collection\":\"facts\",\"sql_version\":\"rural.sql-select/1\",\"sql\":\"SELECT * FROM facts\",\"limit\":\"1\"}",.code="invalid_request" },
            .{ .args="{\"collection\":\"facts\",\"sql_version\":\"rural.sql-select/1\",\"sql\":\"SELECT name FROM facts WHERE n = NULL\"}",.code="unsupported_operation" },
        }) |item| {
            const refused=try request(&app,112,null,item.args,"query","owner"); defer refused.deinit(); try denied(refused,item.code);
        }
        const private=try request(&app,113,null,"{\"collection\":\"facts\",\"sql_version\":\"rural.sql-select/1\",\"sql\":\"SELECT * FROM facts\"}","query","stranger"); defer private.deinit(); try denied(private,"forbidden");
        app.maintained_index=null;
        const unready=try request(&app,114,null,"{\"collection\":\"facts\",\"sql_version\":\"rural.sql-select/1\",\"sql\":\"SELECT * FROM facts\"}","query","owner"); defer unready.deinit(); try denied(unready,"index_not_ready");
        try std.testing.expectEqual(@as(u64,6),(try db.status()).sequence);
        try std.testing.expectEqual(@as(u64,6),(try db.branchInfo(1,(try db.status()).context)).head);
    }
}

const strict:rural.document_schema.Definition=.{ .id="fact",.version=1,.fields=&.{
    .{ .name="name",.primitive=.string,.required=true },.{ .name="n",.primitive=.integer,.required=true },.{ .name="active",.primitive=.boolean,.required=true } } };
test "SQL pure parser refuses invalid statements and unsupported column semantics" {
    if(comptime @hasDecl(rural,"sql_select")) {
        const frontend=rural.sql_select;
        for([_]struct{text:[]const u8,err:anyerror}{
            .{ .text="SELECT name FROM facts; SELECT n FROM facts",.err=error.InvalidSql },
            .{ .text="SELECT name FROM facts WHERE n = 1.5",.err=error.InvalidSql },
            .{ .text="SELECT name FROM facts WHERE name = 'open",.err=error.InvalidSql },
            .{ .text="SELECT name FROM facts LIMIT 0",.err=error.LimitExceeded },
            .{ .text="SELECT name FROM facts WHERE n = 9223372036854775808",.err=error.UnsupportedNumber },
            .{ .text="SELECT name FROM facts WHERE n = -9223372036854775809",.err=error.UnsupportedNumber },
        }) |item| try std.testing.expectError(item.err,frontend.lower(a,.{ .sql=item.text,.version="rural.sql-select/1",.collection="facts",.branch_id=1 },&strict,.{}));
        const optional:rural.document_schema.Definition=.{ .id="optional",.version=1,.fields=&.{.{ .name="name",.primitive=.string,.nullable=true }} };
        try std.testing.expectError(error.UnsupportedSqlSemantics,frontend.lower(a,.{ .sql="SELECT name FROM facts",.version="rural.sql-select/1",.collection="facts",.branch_id=1 },&optional,.{}));
        try std.testing.expectError(error.UnsupportedSqlSemantics,frontend.lower(a,.{ .sql="SELECT n FROM facts WHERE n = '1'",.version="rural.sql-select/1",.collection="facts",.branch_id=1 },&strict,.{}));
        try std.testing.expectError(error.LimitExceeded,frontend.lower(a,.{ .sql="SELECT name FROM facts",.version="rural.sql-select/1",.collection="facts",.branch_id=1 },&strict,.{ .max_sql_bytes=4 }));
    }
}

fn allocationParse(allocator:std.mem.Allocator,attempts:*usize) !void {
    attempts.*+=1;
    if(attempts.*>32) return error.AllocationOracleBudget;
    if(comptime @hasDecl(rural,"sql_select")) {
        var owned=try rural.sql_select.lower(allocator,.{ .sql="SELECT name FROM facts WHERE name = 'it''s'",.version="rural.sql-select/1",.collection="facts",.branch_id=1 },&strict,.{});
        defer owned.deinit();
        try std.testing.expectEqualStrings("facts",owned.plan.collection);
        try std.testing.expectEqualStrings("it's",owned.plan.predicates[0].compare.value.string);
    }
}
test "SQL bounded lexer exact integer and owned plan allocation corpus" {
    if(comptime @hasDecl(rural,"sql_select")) {
        const frontend=rural.sql_select;
        const malformed=[_]u8{0xff};
        try std.testing.expectError(error.InvalidSql,frontend.lower(a,.{ .sql=&malformed,.version="rural.sql-select/1",.collection="facts",.branch_id=1 },&strict,.{}));
        for([_]frontend.Limits{.{ .max_tokens=2 },.{ .max_projection=0 }}) |limits|
            try std.testing.expectError(error.LimitExceeded,frontend.lower(a,.{ .sql="SELECT name FROM facts",.version="rural.sql-select/1",.collection="facts",.branch_id=1 },&strict,limits));
        try std.testing.expectError(error.LimitExceeded,frontend.lower(a,.{ .sql="SELECT name FROM facts WHERE n = 1",.version="rural.sql-select/1",.collection="facts",.branch_id=1 },&strict,.{ .max_predicates=0 }));
        for([_]struct{text:[]const u8,value:i64}{
            .{ .text="SELECT n FROM facts WHERE n = -9223372036854775808",.value=std.math.minInt(i64) },
            .{ .text="SELECT n FROM facts WHERE n = 9223372036854775807",.value=std.math.maxInt(i64) },
        }) |item| {
            var parsed=try frontend.lower(a,.{ .sql=item.text,.version="rural.sql-select/1",.collection="facts",.branch_id=1 },&strict,.{}); defer parsed.deinit();
            try std.testing.expectEqual(item.value,try rural.query_plan.integerValue(parsed.plan.predicates[0].compare.value));
        }
        var text="SELECT name FROM facts WHERE name = 'it''s'".*;
        var scope="facts".*;
        var field_name="name".*;
        const definition:rural.document_schema.Definition=.{ .id="temporary",.version=1,.fields=&.{.{ .name=&field_name,.primitive=.string,.required=true }} };
        var owned=try frontend.lower(a,.{ .sql=&text,.version="rural.sql-select/1",.collection=&scope,.branch_id=1 },&definition,.{}); defer owned.deinit();
        @memset(&text,'x'); @memset(&scope,'x'); @memset(&field_name,'x');
        try std.testing.expectEqualStrings("facts",owned.plan.collection);
        try std.testing.expectEqualStrings("name",owned.plan.projection[0]);
        try std.testing.expectEqualStrings("name",owned.plan.predicates[0].compare.field);
        try std.testing.expectEqualStrings("it's",owned.plan.predicates[0].compare.value.string);
        var attempts:usize=0;
        try std.testing.checkAllAllocationFailures(a,allocationParse,.{&attempts});
        try std.testing.expect(attempts>1 and attempts<=32);
    }
}
