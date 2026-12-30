//! Independent SQL grouped COUNT workflow; six documents/five publications.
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
    if(!reply.value.object.get("ok").?.bool) std.debug.print("GROUP COUNT unexpected non-ok response request={s}\n",.{reply.value.object.get("request_id").?.string});
    try std.testing.expect(reply.value.object.get("ok").?.bool);
}
fn denied(reply:Reply,code:[]const u8) !void {
    if(reply.value.object.get("ok").?.bool) std.debug.print("GROUP COUNT expected refusal {s}, observed success\n",.{code});
    try std.testing.expect(!reply.value.object.get("ok").?.bool);
    const observed=reply.value.object.get("error").?.object.get("code").?.string;
    if(!std.mem.eql(u8,code,observed)) std.debug.print("GROUP COUNT expected refusal={s} observed={s}\n",.{code,observed});
    try std.testing.expectEqualStrings(code,observed);
    try std.testing.expect(reply.value.object.get("result")==null);
}
fn write(app:*App,id:u8,head:u64,operation:[]const u8,args:[]const u8) !void {
    const reply=try request(app,id,head,args,operation,"owner"); defer reply.deinit(); try ok(reply);
}

const schema_args="{\"collection\":\"facts\",\"schema\":{\"format\":\"3\",\"id\":\"fact\",\"version\":\"1\",\"fields\":[{\"name\":\"name\",\"primitive\":\"string\",\"required\":true,\"unique\":true},{\"name\":\"category\",\"primitive\":\"integer\",\"required\":true}]}}";
const seed="{\"items\":[{\"operation\":\"create\",\"arguments\":{\"collection\":\"facts\",\"id\":\"a\",\"body\":{\"name\":\"a\",\"category\":3}}},{\"operation\":\"create\",\"arguments\":{\"collection\":\"facts\",\"id\":\"b\",\"body\":{\"name\":\"b\",\"category\":3}}},{\"operation\":\"create\",\"arguments\":{\"collection\":\"facts\",\"id\":\"c\",\"body\":{\"name\":\"c\",\"category\":1}}},{\"operation\":\"create\",\"arguments\":{\"collection\":\"facts\",\"id\":\"d\",\"body\":{\"name\":\"d\",\"category\":1}}},{\"operation\":\"create\",\"arguments\":{\"collection\":\"facts\",\"id\":\"e\",\"body\":{\"name\":\"e\",\"category\":2}}},{\"operation\":\"create\",\"arguments\":{\"collection\":\"facts\",\"id\":\"f\",\"body\":{\"name\":\"f\",\"category\":2}}}]}";

const group_args="{\"collection\":\"facts\",\"aggregate\":{\"operator\":\"group_count\",\"field\":\"category\"}}";
fn groups(reply:Reply,keys:[]const []const u8,counts:[]const []const u8) !void {
    try ok(reply);const result=reply.value.object.get("result").?.object;
    try std.testing.expectEqual(@as(usize,2),result.count());
    try std.testing.expectEqualStrings("group_count",result.get("aggregate").?.string);
    const rows=result.get("groups").?.array.items;
    try std.testing.expectEqual(keys.len,rows.len);
    var partition:u64=0;
    for(rows,keys,counts) |row,key,count| {
        const typed=row.object.get("key").?.object;
        try std.testing.expectEqualStrings("integer",typed.get("kind").?.string);
        try std.testing.expectEqualStrings(key,typed.get("value").?.string);
        try std.testing.expectEqualStrings(count,row.object.get("count").?.string);
        partition=try std.math.add(u64,partition,try std.fmt.parseInt(u64,row.object.get("count").?.string,10));
    }
    var literal_partition:u64=0;
    for(counts) |text| literal_partition=try std.math.add(u64,literal_partition,try std.fmt.parseInt(u64,text,10));
    try std.testing.expectEqual(literal_partition,partition);
}

fn sqlReply(app:*App,text:[]const u8,principal:[]const u8) !Reply {
    const encoded=try std.json.Stringify.valueAlloc(a,text,.{});defer a.free(encoded);
    const args=try std.fmt.allocPrint(a,"{{\"collection\":\"facts\",\"sql_version\":\"rural.sql-select/1\",\"sql\":{s}}}",.{encoded});defer a.free(args);
    return request(app,90,null,args,"query",principal);
}
const grouped_sql="SELECT category, COUNT(*) FROM facts GROUP BY category";
test "SQL grouped COUNT actual literal partitions typed controls update reopen" {
    var tmp=std.testing.tmpDir(.{});defer tmp.cleanup();
    var db=try rural.database.Database.open(a,std.testing.io,tmp.dir,"sql-groups",options);defer db.close();
    try rural.service_profile.bootstrap(&db);
    var app:App=.{ .database=&db,.session_id=.{1} ** 16 }; defer app.deinitLeases();
    try write(&app,1,0,"define_schema",schema_args);
    app.maintained_index=.{ .collection="facts",.generation=7,.audit_limits=.{ .max_visited=16,.max_entries=128,.max_key_bytes=65536 } };
    try write(&app,2,3,"batch",seed);
    const rows=try sqlReply(&app,"SELECT name FROM facts","owner");defer rows.deinit();try ok(rows);
    const actual=rows.value.object.get("result").?.array.items;try std.testing.expectEqual(@as(usize,6),actual.len);
    for(actual,[_][]const u8{"a","b","c","d","e","f"}) |row,id| try std.testing.expectEqualStrings(id,row.object.get("id").?.string);
    const count=try sqlReply(&app,"SELECT COUNT(*) FROM facts","owner");defer count.deinit();try ok(count);
    try std.testing.expectEqualStrings("6",count.value.object.get("result").?.object.get("count").?.string);
    const typed=try request(&app,81,null,group_args,"query","owner");defer typed.deinit();try groups(typed,&.{"1","2","3"},&.{"2","2","2"});
    const first=try sqlReply(&app,grouped_sql,"owner");defer first.deinit();
    if(!first.value.object.get("ok").?.bool){try denied(first,"invalid_request");try std.testing.expectEqual(@as(u64,4),(try db.status()).sequence);return error.SqlGroupedCountNotSupported;}
    try groups(first,&.{"1","2","3"},&.{"2","2","2"});
    const filtered=try sqlReply(&app,"SELECT category, COUNT(*) FROM facts WHERE category >= 2 GROUP BY category","owner");defer filtered.deinit();try groups(filtered,&.{"2","3"},&.{"2","2"});
    const partition=try sqlReply(&app,"SELECT COUNT(*) FROM facts WHERE category >= 2","owner");defer partition.deinit();try ok(partition);try std.testing.expectEqualStrings("4",partition.value.object.get("result").?.object.get("count").?.string);
    const empty=try sqlReply(&app,"SELECT category, COUNT(*) FROM facts WHERE name = 'absent' GROUP BY category","owner");defer empty.deinit();try groups(empty,&.{},&.{});
    for([_][]const u8{
      "SELECT category, COUNT(*) FROM facts GROUP BY name",
      "SELECT category, COUNT(*) FROM facts",
      "SELECT category, COUNT(*) FROM facts GROUP BY category ORDER BY category",
      "SELECT category, COUNT(*) FROM facts GROUP BY category LIMIT 1",
      "SELECT category, COUNT(category) FROM facts GROUP BY category",
      "SELECT category, COUNT(*) FROM other GROUP BY category",
    }) |text| {const reply=try sqlReply(&app,text,"owner");defer reply.deinit();try denied(reply,"invalid_request");}
    const stranger=try sqlReply(&app,grouped_sql,"stranger");defer stranger.deinit();try denied(stranger,"forbidden");
    app.maintained_index=null;
    const unready=try sqlReply(&app,grouped_sql,"owner");defer unready.deinit();try denied(unready,"index_not_ready");
    app.maintained_index=.{ .collection="facts",.generation=7,.audit_limits=.{ .max_visited=16,.max_entries=128,.max_key_bytes=65536 } };
    var old=try db.snapshot(1,(try db.status()).context);defer old.deinit();
    const literal:rural.query_plan.Plan=.{ .branch_id=1,.collection="facts",.aggregate=.group_count,.group_field="category",.limit=0 };
    try write(&app,3,4,"merge_patch","{\"collection\":\"facts\",\"id\":\"a\",\"expected_revision\":\"1\",\"set\":{\"category\":2}}");
    var retained=try rural.query_execute.groupCount(a,&old,literal,.{ .max_visited=16 });defer retained.deinit();
    try std.testing.expectEqual(@as(usize,3),retained.groups.items.len);
    for(retained.groups.items,[_]i64{1,2,3}) |group,key| {try std.testing.expectEqual(key,group.key.integer);try std.testing.expectEqual(@as(u64,2),group.count);}
    app.deinitLeases(); db.close();db=try rural.database.Database.open(a,std.testing.io,tmp.dir,"sql-groups",options);app.database=&db;
    const reopened=try sqlReply(&app,grouped_sql,"owner");defer reopened.deinit();try groups(reopened,&.{"1","2","3"},&.{"2","3","1"});
    try std.testing.expectEqual(@as(u64,5),(try db.status()).sequence);
}

const strict:rural.document_schema.Definition=.{ .id="fact",.version=1,.fields=&.{
 .{ .name="category",.primitive=.integer,.required=true },.{ .name="name",.primitive=.string,.required=true } } };
fn allocationSqlGroups(allocator:std.mem.Allocator,attempts:*usize) !void {
 attempts.*+=1;if(attempts.*>32)return error.AllocationOracleBudget;
 var owned=try rural.sql_select.lower(allocator,.{ .sql="SELECT category, COUNT(*) FROM facts WHERE name = 'it''s' GROUP BY category",.version="rural.sql-select/1",.collection="facts",.branch_id=1 },&strict,.{});defer owned.deinit();
 try std.testing.expectEqualStrings("category",owned.plan.group_field.?);
 try std.testing.expectEqualStrings("it's",owned.plan.predicates[0].compare.value.string);
}
test "SQL grouped pure grammar compatibility owned bytes and bounded allocation" {
 const frontend=rural.sql_select;
 for([_]struct{text:[]const u8,err:anyerror}{
   .{ .text="SELECT category, COUNT(*) FROM facts GROUP BY name",.err=error.InvalidSql },
   .{ .text="SELECT category, COUNT(*) FROM facts",.err=error.InvalidSql },
   .{ .text="SELECT category, COUNT(category) FROM facts GROUP BY category",.err=error.InvalidSql },
   .{ .text="SELECT category, COUNT(*) FROM facts GROUP BY category, name",.err=error.InvalidSql },
   .{ .text="SELECT category, COUNT(*) FROM facts GROUP BY category HAVING COUNT(*) > 1",.err=error.InvalidSql },
   .{ .text="SELECT category, COUNT(*) FROM facts GROUP BY category ORDER BY category",.err=error.InvalidSql },
   .{ .text="SELECT category, COUNT(*) FROM facts GROUP BY category LIMIT 1",.err=error.InvalidSql },
   .{ .text="SELECT category, COUNT(*) FROM facts WHERE category = 9223372036854775808 GROUP BY category",.err=error.UnsupportedNumber },
 }) |item| try std.testing.expectError(item.err,frontend.lower(a,.{ .sql=item.text,.version="rural.sql-select/1",.collection="facts",.branch_id=1 },&strict,.{}));
 const nullable:rural.document_schema.Definition=.{ .id="nullable",.version=1,.fields=&.{.{ .name="category",.primitive=.integer,.required=true,.nullable=true }} };
 try std.testing.expectError(error.UnsupportedSqlSemantics,frontend.lower(a,.{ .sql="SELECT category, COUNT(*) FROM facts GROUP BY category",.version="rural.sql-select/1",.collection="facts",.branch_id=1 },&nullable,.{}));
 try std.testing.expectError(error.LimitExceeded,frontend.lower(a,.{ .sql="SELECT category, COUNT(*) FROM facts GROUP BY category",.version="rural.sql-select/1",.collection="facts",.branch_id=1 },&strict,.{ .max_tokens=2 }));
 var ordinary=try frontend.lower(a,.{ .sql="SELECT category, name FROM facts WHERE category >= 0 ORDER BY category DESC LIMIT 2",.version="rural.sql-select/1",.collection="facts",.branch_id=1 },&strict,.{});defer ordinary.deinit();
 const reference:rural.query_plan.Plan=.{ .branch_id=1,.collection="facts",.projection=&.{"category","name"},.predicates=&.{.{ .compare=.{ .field="category",.operator=.gte,.value=.{ .integer=0 } } }},.sort=.{ .field="category",.descending=true },.limit=2 };
 try std.testing.expectEqualSlices(u8,&rural.query_plan.hash(reference),&rural.query_plan.hash(ordinary.plan));
 var text="SELECT category, COUNT(*) FROM facts WHERE name = 'it''s' GROUP BY category".*;
 var scope="facts".*;var field="category".*;
 const definition:rural.document_schema.Definition=.{ .id="temporary",.version=1,.fields=&.{.{ .name=&field,.primitive=.integer,.required=true },.{ .name="name",.primitive=.string,.required=true }} };
 var owned=try frontend.lower(a,.{ .sql=&text,.version="rural.sql-select/1",.collection=&scope,.branch_id=1 },&definition,.{});defer owned.deinit();
 @memset(&text,'x');@memset(&scope,'x');@memset(&field,'x');
 try std.testing.expectEqualStrings("facts",owned.plan.collection);
 try std.testing.expectEqualStrings("category",owned.plan.group_field.?);
 try std.testing.expectEqualStrings("it's",owned.plan.predicates[0].compare.value.string);
 try std.testing.expect(owned.plan.aggregate==.group_count and owned.plan.limit==0 and owned.plan.projection.len==0);
 for([_]rural.document_schema.Primitive{.string,.boolean}) |primitive| {
   const scalar:rural.document_schema.Definition=.{ .id="scalar",.version=1,.fields=&.{.{ .name="category",.primitive=primitive,.required=true }} };
   var parsed=try frontend.lower(a,.{ .sql="SELECT category, COUNT(*) FROM facts GROUP BY category",.version="rural.sql-select/1",.collection="facts",.branch_id=1 },&scalar,.{});defer parsed.deinit();
   try std.testing.expectEqualStrings("category",parsed.plan.group_field.?);
 }
 var attempts:usize=0;try std.testing.checkAllAllocationFailures(a,allocationSqlGroups,.{&attempts});try std.testing.expect(attempts>1 and attempts<=32);
}
