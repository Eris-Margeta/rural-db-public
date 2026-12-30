//! Independent grouped COUNT workflow; six documents/five publications.
const std=@import("std");
const rural=@import("rural");
const a=std.testing.allocator;
const App=rural.service_application.Application;
const Reply=std.json.Parsed(std.json.Value);
const options: rural.database.Options=.{ .journal=.{ .max_payload=8192,.max_log_bytes=65536 },
    .state=.{ .max_receipts=1024,.max_records_per_branch=16,.max_mutations=16,.max_branches=2,.max_key_bytes=1024,.max_value_bytes=4096,.max_request_bytes=8192 } };
fn request(app:*App,id:u8,head:?u64,args:[]const u8,operation:[]const u8,principal:[]const u8) !Reply {
    const status=try app.database.status();
    const expected=if(head) |h| try std.fmt.allocPrint(a,",\"expected_head\":\"{d}\",\"receipt_epoch\":\"{d}\"",.{h,status.receipt_epoch}) else try a.dupe(u8,""); defer a.free(expected);
    const body=try std.fmt.allocPrint(a,"{{\"protocol\":\"{s}\",\"store_id\":\"{s}\",\"session_id\":\"{s}\",\"request_id\":\"{s}\",\"branch_id\":\"1\"{s},\"operation\":\"{s}\",\"arguments\":{s}}}",.{rural.product_contracts.protocol,std.fmt.bytesToHex(status.store_id,.lower),std.fmt.bytesToHex(app.session_id,.lower),std.fmt.bytesToHex([_]u8{id} ** 16,.lower),expected,operation,args}); defer a.free(body);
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
test "grouped COUNT actual partition filtered old root update and reopen" {
    var tmp=std.testing.tmpDir(.{});defer tmp.cleanup();
    var db=try rural.database.Database.open(a,std.testing.io,tmp.dir,"groups",options);defer db.close();
    try rural.service_profile.bootstrap(&db);
    var app:App=.{ .database=&db,.session_id=.{1} ** 16 };defer app.deinitLeases();
    try write(&app,1,0,"define_schema",schema_args);
    app.maintained_index=.{ .collection="facts",.generation=7,.audit_limits=.{ .max_visited=16,.max_entries=128,.max_key_bytes=65536 } };
    try write(&app,2,3,"batch",seed);
    const rows=try request(&app,80,null,"{\"collection\":\"facts\"}","query","owner");defer rows.deinit();try ok(rows);
    const actual=rows.value.object.get("result").?.array.items;
    try std.testing.expectEqual(@as(usize,6),actual.len);
    for(actual,[_][]const u8{"a","b","c","d","e","f"}) |row,id| try std.testing.expectEqualStrings(id,row.object.get("id").?.string);
    const count=try request(&app,81,null,"{\"collection\":\"facts\",\"aggregate\":{\"operator\":\"count\"}}","query","owner");defer count.deinit();try ok(count);
    try std.testing.expectEqualStrings("6",count.value.object.get("result").?.object.get("count").?.string);
    const sum=try request(&app,82,null,"{\"collection\":\"facts\",\"aggregate\":{\"operator\":\"sum\",\"field\":\"category\"}}","query","owner");defer sum.deinit();try ok(sum);
    try std.testing.expectEqualStrings("12",sum.value.object.get("result").?.object.get("sum").?.string);
    const first=try request(&app,83,null,group_args,"query","owner");defer first.deinit();
    if(!first.value.object.get("ok").?.bool){try denied(first,"invalid_request");try std.testing.expectEqual(@as(u64,4),(try db.status()).sequence);return error.GroupCountNotSupported;}
    try groups(first,&.{"1","2","3"},&.{"2","2","2"});
    const filtered=try request(&app,84,null,"{\"collection\":\"facts\",\"aggregate\":{\"operator\":\"group_count\",\"field\":\"category\"},\"predicates\":[{\"operator\":\"gte\",\"field\":\"category\",\"value\":2}]}","query","owner");defer filtered.deinit();try groups(filtered,&.{"2","3"},&.{"2","2"});
    const partition_count=try request(&app,86,null,"{\"collection\":\"facts\",\"aggregate\":{\"operator\":\"count\"},\"predicates\":[{\"operator\":\"gte\",\"field\":\"category\",\"value\":2}]}","query","owner");defer partition_count.deinit();try ok(partition_count);
    try std.testing.expectEqualStrings("4",partition_count.value.object.get("result").?.object.get("count").?.string);
    const empty=try request(&app,85,null,"{\"collection\":\"facts\",\"aggregate\":{\"operator\":\"group_count\",\"field\":\"category\"},\"predicates\":[{\"operator\":\"eq\",\"field\":\"name\",\"value\":\"absent\"}]}","query","owner");defer empty.deinit();try groups(empty,&.{},&.{});
    for([_] []const u8{
        "{\"collection\":\"facts\",\"aggregate\":{\"operator\":\"group_count\"}}",
        "{\"collection\":\"facts\",\"aggregate\":{\"operator\":\"group_count\",\"field\":\"category\"},\"limit\":\"1\"}",
        "{\"collection\":\"facts\",\"aggregate\":{\"operator\":\"group_count\",\"field\":\"category\"},\"after\":\"x\"}",
    }) |args| {const reply=try request(&app,90,null,args,"query","owner");defer reply.deinit();try denied(reply,"invalid_request");}
    const stranger=try request(&app,91,null,group_args,"query","stranger");defer stranger.deinit();try denied(stranger,"forbidden");
    const list=try request(&app,92,null,group_args,"list","owner");defer list.deinit();try denied(list,"invalid_request");
    app.maintained_index=null;
    const unready=try request(&app,93,null,group_args,"query","owner");defer unready.deinit();try denied(unready,"index_not_ready");
    app.maintained_index=.{ .collection="facts",.generation=7,.audit_limits=.{ .max_visited=16,.max_entries=128,.max_key_bytes=65536 } };
    var old=try db.snapshot(1,(try db.status()).context);defer old.deinit();
    try write(&app,3,4,"merge_patch","{\"collection\":\"facts\",\"id\":\"a\",\"expected_revision\":\"1\",\"set\":{\"category\":2}}");
    if(comptime @hasDecl(rural.query_execute,"groupCount")) {
        const plan:rural.query_plan.Plan=.{ .branch_id=1,.collection="facts",.aggregate=.group_count,.group_field="category",.limit=0 };
        var retained=try rural.query_execute.groupCount(a,&old,plan,.{ .max_visited=16,.max_rows=1 });defer retained.deinit();
        try std.testing.expectEqual(@as(usize,3),retained.groups.items.len);
        for(retained.groups.items,[_]i64{1,2,3}) |group,key| {try std.testing.expectEqual(key,group.key.integer);try std.testing.expectEqual(@as(u64,2),group.count);}
    }
    app.deinitLeases();
    db.close();db=try rural.database.Database.open(a,std.testing.io,tmp.dir,"groups",options);app.database=&db;
    const reopened=try request(&app,94,null,group_args,"query","owner");defer reopened.deinit();try groups(reopened,&.{"1","2","3"},&.{"2","3","1"});
    try std.testing.expectEqual(@as(u64,5),(try db.status()).sequence);
}

fn encodedMutation(allocator:std.mem.Allocator,collection:[]const u8,id:[]const u8,body:[]const u8,wrong_address:bool) !rural.state_engine.Mutation {
    const parsed=try std.json.parseFromSlice(std.json.Value,allocator,body,.{});
    const bytes=try rural.document.encode(allocator,.{ .id=if(wrong_address) "wrong" else id,.collection=collection,.schema_id="fact",.schema_version=1,.revision=1,.owner_id="owner",.scope_id=collection,.deleted=wrong_address },parsed.value);
    return .{ .put=.{ .key=try rural.document.key(allocator,collection,id),.value=bytes } };
}

const ram_limits:rural.state_engine.Limits=.{ .max_receipts=32,.max_records_per_branch=16,.max_mutations=32,.max_branches=2 };
fn grouped(collection:[]const u8) rural.query_plan.Plan {
    if(comptime @hasDecl(rural.query_execute,"groupCount")) return .{ .branch_id=1,.collection=collection,.aggregate=.group_count,.group_field="category",.limit=0 };
    return .{ .branch_id=1,.collection=collection,.limit=1 };
}
fn allocationGroups(allocator:std.mem.Allocator,root:*const rural.state_engine.Snapshot,attempts:*usize) !void {
    attempts.*+=1;if(attempts.*>32)return error.AllocationOracleBudget;
    if(comptime @hasDecl(rural.query_execute,"groupCount")) {
        var result=try rural.query_execute.groupCount(allocator,root,grouped("strings"),.{ .max_visited=16 });defer result.deinit();
        try std.testing.expectEqual(@as(usize,3),result.groups.items.len);
    }
}
test "grouped COUNT bounded pure caps type identity escaping rollback ownership" {
 if(comptime @hasDecl(rural.query_execute,"groupCount")) {
    var arena=std.heap.ArenaAllocator.init(a);defer arena.deinit();const owned=arena.allocator();
    var mutations:[16]rural.state_engine.Mutation=undefined;
    for(0..9) |i| {
        const id=try std.fmt.allocPrint(owned,"k{d}",.{i});const body=try std.fmt.allocPrint(owned,"{{\"category\":{d}}}",.{i});
        mutations[i]=try encodedMutation(owned,"numbers",id,body,false);
    }
    const controls=[_]struct{collection:[]const u8,id:[]const u8,body:[]const u8}{
      .{ .collection="strings",.id="a",.body="{\"category\":\"a\\n\"}" },
      .{ .collection="strings",.id="b",.body="{\"category\":\"a\\\"\"}" },
      .{ .collection="strings",.id="c",.body="{\"category\":\"ž\"}" },
      .{ .collection="mixed",.id="a",.body="{\"category\":1}" },
      .{ .collection="mixed",.id="b",.body="{\"category\":true}" },
      .{ .collection="nulls",.id="a",.body="{\"category\":null}" },
      .{ .collection="missing",.id="a",.body="{}" },
    };
    for(controls,9..) |item,i| mutations[i]=try encodedMutation(owned,item.collection,item.id,item.body,false);
    var session=try rural.ram.Session.init(a,.{ .state_limits=ram_limits });defer session.deinit();
    _=try session.transact(session.engine.receipt_epochs.active,.{1} ** 16,.{ .batch=.{ .branch_id=1,.expected_head=0,.mutations=&mutations } },null);
    var root=try session.snapshot(1);var root_owned=true;defer if(root_owned)root.deinit();
    try std.testing.expectError(error.LimitExceeded,rural.query_execute.groupCount(a,&root,grouped("numbers"),.{ .max_visited=16 }));
    var eight=grouped("numbers");eight.predicates=&.{.{ .compare=.{ .field="category",.operator=.lt,.value=.{ .integer=8 } } }};
    var result=try rural.query_execute.groupCount(a,&root,eight,.{ .max_visited=16,.max_rows=1 });defer result.deinit();
    try std.testing.expectEqual(@as(usize,8),result.groups.items.len);
    for(result.groups.items,0..) |group,i| {try std.testing.expectEqual(@as(i64,@intCast(i)),group.key.integer);try std.testing.expectEqual(@as(u64,1),group.count);}
    for([_][]const u8{"mixed","nulls","missing"}) |collection| try std.testing.expectError(error.TypeMismatch,rural.query_execute.groupCount(a,&root,grouped(collection),.{ .max_visited=16 }));
    try std.testing.expectError(error.ResponseTooLarge,rural.query_execute.groupCount(a,&root,grouped("strings"),.{ .max_visited=16,.max_bytes=8 }));
    // Pinned conservative encoder estimate: raw ownership and unescaped output fit,
    // while worst-case six-byte-per-input-byte JSON escaping does not.
    const ceiling:usize=384;
    try std.testing.expect(8*@sizeOf(rural.query_execute.Group)+6<=ceiling);
    try std.testing.expect(64+3*(100+2)<=ceiling);
    try std.testing.expect(64+3*(100+6*2)>ceiling);
    try std.testing.expectError(error.ResponseTooLarge,rural.query_execute.groupCount(a,&root,grouped("strings"),.{ .max_visited=16,.max_bytes=ceiling }));
    try std.testing.expectError(error.Canceled,rural.query_execute.groupCount(a,&root,grouped("strings"),.{ .budget=.{ .checkpoint=cancel } }));
    var attempts:usize=0;try std.testing.checkAllAllocationFailures(a,allocationGroups,.{&root,&attempts});try std.testing.expect(attempts>1 and attempts<=32);
    var strings=try rural.query_execute.groupCount(a,&root,grouped("strings"),.{ .max_visited=16 });defer strings.deinit();
    for(mutations) |mutation| try std.testing.expectEqualSlices(u8,mutation.put.value,root.get(mutation.put.key).?);
    root.deinit();root_owned=false;session.close();
    try std.testing.expectEqual(@as(usize,3),strings.groups.items.len);
    const expected=[_][]const u8{"a\n","a\"","ž"};
    for(strings.groups.items,expected) |group,key| {try std.testing.expectEqualStrings(key,group.key.string);try std.testing.expectEqual(@as(u64,1),group.count);}
    var second=try rural.ram.Session.init(a,.{ .state_limits=ram_limits });defer second.deinit();
    const extra=[_]rural.state_engine.Mutation{
      try encodedMutation(owned,"bools","a","{\"category\":true}",false),
      try encodedMutation(owned,"bools","b","{\"category\":false}",false),
      try encodedMutation(owned,"address","a","{\"category\":1}",true),
    };
    _=try second.transact(second.engine.receipt_epochs.active,.{2} ** 16,.{ .batch=.{ .branch_id=1,.expected_head=0,.mutations=&extra } },null);
    var root2=try second.snapshot(1);defer root2.deinit();
    var booleans=try rural.query_execute.groupCount(a,&root2,grouped("bools"),.{ .max_visited=16 });defer booleans.deinit();
    try std.testing.expectEqual(@as(usize,2),booleans.groups.items.len);
    try std.testing.expectEqual(@as(u64,1),booleans.groups.items[0].count);try std.testing.expectEqual(@as(u64,1),booleans.groups.items[1].count);
    try std.testing.expect(!booleans.groups.items[0].key.boolean);try std.testing.expect(booleans.groups.items[1].key.boolean);
    try std.testing.expectError(error.DocumentIdentityMismatch,rural.query_execute.groupCount(a,&root2,grouped("address"),.{ .max_visited=16 }));
 }
}
