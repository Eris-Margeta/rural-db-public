//! Independent owner-only join workflow; six or seven publications.
const std=@import("std");
const rural=@import("rural");
const a=std.testing.allocator;
const App=rural.service_application.Application;
const Reply=std.json.Parsed(std.json.Value);
const options: rural.database.Options=.{ .journal=.{ .max_payload=8192,.max_log_bytes=65536 },
    .state=.{ .max_receipts=1024,.max_records_per_branch=32,.max_mutations=16,.max_branches=2,.max_key_bytes=1024,.max_value_bytes=4096,.max_request_bytes=8192 } };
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
fn expectText(expected: []const u8, actual: []const u8) !void {
    if (std.mem.eql(u8, expected, actual)) return;
    std.debug.print(mismatch_format ++ "\n", .{ std.zig.fmtString(expected), std.zig.fmtString(actual) });
    return error.TestExpectedEqual;
}
const mismatch_format = "expected \"{f}\", found \"{f}\"";

test "join mismatch diagnostic escapes fixture text" {
    const hostile = "a\n\x1b\"";
    const message = try std.fmt.allocPrint(a, mismatch_format, .{ std.zig.fmtString(hostile), std.zig.fmtString(hostile) });
    defer a.free(message);
    try std.testing.expect(std.mem.eql(u8, message,
        \\expected "a\n\x1b\"", found "a\n\x1b\""
    ));
}

fn ok(reply:Reply) !void {
    if(!reply.value.object.get("ok").?.bool) std.debug.print("join unexpected non-ok response request=\"{f}\"\n",.{std.zig.fmtString(reply.value.object.get("request_id").?.string)});
    try std.testing.expect(reply.value.object.get("ok").?.bool);
}
fn denied(reply:Reply,code:[]const u8) !void {
    if(reply.value.object.get("ok").?.bool) std.debug.print("join expected refusal \"{f}\", observed success\n",.{std.zig.fmtString(code)});
    try std.testing.expect(!reply.value.object.get("ok").?.bool);
    const observed=reply.value.object.get("error").?.object.get("code").?.string;
    try expectText(code,observed);
    try std.testing.expect(reply.value.object.get("result")==null);
}
fn write(app:*App,id:u8,head:u64,operation:[]const u8,args:[]const u8) !void {
    const reply=try request(app,id,head,args,operation,"owner"); defer reply.deinit(); try ok(reply);
}

const lefts_schema="{\"collection\":\"lefts\",\"schema\":{\"format\":\"3\",\"id\":\"lefts\",\"version\":\"1\",\"fields\":[{\"name\":\"name\",\"primitive\":\"string\",\"required\":true,\"unique\":true},{\"name\":\"category\",\"primitive\":\"integer\",\"required\":true}]}}";
const lefts_seed="{\"items\":[{\"operation\":\"create\",\"arguments\":{\"collection\":\"lefts\",\"id\":\"a\",\"body\":{\"name\":\"a\",\"category\":1}}},{\"operation\":\"create\",\"arguments\":{\"collection\":\"lefts\",\"id\":\"b\",\"body\":{\"name\":\"b\",\"category\":1}}},{\"operation\":\"create\",\"arguments\":{\"collection\":\"lefts\",\"id\":\"c\",\"body\":{\"name\":\"c\",\"category\":2}}}]}";
const rights_schema="{\"collection\":\"rights\",\"schema\":{\"format\":\"3\",\"id\":\"rights\",\"version\":\"1\",\"fields\":[{\"name\":\"name\",\"primitive\":\"string\",\"required\":true,\"unique\":true},{\"name\":\"category\",\"primitive\":\"integer\",\"required\":true}]}}";
const rights_seed="{\"items\":[{\"operation\":\"create\",\"arguments\":{\"collection\":\"rights\",\"id\":\"x\",\"body\":{\"name\":\"x\",\"category\":1}}},{\"operation\":\"create\",\"arguments\":{\"collection\":\"rights\",\"id\":\"y\",\"body\":{\"name\":\"y\",\"category\":1}}},{\"operation\":\"create\",\"arguments\":{\"collection\":\"rights\",\"id\":\"z\",\"body\":{\"name\":\"z\",\"category\":3}}}]}";

const join_args="{\"collection\":\"lefts\",\"join\":{\"collection\":\"rights\",\"key\":\"category\",\"right_key\":\"category\"}}";
fn pairs(reply:Reply,left:[]const []const u8,right:[]const []const u8) !void {
 try ok(reply);const result=reply.value.object.get("result").?.object;
 try expectText("inner_equal",result.get("join").?.string);
 const rows=result.get("pairs").?.array.items;try std.testing.expectEqual(left.len,rows.len);
 for(rows,left,right) |row,l,r| {
   try expectText(l,row.object.get("left").?.object.get("id").?.string);
   try expectText(r,row.object.get("right").?.object.get("id").?.string);
   const ldoc=row.object.get("left").?.object;const rdoc=row.object.get("right").?.object;
   try expectText("lefts",ldoc.get("collection").?.string);try expectText("rights",rdoc.get("collection").?.string);
   try expectText("lefts",ldoc.get("schema_id").?.string);try expectText("rights",rdoc.get("schema_id").?.string);
   try expectText("1",ldoc.get("schema_version").?.string);try expectText("1",rdoc.get("schema_version").?.string);
   try expectText(l,ldoc.get("body").?.object.get("name").?.string);try expectText(r,rdoc.get("body").?.object.get("name").?.string);
   try std.testing.expectEqual(@as(i64,1),try rural.query_plan.integerValue(ldoc.get("body").?.object.get("category").?));try std.testing.expectEqual(@as(i64,1),try rural.query_plan.integerValue(rdoc.get("body").?.object.get("category").?));

 }
}
fn controls(app:*App,collection:[]const u8,expected:[]const []const u8) !void {
 const args=try std.fmt.allocPrint(a,"{{\"collection\":\"{s}\"}}",.{collection});defer a.free(args);
 const reply=try request(app,80,null,args,"query","owner");defer reply.deinit();try ok(reply);
 const rows=reply.value.object.get("result").?.array.items;try std.testing.expectEqual(expected.len,rows.len);
 for(rows,expected) |row,id| try expectText(id,row.object.get("id").?.string);
 const count_args=try std.fmt.allocPrint(a,"{{\"collection\":\"{s}\",\"aggregate\":{{\"operator\":\"count\"}}}}",.{collection});defer a.free(count_args);
 const count=try request(app,81,null,count_args,"query","owner");defer count.deinit();try ok(count);
 try expectText("3",count.value.object.get("result").?.object.get("count").?.string);
}
test "inner equality join actual separately maintained owners duplicate pairs and old root" {
 var tmp=std.testing.tmpDir(.{});defer tmp.cleanup();
 var db=try rural.database.Database.open(a,std.testing.io,tmp.dir,"join",options);defer db.close();
 try rural.service_profile.bootstrap(&db);
 var left:App=.{ .database=&db,.session_id=.{1} ** 16 };defer left.deinitLeases();
 var right:App=.{ .database=&db,.session_id=.{2} ** 16 };defer right.deinitLeases();
 try write(&left,1,0,"define_schema",lefts_schema);
 try write(&right,2,3,"define_schema",rights_schema);
 const left_index=rural.documents.MaintainedIndex{ .collection="lefts",.generation=7,.audit_limits=.{ .max_visited=16,.max_entries=128,.max_key_bytes=65536 } };
 const right_index=rural.documents.MaintainedIndex{ .collection="rights",.generation=8,.audit_limits=.{ .max_visited=16,.max_entries=128,.max_key_bytes=65536 } };
 left.maintained_index=left_index;right.maintained_index=right_index;
 try write(&left,3,4,"batch",lefts_seed);try write(&right,4,5,"batch",rights_seed);
 try controls(&left,"lefts",&.{"a","b","c"});try controls(&right,"rights",&.{"x","y","z"});
 {var root=try db.snapshot(1,(try db.status()).context);defer root.deinit();try std.testing.expect(root.count()<=32);}
 if(comptime @hasField(App,"join_indexes"))left.join_indexes=.{ .left=left_index,.right=right_index };
 const first=try request(&left,82,null,join_args,"query","owner");defer first.deinit();
 if(!first.value.object.get("ok").?.bool){try denied(first,"invalid_request");try std.testing.expectEqual(@as(u64,6),(try db.status()).sequence);return error.InnerJoinNotSupported;}
 try pairs(first,&.{"a","a","b","b"},&.{"x","y","x","y"});
 const filtered=try request(&left,83,null,"{\"collection\":\"lefts\",\"join\":{\"collection\":\"rights\",\"key\":\"category\",\"right_key\":\"category\"},\"predicates\":[{\"operator\":\"eq\",\"field\":\"name\",\"value\":\"b\"}]}","query","owner");defer filtered.deinit();try pairs(filtered,&.{"b","b"},&.{"x","y"});
 const empty=try request(&left,84,null,"{\"collection\":\"lefts\",\"join\":{\"collection\":\"rights\",\"key\":\"category\",\"right_key\":\"category\"},\"right_predicates\":[{\"operator\":\"eq\",\"field\":\"name\",\"value\":\"z\"}]}","query","owner");defer empty.deinit();try pairs(empty,&.{},&.{});
 const stranger=try request(&left,85,null,join_args,"query","stranger");defer stranger.deinit();try denied(stranger,"forbidden");
 const list=try request(&left,86,null,join_args,"list","owner");defer list.deinit();try denied(list,"invalid_request");
 if(comptime @hasField(App,"join_indexes")) {
   left.join_indexes=null;
   const unready=try request(&left,87,null,join_args,"query","owner");defer unready.deinit();try denied(unready,"index_not_ready");
   left.join_indexes=.{ .left=left_index,.right=right_index };
 }
 var old=try db.snapshot(1,(try db.status()).context);defer old.deinit();
 try write(&left,5,6,"merge_patch","{\"collection\":\"lefts\",\"id\":\"c\",\"expected_revision\":\"1\",\"set\":{\"category\":1}}");
 if(comptime @hasDecl(rural.query_execute,"innerEqualJoin")) {
   const plan:rural.query_plan.JoinPlan=.{ .branch_id=1,.left=.{ .collection="lefts",.key="category" },.right=.{ .collection="rights",.key="category" } };
   var retained=try rural.query_execute.innerEqualJoin(a,&old,plan,.{});defer retained.deinit();
   try std.testing.expectEqual(@as(usize,4),retained.pairs.items.len);
   var left_proof=try rural.document_index.secondary.verifyGeneration(a,&old,"lefts",7,.{ .max_visited=16,.max_entries=128,.max_key_bytes=65536 });defer left_proof.deinit();
   var right_proof=try rural.document_index.secondary.verifyGeneration(a,&old,"rights",8,.{ .max_visited=16,.max_entries=128,.max_key_bytes=65536 });defer right_proof.deinit();
   try std.testing.expectError(error.InvalidPlan,rural.query_execute.innerEqualJoin(a,&old,plan,.{ .left_qualified=&left_proof }));
   try std.testing.expectError(error.IndexCollectionMismatch,rural.query_execute.innerEqualJoin(a,&old,plan,.{ .left_qualified=&right_proof,.right_qualified=&left_proof }));
   var latest=try db.snapshot(1,(try db.status()).context);defer latest.deinit();
   try std.testing.expectError(error.StaleSnapshot,rural.query_execute.innerEqualJoin(a,&latest,plan,.{ .left_qualified=&left_proof,.right_qualified=&right_proof }));

   for(retained.pairs.items,[_][]const u8{"a","a","b","b"},[_][]const u8{"x","y","x","y"}) |pair,l,r| {try expectText(l,pair.left_id);try expectText(r,pair.right_id);}
 }
 left.deinitLeases();right.deinitLeases();
 db.close();db=try rural.database.Database.open(a,std.testing.io,tmp.dir,"join",options);left.database=&db;right.database=&db;
 const reopened=try request(&left,88,null,join_args,"query","owner");defer reopened.deinit();try pairs(reopened,&.{"a","a","b","b","c","c"},&.{"x","y","x","y","x","y"});
 try std.testing.expectEqual(@as(u64,7),(try db.status()).sequence);
}

fn encodedMutation(allocator:std.mem.Allocator,collection:[]const u8,id:[]const u8,body:[]const u8,wrong_address:bool) !rural.state_engine.Mutation {
    const parsed=try std.json.parseFromSlice(std.json.Value,allocator,body,.{});
    const bytes=try rural.document.encode(allocator,.{ .id=if(wrong_address) "wrong" else id,.collection=collection,.schema_id="fact",.schema_version=1,.revision=1,.owner_id="owner",.scope_id=collection,.deleted=wrong_address },parsed.value);
    return .{ .put=.{ .key=try rural.document.key(allocator,collection,id),.value=bytes } };
}

const ram_limits:rural.state_engine.Limits=.{ .max_receipts=32,.max_records_per_branch=16,.max_mutations=32,.max_branches=2 };
fn joinPlan(left:[]const u8,right:[]const u8) rural.query_plan.JoinPlan {
 return .{ .branch_id=1,.left=.{ .collection=left,.key="category" },.right=.{ .collection=right,.key="category" } };
}
fn allocationJoin(allocator:std.mem.Allocator,root:*const rural.state_engine.Snapshot,attempts:*usize) !void {
 attempts.*+=1;if(attempts.*>32)return error.AllocationOracleBudget;
 var plan=joinPlan("lefts","rights");
 plan.left.predicates=&.{.{ .compare=.{ .field="name",.operator=.eq,.value=.{ .string="a" } } }};
 plan.right.predicates=&.{.{ .compare=.{ .field="name",.operator=.eq,.value=.{ .string="x" } } }};
 var result=try rural.query_execute.innerEqualJoin(allocator,root,plan,.{});defer result.deinit();
 try std.testing.expectEqual(@as(usize,1),result.pairs.items.len);
 try expectText("a",result.pairs.items[0].left_id);
 try expectText("x",result.pairs.items[0].right_id);
}
test "join pure bounded pairs empty-side integrity kinds cancellation and rollback" {
 if(comptime @hasDecl(rural.query_execute,"innerEqualJoin")) {
   var arena=std.heap.ArenaAllocator.init(a);defer arena.deinit();const owned=arena.allocator();
   const control_records=[_]struct{collection:[]const u8,id:[]const u8,body:[]const u8,wrong:bool=false}{
     .{ .collection="lefts",.id="a",.body="{\"name\":\"a\",\"category\":1}" },
     .{ .collection="lefts",.id="b",.body="{\"name\":\"b\",\"category\":1}" },
     .{ .collection="rights",.id="x",.body="{\"name\":\"x\",\"category\":1}" },
     .{ .collection="rights",.id="y",.body="{\"name\":\"y\",\"category\":1}" },
     .{ .collection="badright",.id="a",.body="{\"category\":null}" },
     .{ .collection="mixedleft",.id="a",.body="{\"category\":true}" },
     .{ .collection="mixedright",.id="a",.body="{\"category\":1}" },
     .{ .collection="address",.id="a",.body="{\"category\":1}",.wrong=true },
   };
   var mutations:[control_records.len]rural.state_engine.Mutation=undefined;
   for(control_records,0..) |item,i| mutations[i]=try encodedMutation(owned,item.collection,item.id,item.body,item.wrong);
   var session=try rural.ram.Session.init(a,.{ .state_limits=ram_limits });defer session.deinit();
   _=try session.transact(session.engine.receipt_epochs.active,.{1} ** 16,.{ .batch=.{ .branch_id=1,.expected_head=0,.mutations=&mutations } },null);
   var root=try session.snapshot(1);defer root.deinit();
   const plan=joinPlan("lefts","rights");
   var result=try rural.query_execute.innerEqualJoin(a,&root,plan,.{});defer result.deinit();
   try std.testing.expectEqual(@as(usize,4),result.pairs.items.len);
   for(result.pairs.items,[_][]const u8{"a","a","b","b"},[_][]const u8{"x","y","x","y"}) |pair,l,r| {try expectText(l,pair.left_id);try expectText(r,pair.right_id);}
   try std.testing.expectError(error.LimitExceeded,rural.query_execute.innerEqualJoin(a,&root,plan,.{ .max_left=1 }));
   try std.testing.expectError(error.LimitExceeded,rural.query_execute.innerEqualJoin(a,&root,plan,.{ .max_pairs=1 }));
   try std.testing.expectError(error.LimitExceeded,rural.query_execute.innerEqualJoin(a,&root,plan,.{ .max_outputs=3 }));
   try std.testing.expectError(error.ResponseTooLarge,rural.query_execute.innerEqualJoin(a,&root,plan,.{ .max_input_bytes=8 }));
   try std.testing.expectError(error.ResponseTooLarge,rural.query_execute.innerEqualJoin(a,&root,plan,.{ .max_result_bytes=8 }));
   try std.testing.expectError(error.Canceled,rural.query_execute.innerEqualJoin(a,&root,plan,.{ .budget=.{ .checkpoint=cancel } }));
   try std.testing.expectError(error.TypeMismatch,rural.query_execute.innerEqualJoin(a,&root,joinPlan("empty","badright"),.{}));
   try std.testing.expectError(error.TypeMismatch,rural.query_execute.innerEqualJoin(a,&root,joinPlan("mixedleft","mixedright"),.{}));
   try std.testing.expectError(error.DocumentIdentityMismatch,rural.query_execute.innerEqualJoin(a,&root,joinPlan("empty","address"),.{}));
   var attempts:usize=0;try std.testing.checkAllAllocationFailures(a,allocationJoin,.{&root,&attempts});try std.testing.expect(attempts>1 and attempts<=32);
   for(mutations) |mutation| try expectText(mutation.put.value,root.get(mutation.put.key).?);
 }
}
