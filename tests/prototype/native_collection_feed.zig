//! Canonical native whole-transaction feed oracle; all data are disposable.
//! Actual owner-only feed baseline; four publications including bootstrap/schema.
const std=@import("std");
const rural=@import("rural");
const a=std.testing.allocator;
const App=rural.service_application.Application;
const Reply=std.json.Parsed(std.json.Value);
fn request(app:*App,id:u8,head:?u64,args:[]const u8,operation:[]const u8,principal:[]const u8) !Reply {
    return requestAuthorized(app,id,head,args,operation,principal,true);
}
fn requestAuthorized(app:*App,id:u8,head:?u64,args:[]const u8,operation:[]const u8,principal:[]const u8,can_write:bool) !Reply {
    const expected=if(head) |h| try std.fmt.allocPrint(a,",\"expected_head\":\"{d}\"",.{h}) else try a.dupe(u8,""); defer a.free(expected);
    const body=try std.fmt.allocPrint(a,"{{\"protocol\":\"rural.prototype/2\",\"receipt_epoch\":\"1\",\"store_id\":\"{s}\",\"session_id\":\"{s}\",\"request_id\":\"{s}\",\"branch_id\":\"1\"{s},\"operation\":\"{s}\",\"arguments\":{s}}}",.{std.fmt.bytesToHex((try app.database.status()).store_id,.lower),std.fmt.bytesToHex(app.session_id,.lower),std.fmt.bytesToHex([_]u8{id} ** 16,.lower),expected,operation,args}); defer a.free(body);
    var arena=std.heap.ArenaAllocator.init(a); defer arena.deinit();
    const io=app.database.io;
    const raw=try App.dispatch(app,.{ .allocator=arena.allocator(),.io=io,.body=body,.route=if(head==null) .query else .command,.principal_id=principal,.can_write=can_write,
        .deadline=std.Io.Clock.Timestamp.now(io,.awake).addDuration(.{ .clock=.awake,.raw=.fromSeconds(10) }) });
    const reply=try std.json.parseFromSlice(std.json.Value,a,raw.body,.{ .allocate=.alloc_always });
    return reply;
}
fn cancel(_: ?*anyopaque) anyerror!void { return error.Canceled; }
fn ok(reply:Reply) !void {
    if(!reply.value.object.get("ok").?.bool) std.debug.print("feed unexpected non-ok response request={s}\n",.{reply.value.object.get("request_id").?.string});
    try std.testing.expect(reply.value.object.get("ok").?.bool);
}
fn denied(reply:Reply,code:[]const u8) !void {
    if(reply.value.object.get("ok").?.bool) std.debug.print("feed expected refusal {s}, observed success\n",.{code});
    try std.testing.expect(!reply.value.object.get("ok").?.bool);
    const observed=reply.value.object.get("error").?.object.get("code").?.string;
    if(!std.mem.eql(u8,code,observed)) std.debug.print("feed expected refusal={s} observed={s}\n",.{code,observed});
    try std.testing.expectEqualStrings(code,observed);
    try std.testing.expect(reply.value.object.get("result")==null);
}
fn write(app:*App,id:u8,head:u64,operation:[]const u8,args:[]const u8) !void {
    const reply=try request(app,id,head,args,operation,"owner"); defer reply.deinit(); try ok(reply);
}

const schema_args="{\"collection\":\"facts\",\"schema\":{\"format\":\"3\",\"id\":\"fact\",\"version\":\"1\",\"fields\":[{\"name\":\"n\",\"primitive\":\"integer\",\"required\":true}]}}";
const seed="{\"items\":[{\"operation\":\"create\",\"arguments\":{\"collection\":\"facts\",\"id\":\"a\",\"body\":{\"n\":1}}},{\"operation\":\"create\",\"arguments\":{\"collection\":\"facts\",\"id\":\"b\",\"body\":{\"n\":2}}}]}";
test "native public feed keeps complete typed raw and fork history with cached acknowledgement" {
 var tmp=std.testing.tmpDir(.{});defer tmp.cleanup();
 try tmp.dir.createDir(std.testing.io,"feed",.fromMode(0o700));
 var db=try rural.database.Database.openNative(a,std.testing.io,tmp.dir,"feed",.{ .mode=.create,.store_id=.{41} ** 16,.incarnation=.{42} ** 16,.receipt_cap=64,.max_total_read_bytes=256*1024*1024,.max_total_write_bytes=64*1024*1024 });defer db.close();
 try rural.service_profile.bootstrap(&db);
 var app:App=.{ .database=&db,.session_id=.{1} ** 16 };defer app.deinitLeases();
 try write(&app,1,0,"define_schema",schema_args);
 try write(&app,2,3,"batch",seed);
 const ordinary=try request(&app,80,null,"{\"collection\":\"facts\"}","query","owner");defer ordinary.deinit();try ok(ordinary);
 const rows=ordinary.value.object.get("result").?.array.items;
 try std.testing.expectEqual(@as(usize,2),rows.len);
 for(rows,[_][]const u8{"a","b"},[_]i64{1,2}) |row,id,n| {
  try std.testing.expectEqualStrings(id,row.object.get("id").?.string);
  try std.testing.expectEqual(n,row.object.get("body").?.object.get("n").?.integer);
 }
 const opened=try request(&app,81,null,"{\"collection\":\"facts\"}","collection_feed_open","owner");defer opened.deinit();
 try ok(opened);
 const result=opened.value.object.get("result").?.object;
 try std.testing.expectEqualStrings("snapshot",result.get("kind").?.string);
 try std.testing.expectEqualStrings("4",result.get("sequence").?.string);
 const documents=result.get("documents").?.array.items;try std.testing.expectEqual(@as(usize,2),documents.len);
 for(documents,[_][]const u8{"a","b"}) |row,id| try std.testing.expectEqualStrings(id,row.object.get("id").?.string);
 const token=result.get("cursor").?.string;try std.testing.expect((try std.fmt.parseInt(u64,token,10))!=0);
 // Bounded workflow: one selected whole batch, unrelated global coverage,
 // cached prior-token replay, acknowledgement and raw schema-digest invalidation.
 const initial_token=try a.dupe(u8,token);defer a.free(initial_token);
 try write(&app,3,4,"batch","{\"items\":[{\"operation\":\"replace\",\"arguments\":{\"collection\":\"facts\",\"id\":\"a\",\"expected_revision\":\"1\",\"body\":{\"n\":3}}},{\"operation\":\"delete\",\"arguments\":{\"collection\":\"facts\",\"id\":\"b\",\"expected_revision\":\"1\"}}]}");
 const unrelated:rural.state_engine.Command=.{ .batch=.{ .branch_id=1,.expected_head=5,.mutations=&.{.{ .put=.{ .key="unrelated",.value="coverage" } }} } };
 _=try db.transact((try db.status()).store_id, .{ .receipt_epoch=1, .context=(try db.status()).context,.request_id=.{6} ** 16,.request_hash=rural.state_engine.Engine.hashCommand(unrelated),.command=unrelated });
 try write(&app,70,6,"fork","{\"target_branch_id\":\"3\"}");
 const poll_args=try std.fmt.allocPrint(a,"{{\"collection\":\"facts\",\"cursor\":\"{s}\"}}",.{initial_token});defer a.free(poll_args);
 const changed=try request(&app,83,null,poll_args,"collection_feed_poll","owner");defer changed.deinit();try ok(changed);
 const batch=changed.value.object.get("result").?.object;
 try std.testing.expectEqualStrings("changes",batch.get("kind").?.string);
 try std.testing.expectEqualStrings("4",batch.get("from_exclusive").?.string);try std.testing.expectEqualStrings("7",batch.get("through_inclusive").?.string);
 const transactions=batch.get("transactions").?.array.items;try std.testing.expectEqual(@as(usize,1),transactions.len);
 try std.testing.expectEqualStrings("5",transactions[0].object.get("sequence").?.string);
 const changes=transactions[0].object.get("changes").?.array.items;try std.testing.expectEqual(@as(usize,2),changes.len);
 for(changes,[_][]const u8{"a","b"},0..) |row,id,index| {
  try std.testing.expectEqualStrings(id,row.object.get("id").?.string);try std.testing.expectEqualStrings("facts",row.object.get("collection").?.string);
  try std.testing.expectEqualStrings("2",row.object.get("revision").?.string);
  try std.testing.expectEqual(index==1,row.object.get("deleted").?.bool);
 }
 try std.testing.expectEqual(@as(i64,3),changes[0].object.get("body").?.object.get("n").?.integer);
 const repeated=try request(&app,84,null,poll_args,"collection_feed_poll","owner");defer repeated.deinit();try ok(repeated);
 try equalResult(changed,repeated);
 try write(&app,4,6,"batch","{\"items\":[{\"operation\":\"replace\",\"arguments\":{\"collection\":\"facts\",\"id\":\"a\",\"expected_revision\":\"2\",\"body\":{\"n\":4}}},{\"operation\":\"create\",\"arguments\":{\"collection\":\"facts\",\"id\":\"c\",\"body\":{\"n\":5}}}]}");
 const cached_after_write=try request(&app,88,null,poll_args,"collection_feed_poll","owner");defer cached_after_write.deinit();try ok(cached_after_write);
 try equalResult(changed,cached_after_write);
 try std.testing.expectEqualStrings("6",cached_after_write.value.object.get("view").?.object.get("snapshot").?.string);
 try std.testing.expectEqualStrings("7",cached_after_write.value.object.get("view").?.object.get("coverage_position").?.string);
 try std.testing.expectEqualStrings(&std.fmt.bytesToHex([_]u8{88} ** 16,.lower),cached_after_write.value.object.get("request_id").?.string);
 const next_token=batch.get("cursor").?.string;
 const next_args=try std.fmt.allocPrint(a,"{{\"collection\":\"facts\",\"cursor\":\"{s}\"}}",.{next_token});defer a.free(next_args);
 const acknowledged=try request(&app,85,null,next_args,"collection_feed_poll","owner");defer acknowledged.deinit();try ok(acknowledged);
 const next=acknowledged.value.object.get("result").?.object;
 try std.testing.expectEqualStrings("7",next.get("from_exclusive").?.string);try std.testing.expectEqualStrings("8",next.get("through_inclusive").?.string);
 const next_transactions=next.get("transactions").?.array.items;try std.testing.expectEqual(@as(usize,1),next_transactions.len);
 const next_changes=next_transactions[0].object.get("changes").?.array.items;try std.testing.expectEqual(@as(usize,2),next_changes.len);
 try std.testing.expectEqualStrings("8",next_transactions[0].object.get("sequence").?.string);
 for(next_changes,[_][]const u8{"a","c"},[_][]const u8{"3","1"},[_]i64{4,5}) |row,id,revision,n| {
  try std.testing.expectEqualStrings(id,row.object.get("id").?.string);try std.testing.expectEqualStrings(revision,row.object.get("revision").?.string);
  try std.testing.expectEqualStrings("facts",row.object.get("collection").?.string);try std.testing.expect(!row.object.get("deleted").?.bool);
  try std.testing.expectEqual(n,row.object.get("body").?.object.get("n").?.integer);
 }
 const discarded=try request(&app,86,null,poll_args,"collection_feed_poll","owner");defer discarded.deinit();try denied(discarded,"stale_cursor");
 // Raw catalog replacement deliberately preserves state.Context versions.
 const before_context=(try db.status()).context;
 const altered:rural.document_schema.Definition=.{ .id="fact",.version=1,.fields=&.{.{ .name="n",.primitive=.integer,.required=true,.max=10 }} };
 const catalog_bytes=try rural.schema_catalog.encode(a,altered);defer a.free(catalog_bytes);
 const catalog_command:rural.state_engine.Command=.{ .batch=.{ .branch_id=1,.expected_head=8,.mutations=&.{.{ .put=.{ .key="schema/facts",.value=catalog_bytes } }} } };
 _=try db.transact((try db.status()).store_id, .{ .receipt_epoch=1, .context=before_context,.request_id=.{8} ** 16,.request_hash=rural.state_engine.Engine.hashCommand(catalog_command),.command=catalog_command });
 try std.testing.expectEqualDeep(before_context,(try db.status()).context);
 const invalidated=try request(&app,87,null,next_args,"collection_feed_poll","owner");defer invalidated.deinit();try denied(invalidated,"stale_cursor");
 try std.testing.expectEqual(@as(u64,9),(try db.status()).sequence);
 const release_args=try std.fmt.allocPrint(a,"{{\"cursor\":\"{s}\"}}",.{token});defer a.free(release_args);
 const released=try request(&app,82,null,release_args,"collection_feed_release","owner");defer released.deinit();try ok(released);
 try std.testing.expectEqual(@as(u64,9),(try db.status()).sequence);
}
fn equalResult(left:Reply,right:Reply) !void {
 const left_bytes=try std.json.Stringify.valueAlloc(a,left.value.object.get("result").?,.{});defer a.free(left_bytes);
 const right_bytes=try std.json.Stringify.valueAlloc(a,right.value.object.get("result").?,.{});defer a.free(right_bytes);
 try std.testing.expectEqualStrings(left_bytes,right_bytes);
}

// Derive the existing public field type; no new root export or source test hook.
fn putDeep(db: *rural.database.Database, identity: u8, depth: usize, revision: u64) !void {
 var arena=std.heap.ArenaAllocator.init(a);defer arena.deinit();const owned=arena.allocator();
 const arrays=try owned.alloc(std.array_list.Managed(std.json.Value),depth);
 var value:std.json.Value=.null;
 for(arrays) |*array| {array.*=.init(owned);try array.append(value);value=.{ .array=array.* };}
 var body:std.json.ObjectMap=.empty;try body.put(owned,"n",.{ .integer=3 });try body.put(owned,"payload",value);
 const encoded=try rural.document.encode(owned,.{ .id="a",.collection="facts",.schema_id="fact",.schema_version=1,.revision=revision,.owner_id="owner",.scope_id="facts" },.{ .object=body });
 const current=try db.status();const head=(try db.branchInfo(1,current.context)).head;
 const command:rural.state_engine.Command=.{ .batch=.{ .branch_id=1,.expected_head=head,.mutations=&.{.{ .put=.{ .key="document/facts/a",.value=encoded } }} } };
 _=try db.transact(current.store_id,.{ .receipt_epoch=1,.context=current.context,.request_id=.{identity} ** 16,.request_hash=rural.state_engine.Engine.hashCommand(command),.command=command });
}
test "native deepest legal stored envelope produces whole poll21 and rejects deeper input without cursor advance" {
 var tmp=std.testing.tmpDir(.{});defer tmp.cleanup();const io=std.testing.io;
 try tmp.dir.createDir(io,"deep",.fromMode(0o700));
 var db=try rural.database.Database.openNative(a,io,tmp.dir,"deep",.{ .mode=.create,.store_id=.{51} ** 16,.incarnation=.{52} ** 16,.receipt_cap=64,.max_total_read_bytes=256*1024*1024,.max_total_write_bytes=64*1024*1024 });defer db.close();
 try rural.service_profile.bootstrap(&db);
 var app:App=.{ .database=&db,.session_id=.{53} ** 16 };defer app.deinitLeases();
 try write(&app,1,0,"define_schema","{\"collection\":\"facts\",\"schema\":{\"format\":\"3\",\"id\":\"fact\",\"version\":\"1\",\"fields\":[{\"name\":\"n\",\"primitive\":\"integer\",\"required\":true},{\"name\":\"payload\",\"primitive\":\"array\"}]}}");
 try write(&app,2,3,"create","{\"collection\":\"facts\",\"id\":\"a\",\"body\":{\"n\":1}}");
 const opened=try request(&app,80,null,"{\"collection\":\"facts\"}","collection_feed_open","owner");defer opened.deinit();try ok(opened);
 const args=try std.fmt.allocPrint(a,"{{\"collection\":\"facts\",\"cursor\":\"{s}\"}}",.{opened.value.object.get("result").?.object.get("cursor").?.string});defer a.free(args);
 try putDeep(&db,3,14,2);
 const changed=try request(&app,81,null,args,"collection_feed_poll","owner");defer changed.deinit();try ok(changed);
 const transactions=changed.value.object.get("result").?.object.get("transactions").?.array.items;
 try std.testing.expectEqual(@as(usize,1),transactions.len);
 const changes=transactions[0].object.get("changes").?.array.items;try std.testing.expectEqual(@as(usize,1),changes.len);
 var nested=changes[0].object.get("body").?.object.get("payload").?;
 for(0..14) |_| {try std.testing.expect(nested==.array);try std.testing.expectEqual(@as(usize,1),nested.array.items.len);nested=nested.array.items[0];}
 try std.testing.expect(nested==.null); // Whole stored16 + five poll wrappers =21.
 const next_args=try std.fmt.allocPrint(a,"{{\"collection\":\"facts\",\"cursor\":\"{s}\"}}",.{changed.value.object.get("result").?.object.get("cursor").?.string});defer a.free(next_args);
 const token_before=app.feeds.?.next_token;
 try putDeep(&db,4,15,3); // Opaque raw KV may store bytes; interpreted feed depth must refuse.
 const refused=try request(&app,82,null,next_args,"collection_feed_poll","owner");defer refused.deinit();
 try std.testing.expect(!refused.value.object.get("ok").?.bool);try std.testing.expect(refused.value.object.get("result")==null);
 try std.testing.expectEqual(token_before,app.feeds.?.next_token);try std.testing.expect(!app.feeds.?.preparing);
 try std.testing.expectEqual(@as(usize,0),db.native_budget.?.operations.load(.acquire));
}

test "native snapshot feed crosses preserved RAM32 boundary using a tiny33 entry root" {
 var tmp=std.testing.tmpDir(.{});defer tmp.cleanup();const io=std.testing.io;
 try tmp.dir.createDir(io,"visits",.fromMode(0o700));
 var db=try rural.database.Database.openNative(a,io,tmp.dir,"visits",.{ .mode=.create,.store_id=.{61} ** 16,.incarnation=.{62} ** 16,.receipt_cap=64,.max_total_read_bytes=256*1024*1024,.max_total_write_bytes=64*1024*1024 });defer db.close();
 try rural.service_profile.bootstrap(&db);
 var app:App=.{ .database=&db,.session_id=.{63} ** 16 };defer app.deinitLeases();
 try write(&app,1,0,"define_schema",schema_args);try write(&app,2,3,"batch",seed);
 var arena=std.heap.ArenaAllocator.init(a);defer arena.deinit();const owned=arena.allocator();
 var at:usize=0;
 for(0..4) |batch| {
  const count=@min(@as(usize,8),30-at);const mutations=try owned.alloc(rural.state_engine.Mutation,count);
  for(mutations) |*mutation| {const key=try std.fmt.allocPrint(owned,"raw/{d}",.{at});mutation.*=.{ .put=.{ .key=key,.value="x" } };at+=1;}
  const current=try db.status();const head=(try db.branchInfo(1,current.context)).head;
  const command:rural.state_engine.Command=.{ .batch=.{ .branch_id=1,.expected_head=head,.mutations=mutations } };
  _=try db.transact(current.store_id,.{ .receipt_epoch=1,.context=current.context,.request_id=.{@as(u8,@intCast(10+batch))} ** 16,.request_hash=rural.state_engine.Engine.hashCommand(command),.command=command });
 }
 try std.testing.expectEqual(@as(usize,30),at);
 const opened=try request(&app,80,null,"{\"collection\":\"facts\"}","collection_feed_open","owner");defer opened.deinit();try ok(opened);
 const rows=opened.value.object.get("result").?.object.get("documents").?.array.items;
 try std.testing.expectEqual(@as(usize,2),rows.len);
 for(rows,[_][]const u8{"a","b"},[_]i64{1,2}) |row,id,n| {try std.testing.expectEqualStrings(id,row.object.get("id").?.string);try std.testing.expectEqual(n,row.object.get("body").?.object.get("n").?.integer);}
 try std.testing.expectEqualStrings("8",opened.value.object.get("result").?.object.get("sequence").?.string);
 // This proves 33 actual logical visits, not the 2048/2049 boundary.
 try std.testing.expectEqual(@as(usize,0),db.native_budget.?.operations.load(.acquire));
}

test "native snapshot selected8 cap refuses9 without publishing a partial cursor" {
 var tmp=std.testing.tmpDir(.{});defer tmp.cleanup();const io=std.testing.io;
 try tmp.dir.createDir(io,"selected",.fromMode(0o700));
 var db=try rural.database.Database.openNative(a,io,tmp.dir,"selected",.{ .mode=.create,.store_id=.{71} ** 16,.incarnation=.{72} ** 16,.receipt_cap=64,.max_total_read_bytes=256*1024*1024,.max_total_write_bytes=64*1024*1024 });defer db.close();
 try rural.service_profile.bootstrap(&db);
 var app:App=.{ .database=&db,.session_id=.{73} ** 16 };defer app.deinitLeases();
 try write(&app,1,0,"define_schema",schema_args);
 var items=std.array_list.Managed(u8).init(a);defer items.deinit();try items.appendSlice("{\"items\":[");
 for(0..8) |index| {
  if(index!=0) try items.append(',');
  const encoded=try std.fmt.allocPrint(a,"{{\"operation\":\"create\",\"arguments\":{{\"collection\":\"facts\",\"id\":\"{c}\",\"body\":{{\"n\":{d}}}}}}}",.{@as(u8,@intCast('a'+index)),index+1});defer a.free(encoded);try items.appendSlice(encoded);
 }
 try items.appendSlice("]}");try write(&app,2,3,"batch",items.items);
 const opened=try request(&app,80,null,"{\"collection\":\"facts\"}","collection_feed_open","owner");defer opened.deinit();try ok(opened);
 const rows=opened.value.object.get("result").?.object.get("documents").?.array.items;try std.testing.expectEqual(@as(usize,8),rows.len);
 try write(&app,3,4,"create","{\"collection\":\"facts\",\"id\":\"i\",\"body\":{\"n\":9}}");
 const token_before=app.feeds.?.next_token;
 const refused=try request(&app,81,null,"{\"collection\":\"facts\"}","collection_feed_open","owner");defer refused.deinit();
 try std.testing.expect(!refused.value.object.get("ok").?.bool);try std.testing.expect(refused.value.object.get("result")==null);
 try std.testing.expectEqual(token_before,app.feeds.?.next_token);try std.testing.expect(!app.feeds.?.preparing);
 const args=try std.fmt.allocPrint(a,"{{\"collection\":\"facts\",\"cursor\":\"{s}\"}}",.{opened.value.object.get("result").?.object.get("cursor").?.string});defer a.free(args);
 const changed=try request(&app,82,null,args,"collection_feed_poll","owner");defer changed.deinit();try ok(changed);
 const transactions=changed.value.object.get("result").?.object.get("transactions").?.array.items;try std.testing.expectEqual(@as(usize,1),transactions.len);
 const changes=transactions[0].object.get("changes").?.array.items;try std.testing.expectEqual(@as(usize,1),changes.len);try std.testing.expectEqualStrings("i",changes[0].object.get("id").?.string);
 try std.testing.expectEqual(@as(usize,0),db.native_budget.?.operations.load(.acquire));
}

test "native feed capture pins matching literal data and history while a later root publishes" {
 var tmp=std.testing.tmpDir(.{});defer tmp.cleanup();const io=std.testing.io;
 try tmp.dir.createDir(io,"coherent",.fromMode(0o700));
 var db=try rural.database.Database.openNative(a,io,tmp.dir,"coherent",.{ .mode=.create,.store_id=.{81} ** 16,.incarnation=.{82} ** 16,.receipt_cap=64,.max_total_read_bytes=256*1024*1024,.max_total_write_bytes=64*1024*1024 });defer db.close();
 try rural.service_profile.bootstrap(&db);
 var app:App=.{ .database=&db,.session_id=.{83} ** 16 };defer app.deinitLeases();
 try write(&app,1,0,"define_schema",schema_args);try write(&app,2,3,"batch",seed);
 var old=try db.captureFeed(.{ .branch_id=1,.context=(try db.status()).context,.max_log_bytes=65536,.after_sequence=4 });defer old.deinit();
 try write(&app,3,4,"replace","{\"collection\":\"facts\",\"id\":\"a\",\"expected_revision\":\"1\",\"body\":{\"n\":3}}");
 try std.testing.expectEqual(@as(u64,4),old.sequence);try std.testing.expect((try old.next())==null);
 var buffer:[8192]u8=undefined;
 const old_value=(try old.source().getInto("document/facts/a",&buffer,null)).?.value;
 var old_doc=try std.json.parseFromSlice(std.json.Value,a,old_value,.{ .allocate=.alloc_always });defer old_doc.deinit();
 try std.testing.expectEqual(@as(i64,1),old_doc.value.object.get("body").?.object.get("n").?.integer);
 var current=try db.captureFeed(.{ .branch_id=1,.context=(try db.status()).context,.max_log_bytes=65536,.after_sequence=4 });defer current.deinit();
 try std.testing.expectEqual(@as(u64,5),current.sequence);
 const frame=(try current.next()).?;try std.testing.expectEqual(@as(u64,5),frame.sequence);
 var decoded=try rural.intent_codec.decode(a,frame.payload,.{ .max_encoded_bytes=80*1024,.max_mutations=8,.max_key_bytes=247,.max_value_bytes=8192 });defer decoded.deinit();
 const value=(try current.source().getInto("document/facts/a",&buffer,null)).?.value;
 var current_doc=try std.json.parseFromSlice(std.json.Value,a,value,.{ .allocate=.alloc_always });defer current_doc.deinit();
 try std.testing.expectEqual(@as(i64,3),current_doc.value.object.get("body").?.object.get("n").?.integer);
 const batch=decoded.request.command.batch;try std.testing.expectEqual(@as(usize,1),batch.mutations.len);
 try std.testing.expectEqualSlices(u8,value,batch.mutations[0].put.value);
 try std.testing.expectEqual(@as(u64,5),current.source().disk.physicalIdentity().sequence);
 try std.testing.expectEqual(@as(u64,4),old.source().disk.physicalIdentity().sequence);
}

var literal_now: u64 = 100;
fn literalClock(_: std.Io) anyerror!u64 { return literal_now; }
test "native public feed authority expiry release and reopen require explicit resnapshot" {
 var tmp=std.testing.tmpDir(.{});defer tmp.cleanup();const io=std.testing.io;
 try tmp.dir.createDir(io,"feed-expiry",.fromMode(0o700));
 var db=try rural.database.Database.openNative(a,io,tmp.dir,"feed-expiry",.{ .mode=.create,.store_id=.{91} ** 16,.incarnation=.{92} ** 16,.receipt_cap=64,.max_total_read_bytes=256*1024*1024,.max_total_write_bytes=64*1024*1024 });
 var live=true;defer if(live) db.close();
 try rural.service_profile.bootstrap(&db);
 var app:App=.{ .database=&db,.session_id=.{1} ** 16,.clock_fn=literalClock };defer app.deinitLeases();
 literal_now=100;
 try write(&app,1,0,"define_schema",schema_args);try write(&app,2,3,"batch",seed);
 const opened=try request(&app,80,null,"{\"collection\":\"facts\"}","collection_feed_open","owner");defer opened.deinit();try ok(opened);
 const token=opened.value.object.get("result").?.object.get("cursor").?.string;
 const args=try std.fmt.allocPrint(a,"{{\"collection\":\"facts\",\"cursor\":\"{s}\"}}",.{token});defer a.free(args);
 const revoked=try requestAuthorized(&app,90,null,args,"collection_feed_poll","owner",false);defer revoked.deinit();try denied(revoked,"forbidden");
 try std.testing.expectEqual(@as(u64,4),(try db.status()).sequence);
 literal_now=30101;
 const expired=try request(&app,81,null,args,"collection_feed_poll","owner");defer expired.deinit();try denied(expired,"stale_cursor");
 const fresh=try request(&app,82,null,"{\"collection\":\"facts\"}","collection_feed_open","owner");defer fresh.deinit();try ok(fresh);
 const fresh_args=try std.fmt.allocPrint(a,"{{\"collection\":\"facts\",\"cursor\":\"{s}\"}}",.{fresh.value.object.get("result").?.object.get("cursor").?.string});defer a.free(fresh_args);
 const release_args=try std.fmt.allocPrint(a,"{{\"cursor\":\"{s}\"}}",.{fresh.value.object.get("result").?.object.get("cursor").?.string});defer a.free(release_args);
 const released=try request(&app,83,null,release_args,"collection_feed_release","owner");defer released.deinit();try ok(released);
 const after_release=try request(&app,84,null,fresh_args,"collection_feed_poll","owner");defer after_release.deinit();try denied(after_release,"stale_cursor");
 const before_reopen=try request(&app,85,null,"{\"collection\":\"facts\"}","collection_feed_open","owner");defer before_reopen.deinit();try ok(before_reopen);
 const old_args=try std.fmt.allocPrint(a,"{{\"collection\":\"facts\",\"cursor\":\"{s}\"}}",.{before_reopen.value.object.get("result").?.object.get("cursor").?.string});defer a.free(old_args);
 app.deinitLeases();live=false;db.close();db=try rural.database.Database.openNative(a,io,tmp.dir,"feed-expiry",.{ .mode=.existing,.store_id=.{91} ** 16,.incarnation=.{92} ** 16,.receipt_cap=64,.max_total_read_bytes=256*1024*1024,.max_total_write_bytes=64*1024*1024 });live=true;
 app=.{ .database=&db,.session_id=.{1} ** 16,.clock_fn=literalClock };
 const stale=try request(&app,86,null,old_args,"collection_feed_poll","owner");defer stale.deinit();try denied(stale,"stale_cursor");
 try std.testing.expectEqual(@as(u64,4),(try db.status()).sequence);
 const resnapshot=try request(&app,87,null,"{\"collection\":\"facts\"}","collection_feed_open","owner");defer resnapshot.deinit();try ok(resnapshot);
 try std.testing.expectEqual(@as(usize,2),resnapshot.value.object.get("result").?.object.get("documents").?.array.items.len);
}

test "native public feed resnapshots after retired history and accepts exact floor minus one capture" {
 var tmp=std.testing.tmpDir(.{});defer tmp.cleanup();const io=std.testing.io;
 try tmp.dir.createDir(io,"retired",.fromMode(0o700));
 var db=try rural.database.Database.openNative(a,io,tmp.dir,"retired",.{ .mode=.create,.store_id=.{101} ** 16,.incarnation=.{102} ** 16,.receipt_cap=64,.max_total_read_bytes=256*1024*1024,.max_total_write_bytes=64*1024*1024 });defer db.close();
 try rural.service_profile.bootstrap(&db);
 var app:App=.{ .database=&db,.session_id=.{103} ** 16 };defer app.deinitLeases();
 try write(&app,1,0,"define_schema",schema_args);try write(&app,2,3,"batch",seed);
 const opened=try request(&app,80,null,"{\"collection\":\"facts\"}","collection_feed_open","owner");defer opened.deinit();try ok(opened);
 const args=try std.fmt.allocPrint(a,"{{\"collection\":\"facts\",\"cursor\":\"{s}\"}}",.{opened.value.object.get("result").?.object.get("cursor").?.string});defer a.free(args);
 // Real canonical control history; caller namespace/epoch is frozen per intent.
 for([_]u64{1,2},0..) |epoch,index| {
  const status=try db.status();
  const command:rural.state_engine.Command=.{ .rotate_receipts=.{ .expected_active=epoch,.new_floor=epoch } };
  try app.index_proofs.invalidateNative(io);
  _=try db.transact(status.store_id,.{ .receipt_epoch=epoch,.context=status.context,.request_id=.{@as(u8,@intCast(20+index))} ** 16,.request_hash=rural.state_engine.Engine.hashCommand(command),.command=command });
 }
 const status=try db.status();try std.testing.expectEqual(@as(u64,6),status.sequence);
 const stale=try request(&app,81,null,args,"collection_feed_poll","owner");defer stale.deinit();try denied(stale,"stale_cursor");
 try std.testing.expectError(error.ReceiptExpired,db.captureFeed(.{ .branch_id=1,.context=status.context,.after_sequence=4,.max_log_bytes=65536 }));
 var boundary=try db.captureFeed(.{ .branch_id=1,.context=status.context,.after_sequence=5,.max_log_bytes=65536 });
 { defer boundary.deinit();try std.testing.expectEqual(@as(u64,5),boundary.floor);try std.testing.expectEqual(@as(u64,5),boundary.start_sequence);
  const frame=(try boundary.next()).?;try std.testing.expectEqual(@as(u64,6),frame.sequence);
  var decoded=try rural.intent_codec.decode(a,frame.payload,.{ .max_encoded_bytes=80*1024,.max_mutations=8,.max_key_bytes=247,.max_value_bytes=8192 });defer decoded.deinit();
  try std.testing.expectEqual(@as(u64,2),decoded.request.receipt_epoch);try std.testing.expectEqual(@as(u64,2),decoded.request.command.rotate_receipts.new_floor);
 }
 const fresh=try request(&app,82,null,"{\"collection\":\"facts\"}","collection_feed_open","owner");defer fresh.deinit();try ok(fresh);
 try std.testing.expectEqualStrings("6",fresh.value.object.get("result").?.object.get("sequence").?.string);
 const rows=fresh.value.object.get("result").?.object.get("documents").?.array.items;try std.testing.expectEqual(@as(usize,2),rows.len);
 for(rows,[_]i64{1,2}) |row,n| try std.testing.expectEqual(n,row.object.get("body").?.object.get("n").?.integer);
}

const CancellationGate=struct {
 ready:std.Io.Event=.unset,
 block:std.Io.Event=.unset,
 calls:std.atomic.Value(usize)=.init(0),
 reached:std.atomic.Value(bool)=.init(false),
};
var cancellation_gate:?*CancellationGate=null;
fn cancelAtDelivery(io:std.Io) anyerror!u64 {
 const gate=cancellation_gate.?;
 if(gate.calls.fetchAdd(1,.acq_rel)==1) {
  gate.reached.store(true,.release);gate.ready.set(io);
  try gate.block.wait(io);
 }
 return 100;
}
fn canceledOpen(app:*App,gate:*CancellationGate) !void {
 defer gate.ready.set(app.database.io);
 const reply=try request(app,80,null,"{\"collection\":\"facts\"}","collection_feed_open","owner");defer reply.deinit();
 try ok(reply);
}
test "actual native feed callback cancellation rolls back provisional cursor and drains owned buffers" {
 var runtime:std.Io.Threaded=.init(a,.{ .concurrent_limit=.limited(16) });defer runtime.deinit();const io=runtime.io();
 var tmp=std.testing.tmpDir(.{});defer tmp.cleanup();
 try tmp.dir.createDir(io,"cancel",.fromMode(0o700));
 var db=try rural.database.Database.openNative(a,io,tmp.dir,"cancel",.{ .mode=.create,.store_id=.{111} ** 16,.incarnation=.{112} ** 16,.receipt_cap=64,.max_total_read_bytes=256*1024*1024,.max_total_write_bytes=64*1024*1024 });defer db.close();
 try rural.service_profile.bootstrap(&db);
 var app:App=.{ .database=&db,.session_id=.{113} ** 16 };defer app.deinitLeases();
 try write(&app,1,0,"define_schema",schema_args);try write(&app,2,3,"batch",seed);
 var gate:CancellationGate=.{};cancellation_gate=&gate;defer cancellation_gate=null;
 app.clock_fn=cancelAtDelivery;
 var pending=try io.concurrent(canceledOpen,.{&app,&gate});defer _=pending.cancel(io) catch {};
 try gate.ready.wait(io);
 try std.testing.expect(gate.reached.load(.acquire));
 try std.testing.expectError(error.Canceled,pending.cancel(io));
 try std.testing.expect(app.feeds!=null);try std.testing.expect(!app.feeds.?.preparing);
 try std.testing.expectEqual(@as(u64,1),app.feeds.?.next_token);
 try std.testing.expectEqual(@as(usize,0),db.native_budget.?.operations.load(.acquire));
 try std.testing.expectEqual(@as(u64,4),(try db.status()).sequence);
 app.clock_fn=literalClock;literal_now=100;
 const fresh=try request(&app,81,null,"{\"collection\":\"facts\"}","collection_feed_open","owner");defer fresh.deinit();try ok(fresh);
 try std.testing.expectEqualStrings("1",fresh.value.object.get("result").?.object.get("cursor").?.string);
}

test "native feed canonical history quota refuses a legal bounded transaction without partial acknowledgement" {
 var tmp=std.testing.tmpDir(.{});defer tmp.cleanup();const io=std.testing.io;
 try tmp.dir.createDir(io,"quota",.fromMode(0o700));
 var db=try rural.database.Database.openNative(a,io,tmp.dir,"quota",.{ .mode=.create,.store_id=.{121} ** 16,.incarnation=.{122} ** 16,.receipt_cap=64,.max_total_read_bytes=256*1024*1024,.max_total_write_bytes=64*1024*1024 });defer db.close();
 try rural.service_profile.bootstrap(&db);
 var app:App=.{ .database=&db,.session_id=.{123} ** 16 };defer app.deinitLeases();
 try write(&app,1,0,"define_schema",schema_args);try write(&app,2,3,"batch",seed);
 const opened=try request(&app,80,null,"{\"collection\":\"facts\"}","collection_feed_open","owner");defer opened.deinit();try ok(opened);
 const args=try std.fmt.allocPrint(a,"{{\"collection\":\"facts\",\"cursor\":\"{s}\"}}",.{opened.value.object.get("result").?.object.get("cursor").?.string});defer a.free(args);
 const bytes=[_]u8{'x'} ** 8192;
 var mutations:[8]rural.state_engine.Mutation=undefined;
 for(&mutations,[_][]const u8{"q0","q1","q2","q3","q4","q5","q6","q7"}) |*mutation,key| mutation.*=.{ .put=.{ .key=key,.value=&bytes } };
 const command:rural.state_engine.Command=.{ .batch=.{ .branch_id=1,.expected_head=4,.mutations=&mutations } };
 const status=try db.status();_=try db.transact(status.store_id,.{ .receipt_epoch=1,.context=status.context,.request_id=.{30} ** 16,.request_hash=rural.state_engine.Engine.hashCommand(command),.command=command });
 const token_before=app.feeds.?.next_token;
 const refused=try request(&app,81,null,args,"collection_feed_poll","owner");defer refused.deinit();try denied(refused,"limit_exceeded");
 try std.testing.expectEqual(token_before,app.feeds.?.next_token);try std.testing.expect(!app.feeds.?.preparing);
 try std.testing.expectEqual(@as(u64,5),(try db.status()).sequence);
 try std.testing.expectEqual(@as(usize,0),db.native_budget.?.operations.load(.acquire));
}

fn waitReady(gate:*CancellationGate,io:std.Io) std.Io.Cancelable!void {try gate.ready.wait(io);}
fn waitFeedDeadline(io:std.Io,deadline:std.Io.Clock.Timestamp) std.Io.Cancelable!void {try deadline.wait(io);}
fn boundedReady(gate:*CancellationGate,io:std.Io) !void {
 const Completion=union(enum){ready:std.Io.Cancelable!void,timeout:std.Io.Cancelable!void};
 var results:[2]Completion=undefined;var selected:std.Io.Select(Completion)=.init(io,&results);defer selected.cancelDiscard();
 try selected.concurrent(.ready,waitReady,.{gate,io});
 try selected.concurrent(.timeout,waitFeedDeadline,.{io,std.Io.Clock.Timestamp.fromNow(io,.{ .raw=.fromSeconds(5),.clock=.awake })});
 switch(try selected.await()){.ready=>|result|try result,.timeout=>return error.TestTimedOut}
}
test "native loopback cancellation joins handler and connection owners before database close" {
 var runtime:std.Io.Threaded=.init(a,.{ .concurrent_limit=.limited(16) });defer runtime.deinit();const io=runtime.io();
 var tmp=std.testing.tmpDir(.{});defer tmp.cleanup();try tmp.dir.createDir(io,"transport",.fromMode(0o700));
 var db=try rural.database.Database.openNative(a,io,tmp.dir,"transport",.{ .mode=.create,.store_id=.{131} ** 16,.incarnation=.{132} ** 16,.receipt_cap=64,.max_total_read_bytes=256*1024*1024,.max_total_write_bytes=64*1024*1024 });defer db.close();
 try rural.service_profile.bootstrap(&db);var app:App=.{ .database=&db,.session_id=.{133} ** 16 };defer app.deinitLeases();
 try write(&app,1,0,"define_schema",schema_args);try write(&app,2,3,"batch",seed);
 const transport=rural.service_loopback;
 var server=try transport.Server.start(a,io,.{ .token="feed-secret",.max_connections=1,.max_requests_per_connection=1,.max_response_bytes=65536,.callback_memory_bytes=256*1024 });defer server.close();
 var gate:CancellationGate=.{};cancellation_gate=&gate;defer cancellation_gate=null;app.clock_fn=cancelAtDelivery;
 var running=try io.concurrent(transport.Server.run,.{&server,transport.Handler{ .context=&app,.function=App.dispatch }});defer running.cancel(io) catch {};
 const body=try std.fmt.allocPrint(a,"{{\"protocol\":\"rural.prototype/2\",\"receipt_epoch\":\"1\",\"store_id\":\"{s}\",\"session_id\":\"{s}\",\"request_id\":\"{s}\",\"branch_id\":\"1\",\"operation\":\"collection_feed_open\",\"arguments\":{{\"collection\":\"facts\"}}}}",.{std.fmt.bytesToHex((try db.status()).store_id,.lower),std.fmt.bytesToHex(app.session_id,.lower),std.fmt.bytesToHex([_]u8{80} ** 16,.lower)});defer a.free(body);
 const wire=try std.fmt.allocPrint(a,"POST /v1/query HTTP/1.1\r\nHost: 127.0.0.1:{d}\r\nAuthorization: Bearer feed-secret\r\nContent-Type: application/json\r\nContent-Length: {d}\r\nConnection: close\r\n\r\n{s}",.{server.port(),body.len,body});defer a.free(wire);
 const address:std.Io.net.IpAddress=.{ .ip4=.{ .bytes=.{127,0,0,1},.port=server.port() } };
 const stream=try address.connect(io,.{ .mode=.stream });defer stream.close(io);var writer=stream.writer(io,&.{});try writer.interface.writeAll(wire);
 try boundedReady(&gate,io);try std.testing.expect(gate.reached.load(.acquire));
 try std.testing.expectError(error.Canceled,running.cancel(io));
 try std.testing.expectEqual(@as(usize,0),server.active_connections.load(.acquire));try std.testing.expect(!server.running.load(.acquire));
 try std.testing.expect(!app.feeds.?.preparing);try std.testing.expectEqual(@as(u64,1),app.feeds.?.next_token);
 try std.testing.expectEqual(@as(usize,0),db.native_budget.?.operations.load(.acquire));
 try std.testing.expectEqual(@as(u64,4),(try db.status()).sequence);
 // Server cancellation joins callbacks and releases request/response ownership;
 // the client socket is closed by its own defer, not forcibly by the database.
 server.close();app.deinitLeases();try db.closeChecked();
 // Idempotent final defers exercise no dangling database/server owners.
}
