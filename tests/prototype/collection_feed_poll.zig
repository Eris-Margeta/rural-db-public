//! Actual owner-only feed baseline; four publications including bootstrap/schema.
const std=@import("std");
const rural=@import("rural");
const a=std.testing.allocator;
const App=rural.service_application.Application;
const Reply=std.json.Parsed(std.json.Value);
const options:rural.database.Options=.{ .journal=.{ .max_payload=8192,.max_log_bytes=65536 },.state=.{ .max_receipts=1024,.max_records_per_branch=8,.max_mutations=8,.max_branches=2,.max_key_bytes=1024,.max_value_bytes=4096,.max_request_bytes=8192 } };
fn request(app:*App,id:u8,head:?u64,args:[]const u8,operation:[]const u8,principal:[]const u8) !Reply {
    const expected=if(head) |h| try std.fmt.allocPrint(a,",\"expected_head\":\"{d}\"",.{h}) else try a.dupe(u8,""); defer a.free(expected);
    const body=try std.fmt.allocPrint(a,"{{\"protocol\":\"rural.prototype/2\",\"receipt_epoch\":\"1\",\"store_id\":\"{s}\",\"session_id\":\"{s}\",\"request_id\":\"{s}\",\"branch_id\":\"1\"{s},\"operation\":\"{s}\",\"arguments\":{s}}}",.{std.fmt.bytesToHex((try app.database.status()).store_id,.lower),std.fmt.bytesToHex(app.session_id,.lower),std.fmt.bytesToHex([_]u8{id} ** 16,.lower),expected,operation,args}); defer a.free(body);
    var arena=std.heap.ArenaAllocator.init(a); defer arena.deinit();
    const io=app.database.io;
    const raw=try App.dispatch(app,.{ .allocator=arena.allocator(),.io=io,.body=body,.route=if(head==null) .query else .command,.principal_id=principal,.can_write=true,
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
test "authorized ordinary collection baseline precedes public feed open capability" {
 var tmp=std.testing.tmpDir(.{});defer tmp.cleanup();
 var db=try rural.database.Database.open(a,std.testing.io,tmp.dir,"feed",options);defer db.close();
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
 var before=try db.snapshot(1,(try db.status()).context);defer before.deinit();try std.testing.expect(before.count()<=8);
 const opened=try request(&app,81,null,"{\"collection\":\"facts\"}","collection_feed_open","owner");defer opened.deinit();
 if(!opened.value.object.get("ok").?.bool) {
  // Current read owner rejects unknown operation, rather than unknown query args.
  try denied(opened,"unsupported_operation");
  try std.testing.expectEqual(@as(u64,4),(try db.status()).sequence);
  var after=try db.snapshot(1,(try db.status()).context);defer after.deinit();
  try std.testing.expectEqual(before.count(),after.count());
  var iterator=before.data.iterator();defer iterator.deinit();while(iterator.next()) |entry| try std.testing.expectEqualSlices(u8,entry.value,after.get(entry.key).?);
  return error.CollectionFeedNotSupported;
 }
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
 const poll_args=try std.fmt.allocPrint(a,"{{\"collection\":\"facts\",\"cursor\":\"{s}\"}}",.{initial_token});defer a.free(poll_args);
 const changed=try request(&app,83,null,poll_args,"collection_feed_poll","owner");defer changed.deinit();try ok(changed);
 const batch=changed.value.object.get("result").?.object;
 try std.testing.expectEqualStrings("changes",batch.get("kind").?.string);
 try std.testing.expectEqualStrings("4",batch.get("from_exclusive").?.string);try std.testing.expectEqualStrings("6",batch.get("through_inclusive").?.string);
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
 try std.testing.expectEqualStrings("6",cached_after_write.value.object.get("view").?.object.get("coverage_position").?.string);
 try std.testing.expectEqualStrings(&std.fmt.bytesToHex([_]u8{88} ** 16,.lower),cached_after_write.value.object.get("request_id").?.string);
 const next_token=batch.get("cursor").?.string;
 const next_args=try std.fmt.allocPrint(a,"{{\"collection\":\"facts\",\"cursor\":\"{s}\"}}",.{next_token});defer a.free(next_args);
 const acknowledged=try request(&app,85,null,next_args,"collection_feed_poll","owner");defer acknowledged.deinit();try ok(acknowledged);
 const next=acknowledged.value.object.get("result").?.object;
 try std.testing.expectEqualStrings("6",next.get("from_exclusive").?.string);try std.testing.expectEqualStrings("7",next.get("through_inclusive").?.string);
 const next_transactions=next.get("transactions").?.array.items;try std.testing.expectEqual(@as(usize,1),next_transactions.len);
 const next_changes=next_transactions[0].object.get("changes").?.array.items;try std.testing.expectEqual(@as(usize,2),next_changes.len);
 try std.testing.expectEqualStrings("7",next_transactions[0].object.get("sequence").?.string);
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
 const catalog_command:rural.state_engine.Command=.{ .batch=.{ .branch_id=1,.expected_head=7,.mutations=&.{.{ .put=.{ .key="schema/facts",.value=catalog_bytes } }} } };
 _=try db.transact((try db.status()).store_id, .{ .receipt_epoch=1, .context=before_context,.request_id=.{8} ** 16,.request_hash=rural.state_engine.Engine.hashCommand(catalog_command),.command=catalog_command });
 try std.testing.expectEqualDeep(before_context,(try db.status()).context);
 const invalidated=try request(&app,87,null,next_args,"collection_feed_poll","owner");defer invalidated.deinit();try denied(invalidated,"stale_cursor");
 try std.testing.expectEqual(@as(u64,8),(try db.status()).sequence);
 const release_args=try std.fmt.allocPrint(a,"{{\"cursor\":\"{s}\"}}",.{token});defer a.free(release_args);
 const released=try request(&app,82,null,release_args,"collection_feed_release","owner");defer released.deinit();try ok(released);
 try std.testing.expectEqual(@as(u64,8),(try db.status()).sequence);
}

fn equalResult(left:Reply,right:Reply) !void {
 const left_bytes=try std.json.Stringify.valueAlloc(a,left.value.object.get("result").?,.{});defer a.free(left_bytes);
 const right_bytes=try std.json.Stringify.valueAlloc(a,right.value.object.get("result").?,.{});defer a.free(right_bytes);
 try std.testing.expectEqualStrings(left_bytes,right_bytes);
}

// Derive the existing public field type; no new root export or source test hook.
const FeedStore=@typeInfo(@TypeOf(@as(App,undefined).feeds)).optional.child;
const FeedEntry=@typeInfo(@typeInfo(@TypeOf(@as(FeedStore,undefined).entries)).array.child).optional.child;
const FeedBinding=@TypeOf(@as(FeedEntry,undefined).binding);
const FeedCursor=@TypeOf(@as(FeedEntry,undefined).current);
fn fixedBinding() FeedBinding {
 return .{ .store_id=.{1} ** 16,.open_id=1,.session_id=.{2} ** 16,.principal_id="owner",.branch_id=1,.collection="facts",.selector_hash=.{3} ** 32,.context=.{ .authorization_epoch=1,.catalog_version=1 },.authority_head=2,.schema_digest=.{4} ** 32 };
}
fn fixedCursor() FeedCursor {
 return .{ .store_id=.{1} ** 16,.branch_id=1,.selector_hash=.{3} ** 32,.context=.{ .authorization_epoch=1,.catalog_version=1 },.snapshot_sequence=4,.applied_sequence=4,.expires_at_ms=30100 };
}
test "feed custody provisional rollback acknowledgement cache ownership capacity expiry and typed refusal" {
 var store=FeedStore.init(a);defer store.deinit();
 const binding=fixedBinding();const initial=fixedCursor();
 var aborted=try store.prepareOpen(binding,initial,100);
 try std.testing.expectEqual(@as(u64,1),aborted.token);aborted.deinit();
 try std.testing.expectEqual(@as(u64,1),store.next_token);try std.testing.expect(!store.preparing);
 try std.testing.expectError(error.FeedResnapshotRequired,store.lookup(1,"owner",.{2} ** 16,100));
 var opened=try store.prepareOpen(binding,initial,100);defer opened.deinit();store.commitOpen(&opened);
 const first=try store.lookup(1,"owner",.{2} ** 16,100);
 var advanced=initial;advanced.applied_sequence=6;
 var payload=[_]u8{'c','a','c','h','e','d'};
 var prepared=try store.prepareTransition(first.index,1,advanced,&payload,100);defer prepared.deinit();
 try std.testing.expectEqual(@as(u64,2),prepared.token);store.commitTransition(&prepared);payload[0]='X';
 const cached=try store.lookup(1,"owner",.{2} ** 16,100);
 try std.testing.expect(cached.kind==.cached);try std.testing.expectEqualStrings("cached",cached.entry.last_payload.?);
 try std.testing.expectEqual(@as(u64,6),cached.entry.current.applied_sequence);
 // A failed acknowledgement response drops its provisional owner, preserving both tokens.
 var later=advanced;later.applied_sequence=7;
 var failed=try store.prepareTransition(cached.index,2,later,"replacement",101);failed.deinit();
 try std.testing.expectEqual(@as(u64,3),store.next_token);try std.testing.expect(!store.preparing);
 const old_again=try store.lookup(1,"owner",.{2} ** 16,100);try std.testing.expectEqualStrings("cached",old_again.entry.last_payload.?);
 const next_again=try store.lookup(2,"owner",.{2} ** 16,100);try std.testing.expect(next_again.kind==.fresh);try std.testing.expectEqual(@as(u64,6),next_again.entry.current.applied_sequence);
 // Deterministic failed payload copy cannot consume token/cache state.
 var failing=std.testing.FailingAllocator.init(a,.{ .fail_index=0 });
 store.allocator=failing.allocator();
 const oom=store.prepareTransition(next_again.index,2,later,"replacement",101);
 store.allocator=a;
 try std.testing.expectError(error.OutOfMemory,oom);try std.testing.expect(!store.preparing);try std.testing.expectEqual(@as(u64,3),store.next_token);
 const oversized=[_]u8{'x'} ** 65537;
 try std.testing.expectError(error.ResponseTooLarge,store.prepareTransition(next_again.index,2,later,&oversized,101));
 try std.testing.expectError(error.FeedResnapshotRequired,store.lookup(2,"stranger",.{2} ** 16,100));
 try std.testing.expectError(error.FeedResnapshotRequired,store.lookup(2,"owner",.{9} ** 16,100));
 try std.testing.expectError(error.FeedResnapshotRequired,store.lookup(2,"owner",.{2} ** 16,99));
 var wrong=advanced;wrong.context.catalog_version=2;
 try std.testing.expectError(error.InvalidFeedCursor,store.prepareTransition(next_again.index,2,wrong,"x",100));
 var long_binding=binding;const long_name=[_]u8{'x'} ** 257;long_binding.collection=&long_name;
 try std.testing.expectError(error.LimitExceeded,store.prepareOpen(long_binding,initial,100));
 // Four fixed entries; fifth open refuses before state mutation.
 for(0..3) |_| {var extra=try store.prepareOpen(binding,initial,100);defer extra.deinit();store.commitOpen(&extra);}
 try std.testing.expectError(error.LimitExceeded,store.prepareOpen(binding,initial,100));
 _=try store.lookup(2,"owner",.{2} ** 16,30100);
 try std.testing.expectError(error.FeedResnapshotRequired,store.lookup(2,"owner",.{2} ** 16,30101));
 try store.release(999,"owner",.{2} ** 16,30101);
 // Remaining expired entries are cleaned before a new provisional open.
 var fresh_cursor=initial;fresh_cursor.expires_at_ms=60101;
 var fresh=try store.prepareOpen(binding,fresh_cursor,30101);defer fresh.deinit();
 try std.testing.expectEqual(@as(u64,6),fresh.token);store.commitOpen(&fresh);
 try store.release(6,"owner",.{2} ** 16,30101);try store.release(6,"owner",.{2} ** 16,30101);
 store.next_token=std.math.maxInt(u64);
 try std.testing.expectError(error.LimitExceeded,store.prepareOpen(binding,fresh_cursor,30101));
}

var literal_now: u64 = 100;
fn literalClock(_: std.Io) anyerror!u64 { return literal_now; }
test "public feed expiry release and reopen require explicit resnapshot" {
 var tmp=std.testing.tmpDir(.{});defer tmp.cleanup();const io=std.testing.io;
 var db=try rural.database.Database.open(a,io,tmp.dir,"feed-expiry",options);
 var live=true;defer if(live) db.close();
 try rural.service_profile.bootstrap(&db);
 var app:App=.{ .database=&db,.session_id=.{1} ** 16,.clock_fn=literalClock };defer app.deinitLeases();
 literal_now=100;
 try write(&app,1,0,"define_schema",schema_args);try write(&app,2,3,"batch",seed);
 const opened=try request(&app,80,null,"{\"collection\":\"facts\"}","collection_feed_open","owner");defer opened.deinit();try ok(opened);
 const token=opened.value.object.get("result").?.object.get("cursor").?.string;
 const args=try std.fmt.allocPrint(a,"{{\"collection\":\"facts\",\"cursor\":\"{s}\"}}",.{token});defer a.free(args);
 literal_now=30101;
 const expired=try request(&app,81,null,args,"collection_feed_poll","owner");defer expired.deinit();try denied(expired,"stale_cursor");
 const fresh=try request(&app,82,null,"{\"collection\":\"facts\"}","collection_feed_open","owner");defer fresh.deinit();try ok(fresh);
 const fresh_args=try std.fmt.allocPrint(a,"{{\"collection\":\"facts\",\"cursor\":\"{s}\"}}",.{fresh.value.object.get("result").?.object.get("cursor").?.string});defer a.free(fresh_args);
 const release_args=try std.fmt.allocPrint(a,"{{\"cursor\":\"{s}\"}}",.{fresh.value.object.get("result").?.object.get("cursor").?.string});defer a.free(release_args);
 const released=try request(&app,83,null,release_args,"collection_feed_release","owner");defer released.deinit();try ok(released);
 const after_release=try request(&app,84,null,fresh_args,"collection_feed_poll","owner");defer after_release.deinit();try denied(after_release,"stale_cursor");
 const before_reopen=try request(&app,85,null,"{\"collection\":\"facts\"}","collection_feed_open","owner");defer before_reopen.deinit();try ok(before_reopen);
 const old_args=try std.fmt.allocPrint(a,"{{\"collection\":\"facts\",\"cursor\":\"{s}\"}}",.{before_reopen.value.object.get("result").?.object.get("cursor").?.string});defer a.free(old_args);
 app.deinitLeases();live=false;db.close();db=try rural.database.Database.open(a,io,tmp.dir,"feed-expiry",options);live=true;
 app=.{ .database=&db,.session_id=.{1} ** 16,.clock_fn=literalClock };
 const stale=try request(&app,86,null,old_args,"collection_feed_poll","owner");defer stale.deinit();try denied(stale,"stale_cursor");
 try std.testing.expectEqual(@as(u64,4),(try db.status()).sequence);
 const resnapshot=try request(&app,87,null,"{\"collection\":\"facts\"}","collection_feed_open","owner");defer resnapshot.deinit();try ok(resnapshot);
 try std.testing.expectEqual(@as(usize,2),resnapshot.value.object.get("result").?.object.get("documents").?.array.items.len);
}
