//! Independent nested path oracle; five native publications including bootstrap.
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
    if(!reply.value.object.get("ok").?.bool) std.debug.print("nested unexpected non-ok response request={s}\n",.{reply.value.object.get("request_id").?.string});
    try std.testing.expect(reply.value.object.get("ok").?.bool);
}
fn denied(reply:Reply,code:[]const u8) !void {
    if(reply.value.object.get("ok").?.bool) std.debug.print("nested expected refusal {s}, observed success\n",.{code});
    try std.testing.expect(!reply.value.object.get("ok").?.bool);
    const observed=reply.value.object.get("error").?.object.get("code").?.string;
    if(!std.mem.eql(u8,code,observed)) std.debug.print("nested expected refusal={s} observed={s}\n",.{code,observed});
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
        std.debug.print("nested membership expected={d} observed={d} IDs:",.{expected.len,rows.len});
        for(rows) |row| std.debug.print(" {s}",.{row.object.get("id").?.string});
        std.debug.print("\n",.{});
    }
    try std.testing.expect(membershipMatches(rows,expected));
    const wrong: []const []const u8=if(expected.len==5) &.{"a","b","c","d","wrong"} else if(expected.len==3) &.{"a","b","wrong"} else &.{"a","wrong"};
    try std.testing.expect(!membershipMatches(rows,wrong));
    try std.testing.expect(!membershipMatches(rows,&.{"a"}));
}
fn pathRows(app:*App,predicates:[]const u8,expected:[]const []const u8) !void {
    const args=try std.fmt.allocPrint(a,"{{\"collection\":\"facts\",\"predicates\":{s}}}",.{predicates}); defer a.free(args);
    const reply=try request(app,110,null,args,"query","owner"); defer reply.deinit(); try ok(reply);
    const rows=reply.value.object.get("result").?.array.items;
    try std.testing.expect(membershipMatches(rows,expected));
    const wrong:[]const []const u8=if(expected.len==1) &.{"wrong"} else &.{"wrong","wrong"};
    try std.testing.expect(!membershipMatches(rows,wrong));
}
fn pathCount(app:*App,predicates:[]const u8,expected:[]const u8) !void {
    const args=try std.fmt.allocPrint(a,"{{\"collection\":\"facts\",\"aggregate\":{{\"operator\":\"count\"}},\"predicates\":{s}}}",.{predicates}); defer a.free(args);
    const reply=try request(app,111,null,args,"query","owner"); defer reply.deinit(); try ok(reply);
    const result=reply.value.object.get("result").?.object;
    try std.testing.expectEqualStrings("count",result.get("aggregate").?.string);
    try std.testing.expectEqualStrings(expected,result.get("count").?.string);
    try std.testing.expectEqual(@as(usize,2),result.count());
}
const nested_schema="{\"collection\":\"facts\",\"schema\":{\"format\":\"3\",\"id\":\"fact\",\"version\":\"1\",\"fields\":[{\"name\":\"name\",\"primitive\":\"string\",\"required\":true,\"unique\":true},{\"name\":\"profile.score\",\"primitive\":\"integer\"},{\"name\":\"profile\",\"primitive\":\"object\",\"nullable\":true,\"object_fields\":[{\"name\":\"score\",\"primitive\":\"integer\",\"nullable\":true},{\"name\":\"label\",\"primitive\":\"string\"}]}]}}";
const seed="{\"items\":[{\"operation\":\"create\",\"arguments\":{\"collection\":\"facts\",\"id\":\"a\",\"body\":{\"name\":\"a\",\"profile.score\":7}}},{\"operation\":\"create\",\"arguments\":{\"collection\":\"facts\",\"id\":\"b\",\"body\":{\"name\":\"b\",\"profile\":null}}},{\"operation\":\"create\",\"arguments\":{\"collection\":\"facts\",\"id\":\"c\",\"body\":{\"name\":\"c\",\"profile\":{}}}},{\"operation\":\"create\",\"arguments\":{\"collection\":\"facts\",\"id\":\"d\",\"body\":{\"name\":\"d\",\"profile\":{\"score\":null}}}},{\"operation\":\"create\",\"arguments\":{\"collection\":\"facts\",\"id\":\"e\",\"body\":{\"name\":\"e\",\"profile.score\":99,\"profile\":{\"score\":7,\"label\":\"green\"}}}}]}";

test "nested actual Application segment predicates COUNT NULL missing and old-root edit" {
    var tmp=std.testing.tmpDir(.{}); defer tmp.cleanup();
    var db=try rural.database.Database.open(a,std.testing.io,tmp.dir,"nested",options); defer db.close();
    try rural.service_profile.bootstrap(&db);
    var app:App=.{ .database=&db,.session_id=.{1} ** 16 };
    defer app.deinitLeases();
    try write(&app,1,0,"define_schema",nested_schema);
    if(comptime @hasField(App,"maintained_index")) app.maintained_index=.{ .collection="facts",.generation=7,.audit_limits=.{ .max_visited=16,.max_entries=128,.max_key_bytes=65536 } };
    try write(&app,2,3,"batch",seed);
    try membership(&app,&.{"a","b","c","d","e"});
    const exists="[{\"path\":[\"profile\",\"score\"],\"operator\":\"exists\"}]";
    if(comptime !@hasDecl(rural.query_plan,"hasPaths")) {
        const args=try std.fmt.allocPrint(a,"{{\"collection\":\"facts\",\"predicates\":{s}}}",.{exists}); defer a.free(args);
        const absent=try request(&app,110,null,args,"query","owner"); defer absent.deinit(); try denied(absent,"invalid_request");
        return error.NestedQueryNotSupported;
    }
    if(comptime @hasDecl(rural.query_plan,"hasPaths")) {
        var old=try db.snapshot(1,(try db.status()).context); defer old.deinit();
        try pathRows(&app,exists,&.{"d","e"}); try pathCount(&app,exists,"2");
        try pathRows(&app,"[{\"path\":[\"profile\"],\"operator\":\"exists\"}]",&.{"b","c","d","e"});
        try pathRows(&app,"[{\"path\":[\"profile\",\"score\"],\"operator\":\"eq\",\"value\":null}]",&.{"d"});
        try pathRows(&app,"[{\"path\":[\"profile\",\"score\"],\"operator\":\"ne\",\"value\":null}]",&.{"e"});
        try pathRows(&app,"[{\"path\":[\"profile\",\"score\"],\"operator\":\"eq\",\"value\":7}]",&.{"e"});
        try pathRows(&app,"[{\"field\":\"profile.score\",\"operator\":\"eq\",\"value\":7}]",&.{"a"});
        try pathRows(&app,"[{\"path\":[\"profile\",\"label\"],\"operator\":\"eq\",\"value\":\"green\"}]",&.{"e"});
        try pathRows(&app,"[{\"field\":\"name\",\"operator\":\"eq\",\"value\":\"e\"},{\"path\":[\"profile\",\"score\"],\"operator\":\"gt\",\"value\":8}]",&.{});
        const changed="{\"collection\":\"facts\",\"id\":\"e\",\"expected_revision\":\"1\",\"set\":{\"profile\":{\"score\":9,\"label\":\"green\"}}}";
        try write(&app,3,4,"merge_patch",changed); try write(&app,3,4,"merge_patch",changed);
        try pathRows(&app,"[{\"field\":\"name\",\"operator\":\"eq\",\"value\":\"e\"},{\"path\":[\"profile\",\"score\"],\"operator\":\"gt\",\"value\":8}]",&.{"e"});
        const plan:rural.query_plan.Plan=.{ .branch_id=1,.collection="facts",.aggregate=.count,.limit=0,.predicates=&.{.{ .compare_path=.{ .path=&.{"profile","score"},.operator=.gt,.value=.{ .integer=8 } } }} };
        try std.testing.expectEqual(@as(u64,0),try rural.query_execute.count(a,&old,plan,.{ .max_visited=16 }));
        var latest=try db.snapshot(1,(try db.status()).context); defer latest.deinit();
        try std.testing.expectEqual(@as(u64,1),try rural.query_execute.count(a,&latest,plan,.{ .max_visited=16 }));
        try std.testing.expectError(error.LimitExceeded,rural.query_execute.count(a,&latest,plan,.{ .max_visited=1 }));
        for([_]struct{predicate:[]const u8,code:[]const u8}{
            .{ .predicate="{\"field\":\"name\",\"path\":[\"profile\"],\"operator\":\"exists\"}",.code="invalid_request" },
            .{ .predicate="{\"path\":[],\"operator\":\"exists\"}",.code="invalid_request" },
            .{ .predicate="{\"path\":[\"profile\",\"absent\"],\"operator\":\"exists\"}",.code="unsupported_operation" },
            .{ .predicate="{\"path\":[\"name\",\"child\"],\"operator\":\"exists\"}",.code="unsupported_operation" },
        }) |item| {
            const args=try std.fmt.allocPrint(a,"{{\"collection\":\"facts\",\"predicates\":[{s}]}}",.{item.predicate}); defer a.free(args);
            const refused=try request(&app,112,null,args,"query","owner"); defer refused.deinit(); try denied(refused,item.code);
        }
        const args=try std.fmt.allocPrint(a,"{{\"collection\":\"facts\",\"predicates\":{s}}}",.{exists}); defer a.free(args);
        const list_refused=try request(&app,115,null,args,"list","owner"); defer list_refused.deinit(); try denied(list_refused,"invalid_request");
        const private=try request(&app,113,null,args,"query","stranger"); defer private.deinit(); try denied(private,"forbidden");
        app.maintained_index=null;
        const unready=try request(&app,114,null,args,"query","owner"); defer unready.deinit(); try denied(unready,"index_not_ready");
        try std.testing.expectEqual(@as(u64,5),(try db.status()).sequence);
        try std.testing.expectEqual(@as(u64,5),(try db.branchInfo(1,(try db.status()).context)).head);
    }
}

const definition:rural.document_schema.Definition=.{ .id="fact",.version=1,.fields=&.{
    .{ .name="profile",.primitive=.object,.nullable=true,.object_fields=&.{.{ .name="score",.primitive=.integer,.nullable=true }} },
    .{ .name="items",.primitive=.array },
    .{ .name="opaque",.primitive=.object },
} };
fn allocationCount(allocator:std.mem.Allocator,root:*const rural.state_engine.Snapshot,attempts:*usize) !void {
    attempts.*+=1; if(attempts.*>32) return error.AllocationOracleBudget;
    if(comptime @hasDecl(rural.query_plan,"hasPaths")) {
        const plan:rural.query_plan.Plan=.{ .branch_id=1,.collection="facts",.aggregate=.count,.limit=0,
            .predicates=&.{.{ .compare_path=.{ .path=&.{"profile","score"},.operator=.eq,.value=.{ .integer=7 } } }} };
        if(rural.query_execute.count(allocator,root,plan,.{ .max_visited=16 })) |_| return error.PathCorruptionAccepted else |err| switch(err) {
            error.DocumentPathTypeMismatch=>{},
            else=>return err,
        }
    }
}

test "nested pure path schema bounds collision and cancellation refuse precisely" {
    if(comptime @hasDecl(rural.query_plan,"hasPaths")) {
        var plan:rural.query_plan.Plan=.{ .branch_id=1,.collection="facts",.aggregate=.count,.limit=0,
            .predicates=&.{.{ .exists_path=&.{"profile","score"} }} };
        try std.testing.expect(rural.query_plan.hasPaths(plan));
        try rural.query_plan.validate(plan,.{});
        try rural.query_plan.validatePaths(plan,&definition);
        const original=rural.query_plan.hash(plan);
        plan.predicates=&.{.{ .exists="profile.score" }};
        try std.testing.expect(!rural.query_plan.hasPaths(plan));
        try std.testing.expect(!std.mem.eql(u8,&original,&rural.query_plan.hash(plan)));
        plan.predicates=&.{.{ .exists_path=&.{"profile.score"} }};
        try std.testing.expect(!std.mem.eql(u8,&original,&rural.query_plan.hash(plan)));
        plan.predicates=&.{.{ .exists_path=&.{} }};
        try std.testing.expectError(error.InvalidPath,rural.query_plan.validate(plan,.{}));
        plan.predicates=&.{.{ .exists_path=&.{"profile",""} }};
        try std.testing.expectError(error.InvalidPath,rural.query_plan.validate(plan,.{}));
        const deep=[_] []const u8{"x"} ** 9;
        plan.predicates=&.{.{ .exists_path=&deep }};
        try std.testing.expectError(error.LimitExceeded,rural.query_plan.validate(plan,.{}));
        for([_] []const []const u8{&.{"profile","unknown"},&.{"items","child"},&.{"opaque","child"}}) |path| {
            plan.predicates=&.{.{ .exists_path=path }};
            try std.testing.expectError(error.UnsupportedPathSemantics,rural.query_plan.validatePaths(plan,&definition));
        }
        plan.predicates=&.{.{ .compare_path=.{ .path=&.{"profile"},.operator=.eq,.value=.null } }};
        try std.testing.expectError(error.UnsupportedPathSemantics,rural.query_plan.validatePaths(plan,&definition));
    }
}

test "nested pure RAM malformed intermediate refuses and allocation failures release owners" {
    if(comptime @hasDecl(rural.query_plan,"hasPaths")) {
        for([_] []const u8{"{\"profile\":true}","{\"profile\":[]}"},0..) |bytes,index| {
            var session=try rural.ram.Session.init(a,.{ .state_limits=.{ .max_receipts=32,.max_records_per_branch=16,.max_mutations=8,.max_branches=2 } }); defer session.deinit();
            const body=try std.json.parseFromSlice(std.json.Value,a,bytes,.{}); defer body.deinit();
            const encoded=try rural.document.encode(a,.{ .id="q",.collection="facts",.schema_id="fact",.schema_version=1,.revision=1,.owner_id="owner",.scope_id="facts" },body.value); defer a.free(encoded);
            _=try session.transact(session.engine.receipt_epochs.active,.{1} ** 16,.{ .batch=.{ .branch_id=1,.expected_head=0,.mutations=&.{.{ .put=.{ .key="document/facts/q",.value=encoded } }} } },null);
            var root=try session.snapshot(1); defer root.deinit();
            const plan:rural.query_plan.Plan=.{ .branch_id=1,.collection="facts",.aggregate=.count,.limit=0,
                .predicates=&.{.{ .compare_path=.{ .path=&.{"profile","score"},.operator=.eq,.value=.{ .integer=7 } } }} };
            try std.testing.expectError(error.DocumentPathTypeMismatch,rural.query_execute.count(a,&root,plan,.{ .max_visited=16 }));
            try std.testing.expectError(error.Canceled,rural.query_execute.count(a,&root,plan,.{ .budget=.{ .checkpoint=cancel } }));
            if(index==0) {
                var attempts:usize=0;
                try std.testing.checkAllAllocationFailures(a,allocationCount,.{&root,&attempts});
                try std.testing.expect(attempts>1 and attempts<=32);
            }
            try std.testing.expectEqual(@as(u64,1),try session.head(1));
            try std.testing.expectEqualStrings(encoded,root.get("document/facts/q").?);
        }
    }
}
