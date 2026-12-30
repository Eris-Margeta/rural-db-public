//! Independent bounded scalar membership; six documents/five publications.
const std=@import("std");
const rural=@import("rural");
const a=std.testing.allocator;
const App=rural.service_application.Application;
const Namespace = rural.documents.Namespace;
const maintained_index: rural.documents.MaintainedIndex = .{ .collection="facts",.generation=7,.audit_limits=.{ .max_visited=16,.max_entries=128,.max_key_bytes=65536 } };
const Reply=std.json.Parsed(std.json.Value);
const options: rural.database.Options=.{ .journal=.{ .max_payload=8192,.max_log_bytes=65536 },
    .state=.{ .max_receipts=1024,.max_records_per_branch=16,.max_mutations=16,.max_branches=2,.max_key_bytes=1024,.max_value_bytes=4096,.max_request_bytes=8192 } };
fn request(app:*App,namespace:Namespace,id:u8,head:?u64,args:[]const u8,operation:[]const u8,principal:[]const u8) !Reply {
    const expected=if(head) |h| try std.fmt.allocPrint(a,",\"expected_head\":\"{d}\",\"receipt_epoch\":\"{d}\"",.{h,namespace.receipt_epoch}) else try a.dupe(u8,""); defer a.free(expected);
    const body=try std.fmt.allocPrint(a,"{{\"protocol\":\"{s}\",\"store_id\":\"{s}\",\"session_id\":\"{s}\",\"request_id\":\"{s}\",\"branch_id\":\"1\"{s},\"operation\":\"{s}\",\"arguments\":{s}}}",.{rural.product_contracts.protocol,std.fmt.bytesToHex(namespace.incarnation,.lower),std.fmt.bytesToHex(app.session_id,.lower),std.fmt.bytesToHex([_]u8{id} ** 16,.lower),expected,operation,args}); defer a.free(body);
    var arena=std.heap.ArenaAllocator.init(a); defer arena.deinit();
    const io=app.database.io;
    const raw=try App.dispatch(app,.{ .allocator=arena.allocator(),.io=io,.body=body,.route=if(head==null) .query else .command,.principal_id=principal,.can_write=true,
        .deadline=std.Io.Clock.Timestamp.now(io,.awake).addDuration(.{ .clock=.awake,.raw=.fromSeconds(10) }) });
    const reply=try std.json.parseFromSlice(std.json.Value,a,raw.body,.{ .allocate=.alloc_always });
    return reply;
}
fn cancel(_: ?*anyopaque) anyerror!void { return error.Canceled; }
const mismatch_format = "membership expected=\"{f}\" observed=\"{f}\"";
fn mismatch(expected: []const u8, observed: []const u8) error{TestExpectedEqual} {
    std.debug.print(mismatch_format ++ "\n", .{ std.zig.fmtString(expected), std.zig.fmtString(observed) });
    return error.TestExpectedEqual;
}
fn expectText(expected: []const u8, observed: []const u8) !void {
    if (!std.mem.eql(u8, expected, observed)) return mismatch(expected, observed);
}
test "membership diagnostic quotes hostile text" {
    const hostile = std.zig.fmtString("line\n\x1b\"");
    var buffer: [128]u8 = undefined;
    const line = try std.fmt.bufPrint(&buffer, mismatch_format, .{ hostile, hostile });
    try std.testing.expect(std.mem.eql(u8, "membership expected=\"line\\n\\x1b\\\"\" observed=\"line\\n\\x1b\\\"\"", line));
}
fn ok(reply:Reply) !void {
    if (!reply.value.object.get("ok").?.bool)
        return mismatch("success", reply.value.object.get("error").?.object.get("code").?.string);
}
fn denied(reply:Reply,code:[]const u8) !void {
    try std.testing.expect(!reply.value.object.get("ok").?.bool);
    try expectText(code,reply.value.object.get("error").?.object.get("code").?.string);
    try std.testing.expect(reply.value.object.get("result")==null);
}
fn write(app:*App,namespace:Namespace,id:u8,head:u64,operation:[]const u8,args:[]const u8) !void {
    const reply=try request(app,namespace,id,head,args,operation,"owner"); defer reply.deinit(); try ok(reply);
}

fn members(app:*App,namespace:Namespace,args:[]const u8,ids:[]const []const u8) !void {
    const reply=try request(app,namespace,90,null,args,"query","owner"); defer reply.deinit(); try ok(reply);
    const rows=reply.value.object.get("result").?.array.items;
    try std.testing.expectEqual(ids.len,rows.len);
    for(rows,ids) |row,id| try expectText(id,row.object.get("id").?.string);
}
const member_args="{\"collection\":\"facts\",\"predicates\":[{\"operator\":\"in\",\"field\":\"amount\",\"values\":[1,-1,1]}]}";
test "scalar membership actual workflow missing NULL empty duplicates old root" {
    var tmp=std.testing.tmpDir(.{}); defer tmp.cleanup();
    const namespace = try exerciseOriginalStore(tmp.dir);
    var db = try rural.database.Database.open(a, std.testing.io, tmp.dir, "members", options);
    defer db.close();
    var app: App = .{ .database = &db, .session_id = (try rural.service_profile.Credentials.generate(db.io)).session_id, .maintained_index = maintained_index };
    defer app.deinitLeases();
    try members(&app,namespace,member_args,&.{"e"});
    try std.testing.expectEqual(@as(u64,5),(try db.status()).sequence);
}

fn exerciseOriginalStore(dir: std.Io.Dir) !Namespace {
    var db=try rural.database.Database.open(a,std.testing.io,dir,"members",options); defer db.close();
    try rural.service_profile.bootstrap(&db);
    const original = try db.status();
    const namespace: Namespace = .{ .incarnation = original.store_id, .receipt_epoch = original.receipt_epoch };
    var app: App = .{ .database = &db, .session_id = (try rural.service_profile.Credentials.generate(db.io)).session_id };
    defer app.deinitLeases();
    try write(&app,namespace,1,0,"define_schema","{\"collection\":\"facts\",\"schema\":{\"format\":\"3\",\"id\":\"fact\",\"version\":\"1\",\"fields\":[{\"name\":\"name\",\"primitive\":\"string\",\"required\":true,\"unique\":true},{\"name\":\"amount\",\"primitive\":\"integer\",\"nullable\":true}]}}");
    app.maintained_index=maintained_index;
    try write(&app,namespace,2,3,"batch","{\"items\":[{\"operation\":\"create\",\"arguments\":{\"collection\":\"facts\",\"id\":\"a\",\"body\":{\"name\":\"a\",\"amount\":1}}},{\"operation\":\"create\",\"arguments\":{\"collection\":\"facts\",\"id\":\"b\",\"body\":{\"name\":\"b\",\"amount\":2}}},{\"operation\":\"create\",\"arguments\":{\"collection\":\"facts\",\"id\":\"c\",\"body\":{\"name\":\"c\",\"amount\":null}}},{\"operation\":\"create\",\"arguments\":{\"collection\":\"facts\",\"id\":\"d\",\"body\":{\"name\":\"d\"}}},{\"operation\":\"create\",\"arguments\":{\"collection\":\"facts\",\"id\":\"e\",\"body\":{\"name\":\"e\",\"amount\":-1}}},{\"operation\":\"create\",\"arguments\":{\"collection\":\"facts\",\"id\":\"f\",\"body\":{\"name\":\"f\",\"amount\":0}}}]}");
    try members(&app,namespace,"{\"collection\":\"facts\"}",&.{"a","b","c","d","e","f"});
    const count=try request(&app,namespace,80,null,"{\"collection\":\"facts\",\"aggregate\":{\"operator\":\"count\"}}","query","owner"); defer count.deinit(); try ok(count);
    try expectText("6",count.value.object.get("result").?.object.get("count").?.string);
    const sum=try request(&app,namespace,81,null,"{\"collection\":\"facts\",\"aggregate\":{\"operator\":\"sum\",\"field\":\"amount\"}}","query","owner"); defer sum.deinit(); try ok(sum);
    try expectText("2",sum.value.object.get("result").?.object.get("sum").?.string);
    const first=try request(&app,namespace,82,null,member_args,"query","owner"); defer first.deinit();
    if(!first.value.object.get("ok").?.bool) {
        try denied(first,"invalid_request");
        try std.testing.expectEqual(@as(u64,4),(try db.status()).sequence);
        return error.ScalarMembershipNotSupported;
    }
    try members(&app,namespace,member_args,&.{"a","e"});
    try members(&app,namespace,"{\"collection\":\"facts\",\"predicates\":[{\"operator\":\"in\",\"field\":\"amount\",\"values\":[null]}]}",&.{"c"});
    try members(&app,namespace,"{\"collection\":\"facts\",\"predicates\":[{\"operator\":\"in\",\"field\":\"amount\",\"values\":[]}]}",&.{});
    try members(&app,namespace,"{\"collection\":\"facts\",\"predicates\":[{\"operator\":\"in\",\"field\":\"amount\",\"values\":[\"1\",true,2]}]}",&.{"b"});
    for([_] []const u8{
        "{\"collection\":\"facts\",\"predicates\":[{\"operator\":\"in\",\"field\":\"amount\",\"value\":1}]}",
        "{\"collection\":\"facts\",\"predicates\":[{\"operator\":\"in\",\"field\":\"amount\",\"values\":[{}]}]}",
    }) |args| { const reply=try request(&app,namespace,100,null,args,"query","owner"); defer reply.deinit(); try denied(reply,"invalid_request"); }
    const stranger=try request(&app,namespace,101,null,member_args,"query","stranger"); defer stranger.deinit(); try denied(stranger,"forbidden");
    const list=try request(&app,namespace,102,null,member_args,"list","owner"); defer list.deinit(); try denied(list,"invalid_request");
    var old=try db.snapshot(1,(try db.status()).context); defer old.deinit();
    try write(&app,namespace,3,4,"merge_patch","{\"collection\":\"facts\",\"id\":\"a\",\"expected_revision\":\"1\",\"set\":{\"amount\":3}}");
    try members(&app,namespace,member_args,&.{"e"});
    if(comptime @hasField(rural.query_plan.Predicate,"in")) {
        const values=[_]std.json.Value{.{ .integer=1 },.{ .integer=-1 },.{ .integer=1 }};
        const plan:rural.query_plan.Plan=.{ .branch_id=1,.collection="facts",.predicates=&.{.{ .in=.{ .field="amount",.values=&values } }},.limit=10 };
        var rows=try rural.query_execute.run(a,&old,plan,.{ .max_visited=16 }); defer rural.query_execute.deinitResults(a,&rows);
        try std.testing.expectEqual(@as(usize,2),rows.items.len);
        try expectText("a",rows.items[0].id); try expectText("e",rows.items[1].id);
    }
    if(comptime @hasField(rural.query_plan.Predicate,"in")) {
        const values=[_]std.json.Value{.{ .integer=1 },.{ .integer=-1 }};
        const plan:rural.query_plan.Plan=.{ .branch_id=1,.collection="facts",.predicates=&.{.{ .in=.{ .field="amount",.values=&values } }},.limit=10 };
        try std.testing.expectError(error.Canceled,rural.query_execute.run(a,&old,plan,.{ .budget=.{ .checkpoint=cancel } }));
        try std.testing.expectError(error.LimitExceeded,rural.query_execute.run(a,&old,plan,.{ .max_visited=1 }));
        var proof=try rural.document_index.secondary.verifyGeneration(a,&old,"facts",7,.{ .max_visited=16,.max_entries=128,.max_key_bytes=65536 }); defer proof.deinit();
        const selected_values=[_]std.json.Value{.{ .integer=99 },.{ .integer=1 }};
        var selected=plan; selected.predicates=&.{.{ .compare=.{ .field="name",.operator=.eq,.value=.{ .string="a" } } },.{ .in=.{ .field="amount",.values=&selected_values } }};
        var lookup: rural.document_index.secondary.LookupWork = .{};
        var counters: rural.performance_contract.QueryCounters = .{};
        const indexed: rural.query_execute.Limits = .{ .qualified_generation=&proof, .max_visited=1, .lookup_work=&lookup, .counters=&counters };
        var hit=try rural.query_execute.run(a,&old,selected,indexed); defer rural.query_execute.deinitResults(a,&hit);
        try std.testing.expectEqual(@as(usize,1),hit.items.len); try expectText("a",hit.items[0].id);
        try expectIndexedCandidate(lookup,counters,1);
        var checks:usize=0;
        try std.testing.expectError(error.Canceled,rural.query_execute.run(a,&old,selected,.{ .qualified_generation=&proof,.budget=.{ .context=&checks,.checkpoint=cancelFourth } }));
        try std.testing.expectEqual(@as(usize,4),checks);
        selected.predicates=&.{.{ .compare=.{ .field="name",.operator=.eq,.value=.{ .string="a" } } },.{ .in=.{ .field="amount",.values=&.{.{ .integer=99 }} } }};
        lookup = .{};
        var residual=try rural.query_execute.run(a,&old,selected,indexed); defer rural.query_execute.deinitResults(a,&residual);
        try std.testing.expectEqual(@as(usize,0),residual.items.len);
        try expectIndexedCandidate(lookup,counters,0);
        var attempts:usize=0;
        try std.testing.checkAllAllocationFailures(a,allocationMembership,.{&old,plan,&attempts});
        try std.testing.expect(attempts>1 and attempts<=32);
        var count_plan=plan; count_plan.aggregate=.count; count_plan.limit=0;
        try std.testing.expectEqual(@as(u64,2),try rural.query_execute.count(a,&old,count_plan,.{ .max_visited=16 }));
        var sum_plan=plan; sum_plan.aggregate=.sum; sum_plan.aggregate_field="amount"; sum_plan.limit=0;
        try std.testing.expectEqual(@as(?i64,0),try rural.query_execute.sum(a,&old,sum_plan,.{ .max_visited=16 }));
    }
    return namespace;
}

fn expectIndexedCandidate(lookup: rural.document_index.secondary.LookupWork, counters: rural.performance_contract.QueryCounters, matched: usize) !void {
    try std.testing.expectEqual(@as(usize, 1), lookup.index_seeks);
    // The unique lookup reads a's entry and its successor to rule out a duplicate.
    try std.testing.expectEqual(@as(usize, 2), lookup.index_entries);
    try std.testing.expectEqual(@as(usize, 1), lookup.document_gets);
    try std.testing.expectEqual(@as(usize, 1), counters.visited_keys);
    try std.testing.expectEqual(@as(usize, 1), counters.decoded_records);
    try std.testing.expectEqual(matched, counters.matched_records);
}

fn allocationMembership(allocator:std.mem.Allocator,root:*const rural.state_engine.Snapshot,plan:rural.query_plan.Plan,attempts:*usize) !void {
    attempts.*+=1; if(attempts.*>32) return error.AllocationOracleBudget;
    var rows=try rural.query_execute.run(allocator,root,plan,.{ .max_visited=16 }); defer rural.query_execute.deinitResults(allocator,&rows);
    try std.testing.expectEqual(@as(usize,2),rows.items.len);
    try expectText("a",rows.items[0].id); try expectText("e",rows.items[1].id);
}
test "membership operand limits hash and exact scalar validation" {
    if(comptime @hasField(rural.query_plan.Predicate,"in")) {
        var values=[_]std.json.Value{.{ .integer=std.math.minInt(i64) },.{ .number_string="9223372036854775807" },.{ .string="ž\x00x" },.{ .bool=true },.null};
        var plan:rural.query_plan.Plan=.{ .branch_id=1,.collection="facts",.predicates=&.{.{ .in=.{ .field="amount",.values=&values } }},.limit=10 };
        try rural.query_plan.validate(plan,.{});
        try std.testing.expect(rural.query_plan.hasMembership(plan));
        const original=rural.query_plan.hash(plan);
        std.mem.swap(std.json.Value,&values[0],&values[1]);
        try std.testing.expect(!std.mem.eql(u8,&original,&rural.query_plan.hash(plan)));
        const maximum=[_]std.json.Value{.{ .integer=0 }} ** 16;
        plan.predicates=&.{.{ .in=.{ .field="amount",.values=&maximum } }};
        try rural.query_plan.validate(plan,.{});
        const excess=[_]std.json.Value{.{ .integer=0 }} ** 17;
        plan.predicates=&.{.{ .in=.{ .field="amount",.values=&excess } }};
        try std.testing.expectError(error.LimitExceeded,rural.query_plan.validate(plan,.{}));
        for([_]std.json.Value{.{ .float=1.0 },.{ .number_string="9223372036854775808" },.{ .number_string="1.5" }}) |bad| {
            plan.predicates=&.{.{ .in=.{ .field="amount",.values=&.{bad} } }};
            try std.testing.expectError(error.UnsupportedNumber,rural.query_plan.validate(plan,.{}));
        }
        const object:std.json.ObjectMap=.{};
        plan.predicates=&.{.{ .in=.{ .field="amount",.values=&.{.{ .object=object }} } }};
        try std.testing.expectError(error.InvalidPlan,rural.query_plan.validate(plan,.{}));
        const ordinary:rural.query_plan.Plan=.{ .branch_id=1,.collection="facts",.limit=10 };
        try std.testing.expect(!rural.query_plan.hasMembership(ordinary));
    }
}

fn cancelFourth(context:?*anyopaque) anyerror!void {
    const checks:*usize=@ptrCast(@alignCast(context.?)); checks.*+=1;
    // Selected hit: evaluator entry, candidate loop, first member, second member.
    if(checks.*==4) return error.Canceled;
}
