//! Independent tiny COUNT consumer; bootstrap and all writes total eight commits.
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
fn diagnosticText(value: []const u8) std.json.Formatter([]const u8) {
    return std.json.fmt(value,.{ .escape_unicode=true });
}
test "COUNT diagnostics quote hostile text" {
    try std.testing.expectFmt("\"line\\n\\u001b\\\"end\"","{f}",.{diagnosticText("line\n\x1b\"end")});
}
fn expectText(expected:[]const u8,observed:[]const u8) !void {
    if(!std.mem.eql(u8,expected,observed)) {
        std.debug.print("COUNT expected={f} observed={f}\n",.{diagnosticText(expected),diagnosticText(observed)});
        return error.TestExpectedEqual;
    }
}
fn ok(reply:Reply) !void {
    if(!reply.value.object.get("ok").?.bool) std.debug.print("COUNT unexpected non-ok response request={f}\n",.{diagnosticText(reply.value.object.get("request_id").?.string)});
    try std.testing.expect(reply.value.object.get("ok").?.bool);
}
fn denied(reply:Reply,code:[]const u8) !void {
    if(reply.value.object.get("ok").?.bool) std.debug.print("COUNT expected refusal {f}, observed success\n",.{diagnosticText(code)});
    try std.testing.expect(!reply.value.object.get("ok").?.bool);
    const observed=reply.value.object.get("error").?.object.get("code").?.string;
    try expectText(code,observed);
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
        std.debug.print("COUNT membership expected={d} observed={d} IDs:",.{expected.len,rows.len});
        for(rows) |row| std.debug.print(" {f}",.{diagnosticText(row.object.get("id").?.string)});
        std.debug.print("\n",.{});
    }
    try std.testing.expect(membershipMatches(rows,expected));
    const wrong: []const []const u8=if(expected.len==3) &.{"a","b","wrong"} else &.{"a","wrong"};
    try std.testing.expect(!membershipMatches(rows,wrong));
    try std.testing.expect(!membershipMatches(rows,&.{"a"}));
}
fn count(app:*App,predicates:[]const u8,expected:[]const u8) !void {
    const before=try app.database.status();
    const args=try std.fmt.allocPrint(a,"{{\"collection\":\"facts\",\"aggregate\":{{\"operator\":\"count\"}},\"predicates\":{s}}}",.{predicates}); defer a.free(args);
    const reply=try request(app,101,null,args,"query","owner"); defer reply.deinit(); try ok(reply);
    try expectText(&std.fmt.bytesToHex([_]u8{101} ** 16,.lower),reply.value.object.get("request_id").?.string);
    const result=reply.value.object.get("result").?.object;
    try std.testing.expectEqual(@as(usize,2),result.count());
    try expectText("count",result.get("aggregate").?.string);
    try expectText(expected,result.get("count").?.string);
    try std.testing.expect(reply.value.object.get("receipt")==null);
    try std.testing.expectEqual(before.sequence,(try app.database.status()).sequence);
}

test "COUNT actual authorized membership filtered literals tombstones snapshots and refusals" {
    var tmp=std.testing.tmpDir(.{}); defer tmp.cleanup();
    var db=try rural.database.Database.open(a,std.testing.io,tmp.dir,"count",options); defer db.close();
    try rural.service_profile.bootstrap(&db);
    var app:App=.{ .database=&db,.session_id=.{1} ** 16 };
    defer app.deinitLeases();
    try write(&app,1,0,"define_schema","{\"collection\":\"facts\",\"schema\":{\"format\":\"3\",\"id\":\"fact\",\"version\":\"1\",\"fields\":[{\"name\":\"name\",\"primitive\":\"string\",\"required\":true,\"unique\":true},{\"name\":\"n\",\"primitive\":\"integer\",\"required\":true},{\"name\":\"p\",\"primitive\":\"string\",\"nullable\":true}]}}");
    if(comptime @hasField(App,"maintained_index")) app.maintained_index=.{ .collection="facts",.generation=7,.audit_limits=.{ .max_visited=16,.max_entries=128,.max_key_bytes=65536 } };
    try write(&app,2,3,"create","{\"collection\":\"facts\",\"id\":\"a\",\"body\":{\"name\":\"alpha\",\"n\":1,\"p\":null}}");
    try write(&app,3,4,"create","{\"collection\":\"facts\",\"id\":\"b\",\"body\":{\"name\":\"beta\",\"n\":2}}");
    try write(&app,4,5,"create","{\"collection\":\"facts\",\"id\":\"c\",\"body\":{\"name\":\"gamma\",\"n\":3,\"p\":\"v\"}}");
    try membership(&app,&.{"a","b","c"});
    if(comptime !@hasDecl(rural.query_execute,"count")) {
        const absent=try request(&app,101,null,"{\"collection\":\"facts\",\"aggregate\":{\"operator\":\"count\"}}","query","owner"); defer absent.deinit();
        try denied(absent,"invalid_request");
        return error.AggregateNotSupported;
    }
    if(comptime @hasDecl(rural.query_execute,"count")) {
        var old=try db.snapshot(1,(try db.status()).context); defer old.deinit();
        try count(&app,"[]","3");
        try count(&app,"[{\"field\":\"name\",\"operator\":\"eq\",\"value\":\"alpha\"}]","1");
        try count(&app,"[{\"field\":\"p\",\"operator\":\"ne\",\"value\":null}]","1");
        try count(&app,"[{\"field\":\"p\",\"operator\":\"exists\"}]","2");
        try count(&app,"[{\"field\":\"p\",\"operator\":\"eq\",\"value\":null}]","1");
        try count(&app,"[{\"field\":\"name\",\"operator\":\"eq\",\"value\":\"absent\"}]","0");
        try count(&app,"[{\"field\":\"name\",\"operator\":\"eq\",\"value\":\"alpha\"},{\"field\":\"n\",\"operator\":\"gt\",\"value\":5}]","0");
        try write(&app,5,6,"delete","{\"collection\":\"facts\",\"id\":\"c\",\"expected_revision\":\"1\"}");
        try count(&app,"[]","2");
        try count(&app,"[{\"field\":\"n\",\"operator\":\"gt\",\"value\":1}]","1");
        try write(&app,6,7,"merge_patch","{\"collection\":\"facts\",\"id\":\"a\",\"expected_revision\":\"1\",\"set\":{\"n\":9}}");
        // Same ID/body replay appends nothing.
        try write(&app,6,7,"merge_patch","{\"collection\":\"facts\",\"id\":\"a\",\"expected_revision\":\"1\",\"set\":{\"n\":9}}");
        try count(&app,"[{\"field\":\"n\",\"operator\":\"gt\",\"value\":5}]","1");
        try membership(&app,&.{"a","b"});
        const plan:rural.query_plan.Plan=.{ .branch_id=1,.collection="facts",.aggregate=.count,.limit=0 };
        try std.testing.expectEqual(@as(u64,3),try rural.query_execute.count(a,&old,plan,.{ .max_visited=16 }));
        try std.testing.expectEqual(@as(u64,3),try rural.query_execute.count(a,&old,plan,.{ .max_visited=16,.max_rows=1 }));
        try std.testing.expectError(error.InvalidPlan,rural.query_execute.run(a,&old,plan,.{}));
        try std.testing.expectError(error.LimitExceeded,rural.query_execute.count(a,&old,plan,.{ .max_visited=1 }));
        try std.testing.expectError(error.Canceled,rural.query_execute.count(a,&old,plan,.{ .budget=.{ .checkpoint=cancel } }));
        for([_] []const u8{"\"limit\":\"1\"","\"sort\":{\"field\":\"n\"}","\"projection\":[]","\"cursor\":\"x\"","\"after\":\"x\""}) |extra| {
            const args=try std.fmt.allocPrint(a,"{{\"collection\":\"facts\",\"aggregate\":{{\"operator\":\"count\"}},{s}}}",.{extra}); defer a.free(args);
            const refused=try request(&app,102,null,args,"query","owner"); defer refused.deinit(); try denied(refused,"invalid_request");
        }
        for([_] []const u8{"{\"operator\":\"sum\"}","{\"operator\":\"count\",\"field\":\"p\"}","null","[]"}) |aggregate| {
            const args=try std.fmt.allocPrint(a,"{{\"collection\":\"facts\",\"aggregate\":{s}}}",.{aggregate}); defer a.free(args);
            const refused=try request(&app,103,null,args,"query","owner"); defer refused.deinit(); try denied(refused,"invalid_request");
        }
        const private=try request(&app,104,null,"{\"collection\":\"facts\",\"aggregate\":{\"operator\":\"count\"}}","query","stranger"); defer private.deinit(); try denied(private,"forbidden");
        var latest=try db.snapshot(1,(try db.status()).context); defer latest.deinit();
        var counters:rural.performance_contract.QueryCounters=.{};
        try std.testing.expectEqual(@as(u64,2),try rural.query_execute.count(a,&latest,plan,.{ .counters=&counters,.max_visited=16 }));
        // Three physical records are decoded: a, b and c's tombstone.
        try std.testing.expectEqual(@as(usize,3),counters.visited_keys);
        try std.testing.expectEqual(@as(usize,3),counters.decoded_records);
        try std.testing.expectEqual(@as(usize,2),counters.matched_records);
        try std.testing.expectEqual(@as(usize,0),counters.retained_candidates_peak);
        try std.testing.expectEqual(@as(usize,0),counters.retained_candidate_bytes_peak);
        try std.testing.expectEqual(@as(usize,0),counters.result_bytes);
        var proof=try rural.document_index.secondary.verifyGeneration(a,&latest,"facts",7,.{ .max_visited=16,.max_entries=128,.max_key_bytes=65536 }); defer proof.deinit();
        // Qualification is separate full-root work; these counters describe
        // candidate lookup/evaluation only, never total query complexity.
        const predicates=[_]rural.query_plan.Predicate{.{ .compare=.{ .field="name",.operator=.eq,.value=.{ .string="alpha" } } }};
        var selected=plan; selected.predicates=&predicates;
        var lookup:rural.document_index.secondary.LookupWork=.{};
        try std.testing.expectEqual(@as(u64,1),try rural.query_execute.count(a,&latest,selected,.{ .counters=&counters,.lookup_work=&lookup,.qualified_generation=&proof,.max_visited=16 }));
        try std.testing.expectEqual(@as(usize,1),lookup.index_seeks);
        try std.testing.expectEqual(@as(usize,1),lookup.document_gets);
        try std.testing.expectEqual(@as(usize,1),counters.visited_keys);
        try std.testing.expectEqual(@as(usize,1),counters.decoded_records);
        try std.testing.expectEqual(@as(usize,1),counters.matched_records);
        selected.predicates=&.{.{ .compare=.{ .field="name",.operator=.eq,.value=.{ .string="absent" } } }};
        try std.testing.expectEqual(@as(u64,0),try rural.query_execute.count(a,&latest,selected,.{ .counters=&counters,.qualified_generation=&proof,.max_visited=16 }));
        try std.testing.expectEqual(@as(usize,0),counters.decoded_records);
        selected.predicates=&.{ predicates[0],.{ .compare=.{ .field="n",.operator=.gt,.value=.{ .integer=10 } } } };
        try std.testing.expectEqual(@as(u64,0),try rural.query_execute.count(a,&latest,selected,.{ .counters=&counters,.qualified_generation=&proof,.max_visited=16 }));
        try std.testing.expectEqual(@as(usize,1),counters.decoded_records);
        try std.testing.expectEqual(@as(usize,0),counters.matched_records);
        var old_proof=try rural.document_index.secondary.verifyGeneration(a,&old,"facts",7,.{ .max_visited=16,.max_entries=128,.max_key_bytes=65536 }); defer old_proof.deinit();
        try std.testing.expectError(error.StaleSnapshot,rural.query_execute.count(a,&latest,plan,.{ .qualified_generation=&old_proof }));
        var other_collection=plan; other_collection.collection="other";
        try std.testing.expectError(error.IndexCollectionMismatch,rural.query_execute.count(a,&latest,other_collection,.{ .qualified_generation=&proof }));
        try std.testing.expectEqual(@as(u64,8),(try db.status()).sequence);
        try std.testing.expectEqual(@as(u64,8),(try db.branchInfo(1,(try db.status()).context)).head);
    }
}

test "COUNT rejects canonical ID mismatch before live or tombstone filtering" {
    if(comptime @hasDecl(rural.query_execute,"count")) {
        for([_]bool{false,true}) |deleted| {
            var session=try rural.ram.Session.init(a,.{ .state_limits=.{ .max_receipts=32,.max_records_per_branch=16,.max_mutations=8,.max_branches=2 } }); defer session.deinit();
            const body=try std.json.parseFromSlice(std.json.Value,a,"{\"n\":1}",.{}); defer body.deinit();
            const encoded=try rural.document.encode(a,.{ .id="different",.collection="facts",.schema_id="fact",.schema_version=1,.revision=1,.owner_id="owner",.scope_id="facts",.deleted=deleted },body.value); defer a.free(encoded);
            // Literal canonical storage address names a, while valid envelope
            // names different. The oracle never derives the address from it.
            _=try session.transact(session.engine.receipt_epochs.active,.{1} ** 16,.{ .batch=.{ .branch_id=1,.expected_head=0,.mutations=&.{.{ .put=.{ .key="document/facts/a",.value=encoded } }} } },null);
            var root=try session.snapshot(1); defer root.deinit();
            const plan:rural.query_plan.Plan=.{ .branch_id=1,.collection="facts",.aggregate=.count,.limit=0,
                .predicates=&.{.{ .compare=.{ .field="n",.operator=.gt,.value=.{ .integer=5 } } }} };
            // Predicate excludes n=1 and deleted=true excludes the second case;
            // corruption must refuse before either exclusion can hide it.
            try std.testing.expectError(error.DocumentIdentityMismatch,rural.query_execute.count(a,&root,plan,.{ .max_visited=16 }));
            try std.testing.expectEqual(@as(u64,1),try session.head(1));
            try expectText(encoded,root.get("document/facts/a").?);
        }
    }
}
