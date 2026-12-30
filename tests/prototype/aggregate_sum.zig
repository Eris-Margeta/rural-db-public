//! Independent exact SUM workflow; five publications including bootstrap/schema.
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
const mismatch_format = "SUM expected=\"{f}\" observed=\"{f}\"\n";
fn expectText(expected: []const u8, actual: []const u8) !void {
    if (std.mem.eql(u8, expected, actual)) return;
    std.debug.print(mismatch_format, .{ std.zig.fmtString(expected), std.zig.fmtString(actual) });
    return error.TestExpectedEqual;
}
fn ok(reply:Reply) !void {
    if (!reply.value.object.get("ok").?.bool)
        std.debug.print("SUM unexpected refusal for request=\"{f}\"\n", .{std.zig.fmtString(reply.value.object.get("request_id").?.string)});
    try std.testing.expect(reply.value.object.get("ok").?.bool);
}
fn denied(reply:Reply,code:[]const u8) !void {
    if (reply.value.object.get("ok").?.bool)
        std.debug.print("SUM expected refusal=\"{f}\", observed success\n", .{std.zig.fmtString(code)});
    try std.testing.expect(!reply.value.object.get("ok").?.bool);
    try expectText(code,reply.value.object.get("error").?.object.get("code").?.string);
    try std.testing.expect(reply.value.object.get("result")==null);
}
fn write(app:*App,id:u8,head:u64,operation:[]const u8,args:[]const u8) !void {
    const reply=try request(app,id,head,args,operation,"owner"); defer reply.deinit(); try ok(reply);
}
const schema_args="{\"collection\":\"facts\",\"schema\":{\"format\":\"3\",\"id\":\"fact\",\"version\":\"1\",\"fields\":[{\"name\":\"name\",\"primitive\":\"string\",\"required\":true,\"unique\":true},{\"name\":\"amount\",\"primitive\":\"integer\",\"nullable\":true},{\"name\":\"profile\",\"primitive\":\"object\",\"nullable\":true,\"object_fields\":[{\"name\":\"amount\",\"primitive\":\"integer\",\"nullable\":true}]}]}}";
const seed="{\"items\":[{\"operation\":\"create\",\"arguments\":{\"collection\":\"facts\",\"id\":\"a\",\"body\":{\"name\":\"a\",\"amount\":1,\"profile\":{\"amount\":7}}}},{\"operation\":\"create\",\"arguments\":{\"collection\":\"facts\",\"id\":\"b\",\"body\":{\"name\":\"b\",\"amount\":-1,\"profile\":{\"amount\":-2}}}},{\"operation\":\"create\",\"arguments\":{\"collection\":\"facts\",\"id\":\"c\",\"body\":{\"name\":\"c\",\"amount\":null,\"profile\":{\"amount\":null}}}},{\"operation\":\"create\",\"arguments\":{\"collection\":\"facts\",\"id\":\"d\",\"body\":{\"name\":\"d\"}}},{\"operation\":\"create\",\"arguments\":{\"collection\":\"facts\",\"id\":\"e\",\"body\":{\"name\":\"e\",\"amount\":0,\"profile\":{\"amount\":0}}}}]}";
fn sumWire(app:*App,args:[]const u8,expected:?[]const u8) !void {
    const reply=try request(app,90,null,args,"query","owner"); defer reply.deinit(); try ok(reply);
    const result=reply.value.object.get("result").?.object;
    try std.testing.expectEqual(@as(usize,2),result.count());
    try expectText("sum",result.get("aggregate").?.string);
    if(expected) |text| try expectText(text,result.get("sum").?.string)
    else try std.testing.expect(result.get("sum").?==.null);
}
const sum_args="{\"collection\":\"facts\",\"aggregate\":{\"operator\":\"sum\",\"field\":\"amount\"}}";
test "actual SUM workflow NULL missing zero predicates retained root and reopen" {
    const hostile = std.zig.fmtString("line\n\x1b\"");
    try std.testing.expectFmt("SUM expected=\"line\\n\\x1b\\\"\" observed=\"line\\n\\x1b\\\"\"\n", mismatch_format, .{ hostile, hostile });
    var tmp=std.testing.tmpDir(.{}); defer tmp.cleanup();
    var db=try rural.database.Database.open(a,std.testing.io,tmp.dir,"sum",options); defer db.close();
    try rural.service_profile.bootstrap(&db);
    var app:App=.{ .database=&db,.session_id=.{1} ** 16 }; defer app.deinitLeases();
    try write(&app,1,0,"define_schema",schema_args);
    app.maintained_index=.{ .collection="facts",.generation=7,.audit_limits=.{ .max_visited=16,.max_entries=128,.max_key_bytes=65536 } };
    try write(&app,2,3,"batch",seed);
    const rows=try request(&app,80,null,"{\"collection\":\"facts\"}","query","owner"); defer rows.deinit(); try ok(rows);
    const expected=[_] []const u8{"a","b","c","d","e"};
    const actual=rows.value.object.get("result").?.array.items;
    try std.testing.expectEqual(@as(usize,5),actual.len);
    for(actual,expected) |row,id| try expectText(id,row.object.get("id").?.string);
    const count=try request(&app,81,null,"{\"collection\":\"facts\",\"aggregate\":{\"operator\":\"count\"}}","query","owner"); defer count.deinit(); try ok(count);
    try expectText("5",count.value.object.get("result").?.object.get("count").?.string);
    if(comptime !@hasDecl(rural.query_execute,"sum")) {
        const absent=try request(&app,82,null,sum_args,"query","owner"); defer absent.deinit(); try denied(absent,"invalid_request");
        try std.testing.expectEqual(@as(u64,4),(try db.status()).sequence);
        return error.SumNotSupported;
    }
    if(comptime @hasDecl(rural.query_execute,"sum")) {
        var old=try db.snapshot(1,(try db.status()).context); defer old.deinit();
        try sumWire(&app,sum_args,"0");
        try sumWire(&app,"{\"collection\":\"facts\",\"aggregate\":{\"operator\":\"sum\",\"path\":[\"profile\",\"amount\"]}}","5");
        try sumWire(&app,"{\"collection\":\"facts\",\"aggregate\":{\"operator\":\"sum\",\"field\":\"amount\"},\"predicates\":[{\"field\":\"name\",\"operator\":\"eq\",\"value\":\"z\"}]}",null);
        try sumWire(&app,"{\"collection\":\"facts\",\"aggregate\":{\"operator\":\"sum\",\"field\":\"amount\"},\"predicates\":[{\"field\":\"name\",\"operator\":\"eq\",\"value\":\"c\"}]}",null);
        try sumWire(&app,"{\"collection\":\"facts\",\"aggregate\":{\"operator\":\"sum\",\"field\":\"amount\"},\"predicates\":[{\"field\":\"name\",\"operator\":\"eq\",\"value\":\"d\"}]}",null);
        try sumWire(&app,"{\"collection\":\"facts\",\"aggregate\":{\"operator\":\"sum\",\"field\":\"amount\"},\"predicates\":[{\"field\":\"amount\",\"operator\":\"gte\",\"value\":0}]}","1");
        const plan:rural.query_plan.Plan=.{ .branch_id=1,.collection="facts",.aggregate=.sum,.aggregate_field="amount",.limit=0 };
        try std.testing.expectEqual(@as(?i64,0),try rural.query_execute.sum(a,&old,plan,.{ .max_visited=16,.max_rows=1 }));
        try std.testing.expectError(error.LimitExceeded,rural.query_execute.sum(a,&old,plan,.{ .max_visited=1 }));
        const invalid=[_] []const u8{
            "{\"collection\":\"facts\",\"aggregate\":{\"operator\":\"sum\"}}",
            "{\"collection\":\"facts\",\"aggregate\":{\"operator\":\"sum\",\"field\":\"amount\",\"path\":[\"profile\",\"amount\"]}}",
            "{\"collection\":\"facts\",\"aggregate\":{\"operator\":\"sum\",\"field\":\"amount\"},\"limit\":\"1\"}",
            "{\"collection\":\"facts\",\"aggregate\":{\"operator\":\"sum\",\"field\":\"amount\"},\"after\":\"x\"}",
        };
        for(invalid,0..) |args,index| { const refused=try request(&app,@as(u8,@intCast(100+index)),null,args,"query","owner"); defer refused.deinit(); try denied(refused,"invalid_request"); }
        const typed=try request(&app,110,null,"{\"collection\":\"facts\",\"aggregate\":{\"operator\":\"sum\",\"field\":\"name\"}}","query","owner"); defer typed.deinit(); try denied(typed,"unsupported_operation");
        const stranger=try request(&app,111,null,sum_args,"query","stranger"); defer stranger.deinit(); try denied(stranger,"forbidden");
        const list=try request(&app,112,null,sum_args,"list","owner"); defer list.deinit(); try denied(list,"invalid_request");
        app.maintained_index=null;
        const unready=try request(&app,113,null,sum_args,"query","owner"); defer unready.deinit(); try denied(unready,"index_not_ready");
        app.maintained_index=.{ .collection="facts",.generation=7,.audit_limits=.{ .max_visited=16,.max_entries=128,.max_key_bytes=65536 } };
        try write(&app,3,4,"merge_patch","{\"collection\":\"facts\",\"id\":\"a\",\"expected_revision\":\"1\",\"set\":{\"amount\":2}}");
        try sumWire(&app,sum_args,"1");
        try std.testing.expectEqual(@as(?i64,0),try rural.query_execute.sum(a,&old,plan,.{ .max_visited=16 }));
        {
            var latest=try db.snapshot(1,(try db.status()).context); defer latest.deinit();
            var proof=try rural.document_index.secondary.verifyGeneration(a,&latest,"facts",7,.{ .max_visited=16,.max_entries=128,.max_key_bytes=65536 }); defer proof.deinit();
            var selected=plan; selected.predicates=&.{.{ .compare=.{ .field="name",.operator=.eq,.value=.{ .string="a" } } }};
            try std.testing.expectEqual(@as(?i64,2),try rural.query_execute.sum(a,&latest,selected,.{ .qualified_generation=&proof,.max_visited=16 }));
            selected.predicates=&.{.{ .compare=.{ .field="name",.operator=.eq,.value=.{ .string="z" } } }};
            try std.testing.expectEqual(@as(?i64,null),try rural.query_execute.sum(a,&latest,selected,.{ .qualified_generation=&proof,.max_visited=16 }));
            selected.predicates=&.{.{ .compare=.{ .field="name",.operator=.eq,.value=.{ .string="a" } } },.{ .compare=.{ .field="amount",.operator=.gt,.value=.{ .integer=3 } } }};
            try std.testing.expectEqual(@as(?i64,null),try rural.query_execute.sum(a,&latest,selected,.{ .qualified_generation=&proof,.max_visited=16 }));
            var old_proof=try rural.document_index.secondary.verifyGeneration(a,&old,"facts",7,.{ .max_visited=16,.max_entries=128,.max_key_bytes=65536 }); defer old_proof.deinit();
            try std.testing.expectError(error.StaleSnapshot,rural.query_execute.sum(a,&latest,plan,.{ .qualified_generation=&old_proof }));
        }
        app.deinitLeases(); db.close(); db=try rural.database.Database.open(a,std.testing.io,tmp.dir,"sum",options); app.database=&db;
        try sumWire(&app,sum_args,"1");
        try std.testing.expectEqual(@as(u64,5),(try db.status()).sequence);
    }
}

const ram_limits:rural.state_engine.Limits=.{ .max_receipts=32,.max_records_per_branch=16,.max_mutations=32,.max_branches=2 };
fn encodedMutation(allocator:std.mem.Allocator,collection:[]const u8,id:[]const u8,body:[]const u8,wrong_address:bool) !rural.state_engine.Mutation {
    const parsed=try std.json.parseFromSlice(std.json.Value,allocator,body,.{});
    const bytes=try rural.document.encode(allocator,.{ .id=if(wrong_address) "wrong" else id,.collection=collection,.schema_id="fact",.schema_version=1,.revision=1,.owner_id="owner",.scope_id=collection,.deleted=wrong_address },parsed.value);
    return .{ .put=.{ .key=try rural.document.key(allocator,collection,id),.value=bytes } };
}
fn sumPlan(collection:[]const u8) rural.query_plan.Plan {
    if(comptime @hasDecl(rural.query_execute,"sum")) return .{ .branch_id=1,.collection=collection,.aggregate=.sum,.aggregate_field="amount",.limit=0 };
    return .{ .branch_id=1,.collection=collection,.limit=1 };
}
const permutation_sum: ?i64 = 9223372036854775807;
const names=[_] []const u8{"p0","p1","p2","p3","p4","p5"};
const RamFixture = struct {
    session: rural.ram.Session,
    root: rural.state_engine.Snapshot,
    mutations: [16]rural.state_engine.Mutation,

    fn init(owned: std.mem.Allocator, session_index: usize) !RamFixture {
        const tokens=[_] []const u8{"9223372036854775807","1","-1"};
        const permutations=[6][3]usize{ .{0,1,2},.{0,2,1},.{1,0,2},.{1,2,0},.{2,0,1},.{2,1,0} };
        const ids=[_] []const u8{"a","b","c"};
        var mutations:[16]rural.state_engine.Mutation=undefined; var used:usize=0;
        for(0..3) |local| {
            const index=session_index*3+local;
            for(ids,permutations[index]) |id,token_index| {
                const body=try std.fmt.allocPrint(owned,"{{\"amount\":{s}}}",.{tokens[token_index]});
                mutations[used]=try encodedMutation(owned,names[index],id,body,false); used+=1;
            }
        }
        const controls0=[_]struct{collection:[]const u8,id:[]const u8,body:[]const u8,wrong:bool=false}{
            .{ .collection="overflow",.id="a",.body="{\"amount\":9223372036854775807}" },
            .{ .collection="overflow",.id="b",.body="{\"amount\":1}" },
            .{ .collection="boolean",.id="a",.body="{\"amount\":true}" },
            .{ .collection="ancestor",.id="a",.body="{\"profile\":true}" },
            .{ .collection="address",.id="a",.body="{\"amount\":1}",.wrong=true },
            .{ .collection="nulls",.id="a",.body="{\"amount\":null}" },
            .{ .collection="missing",.id="a",.body="{}" },
        };
        const controls1=[_]struct{collection:[]const u8,id:[]const u8,body:[]const u8,wrong:bool=false}{
            .{ .collection="zero",.id="a",.body="{\"amount\":0}" },
            .{ .collection="text",.id="a",.body="{\"amount\":\"1\"}" },
            .{ .collection="decimal",.id="a",.body="{\"amount\":1.5}" },
            .{ .collection="wide",.id="a",.body="{\"amount\":9223372036854775808}" },
            .{ .collection="absentancestor",.id="a",.body="{}" },
            .{ .collection="nullancestor",.id="a",.body="{\"profile\":null}" },
            .{ .collection="object",.id="a",.body="{\"amount\":{}}" },
        };
        // Separate loops keep the two literal anonymous struct types distinct.
        if(session_index==0) { for(controls0) |item| { mutations[used]=try encodedMutation(owned,item.collection,item.id,item.body,item.wrong); used+=1; } }
        else { for(controls1) |item| { mutations[used]=try encodedMutation(owned,item.collection,item.id,item.body,item.wrong); used+=1; } }
        try std.testing.expectEqual(@as(usize,16),used);
        var session=try rural.ram.Session.init(a,.{ .state_limits=ram_limits }); errdefer session.deinit();
        _=try session.transact(session.engine.receipt_epochs.active,.{1} ** 16,.{ .batch=.{ .branch_id=1,.expected_head=0,.mutations=mutations[0..used] } },null);
        return .{ .session=session, .root=try session.snapshot(1), .mutations=mutations };
    }

    fn deinit(self: *RamFixture) void {
        self.root.deinit();
        self.session.deinit();
    }
};
const RamFixtures = [2]*const RamFixture;

fn expectRetained(fixtures: RamFixtures) !void {
    for (fixtures) |fixture| {
        try std.testing.expectEqual(@as(u64, 1), try fixture.session.head(1));
        try std.testing.expectEqual(@as(u64, 1), fixture.root.head);
        for (fixture.mutations) |mutation| {
            const value = fixture.root.get(mutation.put.key) orelse return error.MissingFixtureRecord;
            try std.testing.expect(std.mem.eql(u8, mutation.put.value, value));
        }
    }
}

fn expectRefusal(fixtures: RamFixtures, expected: anyerror, result: anytype) !void {
    try std.testing.expectError(expected, result);
    try expectRetained(fixtures);
}
fn allocationSum(allocator:std.mem.Allocator,fixtures:RamFixtures,attempts:*usize) !void {
    attempts.*+=1; if(attempts.*>32) return error.AllocationOracleBudget;
    if(comptime @hasDecl(rural.query_execute,"sum")) {
        try std.testing.expectEqual(permutation_sum,rural.query_execute.sum(allocator,&fixtures[0].root,sumPlan("p0"),.{ .max_visited=16 }) catch |err| {
            try expectRetained(fixtures);
            return err;
        });
    }
}
test "SUM six exact order permutations and hostile controls conserve two RAM roots" {
    if(comptime @hasDecl(rural.query_execute,"sum")) {
        var arena=std.heap.ArenaAllocator.init(a); defer arena.deinit();
        var first=try RamFixture.init(arena.allocator(),0); defer first.deinit();
        var second=try RamFixture.init(arena.allocator(),1); defer second.deinit();
        const fixtures: RamFixtures=.{&first,&second};
        for(fixtures,0..) |fixture,session_index| {
            const root=&fixture.root;
            for(names[session_index*3..][0..3]) |name| {
                var counters:rural.performance_contract.QueryCounters=.{};
                try std.testing.expectEqual(permutation_sum,try rural.query_execute.sum(a,root,sumPlan(name),.{ .max_visited=16,.max_rows=1,.counters=&counters }));
                try std.testing.expectEqual(@as(usize,3),counters.visited_keys);
                try std.testing.expectEqual(@as(usize,3),counters.decoded_records);
                try std.testing.expectEqual(@as(usize,0),counters.retained_candidates_peak);
            }
            var plan=sumPlan(names[session_index*3]);
            try expectRefusal(fixtures,error.Canceled,rural.query_execute.sum(a,root,plan,.{ .budget=.{ .checkpoint=cancel } }));
            try expectRefusal(fixtures,error.LimitExceeded,rural.query_execute.sum(a,root,plan,.{ .max_visited=2 }));
            try expectRefusal(fixtures,error.LimitExceeded,rural.query_execute.sum(a,root,plan,.{ .max_candidates=2 }));
            try expectRefusal(fixtures,error.InvalidPlan,rural.query_execute.run(a,root,plan,.{}));
            try expectRefusal(fixtures,error.InvalidPlan,rural.query_execute.count(a,root,plan,.{}));
            if(session_index==0) {
                try expectRefusal(fixtures,error.Overflow,rural.query_execute.sum(a,root,sumPlan("overflow"),.{ .max_visited=16 }));
                try expectRefusal(fixtures,error.TypeMismatch,rural.query_execute.sum(a,root,sumPlan("boolean"),.{ .max_visited=16 }));
                plan=sumPlan("ancestor"); plan.aggregate_field=null; plan.aggregate_path=&.{"profile","amount"}; plan.predicates=&.{.{ .exists="excluded" }};
                try expectRefusal(fixtures,error.DocumentPathTypeMismatch,rural.query_execute.sum(a,root,plan,.{ .max_visited=16 }));
                plan=sumPlan("address"); plan.predicates=&.{.{ .exists="excluded" }};
                try expectRefusal(fixtures,error.DocumentIdentityMismatch,rural.query_execute.sum(a,root,plan,.{ .max_visited=16 }));
                for([_] []const u8{"nulls","missing","empty"}) |name| try std.testing.expectEqual(@as(?i64,null),try rural.query_execute.sum(a,root,sumPlan(name),.{ .max_visited=16 }));
                var attempts:usize=0; try std.testing.checkAllAllocationFailures(a,allocationSum,.{fixtures,&attempts}); try std.testing.expect(attempts>1 and attempts<=32);
            } else {
                try std.testing.expectEqual(@as(?i64,0),try rural.query_execute.sum(a,root,sumPlan("zero"),.{ .max_visited=16 }));
                for([_] []const u8{"text","object"}) |name| try expectRefusal(fixtures,error.TypeMismatch,rural.query_execute.sum(a,root,sumPlan(name),.{ .max_visited=16 }));
                for([_] []const u8{"decimal","wide"}) |name| try expectRefusal(fixtures,error.UnsupportedNumber,rural.query_execute.sum(a,root,sumPlan(name),.{ .max_visited=16 }));
                for([_] []const u8{"absentancestor","nullancestor"}) |name| {
                    plan=sumPlan(name); plan.aggregate_field=null; plan.aggregate_path=&.{"profile","amount"};
                    try std.testing.expectEqual(@as(?i64,null),try rural.query_execute.sum(a,root,plan,.{ .max_visited=16 }));
                }
            }
            try expectRetained(fixtures);
        }
    }
}
