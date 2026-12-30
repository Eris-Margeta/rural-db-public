//! Independent path-update baseline; at most eight total native publications.
const std=@import("std");
const rural=@import("rural");
const a=std.testing.allocator;
const App=rural.service_application.Application;
const Reply=std.json.Parsed(std.json.Value);
const options: rural.database.Options=.{ .journal=.{ .max_payload=8192,.max_log_bytes=65536 },
    .state=.{ .max_receipts=1024,.max_records_per_branch=16,.max_mutations=16,.max_branches=2,.max_key_bytes=1024,.max_value_bytes=4096,.max_request_bytes=8192 } };
fn request(app:*App,epoch:u64,id:u8,head:?u64,args:[]const u8,operation:[]const u8,principal:[]const u8) !Reply {
    const expected=if(head) |h| try std.fmt.allocPrint(a,",\"expected_head\":\"{d}\",\"receipt_epoch\":\"{d}\"",.{h,epoch}) else try a.dupe(u8,""); defer a.free(expected);
    const body=try std.fmt.allocPrint(a,"{{\"protocol\":\"{s}\",\"store_id\":\"{s}\",\"session_id\":\"{s}\",\"request_id\":\"{s}\",\"branch_id\":\"1\"{s},\"operation\":\"{s}\",\"arguments\":{s}}}",.{rural.product_contracts.protocol,std.fmt.bytesToHex((try app.database.status()).store_id,.lower),std.fmt.bytesToHex(app.session_id,.lower),std.fmt.bytesToHex([_]u8{id} ** 16,.lower),expected,operation,args}); defer a.free(body);
    var arena=std.heap.ArenaAllocator.init(a); defer arena.deinit();
    const io=app.database.io;
    const raw=try App.dispatch(app,.{ .allocator=arena.allocator(),.io=io,.body=body,.route=if(head==null) .query else .command,.principal_id=principal,.can_write=true,
        .deadline=std.Io.Clock.Timestamp.now(io,.awake).addDuration(.{ .clock=.awake,.raw=.fromSeconds(10) }) });
    const reply=try std.json.parseFromSlice(std.json.Value,a,raw.body,.{ .allocate=.alloc_always });
    return reply;
}
fn cancel(_: ?*anyopaque) anyerror!void { return error.Canceled; }
fn ok(reply:Reply) !void {
    if(!reply.value.object.get("ok").?.bool) std.debug.print("path-update unexpected non-ok response request={s}\n",.{reply.value.object.get("request_id").?.string});
    try std.testing.expect(reply.value.object.get("ok").?.bool);
}
fn denied(reply:Reply,code:[]const u8) !void {
    if(reply.value.object.get("ok").?.bool) std.debug.print("path-update expected refusal {s}, observed success\n",.{code});
    try std.testing.expect(!reply.value.object.get("ok").?.bool);
    const observed=reply.value.object.get("error").?.object.get("code").?.string;
    if(!std.mem.eql(u8,code,observed)) std.debug.print("path-update expected refusal={s} observed={s}\n",.{code,observed});
    try std.testing.expectEqualStrings(code,observed);
    try std.testing.expect(reply.value.object.get("result")==null);
}
fn write(app:*App,epoch:u64,id:u8,head:u64,operation:[]const u8,args:[]const u8) !void {
    const reply=try request(app,epoch,id,head,args,operation,"owner"); defer reply.deinit(); try ok(reply);
}
const schema_args="{\"collection\":\"facts\",\"schema\":{\"format\":\"3\",\"id\":\"fact\",\"version\":\"1\",\"fields\":[{\"name\":\"name\",\"primitive\":\"string\",\"required\":true,\"unique\":true},{\"name\":\"profile.score\",\"primitive\":\"integer\"},{\"name\":\"profile\",\"primitive\":\"object\",\"nullable\":true,\"object_fields\":[{\"name\":\"score\",\"primitive\":\"integer\",\"nullable\":true},{\"name\":\"label\",\"primitive\":\"string\",\"required\":true}]}]}}";
const seed="{\"items\":[{\"operation\":\"create\",\"arguments\":{\"collection\":\"facts\",\"id\":\"a\",\"body\":{\"name\":\"a\",\"profile.score\":99,\"profile\":{\"score\":1,\"label\":\"keep\"}}}},{\"operation\":\"create\",\"arguments\":{\"collection\":\"facts\",\"id\":\"b\",\"body\":{\"name\":\"b\",\"profile\":null}}},{\"operation\":\"create\",\"arguments\":{\"collection\":\"facts\",\"id\":\"c\",\"body\":{\"name\":\"c\"}}}]}";
fn expectBody(root:*const rural.state_engine.Snapshot,revision:u64,score:?i64,null_score:bool) !void {
    var arena=std.heap.ArenaAllocator.init(a); defer arena.deinit();
    const decoded=try rural.document.decode(arena.allocator(),root.get("document/facts/a").?);
    try std.testing.expectEqual(revision,decoded.header.revision);
    const body=decoded.body.object;
    try std.testing.expectEqualStrings("a",body.get("name").?.string);
    try std.testing.expectEqual(@as(i64,99),try rural.query_plan.integerValue(body.get("profile.score").?));
    const profile=body.get("profile").?.object;
    try std.testing.expectEqualStrings("keep",profile.get("label").?.string);
    if(score) |n| try std.testing.expectEqual(n,try rural.query_plan.integerValue(profile.get("score").?))
    else if(null_score) try std.testing.expect(profile.get("score").?==.null)
    else try std.testing.expect(profile.get("score")==null);
}
fn updateArgs(id:[]const u8,revision:[]const u8,edits:[]const u8) ![]u8 {
    return std.fmt.allocPrint(a,"{{\"collection\":\"facts\",\"id\":\"{s}\",\"expected_revision\":\"{s}\",\"path_edits\":{s}}}",.{id,revision,edits});
}
test "actual Application path edits preserve sibling NULL missing old root and original retry" {
    var tmp=std.testing.tmpDir(.{}); defer tmp.cleanup();
    var db=try rural.database.Database.open(a,std.testing.io,tmp.dir,"paths",options); defer db.close();
    try rural.service_profile.bootstrap(&db);
    var app:App=.{ .database=&db,.session_id=.{1} ** 16 };
    const epoch=(try db.status()).receipt_epoch;
    try write(&app,epoch,1,0,"define_schema",schema_args);
    app.maintained_index=.{ .collection="facts",.generation=7,.audit_limits=.{ .max_visited=16,.max_entries=128,.max_key_bytes=65536 } };
    try write(&app,epoch,2,3,"batch",seed);
    try write(&app,epoch,3,4,"merge_patch","{\"collection\":\"facts\",\"id\":\"a\",\"set\":{\"profile.score\":99}}");
    var old=try db.snapshot(1,(try db.status()).context); defer old.deinit();
    try expectBody(&old,2,1,false); // Actual ordinary patch, optional revision unchanged.
    const set=try updateArgs("a","2","[{\"operation\":\"set\",\"path\":[\"profile\",\"score\"],\"value\":7}]"); defer a.free(set);
    if(comptime !@hasField(rural.documents.Patch,"path_edits")) {
        const reply=try request(&app,epoch,4,5,set,"merge_patch","owner"); defer reply.deinit(); try denied(reply,"invalid_request");
        try std.testing.expectEqual(@as(u64,5),(try db.status()).sequence);
        return error.PathUpdateNotSupported;
    }
    if(comptime @hasField(rural.documents.Patch,"path_edits")) {
        const changed=try request(&app,epoch,4,5,set,"merge_patch","owner"); defer changed.deinit(); try ok(changed);
        const replay=try request(&app,epoch,4,5,set,"merge_patch","owner"); defer replay.deinit(); try ok(replay);
        const original_receipt=try std.json.Stringify.valueAlloc(a,changed.value.object.get("receipt").?,.{}); defer a.free(original_receipt);
        const replay_receipt=try std.json.Stringify.valueAlloc(a,replay.value.object.get("receipt").?,.{}); defer a.free(replay_receipt);
        try std.testing.expectEqualStrings(original_receipt,replay_receipt);
        try std.testing.expect(replay.value.object.get("result").?.object.get("replayed").?.bool);
        try std.testing.expectEqual(@as(u64,6),(try db.status()).sequence);
        try expectBody(&old,2,1,false);
        {
            var now=try db.snapshot(1,(try db.status()).context); defer now.deinit(); try expectBody(&now,3,7,false);
        }
        for([_]struct{id:[]const u8,rev:[]const u8,edits:[]const u8,code:[]const u8}{
            .{ .id="b",.rev="1",.edits="[{\"operation\":\"set\",\"path\":[\"profile\",\"score\"],\"value\":7}]",.code="invalid_request" },
            .{ .id="c",.rev="1",.edits="[{\"operation\":\"set\",\"path\":[\"profile\",\"score\"],\"value\":7}]",.code="invalid_request" },
            .{ .id="a",.rev="3",.edits="[{\"operation\":\"unset\",\"path\":[\"profile\",\"label\"]}]",.code="invalid_request" },
            .{ .id="a",.rev="3",.edits="[{\"operation\":\"set\",\"path\":[\"profile\",\"score\"],\"value\":true}]",.code="invalid_request" },
            .{ .id="a",.rev="3",.edits="[{\"operation\":\"unset\",\"path\":[\"profile\",\"score\"]},{\"operation\":\"unset\",\"path\":[\"profile\",\"score\"]}]",.code="invalid_request" },
            .{ .id="a",.rev="2",.edits="[{\"operation\":\"unset\",\"path\":[\"profile\",\"score\"]}]",.code="conflict" },
        },0..) |item,index| {
            const args=try updateArgs(item.id,item.rev,item.edits); defer a.free(args);
            const refused=try request(&app,epoch,@as(u8,@intCast(20+index)),6,args,"merge_patch","owner"); defer refused.deinit(); try denied(refused,item.code);
            try std.testing.expectEqual(@as(u64,6),(try db.status()).sequence);
        }
        const invalid_wire=[_] []const u8{
            "{\"collection\":\"facts\",\"id\":\"a\",\"expected_revision\":\"3\",\"set\":{},\"path_edits\":[{\"operation\":\"unset\",\"path\":[\"profile\",\"score\"]}]}",
            "{\"collection\":\"facts\",\"id\":\"a\",\"path_edits\":[{\"operation\":\"unset\",\"path\":[\"profile\",\"score\"]}]}",
            "{\"collection\":\"facts\",\"id\":\"a\",\"expected_revision\":\"3\",\"path_edits\":[{\"operation\":\"unset\",\"path\":[]}]}",
            "{\"collection\":\"facts\",\"id\":\"a\",\"expected_revision\":\"3\",\"path_edits\":[{\"operation\":\"set\",\"path\":[\"profile\"],\"value\":null},{\"operation\":\"unset\",\"path\":[\"profile\",\"score\"]}]}",
        };
        for(invalid_wire,0..) |args,index| {
            const refused=try request(&app,epoch,@as(u8,@intCast(50+index)),6,args,"merge_patch","owner"); defer refused.deinit(); try denied(refused,"invalid_request");
            try std.testing.expectEqual(@as(u64,6),(try db.status()).sequence);
        }
        const over_bounds=[_] []const u8{
            "{\"collection\":\"facts\",\"id\":\"a\",\"expected_revision\":\"3\",\"path_edits\":[{\"operation\":\"unset\",\"path\":[\"profile\",\"score\"]},{\"operation\":\"unset\",\"path\":[\"profile\",\"score\"]},{\"operation\":\"unset\",\"path\":[\"profile\",\"score\"]},{\"operation\":\"unset\",\"path\":[\"profile\",\"score\"]},{\"operation\":\"unset\",\"path\":[\"profile\",\"score\"]},{\"operation\":\"unset\",\"path\":[\"profile\",\"score\"]},{\"operation\":\"unset\",\"path\":[\"profile\",\"score\"]},{\"operation\":\"unset\",\"path\":[\"profile\",\"score\"]},{\"operation\":\"unset\",\"path\":[\"profile\",\"score\"]}]}",
            "{\"collection\":\"facts\",\"id\":\"a\",\"expected_revision\":\"3\",\"path_edits\":[{\"operation\":\"unset\",\"path\":[\"x\",\"x\",\"x\",\"x\",\"x\",\"x\",\"x\",\"x\",\"x\"]}]}",
        };
        for(over_bounds,0..) |args,index| {
            const refused=try request(&app,epoch,@as(u8,@intCast(60+index)),6,args,"merge_patch","owner"); defer refused.deinit(); try denied(refused,"limit_exceeded");
            try std.testing.expectEqual(@as(u64,6),(try db.status()).sequence);
        }
        const stranger=try request(&app,epoch,40,6,set,"merge_patch","stranger"); defer stranger.deinit(); try denied(stranger,"forbidden");
        const null_set=try updateArgs("a","3","[{\"operation\":\"set\",\"path\":[\"profile\",\"score\"],\"value\":null}]"); defer a.free(null_set);
        try write(&app,epoch,5,6,"merge_patch",null_set);
        { var now=try db.snapshot(1,(try db.status()).context); defer now.deinit(); try expectBody(&now,4,null,true); }
        const unset=try updateArgs("a","4","[{\"operation\":\"unset\",\"path\":[\"profile\",\"score\"]}]"); defer a.free(unset);
        try write(&app,epoch,6,7,"merge_patch",unset);
        db.close(); db=try rural.database.Database.open(a,std.testing.io,tmp.dir,"paths",options); app.database=&db;
        var restored=try db.snapshot(1,(try db.status()).context); defer restored.deinit(); try expectBody(&restored,5,null,false);
        const final_replay=try request(&app,epoch,6,7,unset,"merge_patch","owner"); defer final_replay.deinit(); try ok(final_replay);
        try std.testing.expect(final_replay.value.object.get("result").?.object.get("replayed").?.bool);
        try std.testing.expectEqual(@as(u64,8),(try db.status()).sequence);
    }
}

const path_schema:rural.document_schema.Definition=.{ .id="fact",.version=1,.fields=&.{
    .{ .name="name",.primitive=.string,.required=true,.unique=true },
    .{ .name="profile.score",.primitive=.integer },
    .{ .name="profile",.primitive=.object,.nullable=true,.object_fields=&.{
        .{ .name="score",.primitive=.integer,.nullable=true },.{ .name="label",.primitive=.string,.required=true },
    } },
} };
const ram_limits:rural.state_engine.Limits=.{ .max_receipts=32,.max_records_per_branch=16,.max_mutations=32,.max_branches=2 };
fn allocationPatch(allocator:std.mem.Allocator,root:*const rural.state_engine.Snapshot,attempts:*usize) !void {
    attempts.*+=1; if(attempts.*>32) return error.AllocationOracleBudget;
    if(comptime @hasField(rural.documents.Patch,"path_edits")) {
        var arena=std.heap.ArenaAllocator.init(allocator); defer arena.deinit();
        const item:rural.documents.BatchItem=.{ .mode=.patch,.write=.{ .request_id=.{2} ** 16,.branch_id=1,.expected_head=1,.expected_revision=1,
            .collection="facts",.id="a",.schema=path_schema,.owner_id="owner",.scope_id="facts",.body_json="{}" },
            .patch=.{ .set_json=" { } ",.unset=&.{},.path_edits=&.{.{ .set=.{ .path=&.{"profile","score"},.value=.{ .integer=7 } } }} } };
        const command=try rural.documents.lowerBatch(arena.allocator(),root,ram_limits,&.{item},null);
        try std.testing.expectEqual(@as(usize,1),command.batch.mutations.len);
        const encoded=command.batch.mutations[0].put.value;
        const decoded=try rural.document.decode(arena.allocator(),encoded);
        try std.testing.expectEqual(@as(u64,2),decoded.header.revision);
        try std.testing.expectEqual(@as(i64,7),try rural.query_plan.integerValue(decoded.body.object.get("profile").?.object.get("score").?));
        try std.testing.expectEqualStrings("keep",decoded.body.object.get("profile").?.object.get("label").?.string);
    }
}
test "pure path update malformed ancestor and allocation rollback preserve borrowed root" {
    if(comptime @hasField(rural.documents.Patch,"path_edits")) {
        const bodies=[_] []const u8{
            "{\"name\":\"a\",\"profile.score\":99,\"profile\":true}",
            "{\"name\":\"a\",\"profile.score\":99,\"profile\":{\"score\":1,\"label\":\"keep\"}}",
        };
        for(bodies,0..) |body,index| {
            var session=try rural.ram.Session.init(a,.{ .state_limits=ram_limits }); defer session.deinit();
            var owner=std.heap.ArenaAllocator.init(a); defer owner.deinit();
            const parsed=try std.json.parseFromSlice(std.json.Value,owner.allocator(),body,.{});
            const encoded=try rural.document.encode(owner.allocator(),.{ .id="a",.collection="facts",.schema_id="fact",.schema_version=1,.revision=1,.owner_id="owner",.scope_id="facts" },parsed.value);
            _=try session.transact(session.engine.receipt_epochs.active,.{1} ** 16,.{ .batch=.{ .branch_id=1,.expected_head=0,.mutations=&.{.{ .put=.{ .key="document/facts/a",.value=encoded } }} } },null);
            var root=try session.snapshot(1); defer root.deinit();
            var attempts:usize=0;
            if(index==0) try std.testing.expectError(error.DocumentPathTypeMismatch,allocationPatch(a,&root,&attempts))
            else { try std.testing.checkAllAllocationFailures(a,allocationPatch,.{&root,&attempts}); try std.testing.expect(attempts>1 and attempts<=32); }
            try std.testing.expectEqual(@as(u64,1),try session.head(1));
            try std.testing.expectEqualSlices(u8,encoded,root.get("document/facts/a").?);
        }
    }
}
const GroupSync=struct {
    var active:?*GroupSync=null;
    target:std.Io.File.Handle,
    entered:std.atomic.Value(bool)=.init(false),release:std.atomic.Value(bool)=.init(false),
    fn sync(userdata:?*anyopaque,file:std.Io.File) std.Io.File.SyncError!void {
        try std.testing.io.vtable.fileSync(userdata,file);
        const self=active orelse return;
        if(file.handle!=self.target or self.entered.swap(true,.acq_rel)) return;
        for(0..5000) |_| { if(self.release.load(.acquire)) return; try std.Io.sleep(std.testing.io,.fromMilliseconds(1),.awake); }
        return error.InputOutput;
    }
};
const GroupWork=struct {
    app:*App,epoch:u64,id:u8,head:u64,args:[]const u8,reply:?Reply=null,issue:?anyerror=null,
    fn run(self:*GroupWork) void { self.reply=request(self.app,self.epoch,self.id,self.head,self.args,"merge_patch","owner") catch |err| { self.issue=err; return; }; }
    fn deinit(self:*GroupWork) void { if(self.reply) |*reply| reply.deinit(); }
};
fn waitPending(app:*App,count:usize) !void {
    for(0..5000) |_| { if(app.commit_queue.status(app.database.io).pending_jobs==count) return; try std.Io.sleep(std.testing.io,.fromMilliseconds(1),.awake); }
    return error.TestQueueTimeout;
}
test "actual coordinated Application path groups and failed batch are atomic" {
    if(comptime @hasField(rural.documents.Patch,"path_edits")) {
        var tmp=std.testing.tmpDir(.{}); defer tmp.cleanup();
        var vtable=std.testing.io.vtable.*; vtable.fileSync=GroupSync.sync;
        const io:std.Io=.{ .userdata=std.testing.io.userdata,.vtable=&vtable };
        var db=try rural.database.Database.open(a,io,tmp.dir,"group",options); defer db.close();
        try rural.service_profile.bootstrap(&db);
        var app:App=.{ .database=&db,.session_id=.{2} ** 16 };
        const epoch=(try db.status()).receipt_epoch;
        try write(&app,epoch,1,0,"define_schema",schema_args);
        app.maintained_index=.{ .collection="facts",.generation=7,.audit_limits=.{ .max_visited=16,.max_entries=128,.max_key_bytes=65536 } };
        try write(&app,epoch,2,3,"batch","{\"items\":[{\"operation\":\"create\",\"arguments\":{\"collection\":\"facts\",\"id\":\"a\",\"body\":{\"name\":\"a\",\"profile.score\":99,\"profile\":{\"score\":1,\"label\":\"keep\"}}}},{\"operation\":\"create\",\"arguments\":{\"collection\":\"facts\",\"id\":\"b\",\"body\":{\"name\":\"b\",\"profile\":{\"score\":2,\"label\":\"keep\"}}}}]}");
        const first=try updateArgs("a","2","[{\"operation\":\"set\",\"path\":[\"profile\",\"score\"],\"value\":7}]"); defer a.free(first);
        const second=try updateArgs("b","1","[{\"operation\":\"set\",\"path\":[\"profile\",\"score\"],\"value\":8}]"); defer a.free(second);
        var sync:GroupSync=.{ .target=db.backend.wal.journal.file.handle }; GroupSync.active=&sync; defer GroupSync.active=null;
        var work=[_]GroupWork{
            .{ .app=&app,.epoch=epoch,.id=10,.head=4,.args="{\"collection\":\"facts\",\"id\":\"a\",\"set\":{\"profile.score\":99}}" },
            .{ .app=&app,.epoch=epoch,.id=11,.head=5,.args=first },.{ .app=&app,.epoch=epoch,.id=12,.head=6,.args=second },
        };
        defer for(&work) |*item| item.deinit();
        var threads:[3]std.Thread=undefined; var spawned:usize=0;
        defer { sync.release.store(true,.release); for(threads[0..spawned]) |thread| thread.join(); }
        threads[0]=try std.Thread.spawn(.{},GroupWork.run,.{&work[0]}); spawned=1;
        var entered=false;
        for(0..5000) |_| { if(sync.entered.load(.acquire)) { entered=true; break; } try std.Io.sleep(std.testing.io,.fromMilliseconds(1),.awake); }
        try std.testing.expect(entered);
        for(1..3) |i| { threads[i]=try std.Thread.spawn(.{},GroupWork.run,.{&work[i]}); spawned=i+1; try waitPending(&app,i); }
        sync.release.store(true,.release); for(threads[0..spawned]) |thread| thread.join(); spawned=0;
        for(&work) |*item| { if(item.issue) |err| return err; try ok(item.reply.?); }
        try std.testing.expect(app.document_groups.members>=2);
        try std.testing.expectEqual(@as(u64,2),app.document_groups.frames);
        try std.testing.expectEqual(@as(u64,1),app.document_groups.syncs);
        try std.testing.expectEqual(@as(u64,7),(try db.status()).sequence);
        var root=try db.snapshot(1,(try db.status()).context); defer root.deinit(); try expectBody(&root,3,7,false);
        var arena=std.heap.ArenaAllocator.init(a); defer arena.deinit();
        const b=try rural.document.decode(arena.allocator(),root.get("document/facts/b").?);
        try std.testing.expectEqual(@as(i64,8),try rural.query_plan.integerValue(b.body.object.get("profile").?.object.get("score").?));
        const bad_batch="{\"items\":[{\"operation\":\"merge_patch\",\"arguments\":{\"collection\":\"facts\",\"id\":\"a\",\"expected_revision\":\"3\",\"path_edits\":[{\"operation\":\"set\",\"path\":[\"profile\",\"score\"],\"value\":9}]}},{\"operation\":\"merge_patch\",\"arguments\":{\"collection\":\"facts\",\"id\":\"b\",\"expected_revision\":\"2\",\"path_edits\":[{\"operation\":\"unset\",\"path\":[\"profile\",\"label\"]}]}}]}";
        const refused=try request(&app,epoch,20,7,bad_batch,"batch","owner"); defer refused.deinit(); try denied(refused,"invalid_request");
        try std.testing.expectEqual(@as(u64,7),(try db.status()).sequence);
        var unchanged=try db.snapshot(1,(try db.status()).context); defer unchanged.deinit();
        try std.testing.expectEqualSlices(u8,root.get("document/facts/a").?,unchanged.get("document/facts/a").?);
        try std.testing.expectEqualSlices(u8,root.get("document/facts/b").?,unchanged.get("document/facts/b").?);
    }
}
