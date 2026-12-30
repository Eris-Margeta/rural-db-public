const std = @import("std");
const r = @import("rural");
const reference = @import("work_reference.zig");
pub const App = r.service_application.Application;
pub const Reply = std.json.Parsed(std.json.Value);
pub const job_id = "22222222222222222222222222222222";
pub const grant_id = "11111111111111111111111111111111";
pub const chunks = [_][]const u8{ "31313131313131313131313131313131", "32323232323232323232323232323232", "33333333333333333333333333333333", "34343434343434343434343434343434" };
pub const entitlements = [_][]const u8{ "41414141414141414141414141414141", "42424242424242424242424242424242", "43434343434343434343434343434343", "44444444444444444444444444444444" };
pub const attempts = [_][]const u8{ "51515151515151515151515151515151", "52525252525252525252525252525252", "53535353535353535353535353535353", "54545454545454545454545454545454" };
pub fn now(_: std.Io) !u64 { return 1000; }
fn deadline(_: std.Io) !u64 { return 5000; }
fn expired(_: std.Io) !u64 { return 10000; }
fn future(_: std.Io) !u64 { return 9000; }

pub fn head(app: *App) !u64 { return (try app.database.branchInfo(2, (try app.database.status()).context)).head; }
pub fn revision(app: *App, a: std.mem.Allocator) !u64 {
    var snapshot = try app.database.snapshot(2, (try app.database.status()).context);
    defer snapshot.deinit();
    const parsed = try std.json.parseFromSliceLeaky(std.json.Value, a, snapshot.get("control/work-test") orelse return error.MissingWork, .{});
    return std.fmt.parseInt(u64, parsed.object.get("revision").?.string, 10);
}
pub fn call(app: *App, actor: []const u8, id: u8, branch: u64, expected: ?u64, operation: []const u8, args: []const u8) !Reply {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const status = try app.database.status();
    const expected_part = if (expected) |v| try std.fmt.allocPrint(a, ",\"expected_head\":\"{d}\",\"receipt_epoch\":\"{d}\"", .{ v, status.receipt_epoch }) else "";
    const body = try std.fmt.allocPrint(a, "{{\"protocol\":\"{s}\",\"store_id\":\"{s}\",\"session_id\":\"{s}\",\"request_id\":\"{s}\",\"branch_id\":\"{d}\"{s},\"operation\":\"{s}\",\"arguments\":{s}}}", .{ r.product_contracts.protocol, std.fmt.bytesToHex(status.store_id, .lower), std.fmt.bytesToHex(app.session_id, .lower), std.fmt.bytesToHex([_]u8{id} ** 16, .lower), branch, expected_part, operation, args });
    const response = try App.dispatch(app, .{ .allocator = a, .io = std.testing.io, .body = body, .deadline = std.Io.Clock.Timestamp.now(std.testing.io, .awake).addDuration(.{ .clock = .awake, .raw = .fromSeconds(10) }), .route = if (expected == null) .query else .command, .principal_id = actor, .can_write = true });
    return std.json.parseFromSlice(std.json.Value, std.testing.allocator, response.body, .{ .allocate = .alloc_always });
}
fn formatMismatch(expected: []const u8, actual: []const u8) ![]u8 {
    return std.fmt.allocPrint(std.testing.allocator, "expected \"{f}\", found \"{f}\"", .{
        std.zig.fmtString(expected), std.zig.fmtString(actual),
    });
}
fn expectText(expected: []const u8, actual: []const u8) !void {
    if (std.mem.eql(u8, expected, actual)) return;
    const message = try formatMismatch(expected, actual);
    defer std.testing.allocator.free(message);
    std.debug.print("{s}\n", .{message});
    return error.TestExpectedEqual;
}
pub fn ok(reply: Reply) !void { try std.testing.expect(reply.value.object.get("ok").?.bool); }
pub fn denied(reply: Reply) !void { try std.testing.expect(!reply.value.object.get("ok").?.bool); }
pub fn refusal(reply: Reply, code: []const u8) !void {
    try denied(reply);
    try expectText(code,reply.value.object.get("error").?.object.get("code").?.string);
}
pub fn enable(app: *App) !void {
    for ([_][]const u8{ "enable_intent", "enable_wallet", "enable_proposals", "enable_work_test" }, 0..) |op, i| {
        const response = try call(app, "owner", @intCast(i+1), 2, try head(app), op, "{}");
        defer response.deinit(); try ok(response);
    }
}
pub fn grantArgs(app: *App, a: std.mem.Allocator) ![]u8 {
    return std.fmt.allocPrint(a, "{{\"expected_revision\":\"{d}\",\"grant_id\":\"{s}\",\"source_revision\":\"1\",\"source_digest\":\"{s}\",\"purpose\":\"synthetic-sum\",\"endpoint_id\":\"45454545454545454545454545454545\",\"values\":\"64\",\"quote_units\":\"100\",\"not_before_ms\":\"100\",\"expires_ms\":\"10000\"}}", .{ try revision(app,a), grant_id, reference.vector_digest });
}
pub fn admitArgs(app: *App, a: std.mem.Allocator) ![]u8 { return admissionArgs(app,a,false); }
fn admissionArgs(app: *App, a: std.mem.Allocator, fresh: bool) ![]u8 {
    var values: [64][]const u8 = undefined;
    for (&values, 0..) |*v, i| v.* = try std.fmt.allocPrint(a,"{d}",.{i+1});
    return std.json.Stringify.valueAlloc(a, .{ .expected_revision = try std.fmt.allocPrint(a,"{d}",.{try revision(app,a)}), .job_id = if(fresh) "99999999999999999999999999999999" else job_id, .grant_id = grant_id, .expected_grant_revision = "1", .values = values,
        .chunk_ids = if(fresh) [_][]const u8{"61616161616161616161616161616161","62626262626262626262626262626262","63636363636363636363636363636363","64646464646464646464646464646464"} else chunks,
        .entitlement_ids = if(fresh) [_][]const u8{"71717171717171717171717171717171","72727272727272727272727272727272","73737373737373737373737373737373","74747474747474747474747474747474"} else entitlements, .quote_units = "100" }, .{});
}
pub fn leaseArgs(app: *App, a: std.mem.Allocator, index: usize) ![]u8 {
    return std.fmt.allocPrint(a,"{{\"expected_revision\":\"{d}\",\"job_id\":\"{s}\",\"chunk_id\":\"{s}\",\"attempt_id\":\"{s}\",\"deadline_ms\":\"5000\"}}",.{try revision(app,a),job_id,chunks[index],attempts[index]});
}
pub fn completeArgs(app: *App, a: std.mem.Allocator, index: usize, result: i64, generation: u64) ![]u8 {
    return std.fmt.allocPrint(a,"{{\"expected_revision\":\"{d}\",\"job_id\":\"{s}\",\"chunk_id\":\"{s}\",\"attempt_id\":\"{s}\",\"generation\":\"{d}\",\"source_digest\":\"{s}\",\"input_digest\":\"{s}\",\"value\":\"{d}\"}}",.{try revision(app,a),job_id,chunks[index],attempts[index],generation,reference.vector_digest,reference.chunk_digests[index],result});
}
pub fn setup(app: *App, a: std.mem.Allocator) !void {
    try enable(app);
    const made = try call(app,"fixture-a",10,2,try head(app),"work_grant",try grantArgs(app,a)); defer made.deinit();try ok(made);
    const admitted = try call(app,"fixture-a",11,2,try head(app),"work_admit",try admitArgs(app,a)); defer admitted.deinit();try ok(admitted);
}
pub fn metadata(app: *App, id: u8) !Reply {
    return call(app,"fixture-a",id,2,null,"work_get","{\"job_id\":\"22222222222222222222222222222222\"}");
}
pub fn assertModel(app: *App, model: reference.Model) !void {
    const response = try metadata(app,90); defer response.deinit();try ok(response);
    const result = response.value.object.get("result").?.object;
    try std.testing.expectEqual(@as(usize,4),result.count());
    const job = result.get("job").?.object;
    try std.testing.expectEqual(@as(usize,7),job.count());
    const rows = job.get("chunks").?.array.items;
    try std.testing.expectEqual(@as(usize,4),rows.len);
    for (rows,0..) |row,i| {
        try std.testing.expectEqual(@as(usize,5),row.object.count());
        try expectText(@tagName(model.status[i]),row.object.get("status").?.string);
        try expectText(chunks[i],row.object.get("chunk_id").?.string);
        try expectText(entitlements[i],row.object.get("entitlement_id").?.string);
        try expectText("100",row.object.get("quote_units").?.string);
        const generation = switch(model.status[i]){.leased,.unknown,.accepted => "1",else => "0"};
        try expectText(generation,row.object.get("generation").?.string);
    }
    try expectText(job_id,job.get("job_id").?.string);
    try expectText(grant_id,job.get("grant_id").?.string);
    try expectText("4",job.get("total_chunks").?.string);
    var accepted_count: usize = 0;
    for (model.status) |status| { if (status == .accepted) accepted_count += 1; }
    try std.testing.expectEqual(accepted_count,try std.fmt.parseInt(usize,job.get("accepted_chunks").?.string,10));
    const totals = job.get("totals").?.object;
    try std.testing.expectEqual(@as(usize,4),totals.count());
    try std.testing.expectEqual(model.pool,try std.fmt.parseInt(i64,totals.get("pool").?.string,10));
    try std.testing.expectEqual(model.provider,try std.fmt.parseInt(i64,totals.get("provider").?.string,10));
    try std.testing.expectEqual(model.held,try std.fmt.parseInt(i64,totals.get("held").?.string,10));
    try std.testing.expectEqual(model.postings,try std.fmt.parseInt(usize,totals.get("postings").?.string,10));
    try std.testing.expect(!result.contains("values") and !result.contains("value") and !job.contains("values") and !job.contains("results"));
}

fn open(dir: std.Io.Dir) !r.database.Database {
    var db = try r.database.Database.open(std.testing.allocator,std.testing.io,dir,"store",.{.journal=.{.max_payload=1024*1024,.max_log_bytes=16*1024*1024}});
    errdefer db.close();try r.service_profile.bootstrap(&db);return db;
}

test "work Application independent mixed trace conserves original quotes and metadata hides raw data" {
    var tmp=std.testing.tmpDir(.{});defer tmp.cleanup();var db=try open(tmp.dir);defer db.close();
    var app:App=.{.database=&db,.session_id=.{8}**16,.clock_fn=now};
    var arena=std.heap.ArenaAllocator.init(std.testing.allocator);defer arena.deinit();const a=arena.allocator();
    try setup(&app,a);var model:reference.Model=.{};try model.apply(.admit);try assertModel(&app,model);
    const leased=try call(&app,"fixture-a",20,2,try head(&app),"work_lease",try leaseArgs(&app,a,0));defer leased.deinit();try ok(leased);try model.apply(.{.lease=0});
    const completed_args=try completeArgs(&app,a,0,136,1);
    const completed_head=try head(&app);
    const completed=try call(&app,"fixture-b",21,2,completed_head,"work_complete",completed_args);defer completed.deinit();try ok(completed);try model.apply(.{.accept=0});try assertModel(&app,model);
    const replay=try call(&app,"fixture-b",21,2,completed_head,"work_complete",completed_args);defer replay.deinit();try ok(replay);
    try std.testing.expect(replay.value.object.get("result").?.object.get("replayed").?.bool);
    try sameReceipt(completed.value.object.get("receipt").?,replay.value.object.get("receipt").?);
    const same=try call(&app,"fixture-b",22,2,try head(&app),"work_complete",try completeArgs(&app,a,0,136,1));defer same.deinit();try ok(same);try assertModel(&app,model);
    const lease1=try call(&app,"fixture-a",23,2,try head(&app),"work_lease",try leaseArgs(&app,a,1));defer lease1.deinit();try ok(lease1);try model.apply(.{.lease=1});
    const unknown_args=try std.fmt.allocPrint(a,"{{\"expected_revision\":\"{d}\",\"job_id\":\"{s}\",\"chunk_id\":\"{s}\",\"attempt_id\":\"{s}\",\"generation\":\"1\"}}",.{try revision(&app,a),job_id,chunks[1],attempts[1]});
    const unknown=try call(&app,"fixture-b",24,2,try head(&app),"work_unknown",unknown_args);defer unknown.deinit();try ok(unknown);try model.apply(.{.unknown=1});
    const lease3=try call(&app,"fixture-a",25,2,try head(&app),"work_lease",try leaseArgs(&app,a,3));defer lease3.deinit();try ok(lease3);try model.apply(.{.lease=3});
    const cancel_args=try std.fmt.allocPrint(a,"{{\"expected_revision\":\"{d}\",\"job_id\":\"{s}\"}}",.{try revision(&app,a),job_id});
    const cancelled=try call(&app,"fixture-a",26,2,try head(&app),"work_cancel",cancel_args);defer cancelled.deinit();try ok(cancelled);try model.apply(.{.cancel=2});try model.apply(.{.unknown=3});try assertModel(&app,model);
    const meta=try metadata(&app,27);defer meta.deinit();try expectText("unknown",meta.value.object.get("result").?.object.get("job").?.object.get("status").?.string);
}

test "work current grant fences historical receipt replay and wrong completion has zero durable effect" {
    var tmp=std.testing.tmpDir(.{});defer tmp.cleanup();var db=try open(tmp.dir);defer db.close();var app:App=.{.database=&db,.session_id=.{8}**16,.clock_fn=now};
    var arena=std.heap.ArenaAllocator.init(std.testing.allocator);defer arena.deinit();const a=arena.allocator();try setup(&app,a);
    const lease=try call(&app,"fixture-a",30,2,try head(&app),"work_lease",try leaseArgs(&app,a,0));defer lease.deinit();try ok(lease);
    const before=try db.status();var model:reference.Model=.{};try model.apply(.admit);try model.apply(.{.lease=0});
    for ([_]i64{135,137}) |bad_value| {
        const bad=try call(&app,"fixture-b",31,2,try head(&app),"work_complete",try completeArgs(&app,a,0,bad_value,1));defer bad.deinit();try refusal(bad,"invalid_request");try std.testing.expectEqual(before.sequence,(try db.status()).sequence);try assertModel(&app,model);
    }
    const bad_gen=try call(&app,"fixture-b",32,2,try head(&app),"work_complete",try completeArgs(&app,a,0,136,2));defer bad_gen.deinit();try refusal(bad_gen,"invalid_request");try std.testing.expectEqual(before.sequence,(try db.status()).sequence);try assertModel(&app,model);
    const foreign=try call(&app,"fixture-a",33,2,try head(&app),"work_complete",try completeArgs(&app,a,0,136,1));defer foreign.deinit();try denied(foreign);
    const complete_args=try completeArgs(&app,a,0,136,1);const complete_head=try head(&app);
    const completion_store = try db.status();
    const good=try call(&app,"fixture-b",34,2,complete_head,"work_complete",complete_args);defer good.deinit();try ok(good);
    try model.apply(.{ .accept = 0 });
    const revoke_args=try std.fmt.allocPrint(a,"{{\"expected_revision\":\"{d}\",\"grant_id\":\"{s}\",\"expected_grant_revision\":\"1\"}}",.{try revision(&app,a),grant_id});
    const revoked=try call(&app,"fixture-a",35,2,try head(&app),"work_revoke",revoke_args);defer revoked.deinit();try ok(revoked);const after=try db.status();
    const revoked_head = try head(&app);
    try assertModel(&app, model);
    const replay=try call(&app,"fixture-b",34,2,complete_head,"work_complete",complete_args);defer replay.deinit();try refusal(replay,"conflict");
    const audited = try db.status();
    try std.testing.expectEqual(after.sequence, audited.sequence);
    try std.testing.expectEqual(revoked_head, try head(&app));
    try assertModel(&app, model);
    const original = (try db.receipt(completion_store.store_id, completion_store.receipt_epoch, .{34} ** 16, audited.context)) orelse return error.MissingReceipt;
    const logical_hash = original.logical_request_hash orelse return error.MissingLogicalHash;
    const reported_hash = good.value.object.get("receipt").?.object.get("logical_request_hash").?.string;
    try expectText(reported_hash, &std.fmt.bytesToHex(logical_hash, .lower));
}

test "C2197 reopened completion obeys revocation" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const completion_id = 34;
    const creating_session = [_]u8{8} ** 16;

    const original = saved: {
        var db = try open(tmp.dir);
        defer db.close();
        var app: App = .{ .database = &db, .session_id = creating_session, .clock_fn = now };
        defer app.deinitLeases();
        try setup(&app, a);
        const lease = try call(&app, "fixture-a", 30, 2, try head(&app), "work_lease", try leaseArgs(&app, a, 0));
        defer lease.deinit();
        try ok(lease);

        const args = try completeArgs(&app, a, 0, reference.chunk_sums[0], 1);
        const expected_head = try head(&app);
        const completed = try call(&app, "fixture-b", completion_id, 2, expected_head, "work_complete", args);
        errdefer completed.deinit();
        try ok(completed);
        try std.testing.expect(!completed.value.object.get("result").?.object.get("replayed").?.bool);
        const status = try db.status();
        const receipt = (try db.receipt(status.store_id, status.receipt_epoch, .{completion_id} ** 16, status.context)) orelse return error.MissingReceipt;

        break :saved .{
            .args = args,
            .expected_head = expected_head,
            .store_id = status.store_id,
            .completed = completed,
            .receipt = receipt,
        };
    };
    defer original.completed.deinit();

    var durable_head = original.receipt.head;
    var durable_sequence = original.receipt.sequence;
    for ([_]r.work_records.authority.Status{ .active, .revoked }, 0..) |grant_status, phase| {
        var db = try open(tmp.dir);
        defer db.close();
        const status = try db.status();
        try std.testing.expectEqual(original.store_id, status.store_id);
        try std.testing.expectEqual(original.receipt.receipt_epoch, status.receipt_epoch);
        try std.testing.expectEqual(durable_sequence, status.sequence);

        // A genuinely new session reaches quarantine for either grant state.
        {
            const fresh_session = [_]u8{@intCast(9 + phase)} ** 16;
            var fresh: App = .{ .database = &db, .session_id = fresh_session, .clock_fn = now };
            defer fresh.deinitLeases();
            try std.testing.expectEqual(durable_head, try head(&fresh));
            const audit = try call(&fresh, "fixture-b", 36, 2, null, "work_get", "{\"job_id\":\"" ++ job_id ++ "\"}");
            defer audit.deinit();
            try ok(audit);
            try std.testing.expect(audit.value.object.get("result").?.object.get("quarantined").?.bool);
            const replay = try call(&fresh, "fixture-b", completion_id, 2, original.expected_head, "work_complete", original.args);
            defer replay.deinit();
            try refusal(replay, "reconciliation_required");
            try std.testing.expect(!replay.value.object.contains("result"));
            try std.testing.expect(!replay.value.object.contains("receipt"));
        }

        // Hold the fixture session ID constant across opens to isolate the grant check.
        var app: App = .{ .database = &db, .session_id = creating_session, .clock_fn = now };
        defer app.deinitLeases();
        const replay = try call(&app, "fixture-b", completion_id, 2, original.expected_head, "work_complete", original.args);
        defer replay.deinit();
        switch (grant_status) {
            .active => {
                try ok(replay);
                try std.testing.expect(replay.value.object.get("result").?.object.get("replayed").?.bool);
                try sameReceipt(original.completed.value.object.get("receipt").?, replay.value.object.get("receipt").?);
            },
            .revoked => {
                try refusal(replay, "conflict");
                try std.testing.expect(!replay.value.object.contains("result"));
                try std.testing.expect(!replay.value.object.contains("receipt"));
            },
        }
        try std.testing.expectEqual(durable_head, try head(&app));
        const after = try db.status();
        try std.testing.expectEqual(durable_sequence, after.sequence);
        const persisted = (try db.receipt(original.store_id, original.receipt.receipt_epoch, .{completion_id} ** 16, after.context)) orelse return error.MissingReceipt;
        try std.testing.expectEqual(original.receipt, persisted);
        {
            var snapshot = try db.snapshot(2, after.context);
            defer snapshot.deinit();
            const record = try r.work_records.decode(a, snapshot.get("control/work-test") orelse return error.MissingWork);
            try std.testing.expectEqual(1, record.grant_count);
            try std.testing.expectEqual(grant_status, record.grants[0].status);
        }

        if (grant_status == .active) {
            const revoke_args = try std.fmt.allocPrint(a, "{{\"expected_revision\":\"{d}\",\"grant_id\":\"{s}\",\"expected_grant_revision\":\"1\"}}", .{ try revision(&app, a), grant_id });
            const revoked = try call(&app, "fixture-a", 35, 2, durable_head, "work_revoke", revoke_args);
            defer revoked.deinit();
            try ok(revoked);
            durable_head = try head(&app);
            durable_sequence = (try db.status()).sequence;
        }
    }
}

test "work exclusive deadline and rejected future observation cannot rewind clock to settle" {
    var tmp=std.testing.tmpDir(.{});defer tmp.cleanup();var db=try open(tmp.dir);defer db.close();var app:App=.{.database=&db,.session_id=.{8}**16,.clock_fn=now};
    var arena=std.heap.ArenaAllocator.init(std.testing.allocator);defer arena.deinit();const a=arena.allocator();try setup(&app,a);
    const lease=try call(&app,"fixture-a",40,2,try head(&app),"work_lease",try leaseArgs(&app,a,0));defer lease.deinit();try ok(lease);const before=try db.status();
    app.clock_fn=deadline;const late=try call(&app,"fixture-b",41,2,try head(&app),"work_complete",try completeArgs(&app,a,0,136,1));defer late.deinit();try denied(late);
    app.clock_fn=future;const refused=try call(&app,"fixture-b",42,2,try head(&app),"work_complete",try completeArgs(&app,a,0,136,1));defer refused.deinit();try denied(refused);
    app.clock_fn=now;const rolled=try call(&app,"fixture-b",43,2,try head(&app),"work_complete",try completeArgs(&app,a,0,136,1));defer rolled.deinit();try denied(rolled);try std.testing.expectEqual(before.sequence,(try db.status()).sequence);
    const meta=try metadata(&app,44);defer meta.deinit();try ok(meta);try expectText("400",meta.value.object.get("result").?.object.get("job").?.object.get("totals").?.object.get("held").?.string);
    app.clock_fn=expired;const expired_replay=try call(&app,"fixture-a",11,2,0,"work_admit",try admitArgs(&app,a));defer expired_replay.deinit();try denied(expired_replay);
}

pub fn sameReceipt(original: std.json.Value, actual: std.json.Value) !void {
    const fields = [_][]const u8{ "receipt_epoch", "store_id", "branch_id", "request_id", "committed_head", "durable_position", "logical_request_hash", "engine_command_hash" };
    try std.testing.expectEqual(fields.len, original.object.count());
    try std.testing.expectEqual(fields.len, actual.object.count());
    for (fields) |key|
        try expectText(original.object.get(key).?.string,actual.object.get(key).?.string);
}

test "work multi-queued cancellation releases each entitlement once and foreign branches/principals refuse" {
    var tmp=std.testing.tmpDir(.{});defer tmp.cleanup();var db=try open(tmp.dir);defer db.close();var app:App=.{.database=&db,.session_id=.{8}**16,.clock_fn=now};
    var arena=std.heap.ArenaAllocator.init(std.testing.allocator);defer arena.deinit();const a=arena.allocator();try setup(&app,a);
    const before=try db.status();
    const lease_args=try leaseArgs(&app,a,0);
    for ([_][]const u8{ "owner", "fixture-b", "intruder" },0..) |actor,i| {
        const denied_actor=try call(&app,actor,@intCast(60+i),2,try head(&app),"work_lease",lease_args);defer denied_actor.deinit();try denied(denied_actor);
    }
    const denied_branch=try call(&app,"fixture-a",63,1,0,"work_lease",lease_args);defer denied_branch.deinit();try denied(denied_branch);
    const stale=try call(&app,"fixture-a",64,2,0,"work_lease",lease_args);defer stale.deinit();try denied(stale);
    try std.testing.expectEqual(before.sequence,(try db.status()).sequence);
    const cancel_args=try std.fmt.allocPrint(a,"{{\"expected_revision\":\"{d}\",\"job_id\":\"{s}\"}}",.{try revision(&app,a),job_id});
    const cancelled=try call(&app,"fixture-a",65,2,try head(&app),"work_cancel",cancel_args);defer cancelled.deinit();try ok(cancelled);
    var model:reference.Model=.{};try model.apply(.admit);for(0..4)|i|try model.apply(.{.cancel=i});try assertModel(&app,model);
    const again=try call(&app,"fixture-a",66,2,try head(&app),"work_cancel",try std.fmt.allocPrint(a,"{{\"expected_revision\":\"{d}\",\"job_id\":\"{s}\"}}",.{try revision(&app,a),job_id}));defer again.deinit();
    // A terminal repeat may return success/no_changes; it must never release twice.
    try assertModel(&app,model);
    const metadata_reply=try metadata(&app,67);defer metadata_reply.deinit();try ok(metadata_reply);
    try expectText("cancelled",metadata_reply.value.object.get("result").?.object.get("job").?.object.get("status").?.string);
    const terminal_before=try db.status();
    const fresh_job=try call(&app,"fixture-a",69,2,try head(&app),"work_admit",try admissionArgs(&app,a,true));defer fresh_job.deinit();try denied(fresh_job);
    try std.testing.expectEqual(terminal_before.sequence,(try db.status()).sequence);try assertModel(&app,model);
    const foreign=try call(&app,"intruder",68,2,null,"work_get","{\"job_id\":\"22222222222222222222222222222222\"}");defer foreign.deinit();try denied(foreign);
}

test "work strict claim fields reject forged verification and substituted digests atomically" {
    var tmp=std.testing.tmpDir(.{});defer tmp.cleanup();var db=try open(tmp.dir);defer db.close();var app:App=.{.database=&db,.session_id=.{8}**16,.clock_fn=now};
    var arena=std.heap.ArenaAllocator.init(std.testing.allocator);defer arena.deinit();const a=arena.allocator();try setup(&app,a);
    const lease=try call(&app,"fixture-a",70,2,try head(&app),"work_lease",try leaseArgs(&app,a,0));defer lease.deinit();try ok(lease);
    const before=try db.status();
    for ([_][]const u8{"source_digest","input_digest"},0..) |field,i| {
        var parsed=try std.json.parseFromSliceLeaky(std.json.Value,a,try completeArgs(&app,a,0,136,1),.{});
        parsed.object.getPtr(field).?.*=.{.string="0"**64};
        const bad=try call(&app,"fixture-b",@intCast(71+i),2,try head(&app),"work_complete",try std.json.Stringify.valueAlloc(a,parsed,.{}));defer bad.deinit();try denied(bad);
        try std.testing.expectEqual(before.sequence,(try db.status()).sequence);
    }
    var parsed=try std.json.parseFromSliceLeaky(std.json.Value,a,try completeArgs(&app,a,0,136,1),.{});
    try parsed.object.put(a,"verified",.{.bool=true});
    const forged=try call(&app,"fixture-b",73,2,try head(&app),"work_complete",try std.json.Stringify.valueAlloc(a,parsed,.{}));defer forged.deinit();try denied(forged);
    try std.testing.expectEqual(before.sequence,(try db.status()).sequence);
}

test "work all accepted summary uses four independently verified immutable chunk sums" {
    var tmp=std.testing.tmpDir(.{});defer tmp.cleanup();var db=try open(tmp.dir);defer db.close();var app:App=.{.database=&db,.session_id=.{8}**16,.clock_fn=now};
    var arena=std.heap.ArenaAllocator.init(std.testing.allocator);defer arena.deinit();const a=arena.allocator();try setup(&app,a);
    var model:reference.Model=.{};try model.apply(.admit);
    for(reference.chunk_sums,0..) |sum,i| {
        const lease=try call(&app,"fixture-a",@intCast(100+i*2),2,try head(&app),"work_lease",try leaseArgs(&app,a,i));defer lease.deinit();try ok(lease);try model.apply(.{.lease=i});
        const completed=try call(&app,"fixture-b",@intCast(101+i*2),2,try head(&app),"work_complete",try completeArgs(&app,a,i,sum,1));defer completed.deinit();try ok(completed);try model.apply(.{.accept=i});
        try assertModel(&app,model);
    }
    const meta=try metadata(&app,108);defer meta.deinit();try ok(meta);const job=meta.value.object.get("result").?.object.get("job").?.object;
    try expectText("completed",job.get("status").?.string);try expectText("4",job.get("accepted_chunks").?.string);
    const before=try db.status();
    const duplicate_job=try call(&app,"fixture-a",109,2,try head(&app),"work_admit",try admissionArgs(&app,a,true));defer duplicate_job.deinit();try denied(duplicate_job);
    try std.testing.expectEqual(before.sequence,(try db.status()).sequence);try assertModel(&app,model);
}


test "work malformed candidate lease deadlines use invalid_request and preserve held units" {
    var tmp=std.testing.tmpDir(.{});defer tmp.cleanup();var db=try open(tmp.dir);defer db.close();var app:App=.{.database=&db,.session_id=.{8}**16,.clock_fn=now};
    var arena=std.heap.ArenaAllocator.init(std.testing.allocator);defer arena.deinit();const a=arena.allocator();try setup(&app,a);
    const before=try db.status();var model:reference.Model=.{};try model.apply(.admit);
    for ([_][]const u8{"0","1000","100000"},0..) |bad_deadline,i| {
        var parsed=try std.json.parseFromSliceLeaky(std.json.Value,a,try leaseArgs(&app,a,0),.{});
        parsed.object.getPtr("deadline_ms").?.*=.{.string=bad_deadline};
        const bad=try call(&app,"fixture-a",@intCast(130+i),2,try head(&app),"work_lease",try std.json.Stringify.valueAlloc(a,parsed,.{}));defer bad.deinit();
        try refusal(bad,"invalid_request");try std.testing.expectEqual(before.sequence,(try db.status()).sequence);try assertModel(&app,model);
    }
}

test "work assertion diagnostics quote hostile fixture text" {
    const message = try formatMismatch("a\n\x1b\"", "b\n\x1b\"");
    defer std.testing.allocator.free(message);
    try std.testing.expect(std.mem.eql(u8, message,
        \\expected "a\n\x1b\"", found "b\n\x1b\""
    ));
}
