//! F05 tiny owner-only client/pending/copy composition. No process-crash claim.
const std = @import("std");
const rural = @import("rural");
const a = std.testing.allocator;
const io = std.testing.io;
const App = rural.service_application.Application;
const Database = rural.database.Database;
const mutation = rural.client_mutation;
const pending = rural.client_pending;
const Response = rural.client.Response;
const options: rural.database.Options = .{
    .journal = .{ .max_payload = 8192, .max_log_bytes = 65536 },
    .state = .{ .max_receipts = 1024, .max_mutations = 16, .max_records_per_branch = 32,
        .max_branches = 2, .max_key_bytes = 1024, .max_value_bytes = 4096, .max_request_bytes = 8192 },
};
const type_schema = "{\"format\":\"3\",\"id\":\"ubi.type_def\",\"version\":\"1\",\"fields\":[{\"name\":\"logical_revision\",\"primitive\":\"string\",\"required\":true},{\"name\":\"content_digest\",\"primitive\":\"string\",\"required\":true},{\"name\":\"canonical_json\",\"primitive\":\"string\",\"required\":true}]}";
const fact_schema = "{\"format\":\"3\",\"id\":\"synthetic.fact\",\"version\":\"1\",\"fields\":[{\"name\":\"name\",\"primitive\":\"string\",\"required\":true,\"unique\":true},{\"name\":\"quantity\",\"primitive\":\"integer\",\"required\":true},{\"name\":\"type_id\",\"primitive\":\"string\",\"required\":true},{\"name\":\"type_digest\",\"primitive\":\"string\",\"required\":true},{\"name\":\"type_revision\",\"primitive\":\"string\",\"required\":true}]}";
const canon = "{\"fields\":[{\"name\":\"name\",\"unit\":\"text\"}]}";
const digest = "225e19773aa1129aa18cb2ea4c687b6b2f5aa29651009b088ba56587d990bdd1";
const canon2 = "{\"fields\":[{\"name\":\"quantity\",\"unit\":\"count\"}]}";
const digest2 = "269b13acf56eca3f1dbe8648a5054ad185e8d27cbf2b981c8269d49999b1467a";

fn session(app: *App) !rural.client_session.Session {
    return .{ .descriptor = .{ .endpoint_port = 1, .store_id = (try app.database.status()).store_id,
        .session_id = app.session_id, .owner_token_file = "unused-test-token" }, .token = .{'0'} ** 64 };
}
fn diagnosticText(value: []const u8) std.json.Formatter([]const u8) {
    return std.json.fmt(value, .{});
}

test "F05 diagnostic fields quote hostile response text" {
    try std.testing.expectFmt("\"line\\n\\u001b\\\"end\"", "{f}", .{diagnosticText("line\n\x1b\"end")});
}

fn exchange(app: *App, body: []const u8, route: rural.client_connection.Route, principal: []const u8, can_write: bool) !Response {
    const binding = try session(app);
    var prepared = try binding.prepare(a, route, body); defer prepared.deinit(a);
    var arena = std.heap.ArenaAllocator.init(a); defer arena.deinit();
    const response = try App.dispatch(app, .{ .allocator = arena.allocator(), .io = io, .body = prepared.body,
        .deadline = std.Io.Clock.Timestamp.now(io, .awake).addDuration(.{ .clock = .awake, .raw = .fromSeconds(10) }),
        .route = if (route == .query) .query else .command, .principal_id = principal, .can_write = can_write });
    return rural.client.decode(a, response.body, &prepared.request_id) catch |err| {
        const diagnostic = try std.json.parseFromSlice(std.json.Value,a,response.body,.{});
        defer diagnostic.deinit();
        const observed = diagnostic.value.object.get("request_id");
        std.debug.print("F05 response decode error={s} expected={f} observed={f} route={s}\n", .{
            @errorName(err), diagnosticText(&prepared.request_id), diagnosticText(if(observed) |value| if(value==.string) value.string else "non-string" else "missing"), @tagName(route) });
        return err;
    };
}
fn command(app: *App, cmd: *const mutation.Command) !mutation.Receipt {
    var reply = try exchange(app, cmd.body, .command, "owner", true); defer reply.deinit();
    if (!reply.ok) std.debug.print("synthetic command refused: {f}\n", .{diagnosticText(reply.errorCode().?)});
    return mutation.receipt(cmd, &reply) catch |err| {
        std.debug.print("F05 receipt error={s} command_id={s} response_id={f}\n", .{
            @errorName(err), std.fmt.bytesToHex(cmd.request_id,.lower), diagnosticText(reply.request_id) });
        return err;
    };
}
fn exactReplay(app: *App, cmd: *const mutation.Command, original: *const Response) !void {
    var retry = try exchange(app, cmd.body, .command, "owner", true);
    defer retry.deinit();
    try std.testing.expect((try mutation.receipt(cmd, &retry)).replayed);
    const expected = try std.json.Stringify.valueAlloc(a, original.parsed.value.object.get("receipt").?, .{});
    defer a.free(expected);
    const actual = try std.json.Stringify.valueAlloc(a, retry.parsed.value.object.get("receipt").?, .{});
    defer a.free(actual);
    try std.testing.expectEqualStrings(expected, actual);
}
fn query(app: *App, collection: []const u8, name: ?[]const u8) !Response {
    return queryAccess(app,collection,name,"owner",true);
}
fn queryAccess(app: *App, collection: []const u8, name: ?[]const u8, principal: []const u8, can_write: bool) !Response {
    const arguments = if (name) |value| try std.fmt.allocPrint(a, "{{\"collection\":\"{s}\",\"predicates\":[{{\"field\":\"name\",\"operator\":\"eq\",\"value\":\"{s}\"}}]}}", .{collection,value}) else try std.fmt.allocPrint(a, "{{\"collection\":\"{s}\"}}", .{collection}); defer a.free(arguments);
    const raw = try std.fmt.allocPrint(a, "{{\"protocol\":\"" ++ rural.client.protocol ++ "\",\"request_id\":\"eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee\",\"branch_id\":\"1\",\"operation\":\"query\",\"arguments\":{s}}}", .{arguments}); defer a.free(raw);
    return exchange(app, raw, .query, principal, can_write);
}
fn stamp(app: *App) !rural.product_contracts.ViewStamp {
    var response = try query(app, "facts", null); defer response.deinit();
    return rural.client_view.decodeStamp(&response, (try app.database.status()).store_id, 1);
}
fn define(app: *App, id: u8, collection: []const u8, bytes: []const u8) !void {
    const parsed = try std.json.parseFromSlice(std.json.Value, a, bytes, .{}); defer parsed.deinit();
    var cmd = try mutation.prepareSchema(a, try stamp(app), .{ .receipt_epoch = (try app.database.status()).receipt_epoch, .request_id = .{id} ** 16 }, collection, parsed.value); defer cmd.deinit(a);
    _ = try command(app, &cmd);
}
fn document(app: *App, id: u8, operation: mutation.Operation, collection: []const u8, record: []const u8, body: []const u8, revision: ?u64) !mutation.Command {
    const parsed = try std.json.parseFromSlice(std.json.Value, a, body, .{}); defer parsed.deinit();
    return mutation.prepareDocument(a, try stamp(app), .{ .receipt_epoch = (try app.database.status()).receipt_epoch, .request_id = .{id} ** 16 }, operation, collection, record, parsed.value, &.{}, revision);
}
fn configure(app: *App) void {
    if (comptime @hasField(App, "maintained_index")) app.maintained_index = .{ .collection = "facts", .generation = 7,
        .audit_limits = .{ .max_visited = 16, .max_entries = 128, .max_key_bytes = 65536 } };
}
fn typeBody(canonical: []const u8, hex: []const u8) ![]u8 {
    const quoted = try std.json.Stringify.valueAlloc(a, canonical, .{}); defer a.free(quoted);
    return std.fmt.allocPrint(a, "{{\"logical_revision\":\"1\",\"content_digest\":\"{s}\",\"canonical_json\":{s}}}", .{hex,quoted});
}
fn factBody(name: []const u8, quantity: u64) ![]u8 {
    return std.fmt.allocPrint(a, "{{\"name\":\"{s}\",\"quantity\":{d},\"type_id\":\"named\",\"type_digest\":\"{s}\",\"type_revision\":\"1\"}}", .{name,quantity,digest});
}
fn literalFact(row: std.json.Value, id: []const u8, name: []const u8, quantity: []const u8, revision: []const u8) bool {
    const root = row.object;
    const body = root.get("body").?.object;
    return std.mem.eql(u8,root.get("id").?.string,id) and std.mem.eql(u8,root.get("revision").?.string,revision) and
        std.mem.eql(u8,body.get("name").?.string,name) and std.mem.eql(u8,body.get("quantity").?.number_string,quantity) and
        std.mem.eql(u8,body.get("type_id").?.string,"named") and std.mem.eql(u8,body.get("type_digest").?.string,digest) and std.mem.eql(u8,body.get("type_revision").?.string,"1");
}
fn facts(app: *App) !void {
    const cases = [_]struct { name: []const u8, id: []const u8, quantity: []const u8, revision: []const u8 }{
        .{ .name="alpha",.id="a",.quantity="9",.revision="2" },
        .{ .name="beta",.id="b",.quantity="4",.revision="1" },
        .{ .name="gamma",.id="c",.quantity="5",.revision="1" },
    };
    var root = try app.database.snapshot(1,(try app.database.status()).context); defer root.deinit();
    for (cases) |expected| {
        var reply = try query(app,"facts",expected.name); defer reply.deinit(); try std.testing.expect(reply.ok);
        const rows = reply.parsed.value.object.get("result").?.array.items;
        try std.testing.expectEqual(@as(usize,1),rows.len);
        try std.testing.expect(literalFact(rows[0],expected.id,expected.name,expected.quantity,expected.revision));
        const plan:rural.query_plan.Plan=.{ .branch_id=1,.collection="facts",.limit=8,
            .predicates=&.{.{ .compare=.{ .field="name",.operator=.eq,.value=.{ .string=expected.name } } }} };
        var scanned=try rural.query_execute.run(a,&root,plan,.{ .max_visited=16,.max_candidates=8 });
        defer { for(scanned.items) |item| { a.free(item.id); a.free(item.encoded); } scanned.deinit(); }
        try std.testing.expectEqual(@as(usize,1),scanned.items.len);
        try std.testing.expectEqualStrings(expected.id,scanned.items[0].id);
        const native=try std.json.parseFromSlice(std.json.Value,a,scanned.items[0].encoded,.{ .parse_numbers=false }); defer native.deinit();
        try std.testing.expectEqualStrings(expected.revision,native.value.object.get("revision").?.number_string);
        const native_body=native.value.object.get("body").?.object;
        try std.testing.expectEqualStrings(expected.name,native_body.get("name").?.string);
        try std.testing.expectEqualStrings(expected.quantity,native_body.get("quantity").?.number_string);

        if (std.mem.eql(u8,expected.id,"a")) try std.testing.expect(!literalFact(rows[0],"a","alpha","9","3"));
    }
    var verified = try rural.document_index.secondary.verifyGeneration(a,&root,"facts",7,.{ .max_visited=16,.max_entries=128,.max_key_bytes=65536 }); defer verified.deinit();
}


fn denied(app: *App, cmd: *const mutation.Command, principal: []const u8, can_write: bool, code: []const u8) !void {
    const before = try app.database.status();
    var reply = try exchange(app,cmd.body,.command,principal,can_write); defer reply.deinit();
    try std.testing.expect(!reply.ok); try std.testing.expectEqualStrings(code,reply.errorCode().?);
    try std.testing.expectEqual(before.sequence,(try app.database.status()).sequence);
}
// Preparse authorization failures are uncorrelated; they cannot clear pending work.
fn authDenied(app: *App, body: []const u8, route: rural.client_connection.Route, principal: []const u8, can_write: bool) !void {
    const before = try app.database.status();
    const branch_before = try app.database.branchInfo(1,before.context);
    const binding = try session(app);
    var prepared = try binding.prepare(a,route,body); defer prepared.deinit(a);
    var arena = std.heap.ArenaAllocator.init(a); defer arena.deinit();
    const raw = try App.dispatch(app,.{ .allocator=arena.allocator(),.io=io,.body=prepared.body,
        .deadline=std.Io.Clock.Timestamp.now(io,.awake).addDuration(.{ .clock=.awake,.raw=.fromSeconds(10) }),
        .route=if(route==.query) .query else .command,.principal_id=principal,.can_write=can_write });
    try std.testing.expectError(error.ResponseIdentityMismatch,rural.client.decode(a,raw.body,&prepared.request_id));
    var reply = try rural.client.decode(a,raw.body,"00000000000000000000000000000000"); defer reply.deinit();
    try std.testing.expectEqualStrings("00000000000000000000000000000000",reply.request_id);
    try std.testing.expect(!reply.ok);
    try std.testing.expectEqualStrings("forbidden",reply.errorCode().?);
    try std.testing.expect(!reply.parsed.value.object.get("error").?.object.get("rejection_proven").?.bool);
    try std.testing.expect(reply.parsed.value.object.get("result")==null);
    const after = try app.database.status();
    try std.testing.expectEqual(before.sequence,after.sequence);
    try std.testing.expectEqualDeep(before.context,after.context);
    try std.testing.expectEqual(branch_before.head,(try app.database.branchInfo(1,after.context)).head);
}
fn definitionValid(body: std.json.Value, canonical: []const u8, expected: []const u8) bool {
    var hash:[32]u8=undefined;
    std.crypto.hash.sha2.Sha256.hash(body.object.get("canonical_json").?.string,&hash,.{});
    return std.mem.eql(u8,body.object.get("logical_revision").?.string,"1") and
        std.mem.eql(u8,body.object.get("canonical_json").?.string,canonical) and
        std.mem.eql(u8,body.object.get("content_digest").?.string,expected) and
        std.mem.eql(u8,&std.fmt.bytesToHex(hash,.lower),expected);
}

test "F05 actual client types edits retained pending reopen and checked isolated restore" {
    var tmp = std.testing.tmpDir(.{}); defer tmp.cleanup();
    const path = try tmp.parent_dir.realPathFileAlloc(io,&tmp.sub_path,a); defer a.free(path);
    var db = try Database.open(a,io,tmp.dir,"source",options); var opened=true; defer if(opened) db.close();
    try rural.service_profile.bootstrap(&db);
    var app: App = .{ .database=&db,.session_id=.{1} ** 16 };
    defer app.deinitLeases();
    try define(&app,1,"ubi_type_defs",type_schema);
    try define(&app,2,"facts",fact_schema);
    configure(&app);
    const first = try typeBody(canon,digest); defer a.free(first);
    const second = try typeBody(canon2,digest2); defer a.free(second);
    var type1 = try document(&app,3,.create,"ubi_type_defs","named",first,null); defer type1.deinit(a); _=try command(&app,&type1);
    var type2 = try document(&app,4,.create,"ubi_type_defs","quantity",second,null); defer type2.deinit(a); _=try command(&app,&type2);
    const alpha = try factBody("alpha",3); defer a.free(alpha);
    const beta = try factBody("beta",4); defer a.free(beta);
    var fact1 = try document(&app,5,.create,"facts","a",alpha,null); defer fact1.deinit(a); _=try command(&app,&fact1);
    var fact2 = try document(&app,6,.create,"facts","b",beta,null); defer fact2.deinit(a); _=try command(&app,&fact2);
    var edit = try document(&app,7,.replace,"facts","a","{\"quantity\":9}",1); defer edit.deinit(a); _=try command(&app,&edit);
    const gamma = try factBody("gamma",5); defer a.free(gamma);
    var uncertain = try document(&app,8,.create,"facts","c",gamma,null); defer uncertain.deinit(a);
    try pending.save(a,io,path,&uncertain);
    // Actual successful response discarded before the simulated consumer sees it.
    // This is lost-delivery composition, not injected sync failure/process crash.
    var lost = try exchange(&app, uncertain.body, .command, "owner", true);
    defer lost.deinit();
    const original = try mutation.receipt(&uncertain, &lost);
    try std.testing.expect(!original.replayed);
    try std.testing.expectEqual(@as(u64, 10), original.durable_position);
    try std.testing.expectEqual(@as(u64,10),(try db.status()).sequence);
    app.deinitLeases();
    db.close(); opened=false;
    db=try Database.open(a,io,tmp.dir,"source",options); opened=true;
    try rural.service_profile.bootstrap(&db);
    app = .{ .database = &db, .session_id = .{2} ** 16 };
    configure(&app);
    var recovered=(try pending.load(a,io,path)).?; defer recovered.deinit(a);
    try std.testing.expectEqualSlices(u8,&uncertain.request_id,&recovered.request_id);
    try std.testing.expectEqualStrings(uncertain.body,recovered.body);
    try exactReplay(&app, &recovered, &lost);
    try pending.clear(a,io,path,&recovered); try std.testing.expect((try pending.load(a,io,path))==null);
    try facts(&app);
    try authDenied(&app,uncertain.body,.command,"owner",false);
    try authDenied(&app,uncertain.body,.command,"stranger",true);
    var duplicate=try document(&app,20,.create,"facts","d",alpha,null); defer duplicate.deinit(a);
    try denied(&app,&duplicate,"owner",true,"unique_violation");
    var wrong_type=try document(&app,21,.replace,"facts","a","{\"quantity\":\"bad\"}",2); defer wrong_type.deinit(a);
    try denied(&app,&wrong_type,"owner",true,"invalid_request");
    var stale=try document(&app,22,.replace,"facts","a","{\"quantity\":11}",1); defer stale.deinit(a);
    try denied(&app,&stale,"owner",true,"conflict");
    const private_query = "{\"protocol\":\"" ++ rural.client.protocol ++ "\",\"request_id\":\"eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee\",\"branch_id\":\"1\",\"operation\":\"query\",\"arguments\":{\"collection\":\"facts\"}}";
    try authDenied(&app,private_query,.query,"stranger",false);
    try facts(&app);


    var definitions=try query(&app,"ubi_type_defs",null); defer definitions.deinit();
    const rows=definitions.parsed.value.object.get("result").?.array.items; try std.testing.expectEqual(@as(usize,2),rows.len);
    const body=rows[0].object.get("body").?.object;
    try std.testing.expectEqualStrings(canon,body.get("canonical_json").?.string);
    try std.testing.expectEqualStrings(digest,body.get("content_digest").?.string);
    var sum:[32]u8=undefined; std.crypto.hash.sha2.Sha256.hash(body.get("canonical_json").?.string,&sum,.{});
    try std.testing.expectEqualStrings(digest,&std.fmt.bytesToHex(sum,.lower));
    try std.testing.expect(definitionValid(rows[0].object.get("body").?,canon,digest));
    try std.testing.expect(!definitionValid(rows[0].object.get("body").?,canon,digest2));
    try std.testing.expect(definitionValid(rows[1].object.get("body").?,canon2,digest2));
    const before=try db.status();
    const journal = try tmp.dir.readFileAlloc(io, "source/journal.log", a, .limited(options.journal.max_log_bytes));
    defer a.free(journal);
    const backup=try rural.backup.create(a,io,&db,tmp.dir,"copy.rural",.{ .max_backup_bytes=256*1024 });
    try std.testing.expectEqual(before.sequence,(try db.status()).sequence);
    try std.testing.expectEqualDeep(before.store_id,backup.store_id);
    try std.testing.expectEqual(before.sequence, backup.last_sequence);
    var restored=try rural.restore.intoNewDirectory(a,io,tmp.dir,"copy.rural","restored",options,256*1024);
    var target_open = true;
    defer if (target_open) restored.database.close();
    const status = try restored.database.status();
    try std.testing.expect(!std.mem.eql(u8, &before.store_id, &status.store_id));
    try std.testing.expectEqual(before.sequence, status.sequence);
    try std.testing.expectEqual(before.sequence + 1, status.receipt_sequence_floor);
    try std.testing.expectEqual(@as(usize, 0), status.receipts);
    try std.testing.expectError(error.WrongStore, restored.database.receipt(before.store_id, uncertain.receipt_epoch, uncertain.request_id, status.context));
    try std.testing.expect((try restored.database.receipt(status.store_id, status.receipt_epoch, uncertain.request_id, status.context)) == null);
    var target:App=.{ .database=&restored.database,.session_id=.{3} ** 16 };
    defer target.deinitLeases();
    configure(&target);
    try rural.service_profile.bootstrap(&restored.database); try facts(&target);
    var copied_types=try query(&target,"ubi_type_defs",null); defer copied_types.deinit();
    const copied_rows=copied_types.parsed.value.object.get("result").?.array.items;
    try std.testing.expectEqual(@as(usize,2),copied_rows.len);
    try std.testing.expect(definitionValid(copied_rows[0].object.get("body").?,canon,digest));
    try std.testing.expect(definitionValid(copied_rows[1].object.get("body").?,canon2,digest2));

    try std.testing.expectError(error.RuntimeIdentityMismatch, command(&target, &uncertain));
    try std.testing.expectError(error.PathAlreadyExists,rural.restore.intoNewDirectory(a,io,tmp.dir,"copy.rural","restored",options,256*1024));
    const damaged=try tmp.dir.readFileAlloc(io,"copy.rural",a,.limited(256*1024)); defer a.free(damaged);
    damaged[0] ^= 1;
    {
        const file = try tmp.dir.createFile(io,"damaged.rural",.{ .exclusive=true,.permissions=.fromMode(0o600) });
        defer file.close(io);
        try file.writePositionalAll(io,damaged,0);
        try file.sync(io);
    }
    try std.testing.expectError(error.InvalidBackup,rural.restore.intoNewDirectory(a,io,tmp.dir,"damaged.rural","refused",options,256*1024));
    try std.testing.expectEqual(@as(u64,10),(try restored.database.status()).sequence);
    var fresh = try document(&target, 89, .create, "ubi_type_defs", "target-only", second, null);
    defer fresh.deinit(a);
    var committed = try exchange(&target, fresh.body, .command, "owner", true);
    defer committed.deinit();
    const first_target = try mutation.receipt(&fresh, &committed);
    try std.testing.expect(!first_target.replayed);
    try std.testing.expectEqual(before.sequence + 1, first_target.durable_position);
    target.deinitLeases();
    restored.database.close();
    target_open = false;
    restored.database = try Database.open(a, io, tmp.dir, "restored", options);
    target_open = true;
    target = .{ .database = &restored.database, .session_id = .{6} ** 16 };
    configure(&target);
    try exactReplay(&target, &fresh, &committed);
    try std.testing.expectEqual(first_target.durable_position, (try restored.database.status()).sequence);
    try facts(&target);
    const index_key=try rural.document_index.secondary.generationEntryKey(a,7,"facts","name",.{ .string="alpha" },"a"); defer a.free(index_key);
    const sabotage:rural.state_engine.Command=.{ .batch=.{ .branch_id=1,.expected_head=first_target.committed_head,.mutations=&.{.{ .delete=index_key }} } };
    _=try restored.database.transact(status.store_id, .{ .receipt_epoch=status.receipt_epoch, .context=(try restored.database.status()).context,.request_id=.{90} ** 16,
        .request_hash=rural.state_engine.Engine.hashCommand(sabotage),.command=sabotage });
    var rejected=try query(&target,"facts","alpha"); defer rejected.deinit();
    try std.testing.expect(!rejected.ok); try std.testing.expectEqualStrings("index_not_ready",rejected.errorCode().?);
    try std.testing.expectEqual(first_target.durable_position + 1, (try restored.database.status()).sequence);
    try exactReplay(&app, &uncertain, &lost);
    try facts(&app);
    try std.testing.expectEqual(before.sequence, (try db.status()).sequence);
    const after = try tmp.dir.readFileAlloc(io, "source/journal.log", a, .limited(options.journal.max_log_bytes));
    defer a.free(after);
    try std.testing.expectEqualSlices(u8, journal, after);

}

// A real successful journal sync followed by an injected error exercises
// append uncertainty. It does not simulate power loss or a process cut.
const JournalSyncFailure = struct {
    threadlocal var target: ?std.Io.File.Handle = null;
    fn sync(userdata: ?*anyopaque, file: std.Io.File) std.Io.File.SyncError!void {
        try std.testing.io.vtable.fileSync(userdata,file);
        if (target == file.handle) return error.InputOutput;
    }
};

test "F05 synced uncertain append retains pending until exact reopened receipt" {
    var tmp = std.testing.tmpDir(.{}); defer tmp.cleanup();
    const path = try tmp.parent_dir.realPathFileAlloc(io,&tmp.sub_path,a); defer a.free(path);
    var vtable = io.vtable.*;
    vtable.fileSync = JournalSyncFailure.sync;
    const wrapped_io: std.Io = .{ .userdata=io.userdata,.vtable=&vtable };
    defer JournalSyncFailure.target = null;
    var db = try Database.open(a,wrapped_io,tmp.dir,"uncertain",options);
    var opened=true; defer if(opened) db.close();
    try rural.service_profile.bootstrap(&db);
    var app: App = .{ .database=&db,.session_id=.{4} ** 16 };
    defer app.deinitLeases();
    try define(&app,31,"facts",fact_schema);
    configure(&app);
    const alpha = try factBody("alpha",3); defer a.free(alpha);
    var original = try document(&app,32,.create,"facts","a",alpha,null); defer original.deinit(a);
    const store_id = (try db.status()).store_id;
    try std.testing.expectEqual(@as(u64,3),(try db.status()).sequence);
    try pending.save(a,io,path,&original);
    JournalSyncFailure.target = db.backend.wal.journal.file.handle;
    {
        var reply = try exchange(&app,original.body,.command,"owner",true); defer reply.deinit();
        try std.testing.expect(!reply.ok);
        try std.testing.expectEqualStrings("outcome_unknown",reply.errorCode().?);
        try std.testing.expect(!reply.parsed.value.object.get("error").?.object.get("rejection_proven").?.bool);
        try std.testing.expect(reply.parsed.value.object.get("result")==null);
    }
    JournalSyncFailure.target = null;
    try std.testing.expect((try db.status()).recovery_required);
    try std.testing.expectError(error.RecoveryRequired,db.captureCheckpoint());
    {
        var retained = (try pending.load(a,io,path)).?; defer retained.deinit(a);
        try std.testing.expectEqualSlices(u8,&original.request_id,&retained.request_id);
        try std.testing.expectEqualStrings(original.body,retained.body);
    }
    app.deinitLeases();
    db.close(); opened=false;
    db=try Database.open(a,io,tmp.dir,"uncertain",options); opened=true;
    try std.testing.expectEqualSlices(u8,&store_id,&(try db.status()).store_id);
    try std.testing.expectEqual(@as(u64,4),(try db.status()).sequence);
    try std.testing.expect(!(try db.status()).recovery_required);
    app = .{ .database = &db, .session_id = .{5} ** 16 };
    configure(&app);
    var recovered = (try pending.load(a,io,path)).?; defer recovered.deinit(a);
    try std.testing.expectEqualSlices(u8,&original.request_id,&recovered.request_id);
    try std.testing.expectEqualStrings(original.body,recovered.body);
    const receipt = try command(&app,&recovered);
    try std.testing.expect(receipt.replayed);
    try std.testing.expectEqual(@as(u64,4),receipt.durable_position);
    try std.testing.expectEqual(@as(u64,4),(try db.status()).sequence);
    var rows = try query(&app,"facts",null); defer rows.deinit();
    try std.testing.expect(rows.ok);
    const items=rows.parsed.value.object.get("result").?.array.items;
    try std.testing.expectEqual(@as(usize,1),items.len);
    try std.testing.expect(literalFact(items[0],"a","alpha","3","1"));
    try pending.clear(a,io,path,&recovered);
    try std.testing.expect((try pending.load(a,io,path))==null);
}
