//! Existing-owner logical transfer qualification; four total native publications.
const std=@import("std");
const rural=@import("rural");
const a=std.testing.allocator;
const io=std.testing.io;
const ram_options:rural.ram.Options=.{ .state_limits=.{ .max_receipts=32,.max_records_per_branch=16,.max_mutations=32,.max_branches=2 },.max_image_bytes=65536 };
const native_options:rural.database.Options=.{ .journal=.{ .max_payload=8192,.max_log_bytes=65536 },.state=.{ .max_receipts=1024,.max_records_per_branch=8,.max_mutations=8,.max_branches=2,.max_key_bytes=1024,.max_value_bytes=4096,.max_request_bytes=8192 } };
const codec_limits:rural.checkpoint.Limits=.{ .max_image_bytes=65536,.max_owned_bytes=65536,.max_branches=2,.max_receipts=1024,.max_records_per_branch=8,.max_total_records=8,.max_key_bytes=1024,.max_value_bytes=4096,.max_suffix_bytes=65536,.max_frame_payload=8192 };
const numeric_key=rural.numeric_kv.namespace++"balance";
fn literal(root:*const rural.state_engine.Snapshot) !void {
    try std.testing.expectEqual(@as(u64,4),root.head);
    const value=(try rural.numeric_kv.get(root,"balance")).?;
    try std.testing.expectEqual(@as(i64,-7),value.signed);
    var arena=std.heap.ArenaAllocator.init(a);defer arena.deinit();
    const key=try rural.document.key(arena.allocator(),"facts","a");
    const decoded=try rural.document.decode(arena.allocator(),root.get(key).?);
    try std.testing.expectEqualStrings("a",decoded.header.id);
    try std.testing.expectEqualStrings("facts",decoded.header.collection);
    try std.testing.expectEqualStrings("fact",decoded.header.schema_id);
    try std.testing.expectEqual(@as(u64,1),decoded.header.schema_version);
    try std.testing.expectEqual(@as(u64,1),decoded.header.revision);
    try std.testing.expectEqualStrings("fixed",decoded.body.object.get("label").?.string);
    const amount=decoded.body.object.get("amount").?;
    try std.testing.expect(amount==.number_string);
    try std.testing.expectEqualStrings("5",amount.number_string);
}
fn charge(image:*const rural.checkpoint_image.Image) usize {
    var n=image.branches.len*@sizeOf(rural.checkpoint_image.Branch)+image.receipts.len*@sizeOf(rural.checkpoint_image.Receipt);
    for(image.branches) |branch| {n+=branch.records.len*@sizeOf(rural.checkpoint_image.Entry);for(branch.records) |entry| n+=entry.key.len+entry.value.len;}
    return n;
}
test "canonical native image copies into RAM and roundtrips receipts and owner lifetimes" {
    var tmp=std.testing.tmpDir(.{});defer tmp.cleanup();
    var db=try rural.database.Database.open(a,io,tmp.dir,"transfer",native_options);defer db.close();
    try rural.service_profile.bootstrap(&db);
    var arena=std.heap.ArenaAllocator.init(a);defer arena.deinit();
    const owned=arena.allocator();
    const parsed=try std.json.parseFromSlice(std.json.Value,owned,"{\"label\":\"fixed\",\"amount\":5}",.{});
    const document_bytes=try rural.document.encode(owned,.{ .id="a",.collection="facts",.schema_id="fact",.schema_version=1,.revision=1,.owner_id="owner",.scope_id="facts" },parsed.value);
    const document_key=try rural.document.key(owned,"facts","a");
    const source=try db.status();
    const initial_numeric=rural.numeric_kv.encode(.{ .signed=9 });
    const initial:rural.state_engine.Command=.{ .batch=.{ .branch_id=1,.expected_head=0,.mutations=&.{ .{ .put=.{ .key=numeric_key,.value=&initial_numeric } },.{ .put=.{ .key=document_key,.value=document_bytes } } } } };
    _=try db.transact(source.store_id,.{ .receipt_epoch=source.receipt_epoch,.context=source.context,.request_id=.{3} ** 16,.request_hash=rural.state_engine.Engine.hashCommand(initial),.command=initial });
    const final_numeric=rural.numeric_kv.encode(.{ .signed=-7 });
    const update:rural.state_engine.Command=.{ .batch=.{ .branch_id=1,.expected_head=3,.mutations=&.{.{ .put=.{ .key=numeric_key,.value=&final_numeric } }} } };
    _=try db.transact(source.store_id,.{ .receipt_epoch=source.receipt_epoch,.context=source.context,.request_id=.{4} ** 16,.request_hash=rural.state_engine.Engine.hashCommand(update),.command=update });
    const context=(try db.status()).context;
    const manifest=try db.publishCheckpoint("ramimg01");
    try std.testing.expect(manifest.image_length<=65536);
    var loaded=try rural.checkpoint.load(a,io,db.backend.wal.journal.dir,manifest.identity.store_id,codec_limits);
    var loaded_owned=true;defer if(loaded_owned) loaded.deinit();
    const image=&loaded.image.owned.image;
    try std.testing.expectEqual(@as(u64,4),image.sequence);
    try std.testing.expectEqual(@as(usize,2),image.branches.len);
    try std.testing.expectEqual(@as(usize,4),image.receipts.len);
    var total_records:usize=0;for(image.branches) |branch| total_records+=branch.records.len;
    try std.testing.expect(total_records<=8);
    const logical_charge=charge(image);try std.testing.expect(logical_charge<=65536);
    std.debug.print("native RAM image branches={d} records={d} logical_charge={d} serialized={d}\n",.{image.branches.len,total_records,logical_charge,manifest.image_length});
    var first=try rural.ram.Session.importImage(a,ram_options,image);defer first.deinit();
    loaded.deinit();loaded_owned=false;
    var root=try first.snapshot(1);defer root.deinit();try literal(&root);
    var exported=try first.exportImage(a);var exported_owned=true;defer if(exported_owned) exported.deinit();
    try std.testing.expectEqual(context.authorization_epoch,exported.image.context.authorization_epoch);
    try std.testing.expectEqual(context.catalog_version,exported.image.context.catalog_version);
    try std.testing.expectEqual(@as(u64,4),exported.image.sequence);
    // Refusals inspect copied descriptors; the canonical owned image stays intact.
    var malformed=exported.image;malformed.sequence=3;
    try std.testing.expectError(error.InvalidCheckpoint,rural.ram.Session.importImage(a,ram_options,&malformed));
    malformed=exported.image;malformed.context.authorization_epoch=0;
    try std.testing.expectError(error.InvalidCheckpoint,rural.ram.Session.importImage(a,ram_options,&malformed));
    {
        // A one-receipt limit plus three reserved control slots fits the original four.
        var extra=try rural.ram.Session.importImage(a,ram_options,&exported.image);defer extra.deinit();
        var fifth=update;
        fifth.batch.expected_head=4;
        _=try extra.transact(source.receipt_epoch,.{5} ** 16,fifth,null);
        var five=try extra.exportImage(a);defer five.deinit();
        try std.testing.expectEqual(@as(usize,5),five.image.receipts.len);
        var capped=ram_options;capped.state_limits.max_receipts=1;
        try std.testing.expectError(error.ReceiptLimit,rural.ram.Session.importImage(a,capped,&five.image));
    }
    var capped=ram_options;capped.state_limits.max_records_per_branch=1;
    try std.testing.expectError(error.RecordLimit,rural.ram.Session.importImage(a,capped,&exported.image));
    capped=ram_options;capped.max_image_bytes=1;
    try std.testing.expectError(error.RequestTooLarge,rural.ram.Session.importImage(a,capped,&exported.image));
    try literal(&root);try std.testing.expectEqual(@as(u64,4),exported.image.sequence);
    var branch_copy=[_]rural.checkpoint_image.Branch{exported.image.branches[1],exported.image.branches[0]};
    malformed=exported.image;malformed.branches=&branch_copy;
    try std.testing.expectError(error.InvalidCheckpoint,rural.ram.Session.importImage(a,ram_options,&malformed));
    branch_copy=.{exported.image.branches[0],exported.image.branches[1]};
    const original_records=branch_copy[0].records;
    try std.testing.expectEqual(@as(usize,2),original_records.len);
    const swapped_records=[_]rural.checkpoint_image.Entry{original_records[1],original_records[0]};
    branch_copy[0].records=&swapped_records;malformed.branches=&branch_copy;
    try std.testing.expectError(error.InvalidCheckpoint,rural.ram.Session.importImage(a,ram_options,&malformed));
    const historical=exported.image.receipts[3];
    try std.testing.expectEqual(@as(u64,4),historical.sequence);
    try std.testing.expectEqual(@as(u64,1),historical.branch_id);
    try std.testing.expectEqual(@as(u64,4),historical.head);
    try std.testing.expectEqual(rural.checkpoint_image.Kind.batch,historical.kind);
    try std.testing.expectEqual([_]u8{4} ** 16,historical.request_id);
    try std.testing.expectEqual(rural.state_engine.Engine.hashCommand(update),historical.request_hash);
    try std.testing.expect(historical.logical_request_hash==null);
    var attempts:usize=0;
    try std.testing.checkAllAllocationFailures(a,allocationExport,.{&first,&attempts});
    try std.testing.expect(attempts<=32);
    try literal(&root);
    var second=try rural.ram.Session.importImage(a,ram_options,&exported.image);defer second.deinit();
    exported.deinit();exported_owned=false;first.close();
    try literal(&root);
    try std.testing.expectError(error.SessionClosed,first.head(1));
    var successor=try second.snapshot(1);defer successor.deinit();try literal(&successor);
    const replay=try second.transact(source.receipt_epoch,.{4} ** 16,update,null);
    try std.testing.expect(replay.replayed);try std.testing.expectEqual(@as(u64,4),replay.receipt.sequence);
    try std.testing.expectEqual(@as(u64,4),try second.head(1));
    const conflicting:rural.state_engine.Command=.{ .batch=.{ .branch_id=1,.expected_head=3,.mutations=&.{.{ .put=.{ .key=numeric_key,.value=&initial_numeric } }} } };
    try std.testing.expectError(error.IdempotencyConflict,second.transact(source.receipt_epoch,.{4} ** 16,conflicting,null));
    try literal(&successor);try std.testing.expectEqual(@as(u64,4),(try db.status()).sequence);
    var after=try second.exportImage(a);defer after.deinit();
    try std.testing.expectEqual(@as(u64,4),after.image.sequence);
    try std.testing.expectEqual(@as(usize,4),after.image.receipts.len);
    try std.testing.expectEqualDeep(historical,after.image.receipts[3]);
    try std.testing.expectEqual(context.authorization_epoch,after.image.context.authorization_epoch);
    try std.testing.expectEqual(context.catalog_version,after.image.context.catalog_version);
}

fn allocationExport(allocator:std.mem.Allocator,session:*rural.ram.Session,attempts:*usize) !void {
    attempts.*+=1;if(attempts.*>32)return error.AllocationOracleBudget;
    var image=try session.exportImage(allocator);defer image.deinit();
    try std.testing.expectEqual(@as(u64,4),image.image.sequence);
    try std.testing.expectEqual(@as(usize,4),image.image.receipts.len);
    try std.testing.expectEqual(@as(usize,2),image.image.branches.len);
}
