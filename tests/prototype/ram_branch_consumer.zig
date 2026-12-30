//! Existing-owner post-import branch consumer; eight publications, no allocation enumeration.
const std=@import("std");
const rural=@import("rural");
const a=std.testing.allocator;
const options:rural.ram.Options=.{ .state_limits=.{ .max_receipts=32,.max_records_per_branch=16,.max_mutations=32,.max_branches=3 },.max_image_bytes=65536 };
const definition:rural.document_schema.Definition=.{ .id="branch_note",.version=1,.fields=&.{.{ .name="n",.primitive=.integer,.required=true }} };
fn write(branch:u64,head:u64,body:[]const u8,revision:?u64) rural.documents.Write {
 return .{ .request_id=.{1} ** 16,.branch_id=branch,.expected_head=head,.expected_revision=revision,.collection="notes",.id="a",.schema=definition,.owner_id="local",.scope_id="local",.body_json=body };
}
fn note(root:*const rural.state_engine.Snapshot,value:i64,revision:i64,head:u64) !void {
 try std.testing.expectEqual(head,root.head);
 var parsed=try std.json.parseFromSlice(std.json.Value,a,root.get("document/notes/a").?,.{});defer parsed.deinit();
 const object=parsed.value.object;
 try std.testing.expectEqualStrings("notes",object.get("collection").?.string);
 try std.testing.expectEqualStrings("a",object.get("id").?.string);
 try std.testing.expectEqualStrings("branch_note",object.get("schema_id").?.string);
 try std.testing.expectEqual(revision,object.get("revision").?.integer);
 try std.testing.expectEqual(value,object.get("body").?.object.get("n").?.integer);
}
fn charge(image:*const rural.checkpoint_image.Image) usize {
 var bytes=image.branches.len*@sizeOf(rural.checkpoint_image.Branch)+image.receipts.len*@sizeOf(rural.checkpoint_image.Receipt);
 for(image.branches) |branch| {bytes+=branch.records.len*@sizeOf(rural.checkpoint_image.Entry);for(branch.records) |entry| bytes+=entry.key.len+entry.value.len;}
 return bytes;
}
fn imageLiteral(image:*const rural.checkpoint_image.Image,epoch:u64,sequence:u64,last_head:u64) !void {
 try std.testing.expectEqual(sequence,image.sequence);try std.testing.expectEqual(@as(usize,@intCast(sequence)),image.receipts.len);
 try std.testing.expectEqual(@as(usize,3),image.branches.len);
 const expected_ids=[_]u64{1,3,4};const expected_heads=[_]u64{5,7,last_head};
 var records:usize=0;
 for(image.branches,expected_ids,expected_heads,0..) |branch,id,head,index| {
  try std.testing.expectEqual(id,branch.id);try std.testing.expectEqual(head,branch.head);records+=branch.records.len;
  try std.testing.expectEqual(index==1,branch.deleted);
  try std.testing.expectEqual(@as(usize,if(index==1) 0 else 1),branch.records.len);
 }
 const parent=image.branches[1];try std.testing.expectEqual(@as(?u64,1),parent.parent_id);try std.testing.expectEqual(@as(u64,1),parent.base_head);try std.testing.expectEqual(@as(u64,2),parent.created_sequence);
 const child=image.branches[2];try std.testing.expectEqual(@as(?u64,3),child.parent_id);try std.testing.expectEqual(@as(u64,3),child.base_head);try std.testing.expectEqual(@as(u64,4),child.created_sequence);
 try std.testing.expectEqual(@as(usize,2),records);try std.testing.expect(charge(image)<=65536);
 for(image.receipts,0..) |receipt,index| {try std.testing.expectEqual(epoch,receipt.receipt_epoch);try std.testing.expectEqual(@as(u64,@intCast(index+1)),receipt.sequence);try std.testing.expectEqual([_]u8{@as(u8,@intCast(index+1))} ** 16,receipt.request_id);}
}
test "imported surviving grandchild mutates and replays while historical parent remains pinned" {
 var source=try rural.ram.Session.init(a,options);defer source.deinit();
 const epoch=source.engine.receipt_epochs.active;
 const batch_options:rural.ram.BatchOptions=.{ .receipt_epoch=epoch };
 _=try source.batch(.{1} ** 16,&.{.{ .mode=.create,.write=write(1,0,"{\"n\":7}",null) }},batch_options);
 _=try source.fork(epoch,.{2} ** 16,.{ .source_branch_id=1,.target_branch_id=3,.expected_source_head=1 });
 _=try source.batch(.{3} ** 16,&.{.{ .mode=.replace,.write=write(3,2,"{\"n\":8}",1) }},batch_options);
 _=try source.fork(epoch,.{4} ** 16,.{ .source_branch_id=3,.target_branch_id=4,.expected_source_head=3 });
 var parent=try source.snapshot(3);defer parent.deinit();
 var old_child=try source.snapshot(4);defer old_child.deinit();
 _=try source.batch(.{5} ** 16,&.{.{ .mode=.replace,.write=write(1,1,"{\"n\":9}",1) }},batch_options);
 _=try source.batch(.{6} ** 16,&.{.{ .mode=.replace,.write=write(3,3,"{\"n\":10}",2) }},batch_options);
 _=try source.drop(epoch,.{7} ** 16,.{ .branch_id=3,.expected_head=6 });
 var image=try source.exportImage(a);var image_owned=true;defer if(image_owned) image.deinit();
 try imageLiteral(&image.image,epoch,7,4);
 std.debug.print("RAM branch image slots={d} records=2 logical_charge={d}\n",.{image.image.branches.len,charge(&image.image)});
 var successor=try rural.ram.Session.importImage(a,options,&image.image);defer successor.deinit();
 image.deinit();image_owned=false;source.close();
 try std.testing.expectError(error.BranchDeleted,successor.snapshot(3));
 try note(&parent,8,2,3);try note(&old_child,8,2,4);
 const items=[_]rural.documents.BatchItem{.{ .mode=.replace,.write=write(4,4,"{\"n\":11}",2) }};
 const request_options:rural.ram.BatchOptions=.{ .receipt_epoch=epoch,.logical_request_hash=.{8} ** 32 };
 const first=try successor.batch(.{8} ** 16,&items,request_options);
 var current=try successor.snapshot(4);defer current.deinit();try note(&current,11,3,8);
 var main=try successor.snapshot(1);defer main.deinit();try note(&main,9,2,5);
 try note(&parent,8,2,3);try note(&old_child,8,2,4);
 const replay=try successor.batch(.{8} ** 16,&items,request_options);
 try std.testing.expect(replay.replayed);try std.testing.expectEqualDeep(first.receipt,replay.receipt);
 try std.testing.expectEqual(@as(u64,8),replay.receipt.sequence);try std.testing.expectEqual(@as(u64,8),replay.receipt.head);
 try std.testing.expectError(error.IdempotencyConflict,successor.batch(.{8} ** 16,&items,.{ .receipt_epoch=epoch,.logical_request_hash=.{9} ** 32 }));
 try std.testing.expectError(error.BranchExists,successor.fork(epoch,.{9} ** 16,.{ .source_branch_id=1,.target_branch_id=3,.expected_source_head=5 }));
 try std.testing.expectError(error.BranchLimit,successor.fork(epoch,.{10} ** 16,.{ .source_branch_id=1,.target_branch_id=5,.expected_source_head=5 }));
 try std.testing.expectError(error.RevisionConflict,successor.batch(.{11} ** 16,&.{.{ .mode=.replace,.write=write(4,8,"{\"n\":12}",2) }},batch_options));
 try std.testing.expectEqual(@as(u64,8),successor.engine.lastSequence());try std.testing.expectEqual(@as(usize,8),successor.engine.receiptCount());try std.testing.expectEqual(@as(usize,3),successor.engine.branchSlots());
 try std.testing.expect((try successor.engine.receipt(epoch,.{9} ** 16))==null);try std.testing.expect((try successor.engine.receipt(epoch,.{10} ** 16))==null);try std.testing.expect((try successor.engine.receipt(epoch,.{11} ** 16))==null);
 var final=try successor.exportImage(a);defer final.deinit();try imageLiteral(&final.image,epoch,8,8);
 const last=final.image.receipts[7];try std.testing.expectEqual(@as(u64,4),last.branch_id);try std.testing.expectEqual(rural.checkpoint_image.Kind.batch,last.kind);try std.testing.expectEqual([_]u8{8} ** 32,last.logical_request_hash.?);
 var conserved=try successor.snapshot(4);defer conserved.deinit();try std.testing.expectEqualSlices(u8,current.get("document/notes/a").?,conserved.get("document/notes/a").?);
 successor.close();try note(&current,11,3,8);try note(&main,9,2,5);try note(&parent,8,2,3);try note(&old_child,8,2,4);
}
