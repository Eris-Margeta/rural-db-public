//! Existing imported RAM owner workflow, five data publications and one authority change.
const std=@import("std");
const rural=@import("rural");
const a=std.testing.allocator;
const options:rural.ram.Options=.{ .state_limits=.{ .max_receipts=32,.max_records_per_branch=16,.max_mutations=32,.max_branches=2 },.query_limits=.{ .max_visited=16,.max_rows=8,.max_bytes=65536,.max_candidates=16,.max_candidate_bytes=65536 },.max_image_bytes=65536 };
const definition:rural.document_schema.Definition=.{ .id="block",.version=1,.fields=&.{ .{ .name="slug",.primitive=.string,.required=true,.unique=true },.{ .name="score",.primitive=.integer,.required=true,.min=0,.max=10 } } };
const alpha="{\"slug\":\"alpha\",\"score\":7}";
const beta="{\"slug\":\"beta\",\"score\":6}";
const delta="{\"slug\":\"delta\",\"score\":5}";
fn write(head:u64,id:[]const u8,body:[]const u8,revision:?u64) rural.documents.Write {
 return .{ .request_id=.{2} ** 16,.branch_id=1,.expected_head=head,.expected_revision=revision,.collection="blocks",.id=id,.schema=definition,.owner_id="local",.scope_id="local",.body_json=body };
}
fn proof(root:*const rural.state_engine.Snapshot) !rural.document_index.secondary.VerifiedGeneration {
 return rural.document_index.secondary.verifyGeneration(a,root,"blocks",9,.{ .max_visited=16,.max_entries=128,.max_key_bytes=65536 });
}
fn queryLiteral(root:*const rural.state_engine.Snapshot,slug:[]const u8,expected:?[]const u8) !void {
 var verified=try proof(root);defer verified.deinit();
 const plan:rural.query_plan.Plan=.{ .branch_id=1,.collection="blocks",.predicates=&.{.{ .compare=.{ .field="slug",.operator=.eq,.value=.{ .string=slug } } }},.limit=8 };
 var scan=try rural.query_execute.run(a,root,plan,options.query_limits);defer rural.query_execute.deinitResults(a,&scan);
 var limits=options.query_limits;limits.qualified_generation=&verified;
 var indexed=try rural.query_execute.run(a,root,plan,limits);defer rural.query_execute.deinitResults(a,&indexed);
 const count:usize=if(expected!=null) 1 else 0;
 try std.testing.expectEqual(count,scan.items.len);try std.testing.expectEqual(count,indexed.items.len);
 if(expected) |id| {try std.testing.expectEqualStrings(id,scan.items[0].id);try std.testing.expectEqualStrings(id,indexed.items[0].id);}
}
fn bodyLiteral(session:*rural.ram.Session,id:[]const u8,revision:u64,slug:[]const u8,score:[]const u8) !void {
 const bytes=(try session.get(a,1,"blocks",id)).?;defer a.free(bytes);
 var arena=std.heap.ArenaAllocator.init(a);defer arena.deinit();
 const decoded=try rural.document.decode(arena.allocator(),bytes);
 try std.testing.expectEqual(revision,decoded.header.revision);
 try std.testing.expectEqualStrings("block",decoded.header.schema_id);
 try std.testing.expectEqualStrings(slug,decoded.body.object.get("slug").?.string);
 const number=decoded.body.object.get("score").?;try std.testing.expect(number==.number_string);try std.testing.expectEqualStrings(score,number.number_string);
}
fn allocationLower(allocator:std.mem.Allocator,root:*const rural.state_engine.Snapshot,attempts:*usize) !void {
 attempts.*+=1;if(attempts.*>32)return error.AllocationOracleBudget;
 var arena=std.heap.ArenaAllocator.init(allocator);defer arena.deinit();
 const command=try rural.documents.lowerBatch(arena.allocator(),root,options.state_limits,&.{.{ .mode=.create,.write=write(5,"c",delta,null) }},9);
 try std.testing.expect(command==.batch);
}
test "imported RAM typed batches maintain generation and preserve historical replay without authority" {
 var source=try rural.ram.Session.init(a,options);defer source.deinit();
 const schema_bytes=try rural.schema_catalog.encode(a,definition);defer a.free(schema_bytes);
 const epoch=source.engine.receipt_epochs.active;
 const original_context=source.engine.currentContext();
 const schema_command:rural.state_engine.Command=.{ .batch=.{ .branch_id=1,.expected_head=0,.mutations=&.{.{ .create=.{ .key="schema/blocks",.value=schema_bytes } }} } };
 _=try source.transact(epoch,.{1} ** 16,schema_command,null);
 const created=try source.batch(.{2} ** 16,&.{.{ .mode=.create,.write=write(1,"a",alpha,null) }},.{ .receipt_epoch=epoch,.index_generation=9,.logical_request_hash=.{9} ** 32 });
 var image=try source.exportImage(a);var image_owned=true;defer if(image_owned) image.deinit();
 var imported=try rural.ram.Session.importImage(a,options,&image.image);defer imported.deinit();
 image.deinit();image_owned=false;source.close();
 var old=try imported.snapshot(1);defer old.deinit();try std.testing.expect(old.count()<=16);
 try queryLiteral(&old,"alpha","a");try bodyLiteral(&imported,"a",1,"alpha","7");
 _=try imported.batch(.{3} ** 16,&.{.{ .mode=.create,.write=write(2,"b",beta,null) }},.{ .receipt_epoch=epoch,.index_generation=9 });
 _=try imported.batch(.{4} ** 16,&.{.{ .mode=.patch,.write=write(3,"a","ignored",1),.patch=.{ .set_json="{\"slug\":\"gamma\",\"score\":8}",.unset=&.{} } }},.{ .receipt_epoch=epoch,.index_generation=9 });
 var patched=try imported.snapshot(1);defer patched.deinit();
 try queryLiteral(&patched,"alpha",null);try queryLiteral(&patched,"gamma","a");try bodyLiteral(&imported,"a",2,"gamma","8");
 _=try imported.batch(.{5} ** 16,&.{.{ .mode=.delete,.write=write(4,"a","ignored",2) }},.{ .receipt_epoch=epoch,.index_generation=9 });
 var current=try imported.snapshot(1);defer current.deinit();try std.testing.expect(current.count()<=16);
 try queryLiteral(&current,"gamma",null);try queryLiteral(&current,"beta","b");try std.testing.expect((try imported.get(a,1,"blocks","a"))==null);
 try queryLiteral(&old,"alpha","a");
 var old_proof=try proof(&old);defer old_proof.deinit();
 const beta_plan:rural.query_plan.Plan=.{ .branch_id=1,.collection="blocks",.predicates=&.{.{ .compare=.{ .field="slug",.operator=.eq,.value=.{ .string="beta" } } }},.limit=8 };
 var stale_limits=options.query_limits;stale_limits.qualified_generation=&old_proof;
 try std.testing.expectError(error.StaleSnapshot,rural.query_execute.run(a,&current,beta_plan,stale_limits));
 try residualLiteral(&current,5,true);try residualLiteral(&current,7,false);
 try std.testing.expectEqual(@as(u64,5),imported.engine.lastSequence());
 try std.testing.expectEqual(@as(usize,5),imported.engine.receiptCount());
 _=try imported.transact(epoch,.{11} ** 16,.{ .advance_versions=.{
     .authorization_epoch=original_context.authorization_epoch+1,.catalog_version=original_context.catalog_version,
 } },null);
 // Even an exact historical schema request needs the current authority context.
 try std.testing.expectError(error.AuthorizationEpochMismatch,imported.engine.prepare(.{
     .receipt_epoch=epoch,.context=original_context,.request_id=.{1} ** 16,
     .request_hash=rural.state_engine.Engine.hashCommand(schema_command),.command=schema_command,
 }));
 const retry=try imported.batch(.{2} ** 16,&.{.{ .mode=.create,.write=write(1,"a",alpha,null) }},.{ .receipt_epoch=epoch,.index_generation=9,.logical_request_hash=.{9} ** 32 });
 try std.testing.expect(retry.replayed);try std.testing.expectEqualDeep(created.receipt,retry.receipt);
 try std.testing.expectError(error.IdempotencyConflict,imported.batch(.{2} ** 16,&.{.{ .mode=.create,.write=write(1,"a",alpha,null) }},.{ .receipt_epoch=epoch,.index_generation=9,.logical_request_hash=.{8} ** 32 }));
 try std.testing.expectError(error.UniqueViolation,imported.batch(.{6} ** 16,&.{.{ .mode=.create,.write=write(5,"c",beta,null) }},.{ .receipt_epoch=epoch,.index_generation=9 }));
 try std.testing.expectError(error.RevisionConflict,imported.batch(.{7} ** 16,&.{.{ .mode=.patch,.write=write(5,"b","ignored",99),.patch=.{ .set_json="{\"score\":5}",.unset=&.{} } }},.{ .receipt_epoch=epoch,.index_generation=9 }));
 var missing=write(5,"c",delta,null);missing.collection="absent";
 try std.testing.expectError(error.SchemaNotFound,imported.batch(.{8} ** 16,&.{.{ .mode=.create,.write=missing }},.{ .receipt_epoch=epoch,.index_generation=9 }));
 // First item has the actual stored schema; the second differs in collection.
 try std.testing.expectError(error.MixedIndexCollection,imported.batch(.{9} ** 16,&.{ .{ .mode=.create,.write=write(5,"c",delta,null) },.{ .mode=.create,.write=missing } },.{ .receipt_epoch=epoch,.index_generation=9 }));
 try std.testing.expectError(error.InvalidGeneration,imported.batch(.{10} ** 16,&.{.{ .mode=.create,.write=write(5,"c",delta,null) }},.{ .receipt_epoch=epoch,.index_generation=0 }));
 var attempts:usize=0;try std.testing.checkAllAllocationFailures(a,allocationLower,.{&current,&attempts});try std.testing.expect(attempts<=32);
 try std.testing.expectEqual(@as(u64,5),try imported.head(1));
 for(6..11) |id| try std.testing.expect((try imported.engine.receipt(epoch,.{@as(u8,@intCast(id))} ** 16))==null);
 var after=try imported.exportImage(a);defer after.deinit();
 try std.testing.expectEqual(@as(u64,6),after.image.sequence);try std.testing.expectEqual(@as(usize,6),after.image.receipts.len);
 var conserved=try imported.snapshot(1);defer conserved.deinit();try std.testing.expectEqual(current.count(),conserved.count());
 try queryLiteral(&conserved,"gamma",null);try queryLiteral(&conserved,"beta","b");
 var iterator=current.data.iterator();defer iterator.deinit();while(iterator.next()) |entry| try std.testing.expectEqualSlices(u8,entry.value,conserved.get(entry.key).?);
 imported.close();try queryLiteral(&old,"alpha","a");try queryLiteral(&patched,"gamma","a");try queryLiteral(&current,"beta","b");
}

fn residualLiteral(root:*const rural.state_engine.Snapshot,minimum:i64,expected:bool) !void {
 var verified=try proof(root);defer verified.deinit();
 const plan:rural.query_plan.Plan=.{ .branch_id=1,.collection="blocks",.predicates=&.{
 .{ .compare=.{ .field="slug",.operator=.eq,.value=.{ .string="beta" } } },
 .{ .compare=.{ .field="score",.operator=.gte,.value=.{ .integer=minimum } } },
 },.limit=8 };
 var scan=try rural.query_execute.run(a,root,plan,options.query_limits);defer rural.query_execute.deinitResults(a,&scan);
 var limits=options.query_limits;limits.qualified_generation=&verified;
 var rows=try rural.query_execute.run(a,root,plan,limits);defer rural.query_execute.deinitResults(a,&rows);
 const count:usize=if(expected) 1 else 0;try std.testing.expectEqual(count,scan.items.len);try std.testing.expectEqual(count,rows.items.len);
 if(expected) {try std.testing.expectEqualStrings("b",scan.items[0].id);try std.testing.expectEqualStrings("b",rows.items[0].id);}
}
