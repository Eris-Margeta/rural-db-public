const std=@import("std");const r=@import("rural");const q=r.hnsw_counted_query;const b=r.hnsw_counted_builder;const s=r.hnsw_counted_source;const v=r.vector_search;
const binding:v.Binding=.{.store_id=.{1} ** 16,.incarnation=.{2} ** 16,.root_digest=.{3} ** 32,.branch_id=1,.snapshot=10,.policy_epoch=7,.space=1,.generation=1,.dimension=2,.metric=.squared_l2};
const filter=[_]u8{4} ** 32;
const cs=[_]v.Candidate{.{.id="a",.revision=1,.coordinates=&.{0,0}},.{.id="b",.revision=2,.coordinates=&.{1,0}},.{.id="c",.revision=3,.coordinates=&.{2,0}}};
const all=[_]q.Allowed{.{.id="c",.revision=3},.{.id="a",.revision=1},.{.id="b",.revision=2}};
fn create(candidates:[]const v.Candidate,value:v.Binding) !s.Snapshot {return s.create(std.testing.allocator,value,filter,candidates,4096,.{});}
fn close(source:*s.Snapshot) void {source.close() catch unreachable;}
fn search(graph:*b.Graph,allowed:[]const q.Allowed,limits:q.Limits,extra:usize,work:*q.Work) !v.Result {return q.search(graph,graph.header.binding,graph.header.binding,filter,&.{0,0},allowed,3,limits,extra,work);}
fn hits(result:v.Result,ids:[]const []const u8,scores:[]const f64) !void {try std.testing.expectEqual(ids.len,result.count);for(ids,scores,0..) |id,score,i| {try std.testing.expectEqualStrings(id,result.hits[i].id);try std.testing.expectEqual(score,result.hits[i].score);}}
test "C08 counted exact old new ranks revisions and immutable graph lifetime" {
 var old_source=try create(&cs,binding);defer close(&old_source);var bw:b.Work=.{};var old=try b.build(std.testing.allocator,&old_source,1,.{},0,&bw);defer old.deinit();
 var saved:[1056]u8=undefined;_=try old.encode(&saved);
 const next=[_]v.Candidate{.{.id="a",.revision=4,.coordinates=&.{3,0}},.{.id="c",.revision=3,.coordinates=&.{2,0}},.{.id="d",.revision=1,.coordinates=&.{0,0}}};
 var nb=binding;nb.root_digest=.{5} ** 32;nb.snapshot+=1;nb.generation+=1;
 var new_source=try create(&next,nb);defer close(&new_source);var newer=try b.build(std.testing.allocator,&new_source,1,.{},old.admitted_peak+1056,&bw);defer newer.deinit();var work:q.Work=.{};
 const before=old_source.calls;const bytes=old_source.copied_bytes;const prior=try search(&old,&all,.{},newer.admitted_peak+4096,&work);
 try hits(prior,&.{"a","b","c"},&.{0,1,4});try std.testing.expectEqual(@as(u64,3),work.score_calls);try std.testing.expectEqual(before+3,old_source.calls);try std.testing.expectEqual(bytes+24,old_source.copied_bytes);
 const current=try search(&newer,&.{.{.id="a",.revision=4},.{.id="c",.revision=3},.{.id="d",.revision=1}},.{},old.admitted_peak+4096,&work);
 try hits(current,&.{"d","c","a"},&.{0,4,9});try std.testing.expectEqual(@as(u64,4),current.hits[2].revision);
 const reference=try v.search(nb,nb,&.{0,0},&next,3);for(reference.hits[0..reference.count],current.hits[0..current.count]) |x,y| {try std.testing.expectEqualStrings(x.id,y.id);try std.testing.expectEqual(x.score,y.score);}
 try std.testing.expectError(error.Busy,old_source.close());try std.testing.expectError(error.Busy,new_source.close());var encoded:[1056]u8=undefined;try std.testing.expectEqualSlices(u8,&saved,try old.encode(&encoded));
}
test "C08 exact allowed-only scan ignores denied nearest and bridge coordinates" {
 var source=try create(&cs,binding);defer close(&source);var bw:b.Work=.{};var graph=try b.build(std.testing.allocator,&source,1,.{},0,&bw);defer graph.deinit();var work:q.Work=.{};
 const calls=source.calls;const bytes=source.copied_bytes;
 const single=try search(&graph,&.{.{.id="c",.revision=3}},.{},4096,&work);try hits(single,&.{"c"},&.{4});try std.testing.expectEqual(calls+1,source.calls);try std.testing.expectEqual(bytes+8,source.copied_bytes);
 const empty=try search(&graph,&.{},.{},4096,&work);try std.testing.expectEqual(@as(usize,0),empty.count);try std.testing.expectEqual(@as(u64,0),work.score_calls);try std.testing.expectEqual(calls+1,source.calls);
 // Equal-score candidates retain lexical ordering regardless of input order.
 const ties=[_]v.Candidate{.{.id="a",.revision=1,.coordinates=&.{1,0}},.{.id="b",.revision=1,.coordinates=&.{-1,0}}};
 var ts=try create(&ties,binding);defer close(&ts);var tg=try b.build(std.testing.allocator,&ts,1,.{},graph.admitted_peak,&bw);defer tg.deinit();
 const tied=try search(&tg,&.{.{.id="b",.revision=1},.{.id="a",.revision=1}},.{},graph.admitted_peak+4096,&work);try hits(tied,&.{"a","b"},&.{1,1});
}
test "C08 query stale and one-byte admission refusals precede candidate reads" {
 var source=try create(&cs,binding);defer close(&source);var bw:b.Work=.{};var graph=try b.build(std.testing.allocator,&source,1,.{},0,&bw);defer graph.deinit();var work:q.Work=.{};
 const calls=source.calls;const bytes=source.copied_bytes;var stale=binding;stale.root_digest=.{7} ** 32;
 try std.testing.expectError(error.RootMismatch,q.search(&graph,binding,stale,filter,&.{0,0},&all,3,.{},4096,&work));
 var other_filter=filter;other_filter[0]=0;try std.testing.expectError(error.InvalidBinding,q.search(&graph,binding,binding,other_filter,&.{0,0},&all,3,.{},4096,&work));
 try std.testing.expectError(error.InvalidCandidate,search(&graph,&.{.{.id="a",.revision=2}},.{},4096,&work));
 try std.testing.expectError(error.InvalidCandidate,search(&graph,&.{.{.id="a",.revision=1},.{.id="a",.revision=1}},.{},4096,&work));
 try std.testing.expectError(error.DimensionMismatch,q.search(&graph,binding,binding,filter,&.{0},&all,3,.{},4096,&work));
 try std.testing.expectError(error.NonFinite,q.search(&graph,binding,binding,filter,&.{std.math.nan(f32),0},&all,3,.{},4096,&work));
 try std.testing.expectError(error.BudgetExceeded,search(&graph,&all,.{.score_calls=2},4096,&work));
 const quote=try q.quoteQuery(&graph,&all,&.{0,0},4096,.{});
 const ControlShape=struct {graph:*b.Graph,work:*q.Work,limit:usize,limits:q.Limits};
 const alignment=2*(@alignOf(u16)-1)+(@alignOf(f32)-1)+(@alignOf(v.Result)-1)+(@alignOf(q.Work)-1)+(@alignOf(ControlShape)-1)+(@alignOf(q.Quote)-1);
 try std.testing.expectEqual(graph.admitted_peak+4096+12+8+@sizeOf(v.Result)+@sizeOf(q.Work)+@sizeOf(ControlShape)+@sizeOf(q.Quote)+alignment,quote.total);
 try std.testing.expectError(error.BudgetExceeded,search(&graph,&all,.{.total_peak_limit=quote.total-1},4096,&work));
 try std.testing.expectError(error.InvalidInput,search(&graph,&all,.{},0,&work));
 const ceiling=source.read_ceiling;source.read_ceiling=.{.calls=calls+2,.bytes=ceiling.bytes};try std.testing.expectError(error.ReadBudget,search(&graph,&all,.{},4096,&work));source.read_ceiling=.{.calls=ceiling.calls,.bytes=bytes+23};try std.testing.expectError(error.ReadBudget,search(&graph,&all,.{},4096,&work));source.read_ceiling=ceiling;
 try std.testing.expectEqual(calls,source.calls);try std.testing.expectEqual(bytes,source.copied_bytes);try std.testing.expectEqual(@as(u64,0),work.score_calls);
 const result=try search(&graph,&all,.{.total_peak_limit=quote.total},4096,&work);try hits(result,&.{"a","b","c"},&.{0,1,4});
 var cb=binding;cb.metric=.cosine;const nonzero=[_]v.Candidate{.{.id="x",.revision=1,.coordinates=&.{1,0}}};var cosine=try create(&nonzero,cb);defer close(&cosine);var cg=try b.build(std.testing.allocator,&cosine,1,.{},graph.admitted_peak,&bw);defer cg.deinit();const cc=cosine.calls;try std.testing.expectError(error.ZeroNorm,search(&cg,&.{.{.id="x",.revision=1}},.{},graph.admitted_peak+4096,&work));try std.testing.expectEqual(cc,cosine.calls);
}
test "C08 query allocation prefix preserves graph borrow bytes and drains" {
 var source=try create(&cs,binding);defer close(&source);var bw:b.Work=.{};var graph=try b.build(std.testing.allocator,&source,1,.{},1056,&bw);defer graph.deinit();var saved:[1056]u8=undefined;_=try graph.encode(&saved);var work:q.Work=.{};var failures:usize=0;var success=false;
 for(0..16) |offset| {
  var fault=std.testing.FailingAllocator.init(std.testing.allocator,.{.fail_index=offset});const prior=graph.allocator;graph.allocator=fault.allocator();defer graph.allocator=prior;const calls=source.calls;const bytes=source.copied_bytes;
  if(search(&graph,&all,.{},4096+1056,&work)) |result| {try hits(result,&.{"a","b","c"},&.{0,1,4});try std.testing.expectEqual(calls+3,source.calls);success=true;} else |err| {try std.testing.expectEqual(error.OutOfMemory,err);try std.testing.expectEqual(calls,source.calls);try std.testing.expectEqual(bytes,source.copied_bytes);failures+=1;}
  try std.testing.expectEqual(fault.allocated_bytes,fault.freed_bytes);try std.testing.expectEqual(@as(usize,1),source.borrows);try std.testing.expectError(error.Busy,source.close());var now:[1056]u8=undefined;try std.testing.expectEqualSlices(u8,&saved,try graph.encode(&now));if(success)break;
 }
 try std.testing.expect(failures>0);try std.testing.expect(success);
}
