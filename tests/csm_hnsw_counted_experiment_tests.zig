const std=@import("std");const r=@import("rural");const e=r.hnsw_counted_experiment;const b=r.hnsw_counted_builder;const s=r.hnsw_counted_source;const q=r.hnsw_counted_query;const v=r.vector_search;const h=r.hnsw;
const binding:v.Binding=.{.store_id=.{1} ** 16,.incarnation=.{2} ** 16,.root_digest=.{3} ** 32,.branch_id=1,.snapshot=10,.policy_epoch=7,.space=1,.generation=1,.dimension=2,.metric=.squared_l2};const filter=[_]u8{4} ** 32;
const cs=[_]v.Candidate{.{.id="a",.revision=1,.coordinates=&.{0,0}},.{.id="b",.revision=1,.coordinates=&.{1,0}},.{.id="c",.revision=1,.coordinates=&.{2,0}}};const all=[_]q.Allowed{.{.id="c",.revision=1},.{.id="a",.revision=1},.{.id="b",.revision=1}};
fn close(source:*s.Snapshot) void {source.close() catch unreachable;}
fn create(candidates:[]const v.Candidate,value:v.Binding) !s.Snapshot {return s.create(std.testing.allocator,value,filter,candidates,4096,.{});}
fn graph(source:*s.Snapshot,other:usize) !b.Graph {
 // Qualified encoder validates these manually constructed graph INPUTS; expected scores/visits below are literal.
 var seed:u64=1;while(seed<=256) : (seed+=1){var zero=true;for([_] []const u8{"a","b","c"}) |id| {if(h.levelFor(seed,id)!=0)zero=false;}if(zero)break;}try std.testing.expect(seed<=256);
 var work:b.Work=.{};var g=try b.build(std.testing.allocator,source,seed,.{},other+1056,&work);errdefer g.deinit();
 for(g.nodes) |*node| {node.degrees=.{0} ** 4;node.edges=.{0} ** 40;}g.header.entry=0;g.header.max_level=0;
 g.nodes[0].degrees[0]=1;g.nodes[0].edges[0]=1;g.nodes[1].degrees[0]=1;g.nodes[1].edges[0]=0;
 var bytes:[1056]u8=undefined;_=try g.encode(&bytes);return g;
}
fn run(g:*b.Graph,allowed:[]const q.Allowed,width:usize,limits:e.Limits,extra:usize,work:*e.Work) !e.Outcome {return e.search(g,g.header.binding,g.header.binding,filter,&.{0,0},allowed,1,.partition_base_beam,width,limits,extra,work);}
test "R06 explicit disconnected incomplete beam and denied-mask exact fallback" {
 var source=try create(&cs,binding);defer close(&source);var g=try graph(&source,0);defer g.deinit();var work:e.Work=.{};const limits=try e.defaultLimits(3);const calls=source.calls;
 const one=try run(&g,&all,1,limits,4096,&work);try std.testing.expectEqual(e.Route.partition_base_beam,one.route);try std.testing.expect(!one.complete);try std.testing.expectEqual(@as(usize,1),one.scored_nodes);try std.testing.expectEqual(@as(u64,0),one.inspected_edges);try std.testing.expectEqualStrings("a",one.result.hits[0].id);
 // Width1 deliberately stops at entry because best frontier equals worst full beam.
 const disconnected=try run(&g,&all,2,limits,4096,&work);try std.testing.expect(!disconnected.complete);try std.testing.expectEqual(@as(usize,2),disconnected.scored_nodes);try std.testing.expectEqual(@as(u64,1),work.edge_inspections);try std.testing.expectEqual(calls+3,source.calls);
 const prior=source.calls;const bytes=source.copied_bytes;const masked=try run(&g,&.{.{.id="c",.revision=1}},2,limits,4096,&work);
 try std.testing.expectEqual(e.Route.exact_fallback,masked.route);try std.testing.expect(masked.complete);try std.testing.expectEqual(@as(usize,1),masked.scored_nodes);try std.testing.expectEqual(@as(u64,0),work.edge_inspections);try std.testing.expectEqual(prior+1,source.calls);try std.testing.expectEqual(bytes+8,source.copied_bytes);try std.testing.expectEqualStrings("c",masked.result.hits[0].id);try std.testing.expectEqual(@as(f64,4),masked.result.hits[0].score);
 const exact=try v.search(binding,binding,&.{0,0},&cs,3);try std.testing.expectEqual(@as(usize,3),exact.evaluated);try std.testing.expectEqual(@as(f64,4),exact.hits[2].score);
}
test "R06 metric lexical beam cycles and complete scored namespace" {
 var source=try create(&cs,binding);defer close(&source);var g=try graph(&source,0);defer g.deinit();var work:e.Work=.{};const limits=try e.defaultLimits(3);const calls=source.calls;
 const cyclic=try run(&g,&all,3,limits,4096,&work);try std.testing.expect(!cyclic.complete);try std.testing.expectEqual(@as(usize,2),cyclic.scored_nodes);try std.testing.expectEqual(@as(u64,2),work.expansions);try std.testing.expectEqual(@as(u64,2),work.edge_inspections);try std.testing.expectEqual(calls+2,source.calls);
 g.nodes[1].degrees[0]=2;g.nodes[1].edges[1]=2;var encoded:[1056]u8=undefined;_=try g.encode(&encoded);
 const complete=try run(&g,&all,3,limits,4096+1056,&work);try std.testing.expect(complete.complete);try std.testing.expectEqual(@as(usize,3),complete.scored_nodes);try std.testing.expectEqual(@as(u64,3),work.edge_inspections);try std.testing.expectEqualStrings("a",complete.result.hits[0].id);try std.testing.expectEqual(@as(f64,0),complete.result.hits[0].score);
 const tied=[_]v.Candidate{.{.id="a",.revision=1,.coordinates=&.{1,0}},.{.id="b",.revision=1,.coordinates=&.{1,0}},.{.id="c",.revision=1,.coordinates=&.{1,0}}};var tb=binding;tb.metric=.dot;var ts=try create(&tied,tb);defer close(&ts);var tg=try graph(&ts,g.admitted_peak);defer tg.deinit();
 const tie=try e.search(&tg,tb,tb,filter,&.{1,0},&all,2,.partition_base_beam,2,limits,g.admitted_peak+4096,&work);try std.testing.expectEqualStrings("a",tie.result.hits[0].id);try std.testing.expectEqualStrings("b",tie.result.hits[1].id);try std.testing.expectEqual(@as(f64,1),tie.result.hits[0].score);try std.testing.expect(!tie.complete);
 const positive=[_]v.Candidate{.{.id="a",.revision=1,.coordinates=&.{1,0}},.{.id="b",.revision=1,.coordinates=&.{2,0}},.{.id="c",.revision=1,.coordinates=&.{3,0}}};var ds=try create(&positive,tb);defer close(&ds);var dg=try graph(&ds,g.admitted_peak+tg.admitted_peak);defer dg.deinit();const dot=try e.search(&dg,tb,tb,filter,&.{1,0},&all,2,.partition_base_beam,2,limits,g.admitted_peak+tg.admitted_peak+4096,&work);try std.testing.expectEqualStrings("b",dot.result.hits[0].id);try std.testing.expectEqual(@as(f64,2),dot.result.hits[0].score);try std.testing.expectEqualStrings("a",dot.result.hits[1].id);
 const angular=[_]v.Candidate{.{.id="a",.revision=1,.coordinates=&.{1,0}},.{.id="b",.revision=1,.coordinates=&.{1,1}},.{.id="c",.revision=1,.coordinates=&.{0,1}}};var cb=binding;cb.metric=.cosine;var cos=try create(&angular,cb);defer close(&cos);var cg=try graph(&cos,g.admitted_peak+tg.admitted_peak+dg.admitted_peak);defer cg.deinit();const cosine=try e.search(&cg,cb,cb,filter,&.{0,1},&all,2,.partition_base_beam,2,limits,g.admitted_peak+tg.admitted_peak+dg.admitted_peak+4096,&work);try std.testing.expectEqualStrings("b",cosine.result.hits[0].id);try std.testing.expectApproxEqAbs(@as(f64,1)/@sqrt(@as(f64,2)),cosine.result.hits[0].score,1e-12);try std.testing.expect(!cosine.complete);
}
test "R06 lower-only quotas source preadmission and exact peak boundary" {
 var source=try create(&cs,binding);defer close(&source);var g=try graph(&source,0);defer g.deinit();var work:e.Work=.{};const normal=try e.defaultLimits(3);const calls=source.calls;const bytes=source.copied_bytes;
 const quote=try e.quote(&g,&.{0,0},&all,3,1,normal,4096);
 const EntryShape=struct {index:u16,score:f64};const ControlShape=struct {graph:*b.Graph,work:*e.Work,limits:e.Limits,heap:[]EntryShape,beam:[]EntryShape,visited:[]bool,coordinates:[]f32,heap_len:usize,beam_len:usize};
 const base=try q.quoteQuery(&g,&all,&.{0,0},4096,.{});const controls=@sizeOf(ControlShape)+@sizeOf(e.Work)+@sizeOf(e.Outcome)+@sizeOf(e.Quote)+@sizeOf(EntryShape)+(@alignOf(ControlShape)-1)+(@alignOf(e.Work)-1)+(@alignOf(e.Outcome)-1)+(@alignOf(e.Quote)-1)+2*(@alignOf(EntryShape)-1);
 try std.testing.expectEqual(base.total+6*@sizeOf(EntryShape)+3*@sizeOf(bool)+controls,quote.total);try std.testing.expectEqual(@as(usize,3)*@sizeOf(EntryShape),quote.frontier_bytes);
 var short=normal;short.total_peak_limit=quote.total-1;try std.testing.expectError(error.BudgetExceeded,run(&g,&all,3,short,4096,&work));try std.testing.expectEqual(calls,source.calls);
 const ceiling=source.read_ceiling;source.read_ceiling=.{.calls=calls+2,.bytes=ceiling.bytes};try std.testing.expectError(error.ReadBudget,run(&g,&all,3,normal,4096,&work));source.read_ceiling=.{.calls=ceiling.calls,.bytes=bytes+23};try std.testing.expectError(error.ReadBudget,run(&g,&all,3,normal,4096,&work));source.read_ceiling=ceiling;try std.testing.expectEqual(calls,source.calls);try std.testing.expectEqual(bytes,source.copied_bytes);
 var stale=binding;stale.generation+=1;try std.testing.expectError(error.GenerationMismatch,e.search(&g,binding,stale,filter,&.{0,0},&all,1,.partition_base_beam,3,normal,4096,&work));try std.testing.expectEqual(calls,source.calls);
 var quota=normal;quota.score_calls=1;try std.testing.expectError(error.BudgetExceeded,run(&g,&all,3,quota,4096,&work));try std.testing.expectEqual(@as(u64,1),work.score_calls);
 quota=normal;quota.edge_inspections=0;try std.testing.expectError(error.BudgetExceeded,run(&g,&all,3,quota,4096,&work));try std.testing.expectEqual(@as(u64,0),work.edge_inspections);
 quota=normal;quota.visited=1;try std.testing.expectError(error.BudgetExceeded,run(&g,&all,3,quota,4096,&work));try std.testing.expectEqual(@as(u64,1),work.visited);
 quota=normal;quota.queue=1;try std.testing.expectError(error.BudgetExceeded,run(&g,&all,3,quota,4096,&work));try std.testing.expectEqual(@as(u64,1),work.queue_insertions);
 quota=normal;quota.expansions=0;try std.testing.expectError(error.BudgetExceeded,run(&g,&all,3,quota,4096,&work));try std.testing.expectEqual(@as(u64,0),work.expansions);
 quota=normal;quota.total_peak_limit=quote.total;const exact=try run(&g,&all,3,quota,4096,&work);try std.testing.expect(!exact.complete);
 try std.testing.expectEqual(@as(usize,1),source.borrows);
}
test "R06 allocation-prefix rollback keeps graph source custody unchanged" {
 var source=try create(&cs,binding);defer close(&source);var g=try graph(&source,0);defer g.deinit();var saved:[1056]u8=undefined;_=try g.encode(&saved);var work:e.Work=.{};const limits=try e.defaultLimits(3);var failures:usize=0;var success=false;
 for(0..16) |offset| {var fault=std.testing.FailingAllocator.init(std.testing.allocator,.{.fail_index=offset});const prior=g.allocator;g.allocator=fault.allocator();defer {g.allocator=prior;}const calls=source.calls;const bytes=source.copied_bytes;
  if(run(&g,&all,3,limits,4096+1056,&work)) |outcome| {try std.testing.expect(!outcome.complete);try std.testing.expectEqual(@as(usize,2),outcome.scored_nodes);success=true;} else |err| {try std.testing.expectEqual(error.OutOfMemory,err);try std.testing.expectEqual(calls,source.calls);try std.testing.expectEqual(bytes,source.copied_bytes);failures+=1;}
  try std.testing.expectEqual(fault.allocated_bytes,fault.freed_bytes);try std.testing.expectEqual(@as(usize,1),source.borrows);try std.testing.expectError(error.Busy,source.close());var current:[1056]u8=undefined;try std.testing.expectEqualSlices(u8,&saved,try g.encode(&current));if(success)break;
 }
 try std.testing.expect(failures>0);try std.testing.expect(success);
}
