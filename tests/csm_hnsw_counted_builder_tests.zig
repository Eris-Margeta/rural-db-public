const std=@import("std");
const r=@import("rural");const b=r.hnsw_counted_builder;const s=r.hnsw_counted_source;const c=r.hnsw_counted_codec;const v=r.vector_search;
const binding:v.Binding=.{.store_id=.{1} ** 16,.incarnation=.{2} ** 16,.root_digest=.{3} ** 32,.branch_id=1,.snapshot=10,.policy_epoch=7,.space=1,.generation=1,.dimension=2,.metric=.squared_l2};
const filter=[_]u8{4} ** 32;
const cs=[_]v.Candidate{.{.id="a",.revision=1,.coordinates=&.{0,0}},.{.id="b",.revision=2,.coordinates=&.{1,0}},.{.id="c",.revision=3,.coordinates=&.{2,0}}};
fn close(source:*s.Snapshot) void {source.close() catch unreachable;}
fn sourceCreate(metric:v.Metric,candidates:[]const v.Candidate,limits:s.Limits) !s.Snapshot {var value=binding;value.metric=metric;return s.create(std.testing.allocator,value,filter,candidates,4096,limits);}
fn literal(graph:*const b.Graph,expected:[3][2]u16) !void {
    for(0..3) |i| {try std.testing.expectEqual(@as(u8,2),graph.nodes[i].degrees[0]);try std.testing.expectEqualSlices(u16,&expected[i],graph.nodes[i].edges[0..2]);}
}
test "C08 counted builder literal topology metric order and R05 scores" {
    var source=try sourceCreate(.squared_l2,&cs,.{});defer close(&source);var work:b.Work=.{};
    var graph=try b.build(std.testing.allocator,&source,1,.{},0,&work);defer graph.deinit();
    try literal(&graph,.{.{1,2},.{0,2},.{1,0}});
    try std.testing.expectEqual(@as(u64,8),work.distance_calls);try std.testing.expectEqual(@as(u64,9),work.edge_inspections);
    try std.testing.expectEqual(@as(u64,16),source.calls);try std.testing.expectEqual(@as(u64,128),source.copied_bytes);
    const exact=try v.search(binding,binding,&.{0,0},&cs,3);
    for([_]f64{0,1,4},0..) |score,i| {try std.testing.expectEqual(score,exact.hits[i].score);try std.testing.expectEqualStrings(cs[i].id,exact.hits[i].id);}
    const positive=[_]v.Candidate{.{.id="a",.revision=1,.coordinates=&.{1,0}},.{.id="b",.revision=2,.coordinates=&.{2,0}},.{.id="c",.revision=3,.coordinates=&.{3,0}}};
    var dot=try sourceCreate(.dot,&positive,.{});defer close(&dot);var dg=try b.build(std.testing.allocator,&dot,1,.{},graph.admitted_peak,&work);defer dg.deinit();
    try literal(&dg,.{.{2,1},.{2,0},.{1,0}});
    const result=try v.search(dot.binding,dot.binding,&.{1,0},&positive,3);
    try std.testing.expectEqualStrings("c",result.hits[0].id);try std.testing.expectEqual(@as(f64,3),result.hits[0].score);
    const angular=[_]v.Candidate{.{.id="a",.revision=1,.coordinates=&.{1,0}},.{.id="b",.revision=2,.coordinates=&.{1,1}},.{.id="c",.revision=3,.coordinates=&.{0,1}}};
    var cosine=try sourceCreate(.cosine,&angular,.{});defer close(&cosine);var cg=try b.build(std.testing.allocator,&cosine,1,.{},graph.admitted_peak+dg.admitted_peak,&work);defer cg.deinit();
    try literal(&cg,.{.{1,2},.{0,2},.{1,0}});
}
test "C08 bounded nearest pruning lexical ties and borrowed codec capacity" {
    var ids:[18][3]u8=undefined;var candidates:[18]v.Candidate=undefined;
    for(0..18) |i| {ids[i]=.{'d',@as(u8,'0')+@as(u8,@intCast(i/10)),@as(u8,'0')+@as(u8,@intCast(i%10))};candidates[i]=.{.id=&ids[i],.revision=i+1,.coordinates=&.{1,0}};}
    var source=try sourceCreate(.dot,&candidates,.{});defer close(&source);var work:b.Work=.{};var graph=try b.build(std.testing.allocator,&source,1,.{},(try c.encodedLen(18))+1,&work);defer graph.deinit();
    try std.testing.expectEqual(@as(u8,16),graph.nodes[17].degrees[0]);for(0..16) |i| try std.testing.expectEqual(@as(u16,@intCast(i)),graph.nodes[17].edges[i]);
    // Upper-layer bound only here; no literal upper8 pruning topology claim.
    for(graph.nodes) |node| {try std.testing.expect(node.degrees[0]<=16);for(node.degrees[1..]) |degree| try std.testing.expect(degree<=8);}
    const bytes=try std.testing.allocator.alloc(u8,graph.encoder_capacity);defer std.testing.allocator.free(bytes);
    const view=try c.decode(try graph.encode(bytes));try std.testing.expectEqual(@as(u16,18),view.header.node_count);
    try std.testing.expectError(error.Busy,source.close());
    // Reuse an already accounted caller backing buffer with an oversized slice guard.
    const oversized=try std.testing.allocator.alloc(u8,graph.encoder_capacity+1);defer std.testing.allocator.free(oversized);
    @memset(oversized,0xaa);try std.testing.expectError(error.InvalidLimits,graph.encode(oversized));try std.testing.expectEqual(@as(u8,0xaa),oversized[0]);
}
test "C08 aggregate peak source admission and runtime work refusal drain" {
    var source=try sourceCreate(.squared_l2,&cs,.{});defer close(&source);const quote=try b.quoteBuild(&source,.{},0);var work:b.Work=.{};
    var fault=std.testing.FailingAllocator.init(std.testing.allocator,.{.fail_index=0});
    try std.testing.expectError(error.BudgetExceeded,b.build(fault.allocator(),&source,1,.{.total_peak_limit=quote.total-1},0,&work));try std.testing.expectEqual(@as(usize,0),fault.allocated_bytes);try std.testing.expectEqual(@as(usize,0),source.borrows);
    // Independent actual-type component census: no old stack allowance grants controls.
    const ScratchShape=struct {left:[256]f32,right:[256]f32,indices:[17]u16,scores:[17]f64};
    const ConstructionShape=struct {graph:*b.Graph,scratch:*ScratchShape,limits:b.Limits,work:*b.Work};
    const alignment=(@alignOf(c.Node)-1)+(@alignOf(ScratchShape)-1)+(@alignOf(b.Graph)-1)+(@alignOf(b.Work)-1)+(@alignOf(ConstructionShape)-1)+(@alignOf([17]u16)-1);
    const expected=source.admitted_peak+3*@sizeOf(c.Node)+(try c.encodedLen(3))+@sizeOf(ScratchShape)+@sizeOf(b.Graph)+@sizeOf(s.Borrow)+@sizeOf(b.Work)+@sizeOf(ConstructionShape)+@sizeOf([17]u16)+alignment;
    try std.testing.expectEqual(expected,quote.total);
    {var exact=try b.build(std.testing.allocator,&source,1,.{.total_peak_limit=quote.total},0,&work);defer exact.deinit();try std.testing.expectEqual(quote.total,exact.admitted_peak);}
    var short=try sourceCreate(.squared_l2,&cs,.{.read_calls=quote.source_calls-1});defer close(&short);
    try std.testing.expectError(error.ReadBudget,b.build(fault.allocator(),&short,1,.{},source.admitted_peak,&work));try std.testing.expectEqual(@as(u64,0),short.calls);try std.testing.expectEqual(@as(usize,0),short.borrows);
    var byte_short=try sourceCreate(.squared_l2,&cs,.{.read_bytes=quote.source_bytes-1});defer close(&byte_short);
    try std.testing.expectError(error.ReadBudget,b.build(fault.allocator(),&byte_short,1,.{},source.admitted_peak+short.admitted_peak,&work));try std.testing.expectEqual(@as(u64,0),byte_short.copied_bytes);
    var failed=try sourceCreate(.squared_l2,&cs,.{});defer close(&failed);
    try std.testing.expectError(error.BudgetExceeded,b.build(std.testing.allocator,&failed,1,.{.distance_calls=7},source.admitted_peak+short.admitted_peak+byte_short.admitted_peak,&work));
    try std.testing.expectEqual(@as(u64,7),work.distance_calls);try std.testing.expectEqual(@as(u64,14),failed.calls);try std.testing.expectEqual(@as(usize,0),failed.borrows);
}
test "C08 observed builder allocation prefix drains while old graph stays usable" {
    var source=try sourceCreate(.squared_l2,&cs,.{});defer close(&source);var old_source=try sourceCreate(.squared_l2,&cs,.{});defer close(&old_source);
    var work:b.Work=.{};var old=try b.build(std.testing.allocator,&old_source,1,.{},0,&work);defer old.deinit();
    var saved:[1056]u8=undefined;_=try old.encode(&saved);var failures:usize=0;var success=false;
    for(0..16) |offset| {
        var fault=std.testing.FailingAllocator.init(std.testing.allocator,.{.fail_index=offset});
        if(b.build(fault.allocator(),&source,1,.{},old.admitted_peak+1056,&work)) |value| {
            var graph=value;{defer graph.deinit();try literal(&graph,.{.{1,2},.{0,2},.{1,0}});}try std.testing.expectEqual(fault.allocated_bytes,fault.freed_bytes);success=true;
        } else |err| {try std.testing.expectEqual(error.OutOfMemory,err);try std.testing.expectEqual(fault.allocated_bytes,fault.freed_bytes);failures+=1;}
        try std.testing.expectEqual(@as(usize,0),source.borrows);var current:[1056]u8=undefined;try std.testing.expectEqualSlices(u8,&saved,try old.encode(&current));
        if(success)break;
    }
    try std.testing.expect(failures>0);try std.testing.expect(success);
    // Source counters stay consumed across attempts; no reset or 4096 construction.
}
