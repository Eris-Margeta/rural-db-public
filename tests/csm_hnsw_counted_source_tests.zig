const std=@import("std");
const s=@import("rural").hnsw_counted_source;
const v=@import("rural").vector_search;
const binding:v.Binding=.{.store_id=.{1} ** 16,.incarnation=.{2} ** 16,.root_digest=.{3} ** 32,.branch_id=1,.snapshot=10,.policy_epoch=7,.space=1,.generation=1,.dimension=2,.metric=.squared_l2};
const filter=[_]u8{4} ** 32;
const candidates=[_]v.Candidate{.{.id="b",.revision=2,.coordinates=&.{1,0}},.{.id="a",.revision=1,.coordinates=&.{0,0}}};
const retained:usize=1024;
fn close(owner:*s.Snapshot) void {owner.close() catch unreachable;}
test "C08 counted source owns sorted caller bytes and exact binding" {
    var id=[_]u8{'a'};var coordinates=[_]f32{2,3};
    const cs=[_]v.Candidate{.{.id="b",.revision=2,.coordinates=&.{1,0}},.{.id=&id,.revision=7,.coordinates=&coordinates}};
    var owner=try s.create(std.testing.allocator,binding,filter,&cs,retained,.{.read_calls=4,.read_bytes=32});defer close(&owner);
    id[0]='z';coordinates[0]=99;
    var borrow=try owner.acquire();defer borrow.release() catch unreachable;var out:[2]f32=undefined;
    const record=try borrow.getInto(binding,0,&out,.{.calls=4,.bytes=32});
    try std.testing.expectEqualStrings("a",record.id);try std.testing.expectEqual(@as(u64,7),record.revision);try std.testing.expectEqualSlices(f32,&.{2,3},&out);
    const next=try borrow.getInto(binding,1,&out,.{.calls=4,.bytes=32});try std.testing.expectEqualStrings("b",next.id);
    const before=owner.calls;var wrong=binding;wrong.root_digest[0]=9;
    try std.testing.expectError(error.InvalidBinding,borrow.getInto(wrong,0,&out,.{.calls=4,.bytes=32}));
    wrong=binding;wrong.generation=2;try std.testing.expectError(error.InvalidBinding,borrow.getInto(wrong,0,&out,.{.calls=4,.bytes=32}));
    wrong=binding;wrong.dimension=3;try std.testing.expectError(error.InvalidBinding,borrow.getInto(wrong,0,&out,.{.calls=4,.bytes=32}));
    try std.testing.expectEqual(before,owner.calls);
}
test "C08 complete source quote admission exact and one byte below" {
    const quote=try s.quote(&candidates,2,retained);
    // Two coordinates2*f32 each, two IDbytes, threeu32offsets, twou64revisions.
    try std.testing.expectEqual(@as(usize,46),quote.payload);try std.testing.expectEqual(@as(usize,4),quote.sort_bytes);
    const alignment=(@alignOf(f32)-1)+(@alignOf(u8)-1)+(@alignOf(u32)-1)+(@alignOf(u64)-1)+(@alignOf(u16)-1)+(@alignOf(s.Snapshot)-1)+(@alignOf(s.Borrow)-1);
    try std.testing.expectEqual(@as(usize,1024+46+4+@sizeOf(s.Snapshot)+@sizeOf(s.Borrow)+alignment),quote.total);
    var fault=std.testing.FailingAllocator.init(std.testing.allocator,.{.fail_index=0});
    try std.testing.expectError(error.BudgetExceeded,s.create(fault.allocator(),binding,filter,&candidates,retained,.{.total_peak_limit=quote.total-1}));
    try std.testing.expectEqual(@as(usize,0),fault.allocated_bytes);
    var owner=try s.create(std.testing.allocator,binding,filter,&candidates,retained,.{.total_peak_limit=quote.total});defer close(&owner);
    try std.testing.expectEqual(quote.total,owner.admitted_peak);
    try std.testing.expectError(error.InvalidLimits,s.create(std.testing.allocator,binding,filter,&candidates,retained,.{.total_peak_limit=s.peak_max+1}));
    try std.testing.expectError(error.InvalidInput,s.quote(&candidates,2,0));
    try std.testing.expectError(error.Overflow,s.quote(&candidates,2,std.math.maxInt(usize)));
    try std.testing.expectError(error.InvalidInput,s.quote(&.{candidates[0],candidates[0]},2,retained));
    const invalid=[_]v.Candidate{.{.id="x",.revision=1,.coordinates=&.{std.math.nan(f32),0}}};
    try std.testing.expectError(error.InvalidInput,s.quote(&invalid,2,retained));
    const bad_id=[_]v.Candidate{.{.id="",.revision=1,.coordinates=&.{0,0}}};
    try std.testing.expectError(error.InvalidInput,s.quote(&bad_id,2,retained));
    try std.testing.expectError(error.InvalidInput,s.quote(&candidates,257,retained));
    try std.testing.expectError(error.InvalidBinding,s.create(std.testing.allocator,binding,.{0} ** 32,&candidates,retained,.{}));
}
test "C08 lifetime read ceilings cannot reset across borrows and Busy close preserves state" {
    var owner=try s.create(std.testing.allocator,binding,filter,&candidates,retained,.{.read_calls=2,.read_bytes=16});defer close(&owner);
    var first=try owner.acquire();defer {if(!first.released) first.release() catch unreachable;} var out=[_]f32{9,9};
    try std.testing.expectError(error.Busy,owner.acquire());
    try std.testing.expectError(error.ReadBudget,first.getInto(binding,0,&out,.{.calls=2,.bytes=7}));
    try std.testing.expectEqual(@as(u64,0),owner.calls);try std.testing.expectEqual(@as(u64,0),owner.copied_bytes);
    try std.testing.expectEqual(@as(u64,2),owner.read_ceiling.calls);try std.testing.expectEqual(@as(u64,16),owner.read_ceiling.bytes);
    try std.testing.expectEqualSlices(f32,&.{9,9},&out);
    try std.testing.expectError(error.Busy,owner.close());try std.testing.expectEqual(@as(usize,1),owner.borrows);try std.testing.expect(!owner.closed);
    _=try first.getInto(binding,0,&out,.{.calls=2,.bytes=16});try first.release();
    var second=try owner.acquire();defer second.release() catch unreachable;
    _=try second.getInto(binding,1,&out,.{.calls=2,.bytes=16});out=.{9,9};
    try std.testing.expectError(error.ReadBudget,second.getInto(binding,0,&out,.{.calls=2,.bytes=16}));
    try std.testing.expectEqual(@as(u64,2),owner.calls);try std.testing.expectEqual(@as(u64,16),owner.copied_bytes);try std.testing.expectEqualSlices(f32,&.{9,9},&out);
    try std.testing.expectError(error.InvalidBorrow,first.release());
    var lower=try s.create(std.testing.allocator,binding,filter,&candidates,retained,.{.read_calls=4,.read_bytes=32});defer close(&lower);
    var b=try lower.acquire();defer b.release() catch unreachable;
    _=try b.getInto(binding,0,&out,.{.calls=1,.bytes=8});
    try std.testing.expectError(error.InvalidLimits,b.getInto(binding,1,&out,.{.calls=2,.bytes=16}));
    try std.testing.expectEqual(@as(u64,1),lower.calls);
}
test "C08 observed source allocation prefix frees each failed and successful owner" {
    var failures:usize=0;var success=false;
    for(0..16) |offset| {
        var fault=std.testing.FailingAllocator.init(std.testing.allocator,.{.fail_index=offset});
        if(s.create(fault.allocator(),binding,filter,&candidates,retained,.{})) |value| {
            var owner=value;{defer close(&owner);try std.testing.expectEqualStrings("a",owner.ids[owner.offsets[0]..owner.offsets[1]]);}
            try std.testing.expectEqual(fault.allocated_bytes,fault.freed_bytes);success=true;break;
        } else |err| {try std.testing.expectEqual(error.OutOfMemory,err);try std.testing.expectEqual(fault.allocated_bytes,fault.freed_bytes);failures+=1;}
    }
    try std.testing.expect(failures>0);try std.testing.expect(success);
    // Tiny copied source only, no builder/4096 construction/aggregate fit/IO authority.
}
