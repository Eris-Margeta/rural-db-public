const std=@import("std");
const c=@import("rural").hnsw_counted_codec;
const v=@import("rural").vector_search;
const header:c.Header=.{.binding=.{.store_id=.{1} ** 16,.incarnation=.{2} ** 16,.root_digest=.{3} ** 32,.branch_id=1,.snapshot=10,.policy_epoch=7,.space=1,.generation=1,.dimension=2,.metric=.squared_l2},.filter_digest=.{4} ** 32,.seed=1,.node_count=1,.entry=0,.max_level=0};
const a:c.Node=.{.id="a",.revision=1,.level=0,.degrees=.{0} ** 4,.edges=.{0} ** 40};
fn seal(b:[]u8) void { std.crypto.hash.sha2.Sha256.hash(b[0..b.len-32],b[b.len-32..][0..32],.{}); }
const golden_hex="525552484330303202000000020202000101010101010101010101010101010102020202020202020202020202020202030303030303030303030303030303030303030303030303030303030303030301000000000000000a0000000000000007000000000000000100000000000000010000000000000001000000010000000000000001000000001008042000000004040404040404040404040404040404040404040404040404040404040404040000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000610000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000100010000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000001da05bdcb7d39b4c72ca711ff476f8d6a1c7a36a432096e66b60be5ec77dc8a2";
test "C08 independent literal header node and whole encoding golden" {
    var expected:[544]u8=undefined; _=try std.fmt.hexToBytes(&expected,golden_hex);
    var storage:[544]u8=undefined; const encoded=try c.encode(header,&.{a},&storage);
    try std.testing.expectEqualSlices(u8,&expected,encoded);
    const view=try c.decode(&expected); const node=try view.node(0);
    try std.testing.expectEqualStrings("a",node.id); try std.testing.expectEqual(@as(u64,1),node.revision);
    try std.testing.expectEqual(@as(u16,1),view.header.node_count);
}
test "C08 symbolic u16 boundaries and fixed degrees refuse without large body" {
    for([_]u16{255,256,4096}) |n| { var h=header;h.node_count=n;h.entry=n-1;
        const bytes=try c.encodeHeader(h);const back=try c.decodeHeader(&bytes);
        try std.testing.expectEqual(n,back.node_count);try std.testing.expectEqual(n-1,back.entry);
    }
    try std.testing.expectEqual(@as(usize,1048864),try c.encodedLen(4096));
    try std.testing.expectError(error.InvalidCount,c.encodedLen(4097));
    var h=header;h.node_count=4097;try std.testing.expectError(error.InvalidCount,c.encodeHeader(h));
    var node=a;node.degrees[0]=1;node.edges[0]=4094;
    const row=try c.encodeNode(node,4095,4096);const back=try c.decodeNode(&row,4095,4096);
    try std.testing.expectEqual(@as(u16,4094),back.edges[0]);
    node.edges[0]=4095;try std.testing.expectError(error.InvalidNode,c.encodeNode(node,4095,4096));
    node.edges[0]=4096;try std.testing.expectError(error.InvalidNode,c.encodeNode(node,4095,4096));
    node.edges[0]=1;node.edges[1]=1;node.degrees[0]=2;try std.testing.expectError(error.InvalidNode,c.encodeNode(node,0,4096));
    node=a;node.degrees[0]=17;try std.testing.expectError(error.InvalidNode,c.encodeNode(node,0,4096));
    node=a;node.level=1;node.degrees[1]=9;try std.testing.expectError(error.InvalidNode,c.encodeNode(node,0,4096));
}
test "C08 resealed malformed fields and profile cross refusal" {
    var original:[544]u8=undefined;_=try c.encode(header,&.{a},&original);
    for([_]usize{0,8,12,137,142,176}) |offset| {var b=original;b[offset]^=1;seal(&b);try std.testing.expectError(error.InvalidHeader,c.decode(&b));}
    for([_]usize{257,431,432}) |offset| {var b=original;b[offset]^=1;seal(&b);try std.testing.expectError(error.InvalidNode,c.decode(&b));}
    var b=original;b[512]^=1;try std.testing.expectError(error.InvalidEncoding,c.decode(&b));
    for(0..original.len) |len| {const result=c.decode(original[0..len]);if(result) |_| return error.ExpectedRefusal else |_| {}}
    b=original;@memcpy(b[0..8],"RURHNSW1");seal(&b);try std.testing.expectError(error.InvalidHeader,c.decode(&b));
    var old:[@import("rural").hnsw.max_encoded_bytes]u8=undefined;
    const candidate=[_]v.Candidate{.{.id="a",.revision=1,.coordinates=&.{0,0}}};var work:@import("rural").hnsw.Work=.{};
    var graph=try @import("rural").hnsw.build(std.testing.allocator,header.binding,header.binding,header.filter_digest,&candidate,1,.{},&work);defer graph.deinit();
    const oldbytes=try @import("rural").hnsw.encode(&graph,&old);try std.testing.expectError(error.InvalidEncoding,c.decode(oldbytes));
    try std.testing.expectError(error.InvalidGraph,@import("rural").hnsw.decode(std.testing.allocator,&original,header.binding,header.filter_digest,&candidate,.{},&work));
}
test "C08 tiny complete borrowed graph edges ordering levels and output bounds" {
    var first=a;first.degrees[0]=1;first.edges[0]=1;
    var second:c.Node=.{.id="b",.revision=2,.level=1,.degrees=.{1,0,0,0},.edges=.{0} ** 40};
    var h=header;h.node_count=2;h.entry=1;h.max_level=1;
    var storage:[800]u8=undefined;
    try std.testing.expectError(error.BufferTooSmall,c.encode(h,&.{first,second},storage[0..799]));
    const bytes=try c.encode(h,&.{first,second},&storage);const view=try c.decode(bytes);
    try std.testing.expectEqual(@as(u16,1),(try view.node(0)).edges[0]);try std.testing.expectEqual(@as(u16,0),(try view.node(1)).edges[0]);
    try std.testing.expectError(error.InvalidNode,view.node(2));
    second.id="a";try std.testing.expectError(error.InvalidNode,c.encode(h,&.{first,second},&storage));
    second.id="b";second.level=0;try std.testing.expectError(error.InvalidNode,c.encode(h,&.{first,second},&storage));
}
