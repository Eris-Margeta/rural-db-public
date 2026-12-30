//! Finite current-format image characterization; no streaming qualification.
const std = @import("std");
const rural = @import("rural");
const a = std.testing.allocator;
const io = std.testing.io;
const expected_length: usize = 9066; // 140 header +161 context/epochs/anchor +45 branch +8*(8+1+1024) +4*114 receipts.
const keys = [_][]const u8{"a","b","c","d","e","f","g","h"};
const values = [8][1024]u8{ [_]u8{'a'} ** 1024, [_]u8{'b'} ** 1024, [_]u8{'c'} ** 1024, [_]u8{'d'} ** 1024, [_]u8{'e'} ** 1024, [_]u8{'f'} ** 1024, [_]u8{'g'} ** 1024, [_]u8{'h'} ** 1024 };
const options: rural.database.Options = .{ .journal=.{ .max_payload=4096,.max_log_bytes=65536 },
    .state=.{ .max_receipts=1024,.max_records_per_branch=8,.max_branches=2,.max_mutations=2,
        .max_key_bytes=128,.max_value_bytes=2048,.max_request_bytes=4096 } };
const limits: rural.checkpoint.Limits = .{ .max_image_bytes=16384,.max_owned_bytes=65536,
    .max_branches=2,.max_receipts=1024,.max_records_per_branch=8,.max_total_records=8,
    .max_key_bytes=128,.max_value_bytes=2048,.max_suffix_bytes=65536,.max_frame_payload=4096 };
const Trace = struct {
    requests: [32]usize = undefined,
    count: usize = 0,
    overflow: bool = false,
    reject_image: bool = false,
    rejected: bool = false,
    fn refuse(self:*Trace,n:usize) bool { if(self.reject_image and n==expected_length and !self.rejected) { self.rejected=true; return true; } return false; }
    fn allocator(self: *Trace) std.mem.Allocator { return .{ .ptr=self,.vtable=&.{ .alloc=alloc,.resize=resize,.remap=remap,.free=free } }; }
    fn owner(raw:*anyopaque) *Trace { return @ptrCast(@alignCast(raw)); }
    fn record(self:*Trace,n:usize) void { if(self.count==self.requests.len) { self.overflow=true; return; } self.requests[self.count]=n; self.count+=1; }
    fn alloc(raw:*anyopaque,n:usize,alignment:std.mem.Alignment,ra:usize) ?[*]u8 { owner(raw).record(n); if(owner(raw).refuse(n)) return null; return a.rawAlloc(n,alignment,ra); }
    fn resize(raw:*anyopaque,memory:[]u8,alignment:std.mem.Alignment,n:usize,ra:usize) bool { owner(raw).record(n); if(owner(raw).refuse(n)) return false; return a.rawResize(memory,alignment,n,ra); }
    fn remap(raw:*anyopaque,memory:[]u8,alignment:std.mem.Alignment,n:usize,ra:usize) ?[*]u8 { owner(raw).record(n); if(owner(raw).refuse(n)) return null; return a.rawRemap(memory,alignment,n,ra); }
    fn free(_: *anyopaque,memory:[]u8,alignment:std.mem.Alignment,ra:usize) void { a.rawFree(memory,alignment,ra); }
};
fn literal(decoded:*const rural.checkpoint.DecodedImage) !void {
    const image=decoded.owned.image;
    try std.testing.expectEqual(@as(u64,4),image.sequence);
    try std.testing.expectEqual(@as(usize,1),image.branches.len);
    try std.testing.expectEqual(@as(u64,1),image.branches[0].id);
    try std.testing.expectEqual(@as(u64,4),image.branches[0].head);
    try std.testing.expectEqual(@as(usize,8),image.branches[0].records.len);
    for(image.branches[0].records,keys,0..) |entry,key,index| { try std.testing.expectEqualStrings(key,entry.key); try std.testing.expectEqualSlices(u8,&values[index],entry.value); }
    try std.testing.expectEqual(@as(usize,4),image.receipts.len);
    for(image.receipts,0..) |receipt,i| {
        try std.testing.expectEqual(@as(u64,i+1),receipt.sequence);
        try std.testing.expectEqual([_]u8{@as(u8,@intCast(i+1))} ** 16,receipt.request_id);
        try std.testing.expectEqual(rural.checkpoint_image.Kind.batch,receipt.kind);
    }
}
test "current checkpoint image load removes the exact serialized allocation without losing owned DTO bytes" {
    var tmp=std.testing.tmpDir(.{}); defer tmp.cleanup();
    var db=try rural.database.Database.open(a,io,tmp.dir,"store",options);
    var owned=true; defer if(owned) db.close();
    for(0..4) |i| {
        const command:rural.state_engine.Command=.{ .batch=.{ .branch_id=1,.expected_head=i,.mutations=&.{
            .{ .put=.{ .key=keys[i*2],.value=&values[i*2] } },.{ .put=.{ .key=keys[i*2+1],.value=&values[i*2+1] } },
        } } };
        _=try db.transact((try db.status()).store_id, .{ .receipt_epoch=(try db.status()).receipt_epoch,.context=(try db.status()).context,.request_id=.{@as(u8,@intCast(i+1))} ** 16,
            .request_hash=rural.state_engine.Engine.hashCommand(command),.command=command });
    }
    const manifest=try db.publishCheckpoint("image001");
    try std.testing.expectEqual(@as(u64,expected_length),manifest.image_length);
    const name=rural.checkpoint.generationName("checkpoint-",manifest.identity.generation);
    const bytes=try db.backend.wal.journal.dir.readFileAlloc(io,&name,a,.limited(16384)); defer a.free(bytes);
    try std.testing.expectEqual(expected_length,bytes.len);
    var trace:Trace=.{ .reject_image=true };
    var reference=try rural.checkpoint.decodeImage(trace.allocator(),bytes,limits); defer reference.deinit();
    try literal(&reference);
    try std.testing.expect(!trace.overflow);
    try std.testing.expect(!trace.rejected);
    try std.testing.expectEqualSlices(usize,&.{180,608,690,2330,2596,4122,5456,7198,8160},trace.requests[0..trace.count]);
    for(trace.requests[0..trace.count]) |n| try std.testing.expect(n!=expected_length);
    std.debug.print("image characterization N={d} DTO requests={any}\n",.{expected_length,trace.requests[0..trace.count]});
    var loaded=try rural.checkpoint.load(a,io,db.backend.wal.journal.dir,manifest.identity.store_id,limits); defer loaded.deinit();
    try literal(&loaded.image);
    try std.testing.expectEqualDeep(manifest,loaded.manifest);
    db.close(); owned=false;
    db=try rural.database.Database.open(a,io,tmp.dir,"store",options); owned=true;
    var root=try db.snapshot(1,(try db.status()).context); defer root.deinit();
    for(keys,0..) |key,index| try std.testing.expectEqualSlices(u8,&values[index],root.get(key).?);
    const retry:rural.state_engine.Command=.{ .batch=.{ .branch_id=1,.expected_head=3,.mutations=&.{
        .{ .put=.{ .key="g",.value=&values[6] } },.{ .put=.{ .key="h",.value=&values[7] } },
    } } };
    const result=try db.transact((try db.status()).store_id, .{ .receipt_epoch=(try db.status()).receipt_epoch,.context=(try db.status()).context,.request_id=.{4} ** 16,
        .request_hash=rural.state_engine.Engine.hashCommand(retry),.command=retry });
    try std.testing.expectEqual(@as(u64,4),result.receipt.sequence);
    try std.testing.expectEqual(@as(u64,4),(try db.status()).sequence);
    var guarded:Trace=.{ .reject_image=true };
    if(comptime !@hasDecl(rural.checkpoint,"decodeImageFile")) {
        try std.testing.expectError(error.OutOfMemory,rural.checkpoint.load(guarded.allocator(),io,db.backend.wal.journal.dir,manifest.identity.store_id,limits));
        try std.testing.expect(guarded.rejected);
        return error.ImageBufferNotBounded;
    } else {
        var bounded=try rural.checkpoint.load(guarded.allocator(),io,db.backend.wal.journal.dir,manifest.identity.store_id,limits); defer bounded.deinit();
        try std.testing.expect(!guarded.rejected and !guarded.overflow);
        try literal(&bounded.image);
        const file=try db.backend.wal.journal.dir.openFile(io,&name,.{ .follow_symlinks=false }); defer file.close(io);
        var direct_trace:Trace=.{ .reject_image=true };
        var direct=try rural.checkpoint.decodeImageFile(direct_trace.allocator(),io,file,manifest,limits); defer direct.deinit();
        try literal(&direct);
        try std.testing.expect(!direct_trace.rejected and !direct_trace.overflow);
        try std.testing.expectEqualDeep(manifest.identity,direct.identity);
        try hostileFiles(tmp.dir,bytes,manifest);
        try std.testing.expectEqual(@as(u64,4),(try db.status()).sequence);
    }
}

fn digest(bytes:[]const u8) [32]u8 { var out:[32]u8=undefined; std.crypto.hash.sha2.Sha256.hash(bytes,&out,.{}); return out; }
fn imageDigest(bytes:[]u8) void {
    @memset(bytes[104..136],0);
    const hash=digest(bytes); @memcpy(bytes[104..136],&hash);
}
fn ownedFile(dir:std.Io.Dir,name:[]const u8,bytes:[]const u8) !std.Io.File {
    const file=try dir.createFile(io,name,.{ .exclusive=true,.read=true,.permissions=std.Io.File.Permissions.fromMode(0o600) });
    errdefer file.close(io);
    try file.writePositionalAll(io,bytes,0); try file.sync(io);
    return file;
}
const ReadFault = struct {
    threadlocal var target:?std.Io.File.Handle=null;
    threadlocal var changed=false;
    threadlocal var stats:usize=0;
    threadlocal var alter=false;
    threadlocal var second_pass=false;
    threadlocal var altered=false;
    fn read(userdata:?*anyopaque,file:std.Io.File,data:[]const []u8,offset:u64) std.Io.File.ReadPositionalError!usize {
        if(target==file.handle and !changed and !alter) return error.Canceled;
        const read_count=try io.vtable.fileReadPositional(userdata,file,data,offset);
        if(target==file.handle and alter) {
            if(offset==140) second_pass=true; // authorization_epoch starts the body
            if(second_pass and offset==355 and read_count>0) {
                data[0][0]^=1; altered=true; // first record value
            }
        }
        return read_count;
    }
    fn stat(userdata:?*anyopaque,file:std.Io.File) std.Io.File.StatError!std.Io.File.Stat {
        var result=try io.vtable.fileStat(userdata,file);
        if(target==file.handle and changed) { stats+=1; if(stats>1) result.size+=1; }
        return result;
    }
};
fn allocationFile(allocator:std.mem.Allocator,file:std.Io.File,manifest:rural.checkpoint.Manifest,attempts:*usize) !void {
    attempts.*+=1; if(attempts.*>32) return error.AllocationOracleBudget;
    if(comptime @hasDecl(rural.checkpoint,"decodeImageFile")) {
        var decoded=try rural.checkpoint.decodeImageFile(allocator,io,file,manifest,limits); defer decoded.deinit();
        try literal(&decoded);
    }
}
fn hostileFiles(dir:std.Io.Dir,bytes:[]const u8,manifest:rural.checkpoint.Manifest) !void {
    if(comptime @hasDecl(rural.checkpoint,"decodeImageFile")) {
        const cases=[_]struct { offset:usize,byte:u8,rehash:bool,expected:anyerror }{
            .{ .offset=0,.byte='X',.rehash=false,.expected=error.InvalidCheckpoint }, // magic
            .{ .offset=8,.byte=9,.rehash=false,.expected=error.UnsupportedCheckpoint }, // version; 2 and 3 are both readable since RG-05
            .{ .offset=16,.byte=0,.rehash=true,.expected=error.IdentityMismatch }, // store_id
            .{ .offset=60,.byte=5,.rehash=true,.expected=error.InvalidCheckpoint }, // receipt_count
            .{ .offset=354,.byte='z',.rehash=false,.expected=error.ChecksumMismatch }, // first key: 140+161+45+8
            .{ .offset=1387,.byte='a',.rehash=true,.expected=error.InvalidCheckpoint }, // second key: 354+(8+1+1024); duplicates first key
        };
        for(cases,0..) |item,index| {
            const corrupt=try a.dupe(u8,bytes); defer a.free(corrupt);
            if(index==2) corrupt[item.offset]^=1 else corrupt[item.offset]=item.byte;
            if(item.rehash) imageDigest(corrupt);
            var expected=manifest; expected.image_sha256=digest(corrupt);
            var name_buffer:[32]u8=undefined; const name=try std.fmt.bufPrint(&name_buffer,"bad-{d}",.{index});
            const file=try ownedFile(dir,name,corrupt); defer file.close(io);
            try std.testing.expectError(item.expected,rural.checkpoint.decodeImageFile(a,io,file,expected,limits));
        }
        const file=try ownedFile(dir,"clean-control",bytes); defer file.close(io);
        var bad_manifest=manifest; bad_manifest.image_sha256[0]^=1;
        try std.testing.expectError(error.ChecksumMismatch,rural.checkpoint.decodeImageFile(a,io,file,bad_manifest,limits));
        const shorter=try ownedFile(dir,"short",bytes[0..bytes.len-1]); defer shorter.close(io);
        try std.testing.expectError(error.ChecksumMismatch,rural.checkpoint.decodeImageFile(a,io,shorter,manifest,limits));
        var vtable=io.vtable.*; vtable.fileReadPositional=ReadFault.read; vtable.fileStat=ReadFault.stat;
        const injected:std.Io=.{ .userdata=io.userdata,.vtable=&vtable };
        ReadFault.target=file.handle; defer ReadFault.target=null;
        try std.testing.expectError(error.Canceled,rural.checkpoint.decodeImageFile(a,injected,file,manifest,limits));
        ReadFault.changed=true; ReadFault.stats=0; defer ReadFault.changed=false;
        try std.testing.expectError(error.FileChangedDuringRead,rural.checkpoint.decodeImageFile(a,injected,file,manifest,limits));
        ReadFault.changed=false;
        ReadFault.alter=true; ReadFault.second_pass=false; ReadFault.altered=false;
        defer ReadFault.alter=false;
        try std.testing.expectError(error.ChecksumMismatch,rural.checkpoint.decodeImageFile(a,injected,file,manifest,limits));
        try std.testing.expect(ReadFault.altered);
        ReadFault.alter=false; ReadFault.target=null;
        var attempts:usize=0;
        try std.testing.checkAllAllocationFailures(a,allocationFile,.{file,manifest,&attempts});
        try std.testing.expect(attempts>1 and attempts<=32);
        var valid=try rural.checkpoint.decodeImageFile(a,io,file,manifest,limits); defer valid.deinit(); try literal(&valid);
    }
}
