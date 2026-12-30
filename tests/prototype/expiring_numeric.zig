//! Tiny RAM-only expiry oracle. No wall clock, durable profile or collector scan.
const std = @import("std");
const rural = @import("rural");
const kv = rural.numeric_kv;
const a = std.testing.allocator;
const domain = [_]u8{1} ** 16;

fn baseline() !void {
    var session = try rural.ram.Session.init(a,.{ .state_limits=.{ .max_receipts=32,.max_records_per_branch=16,.max_mutations=32,.max_branches=2 } }); defer session.deinit();
    const epoch = session.engine.receipt_epochs.active;
    var root = try session.snapshot(1); defer root.deinit();
    var plan = try kv.lower(a,&root,0,&.{.{ .create=.{ .key="q",.value=.{ .signed=7 } } }},session.options.state_limits); defer plan.deinit();
    _ = try session.transact(epoch, .{1} ** 16,plan.command,null);
    var published = try session.snapshot(1); defer published.deinit();
    try std.testing.expect(kv.equal(.{ .signed=7 },(try kv.get(&published,"q")).?));
    // Current ordinary numeric publication has no deadline/domain contract.
    return error.ExpirationNotSupported;
}

test "expiring numeric literal cutoff RAM publication retry collector and retained root" {
    if (comptime !@hasDecl(kv,"lowerExpiring")) return baseline();
    if (comptime @hasDecl(kv,"lowerExpiring")) {
        const bytes = try std.Io.Dir.cwd().readFileAlloc(std.testing.io,"tests/fixtures/prototype/v1/expiring-numeric.json",a,.limited(65536)); defer a.free(bytes);
        const fixture = try std.json.parseFromSlice(std.json.Value,a,bytes,.{}); defer fixture.deinit();
        try std.testing.expectEqual(@as(i64,1),fixture.value.object.get("version").?.integer);
        const record: kv.ExpiringRecord = .{ .domain=domain,.expires_at_ms=20,.value=.{ .signed=7 } };
        const start: kv.ClockStamp = .{ .domain=domain,.now_ms=10 };
        var session = try rural.ram.Session.init(a,.{ .state_limits=.{ .max_receipts=32,.max_records_per_branch=16,.max_mutations=32,.max_branches=2 } }); defer session.deinit();
        const epoch = session.engine.receipt_epochs.active;
        var empty = try session.snapshot(1); defer empty.deinit();
        try std.testing.expect((try kv.getExpiring(&empty,"q",null,start))==.missing);
        var create = try kv.lowerExpiring(a,&empty,0,null,start,&.{.{ .create=.{ .key="q",.record=record } }},session.options.state_limits); defer create.deinit();
        const first = try session.transact(epoch, .{1} ** 16,create.command,null);
        var old = try session.snapshot(1); defer old.deinit();
        try std.testing.expect((try kv.get(&old,"q"))==null);
        for (fixture.value.object.get("reads").?.array.items) |row| {
            const now: kv.ClockStamp=.{ .domain=domain,.now_ms=@intCast(row.object.get("now").?.integer) };
            const result=try kv.getExpiring(&old,"q",start,now);
            if (std.mem.eql(u8,row.object.get("outcome").?.string,"live")) {
                try std.testing.expect(result==.live);
                try std.testing.expect(kv.equal(.{ .signed=fixture.value.object.get("value").?.integer },result.live.value));
                try std.testing.expectEqual(@as(u64,@intCast(fixture.value.object.get("deadline").?.integer)),result.live.expires_at_ms);
            } else try std.testing.expect(result==.expired);
        }
        const later: kv.ClockStamp=.{ .domain=domain,.now_ms=20 };
        const replay=try session.transact(epoch, .{1} ** 16,create.command,null);
        try std.testing.expect(replay.replayed); try std.testing.expectEqualDeep(first.receipt,replay.receipt);
        var collect=try kv.lowerExpiring(a,&old,1,start,later,&.{.{ .collect=.{ .key="q",.expected=record } }},session.options.state_limits); defer collect.deinit();
        _=try session.transact(epoch, .{2} ** 16,collect.command,null);
        var missing=try session.snapshot(1); defer missing.deinit();
        try std.testing.expect((try kv.getExpiring(&missing,"q",later,later))==.missing);
        const replacement: kv.ExpiringRecord=.{ .domain=domain,.expires_at_ms=40,.value=.{ .unsigned=9 } };
        var recreate=try kv.lowerExpiring(a,&missing,2,later,later,&.{.{ .create=.{ .key="q",.record=replacement } }},session.options.state_limits); defer recreate.deinit();
        _=try session.transact(epoch, .{3} ** 16,recreate.command,null);
        try std.testing.expectError(error.HeadConflict,session.transact(epoch, .{4} ** 16,collect.command,null));
        var latest=try session.snapshot(1); defer latest.deinit();
        try std.testing.expect(kv.equal(.{ .unsigned=9 },(try kv.getExpiring(&latest,"q",later,later)).live.value));
        try std.testing.expectError(error.CompareConflict,kv.lowerExpiring(a,&latest,3,later,later,&.{.{ .delete=.{ .key="q",.expected=record } }},session.options.state_limits));
        session.close();
        try std.testing.expect((try kv.getExpiring(&old,"q",start,.{ .domain=domain,.now_ms=19 }))==.live);
        try std.testing.expect((try kv.getExpiring(&old,"q",start,later))==.expired);
    }
}

test "expiring numeric full record CAS exact addition renewal and typed refusals" {
    if (comptime !@hasDecl(kv,"lowerExpiring")) return baseline();
    if (comptime @hasDecl(kv,"lowerExpiring")) {
        const clock: kv.ClockStamp=.{ .domain=domain,.now_ms=10 };
        const record: kv.ExpiringRecord=.{ .domain=domain,.expires_at_ms=20,.value=.{ .signed=7 } };
        var session=try rural.ram.Session.init(a,.{ .state_limits=.{ .max_receipts=32,.max_records_per_branch=16,.max_mutations=32,.max_branches=2 } }); defer session.deinit();
        const epoch = session.engine.receipt_epochs.active;
        var empty=try session.snapshot(1); defer empty.deinit();
        var create=try kv.lowerExpiring(a,&empty,0,null,clock,&.{.{ .create=.{ .key="q",.record=record } }},session.options.state_limits); defer create.deinit();
        _=try session.transact(epoch, .{1} ** 16,create.command,null);
        var root=try session.snapshot(1); defer root.deinit();
        try std.testing.expectError(error.ClockRegression,kv.admitClock(clock,.{ .domain=domain,.now_ms=9 }));
        try std.testing.expectError(error.ClockDomainMismatch,kv.admitClock(clock,.{ .domain=.{2} ** 16,.now_ms=10 }));
        try std.testing.expectError(error.InvalidClockDomain,kv.admitClock(null,.{ .domain=.{0} ** 16,.now_ms=10 }));
        _=try kv.admitClock(clock,clock);
        try std.testing.expectError(error.ClockDomainMismatch,kv.getExpiring(&root,"q",null,.{ .domain=.{2} ** 16,.now_ms=10 }));
        try std.testing.expectError(error.DeadlineElapsed,kv.lowerExpiring(a,&empty,0,null,clock,&.{.{ .create=.{ .key="x",.record=.{ .domain=domain,.expires_at_ms=10,.value=.{ .signed=0 } } } }},session.options.state_limits));
        try std.testing.expectError(error.KindMismatch,kv.lowerExpiring(a,&root,1,clock,clock,&.{.{ .add=.{ .key="q",.expected=record,.delta=.{ .unsigned=1 } } }},session.options.state_limits));
        try std.testing.expectError(error.Overflow,kv.lowerExpiring(a,&root,1,clock,clock,&.{.{ .add=.{ .key="q",.expected=record,.delta=.{ .signed=std.math.maxInt(i64) } } }},session.options.state_limits));
        try std.testing.expectError(error.RecordLive,kv.lowerExpiring(a,&root,1,clock,clock,&.{.{ .collect=.{ .key="q",.expected=record } }},session.options.state_limits));
        try std.testing.expectError(error.DuplicateKey,kv.lowerExpiring(a,&root,1,clock,clock,&.{.{ .delete=.{ .key="q",.expected=record } },.{ .delete=.{ .key="q",.expected=record } }},session.options.state_limits));
        try std.testing.expectError(error.ExpiredNotCollected,kv.lowerExpiring(a,&root,1,clock,.{ .domain=domain,.now_ms=20 },&.{.{ .create=.{ .key="q",.record=.{ .domain=domain,.expires_at_ms=30,.value=.{ .signed=1 } } } }},session.options.state_limits));
        var add=try kv.lowerExpiring(a,&root,1,clock,clock,&.{.{ .add=.{ .key="q",.expected=record,.delta=.{ .signed=-2 } } }},session.options.state_limits); defer add.deinit();
        _=try session.transact(epoch, .{2} ** 16,add.command,null);
        var added=try session.snapshot(1); defer added.deinit();
        const old: kv.ExpiringRecord=.{ .domain=domain,.expires_at_ms=20,.value=.{ .signed=5 } };
        try std.testing.expect(kv.equal(old.value,(try kv.getExpiring(&added,"q",clock,clock)).live.value));
        try std.testing.expectEqual(@as(u64,20),(try kv.getExpiring(&added,"q",clock,clock)).live.expires_at_ms);
        const renewed: kv.ExpiringRecord=.{ .domain=domain,.expires_at_ms=30,.value=.{ .unsigned=std.math.maxInt(u64) } };
        var replace=try kv.lowerExpiring(a,&added,2,clock,clock,&.{.{ .replace=.{ .key="q",.expected=old,.record=renewed } }},session.options.state_limits); defer replace.deinit();
        _=try session.transact(epoch, .{3} ** 16,replace.command,null);
        var latest=try session.snapshot(1); defer latest.deinit();
        try std.testing.expectError(error.Overflow,kv.lowerExpiring(a,&latest,3,clock,clock,&.{.{ .add=.{ .key="q",.expected=renewed,.delta=.{ .unsigned=1 } } }},session.options.state_limits));
        try std.testing.expectEqual(@as(u64,3),try session.head(1));
    }
}

test "expiring codec literal bytes refuse malformed version domain and numeric tags" {
    if (comptime !@hasDecl(kv,"decodeExpiring")) return baseline();
    if (comptime @hasDecl(kv,"decodeExpiring")) {
        const literal = [_]u8{1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,20,0,0,0,0,0,0,0,1,1,7,0,0,0,0,0,0,0};
        const record: kv.ExpiringRecord=.{ .domain=domain,.expires_at_ms=20,.value=.{ .signed=7 } };
        try std.testing.expectEqualSlices(u8,&literal,&try kv.encodeExpiring(record));
        const decoded=try kv.decodeExpiring(&literal);
        try std.testing.expectEqualDeep(record.domain,decoded.domain);
        try std.testing.expectEqual(@as(u64,20),decoded.expires_at_ms);
        try std.testing.expect(kv.equal(.{ .signed=7 },decoded.value));
        try std.testing.expectError(error.InvalidExpiringValue,kv.decodeExpiring(literal[0..34]));
        const extra=literal ++ [_]u8{0};
        try std.testing.expectError(error.InvalidExpiringValue,kv.decodeExpiring(&extra));
        try std.testing.expectError(error.InvalidExpiringValue,kv.decodeExpiring(&kv.encode(.{ .signed=7 })));
        var bad=literal; bad[0]=2;
        try std.testing.expectError(error.UnsupportedVersion,kv.decodeExpiring(&bad));
        bad=literal; @memset(bad[1..17],0);
        try std.testing.expectError(error.InvalidClockDomain,kv.decodeExpiring(&bad));
        bad=literal; bad[26]=3;
        try std.testing.expectError(error.InvalidNumericValue,kv.decodeExpiring(&bad));
        bad=literal; bad[25]=2;
        try std.testing.expectError(error.UnsupportedVersion,kv.decodeExpiring(&bad));
    }
}

test "expiring bounded collector allocation and receipt refusals conserve exact root" {
    if (comptime !@hasDecl(kv,"lowerExpiring")) return baseline();
    if (comptime @hasDecl(kv,"lowerExpiring")) {
        const clock: kv.ClockStamp=.{ .domain=domain,.now_ms=10 };
        const cutoff: kv.ClockStamp=.{ .domain=domain,.now_ms=20 };
        const record: kv.ExpiringRecord=.{ .domain=domain,.expires_at_ms=20,.value=.{ .signed=7 } };
        const limits: rural.state_engine.Limits=.{ .max_receipts=1,.max_records_per_branch=16,.max_mutations=32,.max_branches=2 };
        var session=try rural.ram.Session.init(a,.{ .state_limits=limits }); defer session.deinit();
        const epoch = session.engine.receipt_epochs.active;
        var empty=try session.snapshot(1); defer empty.deinit();
        var create=try kv.lowerExpiring(a,&empty,0,null,clock,&.{.{ .create=.{ .key="q",.record=record } }},limits); defer create.deinit();
        const first=try session.transact(epoch, .{1} ** 16,create.command,null);
        var root=try session.snapshot(1); defer root.deinit();
        // Seventeen candidates over one key prove admission before collection;
        // no seventeen-record fixture or unbounded traversal is introduced.
        const too_many=[_]kv.ExpiringOperation{.{ .collect=.{ .key="q",.expected=record } }} ** 17;
        try std.testing.expectError(error.CollectionLimit,kv.lowerExpiring(a,&root,1,clock,cutoff,&too_many,limits));
        var failing=std.testing.FailingAllocator.init(a,.{ .fail_index=0 });
        try std.testing.expectError(error.OutOfMemory,kv.lowerExpiring(failing.allocator(),&root,1,clock,cutoff,&.{.{ .collect=.{ .key="q",.expected=record } }},limits));
        try std.testing.expectEqual(@as(u64,1),try session.head(1));
        try std.testing.expect((try kv.getExpiring(&root,"q",clock,clock))==.live);
        var collect=try kv.lowerExpiring(a,&root,1,clock,cutoff,&.{.{ .collect=.{ .key="q",.expected=record } }},limits); defer collect.deinit();
        try std.testing.expectError(error.ReceiptCapacity,session.transact(epoch, .{2} ** 16,collect.command,null));
        const replay=try session.transact(epoch, .{1} ** 16,create.command,null);
        try std.testing.expect(replay.replayed); try std.testing.expectEqualDeep(first.receipt,replay.receipt);
        try std.testing.expectEqual(@as(u64,1),try session.head(1));
        var conserved=try session.snapshot(1); defer conserved.deinit();
        const observed=try kv.getExpiring(&conserved,"q",clock,cutoff);
        try std.testing.expect(observed==.expired);
        try std.testing.expectEqual(@as(u64,20),observed.expired.expires_at_ms);
        try std.testing.expect(kv.equal(.{ .signed=7 },observed.expired.value));
    }
}

fn allocationLower(allocator: std.mem.Allocator, root: *const rural.state_engine.Snapshot, attempts: *usize) !void {
    attempts.* += 1;
    if (attempts.* > 32) return error.AllocationOracleBudget;
    if (comptime @hasDecl(kv,"lowerExpiring")) {
        var plan=try kv.lowerExpiring(allocator,root,1,
            .{ .domain=domain,.now_ms=10 },.{ .domain=domain,.now_ms=20 },
            &.{.{ .collect=.{ .key="k01",.expected=.{ .domain=domain,.expires_at_ms=20,.value=.{ .signed=7 } } } }},
            .{ .max_receipts=32,.max_records_per_branch=16,.max_mutations=32,.max_branches=2 });
        defer plan.deinit();
        try std.testing.expectEqualDeep(plan.hash,rural.state_engine.Engine.hashCommand(plan.command));
        // This oracle only lowers; the failing allocator never publishes.
    }
}

test "expiring sixteen-key whole collection and exhaustive bounded lower allocation rollback" {
    if (comptime !@hasDecl(kv,"lowerExpiring")) return baseline();
    if (comptime @hasDecl(kv,"lowerExpiring")) {
        const keys=[_] []const u8{"k01","k02","k03","k04","k05","k06","k07","k08","k09","k10","k11","k12","k13","k14","k15","k16"};
        const record: kv.ExpiringRecord=.{ .domain=domain,.expires_at_ms=20,.value=.{ .signed=7 } };
        const clock: kv.ClockStamp=.{ .domain=domain,.now_ms=10 };
        const cutoff: kv.ClockStamp=.{ .domain=domain,.now_ms=20 };
        const limits: rural.state_engine.Limits=.{ .max_receipts=32,.max_records_per_branch=16,.max_mutations=32,.max_branches=2 };
        var creates: [16]kv.ExpiringOperation=undefined;
        var collects: [16]kv.ExpiringOperation=undefined;
        for(keys,0..) |key,i| {
            creates[i]=.{ .create=.{ .key=key,.record=record } };
            collects[i]=.{ .collect=.{ .key=key,.expected=record } };
        }
        var session=try rural.ram.Session.init(a,.{ .state_limits=limits }); defer session.deinit();
        const epoch = session.engine.receipt_epochs.active;
        var empty=try session.snapshot(1); defer empty.deinit();
        var seed=try kv.lowerExpiring(a,&empty,0,null,clock,&creates,limits); defer seed.deinit();
        _=try session.transact(epoch, .{1} ** 16,seed.command,null);
        var root=try session.snapshot(1); defer root.deinit();
        for(keys) |key| {
            const item=try kv.getExpiring(&root,key,clock,cutoff);
            try std.testing.expect(item==.expired);
            try std.testing.expect(kv.equal(.{ .signed=7 },item.expired.value));
            try std.testing.expectEqual(@as(u64,20),item.expired.expires_at_ms);
        }
        var attempts: usize=0;
        try std.testing.checkAllAllocationFailures(a,allocationLower,.{ &root,&attempts });
        try std.testing.expect(attempts>1 and attempts<=32);
        try std.testing.expectEqual(@as(u64,1),try session.head(1));
        for(keys) |key| try std.testing.expect((try kv.getExpiring(&root,key,clock,cutoff))==.expired);
        var collect=try kv.lowerExpiring(a,&root,1,clock,cutoff,&collects,limits); defer collect.deinit();
        const committed=try session.transact(epoch, .{2} ** 16,collect.command,null);
        const replay=try session.transact(epoch, .{2} ** 16,collect.command,null);
        try std.testing.expect(!committed.replayed and replay.replayed);
        try std.testing.expectEqualDeep(committed.receipt,replay.receipt);
        try std.testing.expectEqual(@as(u64,2),try session.head(1));
        var latest=try session.snapshot(1); defer latest.deinit();
        for(keys) |key| {
            try std.testing.expect((try kv.getExpiring(&latest,key,cutoff,cutoff))==.missing);
            try std.testing.expect((try kv.getExpiring(&root,key,clock,cutoff))==.expired);
        }
    }
}
