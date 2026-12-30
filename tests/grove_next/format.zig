//! Byte-level protocol tests and state-model oracles; no process/power-loss claim.
const std = @import("std");
const f = @import("subject");
const a = std.testing.allocator;
const t = std.testing;
const uuid = [_]u8{0x01} ** 16;
const epoch = "1970-01-01T00:00:00Z".*;
const nonempty_hash: f.Hash = .{ 0x12, 0x20 } ++ .{0x11} ** 32;
const head: f.Boundary = .{ .seq = 1, .hash = nonempty_hash, .segment = 1, .end = 128 };

fn digest(bytes: []const u8) [32]u8 {
    var result: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash(bytes, &result, .{});
    return result;
}
fn rechecksum(bytes: []u8) void {
    @memcpy(bytes[bytes.len - 32 ..], &digest(bytes[0 .. bytes.len - 32]));
}
fn expectHex(expected: []const u8, bytes: []const u8) !void {
    const actual = try a.alloc(u8, bytes.len * 2);
    defer a.free(actual);
    const chars = "0123456789abcdef";
    for (bytes, 0..) |b, i| {
        actual[2 * i] = chars[b >> 4];
        actual[2 * i + 1] = chars[b & 15];
    }
    try t.expectEqualStrings(expected, actual);
}
fn rejectEnvelopeDamage(bytes: []const u8, kind: f.Kind) !void {
    for (0..bytes.len) |length| try t.expectError(error.Corrupt, f.decodeEnvelope(bytes[0..length], kind));
    const changed = try a.dupe(u8, bytes);
    defer a.free(changed);
    for (0..bytes.len) |offset| {
        changed[offset] ^= 0x80;
        if (offset == 8 or offset == 9) {
            try t.expectError(error.UnsupportedVersion, f.decodeEnvelope(changed, kind));
        } else try t.expectError(error.Corrupt, f.decodeEnvelope(changed, kind));
        changed[offset] ^= 0x80;
    }
}

test "FORMAT full golden bytes and independently owned roundtrip" {
    const bytes = try f.encodeFormat(a, .{ .store_id = uuid, .node = "local" });
    defer a.free(bytes);
    try expectHex("524752563030303202000100170000000101010101010101010101010101010101056c6f63616c241c1336d8f6ec3a7338127e53f59b2609852d667953bd3bad4b06ebeea5958f", bytes);
    const decoded = try f.decodeFormat(a, bytes);
    defer decoded.deinit(a);
    try t.expectEqualStrings("local", decoded.node);
    try t.expectEqualSlices(u8, &uuid, &decoded.store_id);
    try t.expect(@intFromPtr(decoded.node.ptr) != @intFromPtr(bytes.ptr) + 34);
    try rejectEnvelopeDamage(bytes, .format);
}
test "COMMIT and empty INDEX ROOT full golden bytes" {
    const value = f.Commit{ .store_id = uuid, .node = "local", .generation = 1, .head = .{}, .index = .{} };
    const bytes = try f.encodeCommit(a, value);
    defer a.free(bytes);
    try expectHex("524752563030303202000200ac0000000101010101010101010101010101010101056c6f63616c0100000000000000000000000000000012200000000000000000000000000000000000000000000000000000000000000000010000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000001220000000000000000000000000000000000000000000000000000000000000000001000000000000000000000000672b225297bbf84d615f9365702dd62a397c00d2c3cfb15141a6e81b3697480c", bytes);
    const decoded = try f.decodeCommit(a, bytes);
    defer decoded.deinit(a);
    try t.expect(f.sameBoundary(.{}, decoded.head));
    try t.expectEqual(@as(u64, 1), decoded.generation);
    try rejectEnvelopeDamage(bytes, .commit);
    const root = try f.encodeIndexRoot(a, .{ .store_id = uuid, .node = "local", .root = .{} });
    defer a.free(root);
    try expectHex("5247525630303032020003006e0000000101010101010101010101010101010101056c6f63616c00000000000000000000000000000000000000000000000000000000000000000000000000000000122000000000000000000000000000000000000000000000000000000000000000000100000000000000000000000023d72ed797be1378068de9bb5148487a65cc55264073744eda5f818ae6bc0400", root);
    const checkpoint = try f.decodeIndexRoot(a, root);
    defer checkpoint.deinit(a);
    try t.expectEqual(@as(u8, 0), checkpoint.root.height);
    try rejectEnvelopeDamage(root, .index_root);
}
test "nonempty commit index boundaries and UUID node chain checks" {
    const root = f.IndexRoot{ .digest = .{0x22} ** 32, .boundary = head, .height = 1 };
    var value = f.Commit{ .store_id = uuid, .node = "local", .generation = 2, .head = head, .index = root };
    const bytes = try f.encodeCommit(a, value);
    defer a.free(bytes);
    const decoded = try f.decodeCommit(a, bytes);
    defer decoded.deinit(a);
    try t.expect(f.sameBoundary(head, decoded.index.boundary));
    try f.requireIdentity(decoded.store_id, decoded.node, .{ .store_id = uuid, .node = "local" });
    try t.expectError(error.IdentityMismatch, f.requireIdentity(decoded.store_id, decoded.node, .{ .store_id = .{2} ** 16, .node = "local" }));
    try t.expectError(error.IdentityMismatch, f.requireIdentity(decoded.store_id, decoded.node, .{ .store_id = uuid, .node = "peer" }));
    value.index.boundary.hash[3] ^= 1;
    try t.expectError(error.Corrupt, f.encodeCommit(a, value));
    value.index = root;
    value.index.boundary.seq = 2;
    try t.expectError(error.Corrupt, f.encodeCommit(a, value));
    value.index = root;
    value.generation = 0;
    try t.expectError(error.Corrupt, f.encodeCommit(a, value));
    value.generation = 1;
    value.store_id = .{0} ** 16;
    try t.expectError(error.Corrupt, f.encodeCommit(a, value));
    const changed = try a.dupe(u8, bytes);
    defer a.free(changed);
    changed[32] = 0;
    rechecksum(changed);
    try t.expectError(error.IdentityMismatch, f.decodeCommit(a, changed));
    changed[32] = 1;
    changed[33] = 33;
    rechecksum(changed);
    try t.expectError(error.Corrupt, f.decodeCommit(a, changed));
}
test "marked corruption cannot select legacy and pinned-reader sentinel is exact" {
    const bytes = try f.encodeFormat(a, .{ .store_id = uuid, .node = "local" });
    defer a.free(bytes);
    bytes[0] = 'X';
    rechecksum(bytes);
    try t.expectError(error.Corrupt, f.decodeFormat(a, bytes));
    const sentinel = f.legacyRefusalSentinel();
    try expectHex("5248454144533032ceb94479dc546f167002e2b99dcdfa9ee30a9091b7f1b2a3370515fd587ff31a", &sentinel);
    try t.expectEqualStrings("RHEADS02", sentinel[0..8]);
    try t.expectEqualSlices(u8, &digest(sentinel[0..8]), sentinel[8..]);
    // Historical pins' legacy u16 key length parser cannot accept an empty v2 file.
    try t.expect(std.mem.readInt(u16, sentinel[0..2], .little) > 512);
}
test "all envelope domains reject mutation truncation unknown version lengths and extra bytes" {
    inline for (std.meta.tags(f.Kind)) |kind| {
        const bytes = try f.encodeEnvelope(a, kind, "fixture");
        defer a.free(bytes);
        try rejectEnvelopeDamage(bytes, kind);
        std.mem.writeInt(u16, bytes[8..10], 3, .little);
        rechecksum(bytes);
        try t.expectError(error.UnsupportedVersion, f.decodeEnvelope(bytes, kind));
        std.mem.writeInt(u16, bytes[8..10], 2, .little);
        std.mem.writeInt(u32, bytes[12..16], std.math.maxInt(u32), .little);
        rechecksum(bytes);
        try t.expectError(error.Corrupt, f.decodeEnvelope(bytes, kind));
    }
    const too_large = try a.alloc(u8, f.max_payload + 1);
    defer a.free(too_large);
    try t.expectError(error.LengthOverflow, f.encodeEnvelope(a, .format, too_large));
    const bytes = try f.encodeEnvelope(a, .format, "x");
    defer a.free(bytes);
    const extra = try std.mem.concat(a, u8, &.{ bytes, "x" });
    defer a.free(extra);
    try t.expectError(error.Corrupt, f.decodeEnvelope(extra, .format));
    try t.expectError(error.Corrupt, f.decodeEnvelope(bytes, .commit));
}
test "valid checksum does not excuse typed truncations trailing payload or integer overflow" {
    const bytes = try f.encodeCommit(a, .{ .store_id = uuid, .node = "local", .generation = 1, .head = .{}, .index = .{} });
    defer a.free(bytes);
    const payload = try f.decodeEnvelope(bytes, .commit);
    for (0..payload.len) |n| {
        const wrapped = try f.encodeEnvelope(a, .commit, payload[0..n]);
        defer a.free(wrapped);
        try t.expectError(error.Corrupt, f.decodeCommit(a, wrapped));
    }
    const extended = try std.mem.concat(a, u8, &.{ payload, "x" });
    defer a.free(extended);
    const wrapped = try f.encodeEnvelope(a, .commit, extended);
    defer a.free(wrapped);
    try t.expectError(error.Corrupt, f.decodeCommit(a, wrapped));
    var boundary = head;
    boundary.seq = std.math.maxInt(u64);
    try t.expectError(error.Corrupt, f.validateBoundary(boundary));
    boundary = head;
    boundary.segment = 1000000;
    try t.expectError(error.Corrupt, f.validateBoundary(boundary));
    boundary = .{};
    boundary.hash = nonempty_hash;
    try t.expectError(error.Corrupt, f.validateBoundary(boundary));
    try t.expectError(error.Corrupt, f.validateIndex(.{ .height = 1 }));
    try t.expectError(error.Corrupt, f.validateIndex(.{ .digest = .{1} ** 32, .boundary = head, .height = 17 }));
    try t.expectError(error.Corrupt, f.validateIndex(.{ .boundary = head, .height = 1 }));
    for ([_][]const u8{ "", "../x", "x/y", "x.y", "012345678901234567890123456789012" }) |n| try t.expectError(error.Corrupt, f.validateNode(n));
}
fn makeIntent(peer: bool) !f.RepairIntent {
    var event = f.RecoveryEvent{ .id = undefined, .node = if (peer) "peer" else "local", .segment = 1, .last_good = .{}, .bytes_dropped = 17 };
    event.id = try f.eventId(uuid, event, 17);
    const audit = try f.makeAudit(a, event, "local", .{}, epoch);
    return .{ .store_id = uuid, .event = event, .previous_end = 17, .local_node = "local", .predecessor = .{}, .at = epoch, .audit_seq = 1, .audit_hash = audit.hash, .receipt = audit.receipt };
}
test "same-node repair exact epoch audit and full golden repair envelope" {
    const intent = try makeIntent(false);
    defer a.free(intent.receipt);
    try t.expectEqualStrings("{\"at\":\"1970-01-01T00:00:00Z\",\"body\":{\"bytes_dropped\":17,\"segment\":\"log/local/seg-000001.log\",\"seq\":0},\"hash\":\"ebf564b6c339835560b17393c06e8453d844ebe475a6414d8673c1693d3e387c\",\"kind\":\"torn_tail\",\"node\":\"local\",\"prev_hash\":\"GENESIS\",\"seq\":1}", intent.receipt);
    try expectHex("f0ef49269f1c27a554ac142510fa195ec5ab73135a494c646400d4f2b345d697", &intent.event.id);
    const bytes = try f.encodeRepairIntent(a, intent);
    defer a.free(bytes);
    try expectHex("524752563030303202000400ef01000001010101010101010101010101010101f0ef49269f1c27a554ac142510fa195ec5ab73135a494c646400d4f2b345d697056c6f63616c0100000000000000000000001220000000000000000000000000000000000000000000000000000000000000000001000000000000000000000011000000000000001100000000000000056c6f63616c000000000000000012200000000000000000000000000000000000000000000000000000000000000000010000000000000000000000313937302d30312d30315430303a30303a30305a01000000000000001220ebf564b6c339835560b17393c06e8453d844ebe475a6414d8673c1693d3e387cf00000007b226174223a22313937302d30312d30315430303a30303a30305a222c22626f6479223a7b2262797465735f64726f70706564223a31372c227365676d656e74223a226c6f672f6c6f63616c2f7365672d3030303030312e6c6f67222c22736571223a307d2c2268617368223a2265626635363462366333333938333535363062313733393363303665383435336438343465626534373561363431346438363733633136393364336533383763222c226b696e64223a22746f726e5f7461696c222c226e6f6465223a226c6f63616c222c22707265765f68617368223a2247454e45534953222c22736571223a317d00223ddd24588e5d9f089788442171c74ab06d4a9ff8ff050e78e1ed6a823242b4", bytes);
    const decoded = try f.decodeRepairIntent(a, bytes);
    defer decoded.deinit(a);
    try t.expectEqualStrings(intent.receipt, decoded.receipt);
    try t.expect(!decoded.settled);
    try rejectEnvelopeDamage(bytes, .repair);
    const payload = try f.decodeEnvelope(bytes, .repair);
    for (0..payload.len) |n| {
        const wrapped = try f.encodeEnvelope(a, .repair, payload[0..n]);
        defer a.free(wrapped);
        try t.expectError(error.Corrupt, f.decodeRepairIntent(a, wrapped));
    }
    var settled = intent;
    settled.settled = true;
    const settled_bytes = try f.encodeRepairIntent(a, settled);
    defer a.free(settled_bytes);
    const decoded_settled = try f.decodeRepairIntent(a, settled_bytes);
    defer decoded_settled.deinit(a);
    try t.expect(decoded_settled.settled);
}
test "imported-node repair audits LOCAL chain and proof exact golden bytes" {
    const intent = try makeIntent(true);
    defer a.free(intent.receipt);
    try t.expectEqualStrings("{\"at\":\"1970-01-01T00:00:00Z\",\"body\":{\"bytes_dropped\":17,\"segment\":\"log/peer/seg-000001.log\",\"seq\":0},\"hash\":\"638478a4e05336a18293b1c30a6556ca2f6facd7a10240f0b4f474be512854a8\",\"kind\":\"torn_tail\",\"node\":\"local\",\"prev_hash\":\"GENESIS\",\"seq\":1}", intent.receipt);
    try expectHex("f10ad1f208d22821c59f0608d59679a47c3f8d57c3f202d567dcab4e607104c8", &intent.event.id);
    const bytes = try f.encodeRepairIntent(a, intent);
    defer a.free(bytes);
    const decoded = try f.decodeRepairIntent(a, bytes);
    defer decoded.deinit(a);
    try t.expectEqualStrings("peer", decoded.event.node);
    try t.expectEqualStrings("local", decoded.local_node);
    const proof = try f.encodeRecoveryProof(a, .{ .event_id = intent.event.id, .predecessor = intent.predecessor.hash, .receipt = intent.receipt });
    defer a.free(proof);
    try expectHex("52475256303030320200050035010000f10ad1f208d22821c59f0608d59679a47c3f8d57c3f202d567dcab4e607104c812200000000000000000000000000000000000000000000000000000000000000000ef0000007b226174223a22313937302d30312d30315430303a30303a30305a222c22626f6479223a7b2262797465735f64726f70706564223a31372c227365676d656e74223a226c6f672f706565722f7365672d3030303030312e6c6f67222c22736571223a307d2c2268617368223a2236333834373861346530353333366131383239336231633330613635353663613266366661636437613130323430663062346634373462653531323835346138222c226b696e64223a22746f726e5f7461696c222c226e6f6465223a226c6f63616c222c22707265765f68617368223a2247454e45534953222c22736571223a317d64c36c76f8e022faf9d5bb1dfd8e0e88e75b105b7f3e892919488d3a2e0ef79b", proof);
    const p = try f.decodeRecoveryProof(a, proof);
    defer p.deinit(a);
    try t.expectEqualStrings(intent.receipt, p.receipt);
    try rejectEnvelopeDamage(proof, .recovery_proof);
}
test "repair binds event identity end length exact receipt and deterministic at" {
    var intent = try makeIntent(false);
    defer a.free(intent.receipt);
    intent.event.id[0] ^= 1;
    try t.expectError(error.Corrupt, f.encodeRepairIntent(a, intent));
    intent.event.id[0] ^= 1;
    intent.previous_end += 1;
    try t.expectError(error.Corrupt, f.encodeRepairIntent(a, intent));
    intent.previous_end -= 1;
    intent.audit_hash[3] ^= 1;
    try t.expectError(error.Corrupt, f.encodeRepairIntent(a, intent));
    intent.audit_hash[3] ^= 1;
    intent.audit_seq = 2;
    try t.expectError(error.Corrupt, f.encodeRepairIntent(a, intent));
    intent.audit_seq = 1;
    intent.at = "2026-11-04T00:00:00Z".*;
    try t.expectError(error.Corrupt, f.encodeRepairIntent(a, intent));
    intent.at = epoch;
    intent.event.bytes_dropped = f.max_json_integer + 1;
    try t.expectError(error.Corrupt, f.makeAudit(a, intent.event, "local", .{}, epoch));
    intent.event.bytes_dropped = 17;
    try t.expectError(error.Corrupt, f.makeAudit(a, intent.event, "local", head, "2026-02-29T00:00:00Z".*));
    try t.expectError(error.Corrupt, f.makeAudit(a, intent.event, "local", head, "2026-11-04T24:00:00Z".*));
    intent.event.node = "peer";
    const audit = try f.makeAudit(a, intent.event, "local", head, "2024-02-29T12:34:56Z".*);
    defer audit.deinit(a);
    try t.expect(std.mem.indexOf(u8, audit.receipt, "\"prev_hash\":\"1111111111111111") != null);
    try t.expect(std.mem.endsWith(u8, audit.receipt, "\"seq\":2}"));
}
test "crash-state table covers every publication cut with empty stores and multi-roll import" {
    const expected = [_]f.CrashVisibility{ .old, .old, .old, .old, .old, .old, .old, .old_or_whole_new, .whole_new, .whole_new, .whole_new };
    inline for (std.meta.tags(f.PublicationStep), 0..) |step, i| {
        try t.expectEqual(expected[i], f.crashVisibility(step));
        // An operation is published by one COMMIT, not per staged receipt.
        for ([_]u64{ 0, 1, 4096 }) |old_head| {
            const new_head = old_head + 9000;
            const visible: [2]u64 = switch (f.crashVisibility(step)) {
                .old => .{ old_head, old_head },
                .old_or_whole_new => .{ old_head, new_head },
                .whole_new => .{ new_head, new_head },
            };
            for (visible) |seq| try t.expect(seq == old_head or seq == new_head);
        }
    }
    // An import changes head/generation while a checkpoint was prepared.
    const before = f.Commit{ .store_id = uuid, .node = "local", .generation = 1, .head = .{}, .index = .{} };
    var after = before;
    after.generation = 2;
    after.head = head;
    try t.expect(f.checkpointMatches(before, before));
    try t.expect(!f.checkpointMatches(before, after));
    after = before;
    after.head = head;
    try t.expect(!f.checkpointMatches(before, after));
    after = before;
    after.node = "peer";
    try t.expect(!f.checkpointMatches(before, after));
    after = before;
    after.store_id = .{2} ** 16;
    try t.expect(!f.checkpointMatches(before, after));
}
test "fault seam is action based and counters are isolated per run" {
    var first = f.Counters{};
    const second = f.Counters{};
    first.frame_reads += 1;
    try t.expectEqual(@as(u64, 0), second.frame_reads);
    const Hook = struct {
        fn visit(ctx: *anyopaque, point: f.FaultPoint, ordinal: u64) f.FaultAction {
            const count: *u64 = @ptrCast(@alignCast(ctx));
            count.* += 1;
            return if (point == .metadata_rename and ordinal == 2) .rename_failure else .proceed;
        }
    };
    var calls: u64 = 0;
    const hook = f.FaultHook{ .context = &calls, .visit = Hook.visit };
    inline for (std.meta.tags(f.FaultPoint)) |point| {
        _ = hook.visit(hook.context, point, 1);
    }
    try t.expectEqual(@as(u64, std.meta.tags(f.FaultPoint).len), calls);
    try t.expectEqual(f.FaultAction.rename_failure, hook.visit(hook.context, .metadata_rename, 2));
}
fn allocationRoundTrip(allocator: std.mem.Allocator) !void {
    const bytes = try f.encodeCommit(allocator, .{ .store_id = uuid, .node = "local", .generation = 1, .head = .{}, .index = .{} });
    defer allocator.free(bytes);
    const value = try f.decodeCommit(allocator, bytes);
    defer value.deinit(allocator);
    const intent = try makeIntent(true);
    defer a.free(intent.receipt);
    const repair = try f.encodeRepairIntent(allocator, intent);
    defer allocator.free(repair);
    const decoded = try f.decodeRepairIntent(allocator, repair);
    defer decoded.deinit(allocator);
}
test "allocation failure sweep frees partial decoded slices" {
    try std.testing.checkAllAllocationFailures(a, allocationRoundTrip, .{});
}

test "scan rows exact little-endian lengths and proof keys big-endian ordering" {
    const bytes = try f.encodeScanRow(a, .{ .key = "node", .value = "" });
    defer a.free(bytes);
    try expectHex("040000006e6f646500000000", bytes);
    const row = try f.decodeScanRow(a, bytes);
    defer row.deinit(a);
    try t.expectEqualStrings("node", row.key);
    try t.expectEqual(@as(usize, 0), row.value.len);
    for (0..bytes.len) |n| try t.expectError(error.Corrupt, f.decodeScanRow(a, bytes[0..n]));
    const key255 = try f.proofScanKey(255);
    const key256 = try f.proofScanKey(256);
    try expectHex("0000000000000100", &key256);
    try t.expect(std.mem.order(u8, &key255, &key256) == .lt);
    try t.expectError(error.Corrupt, f.proofScanKey(0));
    try t.expectError(error.Corrupt, f.proofScanKey(std.math.maxInt(u64)));
    std.mem.writeInt(u32, bytes[0..4], std.math.maxInt(u32), .little);
    try t.expectError(error.Corrupt, f.decodeScanRow(a, bytes));
}
test "checksummed recovery proof still requires exact canonical torn_tail receipt" {
    const intent = try makeIntent(true);
    defer a.free(intent.receipt);
    const proof = f.RecoveryProof{ .event_id = intent.event.id, .predecessor = f.genesis, .receipt = "{}" };
    try t.expectError(error.Corrupt, f.encodeRecoveryProof(a, proof));
    const payload = try std.mem.concat(a, u8, &.{ &intent.event.id, &f.genesis, &.{ 2, 0, 0, 0 }, "{}" });
    defer a.free(payload);
    const invalid = try f.encodeEnvelope(a, .recovery_proof, payload);
    defer a.free(invalid);
    try t.expectError(error.Corrupt, f.decodeRecoveryProof(a, invalid));
    const good = try f.encodeRecoveryProof(a, .{ .event_id = intent.event.id, .predecessor = f.genesis, .receipt = intent.receipt });
    defer a.free(good);
    const good_payload = try f.decodeEnvelope(good, .recovery_proof);
    for (0..good_payload.len) |n| {
        const wrapped = try f.encodeEnvelope(a, .recovery_proof, good_payload[0..n]);
        defer a.free(wrapped);
        try t.expectError(error.Corrupt, f.decodeRecoveryProof(a, wrapped));
    }
}
test "index page address is domain separated and bounded" {
    const page = try f.encodeEnvelope(a, .index_page, "fixture");
    defer a.free(page);
    const address = try f.indexPageDigest(page);
    try t.expect(!std.mem.eql(u8, &address, &digest(page)));
    const large = try a.alloc(u8, f.index_page_bytes);
    defer a.free(large);
    @memset(large, 0);
    const too_large = try f.encodeEnvelope(a, .index_page, large);
    defer a.free(too_large);
    try t.expectError(error.Corrupt, f.indexPageDigest(too_large));
}

test "repair cuts require durable intent and settlement; retry is exact and deduplicated" {
    const truncate_ok = [_]bool{ false, false, true, true, true, true, true, true, true, true, true, true };
    const audit_possible = [_]bool{ false, false, false, false, false, false, false, true, true, true, true, true };
    inline for (std.meta.tags(f.RepairStep), 0..) |step, i| {
        const cut = f.repairCut(step);
        try t.expectEqual(truncate_ok[i], cut.truncation_allowed);
        try t.expectEqual(audit_possible[i], cut.audit_may_be_committed);
        try t.expectEqual(i == 11, cut.admit_users);
    }
    const intent = try makeIntent(true);
    defer a.free(intent.receipt);
    try t.expectEqual(f.AuditRetry.append_exact_target, f.auditRetry(intent, 0, f.genesis, ""));
    try t.expectEqual(f.AuditRetry.settle_without_append, f.auditRetry(intent, 1, intent.audit_hash, intent.receipt));
    try t.expectEqual(f.AuditRetry.conflict, f.auditRetry(intent, 1, nonempty_hash, intent.receipt));
    try t.expectEqual(f.AuditRetry.conflict, f.auditRetry(intent, 1, intent.audit_hash, "changed body"));
    // Pass the target's sequence/read result, not a later head, to settle it.
    try t.expectEqual(f.AuditRetry.conflict, f.auditRetry(intent, 2, intent.audit_hash, intent.receipt));
}

test "all metadata envelope domains have independent golden checksum fixtures" {
    const expected = [_][]const u8{
        "315e2c60c24112b6015ef0ede4c211fd8897a31b944da2f18521b583037ae31f",
        "f6a90dda5b3cf4492f506b8b80a6d2ecac63206daf5878dd78bcb5116b181a47",
        "5b77f61dc3e1a3853b135fb52b058dbfadb70e59a6bc6947f63a430e27cf6647",
        "655fadae195c7b80c37249f2e2b127f734ac5f9e2608c1eb1bf804e2e35b0464",
        "d91089afaa5be1360f97cd9b4cb108362d0d1be46e66c7c5062e193f075c832c",
        "531154c5744c1ffea6ad153bae5a6ee183ec105e41d54aade828b8af6b095258",
        "26c0131fa38cb2ad2acc8eca6a693fe05b2f6d6cdac5067719189f5fc664b1e5",
        "3aae5906289b566c39a6df19c637527c5f7524e4e962e6280829af5197da2518",
        "1f4897be43648b015b78da230ba43f8cbcc1e88d14e734dc881d700c9dd6a893",
        "4fb1982ea1db7924ff8d8c84e86b2934ac6a6eac62de746fd10cb9117af4d5fc",
    };
    inline for (std.meta.tags(f.Kind), 0..) |kind, i| {
        const bytes = try f.encodeEnvelope(a, kind, "fixture");
        defer a.free(bytes);
        try expectHex(expected[i], bytes[bytes.len - 32 ..]);
        try t.expectEqualStrings("fixture", try f.decodeEnvelope(bytes, kind));
    }
}

test "nonempty local predecessor fixes same-node and imported-node audit bytes and at" {
    const expected = [_][]const u8{
        "{\"at\":\"2026-11-04T12:34:56Z\",\"body\":{\"bytes_dropped\":17,\"segment\":\"log/local/seg-000001.log\",\"seq\":1},\"hash\":\"dbb7322eed8ee1c05c2498a5e8569cdec61f16eff2c66c8332fca661126d9f67\",\"kind\":\"torn_tail\",\"node\":\"local\",\"prev_hash\":\"1111111111111111111111111111111111111111111111111111111111111111\",\"seq\":2}",
        "{\"at\":\"2026-11-04T12:34:56Z\",\"body\":{\"bytes_dropped\":17,\"segment\":\"log/peer/seg-000003.log\",\"seq\":2},\"hash\":\"7581f0a6bca56b691bb45da457a23f769ad889522bb6c0d53b7edbc8d95da96e\",\"kind\":\"torn_tail\",\"node\":\"local\",\"prev_hash\":\"1111111111111111111111111111111111111111111111111111111111111111\",\"seq\":2}",
    };
    for (expected, 0..) |receipt, i| {
        const peer = i == 1;
        const good: f.Boundary = if (peer) .{ .seq = 2, .hash = .{ 0x12, 0x20 } ++ .{0x22} ** 32, .segment = 3, .end = 512 } else head;
        const event = f.RecoveryEvent{ .id = .{0} ** 32, .node = if (peer) "peer" else "local", .segment = good.segment, .last_good = good, .bytes_dropped = 17 };
        const audit = try f.makeAudit(a, event, "local", head, "2026-11-04T12:34:56Z".*);
        defer audit.deinit(a);
        try t.expectEqualStrings(receipt, audit.receipt);
        const proof = try f.encodeRecoveryProof(a, .{ .event_id = .{1} ** 32, .predecessor = head.hash, .receipt = audit.receipt });
        defer a.free(proof);
        const decoded = try f.decodeRecoveryProof(a, proof);
        defer decoded.deinit(a);
        try t.expectEqualStrings(receipt, decoded.receipt);
    }
}

const PlanFixture = struct {
    entries: [3]f.PlannedRepair = undefined,
    count: usize = 0,
    const base: f.Boundary = .{ .seq = 1, .hash = nonempty_hash, .segment = 1, .end = 175 };
    const at = "2026-11-04T12:34:56Z".*;
    const Shape = enum { mixed, empty_rolls, interrupted_import };

    fn init(shape: Shape) !PlanFixture {
        var result = PlanFixture{};
        errdefer result.deinit();
        const count: usize = if (shape == .interrupted_import) 3 else 2;
        for (0..count) |i| {
            const node: []const u8 = switch (shape) {
                .mixed => if (i == 0) "a" else "local",
                .empty_rolls => "local",
                .interrupted_import => "peer",
            };
            var good = base;
            if (!std.mem.eql(u8, node, "local")) good.hash[2] = 0x22;
            const previous_end: u64 = switch (shape) {
                .mixed => 176,
                .empty_rolls => 0,
                .interrupted_import => 175,
            };
            var event = f.RecoveryEvent{
                .id = undefined,
                .node = node,
                .segment = if (shape == .mixed) 1 else @intCast(i + 2),
                .last_good = good,
                .bytes_dropped = if (shape == .mixed) 1 else previous_end,
            };
            event.id = try f.eventId(uuid, event, previous_end);
            const pred = if (i == 0) base else result.entries[i - 1].target;
            const audit = try f.makeAudit(a, event, "local", pred, at);
            const intent = f.RepairIntent{ .store_id = uuid, .event = event, .previous_end = previous_end, .local_node = "local", .predecessor = pred, .at = at, .audit_seq = pred.seq + 1, .audit_hash = audit.hash, .receipt = audit.receipt };
            result.entries[i] = .{ .intent = intent, .target = undefined };
            result.count += 1;
            // Exercise both same-segment and rolled audit dependency boundaries.
            result.entries[i].target = try f.auditTarget(intent, shape == .empty_rolls);
        }
        return result;
    }
    fn plan(self: *const PlanFixture) f.RepairPlan {
        return .{ .entries = self.entries[0..self.count] };
    }
    fn deinit(self: PlanFixture) void {
        for (self.entries[0..self.count]) |entry| a.free(entry.intent.receipt);
    }
};

fn checkPlan(fixture: *const PlanFixture) !void {
    const bytes = try f.encodeRepairPlan(a, fixture.plan());
    defer a.free(bytes);
    const decoded = try f.decodeRepairPlan(a, bytes);
    defer decoded.deinit(a);
    try t.expectEqual(fixture.count, decoded.entries.len);
    const roundtrip = try f.encodeRepairPlan(a, decoded);
    defer a.free(roundtrip);
    try t.expectEqualSlices(u8, bytes, roundtrip);
    var anchors: [3]f.RepairAnchor = undefined;
    var count: usize = 0;
    for (decoded.entries, 0..) |entry, i| {
        const v = entry.intent;
        try t.expectEqualStrings(fixture.entries[i].intent.receipt, v.receipt);
        try t.expect(@intFromPtr(v.receipt.ptr) != @intFromPtr(fixture.entries[i].intent.receipt.ptr));
        try t.expectEqual(@as(u64, i + 2), v.audit_seq);
        try t.expectEqualSlices(u8, &PlanFixture.at, &v.at);
        if (i == 0 or !std.mem.eql(u8, v.event.node, decoded.entries[i - 1].intent.event.node)) {
            anchors[count] = .{ .node = v.event.node, .boundary = v.event.last_good };
            count += 1;
        }
        // Repeated restarts at every committed prefix reuse the same targets.
        for (0..4) |_| {
            try t.expectEqual(f.AuditRetry.append_exact_target, f.auditRetry(v, v.predecessor.seq, v.predecessor.hash, ""));
            try t.expectEqual(f.AuditRetry.settle_without_append, f.auditRetry(v, v.audit_seq, v.audit_hash, v.receipt));
            try t.expectEqual(f.AuditRetry.conflict, f.auditRetry(v, v.audit_seq, v.audit_hash, "forged"));
        }
        const proof = try f.encodeRecoveryProof(a, .{ .event_id = v.event.id, .predecessor = v.predecessor.hash, .receipt = v.receipt });
        defer a.free(proof);
        const p = try f.decodeRecoveryProof(a, proof);
        defer p.deinit(a);
        try t.expectEqualStrings(v.receipt, p.receipt);
    }
    try f.requireRepairPlanAnchors(a, decoded, .{ .store_id = uuid, .node = "local" }, PlanFixture.base, PlanFixture.at, anchors[0..count]);
    try t.expectError(error.Corrupt, f.requireRepairPlanAnchors(a, decoded, .{ .store_id = uuid, .node = "local" }, head, PlanFixture.at, anchors[0..count]));
    try t.expectError(error.Corrupt, f.requireRepairPlanAnchors(a, decoded, .{ .store_id = uuid, .node = "local" }, PlanFixture.base, epoch, anchors[0..count]));
    try t.expectError(error.IdentityMismatch, f.requireRepairPlanAnchors(a, decoded, .{ .store_id = .{2} ** 16, .node = "local" }, PlanFixture.base, PlanFixture.at, anchors[0..count]));
    try t.expectError(error.Corrupt, f.requireRepairPlanAnchors(a, decoded, .{ .store_id = uuid, .node = "local" }, PlanFixture.base, PlanFixture.at, &.{}));
    anchors[0].boundary.hash[2] ^= 1;
    try t.expectError(error.Corrupt, f.requireRepairPlanAnchors(a, decoded, .{ .store_id = uuid, .node = "local" }, PlanFixture.base, PlanFixture.at, anchors[0..count]));
}

test "R-01c one plan covers peer a then local simultaneous one-byte tails" {
    var fixture = try PlanFixture.init(.mixed);
    defer fixture.deinit();
    try checkPlan(&fixture);
    try t.expectEqualStrings("a", fixture.entries[0].intent.event.node);
    try t.expectEqualStrings("local", fixture.entries[1].intent.event.node);
    try t.expectEqual(@as(u64, 416), fixture.entries[0].target.end);
    try t.expectEqual(@as(u64, 661), fixture.entries[1].target.end);
    const local = fixture.entries[1].intent;
    try t.expectEqual(@as(u64, 175), local.event.last_good.end);
    try t.expectEqual(@as(u64, 176), local.previous_end);
    try t.expectEqual(@as(u64, 1), local.event.bytes_dropped);
    try t.expectEqual(@as(u64, 2), local.predecessor.seq);
    // A detached later local event is not standalone deletion authority.
    try t.expectError(error.Corrupt, f.encodeRepairIntent(a, local));
}

test "R-01c two local empty rolls retain original boundary and distinct slots" {
    var fixture = try PlanFixture.init(.empty_rolls);
    defer fixture.deinit();
    try checkPlan(&fixture);
    for (fixture.plan().entries, 0..) |entry, i| {
        try t.expect(f.sameBoundary(PlanFixture.base, entry.intent.event.last_good));
        try t.expectEqual(@as(u64, 0), entry.intent.event.bytes_dropped);
        try t.expectEqual(@as(u32, @intCast(i + 2)), entry.intent.event.segment);
        try t.expectEqual(@as(u32, @intCast(i + 2)), entry.target.segment);
    }
}

test "R-01c interrupted three-roll import reserves all per-segment audits" {
    var fixture = try PlanFixture.init(.interrupted_import);
    defer fixture.deinit();
    try checkPlan(&fixture);
    for (fixture.plan().entries, 0..) |entry, i| {
        try t.expectEqualStrings("peer", entry.intent.event.node);
        try t.expectEqual(@as(u64, 1), entry.intent.event.last_good.seq);
        try t.expectEqual(@as(u64, 175), entry.intent.event.bytes_dropped);
        try t.expectEqual(@as(u32, @intCast(i + 2)), entry.intent.event.segment);
    }
}

test "R-01c plan checksum lengths ordering dependencies and targets refuse mutation" {
    var fixture = try PlanFixture.init(.mixed);
    defer fixture.deinit();
    const bytes = try f.encodeRepairPlan(a, fixture.plan());
    defer a.free(bytes);
    try rejectEnvelopeDamage(bytes, .repair_plan);
    const payload = try f.decodeEnvelope(bytes, .repair_plan);
    for (0..payload.len) |n| {
        const wrapped = try f.encodeEnvelope(a, .repair_plan, payload[0..n]);
        defer a.free(wrapped);
        try t.expectError(error.Corrupt, f.decodeRepairPlan(a, wrapped));
    }
    // Recompute the outer checksum: structural checks must still refuse.
    // All bytes in these fixed-field regions, not merely sampled mutations.
    var record_start: usize = 24;
    for (fixture.plan().entries) |entry| {
        const length = std.mem.readInt(u32, bytes[record_start - 4 ..][0..4], .little);
        const node_len = entry.intent.event.node.len;
        const local_len = entry.intent.local_node.len;
        const pred_start = record_start + 16 + 32 + 1 + node_len + 4 + 54 + 8 + 8 + 1 + local_len;
        const receipt_start = pred_start + 54 + 20 + 8 + 34 + 4;
        const ranges = [_][2]usize{
            .{ record_start, record_start + 16 + 32 }, // UUID, event id
            .{ record_start + 49 + node_len, pred_start }, // segment, good, lengths, local
            .{ pred_start, receipt_start }, // dependency, at, seq/hash, length
            .{ receipt_start, record_start + length + 54 }, // receipt, settled, target
        };
        for (ranges) |range| for (range[0]..range[1]) |offset| {
            bytes[offset] ^= 0x01;
            rechecksum(bytes);
            // A full plan's settled state must agree across entries.
            try t.expectError(error.Corrupt, decodePlanCorrupt(bytes));
            bytes[offset] ^= 0x01;
        };
        record_start += length + 54 + 4;
    }
    rechecksum(bytes);
    for ([_]usize{ 16, 17, 18, 19, 20, 21, 22, 23 }) |offset| {
        bytes[offset] ^= 0x80;
        rechecksum(bytes);
        try t.expectError(error.Corrupt, f.decodeRepairPlan(a, bytes));
        bytes[offset] ^= 0x80;
    }
    var reversed = [_]f.PlannedRepair{ fixture.entries[1], fixture.entries[0] };
    try t.expectError(error.Corrupt, f.encodeRepairPlan(a, .{ .entries = &reversed }));
    const duplicate = [_]f.PlannedRepair{ fixture.entries[0], fixture.entries[0] };
    try t.expectError(error.Corrupt, f.encodeRepairPlan(a, .{ .entries = &duplicate }));
    try t.expectError(error.Corrupt, f.encodeRepairPlan(a, .{ .entries = &.{} }));
}

// Normalize identity mismatch for the exhaustive byte mutation oracle.
fn decodePlanCorrupt(bytes: []const u8) !void {
    const plan = f.decodeRepairPlan(a, bytes) catch |err| switch (err) {
        error.IdentityMismatch => return error.Corrupt,
        else => return err,
    };
    defer plan.deinit(a);
}

fn planAllocationRoundTrip(allocator: std.mem.Allocator) !void {
    var fixture = try PlanFixture.init(.mixed);
    defer fixture.deinit();
    const bytes = try f.encodeRepairPlan(allocator, fixture.plan());
    defer allocator.free(bytes);
    const plan = try f.decodeRepairPlan(allocator, bytes);
    defer plan.deinit(allocator);
}
test "R-01c plan allocation failures free every partially owned event" {
    try t.checkAllAllocationFailures(a, planAllocationRoundTrip, .{});
}

// Re-sign a malicious plan, so refusals below cannot rely on stale hashes.
fn rebuildPlan(fixture: *PlanFixture) !void {
    for (fixture.entries[0..fixture.count], 0..) |*entry, i| {
        var v = &entry.intent;
        if (i > 0) v.predecessor = fixture.entries[i - 1].target;
        v.audit_seq = v.predecessor.seq + 1;
        v.event.id = try f.eventId(v.store_id, v.event, v.previous_end);
        const audit = try f.makeAudit(a, v.event, v.local_node, v.predecessor, v.at);
        a.free(v.receipt);
        v.receipt = audit.receipt;
        v.audit_hash = audit.hash;
        entry.target = try f.auditTarget(v.*, false);
    }
}

test "R-01c self-consistent forgeries cannot change order original anchors or at" {
    {
        var fixture = try PlanFixture.init(.interrupted_import);
        defer fixture.deinit();
        fixture.entries[1].intent.event.segment = 2; // duplicate after re-sign
        try rebuildPlan(&fixture);
        try t.expectError(error.Corrupt, f.encodeRepairPlan(a, fixture.plan()));
        fixture.entries[1].intent.event.segment = 1; // descending after re-sign
        fixture.entries[1].intent.previous_end = 350;
        try rebuildPlan(&fixture);
        try t.expectError(error.Corrupt, f.encodeRepairPlan(a, fixture.plan()));
    }
    {
        var fixture = try PlanFixture.init(.mixed);
        defer fixture.deinit();
        // Reverse nodes while keeping a coherent, newly signed audit chain.
        fixture.entries[0].intent.event.node = "local";
        fixture.entries[0].intent.event.last_good = PlanFixture.base;
        fixture.entries[1].intent.event.node = "a";
        try rebuildPlan(&fixture);
        try t.expectError(error.Corrupt, f.encodeRepairPlan(a, fixture.plan()));
    }
    {
        var fixture = try PlanFixture.init(.empty_rolls);
        defer fixture.deinit();
        // The second local event is rebound to a reserved audit, not original
        // history. Even with a new id, exact counts and canonical receipt, refuse.
        try rebuildPlan(&fixture);
        fixture.entries[1].intent.event.last_good = fixture.entries[0].target;
        try rebuildPlan(&fixture);
        try t.expectError(error.Corrupt, f.encodeRepairPlan(a, fixture.plan()));
    }
    {
        var fixture = try PlanFixture.init(.interrupted_import);
        defer fixture.deinit();
        fixture.entries[1].intent.event.last_good.hash[2] ^= 1;
        try rebuildPlan(&fixture);
        try t.expectError(error.Corrupt, f.encodeRepairPlan(a, fixture.plan()));
    }
    {
        var fixture = try PlanFixture.init(.mixed);
        defer fixture.deinit();
        const anchors = [_]f.RepairAnchor{
            .{ .node = "a", .boundary = fixture.entries[0].intent.event.last_good },
            .{ .node = "local", .boundary = PlanFixture.base },
        };
        for (fixture.entries[0..fixture.count]) |*entry| entry.intent.at = "2026-11-05T00:00:00Z".*;
        try rebuildPlan(&fixture);
        // A valid checksum cannot attest to historical at; anchored preflight can.
        const bytes = try f.encodeRepairPlan(a, fixture.plan());
        defer a.free(bytes);
        const decoded = try f.decodeRepairPlan(a, bytes);
        defer decoded.deinit(a);
        try t.expectError(error.Corrupt, f.requireRepairPlanAnchors(a, decoded, .{ .store_id = uuid, .node = "local" }, PlanFixture.base, PlanFixture.at, &anchors));
        for (fixture.entries[0..fixture.count]) |*entry| entry.intent.at = PlanFixture.at;
        fixture.entries[0].intent.event.last_good.hash[2] ^= 1;
        try rebuildPlan(&fixture);
        try t.expectError(error.Corrupt, f.requireRepairPlanAnchors(a, fixture.plan(), .{ .store_id = uuid, .node = "local" }, PlanFixture.base, PlanFixture.at, &anchors));
    }
}

test "R-01c empty local epoch multiroll plan settlement and bounded refusal" {
    var fixture = try PlanFixture.init(.empty_rolls);
    defer fixture.deinit();
    for (fixture.entries[0..fixture.count]) |*entry| {
        entry.intent.event.last_good = .{};
        entry.intent.predecessor = .{};
        entry.intent.at = epoch;
    }
    try rebuildPlan(&fixture);
    const bytes = try f.encodeRepairPlan(a, fixture.plan());
    defer a.free(bytes);
    const decoded = try f.decodeRepairPlan(a, bytes);
    defer decoded.deinit(a);
    for (decoded.entries, 0..) |entry, i| {
        try t.expectEqual(@as(u64, i + 1), entry.intent.audit_seq);
        try t.expectEqual(@as(u64, 0), entry.intent.event.last_good.seq);
        try t.expectEqualSlices(u8, &epoch, &entry.intent.at);
        const proof = try f.encodeRecoveryProof(a, .{ .event_id = entry.intent.event.id, .predecessor = entry.intent.predecessor.hash, .receipt = entry.intent.receipt });
        a.free(proof);
    }
    for (fixture.entries[0..fixture.count]) |*entry| entry.intent.settled = true;
    const settled = try f.encodeRepairPlan(a, fixture.plan());
    defer a.free(settled);
    const done = try f.decodeRepairPlan(a, settled);
    defer done.deinit(a);
    for (done.entries) |entry| try t.expect(entry.intent.settled);
    var too_many: [f.max_repair_events + 1]f.PlannedRepair = undefined;
    try t.expectError(error.Corrupt, f.encodeRepairPlan(a, .{ .entries = &too_many }));
    // A structurally valid count can still exceed the unchanged envelope cap.
    var entries: [f.max_repair_events]f.PlannedRepair = undefined;
    var owned: usize = 0;
    defer for (entries[0..owned]) |entry| a.free(entry.intent.receipt);
    for (&entries, 0..) |*entry, i| {
        var v = fixture.entries[0].intent;
        v.event.segment = @intCast(i + 2);
        v.event.id = try f.eventId(uuid, v.event, 0);
        v.predecessor = if (i == 0) .{} else entries[i - 1].target;
        v.audit_seq = v.predecessor.seq + 1;
        const audit = try f.makeAudit(a, v.event, "local", v.predecessor, epoch);
        v.receipt = audit.receipt;
        v.audit_hash = audit.hash;
        entry.* = .{ .intent = v, .target = try f.auditTarget(v, false) };
        owned += 1;
    }
    try t.expectError(error.LengthOverflow, f.encodeRepairPlan(a, .{ .entries = &entries }));
}

const rosetta_pin: f.Address = .{ 0x12, 0x20 } ++ .{0x11} ** 32 ++ .{ 0, 0 };
const decoder_pin: f.Address = .{ 0x1e, 0x20 } ++ .{0x22} ** 32 ++ .{ 0, 0 };
const extended_format_hex = "5247525630303032020001005f0000000101010101010101010101010101010101056c6f63616c1220111111111111111111111111111111111111111111111111111111111111111100001e2022222222222222222222222222222222222222222222222222222222222222220000b8dc2cc3866083e282538ad74705a735b0b8c323a35a1688e8112a8c8de25186";

test "R-01d FORMAT extension full golden bytes and exact optional pair" {
    const bytes = try f.encodeFormat(a, .{ .store_id = uuid, .node = "local", .rosetta = rosetta_pin, .decoder = decoder_pin });
    defer a.free(bytes);
    try expectHex(extended_format_hex, bytes);
    const decoded = try f.decodeFormat(a, bytes);
    defer decoded.deinit(a);
    try t.expectEqualStrings("local", decoded.node);
    try t.expectEqualSlices(u8, &rosetta_pin, &decoded.rosetta.?);
    try t.expectEqualSlices(u8, &decoder_pin, &decoded.decoder.?);
    const again = try f.encodeFormat(a, decoded);
    defer a.free(again);
    try t.expectEqualSlices(u8, bytes, again);
    try rejectEnvelopeDamage(bytes, .format);
    const legacy = try f.encodeFormat(a, .{ .store_id = uuid, .node = "local" });
    defer a.free(legacy);
    const old = try f.decodeFormat(a, legacy);
    defer old.deinit(a);
    try t.expect(old.rosetta == null and old.decoder == null);
    try t.expectEqual(legacy.len + 72, bytes.len);
    try t.expectEqualSlices(u8, legacy[16 .. legacy.len - 32], bytes[16..39]);
    try t.expectError(error.Corrupt, f.encodeFormat(a, .{ .store_id = uuid, .node = "local", .rosetta = rosetta_pin }));
    try t.expectError(error.Corrupt, f.encodeFormat(a, .{ .store_id = uuid, .node = "local", .decoder = decoder_pin }));
    const payload = try f.decodeEnvelope(bytes, .format);
    // Checksum-valid partial extensions (including one whole pin) refuse.
    for (24..payload.len) |len| {
        const partial = try f.encodeEnvelope(a, .format, payload[0..len]);
        defer a.free(partial);
        try t.expectError(error.Corrupt, f.decodeFormat(a, partial));
    }
}

test "R-01d FORMAT refuses padding digest length and trailing extension bytes" {
    const bytes = try f.encodeFormat(a, .{ .store_id = uuid, .node = "local", .rosetta = rosetta_pin, .decoder = decoder_pin });
    defer a.free(bytes);
    for ([_]usize{ 40, 73, 74, 76, 109, 110 }) |offset| {
        const previous = bytes[offset];
        bytes[offset] = if (offset == 40 or offset == 76) 35 else 1;
        rechecksum(bytes);
        try t.expectError(error.Corrupt, f.decodeFormat(a, bytes));
        bytes[offset] = previous;
    }
    rechecksum(bytes);
    const p = try f.decodeEnvelope(bytes, .format);
    var extended: [96]u8 = undefined;
    @memcpy(extended[0..95], p);
    extended[95] = 0;
    const trailing = try f.encodeEnvelope(a, .format, &extended);
    defer a.free(trailing);
    try t.expectError(error.Corrupt, f.decodeFormat(a, trailing));
    var unknown = rosetta_pin;
    unknown[0] = 0x99;
    try f.validateAddress(unknown); // no algorithm whitelist in the slot codec
    unknown[1] = 0;
    try t.expectError(error.Corrupt, f.validateAddress(unknown));
    unknown = .{ 0x99, 34 } ++ .{0xff} ** 34;
    try f.validateAddress(unknown);
}

test "R-01d kinds 11 through 20 and kind-12 frozen envelope fixture" {
    const expected = [_]f.Kind{ f.Kind.commit_slot, f.Kind.chunk_root, f.Kind.rosetta, f.Kind.decoder, f.Kind.shape, f.Kind.grant, f.Kind.witness, f.Kind.pipe_decl, f.Kind.span, f.Kind.rollup };
    try t.expectEqual(@as(usize, 20), f.kind_grammars.len);
    for (expected, 11..) |kind, code| try t.expectEqual(@as(u16, @intCast(code)), @intFromEnum(kind));
    for (f.kind_grammars, 1..) |entry, code| try t.expectEqual(@as(u16, @intCast(code)), @intFromEnum(entry.kind));
    const fixture_hex = "524752563030303202000c004b00000001010101010101010101010101010101010000000000000000161e20af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f326200000008000000000000000000000009a419ba1f349b2b92da6979263fb26ad875aa7e18e6304fe76211248980aaef";
    var fixture: [fixture_hex.len / 2]u8 = undefined;
    _ = try std.fmt.hexToBytes(&fixture, fixture_hex);
    const bytes = try f.encodeEnvelope(a, f.Kind.chunk_root, fixture[16 .. fixture.len - 32]);
    defer a.free(bytes);
    try t.expectEqualSlices(u8, &fixture, bytes);
    try rejectEnvelopeDamage(bytes, f.Kind.chunk_root);
    const slot = try f.encodeCommitSlot(a, .{ .store_id = uuid, .node = "local", .generation = 1, .head = .{}, .index = .{} });
    defer a.free(slot);
    try expectHex("1f943eac34a2f9eecc341cd4af305f5757b32dc7940a5f48f95027abd5c85cb6", slot[slot.len - 32 ..]);
}

test "R-01d Rosetta envelope UTF-8 full fixture size limit and cross-kind refusal" {
    const bytes = try f.encodeRosetta(a, "Rosetta\n");
    defer a.free(bytes);
    try expectHex("524752563030303202000d0008000000526f73657474610ac3f803d9534ffc6e4599e380457c6c82b27513a7b6c18bbee2cc67b9da444275", bytes);
    const text = try f.decodeRosetta(a, bytes);
    defer a.free(text);
    try t.expectEqualStrings("Rosetta\n", text);
    try rejectEnvelopeDamage(bytes, f.Kind.rosetta);
    try t.expectError(error.Corrupt, f.decodeDecoderEnvelope(bytes));
    try t.expectError(error.Corrupt, f.encodeRosetta(a, "\xff"));
    const invalid = try f.encodeEnvelope(a, f.Kind.rosetta, "\xc0\x80");
    defer a.free(invalid);
    try t.expectError(error.Corrupt, f.decodeRosetta(a, invalid));
    const large = try a.alloc(u8, f.max_payload + 1);
    defer a.free(large);
    @memset(large, 'a');
    const max = try f.encodeRosetta(a, large[0..f.max_payload]);
    defer a.free(max);
    const decoded = try f.decodeRosetta(a, max);
    defer a.free(decoded);
    try t.expectEqual(@as(usize, f.max_payload), decoded.len);
    try t.expectError(error.LengthOverflow, f.encodeRosetta(a, large));
}

fn extensionAllocationRoundTrip(allocator: std.mem.Allocator) !void {
    const bytes = try f.encodeFormat(allocator, .{ .store_id = uuid, .node = "local", .rosetta = rosetta_pin, .decoder = decoder_pin });
    defer allocator.free(bytes);
    const decoded = try f.decodeFormat(allocator, bytes);
    defer decoded.deinit(allocator);
    const envelope = try f.encodeRosetta(allocator, "UTF-8: \xc3\xa9\n");
    defer allocator.free(envelope);
    const page = try f.decodeRosetta(allocator, envelope);
    defer allocator.free(page);
}
test "R-01d extension and Rosetta allocation failures retain no ownership" {
    try t.checkAllAllocationFailures(a, extensionAllocationRoundTrip, .{});
}
