const std = @import("std");
const records = @import("rural").economy_records;
const a = std.testing.allocator;
const iid = "11111111111111111111111111111111";
fn fixture() !records.Record {
    var r = try records.init();
    _ = try r.intents.reserve(&r.book, 2, iid, "fixture-a", "fixture-issuer", 800);
    r.bindings[0] = .{ .intent_id = iid, .principal = "fixture-a", .mandate_id = .{1} ** 16, .mandate_revision = 1, .compass_id = .{2} ** 16, .compass_revision = 1, .session_id = .{3} ** 16 };
    r.binding_count = 1;
    _ = try r.intents.capture(&r.book, 2, "22222222222222222222222222222222", iid, 250);
    _ = try r.intents.release(&r.book, 2, "33333333333333333333333333333333", iid, 550);
    return r;
}
test "wallet genesis and partial capture terminal release survive owned roundtrip" {
    var arena = std.heap.ArenaAllocator.init(a);
    defer arena.deinit();
    const initial = try records.init();
    try records.validate(&initial);
    const bytes = try records.encode(a, try fixture());
    const decoded = try records.decode(arena.allocator(), bytes);
    a.free(bytes);
    try std.testing.expectEqual(@as(i64, 750), decoded.book.accounts[1].balance);
    try std.testing.expectEqual(@as(i64, 0), decoded.book.accounts[1].held);
    try std.testing.expectEqual(.cancelled, decoded.intents.intents[0].status);
    try std.testing.expectEqual(.pending, decoded.intents.receipts[0].status);
    try std.testing.expectEqualStrings(iid, decoded.bindings[0].intent_id);
}
test "wallet rejects inconsistent balances holds identities and orphan effects" {
    var r = try fixture();
    r.book.accounts[1].balance += 1;
    try std.testing.expectError(error.InvalidWalletRecord, records.validate(&r));
    r = try fixture();
    r.book.accounts[1].held = 1;
    try std.testing.expectError(error.InvalidWalletRecord, records.validate(&r));
    r = try fixture();
    r.binding_count = 0;
    try std.testing.expectError(error.InvalidWalletRecord, records.validate(&r));
    r = try fixture();
    r.bindings[0].principal = "fixture-b";
    try std.testing.expectError(error.InvalidWalletRecord, records.validate(&r));
    r = try fixture();
    r.intents.receipt_count = 1;
    try std.testing.expectError(error.InvalidWalletRecord, records.validate(&r));
    r = try fixture();
    r.book.postings[2].receipt_id = "44444444444444444444444444444444";
    try std.testing.expectError(error.InvalidWalletRecord, records.validate(&r));
    r = try fixture();
    r.intents.intent_count = 33;
    try std.testing.expectError(error.InvalidWalletRecord, records.validate(&r));
    r = try fixture();
    r.intents.intents[0].captured = std.math.maxInt(i64);
    try std.testing.expectError(error.InvalidWalletRecord, records.validate(&r));
}
test "wallet strict wire format keys decimals and bounded input" {
    var arena = std.heap.ArenaAllocator.init(a);
    defer arena.deinit();
    const aa = arena.allocator();
    const bytes = try records.encode(aa, try records.init());
    const wrong = try aa.dupe(u8, bytes);
    const pos = std.mem.indexOf(u8, wrong, "\"format\":\"1\"").?;
    wrong[pos + 10] = '2';
    try std.testing.expectError(error.UnsupportedWalletFormat, records.decode(aa, wrong));
    const duplicate = try std.fmt.allocPrint(aa, "{{\"format\":\"1\",{s}", .{bytes[1..]});
    try std.testing.expectError(error.InvalidWalletRecord, records.decode(aa, duplicate));
    const unknown = try std.fmt.allocPrint(aa, "{{\"extra\":true,{s}", .{bytes[1..]});
    try std.testing.expectError(error.InvalidWalletRecord, records.decode(aa, unknown));
    const revision_at = std.mem.indexOf(u8, bytes, "\"revision\":\"1\"").? + 12;
    const noncanonical = try std.fmt.allocPrint(aa, "{s}0{s}", .{ bytes[0..revision_at], bytes[revision_at..] });
    try std.testing.expectError(error.InvalidWalletRecord, records.decode(aa, noncanonical));
    try std.testing.expectError(error.InvalidWalletRecord, records.decode(aa, "[[[[[[[[[0]]]]]]]]]"));
    const large = try aa.alloc(u8, records.max_bytes + 1);
    @memset(large, ' ');
    try std.testing.expectError(error.InvalidWalletRecord, records.decode(aa, large));
}
fn allocationRun(allocator: std.mem.Allocator) !void {
    var arena = std.heap.ArenaAllocator.init(allocator);
    defer arena.deinit();
    const bytes = try records.encode(allocator, try fixture());
    defer allocator.free(bytes);
    const result = try records.decode(arena.allocator(), bytes);
    try records.validate(&result);
}
test "wallet allocation failures preserve arena ownership" {
    try std.testing.checkAllAllocationFailures(a, allocationRun, .{});
}

test "wallet historical receipt status must describe its original effect" {
    var r = try fixture();
    r.intents.receipts[0].status = .confirmed;
    try std.testing.expectError(error.InvalidWalletRecord, records.validate(&r));
    r = try fixture();
    r.intents.receipts[1].status = .pending;
    try std.testing.expectError(error.InvalidWalletRecord, records.validate(&r));
}

test "wallet unknown and rejection preserve partial captured credit" {
    var r = try records.init();
    _ = try r.intents.reserve(&r.book, 2, iid, "fixture-a", "fixture-issuer", 800);
    r.bindings[0] = .{ .intent_id = iid, .principal = "fixture-a", .mandate_id = .{1} ** 16, .mandate_revision = 1, .compass_id = .{2} ** 16, .compass_revision = 1, .session_id = .{3} ** 16 };
    r.binding_count = 1;
    try r.intents.markUnknown(iid);
    try records.validate(&r);
    _ = try r.intents.capture(&r.book, 2, "22222222222222222222222222222222", iid, 250);
    try records.validate(&r);
    _ = try r.intents.markRejected(&r.book, 2, "33333333333333333333333333333333", iid);
    try records.validate(&r);
    try std.testing.expectEqual(@as(i64, 250), r.intents.intents[0].captured);
    try std.testing.expectEqual(@as(i64, 550), r.intents.intents[0].released);
}
