//! Deferred receipt-log timing, write-cost and scale tests.
const std = @import("std");
const receipts = @import("subject").receipt_log;
const Soft = receipts.SoftTest(@import("grove_format"));
const metrics = receipts.DeferredMetrics;

test "soft: a node is readable, and empty, while its first group is on the way" {
    try Soft.firstGroup();
}

test "soft: sixteen writers share syncs; readers and swaps run beside a flight" {
    try Soft.measure();
}

test "default segments scale to one hundred thousand receipts" {
    try metrics.segmentStress();
}

test "RS-02 bounded CAS cost at 10,000 keys (HJ-2, HJ-3)" {
    const r = try metrics.casCost(10_000);
    std.log.scoped(.rs02).info("RS-02 keys=10000 image_bytes={d} max_call_bytes={d} total_1000_bytes={d} folds_1000={d} journal_bytes={d}", .{ r.image_bytes, r.max_call, r.total_1000, r.folds_1000, r.journal_bytes });
    try std.testing.expect(r.max_call <= 4096 + 2 * (19 + 34));
    try std.testing.expect(r.total_1000 <= 1000 * 65536);
    try std.testing.expect(r.folds_1000 >= 1);
}

test "RS-02 bounded CAS cost at 100,000 keys (HJ-2, HJ-3)" {
    const r = try metrics.casCost(100_000);
    std.log.scoped(.rs02).info("RS-02 keys=100000 image_bytes={d} max_call_bytes={d} total_1000_bytes={d} folds_1000={d} journal_bytes={d}", .{ r.image_bytes, r.max_call, r.total_1000, r.folds_1000, r.journal_bytes });
    try std.testing.expect(r.max_call <= 4096 + 2 * (19 + 34));
    try std.testing.expect(r.total_1000 <= 1000 * 65536);
    try std.testing.expect(r.folds_1000 >= 1);
}
