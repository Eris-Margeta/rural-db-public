const std = @import("std");
const Budget = @import("transport/pipe_ingress.zig").Budget;
const Source = @import("transport/pipe_cookie.zig").Source;
const t = std.testing;

fn source(id: u16, port: u16) Source {
    return .{ .address = .{ 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 198, 18, @intCast(id >> 8), @truncate(id) }, .port = port };
}

test "peer pipe ingress shares a quota across source port changes" {
    var budget: Budget = .{ .per_source = 2, .total = 10 };
    try budget.consume(source(1, 1000));
    try budget.consume(source(1, 2000));
    try t.expectError(error.IngressDenied, budget.consume(source(1, 3000)));
}

test "peer pipe ingress enforces the total across different source addresses" {
    var budget: Budget = .{ .per_source = 8, .total = 3 };
    try budget.consume(source(1, 1000));
    try budget.consume(source(2, 1000));
    try budget.consume(source(3, 1000));
    try t.expectError(error.IngressDenied, budget.consume(source(4, 1000)));
}

test "peer pipe ingress source churn cannot displace an earlier charge" {
    var budget: Budget = .{ .per_source = 1, .total = 4096 };
    try budget.consume(source(0, 1000));
    var accepted: usize = 1;
    for (1..2048) |id| {
        budget.consume(source(@intCast(id), 1000)) catch continue;
        accepted += 1;
    }
    try t.expect(accepted > 1 and accepted <= 256);
    try t.expectError(error.IngressDenied, budget.consume(source(0, 2000)));
}

test "peer pipe ingress rejects invalid sources without spending quota" {
    var budget: Budget = .{ .per_source = 1, .total = 1 };
    try t.expectError(error.IngressDenied, budget.consume(source(1, 0)));
    try t.expectError(error.IngressDenied, budget.consume(.{ .address = @splat(0), .port = 1000 }));
    var mapped_unspecified = source(0, 1000);
    @memset(mapped_unspecified.address[12..], 0);
    try t.expectError(error.IngressDenied, budget.consume(mapped_unspecified));
    try budget.consume(source(1, 1000));
    try t.expectError(error.IngressDenied, budget.consume(source(2, 1000)));
}

test "peer pipe ingress resets only on a strictly newer host epoch" {
    var budget: Budget = .{ .per_source = 1, .total = 1 };
    try budget.advance(4);
    try budget.consume(source(1, 1000));
    try t.expectError(error.InvalidEpoch, budget.advance(3));
    try t.expectError(error.InvalidEpoch, budget.advance(4));
    try t.expectError(error.IngressDenied, budget.consume(source(1, 1000)));
    try budget.advance(5);
    try budget.consume(source(1, 1000));
    try t.expectError(error.IngressDenied, budget.consume(source(1, 1000)));
}

test "peer pipe ingress zero quotas deny input" {
    var no_source: Budget = .{ .per_source = 0, .total = 1 };
    var no_total: Budget = .{ .per_source = 1, .total = 0 };
    try t.expectError(error.IngressDenied, no_source.consume(source(1, 1000)));
    try t.expectError(error.IngressDenied, no_total.consume(source(1, 1000)));
}
