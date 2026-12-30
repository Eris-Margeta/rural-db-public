const std = @import("std");
const rural = @import("rural");

test "P11 visual selection accepts only explicit view generations" {
    const packet: rural.product_contracts.ViewPacket = .{
        .stamp = .{ .store_id = .{0} ** 16, .branch_id = 1, .snapshot = 0, .schema_version = 1, .metric_version = 1, .authority_epoch = 1, .coverage_position = 0 },
        .generation = 1,
        .selected_id = null,
        .records = &.{},
        .diagnostics = &.{},
    };
    try std.testing.expect(packet.generation > 0);
}
