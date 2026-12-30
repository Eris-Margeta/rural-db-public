const std = @import("std");
const grove = @import("grove");
extern fn rural_grove_abi_version() callconv(.c) u32;
test "phase1 actual source runtime ABI" {
    try std.testing.expect(@sizeOf(grove.NativeReadView) > 0);
    try std.testing.expectEqual(@as(u32, 0x00010000), rural_grove_abi_version());
}
