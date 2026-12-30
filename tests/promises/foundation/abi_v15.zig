const std = @import("std");
const grove = @import("grove");
extern fn rural_grove_abi_version() callconv(.c) u32;
test "abi_v15 actual source runtime ABI" {
    try std.testing.expect(@sizeOf(grove.NativeReadView) > 0);
    try std.testing.expect(rural_grove_abi_version() >= 0x00010005 and rural_grove_abi_version() >> 16 == 1);
}
