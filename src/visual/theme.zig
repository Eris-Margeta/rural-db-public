//! Stable renderer-neutral tokens for Atlas. Warm paper surfaces, forest ink,
//! a restrained lime selection, and deep green for the spatial lens.
pub const Color = struct { r: u8, g: u8, b: u8, a: u8 = 255 };

pub const Theme = struct {
    background: Color = .{ .r = 246, .g = 245, .b = 236 },
    island: Color = .{ .r = 231, .g = 235, .b = 218 },
    floor: Color = .{ .r = 251, .g = 250, .b = 244 },
    inspector: Color = .{ .r = 237, .g = 239, .b = 228 },
    sky: Color = .{ .r = 225, .g = 235, .b = 226 },
    receipt: Color = .{ .r = 226, .g = 233, .b = 219 },
    selected: Color = .{ .r = 184, .g = 218, .b = 86 },
    text: Color = .{ .r = 36, .g = 53, .b = 45 },
    muted: Color = .{ .r = 100, .g = 117, .b = 105 },
    spatial: Color = .{ .r = 22, .g = 54, .b = 43 },
};

pub const default: Theme = .{};

test "Atlas theme keeps readable dark text on warm light surfaces" {
    try @import("std").testing.expect(default.text.r < 80 and default.text.g < 90 and default.background.r > 220);
}
