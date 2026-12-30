//! Window-owned system text; OS shaping and fallback, no bundled font parser.
const native = @import("native.zig");
pub const Painter = struct {
    font: native.Font = .{},
    pub fn init() !Painter {
        if (!native.isReady()) return error.NativeWindowUnavailable;
        return .{};
    }
    pub fn deinit(self: *Painter) void {
        self.* = undefined;
    }
    pub fn draw(self: *const Painter, text: [:0]const u8, x: i32, y: i32, size: i32, color: native.Color) void {
        native.drawTextEx(self.font, text, .init(@floatFromInt(x), @floatFromInt(y)), @floatFromInt(size), 1, color);
    }
};
