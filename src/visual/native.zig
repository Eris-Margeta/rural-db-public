//! Only the operations used by the existing visual client. macOS host owns the
//! window/frame buffers; values returned here borrow at most one input frame.
const std = @import("std");
pub const Vector2 = extern struct {
    x: f32,
    y: f32,
    pub fn init(x: f32, y: f32) Vector2 {
        return .{ .x = x, .y = y };
    }
};
pub const Rectangle = extern struct { x: f32, y: f32, width: f32, height: f32 };
pub const Font = struct {};
pub const Color = extern struct {
    r: u8,
    g: u8,
    b: u8,
    a: u8,
    pub const gold: Color = .{ .r = 255, .g = 203, .b = 0, .a = 255 };
    pub const sky_blue: Color = .{ .r = 102, .g = 191, .b = 255, .a = 255 };
    pub const light_gray: Color = .{ .r = 200, .g = 200, .b = 200, .a = 255 };
    pub const ray_white: Color = .{ .r = 245, .g = 245, .b = 245, .a = 255 };
    pub const white: Color = .{ .r = 255, .g = 255, .b = 255, .a = 255 };
    pub const gray: Color = .{ .r = 130, .g = 130, .b = 130, .a = 255 };
    pub const red: Color = .{ .r = 230, .g = 41, .b = 55, .a = 255 };
    pub const green: Color = .{ .r = 0, .g = 228, .b = 48, .a = 255 };
    pub const orange: Color = .{ .r = 255, .g = 161, .b = 0, .a = 255 };
    pub const yellow: Color = .{ .r = 253, .g = 249, .b = 0, .a = 255 };
    fn toPacked(c: Color) u32 {
        return @as(u32, c.r) | (@as(u32, c.g) << 8) | (@as(u32, c.b) << 16) | (@as(u32, c.a) << 24);
    }
};
// macOS virtual key codes, private to this explicitly host-scoped adapter.
pub const Key = enum(c_int) { a = 0, s = 1, d = 2, f = 3, g = 5, z = 6, x = 7, c = 8, v = 9, b = 11, q = 12, w = 13, e = 14, r = 15, y = 16, t = 17, one = 18, two = 19, three = 20, u = 32, i = 34, p = 35, l = 37, j = 38, k = 40, n = 45, m = 46, enter = 36, tab = 48, backspace = 51, escape = 53, left_super = 55, right_super = 54, left_control = 59, right_control = 62, f1 = 122, f2 = 120, f3 = 99, f4 = 118, f5 = 96, f6 = 97, f7 = 98, f8 = 100, f9 = 101, f10 = 109, f11 = 103, f12 = 111, page_up = 116, page_down = 121, delete = 117, left = 123, right = 124, down = 125, up = 126 };
extern fn rural_ui_open(c_int, c_int, [*:0]const u8) c_int;
extern fn rural_ui_ready() c_int;
extern fn rural_ui_close() void;
extern fn rural_ui_poll() c_int;
extern fn rural_ui_min_size(c_int, c_int) void;
extern fn rural_ui_fps(c_int) void;
extern fn rural_ui_key(c_int, c_int) c_int;
extern fn rural_ui_char() u32;
extern fn rural_ui_mouse(c_int) f32;
extern fn rural_ui_mouse_pressed() c_int;
extern fn rural_ui_size(c_int) c_int;
extern fn rural_ui_clipboard() ?[*:0]const u8;
extern fn rural_ui_begin() void;
extern fn rural_ui_clear(u32) void;
extern fn rural_ui_shape(c_int, f32, f32, f32, f32, f32, u32) void;
extern fn rural_ui_text([*:0]const u8, f32, f32, f32, u32) void;
extern fn rural_ui_measure([*:0]const u8, f32) f32;
extern fn rural_ui_end() void;
extern fn rural_ui_screenshot([*:0]const u8) void;
var exit_key: Key = .f12;
pub fn setConfigFlags(_: struct { window_resizable: bool }) void {}
pub fn initWindow(w: i32, h: i32, title: [:0]const u8) void {
    _ = rural_ui_open(w, h, title);
}
pub fn isReady() bool {
    return rural_ui_ready() != 0;
}
pub fn closeWindow() void {
    rural_ui_close();
}
pub fn setWindowMinSize(w: i32, h: i32) void {
    rural_ui_min_size(w, h);
}
pub fn setTargetFPS(fps: i32) void {
    rural_ui_fps(fps);
}
pub fn setExitKey(key: Key) void {
    exit_key = key;
}
pub fn windowShouldClose() bool {
    return rural_ui_poll() != 0 or isKeyPressed(exit_key);
}
pub fn isKeyPressed(key: Key) bool {
    return rural_ui_key(@intFromEnum(key), 0) != 0;
}
pub fn isKeyDown(key: Key) bool {
    return rural_ui_key(@intFromEnum(key), 1) != 0;
}
pub fn getCharPressed() i32 {
    return @intCast(rural_ui_char());
}
pub fn isMouseButtonPressed(_: enum { left }) bool {
    return rural_ui_mouse_pressed() != 0;
}
pub fn getMousePosition() Vector2 {
    return .init(rural_ui_mouse(0), rural_ui_mouse(1));
}
pub fn getScreenWidth() i32 {
    return rural_ui_size(0);
}
pub fn getScreenHeight() i32 {
    return rural_ui_size(1);
}
pub fn getClipboardText() []const u8 {
    return if (rural_ui_clipboard()) |s| std.mem.span(s) else "";
}
pub fn beginDrawing() void {
    rural_ui_begin();
}
pub fn clearBackground(c: Color) void {
    rural_ui_clear(c.toPacked());
}
pub fn drawRectangle(x: i32, y: i32, w: i32, h: i32, c: Color) void {
    rural_ui_shape(0, @floatFromInt(x), @floatFromInt(y), @floatFromInt(w), @floatFromInt(h), 0, c.toPacked());
}
pub fn drawRectangleRounded(r: Rectangle, roundness: f32, _: i32, c: Color) void {
    rural_ui_shape(1, r.x, r.y, r.width, r.height, @min(r.width, r.height) * roundness / 2, c.toPacked());
}
pub fn drawCircleV(p: Vector2, r: f32, c: Color) void {
    rural_ui_shape(2, p.x - r, p.y - r, 2 * r, 2 * r, 0, c.toPacked());
}
pub fn drawTextEx(_: Font, text: [:0]const u8, p: Vector2, size: f32, _: f32, c: Color) void {
    rural_ui_text(text.ptr, p.x, p.y, size, c.toPacked());
}
pub fn measureTextEx(_: Font, text: [:0]const u8, size: f32, _: f32) Vector2 {
    return .init(rural_ui_measure(text.ptr, size), size);
}
pub fn endDrawing() void {
    rural_ui_end();
}
pub fn takeScreenshot(path: [:0]const u8) void {
    rural_ui_screenshot(path.ptr);
}
