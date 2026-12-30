//! Literal host-boundary limits; no window, service, database or real input.
const std = @import("std");
extern fn rural_ui_test_reset() c_int;
extern fn rural_ui_test_end() void;
extern fn rural_ui_test_text(c_uint) c_int;
extern fn rural_ui_test_input(c_uint) c_int;
extern fn rural_ui_test_unicode() c_int;
extern fn rural_ui_test_state(c_uint) c_uint;
extern fn rural_ui_shape(c_int,f32,f32,f32,f32,f32,u32) void;
extern fn rural_ui_char() u32;
test "native draw command limit refuses whole visible frame" {
    try std.testing.expectEqual(@as(c_int,1),rural_ui_test_reset());
    defer rural_ui_test_end();
    for(0..4096) |_| rural_ui_shape(0,1,2,3,4,0,0xffffffff);
    try std.testing.expectEqual(@as(c_uint,4096),rural_ui_test_state(0));
    try std.testing.expectEqual(@as(c_uint,0),rural_ui_test_state(3));
    rural_ui_shape(0,1,2,3,4,0,0xffffffff);
    try std.testing.expectEqual(@as(c_uint,4096),rural_ui_test_state(0));
    try std.testing.expectEqual(@as(c_uint,1),rural_ui_test_state(3));
}
test "native UTF8 frame arena admits exact cap and refuses excess" {
    try std.testing.expectEqual(@as(c_int,1),rural_ui_test_reset());
    defer rural_ui_test_end();
    try std.testing.expectEqual(@as(c_int,1),rural_ui_test_text(131072));
    try std.testing.expectEqual(@as(c_uint,131072),rural_ui_test_state(1));
    try std.testing.expectEqual(@as(c_uint,1),rural_ui_test_state(0));
    try std.testing.expectEqual(@as(c_uint,0),rural_ui_test_state(3));
    try std.testing.expectEqual(@as(c_int,1),rural_ui_test_text(1));
    try std.testing.expectEqual(@as(c_uint,1),rural_ui_test_state(3));
    try std.testing.expectEqual(@as(c_uint,1),rural_ui_test_state(0));
}
test "native input overflow clears entire action frame and preserves Unicode" {
    try std.testing.expectEqual(@as(c_int,1),rural_ui_test_reset());
    defer rural_ui_test_end();
    try std.testing.expectEqual(@as(c_int,1),rural_ui_test_input(256));
    try std.testing.expectEqual(@as(c_uint,256),rural_ui_test_state(2));
    try std.testing.expectEqual(@as(c_uint,0),rural_ui_test_state(4));
    try std.testing.expectEqual(@as(c_int,1),rural_ui_test_input(1));
    try std.testing.expectEqual(@as(c_uint,1),rural_ui_test_state(4));
    for([_]c_uint{2,5,6,7}) |field| try std.testing.expectEqual(@as(c_uint,0),rural_ui_test_state(field));
    try std.testing.expectEqual(@as(u32,0),rural_ui_char());
    try std.testing.expectEqual(@as(c_int,1),rural_ui_test_reset());
    try std.testing.expectEqual(@as(c_int,1),rural_ui_test_unicode());
    try std.testing.expectEqual(@as(u32,0x10d),rural_ui_char());
    try std.testing.expectEqual(@as(u32,0x1f600),rural_ui_char());
    try std.testing.expectEqual(@as(u32,0),rural_ui_char());
}
