//! The sole graphics/input dependency boundary.  P09 state uses these owned,
//! first-party types; P11 may adapt them to raylib without leaking its types.

pub const Size = struct { width: f32, height: f32 };
pub const Point = struct { x: f32, y: f32 };

pub const Key = enum { tab, enter, escape, backspace, left, right, up, down };

pub const Event = union(enum) {
    key: Key,
    text: []const u8,
    paste: []const u8,
    pointer: Point,
    resize: Size,
};
