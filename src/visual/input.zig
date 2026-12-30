//! Bounded UTF-8 editing state.  It deliberately stores bytes only after a
//! complete UTF-8 validation, so paste and deletion cannot split code points.
const std = @import("std");

pub const Buffer = struct {
    storage: []u8,
    len: usize = 0,
    focused: bool = false,

    pub fn init(storage: []u8) Buffer {
        return .{ .storage = storage };
    }
    pub fn bytes(self: *const Buffer) []const u8 {
        return self.storage[0..self.len];
    }

    pub fn insert(self: *Buffer, text: []const u8) !bool {
        if (!std.unicode.utf8ValidateSlice(text)) return error.InvalidUtf8;
        if (text.len > self.storage.len - self.len) return false;
        @memcpy(self.storage[self.len..][0..text.len], text);
        self.len += text.len;
        return true;
    }

    /// Clipboard replaces queued text for this frame; other shortcuts suppress
    /// typed bytes. Backspace precedes insertion. Invalid UTF-8 or insufficient
    /// capacity rejects the whole frame, including backspace, without mutation.
    pub fn applyFrame(self: *Buffer, typed: []const u8, clipboard: ?[]const u8, shortcut: bool, erase: bool) !bool {
        return (try self.applyFrameChanged(typed, clipboard, shortcut, erase)) != null;
    }

    /// Reports actual content mutation; null means capacity rejection. Compare
    /// the prospective replaced suffix before writing so no-op frames are exact.
    pub fn applyFrameChanged(self: *Buffer, typed: []const u8, clipboard: ?[]const u8, shortcut: bool, erase: bool) !?bool {
        var next = self.*;
        if (erase) next.backspace();
        const text = clipboard orelse if (shortcut) "" else typed;
        if (!std.unicode.utf8ValidateSlice(text)) return error.InvalidUtf8;
        if (text.len > self.storage.len - next.len) return null;
        const changed = next.len + text.len != self.len or !std.mem.eql(u8, self.storage[next.len..self.len], text);
        _ = try next.insert(text);
        self.len = next.len;
        return changed;
    }

    pub fn backspace(self: *Buffer) void {
        if (self.len == 0) return;
        var start = self.len - 1;
        while (start > 0 and (self.storage[start] & 0xc0) == 0x80) : (start -= 1) {}
        self.len = start;
    }

    pub fn clear(self: *Buffer) void {
        self.len = 0;
    }
};

test "visual input preserves Croatian UTF-8 on paste and backspace" {
    var bytes: [16]u8 = undefined;
    var input = Buffer.init(&bytes);
    try std.testing.expect(try input.insert("čćđ"));
    input.backspace();
    try std.testing.expectEqualStrings("čć", input.bytes());
    try std.testing.expectError(error.InvalidUtf8, input.insert(&[_]u8{ 0xc3, 0x28 }));
}

test "input frame paste excludes queued shortcut letter and modifier text" {
    var storage: [16]u8 = undefined;
    var input = Buffer.init(&storage);
    try std.testing.expect(try input.applyFrame("v", "čć", true, false));
    try std.testing.expectEqualStrings("čć", input.bytes());
    try std.testing.expect(try input.applyFrame("x", null, true, false));
    try std.testing.expectEqualStrings("čć", input.bytes());
}

test "input frame invalid clipboard and capacity preserve state including backspace" {
    var storage: [6]u8 = undefined;
    var input = Buffer.init(&storage);
    _ = try input.insert("čć");
    try std.testing.expectError(error.InvalidUtf8, input.applyFrame("v", &.{ 0xc3, 0x28 }, true, true));
    try std.testing.expectEqualStrings("čć", input.bytes());
    try std.testing.expect(!(try input.applyFrame("", "12345", true, true)));
    try std.testing.expectEqualStrings("čć", input.bytes());
    try std.testing.expect(try input.applyFrame("1234", null, false, true));
    try std.testing.expectEqualStrings("č1234", input.bytes());
}

test "no-op erase and empty paste do not create an optional field value" {
    var bytes: [16]u8 = undefined;
    var buffer = Buffer.init(&bytes);
    try std.testing.expectEqual(@as(?bool, false), try buffer.applyFrameChanged("", null, false, true));
    try std.testing.expectEqual(@as(?bool, false), try buffer.applyFrameChanged("v", "", true, false));
    _ = try buffer.insert("x");
    try std.testing.expectEqual(@as(?bool, false), try buffer.applyFrameChanged("x", null, false, true));
    try std.testing.expectEqual(@as(?bool, true), try buffer.applyFrameChanged("", null, false, true));
    try std.testing.expectEqual(@as(usize, 0), buffer.len);
}
