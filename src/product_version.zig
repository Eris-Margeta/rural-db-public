//! Released product version string for `rural version`.

const std = @import("std");

/// Format matching the installed binary's `rural version` line.
pub fn line(comptime version: []const u8, comptime allocator_name: []const u8) []const u8 {
    return "rural " ++ version ++ " (Zig 0.16.0; allocator " ++ allocator_name ++ ")\n";
}

test "version line uses the released VERSION shape and rejects the foundation placeholder" {
    const sample = line("0.0.29", "libc");
    try std.testing.expectEqualStrings("rural 0.0.29 (Zig 0.16.0; allocator libc)\n", sample);
    try std.testing.expect(std.mem.indexOf(u8, sample, "0.0.29-foundation") == null);
    try std.testing.expect(std.mem.startsWith(u8, sample, "rural "));
}
