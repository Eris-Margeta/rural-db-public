//! Explicit source-to-island bindings for the local Sky fixture intake.

const std = @import("std");

pub const max_sources = 64;

pub const Binding = struct {
    source_id: []const u8,
    island_id: []const u8,
};

pub const Registry = struct {
    entries: [max_sources]Binding = undefined,
    count: usize = 0,

    pub fn add(self: *Registry, binding: Binding) !void {
        if (!validId(binding.source_id) or !validId(binding.island_id)) return error.InvalidSource;
        if (self.count == max_sources) return error.SourceLimit;
        if (self.islandFor(binding.source_id) != null) return error.SourceAlreadyBound;
        self.entries[self.count] = binding;
        self.count += 1;
    }

    pub fn islandFor(self: *const Registry, source_id: []const u8) ?[]const u8 {
        for (self.entries[0..self.count]) |binding| {
            if (std.mem.eql(u8, binding.source_id, source_id)) return binding.island_id;
        }
        return null;
    }
};

pub fn validId(value: []const u8) bool {
    if (value.len == 0 or value.len > 160) return false;
    if (std.mem.eql(u8, value, ".") or std.mem.eql(u8, value, "..")) return false;
    for (value) |byte| if (!std.ascii.isAlphanumeric(byte) and byte != '-' and byte != '_' and byte != '.') return false;
    return true;
}

test "sources are explicitly scoped and IDs are bounded ASCII" {
    var registry: Registry = .{};
    try registry.add(.{ .source_id = "fixture.a", .island_id = "island-a" });
    try std.testing.expectEqualStrings("island-a", registry.islandFor("fixture.a").?);
    try std.testing.expectError(error.SourceAlreadyBound, registry.add(.{ .source_id = "fixture.a", .island_id = "island-b" }));
    try std.testing.expectError(error.InvalidSource, registry.add(.{ .source_id = "source space", .island_id = "island-a" }));
}
