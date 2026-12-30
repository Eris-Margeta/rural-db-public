//! Explicit root retention. A pin is independent of branch names and parent
//! liveness, so deleting a parent cannot release a descendant's common base.

const std = @import("std");
const catalog = @import("catalog.zig");

pub const Root = struct { branch_id: catalog.BranchId, head: u64 };
pub const OwnerKind = enum { snapshot, cursor, merge_base, backup };
pub const OwnerId = [16]u8;
pub const Key = struct { root: Root, kind: OwnerKind, owner: OwnerId };
pub const Error = std.mem.Allocator.Error || error{ InvalidRoot, PinExists, UnknownPin, PinLimit };

pub const Pins = struct {
    max_pins: usize,
    values: std.AutoHashMap(Key, void),

    pub fn init(allocator: std.mem.Allocator, max_pins: usize) Error!Pins {
        if (max_pins == 0) return error.PinLimit;
        return .{ .max_pins = max_pins, .values = .init(allocator) };
    }

    pub fn deinit(self: *Pins) void {
        self.values.deinit();
        self.* = undefined;
    }

    pub fn retain(self: *Pins, key: Key) Error!void {
        if (key.root.branch_id == catalog.internal_branch) return error.InvalidRoot;
        if (self.values.contains(key)) return error.PinExists;
        if (self.values.count() >= self.max_pins) return error.PinLimit;
        try self.values.put(key, {});
    }

    /// Double release is an error: callers must not silently corrupt lifetime
    /// accounting by treating ownership bugs as successful reclamation.
    pub fn release(self: *Pins, key: Key) Error!void {
        if (!self.values.remove(key)) return error.UnknownPin;
    }

    pub fn retains(self: *const Pins, root: Root) bool {
        var it = self.values.keyIterator();
        while (it.next()) |key| if (std.meta.eql(key.root, root)) return true;
        return false;
    }
};

test "multiple owners retain a fixed root until each is released" {
    var value = try Pins.init(std.testing.allocator, 3);
    defer value.deinit();
    const root: Root = .{ .branch_id = 3, .head = 10 };
    const cursor: Key = .{ .root = root, .kind = .cursor, .owner = .{7} ** 16 };
    const merge: Key = .{ .root = root, .kind = .merge_base, .owner = .{8} ** 16 };
    try value.retain(cursor);
    try value.retain(merge);
    try value.release(cursor);
    try std.testing.expect(value.retains(root));
    try value.release(merge);
    try std.testing.expect(!value.retains(root));
    try std.testing.expectError(error.UnknownPin, value.release(merge));
}

test "init max_pins zero returns error.PinLimit" {
    try std.testing.expectError(error.PinLimit, Pins.init(std.testing.allocator, 0));
}

test "retain rejects internal branch id" {
    var pins = try Pins.init(std.testing.allocator, 1);
    defer pins.deinit();
    const key: Key = .{
        .root = .{ .branch_id = catalog.internal_branch, .head = 0 },
        .kind = .snapshot,
        .owner = .{1} ** 16,
    };
    try std.testing.expectError(error.InvalidRoot, pins.retain(key));
}

test "retain accepts non-internal branch id" {
    var pins = try Pins.init(std.testing.allocator, 1);
    defer pins.deinit();
    const key: Key = .{
        .root = .{ .branch_id = 1, .head = 0 },
        .kind = .cursor,
        .owner = .{2} ** 16,
    };
    try pins.retain(key);
    try std.testing.expect(pins.retains(key.root));
    try pins.release(key);
    try std.testing.expect(!pins.retains(key.root));
}
