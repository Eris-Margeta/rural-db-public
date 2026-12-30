//! Process-local saved query plans for MCP `changes` polling (C11).
//! Handles do not survive adapter or service restart.
const std = @import("std");
const Sha256 = std.crypto.hash.sha2.Sha256;

pub const max_plans = 32;
pub const max_argument_bytes = 16 * 1024;

pub const Saved = struct {
    id: [16]u8,
    arguments_json: []u8,
    plan_hash: [32]u8,
    result_hash: [32]u8,
    coverage_position: u64,
    authority_epoch: u64,
};

pub const Table = struct {
    allocator: std.mem.Allocator,
    slots: [max_plans]?Saved = [_]?Saved{null} ** max_plans,

    pub fn deinit(self: *Table) void {
        for (&self.slots) |*slot| {
            if (slot.*) |*saved| {
                self.allocator.free(saved.arguments_json);
                slot.* = null;
            }
        }
    }

    pub fn save(self: *Table, arguments_json: []const u8, result_hash: [32]u8, coverage_position: u64, authority_epoch: u64, io: std.Io) ![16]u8 {
        if (arguments_json.len == 0 or arguments_json.len > max_argument_bytes) return error.InvalidArguments;
        var free_index: ?usize = null;
        for (&self.slots, 0..) |*slot, index| {
            if (slot.* == null) {
                free_index = index;
                break;
            }
        }
        const index = free_index orelse return error.LimitExceeded;
        var id: [16]u8 = undefined;
        try io.randomSecure(&id);
        const owned = try self.allocator.dupe(u8, arguments_json);
        errdefer self.allocator.free(owned);
        var plan_hash: [32]u8 = undefined;
        Sha256.hash(owned, &plan_hash, .{});
        self.slots[index] = .{
            .id = id,
            .arguments_json = owned,
            .plan_hash = plan_hash,
            .result_hash = result_hash,
            .coverage_position = coverage_position,
            .authority_epoch = authority_epoch,
        };
        return id;
    }

    pub fn get(self: *Table, id: []const u8) ?*Saved {
        if (id.len != 32) return null;
        var raw: [16]u8 = undefined;
        _ = std.fmt.hexToBytes(&raw, id) catch return null;
        for (&self.slots) |*slot| {
            if (slot.*) |*saved| {
                if (std.mem.eql(u8, &saved.id, &raw)) return saved;
            }
        }
        return null;
    }

    pub fn updatePoll(_: *Table, saved: *Saved, result_hash: [32]u8, coverage_position: u64, authority_epoch: u64) void {
        saved.result_hash = result_hash;
        saved.coverage_position = coverage_position;
        saved.authority_epoch = authority_epoch;
    }
};

pub fn hashResult(bytes: []const u8) [32]u8 {
    var out: [32]u8 = undefined;
    Sha256.hash(bytes, &out, .{});
    return out;
}

test "plan table rejects oversize and unknown ids" {
    var table: Table = .{ .allocator = std.testing.allocator };
    defer table.deinit();
    const huge = try std.testing.allocator.alloc(u8, max_argument_bytes + 1);
    defer std.testing.allocator.free(huge);
    @memset(huge, 'x');
    try std.testing.expectError(error.InvalidArguments, table.save(huge, [_]u8{0} ** 32, 0, 0, std.testing.io));
    try std.testing.expect(table.get("00" ** 16) == null);
}
