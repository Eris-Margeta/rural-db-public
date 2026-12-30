const std = @import("std");
const cell = @import("cell");
pub fn main(init: std.process.Init) !void {
    const limits: cell.Limits = .{ .key_bytes = 123, .value_bytes = 12345, .branch_bytes = 79, .mutations = 37, .map_entries = 733, .receipts = 821, .branches = 23, .snapshots = 7, .output_bytes = 234567, .receipt_bytes = 345678, .scan_work = 911 };
    var owner = try cell.Cell.open(init.gpa, "limits-production", "limits", limits);
    defer owner.close() catch unreachable;
    const actual = owner.effectiveLimits();
    inline for (std.meta.fields(cell.Limits)) |field| {
        if (@field(actual, field.name) != @field(limits, field.name)) return error.WrongLimit;
    }
}
