//! Small deterministic schedule for persistence I/O fault tests.
const std = @import("std");

pub const Operation = enum { write, sync, directory_sync, recovery_read };
pub const Policy = union(enum) { once, from_n: usize };
pub const Schedule = struct {
    operation: Operation,
    policy: Policy,
    seen: usize = 0,
    fired: bool = false,

    pub fn observe(self: *Schedule, operation: Operation) bool {
        if (operation != self.operation) return false;
        self.seen += 1;
        const fire = switch (self.policy) {
            .once => !self.fired,
            .from_n => |n| self.seen >= @max(n, 1),
        };
        if (fire) self.fired = true;
        return fire;
    }
};

test "schedule fires once or from its selected operation onward" {
    var once: Schedule = .{ .operation = .sync, .policy = .once };
    try std.testing.expect(!once.observe(.write));
    try std.testing.expect(once.observe(.sync));
    try std.testing.expect(!once.observe(.sync));

    var repeated: Schedule = .{ .operation = .write, .policy = .{ .from_n = 2 } };
    try std.testing.expect(!repeated.observe(.write));
    try std.testing.expect(repeated.observe(.write));
    try std.testing.expect(repeated.observe(.write));
}
