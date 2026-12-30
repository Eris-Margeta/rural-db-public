//! Rolling windows resolve relative time once and expire on clock movement.

const std = @import("std");

pub const Bounds = struct { start_ms: i64, end_ms: i64 };

pub const Rolling = struct {
    width_ms: i64,
    bucket_ms: i64,

    pub fn bounds(self: Rolling, as_of_ms: i64) !Bounds {
        if (self.width_ms <= 0 or self.bucket_ms <= 0) return error.InvalidWindow;
        return .{ .start_ms = std.math.sub(i64, as_of_ms, self.width_ms) catch return error.Overflow, .end_ms = as_of_ms };
    }

    pub fn nextExpiry(self: Rolling, as_of_ms: i64) !i64 {
        _ = try self.bounds(as_of_ms);
        return std.math.add(i64, as_of_ms, self.bucket_ms) catch error.Overflow;
    }
};

/// This scheduler is polled by a visible view; it does not depend on a write.
pub const Scheduler = struct {
    rolling: Rolling,
    next_expiry_ms: i64,

    pub fn init(rolling: Rolling, as_of_ms: i64) !Scheduler {
        return .{ .rolling = rolling, .next_expiry_ms = try rolling.nextExpiry(as_of_ms) };
    }

    pub fn expired(self: *Scheduler, now_ms: i64) !bool {
        if (now_ms < self.next_expiry_ms) return false;
        if (self.rolling.width_ms <= 0 or self.rolling.bucket_ms <= 0) return error.InvalidWindow;
        // Compute skipped buckets in a wider domain; a long pause is O(1).
        // Publish only after the next deadline is representable.
        const elapsed = @as(i128, now_ms) - self.next_expiry_ms;
        const steps = @divFloor(elapsed, self.rolling.bucket_ms) + 1;
        const next = @as(i128, self.next_expiry_ms) + steps * self.rolling.bucket_ms;
        self.next_expiry_ms = std.math.cast(i64, next) orelse return error.Overflow;
        return true;
    }
};
