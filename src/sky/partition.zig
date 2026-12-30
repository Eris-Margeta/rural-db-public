//! Inactive pure partition routing. No per-user partitions.
const std = @import("std");

pub const max_open_partitions: u32 = 16;

/// Explicit late/future policy names of the inactive format. Routing itself
/// still keys only on event-time windows; callers choose policy before route.
pub const LateFuturePolicy = enum { admit_late_delta, refuse_future };

pub const RouteError = error{
    InvalidWindow,
    OpenPartitionCap,
};

pub const Route = struct {
    partition_key: i64,
    lane_id: u16 = 0,
};

/// `user_id` is intentionally unused: routing is event-time window only.
pub fn route(event_time_ms: i64, window_ms: i64, open_partitions: u32, max_open: u32, user_id: ?[]const u8) RouteError!Route {
    _ = user_id;
    if (window_ms <= 0) return error.InvalidWindow;
    if (open_partitions > max_open or open_partitions > max_open_partitions) return error.OpenPartitionCap;
    const key = @divFloor(event_time_ms, window_ms);
    return .{ .partition_key = key, .lane_id = 0 };
}
