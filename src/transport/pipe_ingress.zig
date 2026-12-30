//! Fixed-memory ingress quotas for a serialized host. Only the host advances
//! the epoch. Call consume before MAC, cookie, or authority checks.
const std = @import("std");
const Source = @import("pipe_cookie.zig").Source;
const bucket_count = 256;

pub const Budget = struct {
    per_source: u32,
    total: u32,
    epoch: u64 = 0,
    accepted: u32 = 0,
    buckets: [bucket_count]u32 = @splat(0),

    pub fn consume(self: *Budget, src: Source) error{IngressDenied}!void {
        if (self.accepted >= self.total or !valid(src)) return error.IngressDenied;
        // Colliding addresses share quota. Churn cannot evict a prior charge.
        const bucket = &self.buckets[std.hash.Wyhash.hash(0, &src.address) % bucket_count];
        if (bucket.* >= self.per_source) return error.IngressDenied;
        bucket.* += 1;
        self.accepted += 1;
    }

    pub fn advance(self: *Budget, epoch: u64) error{InvalidEpoch}!void {
        if (epoch <= self.epoch) return error.InvalidEpoch;
        self.epoch = epoch;
        self.accepted = 0;
        self.buckets = @splat(0);
    }
};

fn valid(src: Source) bool {
    // Use the same unusable source values rejected by cookie binding.
    const mapped_unspecified = [16]u8{ 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 0, 0, 0, 0 };
    return src.port != 0 and !std.mem.allEqual(u8, &src.address, 0) and
        !std.mem.eql(u8, &src.address, &mapped_unspecified);
}
