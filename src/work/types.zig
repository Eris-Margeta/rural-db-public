//! Shared bounded synthetic workload vocabulary; no ambient state or allocation.
const std = @import("std");
pub const Id = [16]u8;
pub const Digest = [32]u8;
pub const Policy = enum { work_test_v1 };
pub const Operator = enum { sum_i64_v1 };
pub const policy_name = "rural.work-test/1";
pub const operator_name = "sum_i64/1";
pub const vector_domain = "rural.work.vector/1";
pub const format_name = "rural.work-test/1";
pub const max_grants: usize = 4;
pub const max_jobs: usize = 4;
pub const max_chunks_per_job: usize = 4;
pub const max_chunks: usize = 16;
pub const max_values: usize = 64;
pub const max_chunk_values: usize = 16;
pub const max_attempts_per_chunk: usize = 2;
pub const max_attempts: usize = 32;
pub const max_outbox_entries: usize = 32;
pub const max_record_bytes: usize = 128 * 1024;
pub const initial_pool_units: i64 = 10_000;
pub const min_quote_units: i64 = 1;
pub const max_quote_units: i64 = 1_000;
pub const credit_scale: u8 = 2;
pub const max_grant_ms: u64 = 3_600_000;
pub const max_lease_ms: u64 = 60_000;

pub fn validId(id: Id) bool {
    for (id) |byte| if (byte != 0) return true;
    return false;
}
/// Borrows values only during this call; empty vectors have a defined digest.
pub fn vectorDigest(values: []const i64) error{InputLimit}!Digest {
    if (values.len > max_values) return error.InputLimit;
    var hash = std.crypto.hash.sha2.Sha256.init(.{});
    hash.update(vector_domain);
    var count: [4]u8 = undefined;
    std.mem.writeInt(u32, &count, @intCast(values.len), .little);
    hash.update(&count);
    for (values) |value| {
        var bytes: [8]u8 = undefined;
        std.mem.writeInt(u64, &bytes, @bitCast(value), .little);
        hash.update(&bytes);
    }
    return hash.finalResult();
}
/// Exact ordered checked addition; empty vectors sum to zero.
pub fn checkedSum(values: []const i64) error{ InputLimit, Overflow }!i64 {
    if (values.len > max_values) return error.InputLimit;
    var total: i64 = 0;
    for (values) |value| total = std.math.add(i64, total, value) catch return error.Overflow;
    return total;
}
