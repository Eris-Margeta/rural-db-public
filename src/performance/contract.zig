//! Per-operation observations. No clocks, allocation, authority or dispatch.
//! Callers reset counters for each operation, including failed operations.
pub const QueryCounters = struct {
    visited_keys: usize = 0,
    decoded_records: usize = 0,
    array_elements_visited: usize = 0,
    matched_records: usize = 0,
    retained_candidates_peak: usize = 0,
    retained_candidate_bytes_peak: usize = 0,
    result_bytes: usize = 0,
};

pub const measurement_version = "rural-measurement/2";

/// These boundaries are distinct observations, never subtracted percentiles.
pub const TimingBoundary = enum {
    native_kernel_call,
    http_adapter_call,
    scheduled_arrival_to_completion,
    producer_arrival_to_durable,
};
