//! Product-level bounds. The service publishes these values rather than relying
//! on the broader engine defaults implicitly.

pub const Limits = struct {
    max_request_bytes: usize = 1024 * 1024,
    max_document_bytes: usize = 64 * 1024,
    max_json_depth: usize = 16,
    max_batch_mutations: usize = 128,
    max_result_rows: usize = 200,
    max_response_bytes: usize = 64 * 1024,
    max_visited_records: usize = 100_000,
    max_live_cursors: usize = 16,
    max_live_data_branches: usize = 32,
    max_lifetime_branch_ids: usize = 512,
    max_lineage_depth: usize = 16,
    max_logical_working_bytes: usize = 256 * 1024 * 1024,
    max_records_per_branch: usize = 100_000,
    max_lifetime_receipts: usize = 100_000,
};

pub const Error = error{InvalidLimits};

pub fn validate(value: Limits) Error!void {
    if (value.max_request_bytes == 0 or value.max_document_bytes == 0 or
        value.max_document_bytes > value.max_request_bytes or value.max_json_depth == 0 or
        value.max_batch_mutations == 0 or value.max_result_rows == 0 or
        value.max_response_bytes == 0 or value.max_visited_records == 0 or
        value.max_live_cursors == 0 or value.max_live_data_branches == 0 or
        value.max_lifetime_branch_ids < value.max_live_data_branches + 2 or
        value.max_lineage_depth == 0 or value.max_logical_working_bytes == 0 or
        value.max_records_per_branch == 0 or value.max_lifetime_receipts == 0)
        return error.InvalidLimits;
}

test "defaults form a coherent product budget" {
    try validate(.{});
}
