//! Signed readiness evidence shared with the durable control domain.
const evidence = @import("../storage/upgrade_statement.zig");
pub const Plan = evidence.Plan;
pub const Statement = evidence.Statement;
pub const Signed = evidence.Signed;
pub const plan_len = evidence.plan_len;
pub const message_len = evidence.message_len;
pub const size = evidence.size;
