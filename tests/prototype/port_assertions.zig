//! Test-only outcome assertion utility. No product callback or compatibility ABI.
//! Structured metadata tests call DetailedServicePort directly; this utility lets
//! existing parity/lifecycle fixtures assert values and local failure categories.
const rural = @import("rural");
const C = rural.product_contracts;
const Adapter = rural.service_application_port.Adapter;

pub const AssertionPort = struct {
    context: ?*anyopaque,
    submit: *const fn (?*anyopaque, C.CredentialScope, C.Request, C.Command) anyerror!C.Receipt = submit,
    query: *const fn (?*anyopaque, C.CredentialScope, C.QueryPlan) anyerror!C.ViewPacket = query,
    release: *const fn (?*anyopaque, C.ViewPacket) void = release,
};

pub fn adapter(value: *Adapter) AssertionPort { return .{ .context = value }; }
pub fn owner(value: *rural.service_wiring.ApplicationServicePort) !AssertionPort {
    _ = try value.detailedPort();
    return adapter(&value.adapter);
}
fn canonical(raw: ?*anyopaque) C.DetailedServicePort {
    const value: *Adapter = @ptrCast(@alignCast(raw.?));
    return value.detailedPort();
}
fn assertedError(code: C.RefusalCode) anyerror {
    return switch (code) {
        .unauthorized => error.Unauthorized,
        .forbidden => error.Forbidden,
        .stale_head => error.StaleHead,
        .conflict, .idempotency_conflict => error.Conflict,
        .limit_exceeded => error.LimitExceeded,
        .outcome_unknown => error.OutcomeUnknown,
        .schema_violation => error.SchemaViolation,
        .invalid_request => error.InvalidBody,
        .unsupported_operation => error.Unsupported,
        .credential_expired => error.Expired,
        .port_closed => error.PortClosed,
        .out_of_memory => error.OutOfMemory,
        .canceled => error.Canceled,
        else => error.InvalidResponse,
    };
}
fn submit(raw: ?*anyopaque, scope: C.CredentialScope, req: C.Request, command: C.Command) !C.Receipt {
    const port = canonical(raw);
    return switch (port.submit(raw, scope, req, command)) {
        .receipt => |value| value,
        .refusal => |value| assertedError(value.code),
    };
}
fn query(raw: ?*anyopaque, scope: C.CredentialScope, plan: C.QueryPlan) !C.ViewPacket {
    const port = canonical(raw);
    // Explicit fixture identity retained on retries; no runtime generated IDs.
    return switch (port.query(raw, scope, .{0xa5} ** 16, plan)) {
        .view => |value| value,
        .refusal => |value| assertedError(value.code),
    };
}
fn release(raw: ?*anyopaque, packet: C.ViewPacket) void {
    const port = canonical(raw); port.release(raw, packet);
}

test "assertion utility preserves category distinctions" {
    const std = @import("std");
    try std.testing.expectEqual(error.Conflict, assertedError(.idempotency_conflict));
    try std.testing.expectEqual(error.Forbidden, assertedError(.forbidden));
    try std.testing.expectEqual(error.OutOfMemory, assertedError(.out_of_memory));
}
