//! Local fixture producer loop. The transport is supplied by the service owner.
const outbox = @import("outbox");

pub const Submit = *const fn (request_id: []const u8, payload: []const u8) anyerror!void;

/// A lost reply leaves the first entry untouched. Only a matching durable
/// receipt callback may acknowledge it, so retries retain their identity.
pub fn sendFirst(box: *outbox.Outbox, submit: Submit) !void {
    const item = box.first() orelse return;
    submit(item.request_id, item.payload) catch |err| switch (err) { error.OutcomeUnknown => return, else => return err };
    try box.acknowledge(item.request_id);
}
