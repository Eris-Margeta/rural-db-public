//! Renderer-neutral Compass presentation.  Values retain their source meaning
//! and a shared surface receives only explicitly shareable fragments.
const intent = @import("../intent/compass.zig");
const mandate = @import("../intent/mandate.zig");

pub const Priority = intent.Priority;
pub const Model = struct {
    owner_id: []const u8,
    context: []const u8,
    revision: u64,
    state: intent.State,
    priorities: []const Priority,
    signal_count: usize,
    shared: bool,
    mandate_status: ?mandate.Status = null,
    mandate_current: ?bool = null,
};

pub fn build(compass: *const intent.Compass, shared_surface: bool, current_mandate: ?*const mandate.Mandate, now_ms: u64) Model {
    if (shared_surface and !compass.canDiscloseToShared()) return .{ .owner_id = "", .context = "", .revision = compass.revision, .state = compass.state, .priorities = &.{}, .signal_count = 0, .shared = true, .mandate_status = if (current_mandate) |item| item.status else null, .mandate_current = false };
    // This is a borrowed projection for a single render.  The Compass owner
    // retains all storage and mutation authority.
    const priorities: []const Priority = compass.priorities[0..compass.priority_count];
    return .{ .owner_id = compass.owner_id, .context = compass.context, .revision = compass.revision, .state = compass.state, .priorities = priorities, .signal_count = compass.signal_count, .shared = shared_surface, .mandate_status = if (current_mandate) |item| item.status else null, .mandate_current = if (current_mandate) |item| item.permits(compass, item.permitted_actions, now_ms) else null };
}
