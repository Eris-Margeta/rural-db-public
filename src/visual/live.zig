//! Bounded visible-view refresh scheduler. It is independent of transport and
//! only emits a poll when a view is visible, due, and no request is in flight.
const contracts = @import("../product/contracts.zig");

pub const max_polls_per_second: u64 = 5;
pub const min_poll_interval_ms: u64 = 1000 / max_polls_per_second;

pub const State = struct {
    visible: bool = true,
    in_flight: bool = false,
    needs_refresh: bool = true,
    resnapshot_required: bool = false,
    last_poll_ms: ?u64 = null,
    generation: u64 = 0,
    applied_generation: u64 = 0,
    unchanged_responses: u64 = 0,

    pub fn requestRefresh(self: *State) void {
        self.needs_refresh = true;
    }
    pub fn setVisible(self: *State, visible: bool) void {
        self.visible = visible;
    }
    pub fn requireResnapshot(self: *State) void {
        self.resnapshot_required = true;
        self.needs_refresh = true;
    }
    pub fn beginPoll(self: *State, now_ms: u64) ?u64 {
        if (!self.visible or self.in_flight or !self.needs_refresh) return null;
        if (self.last_poll_ms) |last| if (now_ms -| last < min_poll_interval_ms) return null;
        self.generation += 1;
        self.last_poll_ms = now_ms;
        self.in_flight = true;
        self.needs_refresh = false;
        return self.generation;
    }
    /// Returns true only when this response may replace the currently rendered view.
    pub fn finish(self: *State, generation: u64, unchanged: bool, overflow_or_expired: bool) bool {
        if (generation != self.generation or generation <= self.applied_generation) return false;
        self.in_flight = false;
        if (overflow_or_expired) {
            self.requireResnapshot();
            return false;
        }
        self.applied_generation = generation;
        if (unchanged) self.unchanged_responses += 1;
        return !unchanged;
    }
    pub fn applyError(self: *State, generation: u64) void {
        if (generation == self.generation) self.in_flight = false;
    }
};

pub fn isDisconnected(code: contracts.ErrorCode) bool {
    return code == .unauthorized or code == .storage_unavailable or code == .corrupt_store;
}
