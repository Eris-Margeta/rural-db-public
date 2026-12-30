//! Pure durable retry-window decisions; the database owns identity, authority,
//! persistence and reader quiescence. These decisions perform no effects.
const std = @import("std");

pub const State = struct { active: u64 = 1, floor: u64 = 1, max_sealed: u8 = 2 };
pub const Lookup = enum { absent, matching, conflict };
pub const Admission = enum { new_identity, replay };
pub const Error = error{ InvalidState, ReceiptExpired, FutureEpoch, RequestConflict, SealedEpoch, ReceiptCapacity, WrongEpoch, EpochExhausted, PinsBusy };

pub fn validate(state: State) Error!void {
    if (state.active == 0 or state.floor == 0 or state.floor > state.active or
        state.max_sealed == 0 or state.active - state.floor > state.max_sealed) return error.InvalidState;
}

pub fn admit(state: State, epoch: u64, lookup: Lookup, data_room: bool) Error!Admission {
    try validate(state);
    if (epoch < state.floor) return error.ReceiptExpired;
    if (epoch > state.active) return error.FutureEpoch;
    switch (lookup) {
        .conflict => return error.RequestConflict,
        .matching => return .replay,
        .absent => {},
    }
    if (epoch != state.active) return error.SealedEpoch;
    if (!data_room) return error.ReceiptCapacity;
    return .new_identity;
}

pub fn prepareRotate(state: State, expected_active: u64, new_floor: u64, pins_busy: bool) Error!State {
    try validate(state);
    if (expected_active != state.active) return error.WrongEpoch;
    const next = std.math.add(u64, state.active, 1) catch return error.EpochExhausted;
    if (new_floor > state.active) return error.InvalidState;
    if (new_floor < state.floor or new_floor > next or new_floor == 0 or
        next - new_floor > state.max_sealed) return error.InvalidState;
    if (pins_busy) return error.PinsBusy;
    return .{ .active = next, .floor = new_floor, .max_sealed = state.max_sealed };
}
