//! Pure bounded canonical-batch/data-row correspondence. No owner admission.
const std = @import("std");
const state = @import("../engine/state.zig");
const ledger = @import("paged_receipts.zig");
const disk = @import("paged_store.zig");

/// The actual owner must obtain these observations from the same immutable root.
/// Caller-supplied booleans are not custody, a read quote or request authority.
pub const Presence = struct { key: []const u8, present: bool };
const Expected = struct {
    key: []const u8,
    initially_present: bool = false,
    present: bool = false,
    value: ?[]const u8 = null,
};

fn logical(mutation: state.Mutation) []const u8 {
    return switch (mutation) {
        .put, .create => |entry| entry.key,
        .delete => |key| key,
    };
}
fn indexOf(expected: []const Expected, key: []const u8) ?usize {
    for (expected, 0..) |entry, i| if (std.mem.eql(u8, entry.key, key)) return i;
    return null;
}

/// Borrows all slices synchronously. Context/hash/head/reserved-key decisions
/// belong to the actual owner. This checks only the complete namespace-1 prefix;
/// full receipt/history/catalog audit and literal transformation remain required.
/// Fixed eight-entry table plus one 256-byte key buffer; no allocator or I/O.
/// Source-sized locals are not a compiled stack-profile qualification.
pub fn validate(request: state.Request, observations: []const Presence, staged_data: []const disk.Mutation, before_records: u64, after_records: u64) !void {
    if (request.command != .batch or request.command.batch.branch_id != 1)
        return error.UnsupportedNativeOperation;
    try state.validateRequestSize(.{ .max_mutations = 8, .max_key_bytes = 247, .max_value_bytes = 8192, .max_request_bytes = 80 * 1024, .max_branches = 16, .max_receipts = 15 }, request);
    var entries: [8]Expected = undefined;
    var count: usize = 0;
    var key_buffer: [256]u8 = undefined;
    // Independent expected table follows canonical request order, never staged
    // physical row order. Key encoding also rejects empty logical keys.
    for (request.command.batch.mutations) |mutation| {
        const key = logical(mutation);
        _ = try ledger.logicalKey(1, key, &key_buffer);
        if (indexOf(entries[0..count], key) == null) {
            entries[count] = .{ .key = key };
            count += 1;
        }
    }
    if (observations.len != count or staged_data.len != count)
        return error.InvalidDataCorrespondence;
    var seen: [8]bool = @splat(false);
    var initial_present: u64 = 0;
    for (observations) |observation| {
        const i = indexOf(entries[0..count], observation.key) orelse return error.InvalidDataCorrespondence;
        if (seen[i]) return error.InvalidDataCorrespondence;
        seen[i] = true;
        entries[i].initially_present = observation.present;
        entries[i].present = observation.present;
        if (observation.present) initial_present += 1;
    }
    if (initial_present > before_records) return error.InvalidDataCorrespondence;
    for (request.command.batch.mutations) |mutation| {
        const i = indexOf(entries[0..count], logical(mutation)).?;
        _ = try state.mutationPresence(mutation, entries[i].present);
        switch (mutation) {
            .put, .create => |entry| {
                entries[i].present = true;
                entries[i].value = entry.value;
            },
            .delete => {
                entries[i].present = false;
                entries[i].value = null;
            },
        }
    }
    var inserted: u64 = 0;
    var deleted: u64 = 0;
    for (entries[0..count]) |entry| {
        if (!entry.initially_present and entry.present) inserted += 1;
        if (entry.initially_present and !entry.present) deleted += 1;
    }
    const expected_records = if (inserted >= deleted)
        try std.math.add(u64, before_records, inserted - deleted)
    else
        try std.math.sub(u64, before_records, deleted - inserted);
    if (expected_records != after_records) return error.InvalidDataCorrespondence;
    for (staged_data, 0..) |actual, i| {
        if (i != 0 and std.mem.order(u8, staged_data[i - 1].key, actual.key) != .lt)
            return error.InvalidDataCorrespondence;
        if (actual.key.len < 10 or actual.key[0] != 1 or
            std.mem.readInt(u64, actual.key[1..9], .big) != 1)
            return error.InvalidDataCorrespondence;
        const expected = entries[
            indexOf(entries[0..count], actual.key[9..]) orelse
                return error.InvalidDataCorrespondence
        ];
        const encoded = try ledger.logicalKey(1, expected.key, &key_buffer);
        if (!std.mem.eql(u8, encoded, actual.key)) return error.InvalidDataCorrespondence;
        if (expected.present) {
            const value = actual.value orelse return error.InvalidDataCorrespondence;
            if (!std.mem.eql(u8, expected.value.?, value)) return error.InvalidDataCorrespondence;
        } else if (actual.value != null) return error.InvalidDataCorrespondence;
    }
}
