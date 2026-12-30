//! Literal physical transformation facts, never request or certificate authority.
const std = @import("std");
const disk = @import("paged_store.zig");
pub const Facts = struct { old_root: disk.RootId, new_root: disk.RootId, old_records: u64, new_records: u64, changes: usize };
/// Caller binds equal validated summary Context and reserves this cumulative
/// scan allowance on the actual provider. This function grants no admission.
pub fn quote(old: *const disk.NativeReadView, new: *const disk.NativeReadView) !u64 {
    try roots(old, new);
    return std.math.add(u64, old.fileBytes(), new.fileBytes()) catch error.CounterOverflow;
}
fn roots(old: *const disk.NativeReadView, new: *const disk.NativeReadView) !void {
    const x = old.physicalIdentity();
    const y = new.physicalIdentity();
    if (!std.meta.eql(old.identity(), x) or !std.meta.eql(new.identity(), y)) return error.StaleRoot;
    if (!std.mem.eql(u8, &x.store_id, &y.store_id) or !std.mem.eql(u8, &x.incarnation, &y.incarnation) or
        x.branch_id != 1 or y.branch_id != 1 or x.head != x.sequence or y.head != y.sequence or
        x.receipt_epoch != 1 or y.receipt_epoch != 1 or x.receipt_floor != 1 or y.receipt_floor != 1 or
        x.receipt_sequence_floor != 1 or y.receipt_sequence_floor != 1) return error.StaleRoot;
    if (y.sequence != (std.math.add(u64, x.sequence, 1) catch return error.InvalidGeneration) or y.sequence > 15 or
        y.generation != (std.math.add(u64, x.generation, 1) catch return error.InvalidGeneration)) return error.InvalidGeneration;
}
fn cursor(view: *const disk.NativeReadView, it: *const disk.NativeIterator) !void {
    if (!std.meta.eql(it.view.identity(), view.identity()) or
        !std.meta.eql(it.view.physicalIdentity(), view.physicalIdentity()) or it.view.custodyNonce() != view.custodyNonce() or
        it.slot != 0 or it.stop != view.recordCount()) return error.StaleRoot;
}
fn equalNext(it: *disk.NativeIterator, expected: disk.Entry, key: []u8, value: []u8, count: *u64) !void {
    const actual = (try it.nextInto(key, value, null)) orelse return error.TransformationMismatch;
    if (!std.mem.eql(u8, actual.key, expected.key) or !std.mem.eql(u8, actual.value, expected.value)) return error.TransformationMismatch;
    count.* = try std.math.add(u64, count.*, 1);
}
/// Both cursors are caller-owned pre-admitted full ranges. Consumes them but
/// never acquires/releases pins. Caller deinitializes them on every path.
/// Changes and views must remain immutable and alive; failures consume prefixes.
/// Buffer footprint 16896 bytes is not a qualification of the native call stack.
pub fn validate(old: *const disk.NativeReadView, new: *const disk.NativeReadView, old_cursor: *disk.NativeIterator, new_cursor: *disk.NativeIterator, changes: []const disk.Mutation) !Facts {
    try roots(old, new);
    try cursor(old, old_cursor);
    try cursor(new, new_cursor);
    if (changes.len > 21) return error.MutationLimit;
    for (changes, 0..) |change, i| {
        if (change.key.len == 0 or change.key.len > 256) return error.KeyLimit;
        if (change.value) |v| if (v.len > 8192) return error.ValueLimit;
        if (i != 0 and std.mem.order(u8, changes[i - 1].key, change.key) != .lt) return error.UnsortedMutations;
    }
    var old_key: [256]u8 = undefined;
    var new_key: [256]u8 = undefined;
    var old_value: [8192]u8 = undefined;
    var new_value: [8192]u8 = undefined;
    var seen_old: u64 = 0;
    var seen_new: u64 = 0;
    var ci: usize = 0;
    while (try old_cursor.nextInto(&old_key, &old_value, null)) |row| {
        seen_old = try std.math.add(u64, seen_old, 1);
        while (ci < changes.len and std.mem.order(u8, changes[ci].key, row.key) == .lt) : (ci += 1) {
            if (changes[ci].value) |v| try equalNext(new_cursor, .{ .key = changes[ci].key, .value = v }, &new_key, &new_value, &seen_new);
        }
        if (ci < changes.len and std.mem.eql(u8, changes[ci].key, row.key)) {
            if (changes[ci].value) |v| try equalNext(new_cursor, .{ .key = changes[ci].key, .value = v }, &new_key, &new_value, &seen_new);
            ci += 1;
        } else try equalNext(new_cursor, row, &new_key, &new_value, &seen_new);
    }
    while (ci < changes.len) : (ci += 1) {
        if (changes[ci].value) |v| try equalNext(new_cursor, .{ .key = changes[ci].key, .value = v }, &new_key, &new_value, &seen_new);
    }
    if (try new_cursor.nextInto(&new_key, &new_value, null) != null or seen_old != old.recordCount() or seen_new != new.recordCount()) return error.TransformationMismatch;
    return .{ .old_root = old.physicalIdentity(), .new_root = new.physicalIdentity(), .old_records = seen_old, .new_records = seen_new, .changes = changes.len };
}
