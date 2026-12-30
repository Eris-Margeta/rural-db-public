//! Small independent oracle for bounded document state sequences.
//! It models only identity, value, revision, branch head and request receipts.
const std = @import("std");

pub const max_records = 8;
pub const max_receipts = 32;
pub const max_mutations = 16;
pub const max_value_bytes = 256;
pub const Error = error{ HeadConflict, Exists, Missing, RevisionConflict, IdempotencyConflict, Capacity, InvalidBatch, ValueTooLarge };
pub const Kind = enum { create, replace, delete };
pub const Operation = struct { kind: Kind, id: u8, value: []const u8 = "", expected_revision: u64 = 0 };
pub const Request = struct { id: u8, expected_head: u64, operations: []const Operation };
pub const Receipt = struct { request_id: u8, fingerprint: u64, head: u64 };
pub const Record = struct { present: bool = false, value: []const u8 = "", revision: u64 = 0 };
pub const State = struct {
    records: [max_records]Record = [_]Record{.{}} ** max_records,
    head: u64 = 0,
    receipts: [max_receipts]Receipt = undefined,
    receipt_count: usize = 0,

    pub fn get(self: *const State, id: u8) Record { return self.records[id]; }

    /// Validates against a private copy, so a late error cannot publish a prefix.
    pub fn apply(self: *State, request: Request) Error!Receipt {
        if (request.operations.len == 0 or request.operations.len > max_mutations) return error.InvalidBatch;
        for (request.operations) |op| {
            if (op.id >= max_records) return error.InvalidBatch;
            if (op.value.len > max_value_bytes) return error.ValueTooLarge;
        }
        const fp = fingerprint(request);
        for (self.receipts[0..self.receipt_count]) |receipt| {
            if (receipt.request_id == request.id) {
                if (receipt.fingerprint != fp) return error.IdempotencyConflict;
                return receipt;
            }
        }
        if (request.expected_head != self.head) return error.HeadConflict;
        if (self.receipt_count == max_receipts) return error.Capacity;
        var next = self.records;
        const next_head = self.head + 1;
        for (request.operations) |op| {
            const old = next[op.id];
            switch (op.kind) {
                .create => { if (old.present) return error.Exists; next[op.id] = .{ .present = true, .value = op.value, .revision = old.revision + 1 }; },
                .replace => { if (!old.present) return error.Missing; if (old.revision != op.expected_revision) return error.RevisionConflict; next[op.id] = .{ .present = true, .value = op.value, .revision = old.revision + 1 }; },
                .delete => { if (!old.present) return error.Missing; if (old.revision != op.expected_revision) return error.RevisionConflict; next[op.id] = .{ .revision = old.revision + 1 }; },
            }
        }
        const receipt: Receipt = .{ .request_id = request.id, .fingerprint = fp, .head = next_head };
        self.records = next;
        self.head = next_head;
        self.receipts[self.receipt_count] = receipt;
        self.receipt_count += 1;
        return receipt;
    }
};

fn fingerprint(request: Request) u64 {
    var h = std.hash.Wyhash.init(0);
    h.update(&.{request.id});
    h.update(std.mem.asBytes(&request.expected_head));
    for (request.operations) |op| {
        h.update(&.{ @intFromEnum(op.kind), op.id });
        h.update(std.mem.asBytes(&op.expected_revision));
        h.update(op.value);
    }
    return h.final();
}

test "oracle preserves atomicity, preconditions, retry identity and delete retry" {
    var state: State = .{};
    const create = [_]Operation{.{ .kind = .create, .id = 0, .value = "one" }};
    const first = try state.apply(.{ .id = 1, .expected_head = 0, .operations = &create });
    try std.testing.expectEqual(first.head, (try state.apply(.{ .id = 1, .expected_head = 0, .operations = &create })).head);
    const changed = [_]Operation{.{ .kind = .create, .id = 1, .value = "different" }};
    try std.testing.expectError(error.IdempotencyConflict, state.apply(.{ .id = 1, .expected_head = 0, .operations = &changed }));
    const late_failure = [_]Operation{ .{ .kind = .create, .id = 1, .value = "two" }, .{ .kind = .create, .id = 0, .value = "duplicate" } };
    try std.testing.expectError(error.Exists, state.apply(.{ .id = 2, .expected_head = 1, .operations = &late_failure }));
    try std.testing.expectEqual(@as(u64, 1), state.head);
    try std.testing.expect(!state.get(1).present);
    const deletion = [_]Operation{.{ .kind = .delete, .id = 0, .expected_revision = 1 }};
    const deleted = try state.apply(.{ .id = 3, .expected_head = 1, .operations = &deletion });
    try std.testing.expect(!state.get(0).present);
    try std.testing.expectEqual(deleted.head, (try state.apply(.{ .id = 3, .expected_head = 1, .operations = &deletion })).head);
}

test "oracle rejects work outside its declared resource bounds without publication" {
    var state: State = .{};
    const oversized = [_]Operation{.{ .kind = .create, .id = 0, .value = &([_]u8{'x'} ** (max_value_bytes + 1)) }};
    try std.testing.expectError(error.ValueTooLarge, state.apply(.{ .id = 1, .expected_head = 0, .operations = &oversized }));
    try std.testing.expectEqual(@as(u64, 0), state.head);
    try std.testing.expectEqual(@as(usize, 0), state.receipt_count);
}
