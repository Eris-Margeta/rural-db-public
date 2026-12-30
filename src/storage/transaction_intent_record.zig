//! Canonical evidence bytes for an external transaction effect. The record's
//! phase, actual quantity and evidence are observations of one stable intent.
const std = @import("std");
const t = @import("transaction_types.zig");
const r = @import("transaction_records.zig");
const g = t.grants;

pub const Phase = enum(u8) { reserved = 1, issued = 2, settled = 3, refused = 4, excess = 5 };

// RTI1, scope, epoch, client, grant key (resource and ID), parent, maximum,
// plan hash, phase, evidence hash slot, actual. Quantities are u64 LE. The
// resource uses the grant key's tag and fixed location slot. An absent hash
// is all zero bytes; every present address is a BLAKE3 multihash.
const magic = "RTI1";
const scope_at = magic.len;
const epoch_at = scope_at + 3 * @sizeOf(t.Id);
const client_at = epoch_at + @sizeOf(u64);
const grant_at = client_at + @sizeOf(t.Id);
const location_at = grant_at + 2 * @sizeOf(t.Id);
const id_at = location_at + 1 + @sizeOf(t.Id);
const parent_at = id_at + @sizeOf(t.Id);
const maximum_at = parent_at + @sizeOf(t.Id);
const plan_at = maximum_at + @sizeOf(u64);
const phase_at = plan_at + @sizeOf(t.Hash);
const evidence_at = phase_at + 1;
const actual_at = evidence_at + @sizeOf(t.Hash);
pub const size = actual_at + @sizeOf(u64);
const zero_hash: t.Hash = @splat(0);

pub const Record = struct {
    scope: t.Scope,
    epoch: u64,
    client: t.Id,
    resource: g.ResourceKey,
    id: t.Id,
    parent: t.Id,
    maximum: u64,
    plan: t.Hash,
    phase: Phase,
    evidence: ?t.Hash = null,
    actual: u64 = 0,

    pub fn encode(self: Record) error{InvalidRecord}![size]u8 {
        try self.validate();
        var bytes: [size]u8 = undefined;
        bytes[0..scope_at].* = magic.*;
        bytes[scope_at..epoch_at].* = self.scope.store_id ++ self.scope.tenant_id ++ self.scope.domain_id;
        r.number(bytes[epoch_at..client_at], self.epoch);
        bytes[client_at..grant_at].* = self.client;
        bytes[grant_at..parent_at].* = r.grantKey(self.resource, self.id);
        bytes[parent_at..maximum_at].* = self.parent;
        r.number(bytes[maximum_at..plan_at], self.maximum);
        bytes[plan_at..phase_at].* = self.plan;
        bytes[phase_at] = @intFromEnum(self.phase);
        bytes[evidence_at..actual_at].* = self.evidence orelse zero_hash;
        r.number(bytes[actual_at..], self.actual);
        return bytes;
    }

    pub fn decode(bytes: []const u8) error{Corrupt}!Record {
        if (bytes.len != size or !std.mem.eql(u8, bytes[0..scope_at], magic)) return error.Corrupt;
        const location_id = bytes[location_at + 1 .. id_at].*;
        const location: ?g.Location = switch (bytes[location_at]) {
            0 => if (std.mem.allEqual(u8, &location_id, 0)) null else return error.Corrupt,
            1 => .{ .device = location_id },
            2 => .{ .provider = location_id },
            else => return error.Corrupt,
        };
        const record: Record = .{
            .scope = .{
                .store_id = bytes[scope_at..][0..16].*,
                .tenant_id = bytes[scope_at + 16 ..][0..16].*,
                .domain_id = bytes[scope_at + 32 .. epoch_at].*,
            },
            .epoch = r.read(bytes[epoch_at..client_at]),
            .client = bytes[client_at..grant_at].*,
            .resource = .{
                .account_id = bytes[grant_at..][0..16].*,
                .unit_id = bytes[grant_at + 16 .. location_at].*,
                .location = location,
            },
            .id = bytes[id_at..parent_at].*,
            .parent = bytes[parent_at..maximum_at].*,
            .maximum = r.read(bytes[maximum_at..plan_at]),
            .plan = bytes[plan_at..phase_at].*,
            .phase = std.enums.fromInt(Phase, bytes[phase_at]) orelse return error.Corrupt,
            .evidence = try r.optional(bytes[evidence_at..actual_at]),
            .actual = r.read(bytes[actual_at..]),
        };
        record.validate() catch return error.Corrupt;
        return record;
    }

    pub fn sameIntent(self: Record, other: Record) bool {
        return self.scope.eql(other.scope) and self.epoch == other.epoch and std.meta.eql(self.client, other.client) and
            self.resource.eql(other.resource) and std.meta.eql(self.id, other.id) and std.meta.eql(self.parent, other.parent) and
            self.maximum == other.maximum and std.meta.eql(self.plan, other.plan);
    }

    fn validate(self: Record) error{InvalidRecord}!void {
        if (self.epoch == 0 or self.maximum == 0 or std.meta.eql(self.id, self.parent)) return error.InvalidRecord;
        _ = r.valid(self.plan) catch return error.InvalidRecord;
        if (self.evidence) |evidence| _ = r.valid(evidence) catch return error.InvalidRecord;
        const valid = switch (self.phase) {
            .reserved, .issued => self.evidence == null and self.actual == 0,
            .settled => self.evidence != null and self.actual <= self.maximum,
            .refused => self.evidence != null and self.actual == 0,
            .excess => self.evidence != null and self.actual > self.maximum,
        };
        if (!valid) return error.InvalidRecord;
    }
};

const testing = std.testing;
const plan_hash: t.Hash = .{ 0x1e, 0x20 } ++ @as([32]u8, @splat(0xc1));
const evidence_hash: t.Hash = .{ 0x1e, 0x20 } ++ @as([32]u8, @splat(0xe1));
const sample: Record = .{
    .scope = .{ .store_id = @splat(1), .tenant_id = @splat(2), .domain_id = @splat(3) },
    .epoch = 0x0182,
    .client = @splat(4),
    .resource = .{ .account_id = @splat(5), .unit_id = @splat(6) },
    .id = @splat(7),
    .parent = @splat(8),
    .maximum = 0x0234,
    .plan = plan_hash,
    .phase = .reserved,
};

test "transaction intent record canonical bytes and phase round trips" {
    const reserved = try sample.encode();
    try testing.expectEqual(242, reserved.len);
    try testing.expectEqualSlices(u8, "RTI1", reserved[0..4]);
    try testing.expectEqualSlices(u8, "\x82\x01\x00\x00\x00\x00\x00\x00", reserved[52..60]);
    try testing.expectEqualSlices(u8, &([_]u8{0} ** 17), reserved[108..125]);
    try testing.expectEqualSlices(u8, "\x34\x02\x00\x00\x00\x00\x00\x00", reserved[157..165]);
    try testing.expectEqualSlices(u8, &plan_hash, reserved[165..199]);
    try testing.expectEqualSlices(u8, &([_]u8{1} ++ [_]u8{0} ** 42), reserved[199..]);
    try testing.expectEqual(sample, try Record.decode(&reserved));

    const phases = [_]Record{
        withObservation(.issued, null, 0),
        withObservation(.settled, evidence_hash, 0),
        withObservation(.settled, evidence_hash, sample.maximum),
        withObservation(.refused, evidence_hash, 0),
        withObservation(.excess, evidence_hash, sample.maximum + 1),
        withObservation(.excess, evidence_hash, std.math.maxInt(u64)),
    };
    for (phases) |observed| {
        const bytes = try observed.encode();
        try testing.expectEqual(observed, try Record.decode(&bytes));
        try testing.expectEqual(bytes, try (try Record.decode(&bytes)).encode());
        try testing.expect(sample.sameIntent(observed));
    }
    var located = sample;
    located.resource.location = .{ .device = @splat(0) };
    const device = try located.encode();
    try testing.expectEqual(1, device[location_at]);
    try testing.expectEqual(located, try Record.decode(&device));
    try testing.expect(!sample.sameIntent(located));
    located.resource.location = .{ .provider = @splat(0) };
    const provider = try located.encode();
    try testing.expectEqual(2, provider[location_at]);
    try testing.expectEqual(located, try Record.decode(&provider));
    try testing.expect(!(try Record.decode(&device)).sameIntent(located));
    var alternate_plan = sample;
    alternate_plan.plan = evidence_hash;
    try testing.expect(!sample.sameIntent(alternate_plan));
}

fn withObservation(phase: Phase, evidence: ?t.Hash, actual: u64) Record {
    var out = sample;
    out.phase = phase;
    out.evidence = evidence;
    out.actual = actual;
    return out;
}

test "transaction intent record rejects invalid framing and arithmetic" {
    const reserved = try sample.encode();
    for (0..size) |i| try testing.expectError(error.Corrupt, Record.decode(reserved[0..i]));
    try testing.expectError(error.Corrupt, Record.decode(&(reserved ++ [_]u8{0})));
    const malformed_offsets = [_]usize{ 0, location_at, location_at + 1, plan_at, phase_at, evidence_at, actual_at };
    for (malformed_offsets) |offset| {
        var changed = reserved;
        changed[offset] = 0xff;
        try testing.expectError(error.Corrupt, Record.decode(&changed));
    }
    var changed = reserved;
    changed[parent_at..maximum_at].* = changed[id_at..parent_at].*;
    try testing.expectError(error.Corrupt, Record.decode(&changed));
    changed = reserved;
    @memset(changed[epoch_at..client_at], 0);
    try testing.expectError(error.Corrupt, Record.decode(&changed));
    changed = reserved;
    @memset(changed[maximum_at..plan_at], 0);
    try testing.expectError(error.Corrupt, Record.decode(&changed));
    changed = try withObservation(.settled, evidence_hash, sample.maximum).encode();
    r.number(changed[actual_at..], sample.maximum + 1);
    try testing.expectError(error.Corrupt, Record.decode(&changed));
    const invalid = [_]Record{
        withObservation(.reserved, evidence_hash, 0),
        withObservation(.issued, null, 1),
        withObservation(.settled, null, 0),
        withObservation(.settled, evidence_hash, sample.maximum + 1),
        withObservation(.refused, null, 0),
        withObservation(.refused, evidence_hash, 1),
        withObservation(.excess, null, sample.maximum + 1),
        withObservation(.excess, evidence_hash, sample.maximum),
        withObservation(.excess, zero_hash, sample.maximum + 1),
    };
    for (invalid) |record| try testing.expectError(error.InvalidRecord, record.encode());
}
