//! Local validation for an independently pinned transaction repair target.
//! Policy supplies inclusion, type and copy revision. This module checks the
//! replacement bytes and local shape. It does not publish or traverse a closure.
const std = @import("std");
const slots = @import("transaction_slots.zig");
const arena = @import("arena.zig");
const r = @import("transaction_records.zig");
const t = @import("transaction_types.zig");
const wire = @import("transaction_wire.zig");
const outcome = @import("transaction_outcome.zig");
const tree = @import("transaction_tree.zig");
const rlo = @import("large_object.zig");

pub const Kind = enum { descriptor, request, reply, page, root, branch, part, blob };

pub const Target = struct {
    slot: slots.Slot,
    kind: Kind,
    address: arena.Hash,
    length: u64,
    copy_revision: u64,

    /// Validate exact size, address and local format. The caller must still
    /// authorize this expectation against independent evidence and verify the
    /// full current store after installing the staged replacement.
    pub fn validate(self: Target, bytes: []const u8) !void {
        try self.validateExpectation();
        if (self.length != bytes.len) return error.LengthMismatch;
        if (!std.meta.eql(self.address, arena.blake3Multihash(bytes))) return error.AddressMismatch;

        switch (self.kind) {
            .descriptor => try descriptor(self, bytes),
            .request => try request(self.slot, bytes),
            .reply => try reply(self.slot, bytes),
            .page => try page(bytes),
            .root => _ = rlo.decode(bytes, null) catch return error.InvalidObject,
            .branch => try branch(bytes),
            // These payloads are opaque. In particular a magic prefix in a
            // blob or part does not select a parser for its contents.
            .part, .blob => {},
        }
    }

    /// Check bounded lengths and pinned slot shape before reading a
    /// candidate from its source.
    pub fn validateExpectation(self: Target) !void {
        if (self.copy_revision == 0 or self.slot.epoch == 0) return error.InvalidTarget;
        _ = r.valid(self.address) catch return error.InvalidTarget;
        _ = r.valid(self.slot.descriptor) catch return error.InvalidTarget;
        if (self.slot.previous) |previous| {
            _ = r.valid(previous) catch return error.InvalidTarget;
            if (self.slot.generation == 0 or std.meta.eql(previous, self.slot.descriptor)) return error.InvalidTarget;
        } else if (self.slot.generation != 0) return error.InvalidTarget;

        const bounds: struct { min: u64, max: u64 } = switch (self.kind) {
            .descriptor => .{ .min = r.desc_size, .max = r.desc_size },
            .request => .{ .min = request_prefix_size, .max = t.max_request },
            .reply => .{ .min = reply_fixed_size, .max = outcome.max_outcome },
            .page => .{ .min = page_header_size + 1, .max = page_header_size + tree.max_key_bytes + tree.max_value_bytes },
            .root => .{ .min = rlo.header_bytes, .max = rlo.max_page_bytes },
            .branch => .{ .min = rlo.header_bytes + @sizeOf(arena.Hash), .max = rlo.max_page_bytes },
            .part => .{ .min = 1, .max = rlo.max_part_size },
            .blob => .{ .min = 0, .max = (arena.Options{}).max_blob_bytes },
        };
        if (self.length < bounds.min or self.length > bounds.max) return error.InvalidTarget;
    }
};

fn descriptor(target: Target, bytes: []const u8) !void {
    const saved = r.Descriptor.decode(bytes) catch return error.InvalidObject;
    if (saved.live_replies > saved.generation) return error.InvalidObject;
    if (!saved.scope.eql(target.slot.scope)) return error.WrongScope;
    if (saved.epoch != target.slot.epoch) return error.WrongEpoch;
    const generation = target.slot.generation;
    if (saved.generation > generation) return error.WrongGeneration;
    if (saved.generation == generation) {
        if (!std.meta.eql(target.address, target.slot.descriptor) or
            !std.meta.eql(saved.previous, target.slot.previous)) return error.WrongGeneration;
    } else if (generation - saved.generation == 1) {
        if (!std.meta.eql(@as(?arena.Hash, target.address), target.slot.previous))
            return error.WrongGeneration;
    }
}

const request_prefix_size = 4 + 2 + 2 + @sizeOf(t.Scope);

fn workspace(comptime T: type, count: usize) usize {
    return @sizeOf(T) * count + @alignOf(T) - 1;
}

// The wire decoder only allocates row arrays. Calculate the worst-case
// workspace from the canonical limits instead of allocating the input size.
const request_workspace = @max(
    workspace(t.Expected, t.max_keys) + workspace(t.Write, t.max_keys) +
        workspace(t.Fact, t.max_facts) + workspace(t.Pin, t.max_pins) +
        workspace(t.grants.Allocation, t.max_allocations),
    workspace(t.Floor, t.max_floors),
);

fn request(slot: slots.Slot, bytes: []const u8) !void {
    if (slot.generation == 0) return error.WrongGeneration;
    // Describe, Resolve, Watch and ReadAt never produce a saved request.
    const operation = int(u16, bytes[6..]);
    switch (operation) {
        @intFromEnum(t.Operation.commit), @intFromEnum(t.Operation.retire), @intFromEnum(t.Operation.checkpoint) => {},
        else => return error.InvalidObject,
    }
    var scratch: [request_workspace]u8 = undefined;
    var fixed = std.heap.FixedBufferAllocator.init(&scratch);
    const saved = wire.decode(fixed.allocator(), bytes) catch return error.InvalidObject;
    if (!saved.scope().eql(slot.scope)) return error.WrongScope;
    switch (saved) {
        .commit => |q| if (q.epoch != slot.epoch) return error.WrongEpoch,
        .retire => |q| if (q.through <= q.expected_floor) return error.InvalidObject,
        .checkpoint => |q| if (q.generation >= slot.generation) return error.WrongGeneration,
        else => unreachable,
    }
}

// RTO1 stores one sequence span per stream. The actual request/digest match
// remains the recovery check, because those bytes are absent from this target.
const reply_scope_offset = 4;
const reply_serial_offset = reply_scope_offset + @sizeOf(t.Scope) + @sizeOf(t.Id);
const reply_generation_offset = reply_serial_offset + @sizeOf(u64) + @sizeOf(t.Digest);
const reply_spans_offset = reply_generation_offset + @sizeOf(u64) + @sizeOf(u32);
const reply_fixed_size = reply_spans_offset + @sizeOf(t.Hash);

fn reply(slot: slots.Slot, bytes: []const u8) !void {
    if (!std.mem.startsWith(u8, bytes, "RTO1") or int(u64, bytes[reply_serial_offset..]) == 0)
        return error.InvalidObject;
    const scope = slot.scope;
    if (!std.mem.eql(u8, bytes[reply_scope_offset..][0..@sizeOf(t.Scope)], &(scope.store_id ++ scope.tenant_id ++ scope.domain_id)))
        return error.WrongScope;
    const generation = int(u64, bytes[reply_generation_offset..]);
    if (generation == 0 or generation > slot.generation) return error.WrongGeneration;
    const count = int(u32, bytes[reply_spans_offset - @sizeOf(u32) ..]);
    if (count > t.max_facts) return error.InvalidObject;

    var rest = bytes[reply_spans_offset .. bytes.len - @sizeOf(t.Hash)];
    var previous: []const u8 = "";
    var remaining: u64 = t.max_facts;
    for (0..count) |_| {
        if (rest.len < @sizeOf(u32) + 2 * @sizeOf(u64)) return error.InvalidObject;
        const length = int(u32, rest);
        rest = rest[@sizeOf(u32)..];
        if (length == 0 or length > t.max_stream or length + 2 * @sizeOf(u64) > rest.len)
            return error.InvalidObject;
        const stream = rest[0..length];
        if (std.mem.order(u8, previous, stream) != .lt) return error.InvalidObject;
        const first = int(u64, rest[length..]);
        const last = int(u64, rest[length + @sizeOf(u64) ..]);
        if (first == 0 or last < first or last - first >= remaining) return error.InvalidObject;
        remaining -= last - first + 1;
        previous = stream;
        rest = rest[length + 2 * @sizeOf(u64) ..];
    }
    if (rest.len != 0) return error.InvalidObject;
    _ = r.valid(bytes[bytes.len - @sizeOf(t.Hash) ..][0..@sizeOf(t.Hash)].*) catch return error.InvalidObject;
}

// The existing AVL node parser is private to the tree. Check standalone
// bounds and child reference shape here. Height against an actual child and
// global key ordering are verified during recovery.
const page_magic = "RTAVL001";
const page_refs_offset = page_magic.len + @sizeOf(u16) + @sizeOf(u32);
const page_ref_size = 1 + @sizeOf(t.Hash);
const page_header_size = page_refs_offset + 2 * page_ref_size;

fn page(bytes: []const u8) !void {
    if (!std.mem.startsWith(u8, bytes, page_magic)) return error.InvalidObject;
    const key_len = int(u16, bytes[page_magic.len..]);
    const value_len = int(u32, bytes[page_magic.len + @sizeOf(u16) ..]);
    if (key_len == 0 or key_len > tree.max_key_bytes or value_len > tree.max_value_bytes or
        bytes.len != page_header_size + @as(usize, key_len) + value_len) return error.InvalidObject;
    const left = try pageHeight(bytes[page_refs_offset..][0..page_ref_size]);
    const right = try pageHeight(bytes[page_refs_offset + page_ref_size ..][0..page_ref_size]);
    if (@max(left, right) - @min(left, right) > 1) return error.InvalidObject;
}

fn pageHeight(raw: *const [page_ref_size]u8) !u8 {
    if (raw[0] == 0) {
        if (!std.mem.allEqual(u8, raw[1..], 0)) return error.InvalidObject;
    } else {
        // transaction_tree bounds representable AVL height at 96.
        if (raw[0] >= 96) return error.InvalidObject;
        _ = r.valid(raw[1..].*) catch return error.InvalidObject;
    }
    return raw[0];
}

fn branch(bytes: []const u8) !void {
    // Reuse nonroot structural rules. The parent supplies the child header
    // independently during closure verification, including short right edges.
    const header: rlo.Header = .{
        .level = bytes[4],
        .part_size = std.mem.readInt(u32, bytes[5..9], .big),
        .length = std.mem.readInt(u64, bytes[9..17], .big),
    };
    _ = rlo.decode(bytes, header) catch return error.InvalidObject;
}

fn int(comptime T: type, bytes: []const u8) T {
    return std.mem.readInt(T, bytes[0..@sizeOf(T)], .little);
}

const e = std.testing;
const fixture_scope: t.Scope = .{ .store_id = @splat(1), .tenant_id = @splat(2), .domain_id = @splat(3) };
const prior = .{ 0x1e, 0x20 } ++ [_]u8{4} ** 32;
const head = .{ 0x1e, 0x20 } ++ [_]u8{5} ** 32;
const hash = .{ 0x1e, 0x20 } ++ [_]u8{6} ** 32;
const fixture_slot: slots.Slot = .{ .scope = fixture_scope, .epoch = 7, .generation = 3, .descriptor = head, .previous = prior };
const fixture_commit: t.Commit = .{ .scope = fixture_scope, .client = @splat(4), .epoch = fixture_slot.epoch, .serial = 1, .reply = hash };

fn fixture(kind: Kind, bytes: []const u8) Target {
    return .{ .kind = kind, .slot = fixture_slot, .length = bytes.len, .address = arena.blake3Multihash(bytes), .copy_revision = 8 };
}

test "custody repair target rejects a valid unrelated replacement and bounds opaque bytes" {
    const bytes = "first";
    const target = fixture(.blob, bytes);
    try target.validate(bytes);
    try e.expectError(error.AddressMismatch, target.validate("other"));
    try e.expectError(error.LengthMismatch, target.validate("first!"));
    var invalid = target;
    invalid.copy_revision = 0;
    try e.expectError(error.InvalidTarget, invalid.validate(bytes));
    invalid = target;
    invalid.slot.previous = null;
    try e.expectError(error.InvalidTarget, invalid.validate(bytes));
    invalid = target;
    invalid.address[0] = 0;
    try e.expectError(error.InvalidTarget, invalid.validate(bytes));
    invalid = fixture(.part, bytes);
    invalid.length = rlo.max_part_size + 1;
    try e.expectError(error.InvalidTarget, invalid.validateExpectation());
    try e.expectError(error.InvalidTarget, fixture(.part, "").validate(""));
    try fixture(.blob, "").validate("");
    try fixture(.blob, "RTD1 opaque payload").validate("RTD1 opaque payload");
}

test "custody repair target verifies descriptor identity, scope, epoch and pinned cut" {
    const genesis: r.Descriptor = .{ .scope = fixture_scope, .epoch = fixture_slot.epoch };
    const genesis_bytes = genesis.encode();
    const genesis_address = arena.blake3Multihash(&genesis_bytes);
    var descriptor_record: r.Descriptor = .{
        .scope = fixture_scope,
        .epoch = fixture_slot.epoch,
        .generation = 1,
        .previous = genesis_address,
        .op = .commit,
        .client = fixture_commit.client,
        .serial = fixture_commit.serial,
        .request = hash,
        .outcome = hash,
    };
    descriptor_record.roots[@intFromEnum(r.Table.history)] = hash;
    const bytes = descriptor_record.encode();
    var target = fixture(.descriptor, &bytes);
    target.slot.generation = 1;
    target.slot.descriptor = target.address;
    target.slot.previous = genesis_address;
    try target.validate(&bytes);

    var earlier = fixture(.descriptor, &genesis_bytes);
    earlier.slot = target.slot;
    try earlier.validate(&genesis_bytes);

    var wrong = target;
    wrong.slot.scope.tenant_id[0] ^= 1;
    try e.expectError(error.WrongScope, wrong.validate(&bytes));
    wrong = target;
    wrong.slot.epoch += 1;
    try e.expectError(error.WrongEpoch, wrong.validate(&bytes));
    wrong = target;
    wrong.slot.previous = prior;
    try e.expectError(error.WrongGeneration, wrong.validate(&bytes));
    earlier.slot.previous = prior;
    try e.expectError(error.WrongGeneration, earlier.validate(&genesis_bytes));

    var malformed = bytes;
    malformed[malformed.len - 1] ^= 1;
    try e.expectError(error.InvalidObject, fixture(.descriptor, &malformed).validate(&malformed));
}

test "custody repair target verifies canonical transaction requests and saved outcome shape" {
    const a = e.allocator;
    const request_bytes = try wire.encode(a, .{ .commit = fixture_commit });
    defer a.free(request_bytes);
    const target = fixture(.request, request_bytes);
    try target.validate(request_bytes);
    var wrong = target;
    wrong.slot.epoch += 1;
    try e.expectError(error.WrongEpoch, wrong.validate(request_bytes));
    wrong = target;
    wrong.slot.scope.tenant_id[0] ^= 1;
    try e.expectError(error.WrongScope, wrong.validate(request_bytes));
    const read_only = try wire.encode(a, .{ .describe = .{ .scope = fixture_scope } });
    defer a.free(read_only);
    try e.expectError(error.InvalidObject, fixture(.request, read_only).validate(read_only));
    try e.expectError(error.InvalidObject, fixture(.request, request_bytes[0 .. request_bytes.len - 1]).validate(request_bytes[0 .. request_bytes.len - 1]));

    var commit = fixture_commit;
    commit.facts = &.{
        .{ .stream = "alpha", .sequence = 10, .kind = 1, .schema = 1, .payload = hash },
        .{ .stream = "beta", .sequence = 1, .kind = 1, .schema = 1, .payload = hash },
    };
    const raw = try wire.encode(a, .{ .commit = commit });
    defer a.free(raw);
    const outcome_bytes = try outcome.encode(a, commit, wire.digest(raw), 2);
    defer a.free(outcome_bytes);
    const saved = fixture(.reply, outcome_bytes);
    try saved.validate(outcome_bytes);
    var oversized_cut = saved;
    oversized_cut.slot.generation = 1;
    try e.expectError(error.WrongGeneration, oversized_cut.validate(outcome_bytes));
    outcome_bytes[reply_scope_offset] ^= 1;
    try e.expectError(error.WrongScope, fixture(.reply, outcome_bytes).validate(outcome_bytes));
    outcome_bytes[reply_scope_offset] ^= 1;
    const first = reply_spans_offset + @sizeOf(u32) + "alpha".len;
    std.mem.writeInt(u64, outcome_bytes[first + @sizeOf(u64) ..][0..8], std.math.maxInt(u64), .little);
    try e.expectError(error.InvalidObject, fixture(.reply, outcome_bytes).validate(outcome_bytes));
}

test "custody repair target validates a saved request at all row limits" {
    var names: [t.max_keys][2]u8 = undefined;
    var expected: [t.max_keys]t.Expected = undefined;
    var writes: [t.max_keys]t.Write = undefined;
    for (&names, &expected, &writes, 0..) |*name, *compare, *write, index| {
        std.mem.writeInt(u16, name, @intCast(index), .big);
        compare.* = .{ .key = name, .generation = 0 };
        write.* = .{ .key = name, .address = hash };
    }
    var facts: [t.max_facts]t.Fact = undefined;
    for (&facts, 1..) |*fact, sequence|
        fact.* = .{ .stream = "log", .sequence = sequence, .kind = 1, .schema = 1, .payload = hash };
    var pins: [t.max_pins]t.Pin = undefined;
    for (&pins, 1..) |*pin, index| {
        var id: t.Id = @splat(0);
        std.mem.writeInt(u16, id[0..2], @intCast(index), .big);
        pin.* = .{ .id = id, .kind = .blob, .root = hash, .owner = fixture_commit.client, .op = .acquire };
    }
    const allocation: t.grants.Allocation = .{
        .scope = fixture_scope,
        .resource = .{ .account_id = @splat(7), .unit_id = @splat(8) },
        .reservation_id = @splat(9),
        .parent_reservation_id = null,
        .previous_generation = 1,
        .operation = .spend,
        .quantity = 1,
    };
    const allocations: [t.max_allocations]t.grants.Allocation = @splat(allocation);
    var commit = fixture_commit;
    commit.expected = &expected;
    commit.writes = &writes;
    commit.facts = &facts;
    commit.pins = &pins;
    commit.allocations = &allocations;
    const bytes = try wire.encode(e.allocator, .{ .commit = commit });
    defer e.allocator.free(bytes);
    try fixture(.request, bytes).validate(bytes);
}

test "custody repair target checks AVL and RLO1 local shapes" {
    var leaf: [page_header_size + 1]u8 = @splat(0);
    leaf[0..page_magic.len].* = page_magic.*;
    std.mem.writeInt(u16, leaf[page_magic.len..][0..2], 1, .little);
    leaf[page_header_size] = 'k';
    try fixture(.page, &leaf).validate(&leaf);
    leaf[page_refs_offset] = 2;
    leaf[page_refs_offset + 1 ..][0..@sizeOf(t.Hash)].* = hash;
    try e.expectError(error.InvalidObject, fixture(.page, &leaf).validate(&leaf));

    var page_bytes: [rlo.max_page_bytes]u8 = undefined;
    const h: rlo.Header = .{ .level = 1, .part_size = rlo.min_part_size, .length = 1 };
    const nonroot = try rlo.encode(&page_bytes, h, &.{hash}, .nonroot);
    try fixture(.branch, nonroot).validate(nonroot);
    try e.expectError(error.InvalidObject, fixture(.root, nonroot).validate(nonroot));
    const root = try rlo.encode(&page_bytes, .{ .level = 0, .part_size = rlo.min_part_size, .length = 1 }, &.{hash}, .root);
    try fixture(.root, root).validate(root);
    page_bytes[rlo.header_bytes] = 0;
    const changed = page_bytes[0..root.len];
    try e.expectError(error.InvalidObject, fixture(.root, changed).validate(changed));
}
