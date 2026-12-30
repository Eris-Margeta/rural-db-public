//! Portable RU-13 placement decision preimage. This encodes a prospective
//! plan and its logical inputs. It does not encode receipt observations or
//! certify custody. Verification requires the independent planning inputs
//! and checks exact canonical bytes before returning a Decision.
//!
//! The versioned magic is followed by inventory version, witness time and
//! policy floor, then the policy and typed reference. The inventory is
//! ordered by node ID. Previous and rejected IDs are sorted by ID, and
//! selected IDs retain the deterministic planner order. The assessment ends
//! the record. The policy's checked digest binds the canonical loss sets.
//! Integers are unsigned little-endian. All counted lists here use u8 counts.

const std = @import("std");
const placement = @import("custody_placement.zig");

const magic = "RUCUST1\x00";
const absent: placement.Id = @splat(0);
const id_bytes = @sizeOf(placement.Id);
const scope_bytes = 3 * id_bytes;
const u64_bytes = @sizeOf(u64);
const policy_bytes = 2 * id_bytes + 2 * u64_bytes + scope_bytes + 7 + @sizeOf(placement.Digest);
const reference_bytes = scope_bytes + 34 + 3 * u64_bytes + 3 + 2 * id_bytes;
const holder_bytes = 4 * id_bytes + 4;
const data_bytes = u64_bytes + 1;
const key_bytes = 2 * id_bytes + u64_bytes;
const fixed_bytes = magic.len + 3 * u64_bytes + policy_bytes + reference_bytes + 4 + 5 + 1 + 1 + id_bytes;

pub const max_bytes: usize = fixed_bytes +
    placement.max_inventory * (holder_bytes + @max(data_bytes, key_bytes)) +
    2 * placement.max_selected * id_bytes +
    placement.max_inventory * (id_bytes + 1);

comptime {
    if (max_bytes > 64 << 10) @compileError("custody record exceeds 64 KiB");
    if (placement.max_inventory > 255 or placement.max_selected > 255) @compileError("custody record count exceeds u8");
}

pub fn encode(inventory: placement.Inventory, p: placement.Policy, q: placement.Request, out: []u8) ![]const u8 {
    const decision = try placement.select(inventory, p, q);
    return write(inventory, q, decision, out);
}

pub fn verify(inventory: placement.Inventory, p: placement.Policy, q: placement.Request, raw: []const u8) !placement.Decision {
    if (raw.len < fixed_bytes or raw.len > max_bytes or !std.mem.eql(u8, raw[0..magic.len], magic))
        return error.Corrupt;
    const decision = try placement.select(inventory, p, q);
    var storage: [max_bytes]u8 = undefined;
    const canonical = try write(inventory, q, decision, &storage);
    if (!std.mem.eql(u8, canonical, raw)) return error.Corrupt;
    return decision;
}

fn write(inventory: placement.Inventory, q: placement.Request, d: placement.Decision, out: []u8) ![]const u8 {
    var size = fixed_bytes + inventory.holders.len * holder_bytes +
        (d.previous_count + d.count) * id_bytes + d.rejected_count * (id_bytes + 1);
    for (inventory.holders) |h| size += if (h.use == .data) data_bytes else key_bytes;
    if (out.len < size) return error.BufferTooSmall;
    var writer: Writer = .{ .rest = out[0..size] };
    writer.put(magic);
    writer.int(u64, d.inventory_version);
    writer.int(u64, q.now);
    writer.int(u64, q.policy_floor);
    writer.writePolicy(d.policy);
    writer.writeReference(d.reference);

    var order: [placement.max_inventory]*const placement.Holder = undefined;
    const holders = order[0..inventory.holders.len];
    for (inventory.holders, holders) |*h, *entry| entry.* = h;
    std.mem.sort(*const placement.Holder, holders, {}, byId);
    writer.int(u8, @intCast(holders.len));
    for (holders) |h| writer.writeHolder(h.*);

    writer.int(u8, @intCast(d.previous_count));
    for (d.previous[0..d.previous_count]) |id| writer.put(&id);
    writer.int(u8, @intCast(d.count));
    for (d.selected[0..d.count]) |id| writer.put(&id);
    writer.int(u8, @intCast(d.rejected_count));
    for (d.rejected[0..d.rejected_count]) |entry| {
        writer.put(&entry.id);
        writer.int(u8, switch (entry.reason) {
            .not_enrolled => 1,
            .unknown_topology => 2,
            .class_denied => 3,
            .not_durable => 4,
            .tier_denied => 5,
            .capacity => 6,
            .plaintext_on_blind => 7,
            .isolation_required => 8,
            .sealed_unavailable => 9,
            .key_denied => 10,
            .correlated => 11,
            .not_needed => 12,
            .selection_limit => 13,
        });
    }
    const a = d.prospective;
    writer.put(&.{ a.counts.copies, a.counts.trusted, a.counts.sites, a.counts.keys, a.counts.law_receipts });
    writer.int(u8, switch (a.status) {
        .sufficient => 1,
        .baseline_shortfall => 2,
        .loss_shortfall => 3,
    });
    writer.optionalId(a.failed_loss);
    std.debug.assert(writer.rest.len == 0);
    return out[0..size];
}

fn byId(_: void, a: *const placement.Holder, b: *const placement.Holder) bool {
    return std.mem.lessThan(u8, &a.id, &b.id);
}

const Writer = struct {
    rest: []u8,

    fn put(self: *Writer, bytes: []const u8) void {
        @memcpy(self.rest[0..bytes.len], bytes);
        self.rest = self.rest[bytes.len..];
    }

    fn int(self: *Writer, comptime T: type, value: T) void {
        std.mem.writeInt(T, self.rest[0..@sizeOf(T)], value, .little);
        self.rest = self.rest[@sizeOf(T)..];
    }

    fn scope(self: *Writer, s: @FieldType(placement.Ref, "scope")) void {
        self.put(&s.store_id);
        self.put(&s.tenant_id);
        self.put(&s.domain_id);
    }

    fn optionalId(self: *Writer, id: ?placement.Id) void {
        self.int(u8, @intFromBool(id != null));
        self.put(&(id orelse absent));
    }

    fn encoding(self: *Writer, value: placement.Encoding) void {
        self.int(u8, switch (value) {
            .plain => 1,
            .sealed => 2,
        });
    }

    fn writePolicy(self: *Writer, p: placement.Policy) void {
        self.put(&p.id);
        self.int(u64, p.version);
        self.scope(p.scope);
        self.put(&p.owner);
        self.int(u8, @intFromEnum(p.class));
        self.encoding(p.encoding);
        self.put(&.{ p.min_copies, p.min_trusted, p.min_sites, p.min_key_paths });
        self.int(u64, p.max_verification_age);
        self.put(&p.loss_set);
        self.int(u8, flag(p.allow_volunteers, 0) | flag(p.durable_suspect, 1));
    }

    fn writeReference(self: *Writer, ref: placement.Ref) void {
        self.scope(ref.scope);
        self.put(&ref.root);
        self.int(u64, ref.generation);
        self.int(u64, ref.length);
        self.int(u8, @intFromEnum(ref.class));
        self.encoding(ref.encoding);
        self.optionalId(ref.key);
        self.int(u64, ref.key_version);
        self.put(&ref.representation);
    }

    fn writeHolder(self: *Writer, h: placement.Holder) void {
        self.put(&h.id);
        self.put(&h.physical.parent);
        self.put(&h.physical.controller);
        self.put(&h.physical.site);
        self.int(u8, flag(h.enrolled, 0) | flag(h.durable, 1) | flag(h.blind, 2) | flag(h.isolated, 3));
        self.int(u8, h.classes);
        self.int(u8, switch (h.tier) {
            .zero => 1,
            .volunteer => 2,
        });
        switch (h.use) {
            .data => |d| {
                self.int(u8, 1);
                self.int(u64, d.capacity);
                self.int(u8, flag(d.sealed_per_holder, 0) | flag(d.law_capable, 1));
            },
            .key => |k| {
                self.int(u8, 2);
                self.put(&k.key_id);
                self.int(u64, k.version);
                self.put(&k.recovery_domain);
            },
        }
    }
};

fn flag(value: bool, bit: u3) u8 {
    return @as(u8, @intFromBool(value)) << bit;
}

const e = std.testing;
const test_scope: @FieldType(placement.Ref, "scope") = .{
    .store_id = @splat(1),
    .tenant_id = @splat(2),
    .domain_id = @splat(3),
};

fn policy(losses: []const placement.Loss, encoding_type: placement.Encoding) !placement.Policy {
    return .{
        .id = @splat(4),
        .version = 5,
        .scope = test_scope,
        .owner = @splat(6),
        .class = if (encoding_type == .plain) .public else .private,
        .encoding = encoding_type,
        .min_copies = 1,
        .min_trusted = 1,
        .min_sites = 1,
        .min_key_paths = if (encoding_type == .sealed) 1 else 0,
        .max_verification_age = 10,
        .loss_set = try placement.lossDigest(losses),
    };
}

fn holder(n: u8) placement.Holder {
    return .{
        .id = @splat(n),
        .physical = .{ .parent = @splat(n), .controller = @splat(n), .site = @splat(n) },
        .enrolled = true,
        .classes = placement.Class.public.bit() | placement.Class.private.bit(),
        .tier = .zero,
        .durable = true,
        .isolated = true,
        .use = .{ .data = .{ .capacity = 100, .sealed_per_holder = true, .law_capable = true } },
    };
}

fn request(p: placement.Policy, losses: []const placement.Loss) placement.Request {
    return .{
        .reference = .{
            .scope = p.scope,
            .root = .{ 0x1e, 0x20 } ++ @as([32]u8, @splat(7)),
            .generation = 8,
            .length = 100,
            .class = p.class,
            .encoding = p.encoding,
            .key = if (p.encoding == .sealed) @splat(21) else null,
            .key_version = if (p.encoding == .sealed) 3 else 0,
            .representation = if (p.encoding == .sealed) @splat(22) else absent,
        },
        .owner = p.owner,
        .inventory_version = 0x1122334455667788,
        .policy_id = p.id,
        .policy_version = p.version,
        .policy_floor = p.version - 1,
        .now = 0xaabbccddeeff1234,
        .losses = losses,
    };
}

test "custody record portable bytes are independent of inventory and loss order and ignore receipt observations" {
    const targets = [_]placement.Target{
        .{ .domain = .site, .id = @splat(1) },
        .{ .domain = .controller, .id = @splat(2) },
    };
    const backwards = [_]placement.Target{ targets[1], targets[0] };
    const losses = [_]placement.Loss{
        .{ .id = @splat(1), .targets = &targets },
        .{ .id = @splat(2), .targets = &.{.{ .domain = .parent, .id = @splat(3) }} },
    };
    const reordered = [_]placement.Loss{ losses[1], .{ .id = losses[0].id, .targets = &backwards } };
    const p = try policy(&losses, .plain);
    var q = request(p, &losses);
    const entries = [_]placement.Holder{ holder(1), holder(2), holder(3), holder(4) };
    const inventory: placement.Inventory = .{ .version = q.inventory_version, .holders = &entries };
    q.previous = &.{ entries[1].id, entries[0].id };
    var out: [max_bytes]u8 = undefined;
    const raw = try encode(inventory, p, q, &out);
    try e.expectEqualSlices(u8, "RUCUST1\x00\x88\x77\x66\x55\x44\x33\x22\x11\x34\x12\xff\xee\xdd\xcc\xbb\xaa", raw[0..24]);
    const decision = try verify(inventory, p, q, raw);
    try e.expectEqual(.sufficient, decision.prospective.status);
    try e.expectEqualDeep(try placement.select(inventory, p, q), decision);

    q.previous = &.{ entries[0].id, entries[1].id };
    q.losses = &reordered;
    var shuffled = [_]placement.Holder{ entries[3], entries[1], entries[0], entries[2] };
    shuffled[0].verified = .{
        .holder = shuffled[0].id,
        .reference = q.reference,
        .inventory_version = q.inventory_version,
        .policy_id = p.id,
        .policy_version = p.version,
        .observed_at = q.now,
        .kind = .full_copy,
    };
    const reordered_inventory: placement.Inventory = .{ .version = inventory.version, .holders = &shuffled };
    var another: [max_bytes]u8 = undefined;
    try e.expectEqualSlices(u8, raw, try encode(reordered_inventory, p, q, &another));
    try e.expectEqualDeep(decision, try verify(reordered_inventory, p, q, raw));
}

test "custody record exact verification refuses mutations and changed logical inputs" {
    const p = try policy(&.{}, .plain);
    var q = request(p, &.{});
    var entries = [_]placement.Holder{ holder(1), holder(2) };
    entries[1].enrolled = false;
    const inventory: placement.Inventory = .{ .version = q.inventory_version, .holders = &entries };
    var out: [max_bytes]u8 = undefined;
    const raw = try encode(inventory, p, q, &out);
    var changed: [max_bytes]u8 = undefined;
    @memcpy(changed[0..raw.len], raw);
    for (changed[0..raw.len]) |*byte| {
        byte.* ^= 1;
        try e.expectError(error.Corrupt, verify(inventory, p, q, changed[0..raw.len]));
        byte.* ^= 1;
    }
    try e.expectError(error.Corrupt, verify(inventory, p, q, raw[0 .. raw.len - 1]));
    out[raw.len] = 0;
    try e.expectError(error.Corrupt, verify(inventory, p, q, out[0 .. raw.len + 1]));
    try e.expectError(error.BufferTooSmall, encode(inventory, p, q, changed[0 .. raw.len - 1]));

    q.now += 1;
    try e.expectError(error.Corrupt, verify(inventory, p, q, raw));
    q.now -= 1;
    q.policy_floor += 1;
    try e.expectError(error.Corrupt, verify(inventory, p, q, raw));
    q.policy_floor -= 1;
    entries[1].use.data.capacity += 1;
    try e.expectError(error.Corrupt, verify(inventory, p, q, raw));
    entries[1].use.data.capacity -= 1;
    entries[1].physical.controller[0] ^= 0x80;
    try e.expectError(error.Corrupt, verify(inventory, p, q, raw));
}

test "custody record binds selected key catalog version and opaque representation" {
    const p = try policy(&.{}, .sealed);
    var q = request(p, &.{});
    var entries = [_]placement.Holder{ holder(1), holder(2) };
    entries[1].use = .{ .key = .{ .key_id = q.reference.key.?, .version = q.reference.key_version, .recovery_domain = @splat(5) } };
    const inventory: placement.Inventory = .{ .version = q.inventory_version, .holders = &entries };
    var out: [max_bytes]u8 = undefined;
    const raw = try encode(inventory, p, q, &out);
    try e.expectEqual(.sufficient, (try verify(inventory, p, q, raw)).prospective.status);
    entries[1].use.key.version += 1;
    try e.expectError(error.Corrupt, verify(inventory, p, q, raw));
    q.reference.key_version += 1;
    try e.expectError(error.Corrupt, verify(inventory, p, q, raw));
    entries[1].use.key.version -= 1;
    q.reference.key_version -= 1;
    q.reference.representation[0] ^= 1;
    try e.expectError(error.Corrupt, verify(inventory, p, q, raw));
}

test "custody record bounds the full inventory and records an insufficient proposal" {
    const p = try policy(&.{}, .plain);
    const q = request(p, &.{});
    var entries: [placement.max_inventory + 1]placement.Holder = undefined;
    for (&entries, 1..) |*h, i| {
        h.* = holder(@intCast(i));
        h.use = .{ .key = .{ .key_id = @splat(21), .version = 1, .recovery_domain = @splat(5) } };
    }
    var out: [max_bytes]u8 = undefined;
    const inventory: placement.Inventory = .{ .version = q.inventory_version, .holders = entries[0..placement.max_inventory] };
    const raw = try encode(inventory, p, q, &out);
    try e.expect(raw.len <= max_bytes);
    const d = try verify(inventory, p, q, raw);
    try e.expectEqual(.baseline_shortfall, d.prospective.status);
    try e.expectEqual(0, d.count);
    try e.expectEqual(placement.max_inventory, d.rejected_count);
    try e.expectError(error.LimitExceeded, encode(.{ .version = q.inventory_version, .holders = &entries }, p, q, &out));
}
