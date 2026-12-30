//! RU-12 canonical manifest of exact sealed-representation transitions.
//! Trusted callers establish inventory completeness, authorization, key
//! freshness and recoverability. This codec carries opaque references only.
//!
//! RRP1: scope (store, tenant, domain), plan ID, revision, policy digest,
//! source and destination wrapper references, compromise flag, u8 item count,
//! then items in ascending bytewise ID order. A reference is id + u64 version.
//! Each item carries ID, backup flag, common root, generation, kind, class,
//! part size, length, format, before/after representation and data-key
//! reference, then before/after ciphertext address. Integers are LE and
//! booleans are 0 or 1. The final 32 bytes are BLAKE3 over the preceding bytes.
const std = @import("std");
const t = @import("../storage/transaction_types.zig");
const rlo = @import("../storage/large_object.zig");
const Reader = @import("../storage/store_payload.zig").Reader;
const so = @import("sealed_object.zig");

const magic = "RRP1";
const scope_size = 3 * @sizeOf(t.Id);
const ref_size = @sizeOf(t.Digest) + @sizeOf(u64);
const header_size = magic.len + scope_size + @sizeOf(t.Id) + @sizeOf(u64) + @sizeOf(t.Digest) + 2 * ref_size + 2;
const common_size = @sizeOf(t.Hash) + @sizeOf(u64) + 2 + @sizeOf(u32) + @sizeOf(u64) + @sizeOf(u16);
const item_size = @sizeOf(t.Id) + 1 + common_size + 2 * (@sizeOf(t.Id) + ref_size) + 2 * @sizeOf(t.Hash);
const digest_size = @sizeOf(t.Digest);

pub const max_items = 64;
pub const max_size = header_size + max_items * item_size + digest_size;

pub const Item = struct {
    id: t.Id,
    backup: bool,
    before: so.Object,
    after: so.Object,
    prior_ciphertext: t.Hash,
    next_ciphertext: t.Hash,
};

pub const Plan = struct {
    scope: t.Scope,
    id: t.Id,
    revision: u64,
    policy: t.Digest,
    from_wrapper: so.KeyRef,
    to_wrapper: so.KeyRef,
    compromised: bool,
    items: []const Item,

    pub fn validate(self: Plan) !void {
        if (!validScope(self.scope) or zero(&self.id) or self.revision == 0 or zero(&self.policy))
            return error.InvalidPlan;
        if (!validKey(self.from_wrapper) or !validKey(self.to_wrapper) or
            self.to_wrapper.version <= self.from_wrapper.version)
            return error.InvalidWrapper;
        if (self.items.len == 0 or self.items.len > max_items) return error.InvalidItemCount;
        var has_live = false;
        for (self.items, 0..) |item, i| {
            if (zero(&item.id) or (i != 0 and std.mem.order(u8, &self.items[i - 1].id, &item.id) != .lt))
                return error.InvalidItemOrder;
            if (!self.scope.eql(item.before.scope) or !self.scope.eql(item.after.scope))
                return error.WrongScope;
            try validateObject(item.before);
            try validateObject(item.after);
            if (!sameObject(item.before, item.after)) return error.ChangedObject;
            if (!validAddress(item.prior_ciphertext) or !validAddress(item.next_ciphertext))
                return error.InvalidCiphertext;
            if (self.compromised) {
                try checkFresh(item, self.items, i);
            } else if (!std.meta.eql(item.before.key, item.after.key) or
                !std.meta.eql(item.before.representation, item.after.representation) or
                !std.meta.eql(item.prior_ciphertext, item.next_ciphertext))
            {
                return error.ChangedRewrap;
            }
            has_live = has_live or !item.backup;
        }
        if (!has_live) return error.MissingLiveItem;
    }

    /// The caller owns the exact-length wire buffer.
    pub fn encode(self: Plan, a: std.mem.Allocator) ![]u8 {
        try self.validate();
        const length = encodedSize(self.items.len);
        const bytes = try a.alloc(u8, length);
        bytes[0..header_size].* = self.header();
        var offset: usize = header_size;
        for (self.items) |item| {
            bytes[offset..][0..item_size].* = itemBytes(item);
            offset += item_size;
        }
        std.crypto.hash.Blake3.hash(bytes[0..offset], bytes[offset..][0..digest_size], .{});
        return bytes;
    }

    /// Exact manifest content digest (the wire trailer), without allocation.
    /// The caller must independently compare it to its authenticated plan pin.
    pub fn digest(self: Plan) !t.Digest {
        try self.validate();
        var hasher = std.crypto.hash.Blake3.init(.{});
        hasher.update(&self.header());
        for (self.items) |item| hasher.update(&itemBytes(item));
        var result: t.Digest = undefined;
        hasher.final(&result);
        return result;
    }

    fn header(self: Plan) [header_size]u8 {
        const scope = self.scope;
        return magic.* ++ scope.store_id ++ scope.tenant_id ++ scope.domain_id ++ self.id ++
            le(u64, self.revision) ++ self.policy ++ keyBytes(self.from_wrapper) ++ keyBytes(self.to_wrapper) ++
            [_]u8{ @intFromBool(self.compromised), @intCast(self.items.len) };
    }
};

/// The plan borrows caller-owned item storage. No allocation or unbounded
/// reads occur, and invalid bytes never yield a Plan.
pub fn decode(bytes: []const u8, buffer: []Item) !Plan {
    if (bytes.len < encodedSize(1) or bytes.len > max_size or !std.mem.eql(u8, bytes[0..magic.len], magic))
        return error.Malformed;
    const count: usize = bytes[header_size - 1];
    if (count == 0 or count > max_items or bytes.len != encodedSize(count)) return error.Malformed;
    if (buffer.len < count) return error.BufferTooSmall;
    const payload = bytes[0 .. bytes.len - digest_size];
    var checksum: t.Digest = undefined;
    std.crypto.hash.Blake3.hash(payload, &checksum, .{});
    if (!std.mem.eql(u8, &checksum, bytes[payload.len..])) return error.IntegrityMismatch;

    var reader = Reader.init(payload[magic.len..]);
    const scope = t.Scope{
        .store_id = (try reader.id()).*,
        .tenant_id = (try reader.id()).*,
        .domain_id = (try reader.id()).*,
    };
    const plan = Plan{
        .scope = scope,
        .id = (try reader.id()).*,
        .revision = try reader.int(u64),
        .policy = (try reader.take(digest_size))[0..digest_size].*,
        .from_wrapper = try readKey(&reader),
        .to_wrapper = try readKey(&reader),
        .compromised = try reader.boolean(),
        .items = buffer[0..count],
    };
    _ = try reader.int(u8);
    for (buffer[0..count]) |*item| item.* = try readItem(&reader, scope);
    try reader.finish();
    try plan.validate();
    return plan;
}

fn encodedSize(count: usize) usize {
    return header_size + count * item_size + digest_size;
}

fn zero(bytes: []const u8) bool {
    return std.mem.allEqual(u8, bytes, 0);
}

fn validScope(scope: t.Scope) bool {
    return !zero(&scope.store_id) and !zero(&scope.tenant_id) and !zero(&scope.domain_id);
}

fn validKey(ref: so.KeyRef) bool {
    return ref.version != 0 and !zero(&ref.id);
}

fn validAddress(value: t.Hash) bool {
    return value[0] == 0x1e and value[1] == 0x20;
}

fn validateObject(object: so.Object) !void {
    if (object.format != so.version or object.generation == 0 or object.length == 0 or
        !validAddress(object.root) or !validKey(object.key) or zero(&object.representation) or
        object.part_size > so.max_part_size) return error.InvalidObject;
    _ = rlo.rootLevel(object.part_size, object.length) catch return error.InvalidObject;
}

fn sameObject(a: so.Object, b: so.Object) bool {
    return std.meta.eql(a.root, b.root) and a.generation == b.generation and
        a.kind == b.kind and a.class == b.class and a.part_size == b.part_size and
        a.length == b.length and a.format == b.format;
}

/// Successors must be fresh against the complete prior set and one another.
/// A change of key version under a known data-key identity is insufficient.
fn checkFresh(item: Item, items: []const Item, index: usize) !void {
    for (items) |prior| {
        if (std.meta.eql(item.after.key.id, prior.before.key.id) or
            std.meta.eql(item.after.representation, prior.before.representation) or
            std.meta.eql(item.next_ciphertext, prior.prior_ciphertext)) return error.ReusedSuccessor;
    }
    for (items[0..index]) |next| {
        if (std.meta.eql(item.after.key.id, next.after.key.id) or
            std.meta.eql(item.after.representation, next.after.representation) or
            std.meta.eql(item.next_ciphertext, next.next_ciphertext)) return error.ReusedSuccessor;
    }
}

fn le(comptime T: type, n: T) [@sizeOf(T)]u8 {
    var bytes: [@sizeOf(T)]u8 = undefined;
    std.mem.writeInt(T, &bytes, n, .little);
    return bytes;
}

fn keyBytes(key: so.KeyRef) [ref_size]u8 {
    return key.id ++ le(u64, key.version);
}

fn readKey(reader: *Reader) !so.KeyRef {
    return .{ .id = (try reader.take(digest_size))[0..digest_size].*, .version = try reader.int(u64) };
}

fn itemBytes(item: Item) [item_size]u8 {
    const b = item.before;
    return item.id ++ [_]u8{@intFromBool(item.backup)} ++
        b.root ++ le(u64, b.generation) ++ [_]u8{ @intFromEnum(b.kind), @intFromEnum(b.class) } ++
        le(u32, b.part_size) ++ le(u64, b.length) ++ le(u16, b.format) ++
        b.representation ++ keyBytes(b.key) ++ item.after.representation ++ keyBytes(item.after.key) ++
        item.prior_ciphertext ++ item.next_ciphertext;
}

fn readItem(reader: *Reader, scope: t.Scope) !Item {
    const id = (try reader.id()).*;
    const backup = try reader.boolean();
    const before = so.Object{
        .scope = scope,
        .root = (try reader.hash()).*,
        .generation = try reader.int(u64),
        .kind = std.enums.fromInt(so.Kind, try reader.int(u8)) orelse return error.Malformed,
        .class = std.enums.fromInt(so.Class, try reader.int(u8)) orelse return error.Malformed,
        .part_size = try reader.int(u32),
        .length = try reader.int(u64),
        .format = try reader.int(u16),
        .representation = (try reader.id()).*,
        .key = try readKey(reader),
    };
    var after = before;
    after.representation = (try reader.id()).*;
    after.key = try readKey(reader);
    return .{
        .id = id,
        .backup = backup,
        .before = before,
        .after = after,
        .prior_ciphertext = (try reader.hash()).*,
        .next_ciphertext = (try reader.hash()).*,
    };
}

const testing = std.testing;
const scope_fixture: t.Scope = .{ .store_id = @splat(1), .tenant_id = @splat(2), .domain_id = @splat(3) };

fn address(n: u8) t.Hash {
    return [_]u8{ 0x1e, 0x20 } ++ @as(t.Digest, @splat(n));
}

fn itemFixture(n: u8, backup: bool, compromised: bool) Item {
    const before = so.Object{
        .scope = scope_fixture,
        .root = address(10),
        .generation = 3,
        .kind = .media,
        .class = .private,
        .representation = @splat(n),
        .key = .{ .id = @splat(n), .version = 2 },
        .part_size = 4096,
        .length = 10203,
    };
    var after = before;
    if (compromised) {
        after.representation = @splat(n + 64);
        after.key = .{ .id = @splat(n + 64), .version = 1 };
    }
    return .{
        .id = @splat(n),
        .backup = backup,
        .before = before,
        .after = after,
        .prior_ciphertext = address(n),
        .next_ciphertext = address(if (compromised) n + 64 else n),
    };
}

fn planFixture(items: []const Item, compromised: bool) Plan {
    return .{
        .scope = scope_fixture,
        .id = @splat(4),
        .revision = 0x0201,
        .policy = @splat(5),
        .from_wrapper = .{ .id = @splat(6), .version = 1 },
        .to_wrapper = .{ .id = @splat(6), .version = 2 },
        .compromised = compromised,
        .items = items,
    };
}

test "rotation plan round trips exact inventory and checks every single-byte mutation" {
    const a = testing.allocator;
    const fixture = [_]Item{ itemFixture(1, false, false), itemFixture(2, true, false) };
    const plan = planFixture(&fixture, false);
    const raw = try plan.encode(a);
    defer a.free(raw);
    try testing.expectEqualSlices(u8, "RRP1", raw[0..magic.len]);
    const revision_offset = magic.len + scope_size + @sizeOf(t.Id);
    try testing.expectEqualSlices(u8, &.{ 1, 2 }, raw[revision_offset..][0..2]);
    try testing.expectEqual(encodedSize(fixture.len), raw.len);
    try testing.expectEqualSlices(u8, &try plan.digest(), raw[raw.len - digest_size ..]);

    var buffer: [2]Item = undefined;
    const decoded = try decode(raw, &buffer);
    try testing.expectEqualDeep(plan, decoded);
    const again = try decoded.encode(a);
    defer a.free(again);
    try testing.expectEqualSlices(u8, raw, again);
    for (raw) |*byte| {
        byte.* ^= 1;
        defer byte.* ^= 1;
        if (decode(raw, &buffer)) |_| return error.AcceptedCorruptPlan else |_| {}
    }
    try testing.expectError(error.BufferTooSmall, decode(raw, buffer[0..1]));
    try testing.expectError(error.Malformed, decode(raw[0 .. raw.len - 1], &buffer));
    const trailing = try a.alloc(u8, raw.len + 1);
    defer a.free(trailing);
    @memcpy(trailing[0..raw.len], raw);
    trailing[raw.len] = 0;
    try testing.expectError(error.Malformed, decode(trailing, &buffer));

    // Recomputing a corruption checksum cannot make a flag canonical.
    raw[header_size + @sizeOf(t.Id)] = 2;
    const end = raw.len - digest_size;
    std.crypto.hash.Blake3.hash(raw[0..end], raw[end..][0..digest_size], .{});
    try testing.expectError(error.Malformed, decode(raw, &buffer));
}

test "rotation plan rejects changed rewrap object scope and inventory" {
    var items = [_]Item{ itemFixture(1, false, false), itemFixture(2, true, false) };
    var plan = planFixture(&items, false);
    items[0].backup = true;
    try testing.expectError(error.MissingLiveItem, plan.validate());
    items[0] = itemFixture(1, false, false);
    items[1].id = items[0].id;
    try testing.expectError(error.InvalidItemOrder, plan.validate());
    items[1] = itemFixture(2, true, false);
    items[1].after.scope.domain_id = @splat(9);
    try testing.expectError(error.WrongScope, plan.validate());
    items[1] = itemFixture(2, true, false);
    items[1].after.class = .scoped;
    try testing.expectError(error.ChangedObject, plan.validate());
    items[1] = itemFixture(2, true, false);
    items[1].after.part_size = 3;
    try testing.expectError(error.InvalidObject, plan.validate());
    items[1] = itemFixture(2, true, false);
    items[1].next_ciphertext = address(37);
    try testing.expectError(error.ChangedRewrap, plan.validate());
    items[1] = itemFixture(2, true, false);
    plan.to_wrapper.version = plan.from_wrapper.version;
    try testing.expectError(error.InvalidWrapper, plan.validate());
}

test "rotation plan compromise needs globally fresh data keys representations and ciphertext" {
    const a = testing.allocator;
    var items = [_]Item{ itemFixture(1, false, true), itemFixture(2, true, true) };
    const plan = planFixture(&items, true);
    const raw = try plan.encode(a);
    defer a.free(raw);
    var buffer: [2]Item = undefined;
    try testing.expectEqualDeep(plan, try decode(raw, &buffer));

    items[0].after.key.id = items[1].before.key.id;
    try testing.expectError(error.ReusedSuccessor, plan.validate());
    items[0] = itemFixture(1, false, true);
    items[1].after.representation = items[0].after.representation;
    try testing.expectError(error.ReusedSuccessor, plan.validate());
    items[1] = itemFixture(2, true, true);
    items[0].next_ciphertext = items[1].prior_ciphertext;
    try testing.expectError(error.ReusedSuccessor, plan.validate());
    items[0] = itemFixture(1, false, true);
    items[1].after.key.id = items[0].after.key.id;
    items[1].after.key.version += 1;
    try testing.expectError(error.ReusedSuccessor, plan.validate());
}

test "rotation plan maximum inventory is bounded before parsing" {
    const a = testing.allocator;
    var items: [max_items + 1]Item = undefined;
    for (&items, 1..) |*item, n| item.* = itemFixture(@intCast(n), n != 1, true);
    try testing.expectError(error.InvalidItemCount, planFixture(&items, true).encode(a));
    const plan = planFixture(items[0..max_items], true);
    const raw = try plan.encode(a);
    defer a.free(raw);
    try testing.expectEqual(max_size, raw.len);
    var buffer: [max_items]Item = undefined;
    try testing.expectEqualDeep(plan, try decode(raw, &buffer));
}
