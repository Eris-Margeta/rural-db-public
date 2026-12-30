const std = @import("std");
const a = std.testing.allocator;
const t = std.testing;
const coded = @import("storage/coded_custody.zig");
const arena = @import("storage/arena.zig");
const placement = @import("storage/custody_placement.zig");
const codec = @import("storage/replica_codec.zig");
const replica = @import("storage/replica_check.zig");
const fixture = @import("storage/replica_codec_test.zig");

const lab: coded.Access = .{ .qualification = .laboratory };
const production: coded.Access = .{ .qualification = .production };
const qualified: coded.Access = .{ .qualified = @splat(27) };
const scope = @as(@FieldType(coded.Source, "scope"), .{
    .store_id = fixture.store_id,
    .tenant_id = @splat(2),
    .domain_id = @splat(3),
});

fn sourceFor(original: []const u8) coded.Source {
    const address = arena.blake3Multihash(original);
    return .{
        .root = address,
        .group_address = address,
        .scope = scope,
        .generation = 5,
        .group_index = 0,
        .original_length = original.len,
        .class = .public,
        .encoding = .plain,
    };
}

fn payload() [401]u8 {
    var bytes: [401]u8 = undefined;
    var prng = std.Random.DefaultPrng.init(0xd91c75af);
    prng.random().bytes(&bytes);
    return bytes;
}

fn surviving(encoded: coded.Encoded, lost: u16, pieces: *[coded.max_shards]coded.Piece) ![]const coded.Piece {
    var count: usize = 0;
    for (0..encoded.manifest.profile.n()) |i| {
        if (lost & (@as(u16, 1) << @as(u4, @intCast(i))) != 0) continue;
        pieces[count] = try encoded.piece(@intCast(i));
        count += 1;
    }
    return pieces[0..count];
}

fn exerciseLosses(access: coded.Access, expected_loss_cases: usize, expected_shortfalls: usize) !void {
    const original = payload();
    const source = sourceFor(&original);
    const encoded = try coded.encode(access, a, source, &original);
    defer encoded.deinit(a);
    const profile = encoded.manifest.profile;
    const tolerance = profile.n() - profile.k();
    var count: usize = 0;
    var readable: usize = 0;
    var shortfalls: usize = 0;
    for (0..(@as(usize, 1) << @as(u4, @intCast(profile.n())))) |mask| {
        const lost = @popCount(mask);
        var storage: [coded.max_shards]coded.Piece = undefined;
        if (lost <= tolerance) {
            const pieces = try surviving(encoded, @intCast(mask), &storage);
            const recovered = try coded.reconstruct(access, a, source, encoded.manifest, pieces);
            defer recovered.deinit(a);
            try t.expectEqual(profile.n() - lost, recovered.verified);
            try t.expectEqualSlices(u8, &original, recovered.bytes());
            readable += 1;
            if (lost == tolerance) {
                const repaired = try coded.rebuild(access, a, source, encoded.manifest, pieces);
                defer repaired.deinit(a);
                try t.expectEqualDeep(encoded.manifest, repaired.manifest);
                for (0..profile.n()) |i| {
                    if (!std.mem.eql(u8, (try encoded.piece(@intCast(i))).bytes, (try repaired.piece(@intCast(i))).bytes)) return error.RepairMismatch;
                }
                count += 1;
            }
        } else {
            const pieces = try surviving(encoded, @intCast(mask), &storage);
            try t.expectError(error.InsufficientVerifiedPieces, coded.reconstruct(access, a, source, encoded.manifest, pieces));
            shortfalls += 1;
        }
    }
    try t.expectEqual(expected_loss_cases, count);
    try t.expectEqual(expected_shortfalls, shortfalls);
    try t.expectEqual(@as(usize, 1) << @as(u4, @intCast(profile.n())), readable + shortfalls);
}

test "RU-20 coding lab all ten loss pairs and all sixteen subsets below threshold" {
    try exerciseLosses(lab, 10, 16);
}

test "RU-20 coding production all 1001 four-index losses and all 14913 insufficient subsets" {
    try exerciseLosses(production, 1001, 14913);
}

test "RU-20 coding independently computed parity vectors and empty group" {
    const small = [_]u8{ 1, 2, 3, 4, 5, 6, 7 };
    const lab_encoded = try coded.encode(lab, a, sourceFor(&small), &small);
    defer lab_encoded.deinit(a);
    try t.expectEqualSlices(u8, &.{ 0x0e, 0x23, 0x3f }, (try lab_encoded.piece(3)).bytes);
    try t.expectEqualSlices(u8, &.{ 0x0d, 0x26, 0x39 }, (try lab_encoded.piece(4)).bytes);
    var original: [31]u8 = undefined;
    for (&original, 1..) |*byte, i| byte.* = @intCast(i);
    const encoded = try coded.encode(production, a, sourceFor(&original), &original);
    defer encoded.deinit(a);
    const parity = [_][4]u8{ .{ 0xed, 0x2c, 0x98, 0 }, .{ 0xdd, 0xc3, 0xc9, 0 }, .{ 0x78, 0xbd, 0xfe, 0 }, .{ 0xae, 0xb6, 0xbe, 0 } };
    for (parity, 10..) |expected, i| {
        try t.expectEqualSlices(u8, &expected, (try encoded.piece(@intCast(i))).bytes);
    }
    const empty = try coded.encode(lab, a, sourceFor(""), "");
    defer empty.deinit(a);
    const decoded = try coded.reconstruct(lab, a, sourceFor(""), empty.manifest, &.{
        try empty.piece(2), try empty.piece(3), try empty.piece(4),
    });
    defer decoded.deinit(a);
    try t.expectEqualSlices(u8, "", decoded.bytes());
}

test "RU-20 coding manifest persists canonically and rejects disabled unknown and malformed input" {
    const original = payload();
    var source = sourceFor(&original);
    source.group_index = 0x908070605040302;
    source.root = arena.blake3Multihash("catalog root with an authenticated group");
    const encoded = try coded.encode(production, a, source, &original);
    defer encoded.deinit(a);
    var raw: [coded.max_manifest_bytes]u8 = undefined;
    const expected = try encoded.manifest.serialize(production, &raw);
    var temp = t.tmpDir(.{});
    defer temp.cleanup();
    const io = t.io;
    try temp.dir.writeFile(io, .{ .sub_path = "manifest", .data = expected });
    const reopened = try temp.dir.readFileAlloc(io, "manifest", a, .limited(coded.max_manifest_bytes + 1));
    defer a.free(reopened);
    const parsed = try coded.Manifest.parse(production, reopened);
    try t.expectEqualDeep(encoded.manifest, parsed);
    var canonical: [coded.max_manifest_bytes]u8 = undefined;
    try t.expectEqualSlices(u8, reopened, try parsed.serialize(production, &canonical));
    try t.expectError(error.ProfileDisabled, coded.Manifest.parse(coded.default_access, reopened));
    try t.expectError(error.ProfileDisabled, coded.encode(coded.default_access, a, source, &original));
    try t.expectError(error.ProfileDisabled, coded.reconstruct(coded.default_access, a, source, parsed, &.{}));
    try t.expectError(error.MissingQualification, coded.Manifest.parse(.{ .qualified = @splat(0) }, reopened));
    try t.expectError(error.ProfileMismatch, coded.Manifest.parse(lab, reopened));
    try t.expectError(error.InvalidManifest, coded.Manifest.parse(production, reopened[0 .. reopened.len - 1]));
    reopened[8] ^= 0x80;
    try t.expectError(error.UnknownProfileVersion, coded.Manifest.parse(production, reopened));
    reopened[8] ^= 0x80;
    reopened[10] ^= 0x80;
    try t.expectError(error.UnknownCodec, coded.Manifest.parse(production, reopened));
    reopened[10] ^= 0x80;
    const start_of_records = reopened.len - 33 * coded.max_shards;
    reopened[start_of_records + 33] = 0;
    try t.expectError(error.InvalidShardIndex, coded.Manifest.parse(production, reopened));
    source.original_length = coded.max_group_bytes + 1;
    try t.expectError(error.GroupTooLarge, coded.encode(production, a, source, &original));
}

test "RU-20 coding counts distinct valid indices and verifies trusted original even with forged manifest digests" {
    const original = payload();
    const source = sourceFor(&original);
    const encoded = try coded.encode(lab, a, source, &original);
    defer encoded.deinit(a);
    const first = try encoded.piece(0);
    const second = try encoded.piece(1);
    const third = try encoded.piece(2);
    const parity = try encoded.piece(3);
    const corrupt_bytes = try a.dupe(u8, third.bytes);
    defer a.free(corrupt_bytes);
    corrupt_bytes[0] ^= 0x80;
    const corrupt: coded.Piece = .{ .index = third.index, .bytes = corrupt_bytes };
    try t.expectError(error.InsufficientVerifiedPieces, coded.reconstruct(lab, a, source, encoded.manifest, &.{ first, first, second }));
    try t.expectError(error.InsufficientVerifiedPieces, coded.reconstruct(lab, a, source, encoded.manifest, &.{ first, second, corrupt }));
    try t.expectError(error.InvalidShardIndex, coded.reconstruct(lab, a, source, encoded.manifest, &.{.{ .index = 5, .bytes = &.{} }}));
    const recovered = try coded.reconstruct(lab, a, source, encoded.manifest, &.{ first, first, second, corrupt, parity });
    defer recovered.deinit(a);
    try t.expectEqual(@as(u8, 3), recovered.verified);
    try t.expectEqualSlices(u8, &original, recovered.bytes());
    var wrong = original;
    wrong[0] ^= 1;
    try t.expectError(error.WrongOriginalIdentity, coded.encode(lab, a, source, &wrong));
    const wrong_encoding = try coded.encode(lab, a, sourceFor(&wrong), &wrong);
    defer wrong_encoding.deinit(a);
    try t.expectError(error.WrongSource, coded.reconstruct(lab, a, source, wrong_encoding.manifest, &.{}));
    var forged = wrong_encoding.manifest;
    forged.source = source;
    try t.expectError(error.WrongOriginalIdentity, coded.reconstruct(lab, a, source, forged, &.{
        try wrong_encoding.piece(0), try wrong_encoding.piece(1), try wrong_encoding.piece(2),
    }));
    forged = encoded.manifest;
    forged.digests[3][0] ^= 1;
    try t.expectError(error.NoncanonicalCodeword, coded.rebuild(lab, a, source, forged, &.{ first, second, third }));
}

const fleet_size = 18;
const normal_time = 100;
const shared_site: coded.Id = @splat(1);
const loss_targets = [_]placement.Target{.{ .domain = .site, .id = shared_site }};
const site_loss = [_]placement.Loss{.{ .id = @splat(44), .targets = &loss_targets }};

const Fleet = struct {
    devices: [fleet_size]coded.Holder,
    keys: [fleet_size]fixture.Id,
    rows: [fleet_size]codec.Row,

    fn signer(index: u8) !fixture.Id {
        var scalar: [32]u8 = @splat(0);
        scalar[31] = index;
        return .{ .d = scalar, .key = (try std.crypto.ecc.P256.basePoint.mul(scalar, .big)).toCompressedSec1() };
    }

    fn init() !Fleet {
        var result: Fleet = undefined;
        for (&result.devices, &result.keys, &result.rows, 0..) |*holder, *key, *row, index| {
            const id: u8 = @intCast(index + 1);
            const site: u8 = @intCast(if (index < 14) 1 + index % 4 else 5 + index - 14);
            key.* = try signer(id);
            const node = try codec.Name.init(&[_]u8{ 'k', 'a' + @as(u8, @intCast(index)) });
            const site_name = try codec.Name.init(&[_]u8{ 's', 'a' + site });
            row.* = .{ .role = .keeper, .node = node, .key = key.key, .machine = @splat(id), .site = site_name, .classes = 7 };
            holder.* = .{
                .custody = .{
                    .id = @splat(id),
                    .physical = .{ .parent = @splat(id), .controller = @splat(id), .site = @splat(site) },
                    .enrolled = true,
                    .classes = 7,
                    .tier = .zero,
                    .durable = true,
                    .isolated = true,
                    .use = .{ .data = .{ .capacity = 100, .sealed_per_holder = true } },
                },
                .device = .{ .holder = @splat(id), .node = node, .key = key.key, .machine = @splat(id) },
                .enrollment_batch = @splat(id),
                .subnet24 = 0x0a1234 + @as(u24, id),
                .autonomous_system = 64000 + @as(u32, id),
            };
        }
        return result;
    }

    fn enroll(self: Fleet, buffer: []u8) !coded.Enrollment {
        const admin = try fixture.Id.init("RU-20 qualification administrator");
        const message = try codec.Table.encodeMessage(buffer, .{
            .store_id = scope.store_id,
            .version = 1,
            .signed_by = admin.key,
            .admin_key = admin.key,
        }, &self.rows);
        buffer[message.len..][0..codec.signature_len].* = try admin.sign(message);
        const accepted = (try replica.checkTable(scope.store_id, buffer, .{ .admin_key = admin.key, .floor = 1 }, null)).accepted;
        return .{ .table = accepted, .current = replica.TableStamp.fromTable(accepted) };
    }

    fn claims(self: Fleet, current: coded.Plan, enrollment: coded.Enrollment, out: *[coded.max_shards]coded.Signed) ![]coded.Signed {
        for (0..current.count) |index| {
            const holder = current.holders[index][0] - 1;
            const statement: coded.Statement = .{
                .manifest = current.manifest,
                .index = @intCast(index),
                .device = self.devices[holder].device,
                .table = enrollment.current,
                .inventory_version = current.inventory_version,
                .policy_id = current.policy_id,
                .policy_version = current.policy_version,
                .observed_at = normal_time,
            };
            out[index] = .{ .statement = statement, .signature = try self.keys[holder].sign(&statement.message()) };
        }
        return out[0..current.count];
    }
};

const table_len = codec.table_header_len + fleet_size * codec.row_len + codec.signature_len;

fn policy(inventory: coded.Inventory, losses: []const placement.Loss, source: coded.Source) !coded.Policy {
    return .{
        .id = @splat(16),
        .version = 3,
        .floor = 2,
        .inventory_version = inventory.version,
        .scope = source.scope,
        .class = source.class,
        .encoding = source.encoding,
        .failure_set = try placement.lossDigest(losses),
        .max_observation_age = 20,
        .sealed_overhead = if (source.encoding == .sealed) 32 else 0,
    };
}

const Observer = struct {
    encoded: coded.Encoded,
    missing: std.StaticBitSet(coded.max_shards) = .initEmpty(),
    corrupt_index: ?u8 = null,
    durable: bool = true,
    sealed: bool = false,
    keys: bool = false,

    fn confirm(raw: *anyopaque, statement: coded.Statement) !?coded.Confirmation {
        const self: *Observer = @ptrCast(@alignCast(raw));
        if (self.missing.isSet(statement.index)) return null;
        return .{
            .bytes = if (self.corrupt_index == statement.index) "corrupt" else (try self.encoded.piece(statement.index)).bytes,
            .durable = self.durable,
            .per_holder_sealed = self.sealed,
        };
    }

    fn confirmKeys(raw: *anyopaque, _: coded.Source, _: coded.Policy, _: []const placement.Loss, _: u64) !bool {
        const self: *Observer = @ptrCast(@alignCast(raw));
        return self.keys;
    }

    fn evidence(self: *Observer) coded.Evidence {
        return .{ .context = self, .confirm = confirm, .keysRecoverable = confirmKeys };
    }
};

test "RU-20 coding eligibility rejects duplicate indices insufficient tier zero and every shared diversity domain" {
    const original = payload();
    const source = sourceFor(&original);
    const encoded = try coded.encode(production, a, source, &original);
    defer encoded.deinit(a);
    const fleet = try Fleet.init();
    var holders = fleet.devices;
    const inventory: coded.Inventory = .{ .version = 1, .holders = holders[0..14] };
    const p = try policy(inventory, &site_loss, source);
    const planned = try coded.plan(production, encoded.manifest, inventory, p, &site_loss, &.{});
    std.mem.reverse(coded.Holder, holders[0..14]);
    try t.expectEqualDeep(planned, try coded.plan(production, encoded.manifest, inventory, p, &site_loss, &.{}));
    holders = fleet.devices;
    try t.expectError(error.ProfileDisabled, coded.plan(coded.default_access, encoded.manifest, inventory, p, &site_loss, &.{}));
    const repeated = [_]coded.Assignment{
        .{ .index = 0, .holder = holders[0].custody.id },
        .{ .index = 0, .holder = holders[1].custody.id },
    };
    try t.expectError(error.InvalidShardIndex, coded.plan(production, encoded.manifest, inventory, p, &site_loss, &repeated));
    try t.expectError(error.InvalidShardIndex, coded.plan(production, encoded.manifest, inventory, p, &site_loss, &.{
        .{ .index = 14, .holder = holders[0].custody.id },
    }));
    holders[1].custody.tier = .volunteer;
    try t.expectError(error.InsufficientDiversity, coded.plan(production, encoded.manifest, inventory, p, &site_loss, &.{}));
    holders[1] = fleet.devices[1];
    holders[1].custody.blind = true;
    try t.expectError(error.InsufficientDiversity, coded.plan(production, encoded.manifest, inventory, p, &site_loss, &.{}));
    holders[1] = fleet.devices[1];
    holders[1].custody.use.data.capacity = 1;
    try t.expectError(error.InsufficientDiversity, coded.plan(production, encoded.manifest, inventory, p, &site_loss, &.{}));
    holders[1] = fleet.devices[1];
    holders[1].custody.enrolled = false;
    try t.expectError(error.InsufficientDiversity, coded.plan(production, encoded.manifest, inventory, p, &site_loss, &.{}));
    holders[1] = fleet.devices[1];
    holders[1].enrollment_batch = holders[0].enrollment_batch;
    try t.expectError(error.InsufficientDiversity, coded.plan(production, encoded.manifest, inventory, p, &site_loss, &.{}));
    holders[1] = fleet.devices[1];
    holders[1].subnet24 = holders[0].subnet24;
    try t.expectError(error.InsufficientDiversity, coded.plan(production, encoded.manifest, inventory, p, &site_loss, &.{}));
    holders[1].subnet24 = null;
    try t.expectError(error.InsufficientDiversity, coded.plan(production, encoded.manifest, inventory, p, &site_loss, &.{}));
    holders[1] = fleet.devices[1];
    holders[1].autonomous_system = holders[0].autonomous_system;
    try t.expectError(error.InsufficientDiversity, coded.plan(production, encoded.manifest, inventory, p, &site_loss, &.{}));
    holders[1] = fleet.devices[1];
    holders[1].device.machine = holders[0].device.machine;
    try t.expectError(error.InsufficientDiversity, coded.plan(production, encoded.manifest, inventory, p, &site_loss, &.{}));
    holders[1] = fleet.devices[1];
    holders[1].custody.physical = holders[0].custody.physical;
    try t.expectError(error.InsufficientDiversity, coded.plan(production, encoded.manifest, inventory, p, &site_loss, &.{}));
    holders[1] = fleet.devices[1];
    holders[1].custody.physical.site = shared_site;
    try t.expectError(error.InsufficientDiversity, coded.plan(production, encoded.manifest, inventory, p, &site_loss, &.{}));
    holders[1] = fleet.devices[1];
    var stale = p;
    stale.floor = stale.version + 1;
    try t.expectError(error.StalePolicy, coded.plan(production, encoded.manifest, inventory, stale, &site_loss, &.{}));
    try t.expectError(error.StalePolicy, coded.plan(production, encoded.manifest, inventory, p, &.{}, &.{}));
}

test "RU-20 coding restores a shared-site loss using signed tier-zero evidence and replans verified repair" {
    const original = payload();
    const source = sourceFor(&original);
    const encoded = try coded.encode(production, a, source, &original);
    defer encoded.deinit(a);
    var fleet = try Fleet.init();
    var table_data: [table_len]u8 = undefined;
    const enrollment = try fleet.enroll(&table_data);
    var inventory: coded.Inventory = .{ .version = 1, .holders = fleet.devices[0..14] };
    var p = try policy(inventory, &site_loss, source);
    const planned = try coded.plan(production, encoded.manifest, inventory, p, &site_loss, &.{});
    var claim_space: [coded.max_shards]coded.Signed = undefined;
    const claims = try fleet.claims(planned, enrollment, &claim_space);
    var observer: Observer = .{ .encoded = encoded };
    var retained: [coded.max_shards]coded.Assignment = undefined;
    var count: usize = 0;
    for (0..planned.count) |index| {
        const assignment = try planned.assignment(@intCast(index));
        const holder = &fleet.devices[assignment.holder[0] - 1];
        if (std.meta.eql(holder.custody.physical.site, shared_site)) {
            observer.missing.set(index);
            holder.custody.durable = false;
        } else {
            retained[count] = assignment;
            count += 1;
        }
    }
    try t.expectEqual(@as(usize, 10), count);
    // Evaluate the old, still actively recorded inventory at the loss
    // boundary. The independent observer now sees the site's shards absent.
    const original_fleet = try Fleet.init();
    const old_inventory: coded.Inventory = .{ .version = 1, .holders = original_fleet.devices[0..14] };
    const degraded = try coded.evaluate(production, encoded.manifest, old_inventory, p, &site_loss, planned, enrollment, normal_time, claims, observer.evidence());
    try t.expectEqual(.degraded, degraded.status);
    try t.expectEqual(@as(u8, 10), degraded.verified);
    try t.expectEqual(@as(usize, 4), degraded.missing.count());
    const record = degraded.record();
    try t.expectEqualSlices(u8, "RUCOBS1\x00", record[0..8]);
    try t.expectEqual(planned.identity(), record[8..40].*);
    try t.expectEqual(@as(u16, 4), @popCount(std.mem.readInt(u16, record[92..94], .little)));
    try t.expectEqual(@as(u16, 0), std.mem.readInt(u16, record[94..96], .little));
    const rebuilt = try coded.rebuild(production, a, source, encoded.manifest, degraded.pieces[0..degraded.verified]);
    defer rebuilt.deinit(a);
    for (0..planned.count) |i| {
        try t.expectEqualSlices(u8, (try encoded.piece(@intCast(i))).bytes, (try rebuilt.piece(@intCast(i))).bytes);
    }
    observer.corrupt_index = retained[0].index;
    const damaged = try coded.evaluate(production, encoded.manifest, old_inventory, p, &site_loss, planned, enrollment, normal_time, claims, observer.evidence());
    try t.expectEqual(.unrecoverable, damaged.status);
    try t.expectEqual(site_loss[0].id, damaged.failed_loss.?);
    try t.expect(damaged.corrupt.isSet(retained[0].index));
    try t.expectError(error.InsufficientVerifiedPieces, coded.rebuild(production, a, source, encoded.manifest, damaged.pieces[0..damaged.verified]));
    inventory = .{ .version = 2, .holders = &fleet.devices };
    p.inventory_version = inventory.version;
    const repaired = try coded.plan(production, rebuilt.manifest, inventory, p, &site_loss, retained[0..count]);
    for (retained[0..count]) |assignment| try t.expectEqual(assignment.holder, repaired.holders[assignment.index]);
    for (0..planned.count) |index| if (observer.missing.isSet(index)) {
        try t.expect(repaired.holders[index][0] > 14);
    };
    try t.expectError(error.StaleInventory, coded.evaluate(production, rebuilt.manifest, inventory, p, &site_loss, planned, enrollment, normal_time, claims, observer.evidence()));
    const updated_claims = try fleet.claims(repaired, enrollment, &claim_space);
    observer = .{ .encoded = rebuilt };
    const repaired_status = try coded.evaluate(production, rebuilt.manifest, inventory, p, &site_loss, repaired, enrollment, normal_time, updated_claims, observer.evidence());
    try t.expectEqual(.healthy, repaired_status.status);
    try t.expectEqual(@as(u8, 14), repaired_status.verified);
    try t.expectEqual(@as(usize, 0), repaired_status.missing.count());
}

test "RU-20 coding retains full copy until current independent evidence and explicit qualified replacement policy" {
    const original = payload();
    const source = sourceFor(&original);
    const encoded = try coded.encode(qualified, a, source, &original);
    defer encoded.deinit(a);
    const fleet = try Fleet.init();
    var table_data: [table_len]u8 = undefined;
    const enrollment = try fleet.enroll(&table_data);
    const inventory: coded.Inventory = .{ .version = 1, .holders = fleet.devices[0..14] };
    var p = try policy(inventory, &site_loss, source);
    const planned = try coded.plan(qualified, encoded.manifest, inventory, p, &site_loss, &.{});
    var space: [coded.max_shards]coded.Signed = undefined;
    const claims = try fleet.claims(planned, enrollment, &space);
    var observer: Observer = .{ .encoded = encoded };
    try t.expectError(error.ProfileDisabled, coded.replacement(coded.default_access, a, source, encoded.manifest, inventory, p, &site_loss, planned, enrollment, normal_time, claims, observer.evidence()));
    try t.expectEqual(.retain_full_copy, try coded.replacement(qualified, a, source, encoded.manifest, inventory, p, &site_loss, planned, enrollment, normal_time, claims, observer.evidence()));
    p.allow_full_copy_replacement = true;
    p.retain_full_copy_until = normal_time;
    try t.expectEqual(.retain_full_copy, try coded.replacement(qualified, a, source, encoded.manifest, inventory, p, &site_loss, planned, enrollment, normal_time, claims, observer.evidence()));
    p.qualification = qualified.qualified;
    try t.expectEqual(.retain_full_copy, try coded.replacement(production, a, source, encoded.manifest, inventory, p, &site_loss, planned, enrollment, normal_time, claims, observer.evidence()));
    try t.expectEqual(.retain_full_copy, try coded.replacement(qualified, a, source, encoded.manifest, inventory, p, &site_loss, planned, enrollment, normal_time - 1, claims, observer.evidence()));
    try t.expectEqual(.retain_full_copy, try coded.replacement(qualified, a, source, encoded.manifest, inventory, p, &site_loss, planned, enrollment, normal_time, &.{}, observer.evidence()));
    observer.durable = false;
    try t.expectEqual(.retain_full_copy, try coded.replacement(qualified, a, source, encoded.manifest, inventory, p, &site_loss, planned, enrollment, normal_time, claims, observer.evidence()));
    observer.durable = true;
    observer.missing.set(3);
    try t.expectEqual(.retain_full_copy, try coded.replacement(qualified, a, source, encoded.manifest, inventory, p, &site_loss, planned, enrollment, normal_time, claims, observer.evidence()));
    observer.missing.unset(3);
    try t.expectError(error.StaleObservation, coded.replacement(qualified, a, source, encoded.manifest, inventory, p, &site_loss, planned, enrollment, normal_time + 21, claims, observer.evidence()));
    var stale_enrollment = enrollment;
    stale_enrollment.current.version += 1;
    try t.expectError(error.StaleEnrollment, coded.replacement(qualified, a, source, encoded.manifest, inventory, p, &site_loss, planned, stale_enrollment, normal_time, claims, observer.evidence()));
    const valid = claims[0];
    claims[0].signature[0] ^= 1;
    try t.expectError(error.BadSignature, coded.replacement(qualified, a, source, encoded.manifest, inventory, p, &site_loss, planned, enrollment, normal_time, claims, observer.evidence()));
    claims[0] = claims[1];
    try t.expectError(error.InvalidShardIndex, coded.replacement(qualified, a, source, encoded.manifest, inventory, p, &site_loss, planned, enrollment, normal_time, claims, observer.evidence()));
    claims[0] = valid;
    claims[0].statement.device = claims[1].statement.device;
    try t.expectError(error.WrongHolder, coded.replacement(qualified, a, source, encoded.manifest, inventory, p, &site_loss, planned, enrollment, normal_time, claims, observer.evidence()));
    claims[0] = valid;
    try t.expectEqual(.group_replacement_ready, try coded.replacement(qualified, a, source, encoded.manifest, inventory, p, &site_loss, planned, enrollment, normal_time, claims, observer.evidence()));
}

test "RU-20 coding sealed replacement requires per-holder sealing and independent key recovery" {
    const original = payload();
    var source = sourceFor(&original);
    source.class = .private;
    source.encoding = .sealed;
    source.representation = @splat(18);
    const encoded = try coded.encode(qualified, a, source, &original);
    defer encoded.deinit(a);
    var fleet = try Fleet.init();
    var table_data: [table_len]u8 = undefined;
    const enrollment = try fleet.enroll(&table_data);
    const inventory: coded.Inventory = .{ .version = 1, .holders = fleet.devices[0..14] };
    var p = try policy(inventory, &site_loss, source);
    p.allow_full_copy_replacement = true;
    p.retain_full_copy_until = normal_time;
    p.qualification = qualified.qualified;
    fleet.devices[0].custody.isolated = false;
    try t.expectError(error.InsufficientDiversity, coded.plan(qualified, encoded.manifest, inventory, p, &site_loss, &.{}));
    fleet.devices[0].custody.isolated = true;
    fleet.devices[0].custody.use.data.sealed_per_holder = false;
    try t.expectError(error.InsufficientDiversity, coded.plan(qualified, encoded.manifest, inventory, p, &site_loss, &.{}));
    fleet.devices[0].custody.use.data.sealed_per_holder = true;
    const planned = try coded.plan(qualified, encoded.manifest, inventory, p, &site_loss, &.{});
    var space: [coded.max_shards]coded.Signed = undefined;
    const claims = try fleet.claims(planned, enrollment, &space);
    var observer: Observer = .{ .encoded = encoded, .keys = true };
    try t.expectEqual(.retain_full_copy, try coded.replacement(qualified, a, source, encoded.manifest, inventory, p, &site_loss, planned, enrollment, normal_time, claims, observer.evidence()));
    observer.sealed = true;
    observer.keys = false;
    try t.expectEqual(.retain_full_copy, try coded.replacement(qualified, a, source, encoded.manifest, inventory, p, &site_loss, planned, enrollment, normal_time, claims, observer.evidence()));
    observer.keys = true;
    try t.expectEqual(.group_replacement_ready, try coded.replacement(qualified, a, source, encoded.manifest, inventory, p, &site_loss, planned, enrollment, normal_time, claims, observer.evidence()));
}
