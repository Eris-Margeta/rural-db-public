//! Real offline repair of immutable dependencies under a retained RTX1 cut.
const std = @import("std");
const tx = @import("transaction_commit.zig");
const t = tx.types;
const arena = @import("arena.zig");
const media = @import("large_object.zig");
const r = @import("transaction_records.zig");
const slots = @import("transaction_slots.zig");
const repair = @import("repair.zig");

const e = std.testing;
const a = e.allocator;
const io = e.io;
const leaf = "workspace";
const scope: t.Scope = .{ .store_id = @splat(1), .tenant_id = @splat(2), .domain_id = @splat(3) };
const config: tx.Config = .{ .scope = scope, .epoch = 7, .authority = @splat(4), .max_replies = 16 };
const access: tx.Access = .{ .scope = scope, .epoch = config.epoch, .client = @splat(5), .authority = config.authority, .read = true, .write = true, .maintain = true };
const pin_id: t.Id = @splat(6);
const key = "playlist/head";
const stream = "playlist/decisions";
const first_part = [_]u8{0x19} ** media.min_part_size;
const last_part = "short final part";

const Plan = struct {
    serial: u64,
    expected: t.Expected,
    write: t.Write,
    fact: t.Fact,
    pin: ?t.Pin,
    reply: t.Hash,

    fn create(store: *tx.Store, serial: u64, previous: ?t.Hash, root: ?t.Hash) !Plan {
        const first = serial == 1;
        return .{
            .serial = serial,
            .expected = .{ .key = key, .generation = serial - 1, .address = previous },
            .write = .{ .key = key, .address = try store.stage(access, if (first) "original playlist" else "new playlist") },
            .fact = .{
                .stream = stream,
                .sequence = serial,
                .kind = 9,
                .schema = 1,
                .payload = try store.stage(access, if (first) "original fact" else "new fact"),
            },
            .pin = if (root) |address| .{ .id = pin_id, .kind = .rlo1, .root = address, .owner = access.client, .op = .acquire } else null,
            .reply = try store.stage(access, if (first) "original reply" else "new reply"),
        };
    }

    fn request(self: *const Plan) t.Commit {
        return .{
            .scope = scope,
            .client = access.client,
            .serial = self.serial,
            .epoch = config.epoch,
            .expected = (&self.expected)[0..1],
            .writes = (&self.write)[0..1],
            .facts = (&self.fact)[0..1],
            .pins = if (self.pin) |*pin| (&pin.*)[0..1] else &.{},
            .reply = self.reply,
        };
    }
};

const Fixture = struct {
    first: Plan,
    second: Plan,
    first_slot: slots.Slot,
    target: repair.Target,
    bytes: []u8,
    retained_reply: []u8,

    fn build(parent: std.Io.Dir, dependency: enum { descriptor, historical_request, key_page, part }) !Fixture {
        try tx.create(a, io, parent, leaf, config, &.{});
        var store = try tx.open(a, io, parent, leaf, config);
        defer store.close();

        const child = try store.stage(access, &first_part);
        const tail = try store.stage(access, last_part);
        var page: [media.max_page_bytes]u8 = undefined;
        const root = try store.stage(access, try media.encode(&page, .{
            .level = 0,
            .part_size = media.min_part_size,
            .length = first_part.len + last_part.len,
        }, &.{ child, tail }, .root));
        const first = try Plan.create(&store, 1, null, root);
        const first_result = try store.commit(access, first.request());
        defer first_result.deinit(a);
        try e.expect(!first_result.replayed);
        const first_slot = store.directory.slot;
        const first_request = store.head.request.?;
        const second = try Plan.create(&store, 2, first.write.address, null);
        const second_result = try store.commit(access, second.request());
        defer second_result.deinit(a);
        try e.expect(!second_result.replayed);

        const selected = store.directory.slot;
        const kind: @FieldType(repair.Target, "kind") = switch (dependency) {
            .descriptor => .descriptor,
            .historical_request => .request,
            .key_page => .page,
            .part => .part,
        };
        const address = switch (dependency) {
            .descriptor => selected.descriptor,
            .historical_request => first_request,
            .key_page => store.head.roots[@intFromEnum(r.Table.keys)].?,
            .part => tail,
        };
        const bytes = try store.directory.data.get(a, address, null);
        errdefer a.free(bytes);
        return .{
            .first = first,
            .second = second,
            .first_slot = first_slot,
            .target = .{ .slot = selected, .kind = kind, .address = address, .length = bytes.len, .copy_revision = 23 },
            .bytes = bytes,
            .retained_reply = try a.dupe(u8, first_result.bytes),
        };
    }

    fn deinit(self: Fixture) void {
        a.free(self.bytes);
        a.free(self.retained_reply);
    }

    fn checkRecovered(self: *const Fixture, parent: std.Io.Dir) !void {
        var store = try tx.open(a, io, parent, leaf, config);
        defer store.close();
        try e.expectEqualDeep(self.target.slot, store.directory.slot);

        const description = try store.describe(access, .{ .scope = scope });
        try e.expectEqual(2, description.generation);
        try e.expectEqual(2, description.live_replies);

        const original = try store.commit(access, self.first.request());
        defer original.deinit(a);
        try e.expect(original.replayed);
        try e.expectEqual(1, original.generation);
        try e.expectEqualSlices(u8, self.retained_reply, original.bytes);
        try e.expectEqualDeep(self.target.slot, store.directory.slot);

        for ([_]Plan{ self.first, self.second }) |plan| {
            const page = try store.readAt(access, .{ .scope = scope, .generation = plan.serial, .keys = &.{key}, .credit = 512 });
            defer page.deinit(a);
            try e.expectEqual(1, page.entries.len);
            try e.expectEqual(plan.write.address, page.entries[0].value.address);
            const bytes = try store.factPayload(access, stream, plan.serial, 64);
            defer a.free(bytes);
            try e.expectEqualStrings(if (plan.serial == 1) "original fact" else "new fact", bytes);
        }
        const object = try store.verifyPinnedObject(access, pin_id);
        try e.expectEqual(self.first.pin.?.root, object.root);
        try e.expectEqual(first_part.len + last_part.len, object.length);
        var raw_blake3: t.Digest = undefined;
        std.crypto.hash.Blake3.hash(&first_part ++ last_part, &raw_blake3, .{});
        try e.expectEqual(raw_blake3, object.raw_blake3);
    }
};

const PolicyFixture = struct {
    expected: repair.Target,
    permitted: bool = true,

    fn check(ctx: *anyopaque, target: repair.Target) bool {
        const self: *const PolicyFixture = @ptrCast(@alignCast(ctx));
        return self.permitted and std.meta.eql(self.expected, target);
    }

    fn policy(self: *PolicyFixture) repair.Policy {
        return .{ .context = self, .allow = check };
    }
};

fn openArena(parent: std.Io.Dir) !std.Io.Dir {
    const domain = try parent.openDir(io, leaf, .{ .follow_symlinks = false });
    defer domain.close(io);
    return domain.openDir(io, "arena", .{ .follow_symlinks = false });
}

fn pathOf(address: t.Hash) [71]u8 {
    const hex = arena.hexName(address);
    return hex[4..6].* ++ [_]u8{'/'} ++ hex;
}

fn confirmCut(parent: std.Io.Dir, selected: slots.Slot) !void {
    const domain = try parent.openDir(io, leaf, .{ .follow_symlinks = false });
    defer domain.close(io);
    try e.expectEqualDeep(selected, try slots.load(io, domain, scope, config.epoch));
}

fn expectCorrupt(parent: std.Io.Dir) !void {
    var store = tx.open(a, io, parent, leaf, config) catch |err| {
        try e.expectEqual(error.Corrupt, err);
        return;
    };
    store.close();
    return error.TestUnexpectedOpen;
}

test "custody repair rejects wrong and unauthorized descriptor proposals before restoring the selected cut" {
    var tmp = e.tmpDir(.{});
    defer tmp.cleanup();
    const fixture = try Fixture.build(tmp.dir, .descriptor);
    defer fixture.deinit();
    const dir = try openArena(tmp.dir);
    defer dir.close(io);
    const path = pathOf(fixture.target.address);
    const bad = try a.dupe(u8, fixture.bytes);
    defer a.free(bad);
    bad[0] ^= 0x80;
    try dir.writeFile(io, .{ .sub_path = &path, .data = bad });
    try expectCorrupt(tmp.dir);
    try confirmCut(tmp.dir, fixture.target.slot);

    var host: PolicyFixture = .{ .expected = fixture.target };
    try e.expectError(error.InvalidProposal, repair.restore(a, io, tmp.dir, leaf, config, fixture.target, bad, host.policy(), .{}));
    try e.expectError(error.InvalidProposal, repair.restore(a, io, tmp.dir, leaf, config, fixture.target, fixture.bytes[1..], host.policy(), .{}));
    host.permitted = false;
    try e.expectError(error.Unauthorized, repair.restore(a, io, tmp.dir, leaf, config, fixture.target, fixture.bytes, host.policy(), .{}));
    const still_damaged = try dir.readFileAlloc(io, &path, a, .limited(fixture.bytes.len + 1));
    defer a.free(still_damaged);
    try e.expectEqualSlices(u8, bad, still_damaged);

    host.permitted = true;
    try e.expectEqual(.damaged, try repair.restore(a, io, tmp.dir, leaf, config, fixture.target, fixture.bytes, host.policy(), .{}));
    try e.expectEqual(.intact, try repair.restore(a, io, tmp.dir, leaf, config, fixture.target, fixture.bytes, host.policy(), .{}));

    const unrelated = "valid bytes from outside the selected closure";
    var unrelated_target = fixture.target;
    unrelated_target.kind = .blob;
    unrelated_target.address = arena.blake3Multihash(unrelated);
    unrelated_target.length = unrelated.len;
    host.expected = unrelated_target;
    try e.expectError(error.Unreferenced, repair.restore(a, io, tmp.dir, leaf, config, unrelated_target, unrelated, host.policy(), .{}));
    try e.expectError(error.FileNotFound, dir.statFile(io, &pathOf(unrelated_target.address), .{ .follow_symlinks = false }));
    try fixture.checkRecovered(tmp.dir);
}

test "custody repair restores one missing historical request, AVL page, or RLO1 part" {
    inline for (.{ .historical_request, .key_page, .part }) |dependency| {
        var tmp = e.tmpDir(.{});
        defer tmp.cleanup();
        const fixture = try Fixture.build(tmp.dir, dependency);
        defer fixture.deinit();
        const dir = try openArena(tmp.dir);
        defer dir.close(io);
        const path = pathOf(fixture.target.address);
        try dir.deleteFile(io, &path);
        try expectCorrupt(tmp.dir);
        try confirmCut(tmp.dir, fixture.target.slot);

        var host: PolicyFixture = .{ .expected = fixture.target };
        try e.expectEqual(.missing, try repair.restore(a, io, tmp.dir, leaf, config, fixture.target, fixture.bytes, host.policy(), .{}));
        const installed = try dir.readFileAlloc(io, &path, a, .limited(fixture.bytes.len + 1));
        defer a.free(installed);
        try e.expectEqualSlices(u8, fixture.bytes, installed);
        try fixture.checkRecovered(tmp.dir);
    }
}

test "custody repair refuses a stale cut and does not attest a store with another missing dependency" {
    var tmp = e.tmpDir(.{});
    defer tmp.cleanup();
    const fixture = try Fixture.build(tmp.dir, .historical_request);
    defer fixture.deinit();
    const dir = try openArena(tmp.dir);
    defer dir.close(io);
    const path = pathOf(fixture.target.address);
    try dir.deleteFile(io, &path);

    var stale = fixture.target;
    stale.slot = fixture.first_slot;
    var host: PolicyFixture = .{ .expected = stale };
    try e.expectError(error.StaleTarget, repair.restore(a, io, tmp.dir, leaf, config, stale, fixture.bytes, host.policy(), .{}));
    try e.expectError(error.FileNotFound, dir.statFile(io, &path, .{ .follow_symlinks = false }));
    try confirmCut(tmp.dir, fixture.target.slot);

    const other = pathOf(fixture.second.fact.payload);
    try dir.deleteFile(io, &other);
    host.expected = fixture.target;
    try e.expectError(error.Corrupt, repair.restore(a, io, tmp.dir, leaf, config, fixture.target, fixture.bytes, host.policy(), .{}));
    try e.expectError(error.FileNotFound, dir.statFile(io, &other, .{ .follow_symlinks = false }));
    try confirmCut(tmp.dir, fixture.target.slot);
    try expectCorrupt(tmp.dir);
}

test "custody repair rechecks revocation before rename and distinguishes an incomplete post-publication audit" {
    const Pause = struct {
        host: *PolicyFixture,
        at: repair.Step,
        fn visit(ctx: *anyopaque, step: repair.Step) !void {
            const self: *@This() = @ptrCast(@alignCast(ctx));
            if (self.at != step) return;
            if (step == .file_sync) self.host.permitted = false else return error.Injected;
        }
    };
    var tmp = e.tmpDir(.{});
    defer tmp.cleanup();
    const f = try Fixture.build(tmp.dir, .descriptor);
    defer f.deinit();
    const dir = try openArena(tmp.dir);
    defer dir.close(io);
    const path = pathOf(f.target.address);
    try dir.deleteFile(io, &path);
    var host: PolicyFixture = .{ .expected = f.target };
    var report: repair.Report = .{};
    try e.expectError(error.OverBudget, repair.restore(a, io, tmp.dir, leaf, config, f.target, f.bytes, host.policy(), .{ .max_replay_visits = 0, .report = &report }));
    try e.expect(!report.reached);
    try e.expectError(error.OverBudget, repair.restore(a, io, tmp.dir, leaf, config, f.target, f.bytes, host.policy(), .{ .max_replay_bytes = f.bytes.len - 1, .report = &report }));
    try e.expect(report.reached and !report.rename_attempted);
    var pause: Pause = .{ .host = &host, .at = .file_sync };
    const options: repair.Options = .{ .hook = .{ .context = &pause, .visit = Pause.visit }, .report = &report };
    try e.expectError(error.Unauthorized, repair.restore(a, io, tmp.dir, leaf, config, f.target, f.bytes, host.policy(), options));
    try e.expect(!report.rename_attempted and !report.complete);
    try e.expectError(error.FileNotFound, dir.statFile(io, &path, .{}));
    host.permitted = true;
    pause.at = .rename;
    try e.expectError(error.OutcomeUnknown, repair.restore(a, io, tmp.dir, leaf, config, f.target, f.bytes, host.policy(), options));
    try e.expect(report.published and !report.complete);
    try e.expectError(error.OverBudget, repair.restore(a, io, tmp.dir, leaf, config, f.target, f.bytes, host.policy(), .{ .max_replay_bytes = f.bytes.len, .report = &report }));
    try e.expectEqual(f.bytes.len, report.replay_bytes);
    try e.expect(!report.complete);
    try e.expectEqual(.intact, try repair.restore(a, io, tmp.dir, leaf, config, f.target, f.bytes, host.policy(), options));
    try e.expect(!report.published and report.complete and report.replay_bytes > f.bytes.len);
    try f.checkRecovered(tmp.dir);
}
