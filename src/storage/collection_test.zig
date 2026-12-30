//! Offline collector tests against real single-home transaction directories.
const std = @import("std");
const tx = @import("transaction_commit.zig");
const t = tx.types;
const gc = @import("collection.zig");
const arena = @import("arena.zig");
const physical = @import("collection_file.zig");
const Fixture = @import("collection_survivors.zig").Fixture;
const media = @import("large_object.zig");
const ranges = @import("large_range.zig");
const uploads = @import("large_upload.zig");
const slots = @import("transaction_slots.zig");
const e = std.testing;
const a = e.allocator;
const io = e.io;
const leaf = "workspace";
const scope: t.Scope = .{ .store_id = @splat(1), .tenant_id = @splat(2), .domain_id = @splat(3) };
const config: tx.Config = .{ .scope = scope, .epoch = 7, .authority = @splat(4), .max_replies = 16, .collection_enabled = true };
const access: tx.Access = .{ .scope = scope, .epoch = config.epoch, .client = @splat(5), .authority = config.authority, .read = true, .write = true, .maintain = true };
const orphan = "stale transfer";
const Host = struct {
    parent: std.Io.Dir,
    request: gc.Request,
    fixture: Fixture,
    enabled: bool = true,
    change: enum { none, revoke, interrupt } = .none,

    fn create(parent: std.Io.Dir) !Host {
        return createSeeded(parent, &.{});
    }

    fn createSeeded(parent: std.Io.Dir, seeds: []const tx.Seed) !Host {
        try tx.create(a, io, parent, leaf, config, seeds);
        var store = try tx.open(a, io, parent, leaf, config);
        defer store.close();
        const address = try store.stage(access, orphan);
        return .{
            .parent = parent,
            .request = .{ .slot = store.directory.slot, .candidate = .{ .address = address, .length = orphan.len }, .leaving = @splat(1), .copy_revision = 2, .tombstone_floor = 1, .external_pins = @splat(9) },
            .fixture = try Fixture.init(address, orphan.len, scope),
        };
    }

    fn allow(ctx: *anyopaque, q: gc.Request, _: *const gc.Proof) bool {
        const self: *Host = @ptrCast(@alignCast(ctx));
        return self.enabled and std.meta.eql(q, self.request);
    }
    fn policy(self: *Host) gc.Policy {
        return .{ .context = self, .allow = allow };
    }
    fn offer(self: *Host) !gc.Ticket {
        return gc.offer(a, io, self.parent, leaf, config, self.request, &try self.fixture.proof(), self.policy(), .{});
    }
    fn event(ctx: *anyopaque, step: gc.Step) !void {
        const self: *Host = @ptrCast(@alignCast(ctx));
        if (self.change == .revoke and step == .before_unlink) self.enabled = false;
        if (self.change == .interrupt and step == .unlinked) return error.Interrupted;
    }
    fn apply(self: *Host, ticket: gc.Ticket) !gc.Result {
        return gc.apply(a, io, self.parent, leaf, config, self.request, ticket, &try self.fixture.proof(), self.policy(), .{ .hook = .{ .context = self, .visit = event } });
    }
    fn present(self: *Host) !bool {
        const dir = try self.parent.openDir(io, leaf ++ "/arena", .{});
        defer dir.close(io);
        return try physical.inspect(io, dir, self.request.candidate) != null;
    }
};

test "RU-10 collection optional directory and complete ticket binding" {
    var tmp = e.tmpDir(.{});
    defer tmp.cleanup();
    var host = try Host.create(tmp.dir);
    var old = config;
    old.collection_enabled = false;
    try e.expectError(error.ConfigurationMismatch, tx.open(a, io, tmp.dir, leaf, old));
    try e.expectError(error.CollectionDisabled, gc.offer(a, io, tmp.dir, leaf, old, host.request, &try host.fixture.proof(), host.policy(), .{}));
    try e.expectError(error.InvalidConfig, tx.createProtected(a, io, tmp.dir, "other", config, &.{}));
    const ticket = try host.offer();
    const raw = ticket.encode();
    try e.expectEqual(ticket, gc.Ticket.decode(&raw));
    for ([_]usize{ 0, 16, 24, 40, 56 }) |idx| {
        var changed = raw;
        changed[idx] ^= 1;
        try e.expectError(error.StalePlan, host.apply(gc.Ticket.decode(&changed)));
    }
    host.request.tombstone_floor += 1;
    try e.expectError(error.StalePlan, host.apply(ticket));
    host.request.tombstone_floor -= 1;
    host.request.external_pins[0] ^= 1;
    try e.expectError(error.StalePlan, host.apply(ticket));
    host.request.external_pins[0] ^= 1;
    host.request.copy_revision += 1;
    try e.expectError(error.StalePlan, host.apply(ticket));
    host.request.copy_revision -= 1;
    const second = try host.offer();
    try e.expectError(error.StalePlan, host.apply(ticket));
    try e.expect(try host.present());
    try e.expectEqual(gc.Result{ .replayed = false, .removed_bytes = orphan.len }, try host.apply(second));
    try e.expect(!try host.present());
    try e.expectEqual(gc.Result{ .replayed = true, .removed_bytes = 0 }, try host.apply(second));
    {
        var store = try tx.open(a, io, tmp.dir, leaf, config);
        defer store.close();
        _ = try store.stage(access, orphan);
    }
    try e.expect((try host.apply(second)).replayed);
    try e.expect(try host.present());
}

test "RU-10 collection reopened owner invalidates offer even for identical staging" {
    var tmp = e.tmpDir(.{});
    defer tmp.cleanup();
    var host = try Host.create(tmp.dir);
    const ticket = try host.offer();
    {
        var store = try tx.open(a, io, tmp.dir, leaf, config);
        defer store.close();
        try e.expectEqual(host.request.slot, store.directory.slot);
        try e.expectEqual(host.request.candidate.address, try store.stage(access, orphan));
        try e.expectError(error.WouldBlock, host.apply(ticket));
    }
    try e.expectError(error.StalePlan, host.apply(ticket));
    try e.expect(try host.present());
}

test "RU-10 collection candidate protected through a released typed object pin in history" {
    var tmp = e.tmpDir(.{});
    defer tmp.cleanup();
    var host = try Host.create(tmp.dir);
    const ticket = try host.offer();
    {
        var store = try tx.open(a, io, tmp.dir, leaf, config);
        defer store.close();
        var page: [media.max_page_bytes]u8 = undefined;
        const root = try store.stage(access, try media.encode(&page, .{ .level = 0, .part_size = media.min_part_size, .length = orphan.len }, &.{host.request.candidate.address}, .root));
        const reply = try store.stage(access, "reply");
        var pin: t.Pin = .{ .id = @splat(6), .kind = .rlo1, .root = root, .owner = access.client, .op = .acquire };
        for (1..3) |serial| {
            const result = try store.commit(access, .{ .scope = scope, .epoch = config.epoch, .client = access.client, .serial = serial, .pins = (&pin)[0..1], .reply = reply });
            result.deinit(a);
            pin.op = .release;
        }
        try e.expectEqual(pin, (try store.pin(access, pin.id)).?);
        host.request.slot = store.directory.slot;
    }
    try e.expectError(error.StalePlan, host.apply(ticket));
    try e.expectError(error.Referenced, host.offer());
    try e.expect(try host.present());
}

test "RU-10 collection no authority from exhausted replay or loss of required survivors" {
    var tmp = e.tmpDir(.{});
    defer tmp.cleanup();
    var host = try Host.create(tmp.dir);
    const ticket = try host.offer();
    var proof = try host.fixture.proof();
    try e.expectError(error.OverBudget, gc.apply(a, io, tmp.dir, leaf, config, host.request, ticket, &proof, host.policy(), .{ .max_replay_visits = 0 }));
    proof.signed = proof.signed[0..3];
    try e.expectError(error.CustodyShortfall, gc.apply(a, io, tmp.dir, leaf, config, host.request, ticket, &proof, host.policy(), .{}));
    try e.expect(try host.present());
    host.change = .revoke;
    try e.expectError(error.Unauthorized, host.apply(ticket));
    try e.expect(try host.present());
    try e.expectError(error.CollectionPending, tx.open(a, io, tmp.dir, leaf, config));
    try e.expectError(error.CollectionPending, host.offer());
    host.enabled = true;
    host.change = .interrupt;
    try e.expectError(error.Interrupted, host.apply(ticket));
    try e.expect(!try host.present());
    try e.expectError(error.CollectionPending, tx.open(a, io, tmp.dir, leaf, config));
    try e.expectEqual(gc.Result{ .removed_bytes = 0, .replayed = false }, try host.apply(ticket));
    try e.expect((try host.apply(ticket)).replayed);
    var store = try tx.open(a, io, tmp.dir, leaf, config);
    defer store.close();
    try e.expectEqual(host.request.slot, store.directory.slot);
}

test "RU-10 collection changed policy can preserve an intact copy or reconcile a prior loss without unlinking" {
    const Admin = struct {
        fn authorize(ctx: *anyopaque, q: gc.Request, disposition: gc.Disposition, _: ?*const gc.Proof) bool {
            const host: *Host = @ptrCast(@alignCast(ctx));
            return std.meta.eql(q, host.request) and (host.change == .revoke) == (disposition == .preserved);
        }
    };
    var tmp = e.tmpDir(.{});
    defer tmp.cleanup();
    var host = try Host.create(tmp.dir);
    const original = try host.fixture.proof();
    var authority = gc.Settlement{ .context = &host, .allow = Admin.authorize };
    const first = try host.offer();
    host.change = .revoke;
    try e.expectError(error.Unauthorized, host.apply(first));
    try e.expectEqual(gc.Disposition.preserved, try gc.settle(a, io, tmp.dir, leaf, config, host.request, first, &original, authority, .{}));
    try e.expectEqual(gc.Disposition.preserved, try gc.settle(a, io, tmp.dir, leaf, config, host.request, first, &original, authority, .{}));
    try e.expect(try host.present());
    host.enabled = true;
    try e.expectError(error.StalePlan, host.apply(first));
    const second = try host.offer();
    host.change = .interrupt;
    try e.expectError(error.Interrupted, host.apply(second));
    try e.expectError(error.MissingProof, gc.settle(a, io, tmp.dir, leaf, config, host.request, second, &original, authority, .{}));
    var current = original;
    current.signed = original.signed[0..3];
    authority.survivors = &current;
    try e.expectError(error.CustodyShortfall, gc.settle(a, io, tmp.dir, leaf, config, host.request, second, &original, authority, .{}));
    current = original;
    current.request.now += 1;
    current.inventory.holders = original.inventory.holders[2..];
    current.devices = original.devices[2..];
    current.signed = original.signed[2..];
    try e.expectEqual(gc.Disposition.already_absent, try gc.settle(a, io, tmp.dir, leaf, config, host.request, second, &original, authority, .{}));
    authority.survivors = null;
    try e.expectEqual(gc.Disposition.already_absent, try gc.settle(a, io, tmp.dir, leaf, config, host.request, second, &original, authority, .{}));
    host.change = .revoke;
    try e.expectError(error.Unauthorized, gc.settle(a, io, tmp.dir, leaf, config, host.request, second, &original, authority, .{}));
    try e.expect((try host.apply(second)).replayed);
    var store = try tx.open(a, io, tmp.dir, leaf, config);
    defer store.close();
    try e.expectEqual(host.request.slot, store.directory.slot);
}

const part_size = media.min_part_size;
const first_part: [part_size]u8 = @splat('r');
const timeout: std.Io.Timeout = .{ .duration = .{ .clock = .awake, .raw = .fromSeconds(10) } };

const RangeRace = struct {
    const key = "media/active";
    const seek: ranges.Range = .{ .start = part_size - 2, .end = part_size + orphan.len };

    root: t.Hash,
    handle: ranges.Handle = undefined,
    entered: std.Io.Event = .unset,
    resume_read: std.Io.Event = .unset,
    bytes: [2 + orphan.len]u8 = undefined,
    used: usize = 0,
    failure: ?anyerror = null,

    fn allowed(ctx: *anyopaque, req: ranges.Authorization) bool {
        const self: *const RangeRace = @ptrCast(@alignCast(ctx));
        return req.scope.eql(scope) and std.mem.eql(u8, &req.owner, &access.client) and
            std.mem.eql(u8, req.binding.key, key) and req.binding.generation == 1 and
            std.mem.eql(u8, &req.binding.root, &self.root);
    }

    fn visit(ctx: *anyopaque, offset: u64, bytes: []const u8) !void {
        const self: *RangeRace = @ptrCast(@alignCast(ctx));
        if (offset != seek.start + self.used or bytes.len > self.bytes.len - self.used)
            return error.UnexpectedRange;
        if (self.used == 0) {
            try e.expectEqualStrings("rr", bytes);
            self.entered.set(io);
            try self.resume_read.waitTimeout(io, timeout);
        }
        @memcpy(self.bytes[self.used..][0..bytes.len], bytes);
        self.used += bytes.len;
    }

    fn run(self: *RangeRace) void {
        var budget: ranges.Budget = .{ .bytes = 2 * part_size + media.max_page_bytes, .operations = 3 };
        const length = self.handle.visit(seek, &budget, .{ .context = self, .visitFn = visit }) catch |err| {
            self.failure = err;
            return;
        };
        if (length != part_size + orphan.len) self.failure = error.UnexpectedRange;
    }
};

test "RU-10 collection cannot take a later leaf while a pinned range is delivering" {
    var tmp = e.tmpDir(.{});
    defer tmp.cleanup();
    var host = try Host.create(tmp.dir);
    const stale = try host.offer();
    {
        var store = try tx.open(a, io, tmp.dir, leaf, config);
        defer store.close();
        var registrar = ranges.Registrar.init(&store);
        defer registrar.deinit() catch unreachable;

        var page: [media.max_page_bytes]u8 = undefined;
        const first = try store.stage(access, &first_part);
        const root = try store.stage(access, try media.encode(&page, .{
            .level = 0,
            .part_size = part_size,
            .length = part_size + orphan.len,
        }, &.{ first, host.request.candidate.address }, .root));
        (try store.commit(access, .{
            .scope = scope,
            .epoch = config.epoch,
            .client = access.client,
            .serial = 1,
            .expected = &.{.{ .key = RangeRace.key, .generation = 0 }},
            .writes = &.{.{ .key = RangeRace.key, .address = root }},
            .reply = root,
        })).deinit(a);

        const pin_id: t.Id = @splat(18);
        var reader: RangeRace = .{ .root = root };
        const pin = try registrar.acquire(access, .{
            .binding = .{ .key = RangeRace.key, .generation = 1, .root = root },
            .pin_id = pin_id,
            .serial = 2,
        }, .{ .context = &reader, .allow = RangeRace.allowed });
        pin.receipt.deinit(a);
        defer _ = pin.handle.detach() catch {};
        reader.handle = pin.handle;

        {
            const worker = try std.Thread.spawn(.{}, RangeRace.run, .{&reader});
            defer {
                reader.resume_read.set(io);
                worker.join();
            }
            // The first leaf has verified. The thread has yet to fetch the
            // candidate tail and holds the reader lease throughout the race.
            try reader.entered.waitTimeout(io, timeout);
            try e.expectError(error.RangeBusy, pin.handle.release(3));
            try e.expectError(error.WouldBlock, host.apply(stale));
            try e.expect(try host.present());
        }
        if (reader.failure) |err| return err;
        try e.expectEqual(reader.bytes.len, reader.used);
        try e.expectEqualStrings("rr" ++ orphan, &reader.bytes);

        (try pin.handle.release(3)).deinit(a);
        try e.expectError(error.StaleReader, pin.handle.detach());
        try e.expectEqual(.release, (try store.pin(access, pin_id)).?.op);
        (try store.commit(access, .{
            .scope = scope,
            .epoch = config.epoch,
            .client = access.client,
            .serial = 4,
            .expected = &.{.{ .key = RangeRace.key, .generation = 1, .address = root }},
            .writes = &.{.{ .key = RangeRace.key, .address = null }},
            .reply = root,
        })).deinit(a);
        // The native lease is safely released, but the history still needs
        // the previously pinned bytes for authoritative replay.
        host.request.slot = store.directory.slot;
    }
    try e.expectError(error.StalePlan, host.apply(stale));
    try e.expectError(error.Referenced, host.offer());
    try e.expect(try host.present());
}

const upload_seed: tx.Seed = .{
    .resource = .{ .account_id = @splat(20), .unit_id = @splat(21) },
    .id = @splat(22),
    .maximum = 8 * part_size,
};
const upload_source: uploads.Source = .{ .identity = @splat(23), .revision = 1 };

fn uploadFixture(store: *tx.Store) uploads.Upload {
    var raw = std.crypto.hash.Blake3.init(.{});
    raw.update(&first_part);
    raw.update(orphan);
    var digest: t.Digest = undefined;
    raw.final(&digest);
    return .{ .store = store, .access = access, .spec = .{
        .id = @splat(24),
        .result_pin = @splat(25),
        .source = upload_source,
        .length = part_size + orphan.len,
        .part_size = part_size,
        .raw_blake3 = digest,
        .class = .media,
        .resource = upload_seed.resource,
        .parent = upload_seed.id,
    } };
}

const UploadRace = struct {
    upload: uploads.Upload,
    address: t.Hash,
    entered: std.Io.Event = .unset,
    resume_write: std.Io.Event = .unset,
    failure: ?anyerror = null,

    fn pause(ctx: *anyopaque, step: slots.Step) !void {
        const self: *UploadRace = @ptrCast(@alignCast(ctx));
        if (step != .file_sync) return;
        self.entered.set(io);
        try self.resume_write.waitTimeout(io, timeout);
    }

    fn run(self: *UploadRace) void {
        const part = self.upload.writePart(upload_source, 2, 1, self.address, orphan) catch |err| {
            self.failure = err;
            return;
        };
        const receipt = part.receipt orelse {
            self.failure = error.MissingPartReceipt;
            return;
        };
        defer receipt.deinit(a);
        if (receipt.replayed or !std.meta.eql(part.address, self.address))
            self.failure = error.UnexpectedPartReceipt;
    }
};

test "RU-10 collection refuses an in-flight upload part then its durable sparse coverage" {
    var tmp = e.tmpDir(.{});
    defer tmp.cleanup();
    var host = try Host.createSeeded(tmp.dir, &.{upload_seed});
    const stale = try host.offer();
    {
        var store = try tx.open(a, io, tmp.dir, leaf, config);
        defer store.close();
        const upload = uploadFixture(&store);
        (try upload.begin(upload_source, 1, 1)).deinit(a);
        var author: UploadRace = .{ .upload = upload, .address = host.request.candidate.address };
        store.hook = .{ .context = &author, .visit = UploadRace.pause };
        defer store.hook = null;
        {
            const worker = try std.Thread.spawn(.{}, UploadRace.run, .{&author});
            defer {
                author.resume_write.set(io);
                worker.join();
            }
            // The candidate bytes and successor are staged. Stop at slot
            // file sync before publication and contend with the owner lock.
            try author.entered.waitTimeout(io, timeout);
            try e.expectError(error.WouldBlock, host.apply(stale));
            try e.expect(try host.present());
        }
        if (author.failure) |err| return err;
    }
    try e.expectError(error.StalePlan, host.apply(stale));
    {
        var store = try tx.open(a, io, tmp.dir, leaf, config);
        defer store.close();
        const upload = uploadFixture(&store);
        var intervals: [1]uploads.Interval = undefined;
        const gap = try upload.missing(upload_source, null, &intervals, 80, 8);
        try e.expectEqualSlices(uploads.Interval, &.{.{ .first = 0, .end = 1 }}, gap.intervals);
        try e.expectEqual(.acquire, (try store.pin(access, upload.spec.id)).?.op);
        try e.expectEqual(null, try store.pin(access, upload.spec.result_pin));
        host.request.slot = store.directory.slot;
    }
    try e.expectError(error.Referenced, host.offer());
    try e.expect(try host.present());

    {
        var store = try tx.open(a, io, tmp.dir, leaf, config);
        defer store.close();
        const upload = uploadFixture(&store);
        (try upload.cancel(upload_source, 3)).deinit(a);
        try e.expectEqual(.release, (try store.pin(access, upload.spec.id)).?.op);
        try e.expectEqual(upload_seed.maximum, (try store.balance(access, upload_seed.resource, upload_seed.id)).?.free);
        host.request.slot = store.directory.slot;
    }
    try e.expectError(error.Referenced, host.offer());
    try e.expect(try host.present());
}

test "RU-10 collection refuses the last verified copy and proceeds after custody returns" {
    var tmp = e.tmpDir(.{});
    defer tmp.cleanup();
    var host = try Host.create(tmp.dir);
    const ticket = try host.offer();
    var sole = try host.fixture.proof();
    // Only the departing holder attests. Other inventory entries still
    // exist, but none has verified the object at a surviving location.
    sole.signed = sole.signed[0..1];
    try e.expectError(error.CustodyShortfall, gc.apply(a, io, tmp.dir, leaf, config, host.request, ticket, &sole, host.policy(), .{}));
    try e.expect(try host.present());
    try e.expectEqual(gc.Result{ .removed_bytes = orphan.len, .replayed = false }, try host.apply(ticket));
    try e.expect(!try host.present());
}
