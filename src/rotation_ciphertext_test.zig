//! Rotation journal integration with synthetic process-local RSSL owners.
//! These fixtures exercise real authenticated closure checks. Their holder
//! identities and receipt pins are test inputs, with no physical custody,
//! durable key export, or cross-process key recovery claim.
const std = @import("std");
const tx = @import("storage/transaction_commit.zig");
const t = tx.types;
const journal = @import("storage/rotation_journal.zig");
const arena = @import("storage/arena.zig");
const rlo = @import("storage/large_object.zig");
const so = @import("security/sealed_object.zig");
const session = @import("security/sealed_session.zig");
const verifier = @import("security/rotation_verify.zig");
const e = std.testing;
const a = e.allocator;
const io = e.io;

const scope: t.Scope = .{ .store_id = @splat(1), .tenant_id = @splat(2), .domain_id = @splat(3) };
const config: tx.Config = .{ .scope = scope, .epoch = 7, .authority = @splat(4), .max_replies = 16 };
const catalog: t.Id = @splat(5);
const client: t.Id = @splat(6);
const policy: t.Digest = @splat(7);
const receipt_reader: t.Id = @splat(8);
const from: so.KeyRef = .{ .id = @splat(9), .version = 1 };
const to: so.KeyRef = .{ .id = @splat(10), .version = 2 };
const access: tx.Access = .{ .scope = scope, .epoch = config.epoch, .client = client, .authority = config.authority, .read = true, .write = true, .maintain = true };
const size = rlo.min_part_size;

const Manifest = struct {
    bytes: [rlo.max_page_bytes]u8 = undefined,
    len: usize = 0,

    fn source(self: *Manifest) rlo.Source {
        return .{ .context = self, .readFn = fetch };
    }

    fn fetch(context: *anyopaque, root: t.Hash, out: []u8) !usize {
        const self: *const Manifest = @ptrCast(@alignCast(context));
        const raw = self.bytes[0..self.len];
        if (!std.meta.eql(arena.blake3Multihash(raw), root)) return error.NotFound;
        if (raw.len > out.len) return error.BufferTooSmall;
        @memcpy(out[0..raw.len], raw);
        return raw.len;
    }
};

const Representation = struct {
    owner: session.Session = .{},
    object: so.Object = undefined,
    parts: [2][]u8 = undefined,
    status: enum { exact, missing, damaged } = .exact,
    reads: usize = 0,

    fn seal(self: *Representation, object: so.Object, manifest: *Manifest, host: *Host, parts: [2][]const u8) !void {
        self.object = object;
        try self.owner.init(io);
        errdefer self.owner.close() catch unreachable;
        var done: usize = 0;
        errdefer for (self.parts[0..done]) |part| a.free(part);
        for (parts, 0..) |part, index| {
            self.parts[index] = try so.sealPart(a, host.readerAccess(), self.key(), manifest.source(), object, index, part);
            done += 1;
        }
    }

    fn deinit(self: *Representation) void {
        self.owner.close() catch unreachable;
        for (self.parts) |part| a.free(part);
    }

    fn key(self: *Representation) so.LocalKey {
        return .{ .scope = self.object.scope, .reference = self.object.key, .owner = &self.owner };
    }

    fn source(self: *Representation) verifier.Source {
        return .{ .context = self, .read = read };
    }

    fn read(context: *anyopaque, index: u64, out: []u8) !usize {
        const self: *Representation = @ptrCast(@alignCast(context));
        self.reads += 1;
        if (index >= self.parts.len or (index == 1 and self.status == .missing)) return error.NotFound;
        const part = self.parts[index];
        if (part.len != out.len) return error.InvalidPartLength;
        @memcpy(out, part);
        if (index == 1 and self.status == .damaged) out[out.len - 1] ^= 0x80;
        return part.len;
    }

    /// The synthetic opaque holder commits to its actual stored envelopes
    /// independently of the trusted recovery verifier and its key owner.
    fn holderAddress(self: *const Representation) !t.Hash {
        var bytes: std.ArrayList(u8) = .empty;
        defer bytes.deinit(a);
        try bytes.appendSlice(a, "rural/rotation-ciphertext/1\x00\x02\x00\x00\x00\x00\x00\x00\x00");
        for (self.parts) |part| {
            var field: [4]u8 = undefined;
            std.mem.writeInt(u32, &field, @intCast(part.len), .little);
            try bytes.appendSlice(a, &field);
            try bytes.appendSlice(a, part);
        }
        return arena.blake3Multihash(bytes.items);
    }
};

const Copy = struct {
    manifest: Manifest = .{},
    before: Representation = .{},
    after: Representation = .{},

    fn init(self: *Copy, host: *Host, id: u8, backup: bool, label: []const u8) !journal.Item {
        const full: [size]u8 = @splat(id);
        const length = full.len + label.len;
        const manifest = try rlo.encode(&self.manifest.bytes, .{ .level = 0, .part_size = size, .length = length }, &.{
            arena.blake3Multihash(&full), arena.blake3Multihash(label),
        }, .root);
        self.manifest.len = manifest.len;
        const old: so.Object = .{
            .scope = scope,
            .root = arena.blake3Multihash(manifest),
            .generation = id,
            .kind = .model,
            .class = .private,
            .representation = @splat(id + 10),
            .key = .{ .id = @splat(id + 20), .version = 1 },
            .part_size = size,
            .length = length,
        };
        var next = old;
        next.representation = @splat(id + 40);
        next.key = .{ .id = @splat(id + 50), .version = 1 };
        try self.before.seal(old, &self.manifest, host, .{ &full, label });
        errdefer self.before.deinit();
        try self.after.seal(next, &self.manifest, host, .{ &full, label });
        errdefer self.after.deinit();
        return .{
            .id = @splat(id),
            .backup = backup,
            .before = old,
            .after = next,
            .prior_ciphertext = try self.before.holderAddress(),
            .next_ciphertext = try self.after.holderAddress(),
        };
    }

    fn deinit(self: *Copy) void {
        self.after.deinit();
        self.before.deinit();
    }
};

const Host = struct {
    copies: *[2]Copy,
    inventory: t.Digest = undefined,
    receipt: journal.Evidence = undefined,
    retained_tip: journal.Tip = .{},
    catalog_live: bool = true,
    reader_live: bool = true,
    verified: [2]usize = @splat(0),

    fn bind(self: *Host, plan: journal.Plan) !void {
        self.inventory = try plan.digest();
        // Deterministic receipt pin supplied by the synthetic independent
        // reader. The test makes no claim of signature or device custody.
        var receipt: t.Digest = undefined;
        const receipt_body = "rotation fixture receipt\x00".* ++ self.inventory;
        std.crypto.hash.Blake3.hash(&receipt_body, &receipt, .{});
        self.receipt = .{
            .source = @splat(11),
            .source_domain = @splat(12),
            .reader = receipt_reader,
            .reader_domain = @splat(13),
            .receipt = receipt,
        };
    }

    fn journalFor(self: *Host, store: *tx.Store) journal.Journal {
        return .{
            .store = store,
            .access = access,
            .authority = .{ .context = self, .allow = allowCatalog, .verify = verifyCopy },
        };
    }

    fn readerAccess(self: *Host) so.Access {
        return .{ .principal = receipt_reader, .role = .trusted_endpoint, .context = self, .allow = allowRead };
    }

    fn allowRead(context: *anyopaque, request: so.Request) bool {
        const self: *const Host = @ptrCast(@alignCast(context));
        return self.reader_live and request.object.scope.eql(scope) and std.meta.eql(request.principal, receipt_reader);
    }

    fn allowCatalog(context: *anyopaque, check: journal.Check) bool {
        const self: *const Host = @ptrCast(@alignCast(context));
        if (!self.catalog_live or !check.scope.eql(scope) or !std.meta.eql(check.catalog, catalog) or
            !std.meta.eql(check.principal, client) or check.revision != 1 or
            !std.meta.eql(check.plan, self.inventory) or !std.meta.eql(check.policy, policy)) return false;
        if (check.operation == .restore and !std.meta.eql(check.expected, self.retained_tip)) return false;
        if (check.evidence) |receipt| return std.meta.eql(receipt, self.receipt);
        return check.operation == .advance and check.phase == .staged;
    }

    fn verifyCopy(context: *anyopaque, check: journal.Check, item: journal.Item) !void {
        const self: *Host = @ptrCast(@alignCast(context));
        const index: usize = if (item.backup) 1 else 0;
        const expected_id: t.Id = @splat(if (item.backup) 2 else 1);
        if (!std.meta.eql(item.id, expected_id)) return error.UnknownCopy;
        const copy = &self.copies[index];
        const blob = if (check.successor) &copy.after else &copy.before;
        const object = if (check.successor) item.after else item.before;
        if (!std.meta.eql(object, blob.object)) return error.WrongObject;
        const expected = if (check.successor) item.next_ciphertext else item.prior_ciphertext;
        try verifier.verify(a, self.readerAccess(), blob.key(), copy.manifest.source(), object, blob.source(), expected);
        self.verified[index] += 1;
    }
};

fn apply(j: journal.Journal, serial: u64, plan: journal.Plan, step: journal.Step) !journal.Tip {
    const result = try j.advance(serial, plan, step);
    defer result.deinit(a);
    try e.expect(!result.replayed);
    const tip = try j.tip(plan.id);
    try e.expectEqual(step.prior.generation + 1, tip.generation);
    try e.expect(tip.address != null);
    return tip;
}

fn refusal(err: anyerror, result: anyerror!tx.Result) !void {
    defer if (result) |ok| ok.deinit(a) else |_| {};
    try e.expectError(err, result);
}

test "custody rotation integration synthetic RSSL live and backup closure governs promotion retirement and reopen" {
    var copies: [2]Copy = @splat(.{});
    var host: Host = .{ .copies = &copies };
    const live_item = try copies[0].init(&host, 1, false, "live tail");
    defer copies[0].deinit();
    const backup_item = try copies[1].init(&host, 2, true, "backup tail");
    defer copies[1].deinit();
    const inventory = [_]journal.Item{ live_item, backup_item };
    const plan: journal.Plan = .{
        .scope = scope,
        .id = catalog,
        .revision = 1,
        .policy = policy,
        .from_wrapper = from,
        .to_wrapper = to,
        .compromised = true,
        .items = &inventory,
    };
    try host.bind(plan);

    var tmp = e.tmpDir(.{});
    defer tmp.cleanup();
    try tx.create(a, io, tmp.dir, "rotation", config, &.{});
    var promoted: journal.Tip = undefined;
    var retired: journal.Tip = undefined;
    {
        var store = try tx.open(a, io, tmp.dir, "rotation", config);
        defer store.close();
        const j = host.journalFor(&store);
        const empty = try j.tip(catalog);
        var omitted = plan;
        omitted.items = inventory[0..1];
        try refusal(error.AccessDenied, j.advance(1, omitted, .{ .phase = .staged, .prior = empty }));
        try e.expectEqualDeep(empty, try j.tip(catalog));
        try e.expectEqual([_]usize{ 0, 0 }, host.verified);

        const staged = try apply(j, 1, plan, .{ .phase = .staged, .prior = empty });
        host.retained_tip = staged;
        try e.expectEqualDeep(from, try j.restore(catalog, staged, host.receipt));
        try e.expectEqual([_]usize{ 1, 1 }, host.verified);

        const verified = try apply(j, 2, plan, .{ .phase = .verified, .prior = staged, .evidence = host.receipt });
        try e.expectEqual([_]usize{ 2, 2 }, host.verified);
        const promote: journal.Step = .{ .phase = .promoted, .prior = verified, .evidence = host.receipt };
        copies[1].after.status = .missing;
        try refusal(error.NotFound, j.advance(3, plan, promote));
        try e.expectEqualDeep(verified, try j.tip(catalog));
        try e.expectEqual([_]usize{ 3, 2 }, host.verified);
        copies[1].after.status = .damaged;
        try refusal(error.AuthenticationFailed, j.advance(3, plan, promote));
        try e.expectEqualDeep(verified, try j.tip(catalog));
        try e.expectEqual([_]usize{ 4, 2 }, host.verified);
        copies[1].after.status = .exact;
        promoted = try apply(j, 3, plan, promote);
        try e.expectEqual([_]usize{ 5, 3 }, host.verified);

        host.retained_tip = promoted;
        const retire: journal.Step = .{ .phase = .retired, .prior = promoted, .evidence = host.receipt };
        copies[1].after.status = .missing;
        try refusal(error.NotFound, j.advance(4, plan, retire));
        try e.expectError(error.NotFound, j.restore(catalog, promoted, host.receipt));
        try e.expectEqualDeep(promoted, try j.tip(catalog));
        copies[1].after.status = .damaged;
        try refusal(error.AuthenticationFailed, j.advance(4, plan, retire));
        try e.expectError(error.AuthenticationFailed, j.restore(catalog, promoted, host.receipt));
        try e.expectEqualDeep(promoted, try j.tip(catalog));
        copies[1].after.status = .exact;

        const live_reads = copies[0].after.reads;
        host.reader_live = false;
        try refusal(error.AccessDenied, j.advance(4, plan, retire));
        try e.expectError(error.AccessDenied, j.restore(catalog, promoted, host.receipt));
        try e.expectEqual(live_reads, copies[0].after.reads);
        try e.expectEqualDeep(promoted, try j.tip(catalog));
        host.reader_live = true;
        host.catalog_live = false;
        try refusal(error.AccessDenied, j.advance(3, plan, promote));
        host.catalog_live = true;

        retired = try apply(j, 4, plan, retire);
        host.retained_tip = retired;
    }

    // The catalog genuinely reopens. The provider remains deliberately
    // process-local and keeps its synthetic key owners in place.
    {
        var store = try tx.open(a, io, tmp.dir, "rotation", config);
        defer store.close();
        const j = host.journalFor(&store);
        try e.expectEqualDeep(retired, try j.tip(catalog));
        try e.expectError(error.StaleCatalog, j.restore(catalog, promoted, host.receipt));
        const verified_before = host.verified;
        try e.expectEqualDeep(to, try j.restore(catalog, retired, host.receipt));
        try e.expectEqual([_]usize{ verified_before[0] + 1, verified_before[1] + 1 }, host.verified);
    }
}
