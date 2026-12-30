//! Signed transfer evidence from the existing public RU-07 test fixture.
const std = @import("std");
const e = std.testing;
const a = e.allocator;
const io = e.io;
const tx = @import("transaction_commit.zig");
const t = tx.types;
const inbox = @import("replica_import.zig");
const fx = @import("replica_codec_test.zig");
const codec = @import("replica_codec.zig");
const check = @import("replica_check.zig");
const log = @import("receipt_log.zig");
const scope: t.Scope = .{ .store_id = fx.store_id, .tenant_id = @splat(1), .domain_id = @splat(2) };
const config: tx.Config = .{ .scope = scope, .epoch = 7, .authority = @splat(3), .max_replies = 64, .import_history = .{ .lookup = lookup } };
const access: tx.Access = .{ .scope = scope, .epoch = config.epoch, .client = @splat(4), .authority = config.authority, .read = true, .write = true, .maintain = true };

fn lookup(_: ?*anyopaque, claim: tx.ImportClaim) ?tx.ImportSource {
    if (!claim.scope.eql(scope) or claim.writer_epoch != 11 or !claim.author.eql(fx.name("atlas"))) return null;
    return .{ .local = fx.name("harbor"), .table = check.tableFromDisk(fx.store_id, &fx.example_table) catch return null };
}

const Host = struct {
    approvals: usize = 0,
    limit: usize = std.math.maxInt(usize),
    head_approvals: usize = 0,
    head_limit: usize = std.math.maxInt(usize),
    attested_head: ?[codec.head_len]u8 = null,
    table: ?check.InForce = null,
    fn allow(context: *anyopaque, b: inbox.Binding) bool {
        const self: *Host = @ptrCast(@alignCast(context));
        self.approvals += 1;
        return self.approvals <= self.limit and b.scope.eql(scope) and b.writer_epoch == 11 and b.author.eql(fx.name("atlas"));
    }

    fn allowHead(context: *anyopaque, b: inbox.Binding, head: *const [codec.head_len]u8) bool {
        const self: *Host = @ptrCast(@alignCast(context));
        self.head_approvals += 1;
        if (self.head_approvals > self.head_limit or !b.scope.eql(scope) or b.writer_epoch != 11) return false;
        return if (self.attested_head) |attested| std.mem.eql(u8, &attested, head) else true;
    }

    fn importer(self: *Host, store: *tx.Store) !inbox.Import {
        const pin: check.Pin = .{ .floor = 7, .admin_key = (try fx.Id.init("administrator")).key };
        const table = self.table orelse (try check.checkTable(fx.store_id, &fx.example_table, pin, null)).accepted;
        return .{ .store = store, .access = access, .table = table, .authority = .{ .context = self, .current = allow, .headCurrent = allowHead }, .binding = .{ .scope = scope, .local = fx.name("harbor"), .author = fx.name("atlas"), .writer_epoch = 11, .table = check.TableStamp.fromTable(table) } };
    }
};

fn chain(body: []const u8) ![4]log.Receipt {
    var rows: [4]log.Receipt = undefined;
    const when = "2026-12-25T00:00:00Z";
    var prev = log.genesis;
    for (&rows, 1..) |*row, i| {
        row.* = .{ .seq = i, .prev = prev, .hash = try log.v1.chainHash(a, "atlas", i, prev, "t", when, body), .kind = "t", .at = when, .body = body };
        prev = row.hash;
    }
    return rows;
}

fn sign(last: log.Receipt) ![codec.head_len]u8 {
    const id = try fx.Id.init("atlas");
    const head: codec.Head = .{ .store_id = fx.store_id, .key = id.key, .node = fx.name("atlas"), .at = .{ .seq = last.seq, .hash = last.hash } };
    const message = try head.message();
    return message ++ try id.sign(&message);
}

test "RU-09 import authenticates a whole prefix, skips exact overlap and quarantines a signed fork" {
    var tmp = e.tmpDir(.{});
    defer tmp.cleanup();
    try tx.create(a, io, tmp.dir, "holder", config, &.{});
    const rows = try chain("{\"result\":1}");
    const other = try chain("{\"result\":2}");
    const proof2 = try sign(rows[1]);
    const proof4 = try sign(rows[3]);
    const contrary = try sign(other[3]);
    var host: Host = .{};
    var before_fork: inbox.Cut = undefined;
    var recorded: []u8 = undefined;
    {
        var store = try tx.open(a, io, tmp.dir, "holder", config);
        defer store.close();
        const imp = try host.importer(&store);
        const initial = try imp.current();
        try e.expectEqual(1, (try imp.receive(initial, 1, &proof4, rows[1..])).missing);
        try e.expectEqual(0, store.head.generation);
        const early = try imp.receive(initial, 1, &proof2, rows[0..2]);
        defer early.deinit(a);
        try e.expect(!early.published.replayed);
        const mid = try imp.current();
        try e.expectEqual(2, mid.end.seq);
        try e.expectEqual(3, (try imp.receive(mid, 2, &proof4, rows[3..])).missing);
        try e.expectEqual(2, (try imp.receive(mid, 2, &proof2, rows[0..2])).duplicate.seq);
        try e.expectError(error.HeadMismatch, imp.receive(mid, 2, &proof4, &other));
        try e.expectError(error.ChainBroken, imp.receive(mid, 2, &proof4, &.{ rows[2], rows[2], rows[3] }));
        try e.expectEqual(1, store.head.generation);
        const late = try imp.receive(mid, 2, &proof4, rows[1..]);
        defer late.deinit(a);
        try e.expect(!late.published.replayed);
        before_fork = try imp.current();
        try e.expectEqual(4, before_fork.end.seq);
        try e.expectEqual(rows[3].hash, before_fork.end.hash);
        const old = try imp.receive(initial, 1, &proof2, rows[0..2]);
        defer old.deinit(a);
        try e.expect(old.published.replayed);
        try e.expectEqualSlices(u8, early.published.bytes, old.published.bytes);
        try e.expectError(error.OperationConflict, imp.receive(mid, 2, &proof4, rows[2..]));
        try e.expectError(error.CompareFailed, imp.receive(mid, 3, &proof4, rows[2..]));
        try e.expectError(error.StaleCut, imp.receive(mid, 3, &proof2, rows[0..2]));
        try e.expectEqual(2, store.head.generation);
        const fork = try imp.receive(before_fork, 3, &contrary, &other);
        defer fork.deinit(a);
        try e.expect(!fork.quarantined.replayed);
        recorded = try a.dupe(u8, fork.quarantined.bytes);
    }
    defer a.free(recorded);
    var store = try tx.open(a, io, tmp.dir, "holder", config);
    defer store.close();
    const imp = try host.importer(&store);
    const held = try imp.current();
    try e.expect(held.fenced);
    try e.expectEqual(before_fork.end, held.end);
    try e.expect(!std.meta.eql(before_fork.evidence, held.evidence));
    try e.expectError(error.WriterFenced, imp.receive(held, 4, &proof4, &rows));
    const retry = try imp.receive(before_fork, 3, &contrary, &other);
    defer retry.deinit(a);
    try e.expect(retry.quarantined.replayed);
    try e.expectEqualSlices(u8, recorded, retry.quarantined.bytes);
    try e.expectEqual(3, store.head.generation);
}

test "RU-09 import invalid evidence, foreign epoch and revoked policy publish no rows" {
    var tmp = e.tmpDir(.{});
    defer tmp.cleanup();
    try tx.create(a, io, tmp.dir, "holder", config, &.{});
    var store = try tx.open(a, io, tmp.dir, "holder", config);
    defer store.close();
    var host: Host = .{};
    var imp = try host.importer(&store);
    const rows = try chain("{}");
    const proof = try sign(rows[3]);
    var broken = proof;
    broken[codec.head_len - 1] ^= 1;
    try e.expectError(error.BadSignature, imp.receive(.{}, 1, &broken, &rows));
    try e.expectError(error.InvalidCut, imp.receive(.{ .revision = 1 }, 1, &proof, &rows));
    imp.binding.writer_epoch += 1;
    try e.expectError(error.AccessDenied, imp.receive(.{}, 1, &proof, &rows));
    imp.binding.writer_epoch -= 1;
    host.limit = host.approvals + 1;
    try e.expectError(error.AccessDenied, imp.receive(.{}, 1, &proof, &rows));
    try e.expectEqual(0, store.head.generation);
    host.limit = std.math.maxInt(usize);
    (try imp.receive(.{}, 1, &proof, &rows)).deinit(a);
    try e.expectEqual(4, (try imp.current()).end.seq);
}

test "RU-09 import lost decision is fully present or absent with the same exact retry" {
    const slots = @import("transaction_slots.zig");
    const Fault = struct {
        fn inject(ctx: *anyopaque, step: slots.Step) !void {
            const boundary: *const slots.Step = @ptrCast(@alignCast(ctx));
            if (boundary.* == step) return error.Injected;
        }
    };
    const rows = try chain("{\"observation\":1}");
    const proof = try sign(rows[3]);
    var host: Host = .{};
    for ([_]slots.Step{ .write, .file_sync, .rename, .directory_sync }) |step| {
        var tmp = e.tmpDir(.{});
        defer tmp.cleanup();
        try tx.create(a, io, tmp.dir, "holder", config, &.{});
        {
            var store = try tx.open(a, io, tmp.dir, "holder", config);
            defer store.close();
            const imp = try host.importer(&store);
            var boundary = step;
            store.hook = .{ .context = &boundary, .visit = Fault.inject };
            try e.expectError(error.OutcomeUnknown, imp.receive(.{}, 1, &proof, &rows));
            try e.expectError(error.OutcomeUnknown, imp.current());
        }
        var reopened = try tx.open(a, io, tmp.dir, "holder", config);
        defer reopened.close();
        const imp = try host.importer(&reopened);
        const applied = step == .rename or step == .directory_sync;
        const cut = try imp.current();
        try e.expectEqual(if (applied) @as(u64, 4) else 0, cut.end.seq);
        var unresolved: Content = .{ .root = @splat(1), .other = @splat(2) };
        var walk = try unresolved.begin(imp);
        const before_retry = try walk.step(4);
        try e.expectEqualDeep(cut.end, before_retry.receipt);
        try e.expectEqualDeep(codec.Position.empty, before_retry.content);
        if (applied) try e.expectEqual(.unknown_schema, before_retry.state);
        const decision = try imp.receive(.{}, 1, &proof, &rows);
        defer decision.deinit(a);
        try e.expectEqual(applied, decision.published.replayed);
        try e.expectEqual(1, reopened.head.generation);
        try e.expectEqual(4, (try imp.current()).end.seq);
        try e.expectEqual(4, (try imp.receive(try imp.current(), 2, &proof, &rows)).duplicate.seq);
        try e.expectEqual(1, reopened.head.live_replies);
    }
}

fn nextTable(out: []u8, old: check.InForce, rotate: bool) !check.InForce {
    const admin = try fx.Id.init("administrator");
    const pin: check.Pin = .{ .floor = 7, .admin_key = admin.key };
    var rows = try fx.exampleRows();
    if (rotate) rows[0].key = (try fx.Id.init("new atlas key")).key;
    const message = try codec.Table.encodeMessage(out, .{
        .store_id = fx.store_id,
        .version = old.table.version() + 1,
        .signed_by = admin.key,
        .admin_key = admin.key,
    }, &rows);
    out[message.len..][0..codec.signature_len].* = try admin.sign(message);
    return (try check.checkTable(fx.store_id, out[0 .. message.len + codec.signature_len], pin, old)).accepted;
}

test "RU-09 import exact retained reply uses its original policy and rechecks present authorization" {
    var tmp = e.tmpDir(.{});
    defer tmp.cleanup();
    try tx.create(a, io, tmp.dir, "holder", config, &.{});
    const rows = try chain("{\"result\":7}");
    const original = try sign(rows[3]);
    const shorter = try sign(rows[1]);
    var host: Host = .{};
    const baseline = try check.tableFromDisk(fx.store_id, &fx.example_table);
    const table_len = codec.table_header_len + 3 * codec.row_len + codec.signature_len;
    var successor: [table_len]u8 = undefined;
    var rotated: [table_len]u8 = undefined;
    const updated = try nextTable(&successor, baseline, false);
    const changed_key = try nextTable(&rotated, updated, true);
    var exact_bytes: []u8 = undefined;
    {
        var store = try tx.open(a, io, tmp.dir, "holder", config);
        defer store.close();
        const imp = try host.importer(&store);
        const committed = try imp.receive(.{}, 1, &original, &rows);
        defer committed.deinit(a);
        exact_bytes = try a.dupe(u8, committed.published.bytes);
    }
    defer a.free(exact_bytes);
    var reopened = try tx.open(a, io, tmp.dir, "holder", config);
    defer reopened.close();

    for ([_]check.InForce{ updated, changed_key }) |live_table| {
        host.table = live_table;
        host.attested_head = original;
        const imp = try host.importer(&reopened);
        const replay = try imp.receive(.{}, 1, &original, &rows);
        defer replay.deinit(a);
        try e.expect(replay.published.replayed);
        try e.expectEqualSlices(u8, exact_bytes, replay.published.bytes);
        // The historical proof may only retrieve the original serial's result.
        try e.expectError(error.CompareFailed, imp.receive(.{}, 2, &original, &rows));
        try e.expectEqual(1, reopened.head.generation);

        host.attested_head = shorter;
        try e.expectError(error.AccessDenied, imp.receive(.{}, 1, &original, &rows));
    }
}

test "RU-09 import gap and duplicate hints require the next unused serial" {
    var tmp = e.tmpDir(.{});
    defer tmp.cleanup();
    try tx.create(a, io, tmp.dir, "holder", config, &.{});
    var store = try tx.open(a, io, tmp.dir, "holder", config);
    defer store.close();
    var host: Host = .{};
    const imp = try host.importer(&store);
    const rows = try chain("{}");
    const proof2 = try sign(rows[1]);
    const proof4 = try sign(rows[3]);
    (try imp.receive(.{}, 1, &proof2, rows[0..2])).deinit(a);
    const cut = try imp.current();
    try e.expectError(error.OperationConflict, imp.receive(cut, 1, &proof2, rows[0..2]));
    try e.expectError(error.OperationConflict, imp.receive(cut, 1, &proof4, rows[3..]));
    try e.expectError(error.SerialGap, imp.receive(cut, 3, &proof2, rows[0..2]));
    _ = try store.retire(access, .{ .scope = scope, .client = access.client, .through = 1, .expected_floor = 0 });
    try e.expectError(error.Retired, imp.receive(cut, 1, &proof2, rows[0..2]));
    try e.expectError(error.Retired, imp.receive(cut, 1, &proof4, rows[3..]));
    try e.expectError(error.Retired, imp.receive(.{}, 1, &proof2, rows[0..2]));
    try e.expectEqual(2, (try imp.receive(cut, 2, &proof2, rows[0..2])).duplicate.seq);
    try e.expectEqual(3, (try imp.receive(cut, 2, &proof4, rows[3..])).missing);
    try e.expectEqual(0, store.head.live_replies);
}

test "RU-09 import signed head needs independent scope and epoch evidence through publication" {
    var tmp = e.tmpDir(.{});
    defer tmp.cleanup();
    try tx.create(a, io, tmp.dir, "holder", config, &.{});
    var store = try tx.open(a, io, tmp.dir, "holder", config);
    defer store.close();
    const rows = try chain("{}");
    const attested = try sign(rows[1]);
    const other_scope = try sign(rows[3]);
    var host: Host = .{ .attested_head = attested };
    const imp = try host.importer(&store);
    try e.expectError(error.AccessDenied, imp.receive(.{}, 1, &other_scope, &rows));
    try e.expectEqual(0, store.head.generation);
    host.head_limit = host.head_approvals + 1;
    try e.expectError(error.AccessDenied, imp.receive(.{}, 1, &attested, rows[0..2]));
    try e.expectEqual(0, store.head.generation);
    host.head_limit = std.math.maxInt(usize);
    (try imp.receive(.{}, 1, &attested, rows[0..2])).deinit(a);
    try e.expectEqual(2, (try imp.current()).end.seq);
}

test "RU-09 import rejects signed noncanonical records and requires independent historical enrollment on recovery" {
    const History = struct {
        table: check.InForce,
        expected: [codec.head_len]u8,
        fn read(ctx: ?*anyopaque, claim: tx.ImportClaim) ?tx.ImportSource {
            const h: *@This() = @ptrCast(@alignCast(ctx.?));
            if (!claim.scope.eql(scope) or claim.writer_epoch != 11 or !claim.author.eql(fx.name("atlas")) or
                !std.meta.eql(h.expected, claim.proof.*)) return null;
            return .{ .local = fx.name("harbor"), .table = h.table };
        }
    };
    var tmp = e.tmpDir(.{});
    defer tmp.cleanup();
    const rows = try chain("{\"a\":1}");
    const proof = try sign(rows[3]);
    const original = try check.tableFromDisk(fx.store_id, &fx.example_table);
    var history = History{ .expected = proof, .table = original };
    var cfg = config;
    cfg.import_history = .{ .context = &history, .lookup = History.read };
    try tx.create(a, io, tmp.dir, "holder", cfg, &.{});
    var host: Host = .{};
    {
        var store = try tx.open(a, io, tmp.dir, "holder", cfg);
        defer store.close();
        const imp = try host.importer(&store);
        for ([_][]const u8{ "{nope}", "{\"a\":1, \"b\":2}", "{\"a\":1,\"a\":2}" }) |body| {
            const invalid = try chain(body);
            const signed = try sign(invalid[3]);
            try e.expectError(error.InvalidRecord, imp.receive(.{}, 1, &signed, &invalid));
        }
        try e.expectEqual(0, store.head.generation);
        history.expected[0] ^= 1;
        try e.expectError(error.AccessDenied, imp.receive(.{}, 1, &proof, &rows));
        try e.expectEqual(0, store.head.generation);
        history.expected = proof;
        const accepted = try imp.receive(.{}, 1, &proof, &rows);
        defer accepted.deinit(a);
        try e.expectEqual(1, accepted.published.generation);
    }
    var absent = cfg;
    absent.import_history = null;
    try e.expectError(error.AccessDenied, tx.open(a, io, tmp.dir, "holder", absent));
    history.expected[0] ^= 1;
    try e.expectError(error.AccessDenied, tx.open(a, io, tmp.dir, "holder", cfg));
    history.expected = proof;
    var successor: [codec.table_header_len + 3 * codec.row_len + codec.signature_len]u8 = undefined;
    history.table = try nextTable(&successor, original, false);
    try e.expectError(error.AccessDenied, tx.open(a, io, tmp.dir, "holder", cfg));
    history.table = original;
    var recovered = try tx.open(a, io, tmp.dir, "holder", cfg);
    defer recovered.close();
    try e.expectEqual(4, (try (try host.importer(&recovered)).current()).end.seq);
}

test "RU-09 import audited checkpoint requires independently verified history before the tail" {
    const History = struct {
        signed: *const [codec.head_len]u8,
        available: bool = true,

        fn read(ctx: ?*anyopaque, claim: tx.ImportClaim) ?tx.ImportSource {
            const self: *const @This() = @ptrCast(@alignCast(ctx.?));
            if (!self.available or !std.meta.eql(self.signed.*, claim.proof.*)) return null;
            return lookup(null, claim);
        }
    };
    var tmp = e.tmpDir(.{});
    defer tmp.cleanup();
    const rows = try chain("{\"checkpoint\":true}");
    const proof = try sign(rows[3]);
    var history = History{ .signed = &proof };
    var cfg = config;
    cfg.import_history = .{ .context = &history, .lookup = History.read };
    try tx.create(a, io, tmp.dir, "holder", cfg, &.{});

    const policy: t.Digest = @splat(22);
    const tail_payload = "local decision after signed checkpoint";
    const tail_request: t.Commit = .{
        .scope = scope,
        .client = access.client,
        .serial = 2,
        .epoch = cfg.epoch,
        .reply = @import("arena.zig").blake3Multihash(tail_payload),
    };
    var host: Host = .{ .attested_head = proof };
    var image_bytes: [tx.checkpoint_image.size]u8 = undefined;
    var imported_cut: inbox.Cut = undefined;
    var selected: t.Hash = undefined;
    var imported_reply: ?[]u8 = null;
    defer if (imported_reply) |bytes| a.free(bytes);
    {
        var store = try tx.open(a, io, tmp.dir, "holder", cfg);
        defer store.close();
        const imp = try host.importer(&store);
        const accepted = try imp.receive(.{}, 1, &proof, &rows);
        defer accepted.deinit(a);
        try e.expectEqual(1, accepted.published.generation);
        imported_reply = try a.dupe(u8, accepted.published.bytes);
        imported_cut = try imp.current();
        try e.expectEqual(4, imported_cut.end.seq);
        try e.expectEqual(rows[3].hash, imported_cut.end.hash);

        const cut = try store.checkpoint(access, .{ .scope = scope, .generation = 1 });
        try e.expectEqual(2, cut.generation);
        image_bytes = try store.checkpointImage(access, cut, policy);
        const image = try tx.checkpoint_image.Image.decode(&image_bytes);
        try e.expectEqualDeep(store.head, image.head);
        try e.expectEqual(cut.root, image.address());

        const tail = try store.commitWithReply(access, tail_request, tail_payload);
        defer tail.deinit(a);
        try e.expectEqual(3, tail.generation);
        selected = store.directory.slot.descriptor;
        try e.expectError(error.StaleGeneration, store.checkpointImage(access, cut, policy));
    }

    const audit: tx.Audit = .{ .bytes = &image_bytes, .policy = policy, .max_tail = 1 };
    var report: tx.Report = .{};
    var absent = cfg;
    absent.import_history = null;
    try e.expectError(error.AccessDenied, tx.openAudited(a, io, tmp.dir, "holder", absent, audit, &report));
    history.available = false;
    try e.expectError(error.AccessDenied, tx.openAudited(a, io, tmp.dir, "holder", cfg, audit, &report));
    history.available = true;

    var reopened = try tx.openAudited(a, io, tmp.dir, "holder", cfg, audit, &report);
    defer reopened.close();
    try e.expectEqual(.matched, report.verdict);
    try e.expectEqual(3, report.selected);
    try e.expectEqual(@as(?u64, 2), report.base);
    try e.expectEqual(1, report.tail_replayed);
    try e.expectEqual(selected, reopened.directory.slot.descriptor);
    try e.expectEqual(3, reopened.head.generation);
    const imp = try host.importer(&reopened);
    try e.expectEqualDeep(imported_cut, try imp.current());
    const exact = try imp.receive(.{}, 1, &proof, &rows);
    defer exact.deinit(a);
    try e.expect(exact.published.replayed);
    try e.expectEqual(1, exact.published.generation);
    try e.expectEqualSlices(u8, imported_reply.?, exact.published.bytes);

    const tail = try reopened.commitWithReply(access, tail_request, tail_payload);
    defer tail.deinit(a);
    try e.expect(tail.replayed);
    try e.expectEqual(3, tail.generation);
    try e.expectEqual(selected, reopened.directory.slot.descriptor);
}

const Content = struct {
    root: t.Hash,
    other: t.Hash,
    substitute: bool = false,
    const id: t.Id = @splat(21);
    const alt: t.Id = @splat(22);

    fn stage(store: *tx.Store, seed: u8) !t.Hash {
        const rlo = @import("large_object.zig");
        const full: [4096]u8 = @splat(seed);
        const tail: [17]u8 = @splat(seed + 1);
        const children = [_]t.Hash{ try store.stage(access, &full), try store.stage(access, &tail) };
        var buf: [rlo.max_page_bytes]u8 = undefined;
        return store.stage(access, try rlo.encode(&buf, .{ .level = 0, .part_size = 4096, .length = full.len + tail.len }, &children, .root));
    }

    fn set(store: *tx.Store, serial: u64, pin: t.Id, root: t.Hash, op: t.PinOp) !void {
        const result = try store.commit(access, .{
            .scope = scope,
            .epoch = config.epoch,
            .client = access.client,
            .serial = serial,
            .reply = root,
            .pins = &.{.{ .id = pin, .kind = .rlo1, .owner = access.client, .op = op, .root = root }},
        });
        result.deinit(a);
    }

    fn find(ctx: *anyopaque, binding: inbox.Binding, root: t.Hash) ?t.Id {
        const self: *Content = @ptrCast(@alignCast(ctx));
        if (!binding.scope.eql(scope)) return null;
        if (std.meta.eql(self.root, root)) return if (self.substitute) alt else id;
        if (std.meta.eql(self.other, root)) return alt;
        return null;
    }

    fn begin(self: *Content, imp: inbox.Import) !inbox.ContentScan {
        return inbox.ContentScan.begin(imp, .{ .context = self, .findPin = find });
    }

    fn records(self: Content, buffer: []u8) ![4]log.Receipt {
        const body = try std.fmt.bufPrint(buffer, "{{\"roots\":[\"{s}\",\"{s}\"]}}", .{ std.fmt.bytesToHex(self.other, .lower), std.fmt.bytesToHex(self.root, .lower) });
        var rows: [4]log.Receipt = undefined;
        var prev = log.genesis;
        const when = "2026-12-25T00:00:00Z";
        for (&rows, 1..) |*row, i| {
            const kind: []const u8 = switch (i) {
                2 => "rural_rlo_1",
                4 => "unclassified",
                else => "rural_meta_1",
            };
            const bytes = if (i == 2) body else "{}";
            row.* = .{ .seq = i, .prev = prev, .hash = try log.v1.chainHash(a, "atlas", i, prev, kind, when, bytes), .kind = kind, .at = when, .body = bytes };
            prev = row.hash;
        }
        return rows;
    }
};

test "RU-09 import independent content frontier stops at a missing pin, stale view, unknown type and fork" {
    var tmp = e.tmpDir(.{});
    defer tmp.cleanup();
    try tx.create(a, io, tmp.dir, "s", config, &.{});
    var store = try tx.open(a, io, tmp.dir, "s", config);
    defer store.close();
    var host: Host = .{};
    const imp = try host.importer(&store);
    var c: Content = .{ .root = try Content.stage(&store, 7), .other = try Content.stage(&store, 12) };
    var buffer: [256]u8 = undefined;
    const rows = try c.records(&buffer);
    const signed = try sign(rows[2]);
    (try imp.receive(.{}, 1, &signed, rows[0..3])).deinit(a);
    try Content.set(&store, 2, Content.alt, c.other, .acquire);
    var walk = try c.begin(imp);
    try e.expectError(error.CreditTooSmall, walk.step(0));
    const gap = try walk.step(20);
    try e.expectEqual(.missing, gap.state);
    try e.expectEqual(c.root, gap.missing_root.?);
    try e.expectEqual(rows[0].hash, gap.content.hash);
    try e.expectEqual(rows[2].hash, gap.receipt.hash);
    try Content.set(&store, 3, Content.id, c.root, .acquire);
    try e.expectError(error.StaleCut, walk.step(1));
    c.substitute = true;
    walk = try c.begin(imp);
    try e.expectEqual(.missing, (try walk.step(9)).state);
    c.substitute = false;
    walk = try c.begin(imp);
    const partial = try walk.step(5);
    try e.expectEqual(.more, partial.state);
    try e.expectEqual(1, partial.content.seq); // second root has one remaining leaf
    const through = try walk.step(2);
    try e.expectEqual(.caught_up, through.state);
    try e.expectEqualDeep(through.receipt, through.content);
    const extra = try sign(rows[3]);
    (try imp.receive(try imp.current(), 4, &extra, rows[3..])).deinit(a);
    const unknown = try walk.step(1);
    try e.expectEqual(.unknown_schema, unknown.state);
    try e.expectEqual(4, unknown.receipt.seq);
    try e.expectEqual(3, unknown.content.seq);
    try Content.set(&store, 5, Content.id, c.root, .release);
    try e.expectError(error.StaleCut, walk.step(1));
    walk = try c.begin(imp);
    try e.expectEqual(1, (try walk.step(20)).content.seq);
    host.limit = host.approvals;
    try e.expectError(error.AccessDenied, walk.step(1));
    host.limit = std.math.maxInt(usize);
    const fork = try chain("{}");
    const contrary = try sign(fork[3]);
    (try imp.receive(try imp.current(), 6, &contrary, &fork)).deinit(a);
    walk = try c.begin(imp);
    try e.expectError(error.WriterFenced, walk.step(1));
}

test "RU-09 import interrupted pin publication never advances content from loose data or prior receipts" {
    const slots = @import("transaction_slots.zig");
    const Fault = struct {
        fn inject(ctx: *anyopaque, step: slots.Step) !void {
            const boundary: *const slots.Step = @ptrCast(@alignCast(ctx));
            if (boundary.* == step) return error.Injected;
        }
    };
    for ([_]slots.Step{ .write, .file_sync, .rename, .directory_sync }) |step| {
        var tmp = e.tmpDir(.{});
        defer tmp.cleanup();
        try tx.create(a, io, tmp.dir, "s", config, &.{});
        var host: Host = .{};
        var c: Content = undefined;
        {
            var store = try tx.open(a, io, tmp.dir, "s", config);
            defer store.close();
            c = .{ .root = try Content.stage(&store, 3), .other = try Content.stage(&store, 6) };
            const imp = try host.importer(&store);
            var buffer: [256]u8 = undefined;
            const rows = try c.records(&buffer);
            const signed = try sign(rows[2]);
            (try imp.receive(.{}, 1, &signed, rows[0..3])).deinit(a);
            try Content.set(&store, 2, Content.alt, c.other, .acquire);
            var walk = try c.begin(imp);
            try e.expectEqual(1, (try walk.step(12)).content.seq);
            var boundary = step;
            store.hook = .{ .context = &boundary, .visit = Fault.inject };
            try e.expectError(error.OutcomeUnknown, Content.set(&store, 3, Content.id, c.root, .acquire));
            try e.expectError(error.OutcomeUnknown, walk.step(8));
        }
        {
            var store = try tx.open(a, io, tmp.dir, "s", config);
            defer store.close();
            var walk = try c.begin(try host.importer(&store));
            const positions = try walk.step(16);
            try e.expectEqual(3, positions.receipt.seq);
            const published = step == .rename or step == .directory_sync;
            try e.expectEqual(if (published) @as(u64, 3) else 1, positions.content.seq);
            try Content.set(&store, 3, Content.id, c.root, .acquire);
            walk = try c.begin(try host.importer(&store));
            try e.expectEqual(.caught_up, (try walk.step(16)).state);
        }
    }
}

test "RU-09 import lost final child fences a fresh content observation despite a previously complete prefix" {
    var tmp = e.tmpDir(.{});
    defer tmp.cleanup();
    try tx.create(a, io, tmp.dir, "s", config, &.{});
    var store = try tx.open(a, io, tmp.dir, "s", config);
    defer store.close();
    var host: Host = .{};
    const imp = try host.importer(&store);
    var c: Content = .{ .root = try Content.stage(&store, 7), .other = try Content.stage(&store, 12) };
    var buffer: [256]u8 = undefined;
    const rows = try c.records(&buffer);
    const signed = try sign(rows[2]);
    (try imp.receive(.{}, 1, &signed, rows[0..3])).deinit(a);
    try Content.set(&store, 2, Content.alt, c.other, .acquire);
    try Content.set(&store, 3, Content.id, c.root, .acquire);
    var walk = try c.begin(imp);
    try e.expectEqual(.caught_up, (try walk.step(20)).state);
    const arena = @import("arena.zig");
    const tail: [17]u8 = @splat(8);
    const name = arena.hexName(arena.blake3Multihash(&tail));
    try store.directory.data.dir.deleteFile(io, name[4..6].* ++ "/" ++ name);
    walk = try c.begin(imp);
    try e.expectEqual(1, (try walk.step(5)).content.seq);
    try e.expectError(error.Corrupt, walk.step(1));
    try e.expectError(error.OutcomeUnknown, imp.current());
}
