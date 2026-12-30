//! Native software-fault oracle. Acknowledgments are recorded beside, never
//! inside, the transaction store. SIGKILL leaves the OS cache intact; the
//! torn-sector cases explicitly modify private test files, not a device.
const std = @import("std");
const builtin = @import("builtin");
const tx = @import("storage/transaction_commit.zig");
const arena = @import("storage/arena.zig");
const slots = @import("storage/transaction_slots.zig");
const format = @import("storage/grove_format.zig");
const t = tx.types;
const g = t.grants;
const e = std.testing;
const Io = std.Io;
const a = e.allocator;
const io = e.io;

const config: tx.Config = .{
    .scope = .{ .store_id = @splat(1), .tenant_id = @splat(2), .domain_id = @splat(3) },
    .epoch = 7,
    .authority = @splat(4),
    .max_replies = 16,
};
const client: t.Id = @splat(5);
const access: tx.Access = .{ .scope = config.scope, .epoch = config.epoch, .authority = config.authority, .client = client, .read = true, .write = true, .maintain = true };
const parent_id: t.Id = @splat(6);
const resource: g.ResourceKey = .{ .account_id = @splat(7), .unit_id = @splat(8) };
const initial = 100;
const leaf = "rural-cuts";
const keys = [_][]const u8{ "effect/a", "effect/b" };
const stream = "effects";
const sector = 512;
const marker = "cut-nonce";
const child_env = "RURAL_STORAGE_CUT_CHILD";
const token_env = "RURAL_STORAGE_CUT_TOKEN";

const Plan = struct {
    serial: u64,
    body: [3 * sector]u8,
    comparisons: [2]t.Expected,
    writes: [2]t.Write,
    fact: t.Fact,
    pin: t.Pin,
    allocation: g.Allocation,

    fn create(serial: u64, previous: ?t.Hash) Plan {
        const first = serial == 1;
        const id: u8 = @intCast(serial);
        var body: [3 * sector]u8 = undefined;
        for (&body, 0..) |*b, i| b.* = @as(u8, @truncate(i * 19)) ^ id ^ @as(u8, @truncate(i / sector));
        const address = arena.blake3Multihash(&body);
        return .{
            .serial = serial,
            .body = body,
            .comparisons = .{
                .{ .key = keys[0], .generation = serial - 1, .address = previous },
                .{ .key = keys[1], .generation = serial - 1, .address = previous },
            },
            .writes = .{ .{ .key = keys[0], .address = address }, .{ .key = keys[1], .address = address } },
            .fact = .{ .stream = stream, .sequence = serial, .kind = 9, .schema = 1, .payload = address },
            .pin = .{ .id = @splat(id + 10), .kind = .blob, .root = address, .owner = client, .op = .acquire },
            .allocation = .{ .scope = config.scope, .resource = resource, .reservation_id = @splat(id + 20), .parent_reservation_id = parent_id, .previous_generation = serial, .operation = .reserve, .quantity = if (first) 13 else 7 },
        };
    }

    fn request(self: *const Plan) t.Commit {
        return .{ .scope = config.scope, .epoch = config.epoch, .client = client, .serial = self.serial, .expected = &self.comparisons, .writes = &self.writes, .facts = (&self.fact)[0..1], .pins = (&self.pin)[0..1], .allocations = (&self.allocation)[0..1], .reply = self.fact.payload };
    }

    fn query(self: *const Plan) !t.Resolve {
        const raw = try tx.wire.encode(a, .{ .commit = self.request() });
        defer a.free(raw);
        return .{ .scope = config.scope, .client = client, .serial = self.serial, .digest = tx.wire.digest(raw) };
    }

    fn stage(self: *const Plan, store: *tx.Store) !void {
        try e.expectEqual(self.fact.payload, try store.stage(access, &self.body));
    }
};

const Fixture = struct {
    plans: [2]Plan,

    fn setup(parent: Io.Dir, successor: enum { staged, unstaged }) !Fixture {
        const first = Plan.create(1, null);
        const second = Plan.create(2, first.fact.payload);
        try tx.create(a, io, parent, leaf, config, &.{.{ .resource = resource, .id = parent_id, .maximum = initial }});
        var store = try tx.open(a, io, parent, leaf, config);
        defer store.close();
        try first.stage(&store);
        const receipt = try store.commit(access, first.request());
        defer receipt.deinit(a);
        try observeAck(parent, &first, receipt, store.directory.slot);
        if (successor == .staged) try second.stage(&store);
        return .{ .plans = .{ first, second } };
    }
};

fn le(comptime T: type, n: T) [@sizeOf(T)]u8 {
    var bytes: [@sizeOf(T)]u8 = undefined;
    std.mem.writeInt(T, &bytes, n, .little);
    return bytes;
}

// One stream and exactly one fact are fixed fixture inputs. Assemble the
// expected canonical receipt independently from the product's reply codec.
const reply_size = 154 + 20 + stream.len;
fn expectedReply(plan: *const Plan, digest: t.Digest) [reply_size]u8 {
    return "RTO1".* ++ config.scope.store_id ++ config.scope.tenant_id ++ config.scope.domain_id ++ client ++
        le(u64, plan.serial) ++ digest ++ le(u64, plan.serial) ++ le(u32, 1) ++
        le(u32, stream.len) ++ stream.* ++ le(u64, plan.serial) ++ le(u64, plan.serial) ++ plan.fact.payload;
}

const ack_size = 34 + reply_size;
fn ackName(serial: u64) []const u8 {
    return if (serial == 1) "ACK-1" else "ACK-2";
}

fn observeAck(parent: Io.Dir, plan: *const Plan, result: tx.Result, slot: slots.Slot) !void {
    const query = try plan.query();
    try e.expectEqual(plan.serial, result.generation);
    try e.expectEqual(plan.serial, slot.generation);
    try e.expectEqualSlices(u8, &expectedReply(plan, query.digest), result.bytes);
    const file = try parent.createFile(io, ackName(plan.serial), .{ .exclusive = true, .permissions = .fromMode(0o600) });
    defer file.close(io);
    try file.writePositionalAll(io, &slot.descriptor, 0);
    try file.writePositionalAll(io, result.bytes, slot.descriptor.len);
    try file.sync(io);
    const dir = try parent.openFile(io, ".", .{ .allow_directory = true });
    defer dir.close(io);
    try dir.sync(io);
}

fn acknowledged(parent: Io.Dir, serial: u64) !?[ack_size]u8 {
    const file = parent.openFile(io, ackName(serial), .{ .follow_symlinks = false, .allow_directory = false }) catch |err| switch (err) {
        error.FileNotFound => return null,
        else => return err,
    };
    defer file.close(io);
    var raw: [ack_size + 1]u8 = undefined;
    if (try file.readPositionalAll(io, &raw, 0) != ack_size) return error.InvalidOracleEvidence;
    return raw[0..ack_size].*;
}

fn verifyChoice(store: *tx.Store, parent: Io.Dir, fx: *const Fixture, generation: ?u64) !u64 {
    const described = try store.describe(access, .{ .scope = config.scope });
    const durable = described.generation;
    const ack1 = (try acknowledged(parent, 1)) orelse return error.MissingOracleEvidence;
    const ack2 = try acknowledged(parent, 2);
    const minimum: u64 = if (ack2 != null) 2 else 1;
    if (durable < minimum) return error.LostAcknowledgedDecision;
    if (durable > 2 or (generation != null and durable != generation.?)) return error.UnexpectedChoice;
    const pinned = if (durable == 1) @as(?[ack_size]u8, ack1) else ack2;
    if (pinned) |record| {
        if (!std.mem.eql(u8, record[0..34], &store.directory.slot.descriptor)) return error.AcknowledgedCutChanged;
    }
    try e.expectEqual(durable, described.live_replies);
    try e.expectEqual(durable, (try store.frontier(access, stream)).sequence);
    var units: u64 = 0;
    for (&fx.plans, [_]?[ack_size]u8{ ack1, ack2 }) |*plan, record| {
        const selected = plan.serial <= durable;
        const row = try store.fact(access, stream, plan.serial);
        const pin = try store.pin(access, plan.pin.id);
        const hold = try store.balance(access, resource, plan.allocation.reservation_id);
        const query = try plan.query();
        const reply = try store.resolve(access, query);
        defer if (reply) |r| r.deinit(a);
        if (!selected) {
            try e.expect(row == null and pin == null and hold == null and reply == null);
            continue;
        }
        try e.expectEqual(plan.fact.kind, row.?.kind);
        try e.expectEqual(plan.fact.schema, row.?.schema);
        try e.expectEqual(plan.fact.payload, row.?.payload);
        const fact = try store.factPayload(access, stream, plan.serial, plan.body.len);
        defer a.free(fact);
        try e.expectEqualSlices(u8, &plan.body, fact);
        try e.expectEqualDeep(plan.pin, pin.?);
        try e.expectEqual(plan.allocation.quantity, hold.?.free);
        try e.expectEqual(plan.allocation.quantity, hold.?.initial);
        try e.expectEqual(@as(?t.Id, parent_id), hold.?.parent_reservation_id);
        units += plan.allocation.quantity;
        const page = try store.readAt(access, .{ .scope = config.scope, .generation = plan.serial, .keys = &keys, .credit = 512 });
        defer page.deinit(a);
        try e.expectEqual(2, page.entries.len);
        for (page.entries, keys) |entry, key_name| {
            try e.expectEqualStrings(key_name, entry.key);
            try e.expectEqual(plan.serial, entry.value.generation);
            try e.expectEqual(@as(?t.Hash, plan.fact.payload), entry.value.address);
        }
        try e.expect(reply.?.replayed);
        try e.expectEqual(plan.serial, reply.?.generation);
        try e.expectEqualSlices(u8, &expectedReply(plan, query.digest), reply.?.bytes);
        if (record) |evidence| try e.expectEqualSlices(u8, evidence[34..], reply.?.bytes);
    }
    const root = (try store.balance(access, resource, parent_id)).?;
    try e.expectEqual(initial - units, root.free);
    try e.expectEqual(units, root.direct);
    return durable;
}

fn recoverAndRetry(parent: Io.Dir, fx: *const Fixture, expected: u64) !void {
    {
        var store = try tx.open(a, io, parent, leaf, config);
        defer store.close();
        _ = try verifyChoice(&store, parent, fx, expected);
        const plan = &fx.plans[1];
        const receipt = try store.commitWithReply(access, plan.request(), &plan.body);
        defer receipt.deinit(a);
        try e.expectEqual(expected == 2, receipt.replayed);
        try observeAck(parent, plan, receipt, store.directory.slot);
        _ = try verifyChoice(&store, parent, fx, 2);
    }
    var store = try tx.open(a, io, parent, leaf, config);
    defer store.close();
    _ = try verifyChoice(&store, parent, fx, 2);
}

const Crash = struct {
    step: slots.Step,

    fn visit(context: *anyopaque, step: slots.Step) !void {
        const self: *const Crash = @ptrCast(@alignCast(context));
        if (step != self.step) return;
        try Io.File.stdout().writeStreamingAll(io, @tagName(step));
        try std.posix.raise(.KILL);
        return error.SigkillDidNotTerminate;
    }
};

fn child(step: slots.Step) !void {
    const parent = Io.Dir.cwd();
    const token = e.environ.getPosix(token_env) orelse return error.MissingTestNonce;
    const proof = try parent.openFile(io, marker, .{ .follow_symlinks = false, .allow_directory = false });
    defer proof.close(io);
    const status = try proof.stat(io);
    if (status.kind != .file or status.nlink != 1 or status.size != 32) return error.InvalidTestNonce;
    var nonce: [33]u8 = undefined;
    if (try proof.readPositionalAll(io, &nonce, 0) != 32) return error.InvalidTestNonce;
    try e.expectEqualStrings(nonce[0..32], token);
    var store = try tx.open(a, io, parent, leaf, config);
    defer store.close();
    var cut: Crash = .{ .step = step };
    store.hook = .{ .context = &cut, .visit = Crash.visit };
    const plan = Plan.create(2, Plan.create(1, null).fact.payload);
    const receipt = try store.commit(access, plan.request());
    defer receipt.deinit(a);
    return error.MissedStorageCut;
}

fn killAt(exe: []const u8, parent: Io.Dir, step: slots.Step) !void {
    var nonce: [16]u8 = undefined;
    try io.randomSecure(&nonce);
    const token = std.fmt.bytesToHex(nonce, .lower);
    try parent.writeFile(io, .{ .sub_path = marker, .data = &token, .flags = .{ .exclusive = true, .permissions = .fromMode(0o600) } });
    var env = std.process.Environ.Map.init(a);
    defer env.deinit();
    try env.put(child_env, @tagName(step));
    try env.put(token_env, &token);
    const result = try std.process.run(a, io, .{
        .argv = &.{exe},
        .cwd = .{ .dir = parent },
        .environ_map = &env,
        .stdout_limit = .limited(128),
        .stderr_limit = .limited(16 << 10),
        .timeout = .{ .duration = .{ .raw = .fromSeconds(30), .clock = .awake } },
    });
    defer a.free(result.stdout);
    defer a.free(result.stderr);
    errdefer std.debug.print("storage cut {s}: {s}\n", .{ @tagName(step), result.stderr });
    try e.expectEqual(std.process.Child.Term{ .signal = .KILL }, result.term);
    try e.expectEqualStrings(@tagName(step), result.stdout);
}

test "transaction storage cuts SIGKILL preserves the ack and recovers exactly one complete decision" {
    if (comptime !builtin.link_libc or (builtin.os.tag != .linux and builtin.os.tag != .macos)) return error.SkipZigTest;
    if (e.environ.getPosix(child_env)) |tag| {
        return child(std.meta.stringToEnum(slots.Step, tag) orelse return error.InvalidTestCut);
    }
    const exe = try std.process.executablePathAlloc(io, a);
    defer a.free(exe);
    for (std.enums.values(slots.Step)) |step| {
        var tmp = e.tmpDir(.{});
        defer tmp.cleanup();
        const fx = try Fixture.setup(tmp.dir, .staged);
        try killAt(exe, tmp.dir, step);
        try e.expectEqual(null, try acknowledged(tmp.dir, 2));
        const selected: u64 = switch (step) {
            .write, .file_sync => 1,
            .rename, .directory_sync => 2,
        };
        try recoverAndRetry(tmp.dir, &fx, selected);
    }
}

const ArenaFault = struct {
    point: format.FaultPoint,
    action: format.FaultAction,
    expected: anyerror,
    ordinal: u64 = 2,
    fired: bool = false,

    fn visit(context: *anyopaque, point: format.FaultPoint, n: u64) format.FaultAction {
        const self: *ArenaFault = @ptrCast(@alignCast(context));
        if (point == self.point and n == self.ordinal) {
            self.fired = true;
            return self.action;
        }
        return .proceed;
    }
};

const Boundary = enum { short_slot, slot_no_space, slot_file_sync, slot_rename, slot_dir_sync };

const SlotFault = struct {
    point: Boundary,
    file: ?Io.File = null,
    renamed: bool = false,
    fired: bool = false,

    fn write(ctx: ?*anyopaque, file: Io.File, header: []const u8, data: []const []const u8, splat: usize, offset: u64) Io.File.WritePositionalError!usize {
        const self = slot_fault orelse unreachable;
        const base = io.vtable.fileWritePositional;
        if (offset == 0 and header.len == 0 and data.len == 1 and
            data[0].len == slots.slot_len and std.mem.startsWith(u8, data[0], "RUTXSLOT"))
        {
            self.file = file;
            if (self.point == .short_slot) {
                const torn = data[0][0 .. slots.slot_len / 2];
                if (try base(ctx, file, &.{}, &.{torn}, 1, 0) != torn.len) return error.InputOutput;
                self.fired = true;
                return error.InputOutput;
            }
            if (self.point == .slot_no_space) {
                self.fired = true;
                return error.NoSpaceLeft;
            }
        }
        return base(ctx, file, header, data, splat, offset);
    }

    fn sync(ctx: ?*anyopaque, file: Io.File) Io.File.SyncError!void {
        const self = slot_fault orelse unreachable;
        if ((self.point == .slot_file_sync and self.file != null and self.file.?.handle == file.handle) or
            (self.point == .slot_dir_sync and self.renamed))
        {
            self.fired = true;
            return error.InputOutput;
        }
        return io.vtable.fileSync(ctx, file);
    }

    fn rename(ctx: ?*anyopaque, old_dir: Io.Dir, old_name: []const u8, new_dir: Io.Dir, new_name: []const u8) Io.Dir.RenameError!void {
        const self = slot_fault orelse unreachable;
        const inactive = std.mem.eql(u8, new_name, slots.names[0]);
        if (inactive and self.point == .slot_rename) {
            self.fired = true;
            return error.AccessDenied;
        }
        try io.vtable.dirRename(ctx, old_dir, old_name, new_dir, new_name);
        if (inactive) self.renamed = true;
    }
};

threadlocal var slot_fault: ?*SlotFault = null;

test "transaction storage cuts syscall faults refuse capacity permission sync and partial writes" {
    if (e.environ.getPosix(child_env) != null) return error.SkipZigTest;
    const cases = [_]ArenaFault{
        .{ .point = .metadata_write, .action = .short_write, .expected = error.InputOutput },
        .{ .point = .metadata_write, .action = .no_space, .expected = error.NoSpaceLeft },
        .{ .point = .file_sync, .action = .sync_failure, .expected = error.InputOutput },
        .{ .point = .metadata_rename, .action = .rename_failure, .expected = error.AccessDenied },
    };
    for (cases) |item| {
        var tmp = e.tmpDir(.{});
        defer tmp.cleanup();
        const fx = try Fixture.setup(tmp.dir, .staged);
        {
            var store = try tx.open(a, io, tmp.dir, leaf, config);
            defer store.close();
            var injected = item;
            const hook: format.FaultHook = .{ .context = &injected, .visit = ArenaFault.visit };
            store.directory.data.fault.attach(format, &hook);
            defer store.directory.data.fault = .{};
            try e.expectError(item.expected, store.commit(access, fx.plans[1].request()));
            try e.expect(injected.fired);
            _ = try verifyChoice(&store, tmp.dir, &fx, 1);
        }
        try recoverAndRetry(tmp.dir, &fx, 1);
    }
    for (std.enums.values(Boundary)) |point| {
        var tmp = e.tmpDir(.{});
        defer tmp.cleanup();
        const fx = try Fixture.setup(tmp.dir, .staged);
        {
            var store = try tx.open(a, io, tmp.dir, leaf, config);
            defer store.close();
            var table = io.vtable.*;
            table.fileWritePositional = SlotFault.write;
            table.fileSync = SlotFault.sync;
            table.dirRename = SlotFault.rename;
            var injected: SlotFault = .{ .point = point };
            slot_fault = &injected;
            defer slot_fault = null;
            store.io.vtable = &table;
            defer store.io = io;
            try e.expectError(error.OutcomeUnknown, store.commit(access, fx.plans[1].request()));
            try e.expect(injected.fired);
            try e.expectEqual(point == .slot_dir_sync, injected.renamed);
            try e.expectError(error.OutcomeUnknown, store.resolve(access, try fx.plans[1].query()));
            try e.expectError(error.OutcomeUnknown, store.describe(access, .{ .scope = config.scope }));
        }
        try recoverAndRetry(tmp.dir, &fx, if (point == .slot_dir_sync) 2 else 1);
    }
}

test "transaction storage cuts successor staging faults cannot acknowledge an effect" {
    if (e.environ.getPosix(child_env) != null) return error.SkipZigTest;
    const cases = [_]ArenaFault{
        .{ .point = .metadata_write, .action = .short_write, .expected = error.InputOutput, .ordinal = 1 },
        .{ .point = .metadata_write, .action = .no_space, .expected = error.NoSpaceLeft, .ordinal = 1 },
        .{ .point = .file_sync, .action = .sync_failure, .expected = error.InputOutput, .ordinal = 1 },
        .{ .point = .directory_sync, .action = .sync_failure, .expected = error.InputOutput, .ordinal = 1 },
        .{ .point = .directory_sync, .action = .sync_failure, .expected = error.InputOutput, .ordinal = 2 },
    };
    for (cases) |item| {
        var tmp = e.tmpDir(.{});
        defer tmp.cleanup();
        const fx = try Fixture.setup(tmp.dir, .unstaged);
        const plan = &fx.plans[1];
        {
            var store = try tx.open(a, io, tmp.dir, leaf, config);
            defer store.close();
            const hex = arena.hexName(plan.fact.payload);
            const path = hex[4..6].* ++ "/" ++ hex;
            const data = store.directory.data.dir;
            try e.expectError(error.FileNotFound, data.statFile(io, path, .{ .follow_symlinks = false }));

            var injected = item;
            const hook: format.FaultHook = .{ .context = &injected, .visit = ArenaFault.visit };
            store.directory.data.fault.attach(format, &hook);
            defer store.directory.data.fault = .{};
            try e.expectError(item.expected, store.commitWithReply(access, plan.request(), &plan.body));
            try e.expect(injected.fired);

            if (item.point == .directory_sync) {
                // The object has its final name by this cut, but owns no
                // fact, pin or grant and has no acknowledged receipt.
                const orphan = try data.readFileAlloc(io, path, a, .limited(plan.body.len + 1));
                defer a.free(orphan);
                try e.expectEqualSlices(u8, &plan.body, orphan);
            } else {
                try e.expectError(error.FileNotFound, data.statFile(io, path, .{ .follow_symlinks = false }));
            }
            try e.expectEqual(null, try acknowledged(tmp.dir, 2));
            _ = try verifyChoice(&store, tmp.dir, &fx, 1);
        }
        try recoverAndRetry(tmp.dir, &fx, 1);
    }
}

const Pair = [slots.names.len][slots.slot_len]u8;

fn slotPair(dir: Io.Dir) !Pair {
    var pair: Pair = undefined;
    for (slots.names, &pair) |name, *raw| {
        const file = try dir.openFile(io, name, .{ .follow_symlinks = false, .allow_directory = false });
        defer file.close(io);
        try e.expectEqual(slots.slot_len, try file.readPositionalAll(io, raw, 0));
    }
    return pair;
}

fn overwrite(dir: Io.Dir, path: []const u8, bytes: []const u8, offset: u64) !void {
    const file = try dir.openFile(io, path, .{ .mode = .read_write, .follow_symlinks = false, .allow_directory = false });
    defer file.close(io);
    try file.writePositionalAll(io, bytes, offset);
    try file.sync(io);
}

fn expectOpenError(parent: Io.Dir, backend: Io, cfg: tx.Config, expected: anyerror) !void {
    if (tx.open(a, backend, parent, leaf, cfg)) |opened| {
        var store = opened;
        defer store.close();
        return error.FalseCleanCheck;
    } else |err| {
        try e.expectEqual(expected, err);
    }
}

fn denyLatest(ctx: ?*anyopaque, dir: Io.Dir, path: []const u8, options: Io.Dir.OpenFileOptions) Io.File.OpenError!Io.File {
    if (std.mem.eql(u8, path, slots.names[0])) return error.PermissionDenied;
    return io.vtable.dirOpenFile(ctx, dir, path, options);
}

test "transaction storage cuts oracle rejects torn acknowledged data and valid older slot pairs" {
    if (e.environ.getPosix(child_env) != null) return error.SkipZigTest;
    var tmp = e.tmpDir(.{});
    defer tmp.cleanup();
    const fx = try Fixture.setup(tmp.dir, .staged);
    const dir = try tmp.dir.openDir(io, leaf, .{ .follow_symlinks = false });
    defer dir.close(io);
    const data = try dir.openDir(io, "arena", .{ .follow_symlinks = false });
    defer data.close(io);
    const old = try slotPair(dir);
    try recoverAndRetry(tmp.dir, &fx, 1);
    const current = try slotPair(dir);

    // Check an unreadable slot separately from integrity damage. An
    // unavailable read must not be reported or served as a clean cut.
    var table = io.vtable.*;
    table.dirOpenFile = denyLatest;
    try expectOpenError(tmp.dir, .{ .userdata = io.userdata, .vtable = &table }, config, error.PermissionDenied);
    try e.expectEqualDeep(current, try slotPair(dir));

    // Substitute the old sector inside the acknowledged successor's data.
    // The slot-only integrity check sees generation two and would miss it.
    const hex = arena.hexName(fx.plans[1].fact.payload);
    const path = hex[4..6].* ++ "/" ++ hex;
    try overwrite(data, path, fx.plans[0].body[sector..][0..sector], sector);
    try e.expectEqual(2, (try slots.load(io, dir, config.scope, config.epoch)).generation);
    try expectOpenError(tmp.dir, io, config, error.Corrupt);
    try overwrite(data, path, fx.plans[1].body[sector..][0..sector], sector);

    // Model a torn record within the sector containing the newest slot.
    // A healthy older peer must not make the acknowledged decision clean.
    try overwrite(dir, slots.names[0], old[0][0 .. slots.slot_len / 2], 0);
    try expectOpenError(tmp.dir, io, config, error.Corrupt);
    try overwrite(dir, slots.names[0], current[0][0..], 0);
    {
        const file = try dir.openFile(io, slots.names[0], .{ .mode = .read_write, .follow_symlinks = false, .allow_directory = false });
        defer file.close(io);
        try file.writePositionalAll(io, &.{0}, slots.slot_len);
        try file.sync(io);
        try expectOpenError(tmp.dir, io, config, error.Corrupt);
        try file.setLength(io, slots.slot_len);
        try file.sync(io);
    }

    // A complete, byte-valid stale image can pass local integrity checking.
    // Independent acknowledgment evidence rejects this planted false clean.
    for (slots.names, &old) |name, *raw| try overwrite(dir, name, raw, 0);
    {
        var stale = try tx.open(a, io, tmp.dir, leaf, config);
        defer stale.close();
        try e.expectEqual(1, stale.directory.slot.generation);
        try e.expectError(error.LostAcknowledgedDecision, verifyChoice(&stale, tmp.dir, &fx, null));
    }
    var pinned = config;
    pinned.minimum_generation = 2;
    try expectOpenError(tmp.dir, io, pinned, error.StaleGeneration);

    for (slots.names, &current) |name, *raw| try overwrite(dir, name, raw, 0);
    var store = try tx.open(a, io, tmp.dir, leaf, pinned);
    defer store.close();
    _ = try verifyChoice(&store, tmp.dir, &fx, 2);
}
