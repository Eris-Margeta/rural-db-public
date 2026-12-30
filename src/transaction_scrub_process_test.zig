//! Test-only process and I/O gates for incremental local scrub. SIGKILL
//! preserves the kernel cache. Physical power loss is a separate exercise.
const std = @import("std");
const builtin = @import("builtin");
const tx = @import("storage/transaction_commit.zig");
const arena = @import("storage/arena.zig");
const rlo = @import("storage/large_object.zig");
const scrub = @import("storage/scrub.zig");
const slots = @import("storage/transaction_slots.zig");
const Core = @import("server/core.zig").Core;
const Client = @import("server/client.zig").Client;
const listener = @import("server/listener.zig");
const t = tx.types;
const e = std.testing;
const a = e.allocator;
const io = e.io;
const Io = std.Io;
const leaf = "scrub-process";
const key = "active/media";
const marker = "transaction-scrub-nonce";
const child_env = "RURAL_SCRUB_TEST_CHILD";
const token_env = "RURAL_SCRUB_TEST_TOKEN";
const gate_timeout: Io.Timeout = .{ .duration = .{ .raw = .fromSeconds(10), .clock = .awake } };
const cfg: tx.Config = .{
    .scope = .{ .store_id = @splat(1), .tenant_id = @splat(2), .domain_id = @splat(3) },
    .epoch = 7,
    .authority = @splat(4),
    .max_replies = 48,
};
const owner: tx.Access = .{ .scope = cfg.scope, .epoch = cfg.epoch, .authority = cfg.authority, .client = @splat(5), .read = true, .write = true, .maintain = true };
const writer: tx.Access = .{ .scope = cfg.scope, .epoch = cfg.epoch, .authority = cfg.authority, .client = @splat(6), .read = true, .write = true };
const control: tx.Access = .{ .scope = cfg.scope, .epoch = cfg.epoch, .authority = cfg.authority, .client = @splat(7), .read = true, .maintain = true };
const second_writer: tx.Access = .{ .scope = cfg.scope, .epoch = cfg.epoch, .authority = cfg.authority, .client = @splat(8), .read = true, .write = true };

const part_size = rlo.min_part_size;
const lengths = [_]usize{ part_size, part_size, 23 };
const total_length = 2 * part_size + lengths[2];
const page_size = rlo.header_bytes + lengths.len * @sizeOf(t.Hash);

const Layout = struct {
    parts: [lengths.len][part_size]u8,
    addresses: [lengths.len]t.Hash,
    page: [page_size]u8,
    target: scrub.Target,

    fn init(seed: u8, generation: u64, pin: u8) !Layout {
        var self: Layout = undefined;
        for (lengths, 0..) |len, i| {
            const origin: u8 = seed + @as(u8, @intCast(i));
            for (&self.parts[i], 0..) |*byte, offset| byte.* = origin +% @as(u8, @truncate(13 * offset));
            self.addresses[i] = arena.blake3Multihash(self.parts[i][0..len]);
        }
        const raw = try rlo.encode(&self.page, .{ .level = 0, .part_size = part_size, .length = total_length }, &self.addresses, .root);
        self.target = .{
            .key = key,
            .generation = generation,
            .pin_id = @splat(pin),
            .root = arena.blake3Multihash(raw),
            .length = total_length,
            .copy_revision = 1,
        };
        return self;
    }

    fn publish(self: *const Layout, store: *tx.Store, serial: u64, previous: ?scrub.Target) !void {
        for (lengths, self.parts, self.addresses) |len, body, address| {
            try e.expectEqual(address, try store.stage(owner, body[0..len]));
        }
        const target = self.target;
        const receipt = try store.commitWithReply(owner, .{
            .scope = cfg.scope,
            .epoch = cfg.epoch,
            .client = owner.client,
            .serial = serial,
            .expected = &.{.{ .key = key, .generation = if (previous) |old| old.generation else 0, .address = if (previous) |old| old.root else null }},
            .writes = &.{.{ .key = key, .address = target.root }},
            .pins = &.{.{ .id = target.pin_id, .kind = .rlo1, .root = target.root, .owner = owner.client, .op = .acquire }},
            .reply = target.root,
        }, &self.page);
        defer receipt.deinit(a);
        try e.expect(!receipt.replayed);
    }
};

const Boundary = enum { write, directory_sync };

const Cut = struct {
    boundary: Boundary,
    probe: *const Probe,

    fn lose(context: *anyopaque, step: slots.Step) !void {
        const self: *const Cut = @ptrCast(@alignCast(context));
        const expected: slots.Step = switch (self.boundary) {
            .write => .write,
            .directory_sync => .directory_sync,
        };
        if (step != expected) return;
        try self.probe.expectReads(0, 1);
        try Io.File.stdout().writeStreamingAll(io, @tagName(self.boundary));
        try std.posix.raise(.KILL);
        return error.SigkillDidNotTerminate;
    }
};

fn child(boundary: Boundary) !void {
    const dir = Io.Dir.cwd();
    const token = e.environ.getPosix(token_env) orelse return error.MissingTestNonce;
    const proof = try dir.openFile(io, marker, .{ .allow_directory = false, .follow_symlinks = false });
    defer proof.close(io);
    const info = try proof.stat(io);
    if (info.kind != .file or info.nlink != 1 or info.size != 32) return error.InvalidTestNonce;
    var stored: [33]u8 = undefined;
    if (try proof.readPositionalAll(io, &stored, 0) != 32) return error.InvalidTestNonce;
    try e.expectEqualStrings(stored[0..32], token);
    var vtable = io.vtable.*;
    const gated_io = wrap(&vtable);
    var store = try tx.open(a, gated_io, dir, leaf, cfg);
    defer store.close();
    const old = try Layout.init(11, 1, 21);
    const journal: scrub.Journal = .{ .store = &store, .access = owner };
    var load = try ServedLoad.init(&store, 0);
    defer load.deinit();
    var probe = try Probe.init(&store, &old, 1);
    var scan: Scan = .{
        .journal = journal,
        .target = old.target,
        .after = 0,
        .serial = 2,
        .budget = .{ .bytes = page_size + part_size, .operations = 2 },
        .probe = &probe,
    };
    defer scan.deinit();
    var selected: Cut = .{ .boundary = boundary, .probe = &probe };
    {
        const thread = try std.Thread.spawn(.{}, Scan.run, .{&scan});
        defer {
            probe.resume_read.set(io);
            thread.join();
        }
        try probe.entered.waitTimeout(io, gate_timeout);
        try load.exercise();
        try load.parkControl();
        try e.expectEqual(0, (try journal.position(old.target.pin_id)).sequence);
        store.mutex.lockUncancelable(io);
        store.hook = .{ .context = &selected, .visit = Cut.lose };
        store.mutex.unlock(io);
    }
    _ = try scan.result;
    return error.MissedTestCut;
}

fn killAt(exe: []const u8, dir: Io.Dir, boundary: Boundary) !void {
    var nonce: [16]u8 = undefined;
    try io.randomSecure(&nonce);
    const token = std.fmt.bytesToHex(nonce, .lower);
    try dir.writeFile(io, .{ .sub_path = marker, .data = &token, .flags = .{ .exclusive = true, .permissions = .fromMode(0o600) } });
    var env = std.process.Environ.Map.init(a);
    defer env.deinit();
    try env.put(child_env, @tagName(boundary));
    try env.put(token_env, &token);
    const result = try std.process.run(a, io, .{
        .argv = &.{exe},
        .cwd = .{ .dir = dir },
        .environ_map = &env,
        .stdout_limit = .limited(128),
        .stderr_limit = .limited(16 << 10),
        .timeout = .{ .duration = .{ .raw = .fromSeconds(30), .clock = .awake } },
    });
    defer a.free(result.stdout);
    defer a.free(result.stderr);
    errdefer std.debug.print("scrub child {s}: {s}\n", .{ @tagName(boundary), result.stderr });
    try e.expectEqual(std.process.Child.Term{ .signal = .KILL }, result.term);
    try e.expectEqualStrings(@tagName(boundary), result.stdout);
}

// Audit physical reads by inode and compare the actual returned bytes with
// the original fixture. A reported offset or a self-consistent cursor does
// not provide evidence to this oracle. Record only the scrub thread's reads.
const Observation = struct {
    inode: Io.File.INode,
    bytes: []const u8,
    seen: usize = 0,
};

const Probe = struct {
    objects: [1 + lengths.len]Observation,
    blocked: ?usize = null,
    entered: Io.Event = .unset,
    resume_read: Io.Event = .unset,

    fn init(store: *tx.Store, layout: *const Layout, blocked: ?usize) !Probe {
        var self: Probe = .{ .objects = undefined, .blocked = blocked };
        self.objects[0] = try identify(store, layout.target.root, &layout.page);
        for (lengths, layout.addresses, 0..) |len, hash, i| {
            self.objects[1 + i] = try identify(store, hash, layout.parts[i][0..len]);
        }
        return self;
    }

    fn identify(store: *tx.Store, hash: t.Hash, bytes: []const u8) !Observation {
        const hex = arena.hexName(hash);
        const path = hex[4..6].* ++ "/" ++ hex;
        const info = try store.directory.data.dir.statFile(io, path, .{ .follow_symlinks = false });
        try e.expectEqual(bytes.len, info.size);
        return .{ .inode = info.inode, .bytes = bytes };
    }

    fn read(ctx: ?*anyopaque, file: Io.File, data: []const []u8, offset: u64) Io.File.ReadPositionalError!usize {
        const base = io.vtable.fileReadPositional;
        const self = observation orelse return base(ctx, file, data, offset);
        const stat = file.stat(io) catch return error.InputOutput;
        for (&self.objects, 0..) |*object, i| {
            if (object.inode != stat.inode) continue;
            if (offset >= object.bytes.len) return base(ctx, file, data, offset);
            if (offset == 0 and self.blocked == i) {
                self.entered.set(io);
                self.resume_read.waitTimeout(io, gate_timeout) catch return error.InputOutput;
            }
            const n = try base(ctx, file, data, offset);
            if (offset != object.seen or n > object.bytes.len - object.seen) return error.InputOutput;
            var checked: usize = 0;
            for (data) |part| {
                const count = @min(part.len, n - checked);
                const start = object.seen + checked;
                if (!std.mem.eql(u8, part[0..count], object.bytes[start..][0..count])) return error.InputOutput;
                checked += count;
            }
            if (checked != n) return error.InputOutput;
            object.seen += n;
            return n;
        }
        return base(ctx, file, data, offset);
    }

    fn expectReads(self: *const Probe, first: usize, end: usize) !void {
        try e.expectEqual(page_size, self.objects[0].seen);
        for (self.objects[1..], 0..) |object, i| {
            try e.expectEqual(if (i >= first and i < end) object.bytes.len else 0, object.seen);
        }
    }
};

threadlocal var observation: ?*Probe = null;

fn wrap(vtable: *Io.VTable) Io {
    vtable.fileReadPositional = Probe.read;
    return .{ .userdata = io.userdata, .vtable = vtable };
}

const Scan = struct {
    journal: scrub.Journal,
    target: scrub.Target,
    serial: u64,
    after: u64,
    budget: scrub.Budget,
    probe: *Probe,
    result: anyerror!scrub.Advancement = error.ScanNeverRan,

    fn run(self: *Scan) void {
        observation = self.probe;
        defer observation = null;
        self.result = self.journal.advance(self.target, self.after, self.serial, &self.budget);
    }

    fn verify(self: *const Scan) !void {
        const result = try self.result;
        try e.expectEqualDeep(scrub.Outcome.verified, result.outcome);
        try e.expect(result.receipt != null);
        try e.expectEqual(self.after + 1, result.position.sequence);
        try e.expectEqual(self.target.length, result.position.cursor.?.offset);
        try e.expectEqualDeep(scrub.Budget{ .operations = 0, .bytes = 0 }, self.budget);
    }

    fn deinit(self: *Scan) void {
        if (self.result) |result| result.deinit(a) else |_| {}
    }
};

const ServedLoad = struct {
    const rounds = 4;
    const principals = [_]tx.Access{ writer, second_writer, control };
    const streams = [_][]const u8{ "foreground/east", "foreground/west" };

    core: Core,
    target: listener.Identity,
    after: u64,
    channels: [principals.len]Channel = undefined,
    connected: usize = 0,
    start_round: [rounds]Io.Event = @splat(.unset),
    release: Io.Event = .unset,
    start_watch: Io.Event = .unset,
    watch_after: ?u64 = null,
    complete: bool = false,

    const Channel = struct {
        load: *ServedLoad,
        index: usize,
        peer: Io.net.Stream,
        caller: Client,
        server_thread: ?std.Thread = null,
        client_thread: ?std.Thread = null,
        failure: [1 + rounds]?anyerror = @splat(null),
        done: [1 + rounds]Io.Event = @splat(.unset),

        fn serve(self: *Channel) void {
            self.load.core.serve(self.peer, principals[self.index]) catch self.peer.shutdown(io, .both) catch {};
        }

        fn run(self: *Channel) void {
            defer self.caller.close();
            self.caller.handshake(self.load.target, self.load.after != 0) catch |err| {
                self.failure[0] = err;
                self.done[0].set(io);
                return;
            };
            self.done[0].set(io);
            for (&self.load.start_round, 1..) |*start, turn| {
                self.request(start, turn) catch |err| {
                    self.failure[turn] = err;
                    self.done[turn].set(io);
                    return;
                };
                self.done[turn].set(io);
            }
            if (self.index == streams.len and self.load.after == 0) {
                self.load.start_watch.waitTimeout(io, gate_timeout) catch return;
                if (self.load.watch_after) |after| {
                    const answer = self.caller.call(.{ .watch = .{ .scope = cfg.scope, .life = self.caller.life, .after = after, .credit = 32 } }) catch return;
                    a.free(answer);
                }
            } else {
                self.load.release.waitTimeout(io, gate_timeout) catch {};
            }
        }

        fn request(self: *Channel, start: *Io.Event, turn: usize) !void {
            try start.waitTimeout(io, gate_timeout);
            if (self.index == streams.len) {
                const description = try self.caller.call(.{ .describe = .{ .scope = cfg.scope } });
                defer a.free(description);
                try e.expect(std.mem.startsWith(u8, description, "RTP1"));
                return;
            }
            const serial = self.load.after + turn;
            const payload = bytes(self.index, serial);
            const address = try self.caller.stage(&payload);
            try e.expectEqual(arena.blake3Multihash(&payload), address);
            const outcome = try self.caller.call(.{ .commit = .{
                .scope = cfg.scope,
                .epoch = cfg.epoch,
                .client = principals[self.index].client,
                .serial = serial,
                .facts = &.{.{ .stream = streams[self.index], .sequence = serial, .kind = 1, .schema = 1, .payload = address }},
                .reply = address,
            } });
            defer a.free(outcome);
            try e.expect(std.mem.startsWith(u8, outcome, "RTO1"));
        }
    };

    fn bytes(index: usize, serial: u64) [9]u8 {
        var payload: [9]u8 = undefined;
        payload[0] = @intCast(index);
        std.mem.writeInt(u64, payload[1..], serial, .little);
        return payload;
    }

    fn init(store: *tx.Store, after: u64) !ServedLoad {
        const target = try listener.identity(store.directory.dir);
        return .{ .core = try Core.init(store, "scrub", &.{ writer.client, second_writer.client, control.client }), .target = target, .after = after };
    }

    fn exercise(self: *ServedLoad) !void {
        for (&self.channels, 0..) |*channel, index| {
            var pair: [2]std.posix.fd_t = undefined;
            if (std.c.socketpair(std.posix.AF.UNIX, std.posix.SOCK.STREAM, 0, &pair) != 0) return error.SocketPairFailed;
            const peer: Io.net.Stream = .{ .socket = .{ .handle = pair[0], .address = .{ .ip4 = .loopback(0) } } };
            const local: Io.net.Stream = .{ .socket = .{ .handle = pair[1], .address = .{ .ip4 = .loopback(0) } } };
            channel.* = .{ .load = self, .index = index, .peer = peer, .caller = Client.init(a, io, local, cfg.scope, principals[index].client) };
            self.connected += 1;
            channel.server_thread = try std.Thread.spawn(.{}, Channel.serve, .{channel});
            channel.client_thread = try std.Thread.spawn(.{}, Channel.run, .{channel});
        }
        try self.awaitTurn(0);
        const before = self.core.pressure().queue.metrics.granted_turns;
        // All three principals can submit each round, and each control reply
        // must arrive while the scrub read is still gated. No clock sampling
        // or sleeps are used to infer that a request completed.
        for (&self.start_round, 1..) |*start, turn| {
            start.set(io);
            try self.awaitTurn(turn);
        }
        const pressure = self.core.pressure();
        try e.expectEqual(principals.len, pressure.connections);
        try e.expectEqual(rounds * (2 * streams.len + 1), pressure.queue.metrics.granted_turns - before);
        try e.expect(pressure.queue.metrics.max_head_wait_turns <= pressure.queue.head_wait_bound);
        self.complete = true;
    }

    fn awaitTurn(self: *ServedLoad, turn: usize) !void {
        // Give every participant the same deadline, with the control result
        // checked first. Service cleanup shuts down sockets on any failure.
        const deadline = Io.Clock.Timestamp.now(io, .awake).addDuration(.{ .clock = .awake, .raw = .fromSeconds(5) });
        var index = self.channels.len;
        while (index > 0) {
            index -= 1;
            const channel = &self.channels[index];
            try channel.done[turn].waitTimeout(io, .{ .deadline = deadline });
            if (channel.failure[turn]) |err| return err;
        }
    }

    fn parkControl(self: *ServedLoad) !void {
        // Keep a real client request in flight as the owner is killed. The
        // next generation depends on the still-gated scrub publication.
        self.watch_after = (try self.core.store.describe(control, .{ .scope = cfg.scope })).generation;
        self.start_watch.set(io);
        const deadline = Io.Clock.Timestamp.now(io, .awake).addDuration(.{ .clock = .awake, .raw = .fromSeconds(5) });
        while (self.core.pressure().watching != 1) {
            if (deadline.durationTo(.now(io, .awake)).raw.nanoseconds >= 0) return error.ControlWatchDidNotPark;
            try Io.sleep(io, .fromMilliseconds(1), .awake);
        }
        try e.expectEqual(principals.len, self.core.pressure().connections);
    }

    fn deinit(self: *ServedLoad) void {
        self.release.set(io);
        self.start_watch.set(io);
        if (!self.complete or self.watch_after != null) {
            for (&self.start_round) |*start| start.set(io);
            for (self.channels[0..self.connected]) |*channel| channel.peer.shutdown(io, .both) catch {};
        }
        for (self.channels[0..self.connected]) |*channel| {
            if (channel.client_thread) |thread| thread.join() else channel.caller.close();
            if (channel.server_thread) |thread| thread.join();
            channel.peer.close(io);
        }
        self.core.deinit();
    }

    fn expectDurable(store: *tx.Store, through: u64) !void {
        for (streams, 0..) |stream, index| {
            try e.expectEqual(through, (try store.frontier(control, stream)).sequence);
            for (1..through + 1) |serial| {
                const want = bytes(index, serial);
                const found = try store.factPayload(control, stream, serial, want.len);
                defer a.free(found);
                try e.expectEqualSlices(u8, &want, found);
            }
        }
    }
};

fn budgetFor(first: usize) scrub.Budget {
    var out: scrub.Budget = .{ .operations = 1, .bytes = page_size };
    for (lengths[first..]) |len| {
        out.operations += 1;
        out.bytes += len;
    }
    return out;
}

fn exercise(exe: []const u8, boundary: Boundary) !void {
    var tmp = e.tmpDir(.{});
    defer tmp.cleanup();
    const old = try Layout.init(11, 1, 21);
    const next = try Layout.init(41, 2, 22);
    try tx.create(a, io, tmp.dir, leaf, cfg, &.{});
    {
        var store = try tx.open(a, io, tmp.dir, leaf, cfg);
        defer store.close();
        try old.publish(&store, 1, null);
    }
    try killAt(exe, tmp.dir, boundary);
    var vtable = io.vtable.*;
    const gated_io = wrap(&vtable);
    var store = try tx.open(a, gated_io, tmp.dir, leaf, cfg);
    defer store.close();
    try ServedLoad.expectDurable(&store, ServedLoad.rounds);
    const journal: scrub.Journal = .{ .store = &store, .access = owner };
    const first: usize = @intFromBool(boundary == .directory_sync);
    const previous = try journal.position(old.target.pin_id);
    try e.expectEqual(first, previous.sequence);
    if (first == 0) {
        try e.expect(previous.cursor == null);
    } else {
        try e.expectEqual(part_size, previous.cursor.?.offset);
        try e.expectEqual(2, previous.serial);
        var bad = budgetFor(0);
        try e.expectError(error.ProgressChanged, journal.advance(old.target, 0, 2, &bad));
        try e.expectEqualDeep(budgetFor(0), bad);
    }

    const complete_seq = first + 1;
    const complete_serial = first + 2;
    {
        var load = try ServedLoad.init(&store, ServedLoad.rounds);
        defer load.deinit();
        var probe = try Probe.init(&store, &old, first + 1);
        var scan: Scan = .{ .journal = journal, .target = old.target, .serial = complete_serial, .after = first, .budget = budgetFor(first), .probe = &probe };
        defer scan.deinit();
        {
            const thread = try std.Thread.spawn(.{}, Scan.run, .{&scan});
            defer {
                probe.resume_read.set(io);
                thread.join();
            }
            try probe.entered.waitTimeout(io, gate_timeout);
            try load.exercise();
            try e.expectEqual(first, (try journal.position(old.target.pin_id)).sequence);
        }
        try scan.verify();
        try probe.expectReads(first, lengths.len);
    }

    var prefix_budget: scrub.Budget = .{ .operations = 2, .bytes = page_size + part_size };
    const prefix = try journal.advance(old.target, complete_seq, complete_serial + 1, &prefix_budget);
    defer prefix.deinit(a);
    try e.expectEqualDeep(scrub.Outcome.paused, prefix.outcome);
    try e.expectEqual(part_size, prefix.position.cursor.?.offset);
    const replacement_serial = complete_serial + 2;
    {
        var load = try ServedLoad.init(&store, 2 * ServedLoad.rounds);
        defer load.deinit();
        var probe = try Probe.init(&store, &old, 2);
        var scan: Scan = .{ .journal = journal, .target = old.target, .serial = replacement_serial, .after = prefix.position.sequence, .budget = budgetFor(1), .probe = &probe };
        defer scan.deinit();
        {
            const thread = try std.Thread.spawn(.{}, Scan.run, .{&scan});
            defer {
                probe.resume_read.set(io);
                thread.join();
            }
            try probe.entered.waitTimeout(io, gate_timeout);
            try next.publish(&store, replacement_serial, old.target);
            try load.exercise();
        }
        const stale = try scan.result;
        try e.expectEqualDeep(scrub.Outcome{ .unavailable = error.BindingChanged }, stale.outcome);
        try e.expect(stale.receipt == null);
        try e.expectEqualDeep(prefix.position, try journal.position(old.target.pin_id));
        try probe.expectReads(1, lengths.len);
    }

    {
        // Old cursor plus an allowance that fits only the short tail must
        // still restart the newer binding at zero, even if supplied by a
        // trusted host. The budget permits no actual leaf read.
        var probe = try Probe.init(&store, &next, null);
        observation = &probe;
        defer observation = null;
        var cursor = prefix.position.cursor;
        var tail_only: scrub.Budget = .{ .operations = 2, .bytes = page_size + lengths[2] };
        try e.expectEqualDeep(scrub.Outcome.paused, try scrub.step(&store, owner, next.target, &cursor, &tail_only));
        try e.expectEqual(0, cursor.?.offset);
        try probe.expectReads(0, 0);
    }
    {
        var probe = try Probe.init(&store, &next, null);
        var scan: Scan = .{ .journal = journal, .target = next.target, .serial = replacement_serial + 1, .after = 0, .budget = budgetFor(0), .probe = &probe };
        defer scan.deinit();
        scan.run();
        try scan.verify();
        try probe.expectReads(0, lengths.len);
        try e.expectEqual(total_length, (try journal.position(next.target.pin_id)).cursor.?.offset);
    }
    try ServedLoad.expectDurable(&store, 3 * ServedLoad.rounds);
}

test "transaction scrub resumes after process death under bounded served reads and writes" {
    if (comptime !builtin.link_libc or (builtin.os.tag != .linux and builtin.os.tag != .macos)) return error.SkipZigTest;
    if (e.environ.getPosix(child_env)) |selected| {
        return child(std.meta.stringToEnum(Boundary, selected) orelse return error.InvalidTestCut);
    }
    const exe = try std.process.executablePathAlloc(io, a);
    defer a.free(exe);
    for (std.enums.values(Boundary)) |boundary| try exercise(exe, boundary);
}
