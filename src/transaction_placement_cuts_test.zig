//! Process cuts against the real Format-2 writer, request journal and
//! managed registry. SIGKILL leaves the operating-system cache intact.
const std = @import("std");
const engine = @import("server/legacy_engine.zig");
const append = @import("server/legacy_append.zig");
const swap = @import("server/legacy_swap.zig");
const registry = @import("server/legacy_registry.zig");
const witness = @import("server/legacy_evidence.zig");
const recovery = @import("server/request_recovery.zig");
const journal = @import("server/request_journal.zig");
const listener = @import("server/listener.zig");
const frame = @import("storage/store_frame.zig");
const receipts = @import("storage/receipt_log.zig");
const format = @import("storage/grove_format.zig");
const fault = @import("storage/grove_fault_io.zig");
const arena = @import("storage/arena.zig");
const abi = @import("grove_abi.zig");
const native = abi.legacy_server;

const e = std.testing;
const a = e.allocator;
const io = e.io;
const node = "local";
const kind = "note";
const at = "2026-12-29T00:00:00Z";
const anchor = "{\"row\":0}";
const bodies = [_][]const u8{ "{\"row\":1}", "{\"row\":2}", "{\"row\":3}" };
const marker = "placement-test-nonce";
const torn_bytes = 7;
const child_case_env = "RURAL_PLACEMENT_TEST_CASE";
const child_nonce_env = "RURAL_PLACEMENT_TEST_NONCE";
const who: journal.Id = @splat(21);
const foreign: journal.Id = @splat(22);
const first_life: journal.Id = @splat(31);
const next_life: journal.Id = @splat(32);
const last_life: journal.Id = @splat(33);
const old = fixtureHash("old");
const new = fixtureHash("new");

fn fixtureHash(comptime label: []const u8) journal.Hash {
    @setEvalBranchQuota(5000);
    return arena.blake3Multihash(label);
}
const absent: [35]u8 = @splat(0);
const success_swap: [47]u8 = @splat(0);
const ask_swap = [1]u8{2} ++ text("one") ++ some(old) ++ some(new) ++ text("two") ++ some(old) ++ some(new);
// The first key would change, but the second condition cannot hold.
const refuse_swap = [1]u8{2} ++ text("one") ++ some(old) ++ some(new) ++ text("two") ++ absent ++ some(new);
const mismatch = text("CasMismatch") ++ le(u64, 1) ++ some(old);
const doubt = text("RequestInDoubt");

fn le(comptime T: type, value: T) [@sizeOf(T)]u8 {
    var bytes: [@sizeOf(T)]u8 = undefined;
    std.mem.writeInt(T, &bytes, value, .little);
    return bytes;
}

fn text(comptime bytes: []const u8) [4 + bytes.len]u8 {
    return le(u32, bytes.len) ++ bytes[0..bytes.len].*;
}

fn some(hash: journal.Hash) [35]u8 {
    return [1]u8{1} ++ hash;
}

fn payload(comptime body: []const u8) [4 * 4 + node.len + kind.len + at.len + body.len]u8 {
    return text(node) ++ text(kind) ++ text(at) ++ text(body);
}

const row_payloads = [_]@TypeOf(payload(bodies[0])){
    payload(bodies[0]), payload(bodies[1]), payload(bodies[2]),
};
const ops = [_]frame.Operation{ .log_append, .log_append_soft, .log_append };

fn client(i: usize) journal.Id {
    return @splat(@as(u8, @intCast(i)) + 11);
}

const Cut = enum {
    append_placement_before_write,
    append_placement_partial,
    append_placement_before_sync,
    append_placement_sync_error,
    append_placement,
    append_write_1,
    append_write_2,
    append_write_3,
    append_data_sync,
    append_slot_write,
    append_slot_sync,
    append_directory_sync,
    append_native_publish,
    append_native_ack,
    append_reply_lost,
    swap_before_placement,
    swap_placement_partial,
    swap_placement_before_sync,
    swap_placement_sync_error,
    swap_native_write,
    swap_native_sync,
    swap_native_publish,
    swap_native_ack,
    swap_completion_before_write,
    swap_completion_partial,
    swap_completion_write,
    swap_completion_sync,
    swap_refused,

    fn appendCase(self: Cut) bool {
        return @intFromEnum(self) < @intFromEnum(Cut.swap_before_placement);
    }

    fn expectsNew(self: Cut) bool {
        return switch (self) {
            .append_slot_write, .append_slot_sync, .append_directory_sync, .append_native_publish, .append_native_ack, .append_reply_lost, .swap_native_sync, .swap_native_publish, .swap_native_ack, .swap_completion_before_write, .swap_completion_partial, .swap_completion_write, .swap_completion_sync => true,
            else => false,
        };
    }

    fn placedRows(self: Cut) usize {
        return switch (self) {
            .append_placement_before_write => 0,
            .append_placement_partial => 1,
            else => ops.len,
        };
    }

    fn allowsRepair(self: Cut) bool {
        return switch (self) {
            .append_write_1, .append_write_2, .append_write_3, .append_data_sync => true,
            else => false,
        };
    }

    fn truncated(self: Cut) u64 {
        return switch (self) {
            .append_placement_partial, .swap_placement_partial, .swap_completion_partial => torn_bytes,
            else => 0,
        };
    }
};

const Boundary = struct {
    cut: Cut,
    writes: usize = 0,

    fn appendVisit(ctx: *anyopaque, step: format.PublicationStep) !void {
        const self: *Boundary = @ptrCast(@alignCast(ctx));
        if (step == .data_write) self.writes += 1;
        const cut = switch (self.cut) {
            .append_placement => step == .parents,
            .append_write_1 => step == .data_write and self.writes == 1,
            .append_write_2 => step == .data_write and self.writes == 2,
            .append_write_3 => step == .data_write and self.writes == 3,
            .append_data_sync => step == .data_sync,
            .append_slot_write => step == .commit_write,
            .append_slot_sync => step == .commit_sync,
            .append_directory_sync => step == .commit_directory_sync,
            .append_native_publish => step == .memory,
            .append_native_ack => step == .ack,
            else => false,
        };
        if (cut) try terminate(self.cut);
    }

    fn swapVisit(ctx: *const anyopaque, point: fault.Point, _: u64) fault.Action {
        const self: *const Boundary = @ptrCast(@alignCast(ctx));
        const cut = switch (self.cut) {
            .swap_native_write => point == .metadata_write,
            .swap_native_sync => point == .metadata_sync,
            .swap_native_publish => point == .memory_publish,
            .swap_native_ack => point == .acknowledge,
            else => false,
        };
        if (cut) terminate(self.cut) catch @panic("placement cut did not terminate");
        return .proceed;
    }
};

// Intercept only the request journal after enrollment. A partial batch leaves
// one complete placement followed by a torn second line. Recovery must keep
// that complete prefix and disregard the missing and torn placements.
const JournalCut = struct {
    cut: Cut,
    writes: usize = 0,
    syncs: usize = 0,

    threadlocal var active: ?*JournalCut = null;

    fn write(ctx: ?*anyopaque, file: std.Io.File, header: []const u8, data: []const []const u8, splat: usize, offset: u64) std.Io.File.WritePositionalError!usize {
        const self = active.?;
        const base = io.vtable.fileWritePositional;
        self.writes += 1;
        if (self.writes == 1 and self.cut == .append_placement_before_write or
            self.writes == 2 and self.cut == .swap_completion_before_write)
            terminate(self.cut) catch @panic("journal cut did not terminate");

        const tear = switch (self.cut) {
            .append_placement_partial, .swap_placement_partial => self.writes == 1,
            .swap_completion_partial => self.writes == 2,
            else => false,
        };
        if (tear) {
            const prefix = if (self.cut == .append_placement_partial)
                journal.encodedSize(.{ .row = .{ .id = client(0), .number = 1, .digest = @splat(0), .node = node, .sequence = 2, .hash = old } }) catch unreachable
            else
                0;
            const length = prefix + torn_bytes;
            if (header.len != 0 or data.len != 1 or splat != 1 or data[0].len <= length)
                return error.InputOutput;
            if (try base(ctx, file, &.{}, &.{data[0][0..length]}, 1, offset) != length) return error.InputOutput;
            terminate(self.cut) catch @panic("journal cut did not terminate");
        }
        return base(ctx, file, header, data, splat, offset);
    }

    fn sync(ctx: ?*anyopaque, file: std.Io.File) std.Io.File.SyncError!void {
        const self = active.?;
        self.syncs += 1;
        if (self.cut == .append_placement_before_sync or self.cut == .swap_placement_before_sync) {
            if (self.writes != 1 or self.syncs != 1) return error.InputOutput;
            terminate(self.cut) catch @panic("journal cut did not terminate");
        }
        try io.vtable.fileSync(ctx, file);
    }

    fn install(self: *JournalCut, log: *journal.Journal, table: *std.Io.VTable) void {
        table.fileWritePositional = write;
        table.fileSync = sync;
        active = self;
        log.io.vtable = table;
    }
};

const Owner = struct {
    writer: *engine.Engine,
    metadata: std.Io.Dir,
    state: registry.Opened,

    fn open(dir: std.Io.Dir, life: journal.Id, prior: ?witness.Custody) !Owner {
        var path: [4096]u8 = undefined;
        const writer = try engine.open(path[0..try dir.realPath(io, &path)], node);
        errdefer engine.close(writer);
        const metadata = try listener.metadata(io, engine.dir(writer), true);
        errdefer metadata.close(io);
        var observations: witness.Witness = .{ .a = a, .writer = writer, .recovering = true, .prior = prior };
        defer observations.clear();
        const state = try registry.Registry.openManaged(a, io, metadata, engine.identity(writer), life, observations.evidence(), .{ .context = writer, .check = witness.vacant });
        return .{ .writer = writer, .metadata = metadata, .state = state };
    }

    fn close(self: *Owner) void {
        self.state.close();
        self.metadata.close(io);
        engine.close(self.writer);
    }

    fn attach(self: *Owner, id: journal.Id, resume_id: bool) !registry.Token {
        const r = try self.state.registry.attach(&self.state.log, id, resume_id);
        try e.expectEqual(0, r.seen);
        return r.token;
    }

    fn history(self: *Owner) *recovery.State {
        return self.state.registry.history.?;
    }
};

/// The fixture owns the directory across all child lives, and permits
/// recovery evidence only for the exact saved identity and request bytes.
const Proof = struct {
    store: journal.Id,
    rows: bool,
    heads_sequence: u64,
    foreign_owner: bool = false,
    checks: usize = 0,

    fn attest(ctx: *anyopaque, store: journal.Id, request: journal.Number, digest: journal.Digest) !recovery.Custody {
        const self: *Proof = @ptrCast(@alignCast(ctx));
        try e.expectEqual(self.store, store);
        try e.expectEqual(1, request.number);
        if (self.foreign_owner) {
            try e.expectEqual(foreign, request.id);
            try e.expectEqual(requestDigest(ops[0], &row_payloads[0]), digest);
            self.checks += 1;
            return .continuous;
        }
        if (self.rows) {
            for (ops, row_payloads, 0..) |op, raw, i| {
                if (!std.meta.eql(client(i), request.id)) continue;
                try e.expectEqual(requestDigest(op, &raw), digest);
                self.checks += 1;
                return .continuous;
            }
        } else if (std.meta.eql(who, request.id)) {
            try e.expectEqual(requestDigest(.cas_all, &ask_swap), digest);
            self.checks += 1;
            return .continuous;
        }
        return error.UnexpectedClaim;
    }

    fn authority(self: *Proof) witness.Custody {
        return .{ .context = self, .verify = attest };
    }
};

fn requestDigest(op: frame.Operation, raw: []const u8) journal.Digest {
    return journal.requestDigest(@intFromEnum(op), raw);
}

fn terminate(cut: Cut) !void {
    try std.Io.File.stdout().writeStreamingAll(io, @tagName(cut));
    try std.posix.raise(.KILL);
    return error.SigkillDidNotTerminate;
}

fn validateMarker() !void {
    const expected = std.mem.span(std.c.getenv(child_nonce_env) orelse return error.MissingPlacementMarker);
    const file = try std.Io.Dir.cwd().openFile(io, marker, .{ .follow_symlinks = false, .allow_directory = false });
    defer file.close(io);
    const stat = try file.stat(io);
    if (stat.kind != .file or stat.nlink != 1 or stat.size != 32 or expected.len != 32) return error.InvalidPlacementMarker;
    var nonce: [33]u8 = undefined;
    if (try file.readPositionalAll(io, &nonce, 0) != expected.len or !std.mem.eql(u8, nonce[0..32], expected))
        return error.InvalidPlacementMarker;
}

fn child(cut: Cut) !void {
    try validateMarker();
    // realPath needs a directory descriptor, not the cwd sentinel on macOS.
    const dir = try std.Io.Dir.cwd().openDir(io, ".", .{});
    defer dir.close(io);
    var owner = try Owner.open(dir, first_life, null);
    defer owner.close();
    var observation: witness.Witness = .{ .a = a, .writer = owner.writer };
    defer observation.clear();
    var boundary: Boundary = .{ .cut = cut };
    var journal_cut: JournalCut = .{ .cut = cut };
    var journal_io = io.vtable.*;
    defer {
        owner.state.log.io = io;
        JournalCut.active = null;
    }
    if (cut.appendCase()) {
        var requests: [ops.len]append.Request = undefined;
        for (&requests, ops, &row_payloads, 0..) |*request, op, *raw, i| {
            const id = client(i);
            const token = try owner.attach(id, false);
            try owner.state.registry.admitAppend(&owner.state.log, token, 1, 0);
            request.* = .{ .who = .{ .id = id, .number = 1 }, .op = op, .payload = raw };
        }
        defer for (&requests) |request| if (request.answer) |result| result.deinit(a);
        journal_cut.install(&owner.state.log, &journal_io);
        owner.writer.durable.?.hook = .{ .context = &boundary, .visit = Boundary.appendVisit };
        defer owner.writer.durable.?.hook = null;
        if (cut == .append_placement_sync_error) {
            owner.state.log.fail_sync_for_test = true;
            try e.expectError(error.OutcomeUnknown, append.dispatchGroup(
                a,
                owner.writer,
                owner.history(),
                &owner.state.log,
                &requests,
                observation.evidence(),
            ));
            try e.expect(owner.history().failed and owner.state.log.poisoned);
            return terminate(cut);
        }
        try append.dispatchGroup(a, owner.writer, owner.history(), &owner.state.log, &requests, observation.evidence());
        if (cut != .append_reply_lost) return error.MissedCut;
        for (requests) |request| try e.expectEqual(0, request.answer.?.code);
    } else {
        const token = try owner.attach(who, false);
        try owner.state.registry.admit(&owner.state.log, token, 1, 0);
        if (cut == .swap_before_placement) return terminate(cut);
        journal_cut.install(&owner.state.log, &journal_io);
        owner.writer.durable.?.fault = .{ .context = &boundary, .callback = Boundary.swapVisit };
        defer owner.writer.durable.?.fault = .{};
        const number: journal.Number = .{ .id = who, .number = 1 };
        const raw = if (cut == .swap_refused) &refuse_swap else &ask_swap;
        if (cut == .swap_placement_sync_error) {
            owner.state.log.fail_sync_for_test = true;
            try e.expectError(error.OutcomeUnknown, swap.dispatch(
                a,
                owner.writer,
                owner.history(),
                &owner.state.log,
                number,
                .cas_all,
                raw,
                .fresh,
            ));
            try e.expect(owner.history().failed and owner.state.log.poisoned);
            return terminate(cut);
        }
        const result = try swap.dispatch(a, owner.writer, owner.history(), &owner.state.log, number, .cas_all, raw, .fresh);
        defer result.deinit(a);
        switch (cut) {
            .swap_refused => try checkReply(result, 6, &mismatch),
            .swap_completion_write, .swap_completion_sync => try checkReply(result, 0, &success_swap),
            else => return error.MissedCut,
        }
        if (cut == .swap_completion_sync) try owner.state.log.sync();
    }
    // No answer is passed to the registry or delivered to the client.
    try terminate(cut);
}

fn launch(exe: []const u8, dir: std.Io.Dir, cut: Cut) !void {
    var nonce: [16]u8 = undefined;
    try io.randomSecure(&nonce);
    const token = std.fmt.bytesToHex(nonce, .lower);
    try dir.writeFile(io, .{ .sub_path = marker, .data = &token, .flags = .{ .exclusive = true, .permissions = .fromMode(0o600) } });
    var env = std.process.Environ.Map.init(a);
    defer env.deinit();
    try env.put(child_case_env, @tagName(cut));
    try env.put(child_nonce_env, &token);
    const result = try std.process.run(a, io, .{
        .argv = &.{exe},
        .cwd = .{ .dir = dir },
        .environ_map = &env,
        .stdout_limit = .limited(128),
        .stderr_limit = .limited(16384),
        .timeout = .{ .duration = .{ .raw = .fromSeconds(30), .clock = .awake } },
    });
    defer a.free(result.stdout);
    defer a.free(result.stderr);
    errdefer std.debug.print("placement subprocess {s}: {s}\n", .{ @tagName(cut), result.stderr });
    try e.expectEqual(std.process.Child.Term{ .signal = .KILL }, result.term);
    try e.expectEqualStrings(@tagName(cut), result.stdout);
}

fn seed(dir: std.Io.Dir, rows: bool) !Proof {
    var path: [4096]u8 = undefined;
    const writer = try engine.open(path[0..try dir.realPath(io, &path)], node);
    defer engine.close(writer);
    if (rows) {
        var receipt: native.Buffer = .{};
        defer native.freeBuffer(receipt);
        try e.expectEqual(0, abi.test_api.append(writer, node, node.len, kind, kind.len, at, at.len, anchor, anchor.len, &receipt));
    } else {
        for ([_][]const u8{ "one", "two" }) |key| {
            var found: i32 = undefined;
            var current: journal.Hash = undefined;
            try e.expectEqual(0, native.cas(writer, key.ptr, key.len, null, &old, &found, &current));
        }
    }
    return .{ .store = engine.identity(writer), .rows = rows, .heads_sequence = writer.durable.?.base.journal_seq };
}

fn checkReply(reply: engine.Reply, code: u32, bytes: []const u8) !void {
    try e.expectEqual(code, reply.code);
    try e.expectEqualSlices(u8, bytes, reply.payload);
}

fn chainRow(seq: u64, previous: journal.Hash, body: []const u8) ![]u8 {
    const hash = try receipts.v1.chainHash(a, node, seq, previous, kind, at, body);
    return receipts.encode(a, .{ .seq = seq, .prev = previous, .hash = hash, .kind = kind, .at = at, .body = body });
}

fn readRow(writer: *engine.Engine, seq: u64) ![]u8 {
    var buf: native.Buffer = .{};
    defer native.freeBuffer(buf);
    try e.expectEqual(0, native.logRead(writer, node, node.len, seq, 1, &buf));
    return a.dupe(u8, if (buf.ptr) |ptr| ptr[0..buf.len] else &.{});
}

fn head(writer: *engine.Engine) !u64 {
    var seq: u64 = undefined;
    try e.expectEqual(0, native.logDurable(writer, node, node.len, &seq));
    return seq;
}

fn assertRowReply(reply: engine.Reply, wanted: []const u8, op: frame.Operation, seq: u64) !void {
    try e.expectEqual(0, reply.code);
    try e.expectEqual(8 + wanted.len + @as(usize, if (op == .log_append_soft) 8 else 0), reply.payload.len);
    try e.expectEqualSlices(u8, &le(u32, 0), reply.payload[0..4]);
    try e.expectEqualSlices(u8, &le(u32, @intCast(wanted.len)), reply.payload[4..8]);
    try e.expectEqualSlices(u8, wanted, reply.payload[8..][0..wanted.len]);
    if (op == .log_append_soft) try e.expectEqualSlices(u8, &le(u64, seq), reply.payload[8 + wanted.len ..]);
}

fn archivedHash(bytes: []const u8) !journal.Hash {
    const row = try receipts.decode(bytes);
    try e.expectEqual(bytes.len, row.consumed);
    return row.receipt.hash;
}

fn verifyAppendCut(owner: *Owner, complete: bool) !u64 {
    const first = try readRow(owner.writer, 1);
    defer a.free(first);
    const expected = try chainRow(1, receipts.genesis, anchor);
    defer a.free(expected);
    try e.expectEqualSlices(u8, expected, first);
    var previous = try archivedHash(first);
    const through = try head(owner.writer);
    if (!complete) {
        try e.expect(through == 1 or through == 2);
        if (through == 2) {
            // Kernel-cache survival can require a compensating repair row.
            // It is never credited to any original client.
            const raw = try readRow(owner.writer, 2);
            defer a.free(raw);
            const row = try receipts.decode(raw);
            try e.expectEqual(raw.len, row.consumed);
            try e.expectEqualStrings("torn_tail", row.receipt.kind);
            try e.expect(receipts.v1.verifyNext(node, 1, previous, row.receipt));
        }
    } else {
        try e.expectEqual(1 + ops.len, through);
        for (bodies, 2..) |body, seq| {
            const raw = try readRow(owner.writer, seq);
            defer a.free(raw);
            const exact = try chainRow(seq, previous, body);
            defer a.free(exact);
            try e.expectEqualSlices(u8, exact, raw);
            previous = try archivedHash(raw);
        }
    }
    return through;
}

fn resumeAppend(owner: *Owner, observation: *witness.Witness, id: journal.Id, op: frame.Operation, raw: []const u8, retained: bool) !recovery.Replay {
    const token = try owner.attach(id, true);
    try owner.state.registry.admitAppend(&owner.state.log, token, 1, 0);
    const altered = try a.dupe(u8, raw);
    defer a.free(altered);
    altered[altered.len - 2] ^= 1;
    const changed = owner.history().replay(id, 1, @intFromEnum(op), altered, observation.evidence());
    if (retained) {
        try e.expectError(error.RequestReused, changed);
    } else {
        try e.expectEqual(.fresh, std.meta.activeTag(try changed));
    }
    return owner.history().replay(id, 1, @intFromEnum(op), raw, observation.evidence());
}

fn exerciseAppend(exe: []const u8, cut: Cut, attested: bool) !void {
    var tmp = e.tmpDir(.{});
    defer tmp.cleanup();
    var proof = try seed(tmp.dir, true);
    try launch(exe, tmp.dir, cut);
    var owner = try Owner.open(tmp.dir, next_life, if (attested) proof.authority() else null);
    defer owner.close();
    try e.expectEqual(cut.truncated(), owner.state.log.recovery.truncated_bytes);
    const through = try verifyAppendCut(&owner, cut.expectsNew());
    if (!cut.expectsNew() and !cut.allowsRepair()) try e.expectEqual(1, through);
    try e.expectEqual(if (attested) cut.placedRows() else 0, proof.checks);
    var observation: witness.Witness = .{ .a = a, .writer = owner.writer };
    defer observation.clear();
    var expected_head = through;
    for (ops, &row_payloads, bodies, 0..) |op, *raw, body, i| {
        const id = client(i);
        const retained = i < cut.placedRows();
        const decision = try resumeAppend(&owner, &observation, id, op, raw, retained);
        const expected: std.meta.Tag(recovery.Replay) = if (!retained)
            .fresh
        else if (!attested)
            .in_doubt
        else if (cut.expectsNew())
            .row_receipt
        else if (i + 2 <= through)
            .in_doubt
        else
            .retry;
        try e.expectEqual(expected, std.meta.activeTag(decision));
        const result = try append.dispatch(a, owner.writer, owner.history(), &owner.state.log, .{ .id = id, .number = 1 }, next_life, op, raw, decision, observation.evidence());
        defer result.deinit(a);
        switch (expected) {
            .in_doubt => try checkReply(result, 12, &doubt),
            .row_receipt => {
                const exact = try readRow(owner.writer, i + 2);
                defer a.free(exact);
                try assertRowReply(result, exact, op, i + 2);
            },
            .fresh, .retry => {
                const previous = try readRow(owner.writer, expected_head);
                defer a.free(previous);
                expected_head += 1;
                const exact = try chainRow(expected_head, try archivedHash(previous), body);
                defer a.free(exact);
                try assertRowReply(result, exact, op, expected_head);
                const persisted = try readRow(owner.writer, expected_head);
                defer a.free(persisted);
                try e.expectEqualSlices(u8, exact, persisted);
            },
            else => unreachable,
        }
        try e.expectEqual(expected_head, try head(owner.writer));
    }
}

fn expectSwapImage(writer: *engine.Engine, hash: journal.Hash) !void {
    var values: [2]?journal.Hash = undefined;
    try swap.values(writer, .{ .id = who, .number = 1, .digest = @splat(0), .swaps = &.{ .{ .key = "one" }, .{ .key = "two" } } }, &values);
    try e.expectEqualDeep([2]?journal.Hash{ hash, hash }, values);
}

fn exerciseSwap(exe: []const u8, cut: Cut, attested: bool) !void {
    var tmp = e.tmpDir(.{});
    defer tmp.cleanup();
    var proof = try seed(tmp.dir, false);
    try launch(exe, tmp.dir, cut);
    var owner = try Owner.open(tmp.dir, next_life, if (attested) proof.authority() else null);
    defer owner.close();
    try e.expectEqual(cut.truncated(), owner.state.log.recovery.truncated_bytes);
    try expectSwapImage(owner.writer, if (cut.expectsNew()) new else old);
    try e.expectEqual(proof.heads_sequence + @intFromBool(cut.expectsNew()), owner.writer.durable.?.base.journal_seq);
    const token = try owner.attach(who, true);
    try owner.state.registry.admit(&owner.state.log, token, 1, 0);
    var observation: witness.Witness = .{ .a = a, .writer = owner.writer };
    defer observation.clear();
    const raw = if (cut == .swap_refused) &refuse_swap else &ask_swap;
    const decision = try owner.history().replay(who, 1, @intFromEnum(frame.Operation.cas_all), raw, observation.evidence());
    const expected: std.meta.Tag(recovery.Replay) = switch (cut) {
        .swap_before_placement, .swap_placement_partial, .swap_refused => .fresh,
        .swap_completion_write, .swap_completion_sync => .swap_done,
        else => if (!attested) .in_doubt else if (cut.expectsNew()) .swap_done else .retry,
    };
    try e.expectEqual(expected, std.meta.activeTag(decision));
    if (expected != .fresh) try e.expectError(error.RequestReused, owner.history().replay(
        who,
        1,
        @intFromEnum(frame.Operation.cas_all),
        &refuse_swap,
        observation.evidence(),
    ));

    const before = owner.state.log.end;
    const generation = native.mutationGeneration(owner.writer);
    const heads_gen = owner.writer.durable.?.base.heads_gen;
    const heads_end = owner.writer.durable.?.base.journal_end;
    const heads_seq = owner.writer.durable.?.base.journal_seq;
    const result = try swap.dispatch(a, owner.writer, owner.history(), &owner.state.log, .{ .id = who, .number = 1 }, .cas_all, raw, decision);
    defer result.deinit(a);
    if (cut == .swap_refused) {
        try checkReply(result, 6, &mismatch);
        try e.expectEqual(before, owner.state.log.end);
        // The ABI invalidates views on every attempted mutation, even a
        // mismatch. Neither durable journal nor either key may change.
        try e.expectEqual(generation + 1, native.mutationGeneration(owner.writer));
        try e.expectEqual(heads_gen, owner.writer.durable.?.base.heads_gen);
        try e.expectEqual(heads_end, owner.writer.durable.?.base.journal_end);
        try expectSwapImage(owner.writer, old);
    } else if (expected == .in_doubt) {
        try checkReply(result, 12, &doubt);
        try e.expectEqual(before, owner.state.log.end);
        try e.expectEqual(generation, native.mutationGeneration(owner.writer));
        try e.expectEqual(heads_gen, owner.writer.durable.?.base.heads_gen);
        try e.expectEqual(heads_end, owner.writer.durable.?.base.journal_end);
        try expectSwapImage(owner.writer, if (cut.expectsNew()) new else old);
    } else {
        try checkReply(result, 0, &success_swap);
        try expectSwapImage(owner.writer, new);
        if (expected == .swap_done) {
            try e.expectEqual(before, owner.state.log.end);
            try e.expectEqual(generation, native.mutationGeneration(owner.writer));
            try e.expectEqual(heads_gen, owner.writer.durable.?.base.heads_gen);
            try e.expectEqual(heads_end, owner.writer.durable.?.base.journal_end);
        } else {
            try e.expectEqual(generation + 1, native.mutationGeneration(owner.writer));
            try e.expectEqual(heads_gen, owner.writer.durable.?.base.heads_gen);
            try e.expectEqual(heads_seq + 1, owner.writer.durable.?.base.journal_seq);
            try e.expect(owner.writer.durable.?.base.journal_end > heads_end);
        }
        const again = try owner.history().replay(who, 1, @intFromEnum(frame.Operation.cas_all), raw, observation.evidence());
        try e.expectEqual(.swap_done, std.meta.activeTag(again));
    }
}

test "transaction placement cuts reopens grouped writes and swaps at real process boundaries" {
    if (!abi.test_api.v1) return error.SkipZigTest;
    if (std.c.getenv(child_case_env)) |raw| {
        const cut = std.meta.stringToEnum(Cut, std.mem.span(raw)) orelse return error.InvalidPlacementCut;
        return child(cut);
    }
    const exe = try std.process.executablePathAlloc(io, a);
    defer a.free(exe);
    for (std.enums.values(Cut)) |cut| {
        errdefer std.debug.print("failed placement cut {s}\n", .{@tagName(cut)});
        if (cut.appendCase()) try exerciseAppend(exe, cut, true) else try exerciseSwap(exe, cut, true);
    }
    try exerciseAppend(exe, .append_reply_lost, false);
    try exerciseAppend(exe, .append_placement_partial, false);
    try exerciseSwap(exe, .swap_native_publish, false);
    try exerciseSwap(exe, .swap_placement_before_sync, false);
    try exerciseSwap(exe, .swap_completion_partial, false);
    try exerciseForeign(exe);
    try exerciseForeignSwap(exe);
}

fn exerciseForeign(exe: []const u8) !void {
    var tmp = e.tmpDir(.{});
    defer tmp.cleanup();
    var proof = try seed(tmp.dir, true);
    try launch(exe, tmp.dir, .append_placement);
    const raw = &row_payloads[0];
    const expected_first = try chainRow(1, receipts.genesis, anchor);
    defer a.free(expected_first);
    const equal_row = try chainRow(2, try archivedHash(expected_first), bodies[0]);
    defer a.free(equal_row);

    {
        // Only a new writer's current custody is available. The recovered
        // open records in-doubt originals before a foreign ID may fill the
        // vacancy with the exact same receipt at the same native sequence.
        var owner = try Owner.open(tmp.dir, next_life, null);
        defer owner.close();
        var observation: witness.Witness = .{ .a = a, .writer = owner.writer };
        defer observation.clear();
        try e.expectEqual(1, try verifyAppendCut(&owner, false));
        const token = try owner.attach(foreign, false);
        try owner.state.registry.admitAppend(&owner.state.log, token, 1, 0);
        const decision = try owner.history().replay(foreign, 1, @intFromEnum(ops[0]), raw, observation.evidence());
        try e.expectEqual(.fresh, std.meta.activeTag(decision));
        const new_result = try append.dispatch(a, owner.writer, owner.history(), &owner.state.log, .{ .id = foreign, .number = 1 }, next_life, ops[0], raw, decision, observation.evidence());
        defer new_result.deinit(a);
        try assertRowReply(new_result, equal_row, ops[0], 2);

        const prior = try resumeAppend(&owner, &observation, client(0), ops[0], raw, true);
        try e.expectEqual(.in_doubt, std.meta.activeTag(prior));
        const rejected = try append.dispatch(a, owner.writer, owner.history(), &owner.state.log, .{ .id = client(0), .number = 1 }, next_life, ops[0], raw, prior, observation.evidence());
        defer rejected.deinit(a);
        try checkReply(rejected, 12, &doubt);
    }
    proof.foreign_owner = true;
    var owner = try Owner.open(tmp.dir, last_life, proof.authority());
    defer owner.close();
    try e.expectEqual(1, proof.checks);
    var observation: witness.Witness = .{ .a = a, .writer = owner.writer };
    defer observation.clear();

    // Exact bytes are credited only to the client proved to own this
    // placement, even after another full journal and engine reopen.
    const rejected = try resumeAppend(&owner, &observation, client(0), ops[0], raw, true);
    try e.expectEqual(.in_doubt, std.meta.activeTag(rejected));
    const exact = try resumeAppend(&owner, &observation, foreign, ops[0], raw, true);
    try e.expectEqual(.row_receipt, std.meta.activeTag(exact));
    try e.expectEqualSlices(u8, equal_row, exact.row_receipt);
    try e.expectEqual(2, try head(owner.writer));
}

fn exerciseForeignSwap(exe: []const u8) !void {
    var tmp = e.tmpDir(.{});
    defer tmp.cleanup();
    const seeded = try seed(tmp.dir, false);
    try launch(exe, tmp.dir, .swap_placement_before_sync);

    {
        var owner = try Owner.open(tmp.dir, next_life, null);
        defer owner.close();
        var observation: witness.Witness = .{ .a = a, .writer = owner.writer };
        defer observation.clear();
        try expectSwapImage(owner.writer, old);
        try e.expectEqual(seeded.heads_sequence, owner.writer.durable.?.base.journal_seq);
        const token = try owner.attach(foreign, false);
        try owner.state.registry.admit(&owner.state.log, token, 1, 0);
        const decision = try owner.history().replay(foreign, 1, @intFromEnum(frame.Operation.cas_all), &ask_swap, observation.evidence());
        try e.expectEqual(.fresh, std.meta.activeTag(decision));
        const result = try swap.dispatch(a, owner.writer, owner.history(), &owner.state.log, .{ .id = foreign, .number = 1 }, .cas_all, &ask_swap, decision);
        defer result.deinit(a);
        try checkReply(result, 0, &success_swap);
        try owner.state.log.sync();
    }

    var owner = try Owner.open(tmp.dir, last_life, null);
    defer owner.close();
    var observation: witness.Witness = .{ .a = a, .writer = owner.writer };
    defer observation.clear();
    try expectSwapImage(owner.writer, new);
    try e.expectEqual(seeded.heads_sequence + 1, owner.writer.durable.?.base.journal_seq);
    const committed = try owner.history().replay(foreign, 1, @intFromEnum(frame.Operation.cas_all), &ask_swap, observation.evidence());
    try e.expectEqual(.swap_done, std.meta.activeTag(committed));
    const unresolved = try owner.history().replay(who, 1, @intFromEnum(frame.Operation.cas_all), &ask_swap, observation.evidence());
    try e.expectEqual(.in_doubt, std.meta.activeTag(unresolved));
    const end = owner.writer.durable.?.base.journal_end;
    const rejected = try swap.dispatch(a, owner.writer, owner.history(), &owner.state.log, .{ .id = who, .number = 1 }, .cas_all, &ask_swap, unresolved);
    defer rejected.deinit(a);
    try checkReply(rejected, 12, &doubt);
    try e.expectEqual(end, owner.writer.durable.?.base.journal_end);
    try expectSwapImage(owner.writer, new);
}
