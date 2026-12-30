//! R-12 test-only I/O adapter. No environment switches or exported ABI hooks.
//! Storage owners must explicitly attach this adapter; post-operation publisher
//! hooks are not a substitute for failed syscalls inside an operation.
const std = @import("std");
const builtin = @import("builtin");
pub const receipts = @import("receipt_log.zig");

// The nongeneric owners (Arena and legacy CAS) use an erased view of the
// frozen hook. attach checks every tag; the borrowed hook outlives the handle.
// Release state and links have zero size, and inline wrappers call native I/O.
pub const Point = enum { reserve, parent_create, parent_sync, frame_write, page_write, file_sync, directory_sync, metadata_write, metadata_sync, metadata_rename, publication_sync, memory_publish, acknowledge, intent_write, intent_sync, intent_directory_sync, truncate, truncate_sync, roll_remove, roll_directory_sync, audit_commit, settled_write, settled_sync, settled_directory_sync };
pub const Action = enum { proceed, crash, out_of_memory, no_space, short_write, sync_failure, rename_failure };
pub const State = if (builtin.is_test) struct {
    context: ?*const anyopaque = null,
    callback: ?*const fn (*const anyopaque, Point, u64) Action = null,
    ordinals: [@typeInfo(Point).@"enum".fields.len]u64 = .{0} ** @typeInfo(Point).@"enum".fields.len,
    pub fn attach(self: *@This(), comptime f: type, hook: *const f.FaultHook) void {
        comptime {
            for (std.enums.values(Point)) |point| {
                if (@intFromEnum(@field(f.FaultPoint, @tagName(point))) != @intFromEnum(point)) @compileError("frozen point mismatch");
            }
            if (std.enums.values(f.FaultPoint).len != std.enums.values(Point).len) @compileError("frozen points changed");
            for (std.enums.values(Action)) |action| {
                if (@intFromEnum(@field(f.FaultAction, @tagName(action))) != @intFromEnum(action)) @compileError("frozen action mismatch");
            }
        }
        self.context = hook;
        self.callback = struct {
            fn call(ctx: *const anyopaque, point: Point, ordinal: u64) Action {
                const h: *const f.FaultHook = @ptrCast(@alignCast(ctx));
                return @enumFromInt(@intFromEnum(h.visit(h.context, @enumFromInt(@intFromEnum(point)), ordinal)));
            }
        }.call;
    }
    pub fn visit(self: *@This(), point: Point) Action {
        // Unattached tests do not collect qualification counters.
        const callback = self.callback orelse return .proceed;
        const n = &self.ordinals[@intFromEnum(point)];
        n.* = std.math.add(u64, n.*, 1) catch @panic("fault ordinal overflow");
        const action = callback(self.context.?, point, n.*);
        if (action == .crash) killProcess();
        return action;
    }
} else struct {};
pub const Link = if (builtin.is_test) ?*State else void;
comptime {
    if (!builtin.is_test and (@sizeOf(State) != 0 or @sizeOf(Link) != 0)) @compileError("release fault state must have zero size");
}
pub const none: Link = if (builtin.is_test) null else {};
pub inline fn link(state: *State) Link {
    return if (builtin.is_test) state else {};
}
pub inline fn visit(state: Link, point: Point) Action {
    if (builtin.is_test) if (state) |s| return s.visit(point);
    return .proceed;
}
pub inline fn reserve(state: Link) std.mem.Allocator.Error!void {
    switch (visit(state, .reserve)) {
        .proceed => {},
        .out_of_memory => return error.OutOfMemory,
        else => @panic("invalid reserve action"),
    }
}
pub inline fn observe(state: Link, point: Point) void {
    if (visit(state, point) != .proceed) @panic("invalid observation action");
}
pub inline fn boundary(state: Link, point: Point) error{NoSpaceLeft}!void {
    switch (visit(state, point)) {
        .proceed => {},
        .no_space => return error.NoSpaceLeft,
        else => @panic("invalid step action"),
    }
}
/// RS-11 per-handle I/O counters. The ABI entry points (which hold the engine mutex) point `active`
/// at the handle's sink for the duration of one call; the wrappers below add at the single place
/// where the kernel performs the write, read or sync. No system call, no allocation.
pub const IoClass = enum { log, heads, arena, index, notify };
pub const Sink = struct {
    written: [5]u64 = .{0} ** 5,
    read: [5]u64 = .{0} ** 5, // index unused (page reads are not byte-counted)
    file_syncs: u64 = 0,
    dir_syncs: u64 = 0,
    /// Direct kernel I/O sites that do not go through the wrappers below.
    pub fn wrote(self: *Sink, class: IoClass, n: usize) void {
        self.written[@intFromEnum(class)] += n;
    }
    pub fn readBytes(self: *Sink, class: IoClass, n: usize) void {
        self.read[@intFromEnum(class)] += n;
    }
    pub fn synced(self: *Sink, directory: bool) void {
        if (directory) self.dir_syncs += 1 else self.file_syncs += 1;
    }
    /// Store data written (log, heads, arena, index): the max_bytes_written_one_cas budget.
    /// The NOTIFY word (a fixed 32-byte wake-up signal, RS-04) is not store data.
    pub fn totalWritten(self: *const Sink) u64 {
        return self.written[0] + self.written[1] + self.written[2] + self.written[3];
    }
};
pub threadlocal var active: ?*Sink = null;
fn classOf(point: Point) IoClass {
    return switch (point) {
        .frame_write => .log,
        .page_write => .index,
        else => .heads, // metadata/publication/commit-slot/settled writes
    };
}
pub inline fn noteRead(class: IoClass, n: usize) void {
    if (active) |a| if (class != .index) {
        a.read[@intFromEnum(class)] += n;
    };
}
/// Counted positional read (RS-11): the same bytes as `file.readPositionalAll`.
pub inline fn readAll(class: IoClass, io: std.Io, file: std.Io.File, buf: []u8, offset: u64) !usize {
    const n = try file.readPositionalAll(io, buf, offset);
    noteRead(class, n);
    return n;
}
fn noteWrite(class: IoClass, n: usize) void {
    if (active) |a| a.written[@intFromEnum(class)] += n;
}
fn noteSync(point: Point) void {
    const a = active orelse return;
    switch (point) {
        .parent_sync, .directory_sync, .publication_sync, .intent_directory_sync, .roll_directory_sync, .settled_directory_sync => a.dir_syncs += 1,
        else => a.file_syncs += 1,
    }
}
pub inline fn write(state: Link, io: std.Io, file: std.Io.File, point: Point, bytes: []const u8, offset: u64) std.Io.File.WritePositionalError!void {
    return writeAs(state, io, file, point, classOf(point), bytes, offset);
}
/// Like `write` with an explicit statistics class (the arena writes metadata-shaped points).
pub inline fn writeAs(state: Link, io: std.Io, file: std.Io.File, point: Point, class: IoClass, bytes: []const u8, offset: u64) std.Io.File.WritePositionalError!void {
    switch (visit(state, point)) {
        .proceed => {
            try file.writePositionalAll(io, bytes, offset);
            noteWrite(class, bytes.len);
        },
        .no_space => return error.NoSpaceLeft,
        .short_write => {
            try file.writePositionalAll(io, bytes[0 .. bytes.len / 2], offset);
            return error.InputOutput;
        },
        else => @panic("invalid write action"),
    }
}
pub inline fn sync(state: Link, io: std.Io, file: std.Io.File, point: Point) std.Io.File.SyncError!void {
    switch (visit(state, point)) {
        .proceed => {
            try file.sync(io);
            noteSync(point);
        },
        .sync_failure => return error.InputOutput,
        .no_space => return error.NoSpaceLeft,
        else => @panic("invalid sync action"),
    }
}
/// RK-03a group boundary: the fault visit of one grouped sync whose I/O is issued elsewhere
/// (uring_sync batch or its sequential loop). Same actions as `sync`, no syscall; the caller
/// performs the sync only after this returned and counts it with `countSync`.
/// Arena groups cut at: temp write (`metadata_write` per blob), grouped file sync (`file_sync`
/// per temp file, all before submission on the io_uring path), rename (`parent_create` +
/// `metadata_rename` per blob) and grouped dir sync (`directory_sync` per shard + arena dir).
pub inline fn syncBoundary(state: Link, point: Point) std.Io.File.SyncError!void {
    switch (visit(state, point)) {
        .proceed => {},
        .sync_failure => return error.InputOutput,
        .no_space => return error.NoSpaceLeft,
        else => @panic("invalid sync action"),
    }
}
/// RS-11 counter for a sync completed outside `sync` (a seen io_uring completion or the fallback).
pub fn countSync(point: Point) void {
    noteSync(point);
}
pub inline fn syncDir(state: Link, io: std.Io, dir: std.Io.Dir, point: Point) !void {
    const file = try dir.openFile(io, ".", .{ .allow_directory = true });
    defer file.close(io);
    try sync(state, io, file, point);
}
pub inline fn rename(state: Link, io: std.Io, dir: std.Io.Dir, from: []const u8, to: []const u8, comptime preserve: bool) (if (preserve) std.Io.Dir.RenamePreserveError else std.Io.Dir.RenameError)!void {
    switch (visit(state, .metadata_rename)) {
        .proceed => if (preserve) return dir.renamePreserve(from, dir, to, io) else return dir.rename(from, dir, to, io),
        .rename_failure => return error.AccessDenied,
        .no_space => return error.NoSpaceLeft,
        else => @panic("invalid rename action"),
    }
}

pub fn FaultIo(comptime f: type) type {
    if (!builtin.is_test) @compileError("GROVE fault I/O is test-only");
    return struct {
        const Self = @This();
        hook: ?f.FaultHook = null,
        ordinals: [@typeInfo(f.FaultPoint).@"enum".fields.len]u64 = .{0} ** @typeInfo(f.FaultPoint).@"enum".fields.len,

        pub fn visit(self: *Self, point: f.FaultPoint) f.FaultAction {
            const n = &self.ordinals[@intFromEnum(point)];
            n.* = std.math.add(u64, n.*, 1) catch @panic("fault ordinal overflow");
            const action = if (self.hook) |h| h.visit(h.context, point, n.*) else .proceed;
            if (action == .crash) killProcess();
            return action;
        }
        pub fn alloc(self: *Self, a: std.mem.Allocator, n: usize) std.mem.Allocator.Error![]u8 {
            return switch (self.visit(.reserve)) {
                .proceed => a.alloc(u8, n),
                .out_of_memory => error.OutOfMemory,
                else => @panic("invalid allocation fault action"),
            };
        }
        /// short_write writes a strict prefix to the actual file, then returns
        /// the native InputOutput error. It never reports a completed write.
        pub fn write(self: *Self, io: std.Io, file: std.Io.File, point: f.FaultPoint, bytes: []const u8, offset: u64) std.Io.File.WritePositionalError!void {
            switch (self.visit(point)) {
                .proceed => return file.writePositionalAll(io, bytes, offset),
                .no_space => return error.NoSpaceLeft,
                .short_write => {
                    try file.writePositionalAll(io, bytes[0 .. bytes.len / 2], offset);
                    return error.InputOutput;
                },
                else => @panic("invalid write fault action"),
            }
        }
        pub fn sync(self: *Self, io: std.Io, file: std.Io.File, point: f.FaultPoint) std.Io.File.SyncError!void {
            return switch (self.visit(point)) {
                .proceed => file.sync(io),
                .sync_failure => error.InputOutput,
                .no_space => error.NoSpaceLeft,
                else => @panic("invalid sync fault action"),
            };
        }
        pub fn rename(self: *Self, io: std.Io, dir: std.Io.Dir, from: []const u8, to: []const u8) std.Io.Dir.RenameError!void {
            return switch (self.visit(.metadata_rename)) {
                .proceed => dir.rename(from, dir, to, io),
                .rename_failure => error.AccessDenied,
                .no_space => error.NoSpaceLeft,
                else => @panic("invalid rename fault action"),
            };
        }
    };
}

/// Actual SIGKILL, with no unwinding or deferred cleanup. Linux qualification
/// only; there is no such test on macOS.
pub fn killProcess() noreturn {
    if (builtin.os.tag != .linux) @panic("R-12 process cuts require Linux");
    const linux = std.os.linux;
    if (linux.kill(linux.getpid(), linux.SIG.KILL) != 0) @panic("SIGKILL failed");
    unreachable;
}

/// Native format-2 child seam. The external parent owns the acknowledgement
/// ledger; fault actions never turn a refused operation into an acknowledgement.
pub fn Process(comptime f: type) type {
    return ProcessMode(f, false);
}
pub fn ProcessMode(comptime f: type, comptime best_effort: bool) type {
    if (!builtin.is_test) @compileError("GROVE crash child is test-only");
    return struct {
        const Self = @This();
        const S = receipts.Format2(f);
        const D = receipts.Recovery2(f);
        const P = @import("grove_recovery.zig").ProofIndex(f);
        const arena_mod = @import("arena.zig");
        const a = std.testing.allocator;
        const io = std.testing.io;
        const identity = f.Format{ .store_id = .{1} ** 16, .node = "local" };
        // A deterministic test law datum, made by the existing probe encoder;
        // this does not claim to classify the host filesystem as best effort.
        const best_stamp = blk: {
            @setEvalBranchQuota(100000);
            var memory: [256]u8 = undefined;
            var fixed = std.heap.FixedBufferAllocator.init(&memory);
            const bytes = @import("substrate_probe.zig").encode(fixed.allocator(), .{ .facts = .{ .fs = "vfat" } }) catch unreachable;
            var result: [bytes.len]u8 = undefined;
            @memcpy(&result, bytes);
            break :blk result;
        };
        const config = S.Config{ .segment_bytes = 200, .checkpoint_receipts = 1, .probe_stamp = if (best_effort) &best_stamp else null };
        const at = "2026-10-30T00:00:00Z";
        const old_hash = blk: {
            @setEvalBranchQuota(100000);
            break :blk arena_mod.blake3Multihash("old");
        };
        const cipher_hash = blk: {
            @setEvalBranchQuota(100000);
            break :blk arena_mod.blake3Multihash("cipher");
        };
        const new_hash = blk: {
            @setEvalBranchQuota(100000);
            break :blk arena_mod.blake3Multihash("new");
        };
        target: ?usize = null,
        visits: usize = 0,
        action: f.FaultAction = .crash,
        fired: bool = false,

        fn event(self: *Self, domain: []const u8, phase: []const u8, ordinal: u64) bool {
            std.debug.print("R12_EVENT {{\"cut\":{d},\"domain\":\"{s}\",\"step\":\"{s}\",\"ordinal\":{d}}}\n", .{ self.visits, domain, phase, ordinal });
            const selected = self.target == self.visits;
            self.visits += 1;
            if (selected) {
                self.fired = true;
                if (self.action == .crash) killProcess();
            }
            return selected;
        }
        fn fault(ctx: *anyopaque, point: f.FaultPoint, ordinal: u64) f.FaultAction {
            const self: *Self = @ptrCast(@alignCast(ctx));
            return if (self.event("io", @tagName(point), ordinal)) self.action else .proceed;
        }
        fn publication(ctx: *anyopaque, phase: f.PublicationStep) !void {
            const self: *Self = @ptrCast(@alignCast(ctx));
            if (self.event("publication", @tagName(phase), 0)) return error.InvalidAction;
        }
        fn repair(ctx: *anyopaque, phase: D.Step) !void {
            const self: *Self = @ptrCast(@alignCast(ctx));
            switch (phase) {
                .repair => |v| if (self.event("repair", @tagName(v), 0)) return error.InvalidAction,
                .commit => |v| if (self.event("publication", @tagName(v), 0)) return error.InvalidAction,
            }
        }
        fn completion(ctx: *anyopaque, phase: P.Step) !void {
            const self: *Self = @ptrCast(@alignCast(ctx));
            if (self.event("completion", @tagName(phase), 0)) return error.InvalidAction;
        }
        fn fixtureWrite(dir: std.Io.Dir, name: []const u8, bytes: []const u8) !void {
            const file = try dir.createFile(io, name, .{});
            defer file.close(io);
            try file.writePositionalAll(io, bytes, 0);
            try file.sync(io);
        }
        fn fixture(dir: std.Io.Dir) !void {
            const marker = try f.encodeFormat(a, identity);
            defer a.free(marker);
            try fixtureWrite(dir, "FORMAT", marker);
            try dir.createDirPath(io, "log/local");
            try fixtureWrite(dir, "log/heads.bin", &f.legacyRefusalSentinel());
            const commit = try f.encodeCommitSlot(a, .{ .store_id = identity.store_id, .node = identity.node, .generation = 1, .head = .{}, .index = .{} });
            defer a.free(commit);
            try fixtureWrite(dir, "log/local/COMMIT.A", commit);
            var log = try S.open(a, io, dir, identity, config);
            defer log.close();
            const r = try log.append("local", "t", at, "{}");
            defer receipts.freeReceipt(a, r);
            try std.testing.expectEqual(@as(u64, 1), log.acknowledgements);
            const c = @import("grove_commit.zig").Codec(f);
            const node = try dir.openDir(io, "log/local", .{});
            defer node.close(io);
            try c.syncDir(io, node);
            const logs = try dir.openDir(io, "log", .{});
            defer logs.close(io);
            try c.syncDir(io, logs);
            try c.syncDir(io, dir);
        }
        fn driver(dir: std.Io.Dir) D {
            return .{ .a = a, .io = io, .store = dir, .expected = identity, .config = config, .fence = .writer_and_txlog_held };
        }
        fn isArena(op: []const u8) bool {
            return std.mem.eql(u8, op, "put") or std.mem.eql(u8, op, "sealed") or std.mem.eql(u8, op, "redact") or (std.mem.startsWith(u8, op, "chunk") or std.mem.eql(u8, op, "outboard"));
        }
        fn isCas(op: []const u8) bool {
            return std.mem.eql(u8, op, "cas") or std.mem.eql(u8, op, "cas_all");
        }
        fn keys() [16][3]u8 {
            var result: [16][3]u8 = undefined;
            for (&result, 0..) |*key, i| key.* = .{ 'k', '0' + @as(u8, @intCast(i / 10)), '0' + @as(u8, @intCast(i % 10)) };
            return result;
        }
        fn operate(self: *Self, dir: std.Io.Dir, op: []const u8, hook: *const f.FaultHook) !u64 {
            if (isArena(op)) {
                var arena = try arena_mod.Arena.open(a, io, dir, "arena", .{ .store_id = identity.store_id });
                defer arena.close();
                arena.fault.attach(f, hook);
                if (std.mem.eql(u8, op, "put")) {
                    _ = try arena.put("new");
                } else if (std.mem.eql(u8, op, "sealed")) {
                    _ = try arena.putSealed("new", .{ .key_id = "k", .bucketed_size = 4096 });
                } else if (std.mem.eql(u8, op, "redact")) {
                    try arena.redact(old_hash, cipher_hash);
                } else {
                    const bytes = try a.alloc(u8, arena_mod.chunked.group_size + 1);
                    defer a.free(bytes);
                    @memset(bytes, 0x35);
                    const chunk = arena_mod.chunked.Store{ .allocator = a, .io = io, .dir = arena.dir, .uuid = identity.store_id, .fault = link(&arena.fault) };
                    if (std.mem.eql(u8, op, "outboard")) {
                        const built = try arena_mod.chunked.build(a, bytes);
                        defer a.free(built.outboard);
                        _ = try chunk.publishOutboard(built.outboard);
                    } else _ = try chunk.put(bytes);
                }
                return 2;
            }
            if (isCas(op)) {
                // The format-2 facade delegates heads publication to this same
                // ReceiptLog implementation; its marker is the refusal sentinel.
                var log = try S.open(a, io, dir, identity, config);
                defer log.close();
                log.fault.attach(f, hook);
                const names = keys();
                if (std.mem.eql(u8, op, "cas")) {
                    try std.testing.expect((try log.cas(&names[0], old_hash, new_hash)) == .swapped);
                } else {
                    var ops: [16]receipts.ReceiptLog.CasOp = undefined;
                    for (&ops, 0..) |*v, i| v.* = .{ .key = &names[i], .expected = old_hash, .new = if (i % 2 == 0) new_hash else null };
                    try std.testing.expect((try log.casAll(&ops)) == .swapped);
                }
                return 2;
            }
            if (std.mem.startsWith(u8, op, "repair")) {
                _ = self.event("repair", "entry", 0);
                var d = driver(dir);
                d.hook = .{ .context = self, .visit = repair };
                d.completion_hook = .{ .context = self, .visit = completion };
                d.fault.attach(f, hook);
                try d.settle();
                var admitted = try S.open(a, io, dir, identity, config);
                defer admitted.close();
                return admitted.head("local");
            }
            var log = try S.open(a, io, dir, identity, config);
            defer log.close();
            log.hook = .{ .context = self, .visit = publication };
            log.fault.attach(f, hook);
            if (std.mem.eql(u8, op, "append")) {
                const r = try log.append("local", "t", at, "{}");
                defer receipts.freeReceipt(a, r);
            } else if (std.mem.eql(u8, op, "import")) {
                var rs: [3]receipts.Receipt = undefined;
                const first = try log.read(a, "local", 1, 1);
                defer receipts.freeReceipts(a, first);
                var prev = first[0].hash;
                for (&rs, 0..) |*r, i| {
                    r.* = .{ .seq = i + 2, .prev = prev, .hash = try receipts.v1.chainHash(a, "local", i + 2, prev, "t", at, "{}"), .kind = "t", .at = at, .body = "{}" };
                    prev = r.hash;
                }
                _ = try log.importSegment("local", &rs);
            } else return error.InvalidRecord;
            return log.head("local");
        }
        fn verifyArena(dir: std.Io.Dir, op: []const u8) !u64 {
            var arena = try arena_mod.Arena.open(a, io, dir, "arena", .{ .store_id = identity.store_id });
            defer arena.close();
            _ = try arena.removeOrphanTemps();
            try std.testing.expectEqual(@as(usize, 0), try arena.removeOrphanTemps());
            const cipher = try arena.get(a, cipher_hash, null);
            defer a.free(cipher);
            try std.testing.expectEqualStrings("cipher", cipher);
            const meta = (try arena.sealedMeta(a, cipher_hash)).?;
            defer a.free(meta.key_id);
            try std.testing.expectEqualStrings("k", meta.key_id);
            try std.testing.expectEqual(@as(u64, 4096), meta.bucketed_size);
            var redacted = false;
            if (arena.get(a, old_hash, null)) |old| {
                defer a.free(old);
                try std.testing.expectEqualStrings("old", old);
            } else |err| {
                try std.testing.expectEqual(error.Redacted, err);
                try std.testing.expectEqualStrings("redact", op);
                try std.testing.expectEqualDeep(cipher_hash, (try arena.redactionLink(old_hash)).?);
                redacted = true;
            }
            if (std.mem.eql(u8, op, "redact")) return if (redacted) 2 else 1;
            if ((std.mem.startsWith(u8, op, "chunk") or std.mem.eql(u8, op, "outboard"))) {
                const bytes = try a.alloc(u8, arena_mod.chunked.group_size + 1);
                defer a.free(bytes);
                @memset(bytes, 0x35);
                const built = try arena_mod.chunked.build(a, bytes);
                defer a.free(built.outboard);
                const expected = if (std.mem.eql(u8, op, "outboard")) built.outboard else bytes;
                const hash = arena_mod.blake3Multihash(expected);
                if (!try arena.has(hash)) return 1;
                const got = try arena.get(a, hash, null);
                defer a.free(got);
                try std.testing.expectEqualSlices(u8, expected, got);
                return 2;
            }
            if (!try arena.has(new_hash)) return 1;
            const got = try arena.get(a, new_hash, null);
            defer a.free(got);
            try std.testing.expectEqualStrings("new", got);
            if (std.mem.eql(u8, op, "sealed")) {
                // Existing two-file semantics permit unacknowledged complete
                // ciphertext before metadata. Never call that a sealed success.
                const sealed = (try arena.sealedMeta(a, new_hash)) orelse return 1;
                defer a.free(sealed.key_id);
                try std.testing.expectEqualStrings("k", sealed.key_id);
                try std.testing.expectEqual(@as(u64, 4096), sealed.bucketed_size);
            }
            return 2;
        }
        /// Real engine error controls, selected by frozen point/ordinal rather
        /// than by an independent publication-callback model.
        pub fn attachedIntegration() !void {
            const Case = struct { op: []const u8, write_point: f.FaultPoint, sync_point: f.FaultPoint, nth: u64 = 1 };
            const cases = [_]Case{
                .{ .op = "append", .write_point = .frame_write, .sync_point = .metadata_sync },
                .{ .op = "import", .write_point = .page_write, .sync_point = .metadata_sync },
                .{ .op = "repair", .write_point = .settled_write, .sync_point = .settled_sync },
                .{ .op = "put", .write_point = .metadata_write, .sync_point = .file_sync },
                .{ .op = "sealed", .write_point = .metadata_write, .sync_point = .file_sync, .nth = 2 },
                .{ .op = "redact", .write_point = .metadata_write, .sync_point = .file_sync },
                .{ .op = "cas", .write_point = .metadata_write, .sync_point = .metadata_sync },
                .{ .op = "cas_all", .write_point = .metadata_write, .sync_point = .metadata_sync },
                .{ .op = "chunk", .write_point = .frame_write, .sync_point = .file_sync },
                .{ .op = "outboard", .write_point = .frame_write, .sync_point = .file_sync },
            };
            const Inject = struct {
                point: f.FaultPoint,
                action: f.FaultAction,
                nth: u64,
                fired: bool = false,
                fn visit(ctx: *anyopaque, point: f.FaultPoint, ordinal: u64) f.FaultAction {
                    const self: *@This() = @ptrCast(@alignCast(ctx));
                    if (point == self.point and ordinal == self.nth) {
                        self.fired = true;
                        return self.action;
                    }
                    return .proceed;
                }
            };
            var count: usize = 0;
            for (cases) |case| {
                for ([_]f.FaultAction{ .short_write, .sync_failure, .rename_failure, .no_space }) |action| {
                    var tmp = std.testing.tmpDir(.{});
                    defer tmp.cleanup();
                    var path: [std.fs.max_path_bytes]u8 = undefined;
                    const len = try tmp.dir.realPath(io, &path);
                    try run(path[0..len], "prepare", case.op, null, 0);
                    var inject = Inject{
                        .point = switch (action) {
                            .sync_failure => case.sync_point,
                            .rename_failure => .metadata_rename,
                            else => case.write_point,
                        },
                        .action = action,
                        .nth = if (action == .rename_failure) 1 else case.nth,
                    };
                    {
                        const lock = try tmp.dir.openFile(io, "LOCK", .{ .mode = .read_write });
                        defer lock.close(io);
                        try std.testing.expect(try lock.tryLock(io, .exclusive));
                        var state = Self{};
                        const hook = f.FaultHook{ .context = &inject, .visit = Inject.visit };
                        if (state.operate(tmp.dir, case.op, &hook)) |_| return error.SwallowedFault else |err| switch (err) {
                            error.InputOutput, error.NoSpaceLeft, error.AccessDenied, error.AppendOutcomeUnknown => {},
                            else => return err,
                        }
                        try std.testing.expect(inject.fired);
                    }
                    try run(path[0..len], "verify", case.op, null, 1);
                    count += 1;
                }
            }
            try std.testing.expectEqual(@as(usize, 40), count);
            std.debug.print("R12B_ATTACHED controls={d}/40; short_write/sync_failure/rename_failure/no_space; 10 real engine operations\n", .{count});
        }
        pub fn run(path: []const u8, mode: []const u8, op: []const u8, cut: ?usize, acknowledged: u64) !void {
            const dir = try std.Io.Dir.cwd().openDir(io, path, .{});
            defer dir.close(io);
            const lock = try dir.createFile(io, "LOCK", .{ .truncate = false });
            defer lock.close(io);
            if (!try lock.tryLock(io, .exclusive)) return error.LockUnavailable;
            if (std.mem.eql(u8, mode, "prepare")) {
                try fixture(dir);
                if (isArena(op)) {
                    var arena = try arena_mod.Arena.open(a, io, dir, "arena", .{ .store_id = identity.store_id });
                    defer arena.close();
                    _ = try arena.put("old");
                    _ = try arena.putSealed("cipher", .{ .key_id = "k", .bucketed_size = 4096 });
                }
                if (isCas(op)) {
                    var log = try S.open(a, io, dir, identity, config);
                    defer log.close();
                    const names = keys();
                    var ops: [16]receipts.ReceiptLog.CasOp = undefined;
                    for (&ops, 0..) |*v, i| v.* = .{ .key = &names[i], .expected = null, .new = old_hash };
                    try std.testing.expect((try log.casAll(&ops)) == .swapped);
                }
                if (std.mem.startsWith(u8, op, "repair")) {
                    const file = try dir.openFile(io, "log/local/seg-000001.log", .{ .mode = .read_write });
                    defer file.close(io);
                    try file.writePositionalAll(io, "x", (try file.stat(io)).size);
                    try file.sync(io);
                    if (std.mem.eql(u8, op, "repair_roll")) {
                        try fixtureWrite(dir, "log/local/seg-000002.log", "unacknowledged roll");
                        const node = try dir.openDir(io, "log/local", .{});
                        defer node.close(io);
                        try @import("grove_commit.zig").Codec(f).syncDir(io, node);
                    }
                    try fixtureWrite(dir, "application.intent", "unknown-held: never rewrite");
                }
                std.debug.print("R12_ACK {{\"head\":1}}\n", .{});
                return;
            }
            if (std.mem.eql(u8, mode, "operate")) {
                var state = Self{ .target = cut };
                if (std.testing.environ.getAlloc(a, "R12_ACTION")) |action| {
                    defer a.free(action);
                    state.action = std.meta.stringToEnum(f.FaultAction, action) orelse return error.InvalidAction;
                } else |_| {}
                const hook = f.FaultHook{ .context = &state, .visit = fault };
                const head = state.operate(dir, op, &hook) catch |err| {
                    if (!state.fired or state.action == .crash) return err;
                    switch (err) {
                        error.InputOutput, error.NoSpaceLeft, error.AccessDenied, error.OutOfMemory, error.AppendOutcomeUnknown => {},
                        else => return err,
                    }
                    std.debug.print("R12_REFUSAL {{\"error\":\"{s}\",\"action\":\"{s}\"}}\n", .{ @errorName(err), @tagName(state.action) });
                    return;
                };
                if (cut != null) return error.MissedCut;
                std.debug.print("R12_ACK {{\"head\":{d}}}\n", .{head});
                return;
            }
            if (!std.mem.eql(u8, mode, "verify")) return error.InvalidRecord;
            var head: u64 = 1;
            var tail = false;
            const repairing = std.mem.startsWith(u8, op, "repair");
            if (isArena(op)) {
                head = try verifyArena(dir, op);
            } else if (isCas(op)) {
                var log = try S.open(a, io, dir, identity, config);
                defer log.close();
                const names = keys();
                const first = (try log.getKey(&names[0])).?;
                const changed = std.mem.eql(u8, &first, &new_hash);
                try std.testing.expect(changed or std.mem.eql(u8, &first, &old_hash));
                for (names, 0..) |key, i| {
                    const value = try log.getKey(&key);
                    const updated = changed and (i == 0 or std.mem.eql(u8, op, "cas_all"));
                    if (updated and i % 2 == 1) try std.testing.expectEqual(null, value) else try std.testing.expectEqualDeep(if (updated) new_hash else old_hash, value.?);
                }
                head = if (changed) 2 else 1;
            } else {
                if (repairing) {
                    var d = driver(dir);
                    try d.settle();
                    var retry = driver(dir);
                    try retry.settle();
                    try std.testing.expectEqual(@as(u64, 0), retry.audit_commits);
                    const app = try dir.readFileAlloc(io, "application.intent", a, .limited(100));
                    defer a.free(app);
                    try std.testing.expectEqualStrings("unknown-held: never rewrite", app);
                    var log = try S.open(a, io, dir, identity, config);
                    defer log.close();
                    const proofs = try log.recoveryProofs(a, 0, 10);
                    defer proofs.deinit(a);
                    try std.testing.expectEqual(@as(usize, if (std.mem.eql(u8, op, "repair_roll")) 2 else 1), proofs.rows.len);
                    try std.testing.expect(!proofs.more);
                    const audits = try log.read(a, "local", 2, 10);
                    defer receipts.freeReceipts(a, audits);
                    try std.testing.expectEqual(proofs.rows.len, audits.len);
                    for (proofs.rows, audits) |row, audit| {
                        const proof = try f.decodeRecoveryProof(a, row.value);
                        defer proof.deinit(a);
                        try std.testing.expectEqualStrings("torn_tail", audit.kind);
                        const text = try receipts.v1.receiptText(a, "local", audit);
                        defer a.free(text);
                        try std.testing.expectEqualSlices(u8, text, proof.receipt);
                    }
                }
                const snap = try S.inspect(a, io, dir, identity);
                defer snap.deinit(a);
                head = snap.commit.head.seq;
                tail = snap.unacknowledged_tail;
                const new: u64 = if (std.mem.eql(u8, op, "import")) 4 else if (std.mem.eql(u8, op, "repair_roll")) 3 else 2;
                try std.testing.expect(head == 1 or head == new);
                if (repairing) try std.testing.expectEqual(new, head);
                var prev = receipts.genesis;
                for (snap.rows, 0..) |row, i| {
                    if (repairing and i == 1) break; // exact proof checked above
                    const hash = try receipts.v1.chainHash(a, "local", i + 1, prev, "t", at, "{}");
                    try std.testing.expectEqualDeep(hash, row.receipt_hash);
                    prev = hash;
                }
            }
            try std.testing.expect(head >= acknowledged);
            std.debug.print("R12_STATE {{\"head\":{d},\"acknowledged\":{d},\"tail\":{},\"repair_audits\":{d}}}\n", .{ head, acknowledged, tail, @as(u8, if (std.mem.eql(u8, op, "repair_roll")) 2 else if (repairing) 1 else 0) });
        }
    };
}

/// Short/complete audit trailers are retryable only after exact planned audit
/// bytes and the candidate's fixed prefix match. Forged fixed fields and a
/// damaged complete checksum must refuse before the first recovery mutation.
pub fn auditTrailerIntegration(comptime f: type) !void {
    if (!builtin.is_test) @compileError("audit trailer controls are test-only");
    const P = ProcessMode(f, true);
    const D = receipts.Recovery2(f);
    const t = std.testing;
    const a = t.allocator;
    const io = t.io;
    const Inject = struct {
        full: bool,
        fired: bool = false,
        fn visit(ctx: *anyopaque, point: f.FaultPoint, ordinal: u64) f.FaultAction {
            const self: *@This() = @ptrCast(@alignCast(ctx));
            if ((self.full and point == .file_sync and ordinal == 5) or
                (!self.full and point == .frame_write and ordinal == 2))
            {
                self.fired = true;
                return if (self.full) .sync_failure else .short_write;
            }
            return .proceed;
        }
    };
    for (0..7) |case| {
        var tmp = t.tmpDir(.{});
        defer tmp.cleanup();
        var path: [std.fs.max_path_bytes]u8 = undefined;
        const len = try tmp.dir.realPath(io, &path);
        try P.run(path[0..len], "prepare", "repair", null, 0);
        {
            const lock = try tmp.dir.openFile(io, "LOCK", .{ .mode = .read_write });
            defer lock.close(io);
            try t.expect(try lock.tryLock(io, .exclusive));
            var state = P{};
            var inject = Inject{ .full = case >= 5 };
            const hook = f.FaultHook{ .context = &inject, .visit = Inject.visit };
            try t.expectError(error.AppendOutcomeUnknown, state.operate(tmp.dir, "repair", &hook));
            try t.expect(inject.fired);
            if (case != 0 and case != 5) {
                const bytes = try tmp.dir.readFileAlloc(io, "recovery/plan.intent", a, .limited(f.max_payload));
                defer a.free(bytes);
                const plan = try f.decodeRepairPlan(a, bytes);
                defer plan.deinit(a);
                const target = plan.entries[0].target;
                var name: [64]u8 = undefined;
                const file_path = try std.fmt.bufPrint(&name, "log/local/seg-{d:0>6}.log", .{target.segment});
                const file = try tmp.dir.openFile(io, file_path, .{ .mode = .read_write });
                defer file.close(io);
                const offset = target.end + switch (case) {
                    1 => @as(u64, 0), // envelope
                    2 => 16, // store identity
                    3 => 16 + 18 + P.identity.node.len, // generation
                    4 => 16 + 18 + P.identity.node.len + 8, // reserved head
                    6 => (try file.stat(io)).size - target.end - 1, // full checksum
                    else => unreachable,
                };
                var byte: [1]u8 = undefined;
                try t.expectEqual(@as(usize, 1), try file.readPositionalAll(io, &byte, offset));
                byte[0] ^= 1;
                try file.writePositionalAll(io, &byte, offset);
                try file.sync(io);
                const before = try tmp.dir.readFileAlloc(io, file_path, a, .limited(4096));
                defer a.free(before);
                var d = D{ .a = a, .io = io, .store = tmp.dir, .expected = P.identity, .config = P.config, .fence = .writer_and_txlog_held };
                try t.expectError(error.Corrupt, d.run());
                try t.expectEqual(@as(u64, 0), d.mutations);
                const after = try tmp.dir.readFileAlloc(io, file_path, a, .limited(4096));
                defer a.free(after);
                try t.expectEqualSlices(u8, before, after);
                continue;
            }
        }
        try P.run(path[0..len], "verify", "repair", null, 1);
    }
    std.debug.print("R12B_AUDIT_TRAILER 2 valid retries; 5 forged/damaged trailers refused before mutation\n", .{});
}

/// RK-03a: real SIGKILL cuts at every fault visit of one arena group (temp writes, grouped file
/// syncs, renames, grouped dir syncs) on the io_uring and the sequential path. After each cut the
/// reopened arena (owner sweep of temps) holds the prior blob, and every group blob is either absent
/// or authentic: never torn, never a temp under a published name. Uncut runs publish all of them.
pub fn groupCrashIntegration(comptime f: type) !void {
    _ = f;
    if (!builtin.is_test) @compileError("group crash controls are test-only");
    if (builtin.os.tag != .linux) return error.SkipZigTest;
    const arena_mod = @import("arena.zig");
    const t = std.testing;
    const a = t.allocator;
    const linux = std.os.linux;
    // A repeat inside the group and a dedup hit on a durable blob, among five new blobs.
    const blobs = [_][]const u8{ "rk03a-0", "rk03a-1", "rk03a-2", "rk03a-1", "prior", "rk03a-3", "rk03a-4" };
    const fresh = [_][]const u8{ "rk03a-0", "rk03a-1", "rk03a-2", "rk03a-3", "rk03a-4" };
    const Cut = struct {
        var target: usize = 0;
        var visits: usize = 0;
        fn onVisit(_: *const anyopaque, _: Point, _: u64) Action {
            visits += 1;
            if (visits == target) killProcess();
            return .proceed;
        }
        /// Child: one group of `blobs`; exit 0 only after commitGroup returned success.
        fn run(dir: std.Io.Dir, mode: arena_mod.uring_sync.Mode) noreturn {
            var threaded: std.Io.Threaded = .init_single_threaded;
            var arena = arena_mod.Arena.open(std.heap.page_allocator, threaded.io(), dir, "arena", .{ .group_sync = mode }) catch linux.exit_group(90);
            arena.fault = .{ .context = &arena, .callback = onVisit };
            arena.beginGroup() catch linux.exit_group(91);
            for (blobs) |b| _ = arena.put(b) catch linux.exit_group(92);
            arena.commitGroup() catch linux.exit_group(93);
            linux.exit_group(0);
        }
    };
    const Child = struct {
        fn status(dir: std.Io.Dir, mode: arena_mod.uring_sync.Mode, target: usize) !u32 {
            const pid = linux.fork();
            try t.expectEqual(.SUCCESS, std.posix.errno(pid));
            if (pid == 0) {
                Cut.target = target;
                Cut.visits = 0;
                Cut.run(dir, mode);
            }
            var st: u32 = 0;
            while (true) {
                const waited = linux.waitpid(@intCast(pid), &st, 0);
                if (std.posix.errno(waited) == .INTR) continue;
                try t.expectEqual(pid, waited);
                break;
            }
            if (linux.W.IFSIGNALED(st)) return 1000 + @as(u32, @intFromEnum(linux.W.TERMSIG(st)));
            return linux.W.EXITSTATUS(st);
        }
        /// Returns how many group blobs are published; all published ones are authentic.
        fn verify(dir: std.Io.Dir) !usize {
            var arena = try arena_mod.Arena.open(a, t.io, dir, "arena", .{});
            defer arena.close();
            _ = try arena.removeOrphanTemps();
            try t.expectEqual(@as(usize, 0), try arena.removeOrphanTemps());
            const prior = try arena.get(a, arena_mod.blake3Multihash("prior"), null);
            a.free(prior);
            var present: usize = 0;
            for (fresh) |b| {
                const h = arena_mod.blake3Multihash(b);
                if (!try arena.has(h)) continue;
                const got = try arena.get(a, h, null); // authenticates: never torn
                defer a.free(got);
                try t.expectEqualStrings(b, got);
                present += 1;
            }
            const page = try arena.inventory(a, "", 64);
            defer page.deinit(a);
            try t.expectEqual(present + 1, page.addresses.len);
            return present;
        }
        fn prepare(dir: std.Io.Dir) !void {
            var arena = try arena_mod.Arena.open(a, t.io, dir, "arena", .{});
            defer arena.close();
            _ = try arena.put("prior");
        }
    };
    const killed: u32 = 1000 + @as(u32, @intFromEnum(linux.SIG.KILL));
    for ([_]arena_mod.uring_sync.Mode{ .uring, .sequential }) |mode| {
        // Fault-free trace: the number of visits of one group (and every blob published).
        var visits: usize = 0;
        {
            var tmp = t.tmpDir(.{});
            defer tmp.cleanup();
            try Child.prepare(tmp.dir);
            var arena = try arena_mod.Arena.open(a, t.io, tmp.dir, "arena", .{ .group_sync = mode });
            const Count = struct {
                fn visit(ctx: *const anyopaque, _: Point, _: u64) Action {
                    const n: *usize = @ptrCast(@alignCast(@constCast(ctx)));
                    n.* += 1;
                    return .proceed;
                }
            };
            arena.fault = .{ .context = &visits, .callback = Count.visit };
            try arena.beginGroup();
            for (blobs) |b| _ = try arena.put(b);
            try arena.commitGroup();
            arena.close();
            try t.expectEqual(fresh.len, try Child.verify(tmp.dir));
            try t.expectEqual(@as(u32, 0), try Child.status(tmp.dir, mode, 0)); // a forked uncut run
        }
        var cut_none: usize = 0;
        var all: usize = 0;
        var some: usize = 0;
        for (1..visits + 1) |cut| {
            var tmp = t.tmpDir(.{});
            defer tmp.cleanup();
            try Child.prepare(tmp.dir);
            try t.expectEqual(killed, try Child.status(tmp.dir, mode, cut));
            const present = try Child.verify(tmp.dir);
            if (present == 0) cut_none += 1 else if (present == fresh.len) all += 1 else some += 1;
        }
        try t.expect(cut_none > 0 and some > 0);
        std.debug.print("RK-03a group crash {s}: cuts={d} none={d} partial={d} all={d}\n", .{ @tagName(mode), visits, cut_none, some, all });
    }
}
