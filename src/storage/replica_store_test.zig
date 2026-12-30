//! RU-07 files: a cut at every write leaves the old
//! state or the new one, a damaged file is refused by name, an old table stays out.
//!
//! The cut is tried in three ways on every step of every write:
//! - power loss: `Disk` keeps apart what is synced and what is only written, for the bytes of
//!   each file and for the names in the folder, and builds every disk a loss could leave;
//! - SIGKILL of a real process by the fault layer (Linux);
//! - an error from the system call.
//!
//! The import of receipt_log.zig into a pinned store is tested here too: who gets in, and that a
//! refusal changes no byte.
const std = @import("std");
const builtin = @import("builtin");
const f = @import("grove_format.zig");
const codec = @import("replica_codec.zig");
const check = @import("replica_check.zig");
const receipts = @import("receipt_log.zig");
const faultio = @import("grove_fault_io.zig");
const replica = @import("replica_store.zig");
const fx = @import("replica_codec_test.zig");
const Real = replica.Store(f);
const File = replica.File;
const Id = fx.Id;
const Io = std.Io;
const t = std.testing;
const io = t.io;
const store_id = fx.store_id;
const other_store: codec.StoreId = @splat(9);

// ---------------------------------------------------------------------------------------------
// Seeds: test keys only

/// A table with the active rows of example 2, signed by `signer`, that names `next` for the table
/// after it. Without the retired row each reading verifies one signature less.
fn tableBytes(version: u64, signer: Id, next: Id) ![]const u8 {
    return tableOf(version, signer, next, (try fx.exampleRows())[0..2]);
}
fn tableOf(version: u64, signer: Id, next: Id, rows: []const codec.Row) ![]const u8 {
    const out = try fx.arena().alloc(u8, codec.table_header_len + rows.len * codec.row_len + codec.signature_len);
    const message = try codec.Table.encodeMessage(out, .{ .store_id = store_id, .version = version, .signed_by = signer.key, .admin_key = next.key }, rows);
    out[message.len..][0..64].* = try signer.sign(message);
    return out;
}
fn headBytes(id: Id, node: []const u8, end: codec.Position) ![]const u8 {
    const head: codec.Head = .{ .store_id = store_id, .key = id.key, .node = fx.name(node), .at = end };
    const message = try head.message();
    return fx.arena().dupe(u8, &(message ++ try id.sign(&message)));
}

const Seeds = struct {
    admin: Id,
    admin2: Id,
    atlas: Id,
    atlas2: Id,
    pin: check.Pin,
    /// 9 hands over to the second administrator, who signs 10.
    seven: []const u8,
    eight: []const u8,
    nine: []const u8,
    ten: []const u8,
    /// atlas at 42 (example 1) and at 43.
    head42: []const u8 = &fx.example_head,
    head43: []const u8,

    fn init() !Seeds {
        const admin = try Id.init("administrator");
        const admin2 = try Id.init("administrator 2");
        const atlas = try Id.init("atlas");
        return .{
            .admin = admin,
            .admin2 = admin2,
            .atlas = atlas,
            .atlas2 = try Id.init("atlas 2"),
            .pin = .{ .admin_key = admin.key, .floor = 1 },
            .seven = try tableBytes(7, admin, admin),
            .eight = try tableBytes(8, admin, admin),
            .nine = try tableBytes(9, admin, admin2),
            .ten = try tableBytes(10, admin2, admin2),
            .head43 = try headBytes(atlas, "atlas", fx.at(43, "row 43")),
        };
    }
};

const Act = union(enum) {
    pin: check.Pin,
    repin: check.Pin,
    table: []const u8,
    head: []const u8,

    fn run(act: Act, comptime S: type, dir: Io.Dir, fault: faultio.Link) !replica.Answer {
        return switch (act) {
            .pin => |pin| S.putPin(t.allocator, io, dir, store_id, pin, .{ .fault = fault }),
            .repin => |pin| S.putPin(t.allocator, io, dir, store_id, pin, .{ .fault = fault, .replace = true }),
            .table => |bytes| S.putTable(t.allocator, io, dir, store_id, bytes, .{ .fault = fault }),
            .head => |bytes| S.putHead(t.allocator, io, dir, store_id, bytes, null, .{ .fault = fault }),
        };
    }
};
fn seed(dir: Io.Dir, acts: []const Act) !void {
    for (acts) |act| try t.expectEqual(.written, try act.run(Real, dir, faultio.none));
}

const Saved = struct { name: []const u8, bytes: []const u8 };
/// FORMAT and the files of the folder by name, without `.next`. `folder` null = no folder.
const Image = struct { root: []const Saved, folder: ?[]const Saved };

/// One write, and what is true before and after it. The state before is copied for every cut.
const Step = struct {
    name: []const u8,
    act: Act,
    before: Image,
    old: []const u8,
    new: []const u8,
    after: Image,

    fn copy(step: Step, dir: Io.Dir) !void {
        try restore(dir, step.before);
    }
    /// The same call again finishes the work: every file is the one of the undisturbed write.
    fn finish(step: Step, dir: Io.Dir) !replica.Answer {
        const answer = try step.act.run(Real, dir, faultio.none);
        try t.expectEqualDeep(step.after, try save(dir));
        return answer;
    }
};

const identity: f.Format = .{ .store_id = store_id, .node = "local" };

/// A store that was never pinned, as far as replica_store.zig looks at it.
fn fresh(dir: Io.Dir) !void {
    try writeFile(dir, "FORMAT", try f.encodeFormat(fx.arena(), identity));
}

fn save(store: Io.Dir) !Image {
    const a = fx.arena();
    const root = try a.dupe(Saved, &.{.{ .name = "FORMAT", .bytes = try readFile(store, "FORMAT") }});
    const dir = openReplica(store) catch |err| return if (err == error.FileNotFound) .{ .root = root, .folder = null } else err;
    defer dir.close(io);
    var files: std.ArrayList(Saved) = .empty;
    var it = dir.iterate();
    while (try it.next(io)) |entry| {
        if (std.mem.endsWith(u8, entry.name, ".next")) continue;
        const name = try a.dupe(u8, entry.name);
        try files.append(a, .{ .name = name, .bytes = try readFile(dir, name) });
    }
    std.mem.sort(Saved, files.items, {}, struct {
        fn before(_: void, x: Saved, y: Saved) bool {
            return std.mem.lessThan(u8, x.name, y.name);
        }
    }.before);
    return .{ .root = root, .folder = files.items };
}
fn restore(store: Io.Dir, image: Image) !void {
    for (image.root) |file| try writeFile(store, file.name, file.bytes);
    const files = image.folder orelse return;
    try store.createDirPath(io, replica.folder_path);
    const dir = try openReplica(store);
    defer dir.close(io);
    for (files) |file| try writeFile(dir, file.name, file.bytes);
}

/// Signatures are slow in a Debug build, so the steps are made once for all tests.
var made_steps: ?[]const Step = null;

/// Every kind of write this module does.
fn steps() ![]const Step {
    if (made_steps) |made| return made;
    const plans = try plan(try .init());
    const made = try fx.arena().alloc(Step, plans.len);
    for (plans, made) |one, *step| {
        var tmp = t.tmpDir(.{});
        defer tmp.cleanup();
        try fresh(tmp.dir);
        try seed(tmp.dir, one.before);
        const before = try save(tmp.dir);
        const old = try believed(tmp.dir);
        try t.expectEqual(.written, try one.act.run(Real, tmp.dir, faultio.none));
        step.* = .{ .name = one.name, .act = one.act, .before = before, .old = old, .new = try believed(tmp.dir), .after = try save(tmp.dir) };
        try t.expect(!std.mem.eql(u8, step.old, step.new));
    }
    made_steps = made;
    return made;
}
const Plan = struct { name: []const u8, before: []const Act, act: Act };
fn plan(s: Seeds) ![]const Plan {
    const a = fx.arena();
    const pinned = try a.dupe(Act, &.{.{ .pin = s.pin }});
    const held7 = try a.dupe(Act, &.{ .{ .pin = s.pin }, .{ .table = s.seven } });
    const kept42 = try a.dupe(Act, &.{ .{ .pin = s.pin }, .{ .table = s.seven }, .{ .head = s.head42 } });
    const held9 = try a.dupe(Act, &.{ .{ .pin = s.pin }, .{ .table = s.nine }, .{ .head = s.head42 } });
    return a.dupe(Plan, &.{
        .{ .name = "first pin", .before = &.{}, .act = .{ .pin = s.pin } },
        .{ .name = "another pin", .before = held7, .act = .{ .repin = .{ .admin_key = s.admin2.key, .floor = 9 } } },
        .{ .name = "first table", .before = pinned, .act = .{ .table = s.seven } },
        .{ .name = "next table", .before = kept42, .act = .{ .table = s.eight } },
        .{ .name = "first table is a handover", .before = pinned, .act = .{ .table = s.nine } },
        .{ .name = "handover table", .before = kept42, .act = .{ .table = s.nine } },
        .{ .name = "table after the handover", .before = held9, .act = .{ .table = s.ten } },
        .{ .name = "first head", .before = held7, .act = .{ .head = s.head42 } },
        .{ .name = "newer head", .before = kept42, .act = .{ .head = s.head43 } },
    });
}

/// What the store believes, as bytes. A handover table that is not yet in force is not in it.
fn believed(dir: Io.Dir) ![]const u8 {
    var state = try Real.load(t.allocator, io, dir, store_id, .{});
    defer state.deinit();
    var out: std.ArrayList(u8) = .empty;
    const a = fx.arena();
    if (state.pin) |pin| try out.print(a, "pin {x} {d};", .{ pin.admin_key, pin.floor });
    if (state.table) |held| try out.print(a, "table {x};", .{held.table.bytes});
    try t.expect(state.heads.len <= 1);
    for (state.heads) |kept| try out.print(a, "head {x};", .{kept.bytes});
    return out.items;
}

fn openReplica(store: Io.Dir) !Io.Dir {
    return store.openDir(io, replica.folder_path, .{ .iterate = true });
}
fn writeFile(dir: Io.Dir, name: []const u8, bytes: []const u8) !void {
    const file = try dir.createFile(io, name, .{});
    defer file.close(io);
    try file.writePositionalAll(io, bytes, 0);
}
fn readFile(dir: Io.Dir, name: []const u8) ![]const u8 {
    return dir.readFileAlloc(io, name, fx.arena(), .limited(1 << 20));
}
fn exists(dir: Io.Dir, name: []const u8) !bool {
    _ = dir.statFile(io, name, .{ .follow_symlinks = false }) catch |err| return if (err == error.FileNotFound) false else err;
    return true;
}

// ---------------------------------------------------------------------------------------------
// Power loss

/// Watches FORMAT and the folder through the fault layer. Before every step it writes down each
/// disk that a power loss at that moment could leave: the names in the store and in the folder,
/// each as last synced or as they are now, and the bytes of a file that is not synced as last
/// synced, as they are now, or half of them.
const Disk = struct {
    store: Io.Dir,
    contents: std.ArrayList(Content) = .empty,
    root: Names = .{},
    folder: Names = .{},
    /// The folder itself is on the disk: its three parents are synced.
    folder_synced: bool = false,
    parents: usize = 0,
    last_written: ?Io.File.INode = null,
    cuts: usize = 0,
    images: std.ArrayList(Image) = .empty,

    const Content = struct { inode: Io.File.INode, synced: []const u8, now: []const u8 };
    const Entry = struct { name: []const u8, inode: Io.File.INode };
    const Names = struct { synced: []const Entry = &.{}, now: []const Entry = &.{} };

    fn start(store: Io.Dir) !Disk {
        var disk: Disk = .{ .store = store };
        try disk.scan();
        for (disk.contents.items) |*content| content.synced = content.now;
        disk.root.synced = disk.root.now;
        disk.folder.synced = disk.folder.now;
        disk.folder_synced = try exists(store, replica.folder_path);
        return disk;
    }

    fn scan(disk: *Disk) !void {
        const root = try disk.store.openDir(io, ".", .{ .iterate = true });
        defer root.close(io);
        disk.root.now = try disk.scanDir(root);
        const dir = openReplica(disk.store) catch |err| return if (err != error.FileNotFound) err;
        defer dir.close(io);
        disk.folder.now = try disk.scanDir(dir);
    }
    fn scanDir(disk: *Disk, dir: Io.Dir) ![]const Entry {
        const a = fx.arena();
        var names: std.ArrayList(Entry) = .empty;
        var it = dir.iterate();
        while (try it.next(io)) |entry| {
            const name = try a.dupe(u8, entry.name);
            const stat = try dir.statFile(io, name, .{});
            if (stat.kind != .file) continue;
            const inode = stat.inode;
            try names.append(a, .{ .name = name, .inode = inode });
            const bytes = try readFile(dir, name);
            const known = for (disk.contents.items) |*content| {
                if (content.inode == inode) break content;
            } else new: {
                try disk.contents.append(a, .{ .inode = inode, .synced = "", .now = "" });
                break :new &disk.contents.items[disk.contents.items.len - 1];
            };
            // An empty file is a new one, also when the number of a deleted file came back.
            if (bytes.len == 0) known.synced = "";
            if (bytes.len == 0 or !std.mem.eql(u8, known.now, bytes)) disk.last_written = inode;
            known.now = bytes;
        }
        return names.items;
    }

    const Data = enum { synced, now, half };

    /// Adds a disk, if it is not one of those seen before.
    fn add(disk: *Disk, image: Image) !void {
        for (disk.images.items) |seen| if (same(seen.root, image.root) and same(seen.folder, image.folder)) return;
        try disk.images.append(fx.arena(), image);
    }
    fn same(x: ?[]const Saved, y: ?[]const Saved) bool {
        const left = x orelse return y == null;
        const right = y orelse return false;
        if (left.len != right.len) return false;
        for (left, right) |l, r| if (!std.mem.eql(u8, l.name, r.name) or !std.mem.eql(u8, l.bytes, r.bytes)) return false;
        return true;
    }

    fn filesOf(disk: *Disk, names: []const Entry, data: Data) ![]const Saved {
        const saved = try fx.arena().alloc(Saved, names.len);
        for (names, saved) |entry, *one| {
            const content = for (disk.contents.items) |content| {
                if (content.inode == entry.inode) break content;
            } else unreachable;
            const whole = std.mem.eql(u8, content.synced, content.now);
            one.* = .{ .name = entry.name, .bytes = switch (data) {
                .synced => content.synced,
                .now => content.now,
                .half => if (whole) content.now else content.now[0 .. content.now.len / 2],
            } };
        }
        return saved;
    }

    fn cut(disk: *Disk) !void {
        disk.cuts += 1;
        for (std.enums.values(Data)) |data| for ([_][]const Entry{ disk.root.synced, disk.root.now }) |names| {
            const root = try disk.filesOf(names, data);
            try disk.add(.{ .root = root, .folder = if (disk.folder_synced) try disk.filesOf(disk.folder.synced, data) else null });
            if (try exists(disk.store, replica.folder_path)) try disk.add(.{ .root = root, .folder = try disk.filesOf(disk.folder.now, data) });
        };
    }

    fn visit(context: *anyopaque, point: f.FaultPoint, _: u64) f.FaultAction {
        const disk: *Disk = @ptrCast(@alignCast(context));
        disk.step(point) catch |err| std.debug.panic("the disk model failed: {t}", .{err});
        return .proceed;
    }
    fn step(disk: *Disk, point: f.FaultPoint) !void {
        try disk.scan();
        try disk.cut();
        switch (point) {
            .metadata_sync, .intent_sync => for (disk.contents.items) |*content| {
                if (content.inode == disk.last_written) content.synced = content.now;
            },
            .directory_sync, .publication_sync => disk.folder.synced = disk.folder.now,
            .settled_directory_sync, .intent_directory_sync => disk.root.synced = disk.root.now,
            .parent_sync => {
                disk.parents += 1;
                if (disk.parents == 1) disk.root.synced = disk.root.now;
                if (disk.parents == replica.folders.len) disk.folder_synced = true;
            },
            else => {},
        }
    }
    /// After the call returned. The last image is what surely outlives a power loss now.
    fn finish(disk: *Disk) !void {
        try disk.scan();
        try disk.cut();
        try disk.images.append(fx.arena(), .{
            .root = try disk.filesOf(disk.root.synced, .synced),
            .folder = if (disk.folder_synced) try disk.filesOf(disk.folder.synced, .synced) else null,
        });
    }
};

/// Runs `step` and looks at every disk a power loss could leave.
fn powerLoss(comptime S: type, step: Step) !struct { cuts: usize, disks: usize } {
    var live = t.tmpDir(.{});
    defer live.cleanup();
    try step.copy(live.dir);
    var disk = try Disk.start(live.dir);
    var hook: f.FaultHook = .{ .context = &disk, .visit = Disk.visit };
    var fault: faultio.State = .{};
    fault.attach(f, &hook);
    try t.expectEqual(.written, try step.act.run(S, live.dir, faultio.link(&fault)));
    try disk.finish();

    var seen_old = false;
    for (disk.images.items, 1..) |image, number| {
        var after = t.tmpDir(.{});
        defer after.cleanup();
        try restore(after.dir, image);
        const found = believed(after.dir) catch return error.TornState;
        if (std.mem.eql(u8, found, step.old)) seen_old = true else if (!std.mem.eql(u8, found, step.new)) return error.TornState;
        if (number == disk.images.items.len and !std.mem.eql(u8, found, step.new)) return error.AcknowledgedAndLost;
        _ = try step.finish(after.dir);
    }
    try t.expect(seen_old);
    return .{ .cuts = disk.cuts, .disks = disk.images.items.len };
}

/// 9 steps. Reading: 2 syncs, but none before the first pin. A file: write, sync, rename, sync. A
/// handover writes two files, the first pin writes FORMAT too. The folder: 3 times create, sync.
const points = 2 * (9 - 1) + 4 * (9 + 2 + 1) + 2 * (3 * 2);

test "RU-07 store: power loss at every write leaves the old state or the new one, whole" {
    var cuts: usize = 0;
    var disks: usize = 0;
    for (try steps()) |step| {
        const seen = powerLoss(Real, step) catch |err| {
            std.debug.print("step: {s}\n", .{step.name});
            return err;
        };
        cuts += seen.cuts;
        disks += seen.disks;
    }
    try t.expectEqual(points + 9, cuts); // and the end of each step
    try t.expectEqual(67, disks); // that differ
}

test "RU-07 store: the power-loss test sees each wrong order of writing" {
    const all = try steps();
    for (all) |step| {
        try t.expectError(error.TornState, powerLoss(replica.Variant(f, .rename_before_sync), step));
        // The first pin: then FORMAT says "pinned" on a disk that has no PIN.
        const lost = if (std.mem.eql(u8, step.name, "first pin")) error.TornState else error.AcknowledgedAndLost;
        try t.expectError(lost, powerLoss(replica.Variant(f, .no_folder_sync), step));
    }
    for (all) |step| if (std.mem.eql(u8, step.name, "handover table") or std.mem.eql(u8, step.name, "first table is a handover"))
        try t.expectError(error.TornState, powerLoss(replica.Variant(f, .table_before_handover), step));
    try t.expectEqualStrings("first pin", all[0].name);
    try t.expectError(error.TornState, powerLoss(replica.Variant(f, .format_before_pin), all[0]));
}

/// The disk, and a sync of the folder that fails: the new name is visible and not durable.
const LostSync = struct {
    disk: Disk,
    /// Which sync after a rename fails, from 1.
    fails: usize,
    seen: usize = 0,

    fn visit(context: *anyopaque, point: f.FaultPoint, ordinal: u64) f.FaultAction {
        const lost: *LostSync = @ptrCast(@alignCast(context));
        if (point == .publication_sync or point == .intent_directory_sync) {
            lost.seen += 1;
            if (lost.seen == lost.fails) return .sync_failure;
        }
        return Disk.visit(&lost.disk, point, ordinal);
    }
};

test "RU-07 store: what a reader was told outlives a power loss, also after a writer died before the last sync" {
    var lost_names: usize = 0;
    for (try steps()) |step| {
        var fails: usize = 1;
        while (true) : (fails += 1) {
            var tmp = t.tmpDir(.{});
            defer tmp.cleanup();
            try step.copy(tmp.dir);
            var lost: LostSync = .{ .disk = try .start(tmp.dir), .fails = fails };
            var hook: f.FaultHook = .{ .context = &lost, .visit = LostSync.visit };
            var fault: faultio.State = .{};
            fault.attach(f, &hook);
            const result = step.act.run(Real, tmp.dir, faultio.link(&fault));
            if (lost.seen < fails) {
                try t.expectEqual(.written, try result);
                break;
            }
            try t.expectError(error.OutcomeUnknown, result);
            // Another handle reads, believes, and the power goes.
            var state = try Real.load(t.allocator, io, tmp.dir, store_id, .{ .fault = faultio.link(&fault) });
            defer state.deinit();
            try lost.disk.finish();
            for ([_]Disk.Names{ lost.disk.root, lost.disk.folder }, 0..) |names, i| {
                // What a reader of an unpinned store is told does not rest on the names there.
                if (i == 0 and state.pin == null) continue;
                try t.expectEqual(names.now.len, names.synced.len);
                for (names.now, names.synced) |now, synced| {
                    try t.expectEqualStrings(now.name, synced.name);
                    try t.expectEqual(now.inode, synced.inode);
                }
            }
            lost_names += 1;
        }
    }
    try t.expectEqual(9 + 2 + 1, lost_names);
}

// ---------------------------------------------------------------------------------------------
// A killed process, and errors

const Stop = struct {
    at: usize,
    kill: bool,
    seen: usize = 0,
    point: ?f.FaultPoint = null,

    fn visit(context: *anyopaque, point: f.FaultPoint, _: u64) f.FaultAction {
        const stop: *Stop = @ptrCast(@alignCast(context));
        defer stop.seen += 1;
        if (stop.seen != stop.at) return .proceed;
        stop.point = point;
        if (stop.kill) return .crash;
        return switch (point) {
            .metadata_write, .intent_write => .short_write,
            .metadata_rename => .rename_failure,
            .metadata_sync, .directory_sync, .publication_sync, .parent_sync, .intent_sync, .intent_directory_sync, .settled_directory_sync => .sync_failure,
            else => .no_space,
        };
    }
};

/// True when the child was killed, false when it got to the end.
fn killedAt(step: Step, dir: Io.Dir, at: usize) !bool {
    const linux = std.os.linux;
    const pid = linux.fork();
    if (linux.errno(pid) != .SUCCESS) return error.ForkFailed;
    if (pid == 0) {
        var stop: Stop = .{ .at = at, .kill = true };
        var hook: f.FaultHook = .{ .context = &stop, .visit = Stop.visit };
        var fault: faultio.State = .{};
        fault.attach(f, &hook);
        _ = step.act.run(Real, dir, faultio.link(&fault)) catch linux.exit_group(2);
        linux.exit_group(0);
    }
    var status: u32 = 0;
    while (true) switch (linux.errno(linux.waitpid(@intCast(pid), &status, 0))) {
        .SUCCESS => break,
        .INTR => continue,
        else => return error.WaitFailed,
    };
    if (linux.W.IFSIGNALED(status) and linux.W.TERMSIG(status) == .KILL) return true;
    if (linux.W.IFEXITED(status) and linux.W.EXITSTATUS(status) == 0) return false;
    return error.ChildFailed;
}

test "RU-07 store: SIGKILL at every write leaves the old state or the new one, whole" {
    if (builtin.os.tag != .linux) return error.SkipZigTest;
    var kills: usize = 0;
    for (try steps()) |step| {
        var at: usize = 0;
        while (true) : (at += 1) {
            var tmp = t.tmpDir(.{});
            defer tmp.cleanup();
            try step.copy(tmp.dir);
            const killed = try killedAt(step, tmp.dir, at);
            const found = try believed(tmp.dir);
            const answer = try step.finish(tmp.dir);
            // What the call says is true: it wrote, or everything was there.
            try t.expectEqual(std.mem.eql(u8, found, step.new), answer == .unchanged);
            if (answer == .written) try t.expectEqualStrings(step.old, found);
            if (!killed) {
                try t.expectEqual(.unchanged, answer);
                break;
            }
            kills += 1;
        }
    }
    try t.expectEqual(points, kills);
}

test "RU-07 store: an error at every write: the old state, or OutcomeUnknown" {
    var errors: usize = 0;
    for (try steps()) |step| {
        var at: usize = 0;
        while (true) : (at += 1) {
            var tmp = t.tmpDir(.{});
            defer tmp.cleanup();
            try step.copy(tmp.dir);
            var stop: Stop = .{ .at = at, .kill = false };
            var hook: f.FaultHook = .{ .context = &stop, .visit = Stop.visit };
            var fault: faultio.State = .{};
            fault.attach(f, &hook);
            const result = step.act.run(Real, tmp.dir, faultio.link(&fault));
            const found = try believed(tmp.dir);
            if (stop.point == null) {
                try t.expectEqual(.written, try result);
                break;
            }
            errors += 1;
            const unknown = stop.point == .metadata_rename or stop.point == .publication_sync or stop.point == .intent_directory_sync;
            if (result) |_| return error.TestUnexpectedResult else |err| try t.expectEqual(unknown, err == error.OutcomeUnknown);
            if (!unknown or !std.mem.eql(u8, found, step.new)) try t.expectEqualStrings(step.old, found);
            _ = try step.finish(tmp.dir);
        }
    }
    try t.expectEqual(points, errors);
}

// ---------------------------------------------------------------------------------------------
// Damage

fn expectRefused(want: anyerror, dir: Io.Dir) !void {
    if (Real.load(t.allocator, io, dir, store_id, .{})) |loaded| {
        var state = loaded;
        state.deinit();
        return error.DamageAccepted;
    } else |err| try t.expectEqual(want, err);
}

/// All four kinds of file: PIN, TABLE-9 (handover), TABLE (10), HEAD-atlas (42).
fn full(dir: Io.Dir, s: Seeds) !void {
    try fresh(dir);
    try seed(dir, &.{ .{ .pin = s.pin }, .{ .table = s.nine }, .{ .table = s.ten }, .{ .head = s.head42 } });
}
const Named = struct { name: []const u8, kind: f.Kind, damaged: anyerror };
const four = [_]Named{
    .{ .name = "PIN", .kind = f.Kind.replica_pin, .damaged = error.PinDamaged },
    .{ .name = "TABLE", .kind = f.Kind.replica_table, .damaged = error.TableDamaged },
    .{ .name = "TABLE-0000000000000009", .kind = f.Kind.replica_table, .damaged = error.HandoverDamaged },
    .{ .name = "HEAD-atlas", .kind = f.Kind.replica_head, .damaged = error.HeadDamaged },
};

test "RU-07 store: every changed byte and every cut length of the four files is refused by name" {
    const s: Seeds = try .init();
    var tmp = t.tmpDir(.{});
    defer tmp.cleanup();
    try full(tmp.dir, s);
    const good = try believed(tmp.dir);
    const dir = try openReplica(tmp.dir);
    defer dir.close(io);
    for (four) |file| {
        const whole = try readFile(dir, file.name);
        const bytes = try fx.arena().dupe(u8, whole);
        for (0..whole.len) |i| {
            // The envelope says its version in bytes 8 and 9.
            const want = if (i == 8 or i == 9) error.UnsupportedVersion else file.damaged;
            for ([_]u8{ 0x01, 0x80, 0xff }) |change| {
                bytes[i] = whole[i] ^ change;
                try writeFile(dir, file.name, bytes);
                try expectRefused(want, tmp.dir);
            }
            bytes[i] = whole[i];
            try writeFile(dir, file.name, whole[0..i]);
            try expectRefused(file.damaged, tmp.dir);
        }
        try writeFile(dir, file.name, try std.mem.concat(fx.arena(), u8, &.{ whole, "\x00" }));
        try expectRefused(file.damaged, tmp.dir);
        // No write goes over a damaged file.
        try t.expectError(file.damaged, Real.putPin(t.allocator, io, tmp.dir, store_id, s.pin, .{ .replace = true }));
        try t.expectError(file.damaged, Real.putTable(t.allocator, io, tmp.dir, store_id, try tableBytes(11, s.admin2, s.admin2), .{}));
        try t.expectError(file.damaged, Real.putHead(t.allocator, io, tmp.dir, store_id, s.head43, null, .{}));
        try writeFile(dir, file.name, whole);
        try t.expectEqualStrings(good, try believed(tmp.dir));
    }
}

/// `payload` in a true envelope, so that only the content can be refused.
fn seal(kind: f.Kind, payload: []const u8) ![]const u8 {
    return f.encodeEnvelope(fx.arena(), kind, payload);
}
fn changed(bytes: []const u8, from: usize, new: []const u8) ![]const u8 {
    const out = try fx.arena().dupe(u8, bytes);
    @memcpy(out[from..][0..new.len], new);
    return out;
}

test "RU-07 store: a wrong content under a true checksum is refused by name" {
    const s: Seeds = try .init();
    var tmp = t.tmpDir(.{});
    defer tmp.cleanup();
    try full(tmp.dir, s);
    const dir = try openReplica(tmp.dir);
    defer dir.close(io);
    const pin_payload = store_id ++ s.pin.admin_key ++ [_]u8{ 1, 0, 0, 0, 0, 0, 0, 0 };
    const high42 = s.head42[0..codec.head_message_len].* ++ fx.otherS(s.head42[codec.head_message_len..][0..64].*);
    const Case = struct { file: usize, payload: []const u8, want: anyerror, kind: ?f.Kind = null };
    for ([_]Case{
        .{ .file = 0, .payload = pin_payload[0..56], .want = error.PinDamaged },
        .{ .file = 0, .payload = &(pin_payload ++ "\x00".*), .want = error.PinDamaged },
        .{ .file = 0, .payload = try changed(&pin_payload, 0, &other_store), .want = error.WrongStore },
        .{ .file = 0, .payload = try changed(&pin_payload, 16, "\x04"), .want = error.PinDamaged },
        .{ .file = 0, .payload = try changed(&pin_payload, 49, "\x00"), .want = error.PinDamaged },
        .{ .file = 0, .payload = try changed(&pin_payload, 56, "\x01"), .want = error.PinDamaged },
        .{ .file = 0, .payload = &pin_payload, .want = error.PinDamaged, .kind = f.Kind.replica_head },
        .{ .file = 1, .payload = try changed(s.ten, 200, "x"), .want = error.TableDamaged },
        .{ .file = 1, .payload = try changed(s.ten, 16, &other_store), .want = error.WrongStore },
        .{ .file = 1, .payload = s.ten, .want = error.TableDamaged, .kind = f.Kind.format },
        .{ .file = 1, .payload = s.head42, .want = error.TableDamaged },
        // Another handover table without its number, and another one under the number 9.
        .{ .file = 1, .payload = try tableBytes(11, s.admin2, s.admin), .want = error.HandoverMissing },
        .{ .file = 1, .payload = try tableBytes(9, s.admin2, s.admin), .want = error.HandoverDamaged },
        .{ .file = 2, .payload = try tableBytes(8, s.admin, s.admin2), .want = error.HandoverDamaged },
        .{ .file = 2, .payload = try tableBytes(9, s.admin, s.admin), .want = error.HandoverDamaged },
        .{ .file = 3, .payload = try headBytes(try .init("harbor"), "harbor", fx.at(1, "x")), .want = error.HeadDamaged },
        .{ .file = 3, .payload = try changed(s.head42, 98, "\x2b"), .want = error.HeadDamaged },
        .{ .file = 3, .payload = try changed(s.head42, 16, &other_store), .want = error.WrongStore },
        .{ .file = 3, .payload = &high42, .want = error.HeadDamaged },
    }) |case| {
        const file = four[case.file];
        const whole = try readFile(dir, file.name);
        try writeFile(dir, file.name, try seal(case.kind orelse file.kind, case.payload));
        try expectRefused(case.want, tmp.dir);
        try writeFile(dir, file.name, whole);
    }
    try writeFile(dir, "HEAD-nobody", try seal(f.Kind.replica_head, try headBytes(s.atlas, "nobody", fx.at(1, "x"))));
    try expectRefused(error.HeadDamaged, tmp.dir); // no such node in the table
    try dir.deleteFile(io, "HEAD-nobody");
    _ = try believed(tmp.dir);
    // The right files, asked for under another store id.
    try t.expectError(error.WrongStore, Real.load(t.allocator, io, tmp.dir, other_store, .{}));
}

test "RU-07 store: a missing file, a strange name and a link are refused by name" {
    const s: Seeds = try .init();
    var tmp = t.tmpDir(.{});
    defer tmp.cleanup();
    try full(tmp.dir, s);
    const good = try believed(tmp.dir);
    const dir = try openReplica(tmp.dir);
    defer dir.close(io);
    for ([_]struct { name: []const u8, want: anyerror }{
        .{ .name = "PIN", .want = error.PinMissing },
        .{ .name = "TABLE", .want = error.TableMissing },
    }) |case| {
        const whole = try readFile(dir, case.name);
        try dir.deleteFile(io, case.name);
        try expectRefused(case.want, tmp.dir);
        try t.expectError(case.want, Real.putPin(t.allocator, io, tmp.dir, store_id, s.pin, .{ .replace = true }));
        try t.expect(!try exists(dir, case.name));
        // A link is no file, also when it leads to the right bytes.
        try writeFile(tmp.dir, "elsewhere", whole);
        try dir.symLink(io, "../../../elsewhere", case.name, .{});
        try expectRefused(error.UnknownFile, tmp.dir);
        try dir.deleteFile(io, case.name);
        try writeFile(dir, case.name, whole);
    }
    {
        // The table in force is a handover table and its numbered file is gone.
        var small = t.tmpDir(.{});
        defer small.cleanup();
        try fresh(small.dir);
        try seed(small.dir, &.{ .{ .pin = s.pin }, .{ .table = s.nine } });
        const inner = try openReplica(small.dir);
        defer inner.close(io);
        try inner.deleteFile(io, "TABLE-0000000000000009");
        try expectRefused(error.HandoverMissing, small.dir);
    }
    {
        // On case-insensitive volumes, creating "pin" beside "PIN"
        // truncates the real file instead of making an unknown entry.
        const canonical = try readFile(dir, "PIN");
        try dir.deleteFile(io, "PIN");
        try writeFile(dir, "pin", "");
        try expectRefused(error.UnknownFile, tmp.dir);
        try dir.deleteFile(io, "pin");
        try writeFile(dir, "PIN", canonical);
    }
    for ([_][]const u8{ "TABLE-9", "TABLE-0000000000000000", "TABLE-9007199254740992", "TABLE-000000000000_009", "HEAD-", "HEAD-a.b", "HEAD-atlas.next.next", ".next", "NOTES" }) |name| {
        try writeFile(dir, name, "");
        try expectRefused(error.UnknownFile, tmp.dir);
        try dir.deleteFile(io, name);
    }
    try dir.createDir(io, "HEAD-harbor", .default_dir);
    try expectRefused(error.UnknownFile, tmp.dir);
    try dir.deleteDir(io, "HEAD-harbor");
    // What a crash left is not read, whatever is in it.
    for ([_][]const u8{ "PIN.next", "TABLE.next", "TABLE-0000000000000011.next", "HEAD-harbor.next" }) |name| try writeFile(dir, name, "half a fi");
    try t.expectEqualStrings(good, try believed(tmp.dir));

    var linked = t.tmpDir(.{});
    defer linked.cleanup();
    try fresh(linked.dir);
    try linked.dir.createDirPath(io, "real/.rural/replica");
    try linked.dir.symLink(io, "real", ".embedder", .{ .is_directory = true });
    try expectRefused(error.FolderDamaged, linked.dir);
    try t.expectError(error.FolderDamaged, Real.putPin(t.allocator, io, linked.dir, store_id, s.pin, .{}));
}

// ---------------------------------------------------------------------------------------------
// Rules

/// One call on a folder that was opened for this call only, as after closing the store.
fn reopened(tmp: *t.TmpDir, act: Act) !replica.Answer {
    const dir = try tmp.parent_dir.openDir(io, &tmp.sub_path, .{});
    defer dir.close(io);
    return act.run(Real, dir, faultio.none);
}

test "RU-07 store: an older table is refused, also after closing and opening again" {
    const s: Seeds = try .init();
    var tmp = t.tmpDir(.{});
    defer tmp.cleanup();
    try fresh(tmp.dir);
    try t.expectEqual(.written, try reopened(&tmp, .{ .pin = s.pin }));
    try t.expectEqual(.written, try reopened(&tmp, .{ .table = s.eight }));
    try t.expectError(error.TableReplayed, reopened(&tmp, .{ .table = s.seven }));
    try t.expectEqual(.unchanged, try reopened(&tmp, .{ .table = s.eight }));
    var rows = try fx.exampleRows();
    rows[1].classes = 3;
    try t.expectError(error.TableForked, reopened(&tmp, .{ .table = try tableOf(8, s.admin, s.admin, &rows) }));
    // The new administrator's table before the handover, then the two in order.
    try t.expectError(error.AdminKeyUnknown, reopened(&tmp, .{ .table = s.ten }));
    try t.expectEqual(.written, try reopened(&tmp, .{ .table = s.nine }));
    try t.expectEqual(.written, try reopened(&tmp, .{ .table = s.ten }));
    try t.expectError(error.AdminKeyUnknown, reopened(&tmp, .{ .table = s.nine }));
    try t.expectError(error.TableReplayed, reopened(&tmp, .{ .table = try tableBytes(9, s.admin2, s.admin2) }));

    var state = try Real.load(t.allocator, io, tmp.dir, store_id, .{});
    defer state.deinit();
    try t.expectEqualSlices(u8, s.ten, state.table.?.table.bytes);
    try t.expectEqual(1, state.handovers.len); // kept for ever
    try t.expectEqualSlices(u8, s.nine, state.handovers[0].table.bytes);
}

test "RU-07 store: a handover table that a cut kept out of force lets nothing older in" {
    const s: Seeds = try .init();
    for ([_]bool{ false, true }) |held| {
        var tmp = t.tmpDir(.{});
        defer tmp.cleanup();
        try fresh(tmp.dir);
        try seed(tmp.dir, &.{.{ .pin = s.pin }});
        if (held) try seed(tmp.dir, &.{.{ .table = s.seven }});
        const dir = try openReplica(tmp.dir);
        defer dir.close(io);
        try writeFile(dir, "TABLE-0000000000000009", try seal(f.Kind.replica_table, s.nine));
        try t.expectError(error.TableReplayed, reopened(&tmp, .{ .table = s.eight }));
        try t.expectError(error.TableForked, reopened(&tmp, .{ .table = try tableBytes(9, s.admin, s.admin) }));
        try t.expectEqual(.written, try reopened(&tmp, .{ .table = s.nine }));
        try t.expectEqual(.written, try reopened(&tmp, .{ .table = s.ten }));
    }
}

test "RU-07 store: the pin: floor, another key, replace" {
    const s: Seeds = try .init();
    var tmp = t.tmpDir(.{});
    defer tmp.cleanup();
    try fresh(tmp.dir);
    const eight: check.Pin = .{ .admin_key = s.admin.key, .floor = 8 };
    try t.expectError(error.Malformed, reopened(&tmp, .{ .pin = .{ .admin_key = s.admin.key, .floor = 0 } }));
    try t.expectError(error.Malformed, reopened(&tmp, .{ .pin = .{ .admin_key = s.admin.key, .floor = codec.max_sequence + 1 } }));
    try t.expectError(error.KeyInvalid, reopened(&tmp, .{ .pin = .{ .admin_key = @splat(0), .floor = 1 } }));
    try t.expectError(error.Malformed, Real.putPin(t.allocator, io, tmp.dir, @splat(0), eight, .{}));
    try t.expect(!try exists(tmp.dir, ".embedder"));
    try t.expectEqual(.written, try reopened(&tmp, .{ .pin = eight }));
    try t.expectEqual(.unchanged, try reopened(&tmp, .{ .pin = eight }));
    try t.expectError(error.TableReplayed, reopened(&tmp, .{ .table = s.seven }));
    try t.expectError(error.PinDiffers, reopened(&tmp, .{ .pin = s.pin }));
    try t.expectError(error.PinDiffers, reopened(&tmp, .{ .pin = .{ .admin_key = s.admin2.key, .floor = 8 } }));
    try t.expectError(error.WrongStore, Real.putPin(t.allocator, io, tmp.dir, other_store, eight, .{ .replace = true }));
    try t.expectEqual(.written, try reopened(&tmp, .{ .table = s.eight }));
    // The administrator key is lost: a new one, with a floor above every version in use.
    try t.expectEqual(.written, try reopened(&tmp, .{ .repin = .{ .admin_key = s.admin2.key, .floor = 10 } }));
    try t.expectError(error.AdminKeyUnknown, reopened(&tmp, .{ .table = s.nine }));
    try t.expectEqual(.written, try reopened(&tmp, .{ .table = s.ten }));
}

test "RU-07 store: heads: only a newer one is written, a fork is refused, a new key starts again" {
    const s: Seeds = try .init();
    var tmp = t.tmpDir(.{});
    defer tmp.cleanup();
    try fresh(tmp.dir);
    try seed(tmp.dir, &.{ .{ .pin = s.pin }, .{ .table = &fx.example_table }, .{ .head = s.head43 } });
    const before = try believed(tmp.dir);
    try t.expectEqual(.unchanged, try reopened(&tmp, .{ .head = s.head42 }));
    try t.expectEqual(.unchanged, try reopened(&tmp, .{ .head = s.head43 }));
    try t.expectError(error.HeadForked, reopened(&tmp, .{ .head = try headBytes(s.atlas, "atlas", fx.at(43, "another row 43")) }));
    const next = try headBytes(s.atlas, "atlas", fx.at(44, "row 44"));
    try t.expectError(error.HeadConflict, Real.putHead(t.allocator, io, tmp.dir, store_id, next, fx.at(44, "own row 44"), .{}));
    try t.expectError(error.KeyNotEnrolled, reopened(&tmp, .{ .head = try headBytes(try .init("stranger"), "atlas", fx.at(44, "row 44")) }));
    try t.expectError(error.NodeRetired, reopened(&tmp, .{ .head = try headBytes(try .init("old-mac"), "old-mac", fx.at(18, "x")) }));
    try t.expectError(error.Malformed, reopened(&tmp, .{ .head = s.head42[0..203] }));
    try t.expectEqualStrings(before, try believed(tmp.dir));

    // The key of atlas was stolen and is taken out: its head at 43 counts for nothing.
    var rows = try fx.exampleRows();
    rows[0].key = s.atlas2.key;
    try t.expectEqual(.written, try reopened(&tmp, .{ .table = try tableOf(8, s.admin, s.admin, &rows) }));
    {
        var state = try Real.load(t.allocator, io, tmp.dir, store_id, .{});
        defer state.deinit();
        try t.expectEqual(1, state.heads.len);
        try t.expect(state.keptHead(fx.name("atlas")) == null);
    }
    try t.expectError(error.KeyNotEnrolled, reopened(&tmp, .{ .head = next }));
    const true42 = try headBytes(s.atlas2, "atlas", fx.at(42, fx.row42));
    try t.expectEqual(.written, try reopened(&tmp, .{ .head = true42 }));
    var state = try Real.load(t.allocator, io, tmp.dir, store_id, .{});
    defer state.deinit();
    try t.expectEqualSlices(u8, true42, state.keptHead(fx.name("atlas")).?.bytes);
    try t.expect(state.keptHead(fx.name("harbor")) == null);
}

test "RU-07 store: names of the files" {
    var buffer: [File.max_name]u8 = undefined;
    const longest = fx.name("abcdefghijklmnopqrstuvwxyz-_0189");
    for ([_]File{ .pin, .table, .{ .handover = 1 }, .{ .handover = codec.max_sequence }, .{ .head = longest } }, [_][]const u8{ "PIN", "TABLE", "TABLE-0000000000000001", "TABLE-9007199254740991", "HEAD-abcdefghijklmnopqrstuvwxyz-_0189" }) |file, name| {
        try t.expectEqualStrings(name, file.text(&buffer));
        try t.expectEqualDeep(file, File.parse(name).?);
    }
}

// ---------------------------------------------------------------------------------------------
// The pin in FORMAT

test "RU-07 store: FORMAT of a pinned store: version 3, the same payload, refused by every other reader" {
    const a = fx.arena();
    const pair: f.Address = .{ 0x12, 32 } ++ fx.sha("page") ++ .{ 0, 0 };
    for ([_]f.Format{ identity, .{ .store_id = store_id, .node = "local", .rosetta = pair, .decoder = pair } }) |plain| {
        var pinned = plain;
        pinned.pinned = true;
        const two = try f.encodeFormat(a, plain);
        const three = try f.encodeFormat(a, pinned);
        try t.expectEqualSlices(u8, try f.encodeEnvelope(a, .format, two[16 .. two.len - 32]), two);
        // Byte 8 is the low byte of the version, the last 32 are the checksum.
        try t.expectEqual(3, three[8]);
        try t.expectEqualSlices(u8, two[0..8], three[0..8]);
        try t.expectEqualSlices(u8, two[9 .. two.len - 32], three[9 .. three.len - 32]);
        try t.expectEqualDeep(plain, try f.decodeMarker(a, two));
        try t.expectEqualDeep(plain, try f.decodeFormat(a, two));
        try t.expectEqualDeep(pinned, try f.decodeMarker(a, three));
        try t.expectError(error.UnsupportedVersion, f.decodeFormat(a, three));
        try t.expectError(error.UnsupportedVersion, f.decodeEnvelope(three, .format));
        for (0..three.len) |i| {
            const bad = try changed(three, i, &.{three[i] ^ 0x80});
            try t.expectError(if (i == 8 or i == 9) error.UnsupportedVersion else error.Corrupt, f.decodeMarker(a, bad));
        }
        // A changed version alone does not make one out of the other.
        try t.expectError(error.Corrupt, f.decodeMarker(a, try changed(two, 8, "\x03")));
        try t.expectError(error.Corrupt, f.decodeMarker(a, try changed(three, 8, "\x02")));

        var tmp = t.tmpDir(.{});
        defer tmp.cleanup();
        try writeFile(tmp.dir, "FORMAT", two);
        const mode = (try tmp.dir.statFile(io, "FORMAT", .{})).permissions;
        try seed(tmp.dir, &.{.{ .pin = (try Seeds.init()).pin }});
        try t.expectEqual(mode, (try tmp.dir.statFile(io, "FORMAT", .{})).permissions);
        try t.expectEqualSlices(u8, three, try readFile(tmp.dir, "FORMAT"));
        try t.expect(!try exists(tmp.dir, "FORMAT.next"));
    }
}

test "RU-07 store: a pin that a cut kept out of FORMAT is not in force, and the same call finishes it" {
    const s: Seeds = try .init();
    var tmp = t.tmpDir(.{});
    defer tmp.cleanup();
    try fresh(tmp.dir);
    const two = try readFile(tmp.dir, "FORMAT");
    try seed(tmp.dir, &.{.{ .pin = s.pin }});
    const three = try readFile(tmp.dir, "FORMAT");
    try writeFile(tmp.dir, "FORMAT", two);
    try t.expectEqualStrings("", try believed(tmp.dir));
    // So no table can be there before FORMAT says that the store is pinned.
    try t.expectError(error.NoPin, reopened(&tmp, .{ .table = s.seven }));
    try t.expectError(error.NoTable, reopened(&tmp, .{ .head = s.head42 }));
    const other: check.Pin = .{ .admin_key = s.admin2.key, .floor = 1 };
    try t.expectError(error.PinDiffers, reopened(&tmp, .{ .pin = other }));
    try t.expectEqualSlices(u8, two, try readFile(tmp.dir, "FORMAT"));
    try t.expectEqual(.written, try reopened(&tmp, .{ .pin = s.pin }));
    try t.expectEqualSlices(u8, three, try readFile(tmp.dir, "FORMAT"));
    try t.expectEqual(.unchanged, try reopened(&tmp, .{ .pin = s.pin }));

    try writeFile(tmp.dir, "FORMAT", two);
    try t.expectEqual(.written, try reopened(&tmp, .{ .repin = other }));
    try t.expectError(error.AdminKeyUnknown, reopened(&tmp, .{ .table = s.seven }));
}

test "RU-07 store: a pinned store without its folder is PinMissing, and the operator can pin it again" {
    const s: Seeds = try .init();
    var tmp = t.tmpDir(.{});
    defer tmp.cleanup();
    for ([_]bool{ false, true }) |empty_folder| {
        try full(tmp.dir, s);
        try tmp.dir.deleteTree(io, ".embedder");
        if (empty_folder) try tmp.dir.createDirPath(io, replica.folder_path);
        try expectRefused(error.PinMissing, tmp.dir);
        try t.expectError(error.PinMissing, reopened(&tmp, .{ .pin = s.pin }));
        try t.expectError(error.PinMissing, reopened(&tmp, .{ .table = s.seven }));
        try t.expectError(error.PinMissing, reopened(&tmp, .{ .head = s.head42 }));
        try expectRefused(error.PinMissing, tmp.dir);
        try t.expectEqual(.written, try reopened(&tmp, .{ .repin = .{ .admin_key = s.admin.key, .floor = 8 } }));
        try t.expectError(error.TableReplayed, reopened(&tmp, .{ .table = s.seven }));
        try t.expectEqual(.written, try reopened(&tmp, .{ .table = s.eight }));
        try tmp.dir.deleteTree(io, ".embedder");
    }
}

test "RU-07 store: outside the tests nothing can pin a store, and rebind does not take a pin away" {
    // `putPin` does not compile in a program. The third part of sitting 3 takes this line out when
    // the checker, rebind and the copies know a pinned store.
    const source = @embedFile("replica_store.zig");
    const start = std.mem.indexOf(u8, source, "pub fn putPin(").?;
    const first = std.mem.indexOfScalarPos(u8, source, start, '\n').? + 1;
    try t.expect(std.mem.startsWith(u8, std.mem.trimStart(u8, source[first..], " "), "if (!builtin.is_test) @compileError("));
    // The only other way to version 3 is `encodeFormat` with the field set.
    try t.expectEqual(1, std.mem.count(u8, source, "pinned = true"));
    // Keep every input visible to the functional suite's dependency check.
    for ([_][]const u8{
        @embedFile("receipt_log.zig"),
        @embedFile("grove_commit.zig"),
        @embedFile("grove_fsck.zig"),
        @embedFile("grove_maintenance.zig"),
        @embedFile("grove_rebind.zig"),
        @embedFile("grove_recovery.zig"),
        @embedFile("grove_upgrade.zig"),
    }) |other| {
        try t.expect(std.mem.indexOf(u8, other, "pinned = true") == null);
    }

    const s: Seeds = try .init();
    var tmp = t.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();
    try logStore(tmp.dir);
    try tmp.dir.createDir(io, "arena", .default_dir);
    try writeFile(tmp.dir, "LOCK", "");
    try seed(tmp.dir, &.{ .{ .pin = s.pin }, .{ .table = s.seven } });
    const before = try listing(tmp.dir);
    try t.expectError(error.UnsupportedVersion, @import("grove_rebind.zig").Rebind(f).run(t.allocator, io, tmp.dir, "other", 0, .{}));
    try t.expectEqualStrings(before, try listing(tmp.dir));
}

// ---------------------------------------------------------------------------------------------
// The import

const Log = receipts.Format2(f);
const Receipt = receipts.Receipt;

/// A store with an empty log of its own node.
fn logStore(dir: Io.Dir) !void {
    try fresh(dir);
    try dir.createDirPath(io, "log/local");
    try writeFile(dir, "log/heads.bin", &f.legacyRefusalSentinel());
    try writeFile(dir, "log/local/COMMIT.A", try f.encodeCommitSlot(fx.arena(), .{ .store_id = store_id, .node = "local", .generation = 1, .head = .{}, .index = .{} }));
}
fn openLog(comptime L: type, dir: Io.Dir) !L {
    return L.open(t.allocator, io, dir, identity, .{});
}
/// `n` true records of `node` after `before`. Another body makes another history.
fn chain(node: []const u8, before: []const Receipt, n: usize, body: []const u8) ![]const Receipt {
    const all = try fx.arena().alloc(Receipt, before.len + n);
    @memcpy(all[0..before.len], before);
    for (all[before.len..], before.len..) |*r, i| {
        const prev = if (i == 0) receipts.genesis else all[i - 1].hash;
        r.* = .{ .seq = i + 1, .prev = prev, .hash = try receipts.v1.chainHash(fx.arena(), node, i + 1, prev, "t", time, body), .kind = "t", .at = time, .body = body };
    }
    return all;
}
const time = "2026-12-26T00:00:00Z";
fn endOf(rs: []const Receipt) codec.Position {
    return if (rs.len == 0) .empty else .{ .seq = rs[rs.len - 1].seq, .hash = rs[rs.len - 1].hash };
}

/// Every name and byte under `dir`.
fn listing(dir: Io.Dir) ![]const u8 {
    const a = fx.arena();
    var lines: std.ArrayList([]const u8) = .empty;
    var walker = try dir.walk(t.allocator);
    defer walker.deinit();
    while (try walker.next(io)) |entry| {
        const bytes = if (entry.kind == .file) try readFile(dir, entry.path) else "";
        try lines.append(a, try std.fmt.allocPrint(a, "{s} {t} {x}\n", .{ entry.path, entry.kind, bytes }));
    }
    std.mem.sort([]const u8, lines.items, {}, struct {
        fn before(_: void, x: []const u8, y: []const u8) bool {
            return std.mem.lessThan(u8, x, y);
        }
    }.before);
    return std.mem.concat(a, u8, lines.items);
}

const Slice = struct { want: anyerror, node: []const u8 = "atlas", records: []const Receipt, head: ?[]const u8 };

/// Each slice is refused by its name and no byte of the store changes.
fn refuseAll(comptime L: type, dir: Io.Dir, log: *L, slices: []const Slice) !void {
    const before = try listing(dir);
    for (slices, 0..) |slice, i| {
        errdefer std.debug.print("slice {d}, {t}\n", .{ i, slice.want });
        try t.expectError(slice.want, log.importProven(slice.node, slice.records, slice.head));
        if (!std.mem.eql(u8, before, try listing(dir))) return error.RefusedAndWritten;
    }
}

test "RU-07 import: a forged slice, one short of its head and one beyond it change no byte" {
    const s: Seeds = try .init();
    const harbor = try Id.init("harbor");
    const rows = try chain("atlas", &.{}, 5, "{}");
    // The same first two records, then what atlas never wrote; every hash is right.
    const forged = try chain("atlas", rows[0..2], 3, "{\"forged\":1}");
    const head4 = try headBytes(s.atlas, "atlas", endOf(rows[0..4]));
    const head5 = try headBytes(s.atlas, "atlas", endOf(rows));
    const slices = [_]Slice{
        .{ .want = error.HeadMismatch, .records = forged, .head = head5 },
        .{ .want = error.HeadNotReached, .records = rows[0..4], .head = head5 },
        .{ .want = error.HeadNotReached, .records = &.{}, .head = head5 },
        .{ .want = error.BeyondSignedHead, .records = rows, .head = head4 },
        .{ .want = error.SourceNotProven, .records = rows, .head = null },
        // A true head of somebody else, a head by a key in no row or in another one, a bad one.
        .{ .want = error.SourceNotProven, .records = rows, .head = try headBytes(harbor, "harbor", endOf(rows)) },
        .{ .want = error.KeyNotEnrolled, .records = forged, .head = try headBytes(try .init("stranger"), "atlas", endOf(forged)) },
        .{ .want = error.KeyOfAnotherNode, .records = forged, .head = try headBytes(harbor, "atlas", endOf(forged)) },
        .{ .want = error.BadSignature, .records = forged, .head = try changed(head5, 106, &endOf(forged).hash) },
        .{ .want = error.Malformed, .records = rows, .head = head5[0..203] },
        .{ .want = error.ChainBroken, .records = rows[1..], .head = head5 },
        .{ .want = error.NodeNotEnrolled, .node = "nobody", .records = try chain("nobody", &.{}, 1, "{}"), .head = try headBytes(s.atlas, "nobody", endOf(rows)) },
        .{ .want = error.OwnLog, .node = "local", .records = try chain("local", &.{}, 1, "{}"), .head = null },
    };
    var tmp = t.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();
    try logStore(tmp.dir);
    try seed(tmp.dir, &.{ .{ .pin = s.pin }, .{ .table = s.seven } });
    var log = try openLog(Log, tmp.dir);
    defer log.close();
    const before = try listing(tmp.dir);
    try refuseAll(Log, tmp.dir, &log, &slices);
    // The import of ABI 1.8, whatever it brings.
    for ([_][]const Receipt{ rows, forged, &.{} }) |records| try t.expectError(error.SourceNotProven, log.importSegment("atlas", records));
    try t.expectError(error.OwnLog, log.importSegment("local", &.{}));
    try t.expectEqualStrings(before, try listing(tmp.dir));
    try t.expectEqual(0, log.head("atlas"));

    // The true slice: the rows, the mark of a follower and the head, in any order and with repeats.
    try t.expectEqual(4, try log.importProven("atlas", &.{ rows[3], rows[1], rows[0], rows[1], rows[2] }, head4));
    try t.expect(try receipts.followerMarked(io, tmp.dir, "atlas"));
    try t.expectEqualSlices(u8, head4, (try keptHead(tmp.dir, "atlas")).?);
    try t.expectEqual(5, try log.importProven("atlas", rows[2..], head5));
    try t.expectEqualSlices(u8, head5, (try keptHead(tmp.dir, "atlas")).?);
    const whole = try listing(tmp.dir);
    try t.expectEqual(5, try log.importProven("atlas", rows, head5));
    try t.expectEqual(5, try log.importProven("atlas", rows[0..4], head4)); // known, and older
    try t.expectEqualStrings(whole, try listing(tmp.dir));

    // Against rows and a head that are here, also when atlas itself signed two histories.
    const longer = try chain("atlas", forged, 1, "{}");
    try refuseAll(Log, tmp.dir, &log, &.{
        .{ .want = error.HeadForked, .records = forged, .head = try headBytes(s.atlas, "atlas", endOf(forged)) },
        .{ .want = error.HeadConflict, .records = forged[0..4], .head = try headBytes(s.atlas, "atlas", endOf(forged[0..4])) },
        .{ .want = error.ChainBroken, .records = longer, .head = try headBytes(s.atlas, "atlas", endOf(longer)) },
        .{ .want = error.ChainBroken, .records = longer[5..], .head = try headBytes(s.atlas, "atlas", endOf(longer)) },
        .{ .want = error.SourceNotProven, .records = rows, .head = null },
    });
    // The own log goes on, and all of it is there after opening again.
    receipts.freeReceipt(t.allocator, try log.append("local", "t", time, "{}"));
    var again = try openLog(Log, tmp.dir);
    defer again.close();
    try t.expectEqual(5, again.head("atlas"));
    try t.expectEqual(1, again.head("local"));
}

fn keptHead(dir: Io.Dir, node: []const u8) !?[]const u8 {
    var state = try Real.load(t.allocator, io, dir, store_id, .{});
    defer state.deinit();
    return if (state.keptHead(fx.name(node))) |kept| try fx.arena().dupe(u8, kept.bytes) else null;
}

test "RU-07 import: the refusal test sees a check that comes after the commit" {
    const s: Seeds = try .init();
    const Late = receipts.Format2Variant(f, .check_after_commit);
    var tmp = t.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();
    try logStore(tmp.dir);
    try seed(tmp.dir, &.{ .{ .pin = s.pin }, .{ .table = s.seven } });
    var log = try openLog(Late, tmp.dir);
    defer log.close();
    const rows = try chain("atlas", &.{}, 5, "{}");
    const forged = try chain("atlas", rows[0..2], 3, "{\"forged\":1}");
    const head = try headBytes(s.atlas, "atlas", endOf(rows));
    // The forged rows are the store's own by then, so the refusal has another name too.
    try t.expectError(error.RefusedAndWritten, refuseAll(Late, tmp.dir, &log, &.{.{ .want = error.HeadConflict, .records = forged, .head = head }}));
    try t.expectEqual(5, log.head("atlas"));
}

test "RU-07 import: a table change between two imports counts at once, also the retirement" {
    const s: Seeds = try .init();
    const rows = try chain("atlas", &.{}, 7, "{}");
    var tmp = t.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();
    try logStore(tmp.dir);
    try seed(tmp.dir, &.{.{ .pin = s.pin }});
    // One handle from beginning to end.
    var log = try openLog(Log, tmp.dir);
    defer log.close();
    const old2 = try headBytes(s.atlas, "atlas", endOf(rows[0..2]));
    try refuseAll(Log, tmp.dir, &log, &.{.{ .want = error.NoTable, .records = rows[0..2], .head = old2 }});
    try seed(tmp.dir, &.{.{ .table = s.seven }});
    try t.expectEqual(2, try log.importProven("atlas", rows[0..2], old2));

    // The key of atlas was stolen and is taken out.
    var table = (try fx.exampleRows())[0..2].*;
    table[0].key = s.atlas2.key;
    try seed(tmp.dir, &.{.{ .table = try tableOf(8, s.admin, s.admin, &table) }});
    try refuseAll(Log, tmp.dir, &log, &.{.{ .want = error.KeyNotEnrolled, .records = rows[2..4], .head = try headBytes(s.atlas, "atlas", endOf(rows[0..4])) }});
    try t.expectEqual(4, try log.importProven("atlas", rows[2..4], try headBytes(s.atlas2, "atlas", endOf(rows[0..4]))));

    // atlas is retired at 6. Only the head in its row counts, whoever brings the rows.
    table[0].closing = try fx.closingOf(s.atlas2, "atlas", endOf(rows[0..6]));
    try seed(tmp.dir, &.{.{ .table = try tableOf(9, s.admin, s.admin, &table) }});
    const head7 = try headBytes(s.atlas2, "atlas", endOf(rows));
    try refuseAll(Log, tmp.dir, &log, &.{
        .{ .want = error.BeyondSignedHead, .records = rows[4..], .head = head7 },
        .{ .want = error.HeadNotReached, .records = rows[4..5], .head = null },
        .{ .want = error.HeadMismatch, .records = (try chain("atlas", rows[0..5], 1, "{\"forged\":1}"))[4..], .head = null },
    });
    try t.expectError(error.SourceNotProven, log.importSegment("atlas", rows[4..6]));
    try t.expectEqual(6, try log.importProven("atlas", rows[4..6], null));
    try t.expectEqual(6, try log.importProven("atlas", rows[4..6], head7)); // nothing new, no head kept
    try t.expect(try keptHead(tmp.dir, "atlas") == null);
}

test "RU-07 import: a missing or damaged file refuses the import by name, and the own log stays usable" {
    const s: Seeds = try .init();
    const rows = try chain("atlas", &.{}, 3, "{}");
    const head2 = try headBytes(s.atlas, "atlas", endOf(rows[0..2]));
    const head3 = try headBytes(s.atlas, "atlas", endOf(rows));
    const Damage = struct { file: []const u8, bytes: ?[]const u8, want: anyerror };
    for ([_]Damage{
        .{ .file = "TABLE", .bytes = null, .want = error.TableMissing },
        .{ .file = "TABLE", .bytes = "", .want = error.TableDamaged },
        .{ .file = "TABLE", .bytes = try seal(f.Kind.replica_table, try changed(s.seven, 200, "x")), .want = error.TableDamaged },
        .{ .file = "PIN", .bytes = null, .want = error.PinMissing },
        .{ .file = "PIN", .bytes = "x", .want = error.PinDamaged },
        .{ .file = "HEAD-atlas", .bytes = "x", .want = error.HeadDamaged },
        .{ .file = "NOTES", .bytes = "x", .want = error.UnknownFile },
    }) |damage| {
        var tmp = t.tmpDir(.{ .iterate = true });
        defer tmp.cleanup();
        try logStore(tmp.dir);
        try seed(tmp.dir, &.{ .{ .pin = s.pin }, .{ .table = s.seven } });
        var log = try openLog(Log, tmp.dir);
        defer log.close();
        try t.expectEqual(2, try log.importProven("atlas", rows[0..2], head2));
        {
            const dir = try openReplica(tmp.dir);
            defer dir.close(io);
            if (damage.bytes) |bytes| try writeFile(dir, damage.file, bytes) else try dir.deleteFile(io, damage.file);
        }
        try refuseAll(Log, tmp.dir, &log, &.{.{ .want = damage.want, .records = rows, .head = head3 }});
        try t.expectError(error.SourceNotProven, log.importSegment("atlas", rows));
        // The owner is not locked out: append, read, close and open.
        receipts.freeReceipt(t.allocator, try log.append("local", "t", time, "{}"));
        var again = try openLog(Log, tmp.dir);
        defer again.close();
        try t.expectEqual(1, again.head("local"));
        const read = try again.read(t.allocator, "atlas", 1, 10);
        defer receipts.freeReceipts(t.allocator, read);
        try t.expectEqual(2, read.len);
        try refuseAll(Log, tmp.dir, &again, &.{.{ .want = damage.want, .records = rows, .head = head3 }});
    }
    // The whole folder is gone. Before version 3 of FORMAT such a store looked unpinned.
    var tmp = t.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();
    try logStore(tmp.dir);
    try seed(tmp.dir, &.{ .{ .pin = s.pin }, .{ .table = s.seven } });
    try tmp.dir.deleteTree(io, ".embedder");
    var log = try openLog(Log, tmp.dir);
    defer log.close();
    try refuseAll(Log, tmp.dir, &log, &.{.{ .want = error.PinMissing, .records = rows, .head = head3 }});
    try t.expectError(error.SourceNotProven, log.importSegment("atlas", rows));
}

test "RU-07 import: a pinned store with a torn tail recovers, stays pinned and refuses the plain import" {
    const s: Seeds = try .init();
    const rows = try chain("atlas", &.{}, 2, "{}");
    var tmp = t.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();
    try logStore(tmp.dir);
    try seed(tmp.dir, &.{ .{ .pin = s.pin }, .{ .table = s.seven } });
    {
        var log = try openLog(Log, tmp.dir);
        defer log.close();
        receipts.freeReceipt(t.allocator, try log.append("local", "t", time, "{}"));
    }
    const segment = "log/local/seg-000001.log";
    try writeFile(tmp.dir, segment, try std.mem.concat(fx.arena(), u8, &.{ try readFile(tmp.dir, segment), "torn" }));
    try t.expectError(error.RecoveryRequired, openLog(Log, tmp.dir));
    var recovery: receipts.Recovery2(f) = .{ .a = t.allocator, .io = io, .store = tmp.dir, .expected = identity, .fence = .writer_and_txlog_held };
    var log = try recovery.recoverAndOpen();
    defer log.close();
    try t.expectEqual(2, log.head("local")); // the row and the report of the repair
    try t.expectError(error.SourceNotProven, log.importSegment("atlas", rows));
    try t.expectEqual(2, try log.importProven("atlas", rows, try headBytes(s.atlas, "atlas", endOf(rows))));
}

test "RU-07 import: a store that is pinned while a handle is open refuses the plain import at once" {
    const s: Seeds = try .init();
    const rows = try chain("atlas", &.{}, 3, "{}");
    var tmp = t.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();
    try logStore(tmp.dir);
    var log = try openLog(Log, tmp.dir);
    defer log.close();
    try t.expectError(error.NoPin, log.importProven("atlas", rows, try headBytes(s.atlas, "atlas", endOf(rows))));
    try t.expectEqual(1, try log.importSegment("atlas", rows[0..1]));
    try seed(tmp.dir, &.{.{ .pin = s.pin }});
    const before = try listing(tmp.dir);
    try t.expectError(error.SourceNotProven, log.importSegment("atlas", rows));
    try t.expectEqualStrings(before, try listing(tmp.dir));
}

/// Fails the first step of its kind after the rows are committed.
const LateFailure = struct {
    committed: bool = false,
    point: f.FaultPoint,
    action: f.FaultAction,

    fn visit(context: *anyopaque, point: f.FaultPoint, _: u64) f.FaultAction {
        const late: *LateFailure = @ptrCast(@alignCast(context));
        if (point == .acknowledge) late.committed = true;
        return if (late.committed and point == late.point) late.action else .proceed;
    }
};

test "RU-07 import: when the head cannot be kept the handle is fenced, and the same call finishes it" {
    const s: Seeds = try .init();
    const rows = try chain("atlas", &.{}, 3, "{}");
    const head = try headBytes(s.atlas, "atlas", endOf(rows));
    for ([_]LateFailure{
        .{ .point = .metadata_write, .action = .no_space },
        .{ .point = .metadata_rename, .action = .rename_failure },
        .{ .point = .publication_sync, .action = .sync_failure },
        .{ .point = .settled_directory_sync, .action = .sync_failure },
    }) |failure| {
        var tmp = t.tmpDir(.{ .iterate = true });
        defer tmp.cleanup();
        try logStore(tmp.dir);
        try seed(tmp.dir, &.{ .{ .pin = s.pin }, .{ .table = s.seven } });
        {
            var log = try openLog(Log, tmp.dir);
            defer log.close();
            var late = failure;
            const hook: f.FaultHook = .{ .context = &late, .visit = LateFailure.visit };
            log.fault.attach(f, &hook);
            try t.expectError(error.AppendOutcomeUnknown, log.importProven("atlas", rows, head));
            try t.expect(late.committed);
            try t.expectError(error.AppendOutcomeUnknown, log.importProven("atlas", rows, head));
        }
        var log = try openLog(Log, tmp.dir);
        defer log.close();
        try t.expectEqual(3, log.head("atlas"));
        try t.expect(try receipts.followerMarked(io, tmp.dir, "atlas"));
        try t.expectEqual(3, try log.importProven("atlas", rows, head));
        try t.expectEqualSlices(u8, head, (try keptHead(tmp.dir, "atlas")).?);
    }
}

test "RU-07 import: a failed sync before the table is relied on fences the handle, nothing is written" {
    const s: Seeds = try .init();
    const rows = try chain("atlas", &.{}, 1, "{}");
    var tmp = t.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();
    try logStore(tmp.dir);
    try seed(tmp.dir, &.{ .{ .pin = s.pin }, .{ .table = s.seven } });
    var log = try openLog(Log, tmp.dir);
    defer log.close();
    var failure: LateFailure = .{ .committed = true, .point = .directory_sync, .action = .sync_failure };
    const hook: f.FaultHook = .{ .context = &failure, .visit = LateFailure.visit };
    log.fault.attach(f, &hook);
    const head = try headBytes(s.atlas, "atlas", endOf(rows));
    try refuseAll(Log, tmp.dir, &log, &.{ .{ .want = error.InputOutput, .records = rows, .head = head }, .{ .want = error.AppendOutcomeUnknown, .records = rows, .head = head } });
}

// ---------------------------------------------------------------------------------------------
// What must stay as it is

test "RU-07 store: the kinds 1 to 20 read as before, 21 to 23 are new" {
    // SHA-256 over the 20 envelopes one after the other, computed outside this program.
    var all: std.crypto.hash.sha2.Sha256 = .init(.{});
    for (1..21) |code| {
        const kind: f.Kind = @enumFromInt(code);
        const bytes = try seal(kind, "RU-07");
        try t.expectEqualStrings("RU-07", try f.decodeEnvelope(bytes, kind));
        for (21..24) |new| try t.expectError(error.Corrupt, f.decodeEnvelope(bytes, @enumFromInt(new)));
        all.update(bytes);
    }
    try t.expectEqualStrings("90fb74573c460f42a1c72554c2abd685cce3bbfd0b7816495434aa4d40b5049a", &std.fmt.bytesToHex(all.finalResult(), .lower));
    try t.expectEqual(20, f.kind_grammars.len);
    for (f.replica_kind_grammars, 21..) |entry, code| try t.expectEqual(code, @intFromEnum(entry.kind));
}

/// The life of an unpinned store: two own rows, seven of atlas in two imports, one more own row,
/// with a refused slice between them. Returns every byte of it.
fn unpinnedLife(dir: Io.Dir) ![]const u8 {
    const rows = try chain("atlas", &.{}, 7, "{}");
    const other = try chain("atlas", rows[0..2], 3, "{\"forged\":1}");
    {
        var log = try openLog(Log, dir);
        defer log.close();
        for (0..2) |_| receipts.freeReceipt(t.allocator, try log.append("local", "t", time, "{}"));
        try t.expectEqual(5, try log.importSegment("atlas", &.{ rows[1], rows[0], rows[2], rows[4], rows[3], rows[1] }));
        try t.expectError(error.ChainBroken, log.importSegment("atlas", other));
        try t.expectError(error.FollowerNode, log.append("atlas", "t", time, "{}"));
    }
    var log = try openLog(Log, dir);
    defer log.close();
    try t.expectEqual(7, try log.importSegment("atlas", rows[3..]));
    try t.expectEqual(7, try log.importSegment("atlas", &.{}));
    receipts.freeReceipt(t.allocator, try log.append("local", "t", time, "{}"));
    return listing(dir);
}

test "RU-07 store: an unpinned store stays as it is, byte for byte" {
    var plain = t.tmpDir(.{ .iterate = true });
    defer plain.cleanup();
    try logStore(plain.dir);
    const life = try unpinnedLife(plain.dir);
    // The same life under the code before this rule, SHA-256 of the listing.
    try t.expectEqualStrings("340829a4b5a11007cd42360dc6811b66079b7c67ecb7e9d57169dd20ee8a7adc", &std.fmt.bytesToHex(fx.sha(life), .lower));

    // The same with what a cut of the first pin leaves: only those files are more.
    const s: Seeds = try .init();
    var cut = t.tmpDir(.{ .iterate = true });
    defer cut.cleanup();
    try logStore(cut.dir);
    const two = try readFile(cut.dir, "FORMAT");
    try seed(cut.dir, &.{.{ .pin = s.pin }});
    try writeFile(cut.dir, "FORMAT", two);
    const pin_path = replica.folder_path ++ "/PIN";
    const pin = try readFile(cut.dir, pin_path);
    _ = try unpinnedLife(cut.dir);
    try t.expectEqualSlices(u8, pin, try readFile(cut.dir, pin_path));
    try cut.dir.deleteTree(io, replica.folder_path);
    try t.expectEqualStrings(life, try listing(cut.dir));

    // Reading and every refused call write nothing, not even a folder.
    for (0..2) |_| {
        try t.expectEqualStrings("", try believed(plain.dir));
        try t.expectError(error.NoPin, reopened(&plain, .{ .table = s.seven }));
        try t.expectError(error.NoTable, reopened(&plain, .{ .head = s.head42 }));
        try t.expect(!try exists(plain.dir, replica.folder_path));
        try t.expectEqualStrings(life, try listing(plain.dir));
        // Again with the folder that a cut of the first pin leaves.
        try plain.dir.createDirPath(io, replica.folder_path);
        try writeFile(plain.dir, replica.folder_path ++ "/PIN.next", "");
        try t.expectEqualStrings("", try believed(plain.dir));
        try plain.dir.deleteTree(io, replica.folder_path);
    }
}

fn admissionTrust(pin: check.Pin, bytes: []const u8) !check.AdmissionTrust {
    return .{
        .store_id = store_id,
        .pin = pin,
        .current = check.TableStamp.fromTable(try check.tableFromDisk(store_id, bytes)),
    };
}

fn deviceClaim(row: codec.Row) check.DeviceClaim {
    return .{ .node = row.node, .key = row.key, .machine = row.machine };
}

test "RU-07 admission: retained rotation and retirement fence an older restored table" {
    const s: Seeds = try .init();
    const pin: check.Pin = .{ .admin_key = s.admin.key, .floor = 8 };
    var tmp = t.tmpDir(.{});
    defer tmp.cleanup();
    try fresh(tmp.dir);
    try t.expectError(error.NoPin, Real.loadAdmission(t.allocator, io, tmp.dir, try admissionTrust(pin, s.eight), .{}));
    try seed(tmp.dir, &.{ .{ .pin = pin }, .{ .table = s.eight } });
    const old = try save(tmp.dir);
    try t.expectError(error.TableReplayed, reopened(&tmp, .{ .repin = s.pin }));
    try t.expectError(error.TableReplayed, reopened(&tmp, .{ .repin = .{ .admin_key = s.admin2.key, .floor = 8 } }));
    try t.expectEqualDeep(old, try save(tmp.dir));

    var rows = (try fx.exampleRows())[0..2].*;
    rows[1].closing = .{ .at = .empty, .signature = @splat(0) };
    const rotated = try tableOf(9, s.admin, s.admin2, &rows);
    const current = try tableOf(10, s.admin2, s.admin2, &rows);
    try t.expectEqual(.written, try reopened(&tmp, .{ .table = rotated }));
    try t.expectEqual(.written, try reopened(&tmp, .{ .table = current }));
    const trust = try admissionTrust(pin, current);

    const dir = try tmp.parent_dir.openDir(io, &tmp.sub_path, .{});
    defer dir.close(io);
    var approved = try Real.loadAdmission(t.allocator, io, dir, trust, .{});
    defer approved.deinit();
    try t.expectEqual(trust.current, approved.stamp);
    try t.expectError(error.NodeRetired, approved.peerDevices(deviceClaim(rows[0]), deviceClaim(rows[1])));

    const now = try save(dir);
    rows[1].closing = null;
    const reactivate = try tableOf(11, s.admin2, s.admin2, &rows);
    try t.expectError(error.RetiredRowChanged, reopened(&tmp, .{ .table = reactivate }));
    try t.expectEqualDeep(now, try save(dir));

    var restored = t.tmpDir(.{});
    defer restored.cleanup();
    try restore(restored.dir, old);
    try t.expectError(error.TableReplayed, Real.loadAdmission(t.allocator, io, restored.dir, trust, .{}));
    try t.expectEqualDeep(old, try save(restored.dir));
}

test "RU-07 admission: durable handover controls newer publications before TABLE replacement" {
    const s: Seeds = try .init();
    var tmp = t.tmpDir(.{});
    defer tmp.cleanup();
    try fresh(tmp.dir);
    try seed(tmp.dir, &.{ .{ .pin = s.pin }, .{ .table = s.seven } });

    var rows = (try fx.exampleRows())[0..2].*;
    rows[1].closing = .{ .at = .empty, .signature = @splat(0) };
    const pending = try tableOf(9, s.admin, s.admin2, &rows);
    {
        const dir = try openReplica(tmp.dir);
        defer dir.close(io);
        try writeFile(dir, "TABLE-0000000000000009", try seal(f.Kind.replica_table, pending));
    }
    const before = try save(tmp.dir);
    try t.expectError(error.PolicyUnsynchronized, Real.loadAdmission(t.allocator, io, tmp.dir, try admissionTrust(s.pin, s.seven), .{}));
    try t.expectError(error.TableReplayed, reopened(&tmp, .{ .repin = .{ .admin_key = s.admin2.key, .floor = 9 } }));
    try t.expectError(error.AdminKeyUnknown, reopened(&tmp, .{ .table = try tableOf(10, s.admin, s.admin, &rows) }));
    try t.expectError(error.RetiredRowChanged, reopened(&tmp, .{ .table = s.ten }));
    try t.expectEqualDeep(before, try save(tmp.dir));

    const current = try tableOf(10, s.admin2, s.admin2, &rows);
    try t.expectEqual(.written, try reopened(&tmp, .{ .table = current }));
    var approved = try Real.loadAdmission(t.allocator, io, tmp.dir, try admissionTrust(s.pin, current), .{});
    defer approved.deinit();
    try t.expectEqual(10, approved.stamp.version);
    try t.expectEqualSlices(u8, pending, approved.state.handovers[0].table.bytes);
}

test "RU-07 admission: the first pending handover is promoted before a second rotation" {
    const s: Seeds = try .init();
    const admin3 = try Id.init("administrator 3");
    var tmp = t.tmpDir(.{});
    defer tmp.cleanup();
    try fresh(tmp.dir);
    try seed(tmp.dir, &.{.{ .pin = s.pin }});
    {
        const dir = try openReplica(tmp.dir);
        defer dir.close(io);
        try writeFile(dir, "TABLE-0000000000000009", try seal(f.Kind.replica_table, s.nine));
    }
    const before = try save(tmp.dir);
    const second = try tableBytes(10, s.admin2, admin3);
    try t.expectError(error.TableMissing, reopened(&tmp, .{ .table = second }));
    try t.expectEqualDeep(before, try save(tmp.dir));
    try t.expectEqual(.written, try reopened(&tmp, .{ .table = s.nine }));
    try t.expectEqual(.written, try reopened(&tmp, .{ .table = second }));
    var approved = try Real.loadAdmission(t.allocator, io, tmp.dir, try admissionTrust(s.pin, second), .{});
    defer approved.deinit();
    try t.expectEqual(10, approved.stamp.version);
    try t.expectEqual(2, approved.state.handovers.len);
}

test "RU-07 admission: exact signed digest, pinned authority and distinct authenticated devices" {
    const s: Seeds = try .init();
    var tmp = t.tmpDir(.{});
    defer tmp.cleanup();
    try fresh(tmp.dir);
    try seed(tmp.dir, &.{ .{ .pin = s.pin }, .{ .table = s.seven } });
    var rows = (try fx.exampleRows())[0..2].*;

    var trust = try admissionTrust(s.pin, s.seven);
    var initial = try Real.loadAdmission(t.allocator, io, tmp.dir, trust, .{});
    defer initial.deinit();
    try t.expectEqualDeep(rows, try initial.peerDevices(deviceClaim(rows[0]), deviceClaim(rows[1])));
    var wrong_device = deviceClaim(rows[1]);
    wrong_device.machine = rows[0].machine;
    try t.expectError(error.DeviceMismatch, initial.peerDevices(deviceClaim(rows[0]), wrong_device));
    wrong_device = deviceClaim(rows[1]);
    wrong_device.key = rows[0].key;
    try t.expectError(error.KeyNotEnrolled, initial.peerDevices(deviceClaim(rows[0]), wrong_device));
    trust.current.digest[0] ^= 1;
    try t.expectError(error.TableForked, Real.loadAdmission(t.allocator, io, tmp.dir, trust, .{}));
    trust = try admissionTrust(.{ .admin_key = s.admin2.key, .floor = 1 }, s.seven);
    try t.expectError(error.PinDiffers, Real.loadAdmission(t.allocator, io, tmp.dir, trust, .{}));

    rows[1].machine = rows[0].machine;
    const shared = try tableOf(8, s.admin, s.admin, &rows);
    try t.expectEqual(.written, try reopened(&tmp, .{ .table = shared }));
    var approved = try Real.loadAdmission(t.allocator, io, tmp.dir, try admissionTrust(s.pin, shared), .{});
    defer approved.deinit();
    try t.expectError(error.DuplicateDevice, approved.peerDevices(deviceClaim(rows[0]), deviceClaim(rows[1])));

    // A signed table and a correct stamp still require the pinned signer
    // path. Simulate a disk image containing only an unrelated authority.
    const rogue = try tableOf(9, s.admin2, s.admin2, &rows);
    const dir = try openReplica(tmp.dir);
    defer dir.close(io);
    try writeFile(dir, "TABLE", try seal(f.Kind.replica_table, rogue));
    try t.expectError(error.AdminKeyUnknown, Real.loadAdmission(t.allocator, io, tmp.dir, try admissionTrust(s.pin, rogue), .{}));
}
