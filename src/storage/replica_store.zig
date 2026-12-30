//! RU-07 files: the pinned administrator key, the replica table in force, the handover tables
//! and the newest head of each node. They live in
//! `.embedder/.rural/replica/`, one envelope of grove_format.zig each:
//!
//!   PIN                        kind 21   store id [16], administrator key [33], floor u64
//!   TABLE                      kind 22   the table in force
//!   TABLE-<version, 16 digits> kind 22   every handover table, kept for ever
//!   HEAD-<node>                kind 23   the newest head accepted from that node
//!
//! Every file is written as `<name>.next`, synced, renamed, and the folder is synced. A handover
//! table gets its numbered file before it becomes TABLE. So a crash leaves the old state or the
//! new one, never a part. A `.next` file is what a crash left: nobody reads it, and the next
//! write of the same name starts it again.
//!
//! What to believe is decided in replica_check.zig. This file keeps the bytes, and it reads
//! strictly: a damaged file, or one that is missing beside files that need it, is refused by
//! name and never read as "not there".
//!
//! Every call reads the state from disk again, because the held table is the only defence
//! against an old one. The caller holds the writer fence of the store (LOCK) during a write.
//! After `OutcomeUnknown` it must fence its handle, as after any failed sync.
//!
//! FORMAT alone says whether the store is pinned: envelope version 3, put there by `putPin` as its
//! last step. Under version 2 the files here are not in force: a cut of the first pin left them.
//! Under version 3 a missing PIN is damage, and the import of receipt_log.zig asks for proof.
//!
//! `putPin` compiles in tests only. The checker, rebind and the copies do not know version 3 yet
//! (third part of sitting 3): they refuse such a store, and nobody may own one before they do.
const std = @import("std");
const builtin = @import("builtin");
const Io = std.Io;
const codec = @import("replica_codec.zig");
const check = @import("replica_check.zig");
const receipts = @import("receipt_log.zig");
const faultio = @import("grove_fault_io.zig");

pub const folders = [_][]const u8{ receipts.follower_mark_dirs[0], receipts.follower_mark_dirs[1], "replica" };
pub const folder_path = folders[0] ++ "/" ++ folders[1] ++ "/" ++ folders[2];
pub const pin_len = 16 + 33 + 8;
const next_suffix = ".next";

/// The name of one file in the folder.
pub const File = union(enum) {
    pin,
    table,
    handover: u64,
    head: codec.Name,

    pub const max_name = "HEAD-".len + 32;

    pub fn text(file: File, buffer: *[max_name]u8) []const u8 {
        return switch (file) {
            .pin => "PIN",
            .table => "TABLE",
            .handover => |version| std.fmt.bufPrint(buffer, "TABLE-{d:0>16}", .{version}) catch unreachable,
            .head => |node| std.fmt.bufPrint(buffer, "HEAD-{s}", .{node.slice()}) catch unreachable,
        };
    }

    pub fn parse(name: []const u8) ?File {
        if (std.mem.eql(u8, name, "PIN")) return .pin;
        if (std.mem.eql(u8, name, "TABLE")) return .table;
        if (std.mem.startsWith(u8, name, "HEAD-")) return .{ .head = codec.Name.init(name["HEAD-".len..]) catch return null };
        if (!std.mem.startsWith(u8, name, "TABLE-")) return null;
        const digits = name["TABLE-".len..];
        if (digits.len != 16) return null;
        for (digits) |c| if (!std.ascii.isDigit(c)) return null;
        const version = std.fmt.parseInt(u64, digits, 10) catch return null;
        return if (version == 0 or version > codec.max_sequence) null else .{ .handover = version };
    }
};

/// Why the files that are there are not believed.
pub const Refusal = error{
    /// The files belong to another store.
    WrongStore,
    /// An envelope of a later program.
    UnsupportedVersion,
    PinDamaged,
    TableDamaged,
    HandoverDamaged,
    HeadDamaged,
    /// Files that only a pinned store has, or a FORMAT of version 3, but no PIN.
    PinMissing,
    /// Heads or several handover tables, but no TABLE.
    TableMissing,
    /// The table in force is a handover table without its numbered file.
    HandoverMissing,
    /// An entry with a name this program does not write, or one that is not a plain file.
    UnknownFile,
    /// A part of the path is a link or not a folder.
    FolderDamaged,
};

pub const Answer = enum {
    /// The store already had this, durably. Nothing was written.
    unchanged,
    /// It is on disk and outlives a crash.
    written,
};

pub const Head = struct { head: codec.Head, bytes: *const [codec.head_len]u8 };

/// Everything the folder says, checked. All slices live until `deinit`.
pub const State = struct {
    arena: std.heap.ArenaAllocator,
    store_id: codec.StoreId,
    /// null = this store is not pinned: FORMAT has version 2. Then everything else is empty too.
    pin: ?check.Pin = null,
    /// A PIN under a FORMAT of version 2: a cut of `putPin`. It is not in force.
    unfinished: ?check.Pin = null,
    table: ?check.InForce = null,
    /// Every handover table, by rising version. After a cut the last one may be newer than
    /// `table`: it was accepted and then never became TABLE.
    handovers: []const check.InForce = &.{},
    heads: []const Head = &.{},

    pub fn deinit(state: *State) void {
        state.arena.deinit();
        state.* = undefined;
    }

    /// The newest head kept from `node`, if the table in force still believes it. A head under a
    /// key that was taken out, or of a retired node, counts for nothing (7.3).
    pub fn keptHead(state: *const State, node: codec.Name) ?Head {
        for (state.heads) |kept| {
            if (!kept.head.node.eql(node)) continue;
            _ = check.checkHead(state.store_id, kept.bytes, state.table, .{}) catch return null;
            return kept;
        }
        return null;
    }
};

/// Owned current policy verified against independent enrollment and freshness
/// evidence. Reload after a policy update or any uncertainty.
pub const Admission = struct {
    state: State,
    stamp: check.TableStamp,

    pub fn deinit(self: *Admission) void {
        self.state.deinit();
        self.* = undefined;
    }

    pub fn inForce(self: *const Admission) check.InForce {
        return self.state.table.?;
    }

    pub fn peerDevices(self: *const Admission, local: check.DeviceClaim, remote: check.DeviceClaim) ![2]codec.Row {
        return check.checkPeerDevices(self.inForce(), local, remote);
    }
};

pub const Options = struct { fault: faultio.Link = faultio.none };

/// Wrong orders of writing. Each one makes the cut test of replica_store_test.zig fail, which
/// shows that the test sees it. They do not compile outside a test build.
pub const Broken = enum { none, rename_before_sync, no_folder_sync, table_before_handover, format_before_pin };

pub fn Store(comptime f: type) type {
    return Variant(f, .none);
}

pub fn Variant(comptime f: type, comptime broken: Broken) type {
    if (broken != .none and !builtin.is_test) @compileError("a broken variant is for tests only");
    const publication = @import("grove_commit.zig").Codec(f);
    return struct {
        /// FORMAT of any store, pinned or not, if it is the store `expected`.
        pub fn loadMarker(a: std.mem.Allocator, io: Io, store: Io.Dir, expected: f.Format) !f.Format {
            const marker = try readMarker(a, io, store);
            errdefer marker.deinit(a);
            try f.requireIdentity(marker.store_id, marker.node, expected);
            return marker;
        }
        fn readMarker(a: std.mem.Allocator, io: Io, store: Io.Dir) !f.Format {
            const bytes = try publication.read(a, io, store, "FORMAT");
            defer a.free(bytes);
            return f.decodeMarker(a, bytes);
        }

        /// Reads and checks FORMAT and the whole folder. In a store that is not pinned the state is
        /// empty, but damage in the folder is refused all the same. Writes nothing.
        pub fn load(a: std.mem.Allocator, io: Io, store: Io.Dir, store_id: codec.StoreId, options: Options) !State {
            return loadState(a, io, store, store_id, options, false);
        }
        /// Open a peer admission snapshot only when the durable on-disk
        /// state matches the independently supplied current policy.
        pub fn loadAdmission(a: std.mem.Allocator, io: Io, store: Io.Dir, trust: check.AdmissionTrust, options: Options) !Admission {
            var state = try load(a, io, store, trust.store_id, options);
            errdefer state.deinit();
            const stamp = try check.checkAdmission(trust, state.pin, state.table, state.handovers);
            return .{ .state = state, .stamp = stamp };
        }

        /// `lost_folder`: a pinned store with nothing in its folder is not refused but has no pin.
        fn loadState(a: std.mem.Allocator, io: Io, store: Io.Dir, store_id: codec.StoreId, options: Options, lost_folder: bool) !State {
            var state: State = .{ .arena = .init(a), .store_id = store_id };
            errdefer state.arena.deinit();
            const marker = try readMarker(state.arena.allocator(), io, store);
            if (!std.mem.eql(u8, &marker.store_id, &store_id)) return error.WrongStore;
            // As with the folder below: a killed process may have left a name that is not durable.
            if (marker.pinned and broken != .no_folder_sync) try faultio.syncDir(options.fault, io, store, .settled_directory_sync);
            const dir = try openFolder(io, store) orelse return if (marker.pinned and !lost_folder) error.PinMissing else state;
            defer dir.close(io);
            const arena = state.arena.allocator();

            var pin_bytes: ?[]const u8 = null;
            var table_bytes: ?[]const u8 = null;
            var handover_bytes: std.ArrayList(struct { version: u64, bytes: []const u8 }) = .empty;
            var head_bytes: std.ArrayList(struct { node: codec.Name, bytes: []const u8 }) = .empty;
            // All checksums before the first signature.
            var it = dir.iterate();
            while (try it.next(io)) |entry| {
                const name = try arena.dupe(u8, entry.name);
                const unfinished = std.mem.endsWith(u8, name, next_suffix);
                const file = File.parse(if (unfinished) name[0 .. name.len - next_suffix.len] else name) orelse return error.UnknownFile;
                if ((try dir.statFile(io, name, .{ .follow_symlinks = false })).kind != .file) return error.UnknownFile;
                if (unfinished) continue;
                switch (file) {
                    .pin => pin_bytes = try readFile(arena, io, dir, name, f.Kind.replica_pin, error.PinDamaged),
                    .table => table_bytes = try readFile(arena, io, dir, name, f.Kind.replica_table, error.TableDamaged),
                    .handover => |version| try handover_bytes.append(arena, .{ .version = version, .bytes = try readFile(arena, io, dir, name, f.Kind.replica_table, error.HandoverDamaged) }),
                    .head => |node| try head_bytes.append(arena, .{ .node = node, .bytes = try readFile(arena, io, dir, name, f.Kind.replica_head, error.HeadDamaged) }),
                }
            }

            if (pin_bytes) |bytes| {
                state.pin = try decodePin(store_id, bytes);
            } else if (table_bytes != null or handover_bytes.items.len != 0 or head_bytes.items.len != 0 or (marker.pinned and !lost_folder)) return error.PinMissing;

            const handovers = try arena.alloc(check.InForce, handover_bytes.items.len);
            for (handover_bytes.items, handovers) |found, *handover| {
                handover.* = try tableOf(store_id, found.bytes, error.HandoverDamaged);
                if (handover.table.version() != found.version or !isHandover(handover.table)) return error.HandoverDamaged;
            }
            std.mem.sort(check.InForce, handovers, {}, struct {
                fn before(_: void, x: check.InForce, y: check.InForce) bool {
                    return x.table.version() < y.table.version();
                }
            }.before);
            state.handovers = handovers;

            if (table_bytes) |bytes| {
                const held = try tableOf(store_id, bytes, error.TableDamaged);
                if (isHandover(held.table)) {
                    const numbered = handoverOf(&state, held.table.version()) orelse return error.HandoverMissing;
                    if (!std.mem.eql(u8, numbered.message(), held.table.message())) return error.HandoverDamaged;
                }
                state.table = held;
            } else {
                // One handover table without TABLE is what a cut of the very first table leaves.
                if (head_bytes.items.len != 0 or handovers.len > 1) return error.TableMissing;
            }

            const heads = try arena.alloc(Head, head_bytes.items.len);
            for (head_bytes.items, heads) |found, *kept| {
                const head = codec.Head.decode(found.bytes) catch return error.HeadDamaged;
                if (!std.mem.eql(u8, &head.store_id, &store_id)) return error.WrongStore;
                // A name never leaves the table, so the node of a kept head stands in it.
                if (!head.node.eql(found.node) or state.table.?.find(head.node) == null) return error.HeadDamaged;
                const bytes = found.bytes[0..codec.head_len];
                check.checkSignature(head.key, bytes[0..codec.head_message_len], bytes[codec.head_message_len..].*) catch return error.HeadDamaged;
                kept.* = .{ .head = head, .bytes = bytes };
            }
            state.heads = heads;

            // A process killed between a rename and the sync of the folder leaves a name that is
            // visible and not yet durable. Nobody may rely on it before this.
            if (broken != .no_folder_sync) try faultio.syncDir(options.fault, io, dir, .directory_sync);
            if (!marker.pinned) return .{ .arena = state.arena, .store_id = store_id, .unfinished = state.pin };
            return state;
        }

        pub const PinOptions = struct {
            /// Put this pin in the place of another one.
            replace: bool = false,
            fault: faultio.Link = faultio.none,
        };

        /// The operator's local act (7.2): PIN, and in a store not yet pinned then FORMAT with
        /// version 3. The store is pinned from that rename on; a cut before it leaves an unpinned
        /// store, and the same call again finishes the work. `PinDiffers` changes nothing. In a
        /// pinned store whose folder is lost, `replace` is the way back: the operator pins again.
        pub fn putPin(a: std.mem.Allocator, io: Io, store: Io.Dir, store_id: codec.StoreId, wanted: check.Pin, options: PinOptions) !Answer {
            if (!builtin.is_test) @compileError("pinning waits for the third part of RU-07 sitting 3: the checker, rebind and the copies");
            if (std.mem.allEqual(u8, &store_id, 0)) return error.Malformed;
            if (wanted.floor == 0 or wanted.floor > codec.max_sequence) return error.Malformed;
            try check.checkKey(&wanted.admin_key);
            var state = try loadState(a, io, store, store_id, .{ .fault = options.fault }, options.replace);
            defer state.deinit();
            if (state.pin orelse state.unfinished) |held| {
                if (held.floor == wanted.floor and std.mem.eql(u8, &held.admin_key, &wanted.admin_key)) {
                    if (state.pin != null) return .unchanged;
                    // `load` made the name PIN durable; only the last step is missing.
                    try raiseFormat(a, io, store, options.fault);
                    return .written;
                }
                if (!options.replace) return error.PinDiffers;
                if (wanted.floor < held.floor) return error.TableReplayed;
                if (!std.mem.eql(u8, &wanted.admin_key, &held.admin_key)) {
                    const table_version = if (state.table) |table| table.table.version() else 0;
                    const handover_version = if (state.handovers.len == 0) 0 else state.handovers[state.handovers.len - 1].table.version();
                    if (wanted.floor <= @max(table_version, handover_version)) return error.TableReplayed;
                }
            }
            var payload: [pin_len]u8 = undefined;
            payload[0..16].* = store_id;
            payload[16..49].* = wanted.admin_key;
            std.mem.writeInt(u64, payload[49..57], wanted.floor, .little);
            // The way to the folder is durable before the first file is in it. So whoever sees a
            // PIN needs to sync nothing above the folder.
            const dir = try createFolder(io, store, options.fault);
            defer dir.close(io);
            if (broken == .format_before_pin) try raiseFormat(a, io, store, options.fault);
            try publish(a, io, dir, .pin, f.Kind.replica_pin, &payload, options.fault);
            if (broken != .format_before_pin) try raiseFormat(a, io, store, options.fault);
            return .written;
        }

        /// The last step of the first pin: the same FORMAT with version 3. Nothing to do when it
        /// has it already.
        fn raiseFormat(a: std.mem.Allocator, io: Io, store: Io.Dir, fault: faultio.Link) !void {
            var marker = try readMarker(a, io, store);
            defer marker.deinit(a);
            if (marker.pinned) return;
            marker.pinned = true;
            const bytes = try f.encodeFormat(a, marker);
            defer a.free(bytes);
            try place(io, store, "FORMAT", "FORMAT" ++ next_suffix, bytes, .{ .write = .intent_write, .sync = .intent_sync, .folder = .intent_directory_sync, .mode = .default_file }, fault);
        }

        /// T1 to T15 against the table on disk, then the files.
        pub fn putTable(a: std.mem.Allocator, io: Io, store: Io.Dir, store_id: codec.StoreId, bytes: []const u8, options: Options) !Answer {
            var state = try load(a, io, store, store_id, options);
            defer state.deinit();
            const incoming = try codec.Table.decode(bytes);
            if (!std.mem.eql(u8, &incoming.storeId(), &store_id)) return error.WrongStore;
            // A cut of the first table can leave one numbered handover without
            // TABLE. Promote it before another publication could leave two.
            if (state.table == null and state.handovers.len != 0 and
                incoming.version() > state.handovers[state.handovers.len - 1].table.version())
                return error.TableMissing;
            const preceding = try precedingTable(&state, incoming.version());
            const table = switch (try check.checkTable(store_id, bytes, state.pin, preceding)) {
                .unchanged => return .unchanged,
                .accepted => |accepted| accepted.table,
            };
            // A handover table that a cut kept from becoming TABLE was accepted all the same:
            // nothing older comes in, and no other table with its number.
            const numbered = handoverOf(&state, table.version());
            if (numbered) |other| if (!std.mem.eql(u8, other.message(), table.message())) return error.TableForked;
            if (state.handovers.len != 0 and table.version() < state.handovers[state.handovers.len - 1].table.version()) return error.TableReplayed;

            const dir = try openFolder(io, store) orelse return error.PinMissing;
            defer dir.close(io);
            const new_handover = isHandover(table) and numbered == null;
            if (broken == .table_before_handover) try publish(a, io, dir, .table, f.Kind.replica_table, bytes, options.fault);
            if (new_handover) try publish(a, io, dir, .{ .handover = table.version() }, f.Kind.replica_table, bytes, options.fault);
            if (broken != .table_before_handover) try publish(a, io, dir, .table, f.Kind.replica_table, bytes, options.fault);
            return .written;
        }

        /// Accepted handovers survive a cut before TABLE replacement. Bind
        /// later versions to that durable chain, including any retirement
        /// it contains, before admitting a newer signed table.
        fn precedingTable(state: *const State, version: u64) !?check.InForce {
            var held = state.table;
            const current = if (held) |table| table.table.version() else 0;
            for (state.handovers) |handover| {
                const earlier = handover.table.version();
                if (earlier <= current) continue;
                if (earlier >= version) break;

                if (state.pin) |pin| {
                    if (earlier < pin.floor) {
                        // An emergency repin supersedes older administrator
                        // keys, but retains rows from their accepted tables.
                        if (held) |old| try check.retainRows(old, handover);
                        held = handover;
                        continue;
                    }
                }
                held = switch (try check.checkTable(state.store_id, handover.table.bytes, state.pin, held)) {
                    .unchanged => held,
                    .accepted => |accepted| accepted,
                };
            }
            return held;
        }

        /// H1 to H10 against the files, then HEAD-<node>. `own` is the store's own record at the
        /// sequence of this head, null when it has none. A true head that is not newer than the
        /// kept one is `unchanged`.
        pub fn putHead(a: std.mem.Allocator, io: Io, store: Io.Dir, store_id: codec.StoreId, bytes: []const u8, own: ?codec.Position, options: Options) !Answer {
            const claimed = try codec.Head.decode(bytes);
            var state = try load(a, io, store, store_id, options);
            defer state.deinit();
            const kept: ?codec.Position = if (state.keptHead(claimed.node)) |k| k.head.at else null;
            const head = try check.checkHead(store_id, bytes, state.table, .{ .kept = kept, .own = own });
            if (kept) |k| if (head.at.seq <= k.seq) return .unchanged;
            const dir = try openFolder(io, store) orelse return error.PinMissing;
            defer dir.close(io);
            try publish(a, io, dir, .{ .head = head.node }, f.Kind.replica_head, bytes, options.fault);
            return .written;
        }

        /// A handover table names another key for the next table than the one that signed it.
        fn isHandover(table: codec.Table) bool {
            return !std.mem.eql(u8, &table.signedBy(), &table.adminKey());
        }

        fn handoverOf(state: *const State, version: u64) ?codec.Table {
            for (state.handovers) |handover| if (handover.table.version() == version) return handover.table;
            return null;
        }

        fn readFile(arena: std.mem.Allocator, io: Io, dir: Io.Dir, name: []const u8, kind: f.Kind, damaged: Refusal) ![]const u8 {
            const bytes = publication.read(arena, io, dir, name) catch |err| return if (err == error.Corrupt) damaged else err;
            return f.decodeEnvelope(bytes, kind) catch |err| return if (err == error.UnsupportedVersion) error.UnsupportedVersion else damaged;
        }

        fn decodePin(store_id: codec.StoreId, bytes: []const u8) Refusal!check.Pin {
            if (bytes.len != pin_len) return error.PinDamaged;
            if (!std.mem.eql(u8, bytes[0..16], &store_id)) return error.WrongStore;
            const floor = std.mem.readInt(u64, bytes[49..57], .little);
            if (floor == 0 or floor > codec.max_sequence) return error.PinDamaged;
            check.checkKey(bytes[16..49]) catch return error.PinDamaged;
            return .{ .admin_key = bytes[16..49].*, .floor = floor };
        }

        fn tableOf(store_id: codec.StoreId, bytes: []const u8, damaged: Refusal) Refusal!check.InForce {
            return check.tableFromDisk(store_id, bytes) catch |err| if (err == error.WrongStore) error.WrongStore else damaged;
        }

        /// null when a part of the path does not exist.
        fn openFolder(io: Io, store: Io.Dir) !?Io.Dir {
            var parent = store;
            for (folders, 0..) |name, i| {
                const dir = parent.openDir(io, name, .{ .iterate = true, .follow_symlinks = false }) catch |err| {
                    if (i != 0) parent.close(io);
                    return switch (err) {
                        error.FileNotFound => null,
                        error.NotDir, error.SymLinkLoop => error.FolderDamaged,
                        else => err,
                    };
                };
                if (i != 0) parent.close(io);
                parent = dir;
            }
            return parent;
        }

        /// Makes what is missing of the path, and every part of it durable.
        fn createFolder(io: Io, store: Io.Dir, fault: faultio.Link) !Io.Dir {
            var parent = store;
            for (folders, 0..) |name, i| {
                errdefer if (i != 0) parent.close(io);
                try faultio.boundary(fault, .parent_create);
                parent.createDir(io, name, .fromMode(0o700)) catch |err| if (err != error.PathAlreadyExists) return err;
                const dir = parent.openDir(io, name, .{ .iterate = true, .follow_symlinks = false }) catch |err| return switch (err) {
                    error.NotDir, error.SymLinkLoop => error.FolderDamaged,
                    else => err,
                };
                errdefer dir.close(io);
                try faultio.syncDir(fault, io, parent, .parent_sync);
                if (i != 0) parent.close(io);
                parent = dir;
            }
            return parent;
        }

        fn publish(a: std.mem.Allocator, io: Io, dir: Io.Dir, file: File, kind: f.Kind, payload: []const u8, fault: faultio.Link) !void {
            const bytes = try f.encodeEnvelope(a, kind, payload);
            defer a.free(bytes);
            var name_buffer: [File.max_name]u8 = undefined;
            const name = file.text(&name_buffer);
            var next_buffer: [File.max_name + next_suffix.len]u8 = undefined;
            const next = std.fmt.bufPrint(&next_buffer, "{s}" ++ next_suffix, .{name}) catch unreachable;
            try place(io, dir, name, next, bytes, .{ .write = .metadata_write, .sync = .metadata_sync, .folder = .publication_sync, .mode = .fromMode(0o600) }, fault);
        }

        /// `mode`: FORMAT stays readable for whoever could read it, as rebind leaves it.
        const Points = struct { write: faultio.Point, sync: faultio.Point, folder: faultio.Point, mode: Io.File.Permissions };

        /// An error before the rename leaves the old file. From the rename on it is
        /// `OutcomeUnknown`: the old one or the new one, both whole.
        fn place(io: Io, dir: Io.Dir, name: []const u8, next: []const u8, bytes: []const u8, comptime points: Points, fault: faultio.Link) !void {
            dir.deleteFile(io, next) catch |err| if (err != error.FileNotFound) return err;
            const out = try dir.createFile(io, next, .{ .exclusive = true, .permissions = points.mode });
            defer out.close(io);
            try faultio.write(fault, io, out, points.write, bytes, 0);
            if (broken != .rename_before_sync) try faultio.sync(fault, io, out, points.sync);
            faultio.rename(fault, io, dir, next, name, false) catch return error.OutcomeUnknown;
            if (broken == .rename_before_sync) try faultio.sync(fault, io, out, points.sync);
            if (broken != .no_folder_sync) faultio.syncDir(fault, io, dir, points.folder) catch return error.OutcomeUnknown;
        }
    };
}
