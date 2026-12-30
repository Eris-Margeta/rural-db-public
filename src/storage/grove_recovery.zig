//! Fenced format-2 recovery, receipt-anchored proof pages and settlement.
//! Caller holds BOTH the store writer lock and grove's TxLog fence.
const std = @import("std");
const faultio = @import("grove_fault_io.zig");
const receipts = @import("receipt_log.zig");
pub fn Driver(comptime format: type) type {
    return receipts.Recovery2(format);
}
pub const integration = receipts;

/// Sparse immutable CoW index of local audit sequence -> committed location.
/// Uses the frozen receipt-page codec, with a separate root and page namespace.
/// Proof values use the frozen kind-5 codec. A page checksum is never authority:
/// Format2 checks each returned proof against the actual committed local log.
pub fn ProofIndex(comptime f: type) type {
    const ix = @import("grove_receipt_index.zig").Codec(f);
    const pubio = @import("grove_commit.zig").Codec(f);
    return struct {
        const Self = @This();
        pub const Step = enum { directory_create, directory_sync, value_write, value_sync, value_rename, value_directory_sync, page_write, page_sync, page_rename, page_directory_sync, root_write, root_sync, root_rename, root_directory_sync, settled_write, settled_sync, settled_rename, settled_directory_sync };
        pub const Hook = struct { context: *anyopaque, visit: *const fn (*anyopaque, Step) anyerror!void };
        a: std.mem.Allocator,
        io: std.Io,
        store: std.Io.Dir,
        identity: f.Format,
        hook: ?Hook = null,
        fault: faultio.Link = faultio.none,
        page_reads: u64 = 0,
        pub fn cut(self: *Self, step: Step) !void {
            if (self.hook) |h| try h.visit(h.context, step);
        }
        fn directory(self: *Self) !std.Io.Dir {
            return self.store.openDir(self.io, "recovery/proof", .{ .follow_symlinks = false });
        }
        pub fn prepare(self: *Self) !void {
            const recovery = try self.store.openDir(self.io, "recovery", .{ .follow_symlinks = false });
            defer recovery.close(self.io);
            try faultio.boundary(self.fault, .parent_create);
            recovery.createDir(self.io, "proof", .fromMode(0o700)) catch |err| switch (err) {
                error.PathAlreadyExists => {},
                else => return err,
            };
            try self.cut(.directory_create);
            const proof = try self.directory();
            proof.close(self.io);
            try faultio.syncDir(self.fault, self.io, recovery, .directory_sync);
            try self.cut(.directory_sync);
        }
        fn readPage(ctx: *anyopaque, digest: [32]u8, out: []u8) !usize {
            const self: *Self = @ptrCast(@alignCast(ctx));
            const dir = try self.directory();
            defer dir.close(self.io);
            const name = std.fmt.bytesToHex(digest, .lower) ++ ".page";
            const bytes = try pubio.read(self.a, self.io, dir, name);
            defer self.a.free(bytes);
            self.page_reads += 1;
            if (bytes.len > out.len) return error.Corrupt;
            @memcpy(out[0..bytes.len], bytes);
            return bytes.len;
        }
        pub fn reader(self: *Self) ix.Reader {
            return .{ .context = self, .read = readPage };
        }
        pub fn root(self: *Self) !f.IndexRoot {
            const dir = self.directory() catch |err| switch (err) {
                error.FileNotFound => return .{},
                else => return err,
            };
            defer dir.close(self.io);
            _ = dir.statFile(self.io, "ROOT", .{ .follow_symlinks = false }) catch |err| switch (err) {
                error.FileNotFound => return .{},
                else => return err,
            };
            const bytes = try pubio.read(self.a, self.io, dir, "ROOT");
            defer self.a.free(bytes);
            const value = try f.decodeIndexRoot(self.a, bytes);
            defer value.deinit(self.a);
            try f.requireIdentity(value.store_id, value.node, self.identity);
            return value.root;
        }
        /// Sync private bytes, rename, sync parent. Repeating after any cut
        /// revalidates immutable destinations and repeats durability barriers.
        fn install(self: *Self, name: []const u8, bytes: []const u8, comptime kind: enum { value, page, root }) !void {
            const dir = try self.directory();
            defer dir.close(self.io);
            if (kind != .root) {
                if (dir.statFile(self.io, name, .{ .follow_symlinks = false })) |stat| {
                    if (stat.kind != .file) return error.Corrupt;
                    const old = try pubio.read(self.a, self.io, dir, name);
                    defer self.a.free(old);
                    if (!std.mem.eql(u8, old, bytes)) return error.Corrupt;
                } else |err| if (err != error.FileNotFound) return err;
            }
            // One private scratch name under the externally held writer fence.
            dir.deleteFile(self.io, "publish.next") catch |err| switch (err) {
                error.FileNotFound => {},
                else => return err,
            };
            const file = try dir.createFile(self.io, "publish.next", .{ .exclusive = true, .permissions = .fromMode(0o600) });
            defer file.close(self.io);
            try faultio.write(self.fault, self.io, file, .metadata_write, bytes, 0);
            try self.cut(switch (kind) {
                .value => .value_write,
                .page => .page_write,
                .root => .root_write,
            });
            try faultio.sync(self.fault, self.io, file, .metadata_sync);
            try self.cut(switch (kind) {
                .value => .value_sync,
                .page => .page_sync,
                .root => .root_sync,
            });
            try faultio.rename(self.fault, self.io, dir, "publish.next", name, false);
            try self.cut(switch (kind) {
                .value => .value_rename,
                .page => .page_rename,
                .root => .root_rename,
            });
            try faultio.syncDir(self.fault, self.io, dir, .directory_sync);
            try self.cut(switch (kind) {
                .value => .value_directory_sync,
                .page => .page_directory_sync,
                .root => .root_directory_sync,
            });
        }
        fn page(self: *Self, bytes: []const u8) !ix.Child {
            const digest = try f.indexPageDigest(bytes);
            const decoded = try ix.decode(bytes, digest, self.identity);
            const name = std.fmt.bytesToHex(digest, .lower) ++ ".page";
            try self.install(name, bytes, .page);
            return .{ .first_seq = decoded.first(), .last_seq = decoded.last(), .digest = digest };
        }
        const Split = struct { left: ix.Child, right: ?ix.Child = null };
        fn append(self: *Self, old: ix.Child, level: u8, row: ix.Location) anyerror!Split {
            var bytes: [f.index_page_bytes]u8 = undefined;
            const length = try readPage(self, old.digest, &bytes);
            const p = try ix.decode(bytes[0..length], old.digest, self.identity);
            if (p.level != level or p.first() != old.first_seq or p.last() != old.last_seq or row.seq <= p.last()) return error.Corrupt;
            if (level == 1) {
                if (p.count == f.index_fanout) {
                    const encoded = try ix.encodeLeaf(self.a, self.identity, &.{row});
                    defer self.a.free(encoded);
                    return .{ .left = old, .right = try self.page(encoded) };
                }
                var rows: [f.index_fanout]ix.Location = undefined;
                @memcpy(rows[0..p.count], p.leaves());
                rows[p.count] = row;
                const encoded = try ix.encodeLeaf(self.a, self.identity, rows[0 .. p.count + 1]);
                defer self.a.free(encoded);
                return .{ .left = try self.page(encoded) };
            }
            var children: [f.index_fanout + 1]ix.Child = undefined;
            @memcpy(children[0..p.count], p.children());
            const last = try self.append(children[p.count - 1], level - 1, row);
            children[p.count - 1] = last.left;
            var count: usize = p.count;
            if (last.right) |right| {
                children[count] = right;
                count += 1;
            }
            const encoded = try ix.encodeInterior(self.a, self.identity, level, children[0..@min(count, f.index_fanout)]);
            defer self.a.free(encoded);
            const left = try self.page(encoded);
            if (count <= f.index_fanout) return .{ .left = left };
            const right = try ix.encodeInterior(self.a, self.identity, level, children[f.index_fanout..count]);
            defer self.a.free(right);
            return .{ .left = left, .right = try self.page(right) };
        }
        pub fn put(self: *Self, row: ix.Location, proof: f.RecoveryProof) !void {
            const value = try f.encodeRecoveryProof(self.a, proof);
            defer self.a.free(value);
            var buffer: [40]u8 = undefined;
            const name = try std.fmt.bufPrint(&buffer, "{x:0>16}.proof", .{row.seq});
            try self.install(name, value, .value);
            var current = try self.root();
            if (row.seq <= current.boundary.seq) {
                var index = try ix.Index.init(self.a, self.reader(), self.identity, current, 0);
                defer index.deinit();
                if (!std.meta.eql(try index.lookup(row.seq), row)) return error.Corrupt;
                // ROOT may have been renamed but not synced before a crash.
            } else {
                var child: ix.Child = undefined;
                if (current.height == 0) {
                    const encoded = try ix.encodeLeaf(self.a, self.identity, &.{row});
                    defer self.a.free(encoded);
                    child = try self.page(encoded);
                    current.height = 1;
                } else {
                    var index = try ix.Index.init(self.a, self.reader(), self.identity, current, 0);
                    defer index.deinit();
                    var first: [1]ix.Location = undefined;
                    if (try index.range(1, current.boundary.seq, &first) != 1) return error.Corrupt;
                    const split = try self.append(.{ .first_seq = first[0].seq, .last_seq = current.boundary.seq, .digest = current.digest }, current.height, row);
                    child = split.left;
                    if (split.right) |right| {
                        if (current.height == 16) return error.Corrupt;
                        current.height += 1;
                        const encoded = try ix.encodeInterior(self.a, self.identity, current.height, &.{ child, right });
                        defer self.a.free(encoded);
                        child = try self.page(encoded);
                    }
                }
                current.digest = child.digest;
                current.boundary = try row.boundary();
            }
            const root_bytes = try f.encodeIndexRoot(self.a, .{ .store_id = self.identity.store_id, .node = self.identity.node, .root = current });
            defer self.a.free(root_bytes);
            try self.install("ROOT", root_bytes, .root);
        }
        /// Preserve the selected local generation before repair can remove
        /// its redundant segment trailer. A second crash plus destroyed slots
        /// must not turn that acknowledged generation into an older candidate.
        pub fn preserveCommit(self: *Self, commit: f.Commit) !void {
            const bytes = try f.encodeCommitSlot(self.a, commit);
            defer self.a.free(bytes);
            try self.install("rebuild.frame", bytes, .root);
        }
        pub fn preservedCommit(self: *Self) !?f.Commit {
            const dir = self.directory() catch |err| switch (err) {
                error.FileNotFound => return null,
                else => return err,
            };
            defer dir.close(self.io);
            _ = dir.statFile(self.io, "rebuild.frame", .{ .follow_symlinks = false }) catch |err| switch (err) {
                error.FileNotFound => return null,
                else => return err,
            };
            const bytes = try pubio.read(self.a, self.io, dir, "rebuild.frame");
            defer self.a.free(bytes);
            const value = try f.decodeCommitSlot(self.a, bytes);
            errdefer value.deinit(self.a);
            try f.requireIdentity(value.store_id, value.node, self.identity);
            return value;
        }
        /// Keep the frozen authorization plan alongside every indexed proof.
        /// Normalise its settlement bit: immutable evidence is identical on a
        /// retry after settlement. No history-wide plan search is necessary.
        pub fn putPlan(self: *Self, seq: u64, plan: f.RepairPlan) !void {
            const entries = try self.a.dupe(f.PlannedRepair, plan.entries);
            defer self.a.free(entries);
            for (entries) |*entry| entry.intent.settled = false;
            const bytes = try f.encodeRepairPlan(self.a, .{ .entries = entries });
            defer self.a.free(bytes);
            var name: [40]u8 = undefined;
            const path = try std.fmt.bufPrint(&name, "{x:0>16}.plan", .{seq});
            try self.install(path, bytes, .value);
        }
        pub fn readPlan(self: *Self, seq: u64) !f.RepairPlan {
            var name: [40]u8 = undefined;
            const path = try std.fmt.bufPrint(&name, "{x:0>16}.plan", .{seq});
            const dir = try self.directory();
            defer dir.close(self.io);
            const bytes = try pubio.read(self.a, self.io, dir, path);
            defer self.a.free(bytes);
            return f.decodeRepairPlan(self.a, bytes);
        }
        pub fn readProof(self: *Self, seq: u64) ![]u8 {
            var name: [40]u8 = undefined;
            const path = try std.fmt.bufPrint(&name, "{x:0>16}.proof", .{seq});
            const dir = try self.directory();
            defer dir.close(self.io);
            const bytes = try pubio.read(self.a, self.io, dir, path);
            errdefer self.a.free(bytes);
            const value = try f.decodeRecoveryProof(self.a, bytes);
            value.deinit(self.a);
            return bytes;
        }
        pub fn range(self: *Self, after: u64, out: []ix.Location) !usize {
            if (after >= f.max_json_integer) return 0;
            const current = try self.root();
            var index = try ix.Index.init(self.a, self.reader(), self.identity, current, 0);
            defer index.deinit();
            return index.range(after + 1, current.boundary.seq, out);
        }
        pub fn requirePlan(self: *Self, plan: f.RepairPlan) !void {
            const current = try self.root();
            if (current.height == 0) return error.Corrupt;
            var index = try ix.Index.init(self.a, self.reader(), self.identity, current, 0);
            defer index.deinit();
            for (plan.entries) |entry| {
                const row = index.lookup(entry.intent.audit_seq) catch |err| switch (err) {
                    error.NotFound => return error.Corrupt,
                    else => return err,
                };
                if (!f.sameBoundary(try row.boundary(), entry.target)) return error.Corrupt;
                const bytes = try self.readProof(row.seq);
                defer self.a.free(bytes);
                const proof = try f.decodeRecoveryProof(self.a, bytes);
                defer proof.deinit(self.a);
                if (!std.mem.eql(u8, &proof.event_id, &entry.intent.event.id) or !std.mem.eql(u8, &proof.predecessor, &entry.intent.predecessor.hash) or !std.mem.eql(u8, proof.receipt, entry.intent.receipt)) return error.Corrupt;
            }
        }
    };
}

test "install guards against non-file collisions" {
    const t = std.testing;
    const a = t.allocator;
    const io = t.io;
    var tmp = t.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.createDir(io, "recovery", .default_dir);

    // install needs only the identity type and the immutable-file read limit.
    const FixtureFormat = struct {
        pub const Format = struct { store_id: [16]u8, node: []const u8 };
        pub const max_payload = 65536;
    };
    var index = ProofIndex(FixtureFormat){
        .a = a,
        .io = io,
        .store = tmp.dir,
        .identity = .{ .store_id = @splat(1), .node = "local" },
    };
    try index.prepare();
    const proof = try index.directory();
    defer proof.close(io);

    try proof.createDir(io, "collision", .default_dir);
    const marker = "collision/evidence";
    try proof.writeFile(io, .{ .sub_path = marker, .data = "preserve\n\x1b\"" });
    const before = try proof.readFileAlloc(io, marker, a, .limited(64));
    defer a.free(before);

    const value = "new proof";
    try t.expectError(error.Corrupt, index.install("collision", value, .value));
    const after = try proof.readFileAlloc(io, marker, a, .limited(64));
    defer a.free(after);
    try t.expect(std.mem.eql(u8, before, after));
    try t.expectError(error.FileNotFound, proof.statFile(io, "publish.next", .{ .follow_symlinks = false }));

    try index.install("control", value, .value);
    const installed = try proof.readFileAlloc(io, "control", a, .limited(64));
    defer a.free(installed);
    try t.expect(std.mem.eql(u8, value, installed));
}
