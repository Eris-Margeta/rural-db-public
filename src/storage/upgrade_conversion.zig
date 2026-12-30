//! Opt-in copy conversion for closed Grove stores. The retained cut is supplied
//! by the host from outside the store and must describe its latest accepted
//! state. The host quiesces writers and selects the verified target while its
//! independent release authority still fences the predecessor deployment.
const std = @import("std");
const legacy = @import("grove_format.zig");
const fsck = @import("grove_fsck.zig");
const publication = @import("publish_directory.zig");
const receipts = @import("receipt_log.zig");
const barrier = @import("transaction_slots.zig").barrier;
const A = std.mem.Allocator;
const Io = std.Io;
const Sha256 = std.crypto.hash.sha2.Sha256;

pub const Encoding = enum { predecessor, converted };
pub const Cut = struct { encoding: Encoding, retained: [32]u8 };
pub const Step = enum { source_verified, staging_created, data_synced, marker_synced, target_verified, installed, parent_synced };
pub const Hook = if (@import("builtin").is_test) ?struct {
    context: *anyopaque,
    visit: *const fn (*anyopaque, Step) anyerror!void,
} else void;

fn visit(hook: Hook, step: Step) !void {
    if (@import("builtin").is_test) if (hook) |h| try h.visit(h.context, step);
}

/// The converted profile changes the envelope version on FORMAT and the two
/// rotating COMMIT slots. Content, index pages, the envelope kinds and each
/// slot's generation/boundary remain the same. A pinned FORMAT is unsupported
/// by this converter, so conversion cannot strip an administrator's pin.
const Codec = struct {
    const envelope_version: u16 = 4;
    pub const Address = legacy.Address;
    pub const Boundary = legacy.Boundary;
    pub const Commit = legacy.Commit;
    pub const Counters = legacy.Counters;
    pub const Format = legacy.Format;
    pub const Hash = legacy.Hash;
    pub const IndexRoot = legacy.IndexRoot;
    pub const Kind = legacy.Kind;
    pub const PlannedRepair = legacy.PlannedRepair;
    pub const PublicationStep = legacy.PublicationStep;
    pub const RecoveryEvent = legacy.RecoveryEvent;
    pub const RecoveryProof = legacy.RecoveryProof;
    pub const RepairAnchor = legacy.RepairAnchor;
    pub const RepairIntent = legacy.RepairIntent;
    pub const RepairPlan = legacy.RepairPlan;
    pub const ScanRow = legacy.ScanRow;
    pub const auditTarget = legacy.auditTarget;
    pub const blake3_code = legacy.blake3_code;
    pub const chain = legacy.chain;
    pub const checkpointMatches = legacy.checkpointMatches;
    pub const decodeDecoderEnvelope = legacy.decodeDecoderEnvelope;
    pub const decodeEnvelope = legacy.decodeEnvelope;
    pub const decodeIndexRoot = legacy.decodeIndexRoot;
    pub const decodeRecoveryProof = legacy.decodeRecoveryProof;
    pub const decodeRepairIntent = legacy.decodeRepairIntent;
    pub const decodeRepairPlan = legacy.decodeRepairPlan;
    pub const decodeRosetta = legacy.decodeRosetta;
    pub const digest_length = legacy.digest_length;
    pub const ed25519_signature_bytes = legacy.ed25519_signature_bytes;
    pub const encodeCommit = legacy.encodeCommit;
    pub const encodeDecoderEnvelope = legacy.encodeDecoderEnvelope;
    pub const encodeEnvelope = legacy.encodeEnvelope;
    pub const encodeIndexRoot = legacy.encodeIndexRoot;
    pub const encodeRecoveryProof = legacy.encodeRecoveryProof;
    pub const encodeRepairPlan = legacy.encodeRepairPlan;
    pub const eventId = legacy.eventId;
    pub const indexPageDigest = legacy.indexPageDigest;
    pub const index_cache_bytes = legacy.index_cache_bytes;
    pub const index_fanout = legacy.index_fanout;
    pub const index_page_bytes = legacy.index_page_bytes;
    pub const kind_grammars = legacy.kind_grammars;
    pub const legacyRefusalSentinel = legacy.legacyRefusalSentinel;
    pub const magic = legacy.magic;
    pub const makeAudit = legacy.makeAudit;
    pub const max_json_integer = legacy.max_json_integer;
    pub const max_payload = legacy.max_payload;
    pub const max_receipt = legacy.max_receipt;
    pub const max_repair_events = legacy.max_repair_events;
    pub const mldsa65_signature_bytes = legacy.mldsa65_signature_bytes;
    pub const pinned_version = legacy.pinned_version;
    pub const proofScanKey = legacy.proofScanKey;
    pub const requireIdentity = legacy.requireIdentity;
    pub const requireRepairPlanAnchors = legacy.requireRepairPlanAnchors;
    pub const sameBoundary = legacy.sameBoundary;
    pub const sha256_code = legacy.sha256_code;
    pub const suffix_bytes = legacy.suffix_bytes;
    pub const suffix_receipts = legacy.suffix_receipts;
    pub const validateAddress = legacy.validateAddress;
    pub const validateBoundary = legacy.validateBoundary;
    pub const validateIndex = legacy.validateIndex;
    pub const validateNode = legacy.validateNode;
    pub const version = legacy.version;

    fn tag(bytes: []u8, value: u16) void {
        std.mem.writeInt(u16, bytes[8..10], value, .little);
        Sha256.hash(bytes[0 .. bytes.len - 32], bytes[bytes.len - 32 ..][0..32], .{});
    }

    fn predecessorBytes(bytes: []const u8, buffer: *[256]u8) ![]u8 {
        if (bytes.len < 48 or bytes.len > buffer.len or !std.mem.eql(u8, bytes[0..8], legacy.magic)) return error.Corrupt;
        if (std.mem.readInt(u16, bytes[8..10], .little) != envelope_version) return error.UnsupportedVersion;
        var digest: [32]u8 = undefined;
        Sha256.hash(bytes[0 .. bytes.len - 32], &digest, .{});
        if (!std.mem.eql(u8, &digest, bytes[bytes.len - 32 ..])) return error.Corrupt;
        @memcpy(buffer[0..bytes.len], bytes);
        tag(buffer[0..bytes.len], legacy.version);
        return buffer[0..bytes.len];
    }

    pub fn decodeFormat(a: A, bytes: []const u8) !Format {
        var previous: [256]u8 = undefined;
        return legacy.decodeFormat(a, try predecessorBytes(bytes, &previous));
    }

    pub const decodeMarker = decodeFormat;

    pub fn encodeFormat(a: A, value: Format) ![]u8 {
        if (value.pinned) return error.UnsupportedVersion;
        const bytes = try legacy.encodeFormat(a, value);
        tag(bytes, envelope_version);
        return bytes;
    }

    pub fn decodeCommitSlot(a: A, bytes: []const u8) !Commit {
        var previous: [256]u8 = undefined;
        return legacy.decodeCommitSlot(a, try predecessorBytes(bytes, &previous));
    }

    pub fn encodeCommitSlot(a: A, value: Commit) ![]u8 {
        const bytes = try legacy.encodeCommitSlot(a, value);
        tag(bytes, envelope_version);
        return bytes;
    }
};

const Store = struct {
    dir: Io.Dir,
    lock: Io.File,

    fn open(io: Io, parent: Io.Dir, leaf: []const u8) !Store {
        const dir = try parent.openDir(io, leaf, .{ .iterate = true, .follow_symlinks = false });
        errdefer dir.close(io);
        const stat = try dir.statFile(io, "LOCK", .{ .follow_symlinks = false });
        if (stat.kind != .file or stat.nlink != 1) return error.Corrupt;
        const lock = try dir.openFile(io, "LOCK", .{ .allow_directory = false, .follow_symlinks = false, .lock = .exclusive, .lock_nonblocking = true });
        errdefer lock.close(io);
        const opened = try lock.stat(io);
        if (opened.kind != .file or opened.nlink != 1 or opened.inode != stat.inode) return error.Corrupt;
        return .{ .dir = dir, .lock = lock };
    }

    fn close(self: Store, io: Io) void {
        self.lock.unlock(io);
        self.lock.close(io);
        self.dir.close(io);
    }
};

fn validateLeaf(leaf: []const u8) !void {
    if (leaf.len == 0 or leaf.len > 255 or std.mem.indexOfAny(u8, leaf, "/\\\x00") != null or
        std.mem.eql(u8, leaf, ".") or std.mem.eql(u8, leaf, "..") or
        std.mem.startsWith(u8, leaf, staging_prefix)) return error.InvalidPath;
}

fn syncDir(io: Io, dir: Io.Dir) !void {
    const file = try dir.openFile(io, ".", .{ .allow_directory = true });
    defer file.close(io);
    try barrier(io, file);
}

fn verify(comptime F: type, a: A, io: Io, store: Store) !void {
    const marker = try @import("grove_commit.zig").Codec(F).read(a, io, store.dir, "FORMAT");
    defer a.free(marker);
    const identity = try F.decodeFormat(a, marker);
    defer identity.deinit(a);
    var result = try fsck.Codec(F).check(a, io, store.dir, .{ .held_lock = store.lock });
    defer result.deinit();
    if (!result.complete or !result.clean or result.counts.findings != 0 or result.verdict != .clean) return error.Corrupt;
}

const staging_prefix = ".rural-conversion-";
const Metadata = enum { format, slot };
const Entry = struct { name: []const u8, kind: Io.File.Kind };

fn metadata(comptime F: type, a: A, bytes: []const u8, kind: Metadata) ![]u8 {
    return switch (kind) {
        .format => blk: {
            const value = try F.decodeFormat(a, bytes);
            defer value.deinit(a);
            break :blk legacy.encodeFormat(a, value);
        },
        .slot => blk: {
            const value = try F.decodeCommitSlot(a, bytes);
            defer value.deinit(a);
            break :blk legacy.encodeCommitSlot(a, value);
        },
    };
}

const Walk = struct {
    a: A,
    io: Io,
    scratch: []u8,
    hash: Sha256 = Sha256.init(.{}),

    fn frame(self: *Walk, bytes: []const u8) void {
        var length: [8]u8 = undefined;
        std.mem.writeInt(u64, &length, bytes.len, .little);
        self.hash.update(&length);
        self.hash.update(bytes);
    }

    fn directory(self: *Walk, comptime F: type, src: Io.Dir, dst: ?Io.Dir, depth: usize, in_log: bool) !void {
        if (depth > 16) return error.Corrupt;
        var entries: std.ArrayList(Entry) = .empty;
        defer {
            for (entries.items) |entry| self.a.free(entry.name);
            entries.deinit(self.a);
        }
        var it = src.iterate();
        while (try it.next(self.io)) |entry| {
            if (depth == 0 and std.mem.eql(u8, entry.name, "LOCK")) continue;
            const name = try self.a.dupe(u8, entry.name);
            errdefer self.a.free(name);
            try entries.append(self.a, .{ .name = name, .kind = entry.kind });
        }
        std.mem.sort(Entry, entries.items, {}, struct {
            fn less(_: void, x: Entry, y: Entry) bool {
                return std.mem.lessThan(u8, x.name, y.name);
            }
        }.less);
        for (entries.items) |entry| {
            const name = entry.name;
            self.frame(name);
            switch (entry.kind) {
                .directory => {
                    self.hash.update("D");
                    const child = try src.openDir(self.io, name, .{ .iterate = true, .follow_symlinks = false });
                    defer child.close(self.io);
                    const out = if (dst) |target| blk: {
                        try target.createDir(self.io, name, .fromMode(0o700));
                        break :blk try target.openDir(self.io, name, .{ .follow_symlinks = false });
                    } else null;
                    defer if (out) |target| target.close(self.io);
                    const child_in_log = if (depth == 0) std.mem.eql(u8, name, "log") else in_log;
                    try self.directory(F, child, out, depth + 1, child_in_log);
                    if (out) |target| try syncDir(self.io, target);
                },
                .file => {
                    self.hash.update("F");
                    const root_marker = depth == 0 and std.mem.eql(u8, name, "FORMAT");
                    const slot = depth == 2 and in_log and (std.mem.eql(u8, name, "COMMIT.A") or std.mem.eql(u8, name, "COMMIT.B"));
                    if (root_marker or slot) {
                        const kind: Metadata = if (root_marker) .format else .slot;
                        const canonical = try self.readCanonical(F, src, name, kind);
                        defer self.a.free(canonical);
                        self.frame(canonical);
                        if (slot) if (dst) |target| try self.writeMetadata(target, name, canonical);
                    } else try self.file(src, dst, name);
                },
                else => return error.Corrupt,
            }
        }
        self.frame("");
    }

    fn readCanonical(self: *Walk, comptime F: type, dir: Io.Dir, name: []const u8, kind: Metadata) ![]u8 {
        const raw = try @import("grove_commit.zig").Codec(F).read(self.a, self.io, dir, name);
        defer self.a.free(raw);
        return metadata(F, self.a, raw, kind);
    }

    fn writeMetadata(self: *Walk, dir: Io.Dir, name: []const u8, canonical: []u8) !void {
        Codec.tag(canonical, Codec.envelope_version);
        const out = try dir.createFile(self.io, name, .{ .exclusive = true, .permissions = .fromMode(0o600) });
        defer out.close(self.io);
        try out.writePositionalAll(self.io, canonical, 0);
        try barrier(self.io, out);
    }

    fn file(self: *Walk, dir: Io.Dir, dst: ?Io.Dir, name: []const u8) !void {
        const infile = try dir.openFile(self.io, name, .{ .allow_directory = false, .follow_symlinks = false });
        defer infile.close(self.io);
        const stat = try infile.stat(self.io);
        if (stat.kind != .file) return error.Corrupt;
        const outfile = if (dst) |out| try out.createFile(self.io, name, .{ .exclusive = true, .permissions = .fromMode(0o600) }) else null;
        defer if (outfile) |out| out.close(self.io);
        var length: [8]u8 = undefined;
        std.mem.writeInt(u64, &length, stat.size, .little);
        self.hash.update(&length);
        var pos: u64 = 0;
        while (pos < stat.size) {
            const n: usize = @intCast(@min(self.scratch.len, stat.size - pos));
            const bytes = self.scratch[0..n];
            if (try infile.readPositionalAll(self.io, bytes, pos) != n) return error.Corrupt;
            self.hash.update(bytes);
            if (outfile) |out| try out.writePositionalAll(self.io, bytes, pos);
            pos += n;
        }
        if (outfile) |out| try barrier(self.io, out);
    }
};

fn retained(comptime F: type, a: A, io: Io, src: Io.Dir, dst: ?Io.Dir) ![32]u8 {
    const scratch = try a.alloc(u8, 64 * 1024);
    defer a.free(scratch);
    var walk = Walk{ .a = a, .io = io, .scratch = scratch };
    walk.hash.update("RURAL-GROVE-RETAINED-CUT-1");
    try walk.directory(F, src, dst, 0, false);
    return walk.hash.finalResult();
}

/// Read-only, fully checked evidence. The host persists the cut independently
/// before selecting a deployment. Obtaining it from a rollback candidate tells
/// the host only what that candidate holds, never what was last acknowledged.
pub fn inspect(a: A, io: Io, parent: Io.Dir, leaf: []const u8, encoding: Encoding) !Cut {
    try validateLeaf(leaf);
    const store = try Store.open(io, parent, leaf);
    defer store.close(io);
    const content = switch (encoding) {
        .predecessor => try inspectLocked(legacy, a, io, store),
        .converted => try inspectLocked(Codec, a, io, store),
    };
    return .{ .encoding = encoding, .retained = content };
}

fn inspectLocked(comptime F: type, a: A, io: Io, store: Store) ![32]u8 {
    try verify(F, a, io, store);
    return retained(F, a, io, store.dir, null);
}

/// Convert from the verified predecessor. Each successful publication is a
/// separate directory. No active path or release selector is mutated here.
pub fn convert(a: A, io: Io, parent: Io.Dir, source: []const u8, target: []const u8, expected: Cut, hook: Hook) !Cut {
    if (expected.encoding != .predecessor) return error.WrongEncoding;
    return copy(legacy, a, io, parent, source, target, expected.retained, hook);
}

/// Prepare an exact copy of the current data for a compatible rollback build.
/// Keep the current on-disk write floor and demand the latest trusted cut.
pub fn rollbackCopy(a: A, io: Io, parent: Io.Dir, source: []const u8, target: []const u8, expected: Cut, hook: Hook) !Cut {
    if (expected.encoding != .converted) return error.WrongEncoding;
    return copy(Codec, a, io, parent, source, target, expected.retained, hook);
}

fn copy(comptime F: type, a: A, io: Io, parent: Io.Dir, source: []const u8, target: []const u8, expected: [32]u8, hook: Hook) !Cut {
    try validateLeaf(source);
    try validateLeaf(target);
    if (parent.statFile(io, target, .{ .follow_symlinks = false })) |_| return error.PathAlreadyExists else |err| switch (err) {
        error.FileNotFound => {},
        else => return err,
    }
    const from = try Store.open(io, parent, source);
    defer from.close(io);
    const current = try inspectLocked(F, a, io, from);
    if (!std.mem.eql(u8, &expected, &current)) return error.StaleCut;
    try visit(hook, .source_verified);

    var nonce: [16]u8 = undefined;
    try io.randomSecure(&nonce);
    const staging = staging_prefix.* ++ std.fmt.bytesToHex(nonce, .lower);
    try parent.createDir(io, &staging, .fromMode(0o700));
    // Leave abandoned private staging isolated. A new attempt uses a new
    // directory and does not infer a publishable state from debris.
    try visit(hook, .staging_created);
    const dir = try parent.openDir(io, &staging, .{ .iterate = true, .follow_symlinks = false });
    defer dir.close(io);
    const lock = try dir.createFile(io, "LOCK", .{ .exclusive = true, .lock = .exclusive, .permissions = .fromMode(0o600) });
    defer lock.close(io);
    try barrier(io, lock);
    const copied = try retained(F, a, io, from.dir, dir);
    if (!std.mem.eql(u8, &copied, &current)) return error.StaleCut;
    try syncDir(io, dir);
    try visit(hook, .data_synced);

    const bytes = try @import("grove_commit.zig").Codec(F).read(a, io, from.dir, "FORMAT");
    defer a.free(bytes);
    const identity = try F.decodeFormat(a, bytes);
    defer identity.deinit(a);
    const marker = try Codec.encodeFormat(a, identity);
    defer a.free(marker);
    {
        const file = try dir.createFile(io, "FORMAT", .{ .exclusive = true, .permissions = .fromMode(0o600) });
        defer file.close(io);
        try file.writePositionalAll(io, marker, 0);
        try barrier(io, file);
    }
    try syncDir(io, dir);
    try visit(hook, .marker_synced);
    const verified = try inspectLocked(Codec, a, io, .{ .dir = dir, .lock = lock });
    if (!std.mem.eql(u8, &verified, &current)) return error.Corrupt;
    try visit(hook, .target_verified);
    try publication.install(io, parent, &staging, parent, target);
    visit(hook, .installed) catch return error.PublicationUnknown;
    syncDir(io, parent) catch return error.PublicationUnknown;
    visit(hook, .parent_synced) catch return error.PublicationUnknown;
    return .{ .encoding = .converted, .retained = verified };
}

/// Reopen an installed copy after a lost publication result, or admit a
/// compatible program against the exact externally pinned cut. The host still
/// owns program authorization and exclusive release routing.
pub const Writer = struct {
    store: Store,
    log: receipts.Format2(Codec),

    pub fn open(a: A, io: Io, parent: Io.Dir, leaf: []const u8, expected: Cut) !Writer {
        try validateLeaf(leaf);
        if (expected.encoding != .converted) return error.WrongEncoding;
        const store = try Store.open(io, parent, leaf);
        errdefer store.close(io);
        const current = try inspectLocked(Codec, a, io, store);
        if (!std.mem.eql(u8, &current, &expected.retained)) return error.StaleCut;
        try syncDir(io, parent);
        const marker = try @import("grove_commit.zig").Codec(Codec).read(a, io, store.dir, "FORMAT");
        defer a.free(marker);
        const identity = try Codec.decodeFormat(a, marker);
        defer identity.deinit(a);
        return .{ .store = store, .log = try receipts.Format2(Codec).open(a, io, store.dir, identity, .{}) };
    }

    pub fn close(self: *Writer) void {
        const io = self.log.base.io;
        self.log.close();
        self.store.close(io);
        self.* = undefined;
    }
};
