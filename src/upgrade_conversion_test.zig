//! RU-18 exercises the installed bytes with both the predecessor and the
//! opt-in Grove reader/writer. Error injection leaves staging on disk.
const std = @import("std");
const conversion = @import("storage/upgrade_conversion.zig");
const grove_abi = @import("grove_abi.zig");
const grove = grove_abi.legacy_server;
const legacy = @import("storage/grove_format.zig");
const receipt = @import("storage/receipt_log.zig");
const arena = @import("storage/arena.zig");
const e = std.testing;
const a = e.allocator;
const io = e.io;
const Io = std.Io;
const at = "2026-01-01T00:00:00Z";
const before = "{\"x\":1}";
const after = "{\"x\":2}";
const empty_tree = &.{ 0, 0, 0, 0, 0 };
const node = "local";
const key = "views/local";
const max_marker = Io.Limit.limited(1024);

fn path(tmp: *const e.TmpDir, leaf: []const u8, buffer: []u8) ![]const u8 {
    return std.fmt.bufPrint(buffer, ".zig-cache/tmp/{s}/{s}", .{ tmp.sub_path, leaf });
}

pub fn prepare(tmp: *const e.TmpDir) !legacy.Hash {
    var buffer: [256]u8 = undefined;
    const source = try path(tmp, "source", &buffer);
    {
        const store = try grove.openV1(source, node);
        defer grove.close(store);
        var result: grove.Buffer = .{};
        defer grove.freeBuffer(result);
        try e.expectEqual(0, grove_abi.test_api.append(store, node.ptr, node.len, "t", 1, at.ptr, at.len, before.ptr, before.len, &result));
    }
    const dir = try tmp.dir.openDir(io, "source", .{});
    defer dir.close(io);
    try dir.createDir(io, ".embedder", .default_dir);
    try dir.writeFile(io, .{ .sub_path = ".embedder/opaque", .data = "opaque embedder state" });
    var objects = try arena.Arena.open(a, io, dir, "arena", .{ .redaction = true });
    defer objects.close();
    const object = try objects.put(empty_tree);
    const store = try grove.openV1(source, node);
    defer grove.close(store);
    var has_current: i32 = undefined;
    var value: legacy.Hash = undefined;
    try e.expectEqual(0, grove.cas(store, key.ptr, key.len, null, &object, &has_current, &value));
    return object;
}

pub fn inspect(parent: Io.Dir, leaf: []const u8, encoding: conversion.Encoding) !conversion.Cut {
    return conversion.inspect(a, io, parent, leaf, encoding);
}

pub fn expectNoTarget(parent: Io.Dir, leaf: []const u8) !void {
    try e.expectError(error.FileNotFound, parent.statFile(io, leaf, .{ .follow_symlinks = false }));
}

const Interruption = struct {
    at: conversion.Step,
    hit: bool = false,

    fn cut(context: *anyopaque, step: conversion.Step) !void {
        const self: *Interruption = @ptrCast(@alignCast(context));
        if (self.at == step) {
            self.hit = true;
            return error.Interrupted;
        }
    }

    fn hook(self: *Interruption) conversion.Hook {
        return .{ .context = self, .visit = cut };
    }
};

pub fn expectPredecessorRefused(tmp: *const e.TmpDir, leaf: []const u8) !void {
    var buffer: [256]u8 = undefined;
    const directory = try path(tmp, leaf, &buffer);
    try e.expectError(error.UnsupportedVersion, grove.openV1(directory, node));
    var opened: ?*grove.Handle = null;
    const code = grove.openReadHandle(directory.ptr, directory.len, &opened);
    defer if (opened) |handle| grove.close(handle);
    try e.expectEqual(grove.status(error.UnsupportedVersion), @as(u32, @intCast(code)));
    try e.expectEqual(null, opened);
}

pub fn acknowledgePredecessorSuffix(tmp: *const e.TmpDir, leaf: []const u8, object: legacy.Hash) !legacy.Hash {
    var buffer: [256]u8 = undefined;
    const writer = try grove.openV1(try path(tmp, leaf, &buffer), node);
    defer grove.close(writer);
    var result: grove.Buffer = .{};
    defer grove.freeBuffer(result);
    try e.expectEqual(0, grove_abi.test_api.append(writer, node.ptr, node.len, "t", 1, at.ptr, at.len, after.ptr, after.len, &result));
    const reply = (result.ptr orelse return error.MissingAcknowledgment)[0..result.len];
    const row = try receipt.decode(reply);
    try e.expectEqual(reply.len, row.consumed);
    try e.expectEqual(2, row.receipt.seq);
    try e.expectEqualStrings(after, row.receipt.body);
    var has_current: i32 = undefined;
    var current: legacy.Hash = undefined;
    try e.expectEqual(0, grove.cas(writer, key.ptr, key.len, &object, &row.receipt.hash, &has_current, &current));
    try e.expectEqual(0, grove.checkpoint(writer));
    return row.receipt.hash;
}

pub fn acknowledgeConvertedSuffix(parent: Io.Dir, leaf: []const u8, cut: conversion.Cut, object: legacy.Hash) !legacy.Hash {
    var writer = try conversion.Writer.open(a, io, parent, leaf, cut);
    defer writer.close();
    const row = try writer.log.append(node, "t", at, after);
    defer receipt.freeReceipt(a, row);
    try e.expectEqual(2, row.seq);
    try e.expectEqual(receipt.CasResult.swapped, try writer.log.cas(key, object, row.hash));
    try writer.log.checkpoint();
    return row.hash;
}

pub fn expectPredecessorTwoReceipts(tmp: *const e.TmpDir, leaf: []const u8, expected_suffix: legacy.Hash, object: legacy.Hash) !void {
    var buffer: [256]u8 = undefined;
    const directory = try path(tmp, leaf, &buffer);
    var opened: ?*grove.Handle = null;
    const code = grove.openReadHandle(directory.ptr, directory.len, &opened);
    defer if (opened) |handle| grove.close(handle);
    try e.expectEqual(0, code);
    const reader = opened orelse return error.MissingReader;
    var bytes: grove.Buffer = .{};
    defer grove.freeBuffer(bytes);
    try e.expectEqual(0, grove.logRead(reader, node.ptr, node.len, 1, 10, &bytes));
    const payload = (bytes.ptr orelse return error.MissingAcknowledgment)[0..bytes.len];
    const first = try receipt.decode(payload);
    const second = try receipt.decode(payload[first.consumed..]);
    try e.expectEqual(payload.len, first.consumed + second.consumed);
    try expectReceiptChain(first.receipt, second.receipt, expected_suffix);
    var found: i32 = undefined;
    var value: legacy.Hash = undefined;
    try e.expectEqual(0, grove.getKey(reader, key.ptr, key.len, &found, &value));
    try e.expectEqual(1, found);
    try e.expectEqual(expected_suffix, value);
    try expectRetainedContent(tmp.dir, leaf, object);
}

fn expectReceiptChain(first: receipt.Receipt, second: receipt.Receipt, expected_suffix: legacy.Hash) !void {
    try e.expectEqual(1, first.seq);
    try e.expectEqual(2, second.seq);
    try e.expectEqualStrings(before, first.body);
    try e.expectEqualStrings(after, second.body);
    try e.expectEqual(first.hash, second.prev);
    try e.expectEqual(expected_suffix, second.hash);
}

pub fn expectTwoReceipts(parent: Io.Dir, leaf: []const u8, cut: conversion.Cut, expected_suffix: legacy.Hash, object: legacy.Hash) !void {
    var store = try conversion.Writer.open(a, io, parent, leaf, cut);
    defer store.close();
    const rows = try store.log.read(a, node, 1, 10);
    defer receipt.freeReceipts(a, rows);
    try e.expectEqual(2, rows.len);
    try expectReceiptChain(rows[0], rows[1], expected_suffix);
    try e.expectEqual(expected_suffix, (try store.log.getKey(key)).?);
    try expectRetainedContent(parent, leaf, object);
}

fn expectRetainedContent(parent: Io.Dir, leaf: []const u8, object: legacy.Hash) !void {
    const dir = try parent.openDir(io, leaf, .{});
    defer dir.close(io);
    const opaque_bytes = try dir.readFileAlloc(io, ".embedder/opaque", a, max_marker);
    defer a.free(opaque_bytes);
    try e.expectEqualStrings("opaque embedder state", opaque_bytes);
    var objects = try arena.Arena.openReadOnly(a, io, dir, "arena", .{ .redaction = true });
    defer objects.close();
    const data = try objects.get(a, object, null);
    defer a.free(data);
    try e.expectEqualSlices(u8, empty_tree, data);
}

test "RU-18 conversion cuts only publish a whole verified store and keep the predecessor bytes" {
    for (std.enums.values(conversion.Step)) |step| {
        var tmp = e.tmpDir(.{});
        defer tmp.cleanup();
        _ = try prepare(&tmp);
        const first = try inspect(tmp.dir, "source", .predecessor);
        const original = try tmp.dir.readFileAlloc(io, "source/FORMAT", a, max_marker);
        defer a.free(original);
        var fault: Interruption = .{ .at = step };
        const published = step == .installed or step == .parent_synced;
        try e.expectError(if (published) error.PublicationUnknown else error.Interrupted, conversion.convert(a, io, tmp.dir, "source", "target", first, fault.hook()));
        try e.expect(fault.hit);
        try e.expectEqual(first, try inspect(tmp.dir, "source", .predecessor));
        const same = try tmp.dir.readFileAlloc(io, "source/FORMAT", a, max_marker);
        defer a.free(same);
        try e.expectEqualSlices(u8, original, same);
        const expected: conversion.Cut = .{ .encoding = .converted, .retained = first.retained };
        if (published) {
            try e.expectEqual(expected, try inspect(tmp.dir, "target", .converted));
        } else {
            try expectNoTarget(tmp.dir, "target");
            try e.expectEqual(expected, try conversion.convert(a, io, tmp.dir, "source", "target", first, null));
        }
        try expectPredecessorRefused(&tmp, "target");
        var opened = try conversion.Writer.open(a, io, tmp.dir, "target", expected);
        defer opened.close();
        try e.expectEqual(1, try opened.log.head(node));
    }
}

test "RU-18 conversion rollback copies the acknowledged suffix and refuses old or stale state" {
    var tmp = e.tmpDir(.{});
    defer tmp.cleanup();
    const object = try prepare(&tmp);
    const first = try inspect(tmp.dir, "source", .predecessor);
    const converted = try conversion.convert(a, io, tmp.dir, "source", "upgrade", first, null);
    _ = try conversion.rollbackCopy(a, io, tmp.dir, "upgrade", "before-suffix", converted, null);
    const old_slot = try tmp.dir.readFileAlloc(io, "source/log/local/COMMIT.A", a, max_marker);
    defer a.free(old_slot);
    const slot = try tmp.dir.readFileAlloc(io, "upgrade/log/local/COMMIT.A", a, max_marker);
    defer a.free(slot);
    try e.expectEqual(2, std.mem.readInt(u16, old_slot[8..10], .little));
    try e.expectEqual(4, std.mem.readInt(u16, slot[8..10], .little));
    try e.expectError(error.UnsupportedVersion, legacy.decodeCommitSlot(a, slot));
    try e.expectEqualSlices(u8, old_slot[16 .. old_slot.len - 32], slot[16 .. slot.len - 32]);
    {
        var writer = try conversion.Writer.open(a, io, tmp.dir, "upgrade", converted);
        defer writer.close();
        try e.expectError(error.WouldBlock, conversion.rollbackCopy(a, io, tmp.dir, "upgrade", "busy", converted, null));
    }
    const acknowledged = try acknowledgeConvertedSuffix(tmp.dir, "upgrade", converted, object);
    const current = try inspect(tmp.dir, "upgrade", .converted);
    try e.expect(!std.meta.eql(converted, current));
    try e.expectError(error.StaleCut, conversion.Writer.open(a, io, tmp.dir, "before-suffix", current));
    try e.expectError(error.StaleCut, conversion.rollbackCopy(a, io, tmp.dir, "before-suffix", "stale", current, null));
    try e.expectError(error.UnsupportedVersion, conversion.rollbackCopy(a, io, tmp.dir, "source", "predecessor-snapshot", current, null));
    try e.expectError(error.WrongEncoding, conversion.rollbackCopy(a, io, tmp.dir, "source", "old-floor", first, null));
    try expectNoTarget(tmp.dir, "stale");
    try expectNoTarget(tmp.dir, "predecessor-snapshot");
    try expectNoTarget(tmp.dir, "old-floor");
    try expectNoTarget(tmp.dir, "busy");
    try e.expectError(error.PathAlreadyExists, conversion.rollbackCopy(a, io, tmp.dir, "upgrade", "before-suffix", current, null));
    try e.expectEqual(converted, try inspect(tmp.dir, "before-suffix", .converted));
    for (std.enums.values(conversion.Step), 0..) |step, index| {
        var name_buffer: [32]u8 = undefined;
        const leaf = try std.fmt.bufPrint(&name_buffer, "rollback-{d}", .{index});
        var fault: Interruption = .{ .at = step };
        const published = step == .installed or step == .parent_synced;
        try e.expectError(if (published) error.PublicationUnknown else error.Interrupted, conversion.rollbackCopy(a, io, tmp.dir, "upgrade", leaf, current, fault.hook()));
        try e.expect(fault.hit);
        if (!published) {
            try expectNoTarget(tmp.dir, leaf);
            try e.expectEqual(current, try conversion.rollbackCopy(a, io, tmp.dir, "upgrade", leaf, current, null));
        }
        try expectPredecessorRefused(&tmp, leaf);
        try expectTwoReceipts(tmp.dir, leaf, current, acknowledged, object);
    }
}

test "RU-18 conversion refuses pinned metadata, corrupt slots and changed retained content" {
    var tmp = e.tmpDir(.{});
    defer tmp.cleanup();
    _ = try prepare(&tmp);
    const first = try inspect(tmp.dir, "source", .predecessor);
    try tmp.dir.writeFile(io, .{ .sub_path = "source/.embedder/opaque", .data = "different host state" });
    try e.expectError(error.StaleCut, conversion.convert(a, io, tmp.dir, "source", "changed", first, null));
    try expectNoTarget(tmp.dir, "changed");
    const current = try inspect(tmp.dir, "source", .predecessor);
    _ = try conversion.convert(a, io, tmp.dir, "source", "upgrade", current, null);
    const raw = try tmp.dir.readFileAlloc(io, "source/FORMAT", a, max_marker);
    defer a.free(raw);
    var marker = try legacy.decodeFormat(a, raw);
    defer marker.deinit(a);
    marker.pinned = true;
    const pinned = try legacy.encodeFormat(a, marker);
    defer a.free(pinned);
    try tmp.dir.writeFile(io, .{ .sub_path = "source/FORMAT", .data = pinned });
    try e.expectError(error.UnsupportedVersion, conversion.convert(a, io, tmp.dir, "source", "pinned", current, null));
    try expectNoTarget(tmp.dir, "pinned");
    try tmp.dir.writeFile(io, .{ .sub_path = "upgrade/log/local/COMMIT.A", .data = "damaged slot" });
    const converted: conversion.Cut = .{ .encoding = .converted, .retained = current.retained };
    try e.expectError(error.Corrupt, conversion.rollbackCopy(a, io, tmp.dir, "upgrade", "damaged", converted, null));
    try expectNoTarget(tmp.dir, "damaged");
}
