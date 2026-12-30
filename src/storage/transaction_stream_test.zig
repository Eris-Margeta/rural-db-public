//! Bounded streaming authentication for the transaction Arena profile.
const std = @import("std");
const arena = @import("arena.zig");
const testing = std.testing;
const io = testing.io;
const a = testing.allocator;

fn path(hash: arena.Hash) [71]u8 {
    const hex = arena.hexName(hash);
    return hex[4..6].* ++ [_]u8{'/'} ++ hex;
}

test "transaction streaming authenticates large and empty loose blobs without arena allocations" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var refusing = testing.FailingAllocator.init(a, .{ .fail_index = 0 });
    var store = try arena.Arena.open(a, io, tmp.dir, "arena", .{ .sync = false, .redaction = false });
    defer store.close();
    const data = try a.alloc(u8, (5 << 20) + 37);
    defer a.free(data);
    var random = std.Random.DefaultPrng.init(42);
    random.random().bytes(data);
    const large = try store.put(data);
    const empty = try store.put("");
    const original_allocator = store.allocator;
    store.allocator = refusing.allocator();
    defer store.allocator = original_allocator;
    try store.verifyLooseBlob(large);
    try store.verifyLooseBlob(empty);
    try testing.expect(!refusing.has_induced_failure);
    try testing.expectEqual(0, refusing.alloc_index);

    store.options.max_blob_bytes = data.len - 1;
    try testing.expectError(error.Corrupt, store.verifyLooseBlob(large));
    store.options.max_blob_bytes = data.len;
    try store.verifyLooseBlob(large);
}

test "transaction streaming rejects damage, trailing bytes, short content and bad address tags" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var store = try arena.Arena.open(a, io, tmp.dir, "arena", .{ .sync = false, .redaction = false });
    defer store.close();
    const bytes = [_]u8{0x9a} ** ((128 << 10) + 1);
    const hash = try store.put(&bytes);
    const blob = path(hash);
    const file = try store.dir.openFile(io, &blob, .{ .mode = .read_write });
    defer file.close(io);
    try store.verifyLooseBlob(hash);
    try file.writePositionalAll(io, "x", 64 << 10);
    try testing.expectError(error.Corrupt, store.verifyLooseBlob(hash));
    try file.writePositionalAll(io, "\x9a", 64 << 10);
    try file.writePositionalAll(io, "x", bytes.len);
    try testing.expectError(error.Corrupt, store.verifyLooseBlob(hash));
    try file.setLength(io, bytes.len - 1);
    try testing.expectError(error.Corrupt, store.verifyLooseBlob(hash));
    try file.writePositionalAll(io, "\x9a", bytes.len - 1);
    try store.verifyLooseBlob(hash);
    var wrong = hash;
    wrong[0] = 0x12;
    try testing.expectError(error.Corrupt, store.verifyLooseBlob(wrong));
}

test "transaction streaming distinguishes absence and rejects symlinks and nonregular objects" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var store = try arena.Arena.open(a, io, tmp.dir, "arena", .{ .sync = false, .redaction = false });
    defer store.close();
    const hash = arena.blake3Multihash("known loose file");
    const blob = path(hash);
    try testing.expectError(error.NotFound, store.verifyLooseBlob(hash));
    try testing.expectEqual(hash, try store.put("known loose file"));
    try store.dir.rename(blob[0..2], store.dir, "saved-shard", io);
    try store.dir.symLink(io, "saved-shard", blob[0..2], .{ .is_directory = true });
    try testing.expectError(error.Corrupt, store.verifyLooseBlob(hash));
    try store.dir.deleteFile(io, blob[0..2]);
    try store.dir.rename("saved-shard", store.dir, blob[0..2], io);

    try store.dir.rename(&blob, store.dir, "saved-blob", io);
    try testing.expectError(error.NotFound, store.verifyLooseBlob(hash));
    try store.dir.symLink(io, "../saved-blob", &blob, .{});
    try testing.expectError(error.Corrupt, store.verifyLooseBlob(hash));
    try store.dir.deleteFile(io, &blob);
    try store.dir.createDir(io, &blob, .fromMode(0o700));
    try testing.expectError(error.Corrupt, store.verifyLooseBlob(hash));
}

test "transaction streaming full loose reads transfer the only allocation" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var store = try arena.Arena.open(a, io, tmp.dir, "arena", .{ .sync = false, .redaction = false });
    defer store.close();
    const content = "exact full loose payload";
    const hash = try store.put(content);
    for ([_]?arena.Range{ null, .{ .start = 0, .end = 1024 } }) |range| {
        var single = testing.FailingAllocator.init(a, .{ .fail_index = 1 });
        const read = try store.get(single.allocator(), hash, range);
        defer single.allocator().free(read);
        try testing.expectEqualStrings(content, read);
        try testing.expectEqual(1, single.alloc_index);
        try testing.expect(!single.has_induced_failure);
    }
    var single = testing.FailingAllocator.init(a, .{ .fail_index = 1 });
    try testing.expectError(error.OutOfMemory, store.get(single.allocator(), hash, .{ .start = 1, .end = 7 }));
    try testing.expectEqual(single.allocated_bytes, single.freed_bytes);
    const part = try store.get(a, hash, .{ .start = 1, .end = 7 });
    defer a.free(part);
    try testing.expectEqualStrings(content[1..7], part);
}

test "transaction streaming strict staging preserves damaged bytes and rejects redirected storage" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var store = try arena.Arena.open(a, io, tmp.dir, "arena", .{ .sync = false, .redaction = false, .transaction = .{} });
    defer store.close();
    const bytes = "application body";
    const hash = try store.put(bytes);
    const blob = path(hash);
    try testing.expectEqual(hash, try store.put(bytes));
    try store.dir.writeFile(io, .{ .sub_path = &blob, .data = "evidence" });
    try testing.expectError(error.Corrupt, store.put(bytes));
    const evidence = try store.dir.readFileAlloc(io, &blob, a, .limited(32));
    defer a.free(evidence);
    try testing.expectEqualStrings("evidence", evidence);
    try store.dir.writeFile(io, .{ .sub_path = &blob, .data = bytes });
    try store.dir.rename(blob[0..2], store.dir, "redirected", io);
    try store.dir.symLink(io, "redirected", blob[0..2], .{ .is_directory = true });
    try testing.expectError(error.Corrupt, store.get(a, hash, null));
    try testing.expectError(error.Corrupt, store.put(bytes));
    try testing.expectError(error.Corrupt, store.looseBlobSize(hash));
    try store.dir.deleteFile(io, blob[0..2]);
    try store.dir.rename("redirected", store.dir, blob[0..2], io);
    try store.dir.rename(&blob, store.dir, "saved", io);
    try store.dir.symLink(io, "../saved", &blob, .{});
    try testing.expectError(error.Corrupt, store.get(a, hash, null));
    try testing.expectError(error.Corrupt, store.put(bytes));
    try store.dir.deleteFile(io, &blob);
    try store.dir.hardLink("saved", store.dir, &blob, io, .{});
    try testing.expectError(error.Corrupt, store.get(a, hash, null));
    try testing.expectError(error.Corrupt, store.put(bytes));
}

test "transaction streaming strict reads refuse a chunk-only substitute" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var store = try arena.Arena.open(a, io, tmp.dir, "arena", .{ .sync = false, .redaction = false, .store_id = @splat(1) });
    defer store.close();
    const content = "existing chunk store";
    const hash = try store.putChunked(content);
    const ordinary = try store.get(a, hash, null);
    defer a.free(ordinary);
    try testing.expectEqualStrings(content, ordinary);
    store.options.transaction = .{};
    try testing.expectError(error.NotFound, store.get(a, hash, null));
    try testing.expectEqual(hash, try store.put(content));
    try store.verifyLooseBlob(hash);
}

const ReadObservation = struct {
    const File = std.Io.File;
    const Fault = enum { none, extend, truncate, short, read_failure, stat_failure, changed_inode, changed_links, changed_mtime, changed_ctime };
    threadlocal var active: ?*ReadObservation = null;

    target: File,
    size: usize,
    fault: Fault,
    calls: usize = 0,
    returned: usize = 0,
    checked: bool = false,

    fn read(ctx: ?*anyopaque, file: File, data: []const []u8, offset: u64) File.ReadPositionalError!usize {
        const obs = active.?;
        obs.calls += 1;
        if (obs.fault == .read_failure) return error.InputOutput;
        if (obs.fault == .short and obs.returned != 0) return 0;
        const dest = if (obs.fault == .short) &[_][]u8{data[0][0..1]} else data;
        const n = try io.vtable.fileReadPositional(ctx, file, dest, offset);
        obs.returned += n;
        if (n != 0 and obs.returned == obs.size) switch (obs.fault) {
            .extend => obs.target.writePositionalAll(io, "x", obs.size) catch return error.InputOutput,
            .truncate => obs.target.setLength(io, obs.size - 1) catch return error.InputOutput,
            else => {},
        };
        return n;
    }

    fn stat(ctx: ?*anyopaque, file: File) File.StatError!File.Stat {
        var value = try io.vtable.fileStat(ctx, file);
        const obs = active.?;
        if (obs.returned == 0) return value;
        obs.checked = true;
        switch (obs.fault) {
            .stat_failure => return error.AccessDenied,
            .changed_inode => value.inode ^= 1,
            .changed_links => value.nlink = 2,
            .changed_mtime => value.mtime.nanoseconds += 1,
            .changed_ctime => value.ctime.nanoseconds += 1,
            else => {},
        }
        return value;
    }
};

const Operation = enum { get, range, verify };

fn readObject(store: *arena.Arena, hash: arena.Hash, operation: Operation, original: []const u8) !void {
    if (operation == .verify) return store.verifyLooseBlob(hash);
    const range: ?arena.Range = if (operation == .range) .{ .start = 1, .end = 3 } else null;
    const bytes = try store.get(a, hash, range);
    defer a.free(bytes);
    try testing.expectEqualSlices(u8, if (operation == .range) original[1..3] else original, bytes);
}

test "transaction streaming binds the complete measured read to a stable opened object" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var store = try arena.Arena.open(a, io, tmp.dir, "arena", .{ .transaction = .{}, .sync = false, .redaction = false });
    defer store.close();
    const body = "authenticated through the last byte";
    const hash = try store.put(body);
    const blob = path(hash);
    const target = try store.dir.openFile(io, &blob, .{ .mode = .read_write });
    defer target.close(io);
    var table = io.vtable.*;
    table.fileReadPositional = ReadObservation.read;
    table.fileStat = ReadObservation.stat;
    store.io = .{ .userdata = io.userdata, .vtable = &table };
    defer store.io = io;
    for (std.enums.values(Operation)) |op| {
        for (std.enums.values(ReadObservation.Fault)) |fault| {
            try target.setLength(io, body.len);
            try target.writePositionalAll(io, body, 0);
            var obs: ReadObservation = .{ .target = target, .size = body.len, .fault = fault };
            ReadObservation.active = &obs;
            defer ReadObservation.active = null;
            var meter: @import("transaction_loose.zig").Meter = .{ .visits = 1, .bytes = body.len };
            store.options.transaction.?.meter = &meter;
            defer store.options.transaction.?.meter = null;
            const result = readObject(&store, hash, op, body);
            switch (fault) {
                .none => try result,
                .read_failure => try testing.expectError(error.InputOutput, result),
                .stat_failure => try testing.expectError(error.AccessDenied, result),
                else => try testing.expectError(error.Corrupt, result),
            }
            try testing.expectEqual(0, meter.visits);
            try testing.expectEqual(0, meter.bytes);
            if (fault == .short or fault == .read_failure) continue;
            try testing.expectEqual(1, obs.calls);
            try testing.expectEqual(body.len, obs.returned);
            try testing.expect(obs.checked);
        }
    }
}

test "transaction streaming authenticates empty objects and the last byte across a chunk boundary" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var store = try arena.Arena.open(a, io, tmp.dir, "arena", .{ .transaction = .{}, .sync = false, .redaction = false });
    defer store.close();
    const empty = try store.put("");
    try readObject(&store, empty, .get, "");
    try readObject(&store, empty, .verify, "");
    const body = [_]u8{0x85} ** ((64 << 10) + 1);
    const hash = try store.put(&body);
    try readObject(&store, hash, .verify, &body);
    const blob = path(hash);
    const target = try store.dir.openFile(io, &blob, .{ .mode = .read_write });
    defer target.close(io);
    try target.writePositionalAll(io, "x", body.len - 1);
    for (std.enums.values(Operation)) |op| try testing.expectError(error.Corrupt, readObject(&store, hash, op, &body));
}

test "transaction streaming refuses a changed object after charging its opening size" {
    const Grow = struct {
        file: std.Io.File,
        calls: usize = 0,

        fn afterCharge(ctx: *anyopaque, _: arena.Hash, size: u64) !void {
            const self: *@This() = @ptrCast(@alignCast(ctx));
            self.calls += 1;
            try self.file.writePositionalAll(io, "extra", size);
        }
    };
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var store = try arena.Arena.open(a, io, tmp.dir, "arena", .{ .transaction = .{}, .sync = false, .redaction = false });
    defer store.close();
    const body = "charge the opened bytes";
    const hash = try store.put(body);
    const blob = path(hash);
    var grow: Grow = .{ .file = try store.dir.openFile(io, &blob, .{ .mode = .read_write }) };
    defer grow.file.close(io);
    var meter: @import("transaction_loose.zig").Meter = .{
        .visits = 4,
        .bytes = 4 * body.len,
        .observe = .{ .context = &grow, .visit = Grow.afterCharge },
    };
    store.options.transaction.?.meter = &meter;
    defer store.options.transaction.?.meter = null;
    try testing.expectError(error.Corrupt, store.looseBlobSize(hash));
    var table = io.vtable.*;
    table.fileReadPositional = ReadObservation.read;
    store.io = .{ .userdata = io.userdata, .vtable = &table };
    defer store.io = io;
    for (std.enums.values(Operation)) |op| {
        try grow.file.setLength(io, body.len);
        var obs: ReadObservation = .{ .target = grow.file, .size = body.len, .fault = .none };
        ReadObservation.active = &obs;
        defer ReadObservation.active = null;
        try testing.expectError(error.Corrupt, readObject(&store, hash, op, body));
        try testing.expectEqual(body.len, obs.returned);
    }
    try testing.expectEqual(4, grow.calls);
    try testing.expectEqual(0, meter.bytes);
    try testing.expectEqual(0, meter.visits);
}
