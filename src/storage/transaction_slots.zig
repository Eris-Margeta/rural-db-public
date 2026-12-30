//! Alternating publication records for the isolated transaction profile.
//! All operations require the caller to hold the exclusive store LOCK.
const std = @import("std");

const Io = std.Io;
const Blake3 = std.crypto.hash.Blake3;

pub const Scope = @import("grant_envelope.zig").Scope;
pub const Hash = [34]u8;

pub const names = [2][]const u8{ "TXN-SLOT-0", "TXN-SLOT-1" };

pub const Slot = struct {
    scope: Scope,
    epoch: u64,
    generation: u64,
    descriptor: Hash,
    previous: ?Hash,
};

pub const Step = enum { write, file_sync, rename, directory_sync };
pub const Hook = struct {
    context: *anyopaque,
    visit: *const fn (*anyopaque, Step) anyerror!void,
};

const magic = "RUTXSLOT";
const version: u16 = 1;

// Magic, version, scope, epoch, generation, descriptor, predecessor tag,
// predecessor storage, and a BLAKE3 checksum over all preceding bytes.
const body_len = 143;
pub const slot_len = body_len + Blake3.digest_length;

fn validHash(hash: Hash) bool {
    return hash[0] == 0x1e and hash[1] == 0x20;
}

fn validSlot(slot: Slot) bool {
    if (slot.epoch == 0 or !validHash(slot.descriptor)) return false;
    const previous = slot.previous orelse return slot.generation == 0;
    return slot.generation != 0 and validHash(previous) and !std.mem.eql(u8, &previous, &slot.descriptor);
}

fn indexFor(generation: u64) usize {
    return @intCast(generation & 1);
}

fn checksum(bytes: *[slot_len]u8) void {
    Blake3.hash(bytes[0..body_len], bytes[body_len..], .{});
}

fn encode(slot: Slot) [slot_len]u8 {
    var bytes = [_]u8{0} ** slot_len;
    bytes[0..8].* = magic.*;
    std.mem.writeInt(u16, bytes[8..10], version, .little);
    bytes[10..26].* = slot.scope.store_id;
    bytes[26..42].* = slot.scope.tenant_id;
    bytes[42..58].* = slot.scope.domain_id;
    std.mem.writeInt(u64, bytes[58..66], slot.epoch, .little);
    std.mem.writeInt(u64, bytes[66..74], slot.generation, .little);
    bytes[74..108].* = slot.descriptor;
    if (slot.previous) |previous| {
        bytes[108] = 1;
        bytes[109..body_len].* = previous;
    }
    checksum(&bytes);
    return bytes;
}

fn decode(bytes: *const [slot_len]u8) !Slot {
    if (!std.mem.eql(u8, bytes[0..8], magic)) return error.Corrupt;
    var digest: [Blake3.digest_length]u8 = undefined;
    Blake3.hash(bytes[0..body_len], &digest, .{});
    if (!std.mem.eql(u8, bytes[body_len..], &digest)) return error.Corrupt;
    if (std.mem.readInt(u16, bytes[8..10], .little) != version) return error.UnsupportedFormat;

    const slot: Slot = .{
        .scope = .{
            .store_id = bytes[10..26].*,
            .tenant_id = bytes[26..42].*,
            .domain_id = bytes[42..58].*,
        },
        .epoch = std.mem.readInt(u64, bytes[58..66], .little),
        .generation = std.mem.readInt(u64, bytes[66..74], .little),
        .descriptor = bytes[74..108].*,
        .previous = switch (bytes[108]) {
            0 => if (std.mem.allEqual(u8, bytes[109..body_len], 0)) null else return error.Corrupt,
            1 => bytes[109..body_len].*,
            else => return error.Corrupt,
        },
    };
    if (!validSlot(slot)) return error.Corrupt;
    return slot;
}

const OpenedSlot = struct {
    file: Io.File,
    stat: Io.File.Stat,
};

fn statSlotPath(io: Io, dir: Io.Dir, index: usize) !Io.File.Stat {
    return dir.statFile(io, names[index], .{ .follow_symlinks = false }) catch |err| switch (err) {
        error.FileNotFound => return error.Corrupt,
        else => return err,
    };
}

fn validSlotStat(stat: Io.File.Stat) bool {
    return stat.kind == .file and stat.nlink == 1 and stat.size == slot_len;
}

fn matchesSlotStat(expected: Io.File.Stat, actual: Io.File.Stat) bool {
    return validSlotStat(actual) and expected.inode == actual.inode and
        std.meta.eql(expected.mtime, actual.mtime) and std.meta.eql(expected.ctime, actual.ctime);
}

fn openSlot(io: Io, dir: Io.Dir, index: usize) !OpenedSlot {
    // Check kind before opening so an unexpected special file cannot block.
    const expected = try statSlotPath(io, dir, index);
    if (!validSlotStat(expected)) return error.Corrupt;
    // The descriptor stat below rejects directories before any read.
    const file = dir.openFile(io, names[index], .{ .follow_symlinks = false }) catch |err| switch (err) {
        error.FileNotFound, error.SymLinkLoop, error.IsDir => return error.Corrupt,
        else => return err,
    };
    errdefer file.close(io);
    const opened = try file.stat(io);
    if (!matchesSlotStat(expected, opened)) return error.Corrupt;
    return .{ .file = file, .stat = opened };
}

fn readSlot(io: Io, dir: Io.Dir, index: usize, opened: OpenedSlot, scope: Scope, epoch: u64) !Slot {
    var bytes: [slot_len]u8 = undefined;
    if (try opened.file.readPositionalAll(io, &bytes, 0) != slot_len) return error.Corrupt;
    // Recheck the named file for trailing data and changes during the read.
    if (!matchesSlotStat(opened.stat, try statSlotPath(io, dir, index))) return error.Corrupt;
    const slot = try decode(&bytes);
    if (!slot.scope.eql(scope) or slot.epoch != epoch) return error.Corrupt;
    return slot;
}

fn readSlotAt(io: Io, dir: Io.Dir, index: usize, scope: Scope, epoch: u64) !Slot {
    const opened = try openSlot(io, dir, index);
    defer opened.file.close(io);
    return readSlot(io, dir, index, opened, scope, epoch);
}

/// The transaction domain is one local filesystem on one storage stack.
/// On macOS require the device flush request in addition to the file or
/// directory sync. Never advertise success on an unsupported filesystem.
pub fn barrier(io: Io, file: Io.File) !void {
    try file.sync(io);
    if (comptime @import("builtin").os.tag == .macos) {
        while (true) {
            const rc = std.c.fcntl(file.handle, std.c.F.FULLFSYNC);
            switch (std.posix.errno(rc)) {
                .SUCCESS => return,
                .INTR => continue,
                .NOSPC => return error.NoSpaceLeft,
                .DQUOT => return error.DiskQuota,
                .INVAL, .OPNOTSUPP => return error.FullSyncUnavailable,
                else => return error.InputOutput,
            }
        }
    }
}

fn syncDirectory(io: Io, dir: Io.Dir) !void {
    const file = try dir.openFile(io, ".", .{ .allow_directory = true });
    defer file.close(io);
    try barrier(io, file);
}

/// Establish both required records. A partially initialized directory must
/// fail recovery, and a repeated initialize must never repair missing records.
pub fn initialize(io: Io, dir: Io.Dir, genesis: Slot) !void {
    if (genesis.generation != 0 or !validSlot(genesis)) return error.InvalidSlot;
    for (names) |name| {
        if (dir.statFile(io, name, .{ .follow_symlinks = false })) |_| {
            return error.PathAlreadyExists;
        } else |err| switch (err) {
            error.FileNotFound => {},
            else => return err,
        }
    }

    const bytes = encode(genesis);
    for (names) |name| {
        const file = try dir.createFile(io, name, .{
            .exclusive = true,
            .truncate = false,
            .permissions = .fromMode(0o600),
        });
        defer file.close(io);
        try file.writePositionalAll(io, &bytes, 0);
        try barrier(io, file);
    }
    try syncDirectory(io, dir);
}

/// Select the highest verified generation. Both files are required even when
/// the older record would be sufficient to resolve a historical operation.
pub fn load(io: Io, dir: Io.Dir, scope: Scope, epoch: u64) !Slot {
    const slots = [2]Slot{
        try readSlotAt(io, dir, 0, scope, epoch),
        try readSlotAt(io, dir, 1, scope, epoch),
    };
    if (slots[0].generation == 0 and slots[1].generation == 0) {
        if (!std.meta.eql(slots[0], slots[1])) return error.Corrupt;
        return slots[0];
    }
    if (indexFor(slots[0].generation) != 0 or indexFor(slots[1].generation) != 1)
        return error.Corrupt;

    const newest = @intFromBool(slots[1].generation > slots[0].generation);
    const current = slots[newest];
    const prior = slots[1 - newest];
    const previous = current.previous orelse return error.Corrupt;
    if (current.generation - prior.generation != 1 or !std.mem.eql(u8, &previous, &prior.descriptor))
        return error.Corrupt;
    return current;
}

/// Revalidate and durably cover a selected record after its dependencies
/// have been verified by the caller.
pub fn confirm(io: Io, dir: Io.Dir, slot: Slot) !void {
    const selected = try load(io, dir, slot.scope, slot.epoch);
    if (!std.meta.eql(selected, slot)) return error.StaleGeneration;
    const index = indexFor(slot.generation);
    const opened = try openSlot(io, dir, index);
    defer opened.file.close(io);
    if (!std.meta.eql(try readSlot(io, dir, index, opened, slot.scope, slot.epoch), slot)) return error.Corrupt;
    try barrier(io, opened.file);
    try syncDirectory(io, dir);
}

fn visit(fault: ?Hook, step: Step) !void {
    if (fault) |hook| try hook.visit(hook.context, step);
}

/// The caller must fence after any error. Recovery can observe the successor
/// after the rename has occurred even if this method returned an error.
pub fn publish(io: Io, dir: Io.Dir, base: Slot, next: Slot, fault: ?Hook) !void {
    const current = try load(io, dir, base.scope, base.epoch);
    if (!std.meta.eql(current, base)) return error.StaleGeneration;
    const generation = std.math.add(u64, base.generation, 1) catch return error.InvalidSlot;
    if (!next.scope.eql(base.scope) or next.epoch != base.epoch or next.generation != generation or
        !validSlot(next) or !std.mem.eql(u8, &next.previous.?, &base.descriptor)) return error.InvalidSlot;

    var staged = try dir.createFileAtomic(io, names[indexFor(generation)], .{
        .replace = true,
        .permissions = .fromMode(0o600),
    });
    defer staged.deinit(io);
    const bytes = encode(next);
    try staged.file.writePositionalAll(io, &bytes, 0);
    try visit(fault, .write);
    try barrier(io, staged.file);
    try visit(fault, .file_sync);
    try staged.replace(io);
    try visit(fault, .rename);
    try syncDirectory(io, dir);
    try visit(fault, .directory_sync);
}

const testing = std.testing;
const test_scope: Scope = .{
    .store_id = @splat(1),
    .tenant_id = @splat(2),
    .domain_id = @splat(3),
};

fn testSlot(generation: u64) Slot {
    return .{
        .scope = test_scope,
        .epoch = 7,
        .generation = generation,
        .descriptor = testHash(generation),
        .previous = if (generation == 0) null else testHash(generation - 1),
    };
}

fn testHash(generation: u64) Hash {
    var hash: Hash = undefined;
    hash[0..2].* = .{ 0x1e, 0x20 };
    Blake3.hash(std.mem.asBytes(&generation), hash[2..], .{});
    return hash;
}

fn replaceTestSlot(dir: Io.Dir, index: usize, bytes: []const u8) !void {
    const file = try dir.createFile(testing.io, names[index], .{});
    defer file.close(testing.io);
    try file.writePositionalAll(testing.io, bytes, 0);
}

test "transaction slots initialize once and alternate without rewriting the predecessor" {
    const io = testing.io;
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const dir = tmp.dir;
    const genesis = testSlot(0);
    try testing.expectError(error.Corrupt, load(io, dir, test_scope, genesis.epoch));
    try initialize(io, dir, genesis);
    try testing.expectError(error.PathAlreadyExists, initialize(io, dir, genesis));
    try testing.expectEqual(genesis, try load(io, dir, test_scope, genesis.epoch));
    try confirm(io, dir, genesis);

    for (1..5) |generation| {
        const prior = testSlot(generation - 1);
        const next = testSlot(generation);
        const prior_name = names[indexFor(prior.generation)];
        const prior_stat = try dir.statFile(io, prior_name, .{});
        try publish(io, dir, prior, next, null);
        const after = try dir.statFile(io, prior_name, .{});
        try testing.expectEqual(prior_stat.inode, after.inode);
        try testing.expectEqual(prior_stat.mtime, after.mtime);
        try testing.expectEqual(prior, try readSlotAt(io, dir, indexFor(prior.generation), test_scope, genesis.epoch));
        try testing.expectEqual(next, try load(io, dir, test_scope, genesis.epoch));
        try confirm(io, dir, next);
        try testing.expectError(error.StaleGeneration, confirm(io, dir, prior));
        try testing.expectError(error.StaleGeneration, publish(io, dir, prior, next, null));
    }
}

test "transaction slots refuse invalid successors before publication" {
    const io = testing.io;
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const genesis = testSlot(0);
    try initialize(io, tmp.dir, genesis);
    var next = testSlot(1);
    next.previous = testHash(4);
    try testing.expectError(error.InvalidSlot, publish(io, tmp.dir, genesis, next, null));
    next = testSlot(1);
    next.descriptor[0] = 0xff;
    try testing.expectError(error.InvalidSlot, publish(io, tmp.dir, genesis, next, null));
    try testing.expectError(error.InvalidSlot, publish(io, tmp.dir, genesis, testSlot(2), null));
    try testing.expectEqual(genesis, try load(io, tmp.dir, test_scope, genesis.epoch));
}

test "transaction slots never recover by ignoring either damaged or missing file" {
    const io = testing.io;
    for (names, 0..) |name, index| {
        var tmp = testing.tmpDir(.{});
        defer tmp.cleanup();
        const genesis = testSlot(0);
        try initialize(io, tmp.dir, genesis);
        try publish(io, tmp.dir, genesis, testSlot(1), null);
        try publish(io, tmp.dir, testSlot(1), testSlot(2), null);

        const original = encode(testSlot(2 - index));
        var damaged = original;
        damaged[74] ^= 1;
        try replaceTestSlot(tmp.dir, index, &damaged);
        try testing.expectError(error.Corrupt, load(io, tmp.dir, test_scope, genesis.epoch));
        try replaceTestSlot(tmp.dir, index, original[0 .. original.len - 1]);
        try testing.expectError(error.Corrupt, load(io, tmp.dir, test_scope, genesis.epoch));
        try replaceTestSlot(tmp.dir, index, &(original ++ [_]u8{0}));
        try testing.expectError(error.Corrupt, load(io, tmp.dir, test_scope, genesis.epoch));
        try tmp.dir.deleteFile(io, name);
        try testing.expectError(error.Corrupt, load(io, tmp.dir, test_scope, genesis.epoch));
        try testing.expectError(error.PathAlreadyExists, initialize(io, tmp.dir, genesis));
        try testing.expectError(error.Corrupt, load(io, tmp.dir, test_scope, genesis.epoch));
    }
}

test "transaction slots read each intact record once" {
    const Meter = struct {
        threadlocal var reads: usize = 0;

        fn read(ctx: ?*anyopaque, file: Io.File, buffers: []const []u8, offset: u64) Io.File.ReadPositionalError!usize {
            reads += 1;
            return testing.io.vtable.fileReadPositional(ctx, file, buffers, offset);
        }
    };
    const io = testing.io;
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const genesis = testSlot(0);
    try initialize(io, tmp.dir, genesis);

    var vtable = io.vtable.*;
    vtable.fileReadPositional = Meter.read;
    Meter.reads = 0;
    try testing.expectEqual(genesis, try load(.{ .userdata = io.userdata, .vtable = &vtable }, tmp.dir, test_scope, genesis.epoch));
    try testing.expectEqual(names.len, Meter.reads);
}

test "transaction slots reject size, link and identity changes after opening" {
    const io = testing.io;
    const genesis = testSlot(0);
    const original = encode(genesis);
    const Change = enum { truncate, extend, link, replace };
    for (std.enums.values(Change)) |change| {
        var tmp = testing.tmpDir(.{});
        defer tmp.cleanup();
        try initialize(io, tmp.dir, genesis);
        const opened = try openSlot(io, tmp.dir, 0);
        defer opened.file.close(io);
        switch (change) {
            .truncate => try replaceTestSlot(tmp.dir, 0, original[0 .. slot_len - 1]),
            .extend => try replaceTestSlot(tmp.dir, 0, &(original ++ [_]u8{0})),
            .link => try tmp.dir.hardLink(names[0], tmp.dir, "linked", io, .{}),
            .replace => {
                try tmp.dir.rename(names[0], tmp.dir, "previous", io);
                try replaceTestSlot(tmp.dir, 0, &original);
            },
        }
        try testing.expectError(error.Corrupt, readSlot(io, tmp.dir, 0, opened, test_scope, genesis.epoch));
    }
}

test "transaction slots reject noncanonical fields, unsupported versions and identity mismatches" {
    const io = testing.io;
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const genesis = testSlot(0);
    try initialize(io, tmp.dir, genesis);
    var bytes = encode(genesis);
    bytes[109] = 1;
    checksum(&bytes);
    try replaceTestSlot(tmp.dir, 0, &bytes);
    try testing.expectError(error.Corrupt, load(io, tmp.dir, test_scope, genesis.epoch));
    bytes = encode(genesis);
    std.mem.writeInt(u16, bytes[8..10], version + 1, .little);
    try replaceTestSlot(tmp.dir, 0, &bytes);
    try testing.expectError(error.Corrupt, load(io, tmp.dir, test_scope, genesis.epoch));
    checksum(&bytes);
    try replaceTestSlot(tmp.dir, 0, &bytes);
    try testing.expectError(error.UnsupportedFormat, load(io, tmp.dir, test_scope, genesis.epoch));
    var other = genesis;
    other.scope.tenant_id[0] ^= 1;
    try replaceTestSlot(tmp.dir, 0, &encode(other));
    try testing.expectError(error.Corrupt, load(io, tmp.dir, test_scope, genesis.epoch));
    other = genesis;
    other.epoch += 1;
    try replaceTestSlot(tmp.dir, 0, &encode(other));
    try testing.expectError(error.Corrupt, load(io, tmp.dir, test_scope, genesis.epoch));
    other = genesis;
    other.descriptor = testHash(4);
    try replaceTestSlot(tmp.dir, 0, &encode(other));
    try testing.expectError(error.Corrupt, load(io, tmp.dir, test_scope, genesis.epoch));
}

test "transaction slots reject swapped, skipped, equal non-genesis and unlinked generations" {
    const io = testing.io;
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const genesis = testSlot(0);
    try initialize(io, tmp.dir, genesis);
    const invalid_pairs = [_][2]Slot{
        .{ testSlot(1), testSlot(2) },
        .{ testSlot(2), testSlot(5) },
        .{ testSlot(2), testSlot(2) },
        .{ testSlot(2), broken: {
            var slot = testSlot(3);
            slot.previous = testHash(1);
            break :broken slot;
        } },
    };
    for (invalid_pairs) |pair| {
        try replaceTestSlot(tmp.dir, 0, &encode(pair[0]));
        try replaceTestSlot(tmp.dir, 1, &encode(pair[1]));
        try testing.expectError(error.Corrupt, load(io, tmp.dir, test_scope, genesis.epoch));
    }
}

test "transaction slots recover exactly the expected visible cut after each injected error" {
    const Cut = struct {
        at: Step,
        visited: usize = 0,

        fn inject(context: *anyopaque, step: Step) !void {
            const cut: *@This() = @ptrCast(@alignCast(context));
            try testing.expectEqual(cut.visited, @intFromEnum(step));
            cut.visited += 1;
            if (step == cut.at) return error.InjectedFault;
        }
    };
    const io = testing.io;
    for (std.enums.values(Step)) |step| {
        var tmp = testing.tmpDir(.{});
        defer tmp.cleanup();
        const genesis = testSlot(0);
        const predecessor = testSlot(1);
        const successor = testSlot(2);
        try initialize(io, tmp.dir, genesis);
        try publish(io, tmp.dir, genesis, predecessor, null);
        var cut = Cut{ .at = step };
        try testing.expectError(error.InjectedFault, publish(io, tmp.dir, predecessor, successor, .{
            .context = &cut,
            .visit = Cut.inject,
        }));
        try testing.expectEqual(@as(usize, @intFromEnum(step)) + 1, cut.visited);
        const recovered = try load(io, tmp.dir, test_scope, genesis.epoch);
        const expected = switch (step) {
            .write, .file_sync => predecessor,
            .rename, .directory_sync => successor,
        };
        try testing.expectEqual(expected, recovered);
        try confirm(io, tmp.dir, recovered);
        try publish(io, tmp.dir, recovered, testSlot(recovered.generation + 1), null);
    }
}
