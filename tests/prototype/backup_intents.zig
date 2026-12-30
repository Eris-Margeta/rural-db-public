const std = @import("std");
const rural = @import("rural");
const binding = rural.service_recovery.backup_intents;
const io = std.testing.io;
const a = std.testing.allocator;
fn fixtureIntent() binding.Intent { return binding.Intent.init(.{1} ** 16, 7, .{2} ** 16); }
fn checksum(bytes: *[binding.encoded_size]u8) void {
    var hash: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash(bytes[0..224], &hash, .{}); @memcpy(bytes[224..], &hash);
}
test "backup binding codec closes version checksum padding identity epoch and state" {
    const intent = fixtureIntent();
    const original: binding.Record = .{ .intent = intent };
    const good = try binding.encode(original);
    try std.testing.expectEqual(original, try binding.decode(&good));
    try std.testing.expectError(error.BackupBindingInvalid, binding.decode(good[0..255]));
    for ([_]usize{ 0, 8, 12, 13, 120, 224 }) |offset| {
        var bad = good; bad[offset] ^= 0xff;
        if (offset < 224) checksum(&bad);
        try std.testing.expectError(error.BackupBindingInvalid, binding.decode(&bad));
    }
    for ([_]struct { begin: usize, end: usize }{ .{ .begin = 16, .end = 32 }, .{ .begin = 48, .end = 56 } }) |range| {
        var bad = good; @memset(bad[range.begin..range.end], 0); checksum(&bad);
        try std.testing.expectError(error.BackupBindingInvalid, binding.decode(&bad));
    }
    var bad = good; bad[88] = 1; checksum(&bad);
    try std.testing.expectError(error.BackupBindingInvalid, binding.decode(&bad));
    const captured: binding.Record = .{ .intent = intent, .state = .captured, .artifact_digest = .{3} ** 32 };
    const encoded = try binding.encode(captured);
    try std.testing.expectEqual(captured, try binding.decode(&encoded));
}
test "backup intent reserve finalize exact digest replay and immutable epoch conflict" {
    const intent = fixtureIntent();
    var tmp = std.testing.tmpDir(.{}); defer tmp.cleanup();
    var ledger = try binding.Ledger.init(io, tmp.dir); defer ledger.deinit();
    try ledger.reserve(intent);
    const reserved = (try ledger.inventory(intent.incarnation, intent.id)).found.?;
    try std.testing.expectEqual(binding.State.reserved, reserved.record.state);
    var changed = intent; changed.epoch += 1;
    try std.testing.expectError(error.IdempotencyConflict, ledger.finalize(changed, .{3} ** 32));
    try std.testing.expectError(error.IdempotencyConflict, ledger.reserve(intent));
    try ledger.finalize(intent, .{3} ** 32);
    try ledger.finalize(intent, .{3} ** 32);
    try std.testing.expectError(error.BackupBindingInvalid, ledger.finalize(intent, .{4} ** 32));
    const captured = (try ledger.inventory(intent.incarnation, intent.id)).found.?.record;
    try std.testing.expectEqual(binding.State.captured, captured.state);
    try std.testing.expectEqual([_]u8{3} ** 32, captured.artifact_digest);
}
const Fault = struct {
    var count: usize = 0;
    var at: usize = 0;
    fn sync(userdata: ?*anyopaque, file: std.Io.File) std.Io.File.SyncError!void {
        count += 1; if (count == at) return error.InputOutput;
        return io.vtable.fileSync(userdata, file);
    }
};
test "reservation sync failures retain immutable reserved bytes and never renew ID" {
    const intent = fixtureIntent();
    for (1..3) |cut| {
        var tmp = std.testing.tmpDir(.{}); defer tmp.cleanup();
        var ledger = try binding.Ledger.init(io, tmp.dir); defer ledger.deinit();
        var vtable = io.vtable.*; vtable.fileSync = Fault.sync;
        Fault.count = 0; Fault.at = cut;
        ledger.io = .{ .userdata = io.userdata, .vtable = &vtable };
        try std.testing.expectError(error.BackupPublicationUnknown, ledger.reserve(intent));
        ledger.io = io;
        const found = (try ledger.inventory(intent.incarnation, intent.id)).found.?.record;
        try std.testing.expectEqual(intent, found.intent);
        try std.testing.expectEqual(binding.State.reserved, found.state);
        try std.testing.expectError(error.IdempotencyConflict, ledger.reserve(intent));
    }
}
test "finalization failures preserve staging or resync captured original without renewal" {
    const intent = fixtureIntent();
    for (1..3) |cut| {
        var tmp = std.testing.tmpDir(.{}); defer tmp.cleanup();
        var ledger = try binding.Ledger.init(io, tmp.dir); defer ledger.deinit();
        try ledger.reserve(intent);
        var vtable = io.vtable.*; vtable.fileSync = Fault.sync;
        Fault.count = 0; Fault.at = cut;
        ledger.io = .{ .userdata = io.userdata, .vtable = &vtable };
        try std.testing.expectError(error.BackupPublicationUnknown, ledger.finalize(intent, .{3} ** 32));
        ledger.io = io;
        if (cut == 1) {
            try std.testing.expectError(error.BackupPublicationUnknown, ledger.inventory(intent.incarnation, intent.id));
            var it = ledger.directory.iterate(); var files: usize = 0;
            while (try it.next(io)) |_| files += 1;
            try std.testing.expectEqual(@as(usize, 2), files);
        } else {
            const found = (try ledger.inventory(intent.incarnation, intent.id)).found.?.record;
            try std.testing.expectEqual(binding.State.captured, found.state);
            try std.testing.expectEqual([_]u8{3} ** 32, found.artifact_digest);
            try ledger.finalize(intent, .{3} ** 32);
            try std.testing.expectError(error.IdempotencyConflict, ledger.reserve(intent));
        }
    }
}
test "retained reservations exhaust fixed capacity without automatic eviction" {
    const intent = fixtureIntent();
    var tmp = std.testing.tmpDir(.{}); defer tmp.cleanup();
    var ledger = try binding.Ledger.init(io, tmp.dir); defer ledger.deinit();
    // Files are exact valid records; this fixture tests inventory admission, not
    // 128 redundant fsyncs. Actual reservation fences are exercised above.
    for (0..binding.capacity) |n| {
        var id: [16]u8 = @splat(0); std.mem.writeInt(u64, id[0..8], @intCast(n), .little);
        const encoded = try binding.encode(.{ .intent = binding.Intent.init(intent.incarnation, 7, id) });
        var leaf: [40]u8 = undefined; @memcpy(leaf[0..32], &std.fmt.bytesToHex(id, .lower)); @memcpy(leaf[32..], ".binding");
        const file = try ledger.directory.createFile(io, &leaf, .{ .exclusive = true, .permissions = .fromMode(0o600) });
        defer file.close(io); try file.writePositionalAll(io, &encoded, 0);
    }
    try std.testing.expectError(error.BackupLimitExceeded, ledger.reserve(intent));
    try std.testing.expectEqual(binding.capacity, (try ledger.inventory(intent.incarnation, intent.id)).count);
}

test "unknown names filename identity foreign store and unsafe links remain preserved" {
    const intent = fixtureIntent();
    const valid_leaf = "02020202020202020202020202020202.binding";
    for (0..5) |variant| {
        var tmp = std.testing.tmpDir(.{}); defer tmp.cleanup();
        var ledger = try binding.Ledger.init(io, tmp.dir); defer ledger.deinit();
        var changed = intent;
        if (variant == 1) changed.id = .{3} ** 16;
        if (variant == 2) changed.incarnation = .{4} ** 16;
        const bytes = try binding.encode(.{ .intent = changed });
        const leaf = if (variant == 0) "foreign" else valid_leaf;
        const file = try ledger.directory.createFile(io, leaf, .{ .exclusive = true, .permissions = .fromMode(0o600) });
        defer file.close(io); try file.writePositionalAll(io, &bytes, 0);
        if (variant == 3) try file.setPermissions(io, .fromMode(0o644));
        if (variant == 4) try std.Io.Dir.hardLink(ledger.directory, leaf, ledger.directory, "03030303030303030303030303030303.binding", io, .{});
        try std.testing.expectError(error.BackupBindingInvalid, ledger.inventory(intent.incarnation, intent.id));
        try std.testing.expectEqual(@as(u64, binding.encoded_size), (try ledger.directory.statFile(io, leaf, .{ .follow_symlinks = false })).size);
    }
    var tmp = std.testing.tmpDir(.{}); defer tmp.cleanup();
    var ledger = try binding.Ledger.init(io, tmp.dir); defer ledger.deinit();
    try ledger.directory.symLink(io, "../outside", valid_leaf, .{});
    try std.testing.expectError(error.BackupBindingInvalid, ledger.inventory(intent.incarnation, intent.id));
    try std.testing.expectEqual(std.Io.File.Kind.sym_link, (try ledger.directory.statFile(io, valid_leaf, .{ .follow_symlinks = false })).kind);
}
test "permissive binding directory refuses and changed logical body cannot finalize" {
    const intent = fixtureIntent();
    var tmp = std.testing.tmpDir(.{}); defer tmp.cleanup();
    var ledger = try binding.Ledger.init(io, tmp.dir); defer ledger.deinit();
    try ledger.reserve(intent);
    var changed = intent; changed.logical[0] ^= 1;
    try std.testing.expectError(error.IdempotencyConflict, ledger.finalize(changed, .{3} ** 32));
    try ledger.directory.setPermissions(io, .fromMode(0o755));
    try std.testing.expectError(error.BackupBindingInvalid, binding.Ledger.openExisting(io, tmp.dir));
    // Restore only the synthetic fixture permission so tmpDir cleanup can drain.
    try ledger.directory.setPermissions(io, .fromMode(0o700));
}
