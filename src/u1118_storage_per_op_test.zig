//! C1509/C0158 storage baseline for the default WAL-backed engine.
const std = @import("std");
const Database = @import("engine/database.zig").Database;
const state = @import("engine/state.zig");
const checkpoint = @import("storage/checkpoint.zig");
const journal = @import("storage/journal.zig");
const store_limits = @import("storage/store_limits.zig");
const Io = std.Io;
const testing = std.testing;
const base_io = testing.io;

const operations = 20_000;
const key = "balance";
const Value = [32]u8;
const claim_bytes = 1024;

const Footprint = struct {
    journal: u64 = 0,
    receipts: u64 = 0,
    heads: u64 = 0,
    checkpoint_manifest: u64 = 0,
    arena: u64 = 0,
    other: u64 = 0,

    fn total(self: Footprint) u64 {
        return self.journal + self.receipts + self.heads + self.checkpoint_manifest + self.arena + self.other;
    }
};

const WriteCounter = struct {
    threadlocal var bytes: u64 = 0;

    fn write(userdata: ?*anyopaque, file: Io.File, header: []const u8, data: []const []const u8, splat: usize, offset: u64) Io.File.WritePositionalError!usize {
        const written = try base_io.vtable.fileWritePositional(userdata, file, header, data, splat, offset);
        bytes += written;
        return written;
    }
};

fn receiptBytes(dir: Io.Dir, image_name: []const u8) !u64 {
    const file = try dir.openFile(base_io, image_name, .{});
    defer file.close(base_io);
    // Checkpoint v3 stores the receipt count at byte 60 and ends with
    // fixed-width 114-byte receipt rows (checkpoint.encodeImage).
    var header: [64]u8 = undefined;
    try testing.expectEqual(header.len, try file.readPositionalAll(base_io, &header, 0));
    try testing.expectEqualStrings("RURALCP2", header[0..8]);
    try testing.expectEqual(@as(u16, 3), std.mem.readInt(u16, header[8..10], .little));
    const count = std.mem.readInt(u32, header[60..64], .little);
    try testing.expectEqual(operations, count);
    return @as(u64, count) * 114;
}

fn measure(dir: Io.Dir, generation: u64) !Footprint {
    const image_name = checkpoint.generationName("checkpoint-", generation);
    const manifest_name = checkpoint.generationName("manifest-", generation);
    var result: Footprint = .{};
    var entries = dir.iterate();
    while (try entries.next(base_io)) |entry| {
        try testing.expectEqual(.file, entry.kind);
        const name = entry.name;
        const size = (try dir.statFile(base_io, name, .{ .follow_symlinks = false })).size;
        if (std.mem.eql(u8, name, journal.file_name)) {
            result.journal = size;
        } else if (std.mem.eql(u8, name, &image_name)) {
            result.receipts = try receiptBytes(dir, name);
            result.checkpoint_manifest += size - result.receipts;
        } else if (std.mem.eql(u8, name, &manifest_name) or std.mem.eql(u8, name, "CURRENT")) {
            result.checkpoint_manifest += size;
        } else if (std.mem.eql(u8, name, store_limits.file_name) or std.mem.eql(u8, name, journal.lock_name)) {
            result.other += size;
        } else {
            std.debug.print("storage-per-op: unclassified store file {s}\n", .{name});
            return error.UnclassifiedStoreFile;
        }
    }
    return result;
}

fn ratio(numerator: u64, denominator: u64) f64 {
    return @as(f64, @floatFromInt(numerator)) / @as(f64, @floatFromInt(denominator));
}

test "R1118 storage per operation" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var vtable = base_io.vtable.*;
    vtable.fileWritePositional = WriteCounter.write;
    const io: Io = .{ .userdata = base_io.userdata, .vtable = &vtable };
    WriteCounter.bytes = 0;

    const generation = blk: {
        // Same WAL open options as the default service, with ordinary OS sync.
        var db = try Database.open(testing.allocator, io, tmp.dir, "store", .{
            .state = .{ .max_mutations = 128 },
            .journal = .{ .max_payload = 2 * 1024 * 1024, .max_log_bytes = 64 * 1024 * 1024 },
        });
        defer db.close();
        const initial = try db.status();
        var prng = std.Random.DefaultPrng.init(0x1118);
        var head: u64 = 0;
        for (1..operations + 1) |sequence| {
            var id: state.RequestId = @splat(0);
            std.mem.writeInt(u64, id[0..8], sequence, .little);
            var value: Value = undefined;
            prng.random().bytes(&value);
            const command: state.Command = .{ .batch = .{
                .branch_id = 1,
                .expected_head = head,
                .mutations = &.{.{ .put = .{ .key = key, .value = &value } }},
            } };
            const result = try db.transact(db.store_id, .{
                .context = initial.context,
                .receipt_epoch = initial.receipt_epoch,
                .request_id = id,
                .request_hash = state.Engine.hashCommand(command),
                .command = command,
            });
            try testing.expect(!result.replayed);
            try testing.expectEqual(sequence, result.receipt.sequence);
            head = result.receipt.head;
        }
        // One deterministic publication includes the retained receipt bytes.
        const manifest = try db.publishCheckpoint("storageperop");
        try testing.expectEqual(operations, manifest.identity.sequence);
        break :blk manifest.identity.generation;
    };

    const dir = try tmp.dir.openDir(base_io, "store", .{ .iterate = true });
    defer dir.close(base_io);
    const footprint = try measure(dir, generation);
    const payload_bytes = operations * (key.len + @sizeOf(Value));
    const journal_receipts = footprint.journal + footprint.receipts;
    const record = try std.json.Stringify.valueAlloc(testing.allocator, .{
        .operations = operations,
        .bytes = footprint,
        .bytes_per_op = .{
            .journal = ratio(footprint.journal, operations),
            .receipts = ratio(footprint.receipts, operations),
            .heads = ratio(footprint.heads, operations),
            .checkpoint_manifest = ratio(footprint.checkpoint_manifest, operations),
            .arena = ratio(footprint.arena, operations),
            .other = ratio(footprint.other, operations),
        },
        .total_bytes = footprint.total(),
        .payload_bytes = payload_bytes,
        .written_bytes = WriteCounter.bytes,
        .journal_receipts_bytes_per_op = ratio(journal_receipts, operations),
        .total_bytes_per_op = ratio(footprint.total(), operations),
        .write_amplification = ratio(WriteCounter.bytes, payload_bytes),
    }, .{});
    defer testing.allocator.free(record);
    std.debug.print("STORAGE_PER_OP {s}\n", .{record});

    try testing.expect(footprint.journal > journal.file_header_size);
    try testing.expect(footprint.receipts > 0);
    try testing.expect(footprint.checkpoint_manifest > 0);
    try testing.expect(WriteCounter.bytes >= footprint.total());
    if (journal_receipts > operations * 2 * claim_bytes) {
        std.debug.print("C1509 storage regression: {d:.3} journal+receipt bytes/op exceeds the {d} bytes/op limit\n", .{
            ratio(journal_receipts, operations), 2 * claim_bytes,
        });
        return error.JournalReceiptBudgetExceeded;
    }
}
