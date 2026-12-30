//! RK-06b in-process sync-count comparison across the three KV write modes.
const std = @import("std");
const rural = @import("rural");
const kv = rural.kv;
const faultio = rural.canopy_vector_port_arena.fault_io;
const testing = std.testing;
const at: [20]u8 = "2026-12-04T00:00:00Z".*;

test "kv write: RK-06b syncs per put: file path, pack each = 3, pack deferred = 2 plus one per 256" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const Variant = struct { name: []const u8, o: kv.Options, file_syncs: ?u64, dir_syncs: ?u64 };
    const puts = 512;
    const variants = [_]Variant{
        .{ .name = "files", .o = .{ .at = at }, .file_syncs = null, .dir_syncs = null },
        .{ .name = "pack-each", .o = .{ .at = at, .pack_objects = true }, .file_syncs = 3 * puts, .dir_syncs = 0 },
        .{ .name = "pack-deferred", .o = .{ .at = at, .pack_objects = true, .head_sync = .deferred }, .file_syncs = 2 * puts + puts / 256, .dir_syncs = 0 },
    };
    for (variants) |variant| {
        var s = try kv.Store.open(testing.allocator, testing.io, tmp.dir, variant.name, variant.o);
        defer s.close();
        _ = try s.put("bench", "warm", "first use creates packs/, a segment and the heads base");
        var sink: faultio.Sink = .{};
        faultio.active = &sink;
        defer faultio.active = null;
        var key: [16]u8 = undefined;
        var value: [256]u8 = undefined;
        for (0..puts) |i| {
            @memset(&value, @intCast(i % 251));
            std.mem.writeInt(u64, value[0..8], i, .little);
            _ = try s.put("bench", std.fmt.bufPrint(&key, "key-{d:0>8}", .{i}) catch unreachable, &value);
        }
        faultio.active = null;
        std.debug.print("\nRK-06b syncs per put {s}: file_syncs={d} dir_syncs={d} per_put={d:.3}\n", .{ variant.name, sink.file_syncs, sink.dir_syncs, @as(f64, @floatFromInt(sink.file_syncs + sink.dir_syncs)) / puts });
        if (variant.file_syncs) |want| try testing.expectEqual(want, sink.file_syncs);
        if (variant.dir_syncs) |want| try testing.expectEqual(want, sink.dir_syncs);
        if (variant.file_syncs == null) try testing.expect(sink.file_syncs + sink.dir_syncs > 5 * puts); // today's path
    }
}
