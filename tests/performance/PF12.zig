const std = @import("std");
const rural = @import("rural");
const segments = rural.event_segments;
const manifest = rural.event_manifest;
const partition = rural.sky_partition;

fn hexDecode(allocator: std.mem.Allocator, hex: []const u8) ![]u8 {
    if (hex.len % 2 != 0) return error.InvalidHex;
    const out = try allocator.alloc(u8, hex.len / 2);
    errdefer allocator.free(out);
    _ = try std.fmt.hexToBytes(out, hex);
    return out;
}

fn loadVectors(allocator: std.mem.Allocator) !std.json.Parsed(std.json.Value) {
    const bytes = try std.Io.Dir.cwd().readFileAlloc(
        std.testing.io,
        "tests/fixtures/performance/v1/pf12-codec-vectors.json",
        allocator,
        .limited(256 * 1024),
    );
    defer allocator.free(bytes);
    return std.json.parseFromSlice(std.json.Value, allocator, bytes, .{ .allocate = .alloc_always });
}

fn matchesRefuse(err: anyerror, expect: []const u8) bool {
    return switch (err) {
        error.UnsupportedVersion => std.mem.eql(u8, expect, "refuse_unsupported_version"),
        error.Incomplete => std.mem.eql(u8, expect, "refuse_truncated"),
        error.HeaderLengthMismatch => std.mem.eql(u8, expect, "refuse_header_length"),
        error.LengthOverflow => std.mem.eql(u8, expect, "refuse_length_overflow"),
        error.ChecksumMismatch => std.mem.eql(u8, expect, "refuse_checksum"),
        error.CountMismatch => std.mem.eql(u8, expect, "refuse_count_mismatch"),
        error.PayloadTooLarge => std.mem.eql(u8, expect, "refuse_oom_or_limit"),
        error.Overlap => std.mem.eql(u8, expect, "refuse_overlap"),
        error.CoverageGap => std.mem.eql(u8, expect, "refuse_coverage_gap"),
        error.OpenPartitionCap => std.mem.eql(u8, expect, "refuse_open_partition_cap"),
        else => false,
    };
}

test "PF12 independent golden vectors" {
    const a = std.testing.allocator;
    var parsed = try loadVectors(a);
    defer parsed.deinit();
    const cases = parsed.value.object.get("cases").?.array;
    var exercised: usize = 0;
    for (cases.items) |case_val| {
        const case = case_val.object;
        const kind = case.get("kind").?.string;
        const expect = case.get("expect").?.string;
        if (std.mem.eql(u8, kind, "segment")) {
            const raw = try hexDecode(a, case.get("input_hex").?.string);
            defer a.free(raw);
            if (std.mem.eql(u8, expect, "accept")) {
                const decoded = try segments.decode(raw);
                try std.testing.expectEqual(@as(u32, 0), decoded.header.row_count);
                try std.testing.expectEqual(@as(u32, 0), decoded.header.payload_length);
                if (case.get("expect_fields")) |fields_val| {
                    const fields = fields_val.object;
                    if (fields.get("version")) |v| try std.testing.expectEqual(@as(u16, @intCast(v.integer)), segments.format_version);
                    if (fields.get("generation")) |v| try std.testing.expectEqual(@as(u64, @intCast(v.integer)), decoded.header.generation);
                    if (fields.get("row_count")) |v| try std.testing.expectEqual(@as(u32, @intCast(v.integer)), decoded.header.row_count);
                    if (fields.get("payload_length")) |v| try std.testing.expectEqual(@as(u32, @intCast(v.integer)), decoded.header.payload_length);
                }
            } else if (segments.decode(raw)) |_| {
                return error.ExpectedRefuse;
            } else |err| {
                try std.testing.expect(matchesRefuse(err, expect));
            }
            exercised += 1;
        } else if (std.mem.eql(u8, kind, "segment_header")) {
            const raw = try hexDecode(a, case.get("input_hex").?.string);
            defer a.free(raw);
            if (std.mem.startsWith(u8, expect, "decode_generation_")) {
                const header = try segments.decodeHeader(raw);
                try std.testing.expectEqual(@as(u64, 0x0102030405060708), header.generation);
            } else if (segments.decodeHeader(raw)) |_| {
                return error.ExpectedRefuse;
            } else |err| {
                try std.testing.expect(matchesRefuse(err, expect));
            }
            exercised += 1;
        } else if (std.mem.eql(u8, kind, "manifest")) {
            const entries_json = case.get("entries").?.array;
            var entries: [8]manifest.Entry = undefined;
            var n: usize = 0;
            for (entries_json.items) |entry_val| {
                const e = entry_val.object;
                entries[n] = .{
                    .event_time_start_ms = @intCast(e.get("event_time_start_ms").?.integer),
                    .event_time_end_ms = @intCast(e.get("event_time_end_ms").?.integer),
                    .sequence_start = @intCast(e.get("sequence_start").?.integer),
                    .sequence_end_exclusive = @intCast(e.get("sequence_end_exclusive").?.integer),
                };
                n += 1;
            }
            const claimed: ?u64 = if (case.get("claimed_sequence_end_exclusive")) |v|
                @intCast(v.integer)
            else
                null;
            if (manifest.validateCoverage(entries[0..n], claimed)) |_| {
                return error.ExpectedRefuse;
            } else |err| {
                try std.testing.expect(matchesRefuse(err, expect));
            }
            exercised += 1;
        } else if (std.mem.eql(u8, kind, "routing")) {
            const input = case.get("input").?.object;
            const event_time_ms: i64 = @intCast(input.get("event_time_ms").?.integer);
            const window_ms: i64 = @intCast(input.get("window_ms").?.integer);
            const open_partitions: u32 = @intCast(input.get("open_partitions").?.integer);
            const max_open: u32 = if (input.get("max_open")) |v| @intCast(v.integer) else partition.max_open_partitions;
            const user_id: ?[]const u8 = if (input.get("user_id")) |v| v.string else null;
            if (std.mem.eql(u8, expect, "ignore_user_id_use_time_window_only")) {
                const with_user = try partition.route(event_time_ms, window_ms, open_partitions, max_open, user_id);
                const without = try partition.route(event_time_ms, window_ms, open_partitions, max_open, null);
                try std.testing.expectEqual(without.partition_key, with_user.partition_key);
                try std.testing.expectEqual(@as(u16, 0), with_user.lane_id);
            } else if (partition.route(event_time_ms, window_ms, open_partitions, max_open, user_id)) |_| {
                return error.ExpectedRefuse;
            } else |err| {
                try std.testing.expect(matchesRefuse(err, expect));
            }
            exercised += 1;
        } else if (std.mem.eql(u8, kind, "allocation")) {
            const input = case.get("input").?.object;
            const requested: usize = @intCast(input.get("requested_payload_length").?.integer);
            if (segments.refuseOversizedPayload(requested)) |_| {
                return error.ExpectedRefuse;
            } else |err| {
                try std.testing.expect(matchesRefuse(err, expect));
            }
            exercised += 1;
        } else {
            return error.UnknownKind;
        }
    }
    try std.testing.expectEqual(@as(usize, 13), exercised);
}
