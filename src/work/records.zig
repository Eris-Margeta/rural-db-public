//! One protected aggregate; codec owns its returned bytes/value, never arena refs.
const std = @import("std");
pub const types = @import("types.zig");
pub const authority = @import("authority.zig");
pub const lifecycle = @import("lifecycle.zig");
pub const contribution = @import("contribution.zig");
const A = std.mem.Allocator;
const V = std.json.Value;
const json_limits = @import("../product/json_limits.zig");
pub const key = "control/work-test";
pub const Record = struct {
    store_id: types.Id,
    creating_session: types.Id,
    revision: u64 = 1,
    clock_high_water: u64,
    grants: [types.max_grants]authority.Grant = undefined,
    grant_count: usize = 0,
    workflow: lifecycle.Workflow = .{},
    contributions: contribution.Store,
    pub fn findGrant(self: *const Record, id: types.Id) ?*const authority.Grant {
        for (self.grants[0..self.grant_count]) |*grant| if (same(grant.id, id)) return grant;
        return null;
    }
    pub fn validate(self: *const Record) !void {
        if (!types.validId(self.store_id) or !types.validId(self.creating_session) or self.revision == 0 or self.grant_count > types.max_grants or !same(self.contributions.creating_session, self.creating_session) or self.contributions.clock_high_water > self.clock_high_water) return error.InvalidWorkRecord;
        for (self.grants[0..self.grant_count], 0..) |grant, i| {
            try authority.validateGrant(grant);
            if (!same(grant.scope.store_id, self.store_id) or grant.revision != grant.generation or (grant.status == .active and grant.revision != 1) or (grant.status == .revoked and grant.revision != 2)) return error.InvalidWorkRecord;
            for (self.grants[0..i]) |prior| if (same(prior.id, grant.id)) return error.InvalidWorkRecord;
        }
        try self.workflow.validate();
        try self.contributions.validate();
        var chunks: usize = 0;
        for (self.workflow.jobs[0..self.workflow.job_count], 0..) |job, ji| {
            const grant = self.findGrant(job.grant_id) orelse return error.InvalidWorkRecord;
            if (!same(job.session, self.creating_session) or !same(job.source_store, self.store_id) or job.grant_revision != 1 or job.source_revision != grant.scope.source_revision or !same(job.input_digest, grant.scope.source_digest) or job.policy != grant.scope.policy or job.operator != grant.scope.operator or job.admitted_ms < grant.not_before_ms or job.admitted_ms >= grant.expires_ms or job.admitted_ms > self.clock_high_water or job.value_count > grant.resources.values or job.chunk_count > grant.resources.chunks or job.value_count * 8 > grant.resources.input_bytes or job.chunk_count * 8 > grant.resources.output_bytes) return error.InvalidWorkRecord;
            // Admission reserves capacity for one first attempt per partition.
            // Count actual occupied attempts too; grants are finite ceilings,
            // not untrusted claims about how many attempts were persisted.
            var actual_attempts: usize = 0;
            for (job.chunks[0..job.chunk_count]) |chunk| actual_attempts += chunk.attempt_count;
            if (job.chunk_count > grant.resources.attempts or actual_attempts > grant.resources.attempts) return error.InvalidWorkRecord;
            for (self.workflow.jobs[0..ji]) |prior| if (same(prior.grant_id, job.grant_id)) return error.InvalidWorkRecord;
            for (job.chunks[0..job.chunk_count]) |chunk| {
                chunks += 1;
                const entry = self.contributions.find(chunk.entitlement_id) orelse return error.InvalidWorkRecord;
                const admission = entry.admission;
                if (!same(admission.job_id, job.id) or !same(admission.chunk_id, chunk.id) or !same(admission.grant_id, job.grant_id) or admission.grant_revision != job.grant_revision or !same(admission.source_digest, job.input_digest) or !same(admission.input_digest, chunk.input_digest) or admission.quote_units != chunk.quote_units or admission.policy != job.policy or admission.operator != job.operator or entry.admitted_ms != job.admitted_ms or entry.value_count != chunk.count or !std.mem.eql(i64, entry.values[0..entry.value_count], job.values[chunk.offset..][0..chunk.count]) or chunk.quote_units != job.chunks[0].quote_units or chunk.quote_units > grant.resources.quote_units or !std.mem.eql(u8, @tagName(entry.status), @tagName(chunk.status))) return error.InvalidWorkRecord;
                if (chunk.attempt_count == 0) {
                    if (entry.attempt != null) return error.InvalidWorkRecord;
                } else {
                    const attempt = chunk.attempts[0];
                    const accounting = entry.attempt orelse return error.InvalidWorkRecord;
                    if (!same(attempt.id, accounting.id) or attempt.generation != accounting.generation or attempt.started_ms != accounting.issued_ms or attempt.deadline_ms != accounting.deadline_ms or !same(attempt.session, accounting.session_id) or attempt.deadline_ms > grant.expires_ms or attempt.started_ms < grant.not_before_ms or attempt.started_ms > self.clock_high_water) return error.InvalidWorkRecord;
                    if (entry.accepted) |accepted| if (attempt.result == null or attempt.result.? != accepted.result or accepted.accepted_ms >= grant.expires_ms) return error.InvalidWorkRecord;
                }
            }
        }
        if (chunks != self.contributions.count) return error.InvalidWorkRecord;
    }
};
pub fn init(store_id: types.Id, session: types.Id, now_ms: u64) !Record {
    var record: Record = .{ .store_id = store_id, .creating_session = session, .clock_high_water = now_ms, .contributions = try contribution.Store.init(session) };
    record.contributions.clock_high_water = now_ms;
    try record.validate();
    return record;
}
pub fn encode(a: A, record: *const Record) ![]u8 {
    try record.validate();
    var arena = std.heap.ArenaAllocator.init(a);
    defer arena.deinit();
    var value = try write(arena.allocator(), record.*);
    try value.object.put(arena.allocator(), "format", .{ .string = types.format_name });
    const bytes = try std.json.Stringify.valueAlloc(a, value, .{});
    errdefer a.free(bytes);
    if (bytes.len > types.max_record_bytes) return error.InvalidWorkRecord;
    return bytes;
}
pub fn decode(a: A, bytes: []const u8) !Record {
    if (bytes.len > types.max_record_bytes) return error.InvalidWorkRecord;
    var scan_storage: [16 * 1024]u8 = undefined;
    var scan_allocator = std.heap.FixedBufferAllocator.init(&scan_storage);
    json_limits.preflight(scan_allocator.allocator(), bytes, .{ .max_message_bytes = types.max_record_bytes, .max_depth = 16, .max_fields = 8192, .max_values = 16384, .max_value_bytes = 1024 }) catch |err| return if (err == error.OutOfMemory) err else error.InvalidWorkRecord;
    const parsed = std.json.parseFromSlice(V, a, bytes, .{ .duplicate_field_behavior = .@"error", .allocate = .alloc_always, .parse_numbers = false, .max_value_len = types.max_record_bytes }) catch |err| return if (err == error.OutOfMemory) err else error.InvalidWorkRecord;
    defer parsed.deinit();
    var value = parsed.value;
    if (value != .object) return error.InvalidWorkRecord;
    const format = value.object.get("format") orelse return error.InvalidWorkRecord;
    if (format != .string or !std.mem.eql(u8, format.string, types.format_name)) return error.UnsupportedWorkFormat;
    _ = value.object.swapRemove("format");
    const record = read(Record, value) catch return error.InvalidWorkRecord;
    record.validate() catch |err| return if (err == error.OutOfMemory) err else error.InvalidWorkRecord;
    return record;
}
fn same(a: anytype, b: @TypeOf(a)) bool {
    return std.mem.eql(u8, &a, &b);
}
fn length(comptime T: type, value: T, comptime name: []const u8) usize {
    if (comptime T == Record and std.mem.eql(u8, name, "grants")) return value.grant_count;
    if (comptime T == lifecycle.Workflow and std.mem.eql(u8, name, "jobs")) return value.job_count;
    if (comptime T == lifecycle.Job and std.mem.eql(u8, name, "values")) return value.value_count;
    if (comptime T == lifecycle.Job and std.mem.eql(u8, name, "chunks")) return value.chunk_count;
    if (comptime T == lifecycle.Chunk and std.mem.eql(u8, name, "attempts")) return value.attempt_count;
    if (comptime T == contribution.Store and std.mem.eql(u8, name, "entries")) return value.count;
    if (comptime T == contribution.Entry and std.mem.eql(u8, name, "values")) return value.value_count;
    return switch (@typeInfo(@TypeOf(@field(value, name)))) {
        .array => |array| array.len,
        else => 0,
    };
}
fn write(a: A, value: anytype) A.Error!V {
    const T = @TypeOf(value);
    if (T == authority.Purpose) return .{ .string = try a.dupe(u8, value.bytes[0..value.len]) };
    if (T == types.Id or T == types.Digest or T == [9]u8) return .{ .string = if (T == [9]u8) try a.dupe(u8, &value) else try a.dupe(u8, &std.fmt.bytesToHex(value, .lower)) };
    if (T == types.Policy) return .{ .string = types.policy_name };
    if (T == types.Operator) return .{ .string = types.operator_name };
    return switch (@typeInfo(T)) {
        .int => .{ .string = try std.fmt.allocPrint(a, "{d}", .{value}) },
        .bool => .{ .bool = value },
        .@"enum" => .{ .string = @tagName(value) },
        .optional => if (value) |some| try write(a, some) else .null,
        .@"struct" => blk: {
            var object: std.json.ObjectMap = .{};
            inline for (std.meta.fields(T)) |field| {
                const child = @field(value, field.name);
                const encoded = if (@typeInfo(field.type) == .array and field.type != types.Id and field.type != types.Digest and field.type != [9]u8) try writeArray(a, child[0..length(T, value, field.name)]) else try write(a, child);
                try object.put(a, field.name, encoded);
            }
            break :blk .{ .object = object };
        },
        else => @compileError("Unsupported work codec type"),
    };
}
fn writeArray(a: A, values: anytype) A.Error!V {
    var array: std.array_list.Managed(V) = .init(a);
    for (values) |value| try array.append(try write(a, value));
    return .{ .array = array };
}
fn read(comptime T: type, value: V) error{InvalidWorkRecord}!T {
    if (T == authority.Purpose) return authority.Purpose.init(try text(value)) catch error.InvalidWorkRecord;
    if (T == types.Id or T == types.Digest) {
        const bytes = try text(value);
        const n = @typeInfo(T).array.len;
        if (bytes.len != n * 2) return error.InvalidWorkRecord;
        for (bytes) |byte| if (!((byte >= '0' and byte <= '9') or (byte >= 'a' and byte <= 'f'))) return error.InvalidWorkRecord;
        var output: T = undefined;
        _ = std.fmt.hexToBytes(&output, bytes) catch return error.InvalidWorkRecord;
        return output;
    }
    if (T == [9]u8) {
        const bytes = try text(value);
        if (!std.mem.eql(u8, bytes, "fixture-b")) return error.InvalidWorkRecord;
        return "fixture-b".*;
    }
    if (T == types.Policy) {
        if (!std.mem.eql(u8, try text(value), types.policy_name)) return error.InvalidWorkRecord;
        return .work_test_v1;
    }
    if (T == types.Operator) {
        if (!std.mem.eql(u8, try text(value), types.operator_name)) return error.InvalidWorkRecord;
        return .sum_i64_v1;
    }
    return switch (@typeInfo(T)) {
        .int => blk: {
            const bytes = try text(value);
            if (bytes.len == 0 or bytes[0] == '+' or (bytes.len > 1 and bytes[0] == '0') or (bytes[0] == '-' and (bytes.len == 1 or bytes[1] == '0'))) return error.InvalidWorkRecord;
            for (bytes, 0..) |byte, i| if (!(byte >= '0' and byte <= '9') and !(i == 0 and byte == '-' and @typeInfo(T).int.signedness == .signed)) return error.InvalidWorkRecord;
            break :blk std.fmt.parseInt(T, bytes, 10) catch return error.InvalidWorkRecord;
        },
        .bool => if (value == .bool) value.bool else error.InvalidWorkRecord,
        .@"enum" => std.meta.stringToEnum(T, try text(value)) orelse error.InvalidWorkRecord,
        .optional => |optional| if (value == .null) null else try read(optional.child, value),
        .array => |array| blk: {
            if (value != .array or value.array.items.len > array.len) return error.InvalidWorkRecord;
            var output: T = undefined;
            for (value.array.items, 0..) |item, i| output[i] = try read(array.child, item);
            break :blk output;
        },
        .@"struct" => blk: {
            if (value != .object or value.object.count() != std.meta.fields(T).len) return error.InvalidWorkRecord;
            var output: T = undefined;
            inline for (std.meta.fields(T)) |field| @field(output, field.name) = try read(field.type, value.object.get(field.name) orelse return error.InvalidWorkRecord);
            inline for (std.meta.fields(T)) |field| if (@typeInfo(field.type) == .array and field.type != types.Id and field.type != types.Digest and field.type != [9]u8) {
                const array = value.object.get(field.name).?;
                if (array.array.items.len != length(T, output, field.name)) return error.InvalidWorkRecord;
            };
            break :blk output;
        },
        else => @compileError("Unsupported work codec type"),
    };
}
fn text(value: V) error{InvalidWorkRecord}![]const u8 {
    return if (value == .string) value.string else error.InvalidWorkRecord;
}
