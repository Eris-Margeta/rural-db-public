//! Strict proposal/task records. Caller arena owns decoded text and temporaries.
const std = @import("std");
const wire = @import("../product/wire.zig");
const state = @import("../engine/state.zig");
const A = std.mem.Allocator;
pub const max_bytes = 16 * 1024;
pub const max_records = 64;
pub const Status = enum { pending, applied, cancelled };
pub const Proposal = struct { id: [16]u8, owner: []const u8, revision: u64 = 1, mandate_id: [16]u8, mandate_revision: u64, compass_id: [16]u8, compass_revision: u64, session_id: [16]u8, title: []const u8, rationale: []const u8, status: Status = .pending };
pub const Task = struct { id: [16]u8, owner: []const u8, proposal_id: [16]u8, title: []const u8, rationale: []const u8 };
const P = struct { format: []const u8, action: []const u8, id: []const u8, owner: []const u8, revision: []const u8, mandate_id: []const u8, mandate_revision: []const u8, compass_id: []const u8, compass_revision: []const u8, session_id: []const u8, title: []const u8, rationale: []const u8, status: []const u8 };
const T = struct { format: []const u8, action: []const u8, id: []const u8, owner: []const u8, proposal_id: []const u8, title: []const u8, rationale: []const u8 };
const action = "local_task_create";
const eq = std.mem.eql;
pub fn proposalKey(a: A, id: [16]u8) ![]u8 {
    return std.fmt.allocPrint(a, "control/proposal/{s}", .{std.fmt.bytesToHex(id, .lower)});
}
pub fn taskKey(a: A, id: [16]u8) ![]u8 {
    return std.fmt.allocPrint(a, "control/task/{s}", .{std.fmt.bytesToHex(id, .lower)});
}
fn text(bytes: []const u8, limit: usize) !void {
    if (bytes.len == 0 or bytes.len > limit or !std.unicode.utf8ValidateSlice(bytes)) return error.InvalidProposalRecord;
}
fn common(owner: []const u8, title: []const u8, rationale: []const u8) !void {
    if (!eq(u8, owner, "fixture-a") and !eq(u8, owner, "fixture-b")) return error.InvalidProposalRecord;
    try text(title, 160);
    try text(rationale, 4096);
}
fn positive(bytes: []const u8) !u64 {
    const value = wire.parseDecimal(bytes) catch return error.InvalidProposalRecord;
    if (value == 0) return error.InvalidProposalRecord;
    return value;
}
fn parseId(bytes: []const u8) ![16]u8 {
    return wire.parseRequestId(bytes) catch return error.InvalidProposalRecord;
}
fn parse(comptime V: type, a: A, bytes: []const u8) !V {
    if (bytes.len > max_bytes or !std.unicode.utf8ValidateSlice(bytes)) return error.InvalidProposalRecord;
    var scanner = std.json.Scanner.initCompleteInput(a, bytes);
    defer scanner.deinit();
    var depth: usize = 0;
    var tokens: usize = 0;
    while (true) {
        const token = try scanner.next();
        tokens += 1;
        if (tokens > 128) return error.InvalidProposalRecord;
        switch (token) {
            .object_begin, .array_begin => {
                depth += 1;
                if (depth > 4) return error.InvalidProposalRecord;
            },
            .object_end, .array_end => {
                if (depth == 0) return error.InvalidProposalRecord;
                depth -= 1;
            },
            .end_of_document => break,
            else => {},
        }
    }
    return std.json.parseFromSliceLeaky(V, a, bytes, .{ .allocate = .alloc_always, .duplicate_field_behavior = .@"error", .max_value_len = 4096 });
}
fn header(format: []const u8, declared: []const u8) !void {
    if (!eq(u8, format, "1")) return error.UnsupportedProposalFormat;
    if (!eq(u8, declared, action)) return error.InvalidProposalRecord;
}
pub fn decodeProposal(a: A, bytes: []const u8) !Proposal {
    const p = try parse(P, a, bytes);
    try header(p.format, p.action);
    try common(p.owner, p.title, p.rationale);
    return .{ .id = try parseId(p.id), .owner = p.owner, .revision = try positive(p.revision), .mandate_id = try parseId(p.mandate_id), .mandate_revision = try positive(p.mandate_revision), .compass_id = try parseId(p.compass_id), .compass_revision = try positive(p.compass_revision), .session_id = try parseId(p.session_id), .title = p.title, .rationale = p.rationale, .status = std.meta.stringToEnum(Status, p.status) orelse return error.InvalidProposalRecord };
}
pub fn decodeTask(a: A, bytes: []const u8) !Task {
    const t = try parse(T, a, bytes);
    try header(t.format, t.action);
    try common(t.owner, t.title, t.rationale);
    const value: Task = .{ .id = try parseId(t.id), .owner = t.owner, .proposal_id = try parseId(t.proposal_id), .title = t.title, .rationale = t.rationale };
    if (!eq(u8, &value.id, &value.proposal_id)) return error.InvalidProposalRecord;
    return value;
}
fn finish(a: A, value: anytype) ![]u8 {
    const bytes = try std.json.Stringify.valueAlloc(a, value, .{});
    if (bytes.len > max_bytes) return error.InvalidProposalRecord;
    return bytes;
}
pub fn encodeProposal(a: A, p: Proposal) ![]u8 {
    try common(p.owner, p.title, p.rationale);
    if (p.revision == 0 or p.mandate_revision == 0 or p.compass_revision == 0) return error.InvalidProposalRecord;
    return finish(a, P{ .format = "1", .action = action, .id = &std.fmt.bytesToHex(p.id, .lower), .owner = p.owner, .revision = try std.fmt.allocPrint(a, "{d}", .{p.revision}), .mandate_id = &std.fmt.bytesToHex(p.mandate_id, .lower), .mandate_revision = try std.fmt.allocPrint(a, "{d}", .{p.mandate_revision}), .compass_id = &std.fmt.bytesToHex(p.compass_id, .lower), .compass_revision = try std.fmt.allocPrint(a, "{d}", .{p.compass_revision}), .session_id = &std.fmt.bytesToHex(p.session_id, .lower), .title = p.title, .rationale = p.rationale, .status = @tagName(p.status) });
}
pub fn encodeTask(a: A, t: Task) ![]u8 {
    try common(t.owner, t.title, t.rationale);
    if (!eq(u8, &t.id, &t.proposal_id)) return error.InvalidProposalRecord;
    return finish(a, T{ .format = "1", .action = action, .id = &std.fmt.bytesToHex(t.id, .lower), .owner = t.owner, .proposal_id = &std.fmt.bytesToHex(t.proposal_id, .lower), .title = t.title, .rationale = t.rationale });
}
pub fn validateCatalog(a: A, snapshot: *const state.Snapshot) !void {
    var proposals: [max_records]Proposal = undefined;
    var tasks: [max_records]Task = undefined;
    var pc: usize = 0;
    var tc: usize = 0;
    var iterator = snapshot.iterator();
    defer iterator.deinit();
    while (iterator.next()) |entry| {
        if (std.mem.startsWith(u8, entry.key, "control/proposal/")) {
            if (pc == max_records) return error.ProposalLimit;
            const p = try decodeProposal(a, entry.value);
            if (!eq(u8, entry.key, try proposalKey(a, p.id))) return error.InvalidProposalRecord;
            proposals[pc] = p;
            pc += 1;
        } else if (std.mem.startsWith(u8, entry.key, "control/task/")) {
            if (tc == max_records) return error.ProposalLimit;
            const t = try decodeTask(a, entry.value);
            if (!eq(u8, entry.key, try taskKey(a, t.id))) return error.InvalidProposalRecord;
            tasks[tc] = t;
            tc += 1;
        }
    }
    for (proposals[0..pc]) |p| {
        var found = false;
        for (tasks[0..tc]) |t| if (eq(u8, &p.id, &t.id)) {
            if (p.status != .applied or !eq(u8, p.owner, t.owner) or !eq(u8, p.title, t.title) or !eq(u8, p.rationale, t.rationale)) return error.InvalidProposalRecord;
            found = true;
        };
        if (found != (p.status == .applied)) return error.InvalidProposalRecord;
    }
    for (tasks[0..tc]) |t| {
        var found = false;
        for (proposals[0..pc]) |p| {
            if (eq(u8, &p.id, &t.id)) {
                found = true;
                break;
            }
        }
        if (!found) return error.InvalidProposalRecord;
    }
}
