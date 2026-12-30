//! Hostile and limit coverage for local MCP framing, stdio, and dispatch.
//! In-memory buffers and a stub dispatcher keep the suite independent of I/O.
//!
//! Run: zig build test-mcp -Dcase=mcp-hostile
const std = @import("std");
const testing = std.testing;
const framing = @import("mcp/framing.zig");
const stdio = @import("mcp/stdio.zig");
const server = @import("mcp/server.zig");
const tools = @import("mcp/tools.zig");

const wire_limits: framing.Limits = .{};
const request_limits: framing.RequestLimits = .{};
const scope: tools.Scope = .{ .branch_id = 1, .collection = "projects", .authority_epoch = 1 };
const unknown_request = "{\"jsonrpc\":\"2.0\",\"id\":7,\"method\":\"unknown\"}";

fn recordDispatch(context: ?*anyopaque, _: tools.Scope, _: tools.Invocation) ![]const u8 {
    if (context) |ptr| {
        const calls: *usize = @ptrCast(@alignCast(ptr));
        calls.* += 1;
    }
    return error.UnexpectedDispatch;
}

fn readyGateway(allocator: std.mem.Allocator) server.Gateway {
    return .{ .allocator = allocator, .scope = scope, .dispatcher = .{ .call = recordDispatch }, .state = .ready };
}

fn expectRpcError(response: []const u8, code: i64, id: std.json.Value) !void {
    const parsed = try std.json.parseFromSlice(std.json.Value, testing.allocator, response, .{});
    defer parsed.deinit();
    try testing.expect(parsed.value == .object);
    const object = parsed.value.object;
    const version = object.get("jsonrpc") orelse return error.TestUnexpectedResult;
    try testing.expectEqualDeep(std.json.Value{ .string = "2.0" }, version);
    const rpc_error = object.get("error") orelse return error.TestUnexpectedResult;
    try testing.expect(rpc_error == .object);
    const actual_code = rpc_error.object.get("code") orelse return error.TestUnexpectedResult;
    try testing.expectEqualDeep(std.json.Value{ .integer = code }, actual_code);
    const message = rpc_error.object.get("message") orelse return error.TestUnexpectedResult;
    try testing.expect(message == .string and message.string.len != 0);
    try testing.expectEqualDeep(id, object.get("id") orelse return error.TestUnexpectedResult);
    try testing.expectEqual(@as(usize, 3), object.count());
}

fn expectRejected(gateway: *server.Gateway, frame: []const u8, code: i64, id: std.json.Value) !void {
    const response = (try gateway.handle(frame)) orelse return error.TestUnexpectedResult;
    defer gateway.allocator.free(response);
    try expectRpcError(response, code, id);
}

test "MCP hostile: oversize message is rejected before allocating parse storage" {
    var allocator = std.testing.FailingAllocator.init(testing.allocator, .{ .fail_index = 0 });
    const frame: [request_limits.max_message_bytes + 1]u8 = @splat(' ');
    try testing.expectError(error.MessageTooLong, framing.parseRequest(allocator.allocator(), &frame, request_limits));
    try testing.expect(!allocator.has_induced_failure);
}

test "MCP hostile: one byte beyond the wire limit closes stdio without allocating" {
    var allocator = std.testing.FailingAllocator.init(testing.allocator, .{ .fail_index = 1 });
    const a = allocator.allocator();
    var gateway = readyGateway(a);
    var session = try stdio.Session.init(a, &gateway);
    defer session.deinit();
    var output = std.array_list.Managed(u8).init(a);
    defer output.deinit();

    const line: [wire_limits.max_line_bytes]u8 = @splat(' ');
    try session.feed(&line, &output);
    try testing.expectError(error.LineTooLong, session.feed("x\n", &output));
    try testing.expectError(error.Failed, session.finish());
    try testing.expectEqual(@as(usize, 0), output.items.len);
    try testing.expect(!allocator.has_induced_failure);
}

test "MCP hostile: partial frame at EOF cannot produce or finish a response" {
    var gateway = readyGateway(testing.allocator);
    var session = try stdio.Session.init(testing.allocator, &gateway);
    defer session.deinit();
    var output = std.array_list.Managed(u8).init(testing.allocator);
    defer output.deinit();

    // Even a complete JSON document is partial without the wire delimiter.
    try session.feed(unknown_request, &output);
    try testing.expectError(error.IncompleteFrame, session.finish());
    try testing.expectError(error.Failed, session.feed("\n", &output));
    try testing.expectEqual(@as(usize, 0), output.items.len);
}

test "MCP hostile: invalid UTF-8 closes stdio before the next queued request" {
    var gateway = readyGateway(testing.allocator);
    var session = try stdio.Session.init(testing.allocator, &gateway);
    defer session.deinit();
    var output = std.array_list.Managed(u8).init(testing.allocator);
    defer output.deinit();

    try session.feed("{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"\xc3", &output);
    try testing.expectError(error.InvalidUtf8, session.feed("x\"}\n" ++ unknown_request ++ "\n", &output));
    try testing.expectError(error.Failed, session.finish());
    try testing.expectEqual(@as(usize, 0), output.items.len);
}

test "MCP hostile: gateway rejects invalid UTF-8 with a parse error" {
    var gateway = readyGateway(testing.allocator);
    try expectRejected(&gateway, "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"\xed\xa0\x80\"}", -32700, .null);
}

test "MCP hostile: gateway rejects truncated JSON with a parse error" {
    var gateway = readyGateway(testing.allocator);
    try expectRejected(&gateway, "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":", -32700, .null);
}

test "MCP hostile: invalid envelope without an ID receives a null response ID" {
    var gateway = readyGateway(testing.allocator);
    try expectRejected(&gateway, "{\"jsonrpc\":\"2.0\",\"method\":false}", -32600, .null);
}

test "MCP hostile: ID-less tool notification closes cleanly without dispatch or reply" {
    var gateway = readyGateway(testing.allocator);
    var calls: usize = 0;
    gateway.dispatcher.context = &calls;
    var session = try stdio.Session.init(testing.allocator, &gateway);
    defer session.deinit();
    var output = std.array_list.Managed(u8).init(testing.allocator);
    defer output.deinit();

    try session.feed("{\"jsonrpc\":\"2.0\",\"method\":\"tools/call\",\"params\":{\"name\":\"query\"}}\n", &output);
    try session.finish();
    try testing.expectError(error.Closed, session.feed(unknown_request ++ "\n", &output));
    try testing.expectEqual(@as(usize, 0), calls);
    try testing.expectEqual(@as(usize, 0), output.items.len);
}

test "MCP hostile: literal and escaped duplicate IDs are rejected without echoing either ID" {
    var gateway = readyGateway(testing.allocator);
    for ([_][]const u8{
        "{\"jsonrpc\":\"2.0\",\"method\":\"ping\",\"id\":1,\"id\":2}",
        "{\"jsonrpc\":\"2.0\",\"method\":\"ping\",\"id\":1,\"\\u0069d\":2}",
    }) |frame| {
        try testing.expectError(error.DuplicateField, framing.parseRequest(testing.allocator, frame, request_limits));
        try expectRejected(&gateway, frame, -32600, .null);
    }
}

test "MCP hostile: an unknown method preserves the decoded string ID" {
    var gateway = readyGateway(testing.allocator);
    try expectRejected(&gateway, "{\"jsonrpc\":\"2.0\",\"method\":\"unknown\",\"id\":\"\\u0061\\n\\\"\"}", -32601, .{ .string = "a\n\"" });
}

test "MCP hostile: deeply nested params hit the depth limit within the parse budget" {
    const depth = 4096;
    const frame = "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"ping\",\"params\":" ++ ("[" ** depth) ++ ("]" ** depth) ++ "}";
    var memory: [request_limits.max_parse_bytes]u8 = undefined;
    var fixed = std.heap.FixedBufferAllocator.init(&memory);
    try testing.expectError(error.TooDeep, framing.parseRequest(fixed.allocator(), frame, request_limits));
    try testing.expectEqual(@as(usize, 0), fixed.end_index);

    var gateway = readyGateway(fixed.allocator());
    try expectRejected(&gateway, frame, -32600, .null);
}

test "MCP hostile: a gateway tool call requires object params" {
    var gateway = readyGateway(testing.allocator);
    try expectRejected(&gateway, "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/call\",\"params\":[]}", -32602, .{ .integer = 1 });
}

test "MCP hostile: non-object tool arguments receive invalid params" {
    var gateway = readyGateway(testing.allocator);
    for ([_][]const u8{ "[]", "null", "42", "true", "\"text\"" }) |argument| {
        var buffer: [128]u8 = undefined;
        const frame = try std.fmt.bufPrint(&buffer, "{{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/call\",\"params\":{{\"name\":\"query\",\"arguments\":{s}}}}}", .{argument});
        var request = try framing.parseRequest(testing.allocator, frame, request_limits);
        defer request.deinit();
        try testing.expectError(error.InvalidArguments, tools.validateArguments(scope, request.params.?.object.get("arguments").?));
        try expectRejected(&gateway, frame, -32602, .{ .integer = 1 });
    }
}

test "MCP hostile: wrong types in tool scope fields cannot reach dispatch" {
    var gateway = readyGateway(testing.allocator);
    for ([_][]const u8{ "{\"branch_id\":true}", "{\"branch_id\":1.0}", "{\"collection\":[\"projects\"]}" }) |argument| {
        var buffer: [128]u8 = undefined;
        const frame = try std.fmt.bufPrint(&buffer, "{{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/call\",\"params\":{{\"name\":\"query\",\"arguments\":{s}}}}}", .{argument});
        var request = try framing.parseRequest(testing.allocator, frame, request_limits);
        defer request.deinit();
        try testing.expectError(error.ScopeEscalation, tools.validateArguments(scope, request.params.?.object.get("arguments").?));
        try expectRejected(&gateway, frame, -32003, .{ .integer = 1 });
    }
}

test "MCP hostile: one buffer of requests yields every ordered error within a fixed live allocation budget" {
    const count = 256;
    var budget: std.heap.DebugAllocator(.{ .enable_memory_limit = true }) = .{
        .backing_allocator = testing.allocator,
        .requested_memory_limit = wire_limits.max_buffer_bytes + request_limits.max_parse_bytes + 4096,
    };
    defer _ = budget.deinit();
    const allocator = budget.allocator();
    var gateway = readyGateway(allocator);
    var session = try stdio.Session.init(allocator, &gateway);
    defer session.deinit();
    var output_memory: [count * 128]u8 = undefined;
    var fixed_output = std.heap.FixedBufferAllocator.init(&output_memory);
    var output = std.array_list.Managed(u8).init(fixed_output.allocator());
    defer output.deinit();

    var input_memory: [count * 64]u8 = undefined;
    var input: std.Io.Writer = .fixed(&input_memory);
    for (0..count) |i| try input.print("{{\"jsonrpc\":\"2.0\",\"id\":{d},\"method\":\"unknown\"}}\n", .{i});
    try session.feed(input.buffered(), &output);
    try session.finish();
    try testing.expectEqual(wire_limits.max_buffer_bytes, budget.total_requested_bytes);

    var lines = std.mem.splitScalar(u8, output.items, '\n');
    for (0..count) |i| {
        const line = lines.next() orelse return error.TestUnexpectedResult;
        try expectRpcError(line, -32601, .{ .integer = @intCast(i) });
    }
    try testing.expectEqualStrings("", lines.next() orelse return error.TestUnexpectedResult);
    try testing.expectEqual(@as(?[]const u8, null), lines.next());
}
