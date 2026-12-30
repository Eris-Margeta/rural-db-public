//! Pinned MCP lifecycle and configured tool dispatch; never opens a store.
const std = @import("std");
const framing = @import("framing.zig");
const tools = @import("tools.zig");
pub const protocol_version = "2025-11-25";
pub const State = enum { awaiting_initialize, awaiting_initialized, ready };
pub const Gateway = struct {
    allocator: std.mem.Allocator,
    scope: tools.Scope,
    dispatcher: tools.Dispatcher,
    available_tools: []const tools.Name = &tools.all,
    state: State = .awaiting_initialize,

    /// Returned response is owned; valid notifications never produce one.
    pub fn handle(self: *Gateway, frame: []const u8) !?[]u8 {
        var request = framing.parseRequest(self.allocator, frame, .{}) catch |err| {
            if (err == error.OutOfMemory) return err;
            return self.invalidRequest(frame, err);
        };
        defer request.deinit();
        if (request.id == null) {
            if (std.mem.eql(u8, request.method, "notifications/initialized") and self.state == .awaiting_initialized and
                (request.params == null or request.params.? == .object)) self.state = .ready;
            return null;
        }
        if (request.params) |params| if (params != .object) return self.errorResponse(request.id, -32602, "object params required");
        if (std.mem.eql(u8, request.method, "ping")) return self.response(request.id, "{}");
        if (std.mem.eql(u8, request.method, "initialize")) return self.initialize(&request);
        if (std.mem.startsWith(u8, request.method, "notifications/")) return self.errorResponse(request.id, -32600, "notification must not have id");
        if (self.state != .ready) return self.errorResponse(request.id, -32002, "initialize first");
        if (std.mem.eql(u8, request.method, "tools/list")) {
            if (request.params) |params| if (params.object.contains("cursor")) return self.errorResponse(request.id, -32602, "invalid cursor");
            return self.list(request.id);
        }
        if (std.mem.eql(u8, request.method, "tools/call")) return self.call(&request);
        return self.errorResponse(request.id, -32601, "method not found");
    }

    fn invalidRequest(self: *Gateway, frame: []const u8, err: anyerror) !?[]u8 {
        // Only reparses syntactically valid, budget-checked envelopes to recover
        // a readable ID; malformed JSON and exhausted budgets remain anonymous.
        if (err == error.InvalidEnvelope) {
            const parsed = try std.json.parseFromSlice(std.json.Value, self.allocator, frame, .{});
            defer parsed.deinit();
            if (parsed.value == .object) {
                if (parsed.value.object.get("id")) |id| switch (id) {
                    .string => |value| return self.errorResponse(.{ .string = value }, -32600, "invalid request"),
                    .integer => |value| if (value >= -9007199254740991 and value <= 9007199254740991) {
                        return self.errorResponse(.{ .integer = value }, -32600, "invalid request");
                    },
                    else => {},
                };
            }
        }
        return self.errorResponse(null, if (err == error.InvalidJson or err == error.InvalidUtf8) -32700 else -32600, "invalid request");
    }

    fn initialize(self: *Gateway, request: *const framing.Request) !?[]u8 {
        if (self.state != .awaiting_initialize) return self.errorResponse(request.id, -32600, "already initialized");
        const params = request.params orelse return self.errorResponse(request.id, -32602, "initialize params required");
        const version = params.object.get("protocolVersion");
        const capabilities = params.object.get("capabilities");
        const info = params.object.get("clientInfo");
        if (version == null or version.? != .string or version.?.string.len == 0 or capabilities == null or capabilities.? != .object or info == null or info.? != .object)
            return self.errorResponse(request.id, -32602, "invalid initialize params");
        for ([_][]const u8{ "name", "version" }) |field| {
            const value = info.?.object.get(field) orelse return self.errorResponse(request.id, -32602, "invalid clientInfo");
            if (value != .string) return self.errorResponse(request.id, -32602, "invalid clientInfo");
        }
        const bytes = try std.json.Stringify.valueAlloc(self.allocator, .{
            .protocolVersion = protocol_version,
            .capabilities = .{ .tools = struct {}{} },
            .serverInfo = .{ .name = "rural", .version = "0.0.0" },
        }, .{});
        defer self.allocator.free(bytes);
        const result = try self.response(request.id, bytes);
        self.state = .awaiting_initialized;
        return result;
    }

    fn list(self: *Gateway, id: ?framing.Id) !?[]u8 {
        var output = std.array_list.Managed(u8).init(self.allocator);
        defer output.deinit();
        try output.appendSlice("{\"tools\":[");
        var first = true;
        for (self.available_tools) |name| {
            if (!tools.permitted(self.scope, name)) continue;
            if (!first) try output.append(',');
            first = false;
            try output.appendSlice("{\"name\":\"");
            try output.appendSlice(@tagName(name));
            try output.appendSlice("\",\"inputSchema\":");
            try output.appendSlice(tools.inputSchema(name));
            try output.append('}');
        }
        try output.appendSlice("]}");
        return self.response(id, output.items);
    }

    fn call(self: *Gateway, request: *const framing.Request) !?[]u8 {
        const params = request.params orelse return self.errorResponse(request.id, -32602, "tool parameters required");
        const raw_name = params.object.get("name") orelse return self.errorResponse(request.id, -32602, "tool name required");
        if (raw_name != .string) return self.errorResponse(request.id, -32602, "invalid tool name");
        const name = tools.parseName(raw_name.string) orelse return self.errorResponse(request.id, -32602, "unknown tool");
        if (std.mem.indexOfScalar(tools.Name, self.available_tools, name) == null) return self.errorResponse(request.id, -32602, "unsupported tool");
        if (!tools.permitted(self.scope, name)) return self.errorResponse(request.id, -32003, "forbidden");
        const arguments = params.object.get("arguments") orelse std.json.Value{ .object = .{} };
        if (arguments != .object) return self.errorResponse(request.id, -32602, "object arguments required");
        tools.validateArguments(self.scope, arguments) catch return self.errorResponse(request.id, -32003, "scope denied");
        // Borrowed output remains dispatcher-owned through response serialization.
        const result = self.dispatcher.call(self.dispatcher.context, self.scope, .{ .name = name, .arguments = arguments }) catch |err| {
            if (err == error.OutOfMemory) return err;
            return self.errorResponse(request.id, -32000, "service unavailable");
        };
        return self.response(request.id, result);
    }

    fn response(self: *Gateway, id: ?framing.Id, result: []const u8) !?[]u8 {
        if (id == null) return null;
        var output = std.array_list.Managed(u8).init(self.allocator);
        errdefer output.deinit();
        try output.appendSlice("{\"jsonrpc\":\"2.0\",\"id\":");
        try appendId(self.allocator, &output, id.?);
        try output.appendSlice(",\"result\":");
        try output.appendSlice(result);
        try output.append('}');
        return try output.toOwnedSlice();
    }
    fn errorResponse(self: *Gateway, id: ?framing.Id, code: i32, message: []const u8) !?[]u8 {
        var output = std.array_list.Managed(u8).init(self.allocator);
        errdefer output.deinit();
        try output.appendSlice("{\"jsonrpc\":\"2.0\",\"id\":");
        if (id) |value| {
            try appendId(self.allocator, &output, value);
        } else {
            try output.appendSlice("null");
        }
        const encoded = try std.json.Stringify.valueAlloc(self.allocator, .{ .code = code, .message = message }, .{});
        defer self.allocator.free(encoded);
        try output.appendSlice(",\"error\":");
        try output.appendSlice(encoded);
        try output.append('}');
        return try output.toOwnedSlice();
    }
};
fn appendId(allocator: std.mem.Allocator, output: *std.array_list.Managed(u8), id: framing.Id) !void {
    const encoded = switch (id) {
        .integer => |value| try std.json.Stringify.valueAlloc(allocator, value, .{}),
        .string => |value| try std.json.Stringify.valueAlloc(allocator, value, .{}),
    };
    defer allocator.free(encoded);
    try output.appendSlice(encoded);
}

test "gateway requires lifecycle and scopes a tool call" {
    const Demo = struct {
        fn call(_: ?*anyopaque, _: tools.Scope, invocation: tools.Invocation) ![]const u8 {
            try std.testing.expectEqual(tools.Name.query, invocation.name);
            return "{\"content\":[{\"type\":\"text\",\"text\":\"ok\"}]}";
        }
    };
    var gateway = Gateway{ .allocator = std.testing.allocator, .scope = .{ .branch_id = 1, .collection = "projects", .authority_epoch = 3 }, .dispatcher = .{ .call = Demo.call } };
    const init = (try gateway.handle("{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"initialize\",\"params\":{\"protocolVersion\":\"2025-11-25\",\"capabilities\":{},\"clientInfo\":{\"name\":\"test\",\"version\":\"1\"}}}")).?;
    defer std.testing.allocator.free(init);
    try std.testing.expect(std.mem.indexOf(u8, init, protocol_version) != null);
    try std.testing.expect((try gateway.handle("{\"jsonrpc\":\"2.0\",\"method\":\"notifications/initialized\"}")) == null);
    const result = (try gateway.handle("{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/call\",\"params\":{\"name\":\"query\",\"arguments\":{\"branch_id\":1,\"collection\":\"projects\"}}}")).?;
    defer std.testing.allocator.free(result);
    try std.testing.expect(std.mem.indexOf(u8, result, "ok") != null);
}

test "gateway denies transact and a model selected broader scope" {
    const Demo = struct {
        fn call(_: ?*anyopaque, _: tools.Scope, _: tools.Invocation) ![]const u8 {
            return "{}";
        }
    };
    var gateway = Gateway{ .allocator = std.testing.allocator, .scope = .{ .branch_id = 1, .collection = "projects", .authority_epoch = 3 }, .dispatcher = .{ .call = Demo.call }, .state = .ready };
    const denied = (try gateway.handle("{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/call\",\"params\":{\"name\":\"transact\",\"arguments\":{}}}")).?;
    defer std.testing.allocator.free(denied);
    try std.testing.expect(std.mem.indexOf(u8, denied, "forbidden") != null);
    const broader = (try gateway.handle("{\"jsonrpc\":\"2.0\",\"id\":3,\"method\":\"tools/call\",\"params\":{\"name\":\"query\",\"arguments\":{\"collection\":\"secrets\"}}}")).?;
    defer std.testing.allocator.free(broader);
    try std.testing.expect(std.mem.indexOf(u8, broader, "scope denied") != null);
}
