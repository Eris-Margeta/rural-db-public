//! Small independent MCP client used by the Oracle proof.  It speaks the
//! newline JSON-RPC profile through the real stdio adapter; it deliberately
//! does not import gateway internals or call dispatchers directly.

const std = @import("std");
const rural = @import("rural");
const stdio = rural.mcp_stdio;

pub const Stats = struct {
    request_bytes: usize = 0,
    response_bytes: usize = 0,
    calls: usize = 0,
};

pub const Client = struct {
    allocator: std.mem.Allocator,
    pipe: *stdio.Session,
    next_id: u32 = 1,
    stats: Stats = .{},

    pub fn init(allocator: std.mem.Allocator, pipe: *stdio.Session) Client {
        return .{ .allocator = allocator, .pipe = pipe };
    }

    /// Sends exactly one newline-delimited JSON-RPC request through stdio and
    /// returns its complete response line, including its newline when present.
    pub fn exchange(self: *Client, request: []const u8) ![]u8 {
        var framed = std.array_list.Managed(u8).init(self.allocator);
        defer framed.deinit();
        try framed.appendSlice(request);
        try framed.append('\n');
        var output = std.array_list.Managed(u8).init(self.allocator);
        defer output.deinit();
        try self.pipe.feed(framed.items, &output);
        self.stats.request_bytes += framed.items.len;
        self.stats.response_bytes += output.items.len;
        self.stats.calls += 1;
        return try self.allocator.dupe(u8, output.items);
    }

    pub fn initialize(self: *Client) ![]u8 {
        const id = self.next_id;
        self.next_id += 1;
        var request: [384]u8 = undefined;
        const line = try std.fmt.bufPrint(&request, "{{\"jsonrpc\":\"2.0\",\"id\":{d},\"method\":\"initialize\",\"params\":{{\"protocolVersion\":\"2025-11-25\",\"capabilities\":{{}},\"clientInfo\":{{\"name\":\"test\",\"version\":\"1\"}}}}}}", .{id});
        return self.exchange(line);
    }

    pub fn initialized(self: *Client) !void {
        const response = try self.exchange("{\"jsonrpc\":\"2.0\",\"method\":\"notifications/initialized\"}");
        defer self.allocator.free(response);
        if (response.len != 0) return error.UnexpectedNotificationResponse;
    }

    pub fn listTools(self: *Client) ![]u8 {
        const id = self.next_id;
        self.next_id += 1;
        var request: [96]u8 = undefined;
        return self.exchange(try std.fmt.bufPrint(&request, "{{\"jsonrpc\":\"2.0\",\"id\":{d},\"method\":\"tools/list\"}}", .{id}));
    }

    pub fn call(self: *Client, tool: []const u8, arguments: []const u8) ![]u8 {
        const id = self.next_id;
        self.next_id += 1;
        var request: [1024]u8 = undefined;
        const line = try std.fmt.bufPrint(&request, "{{\"jsonrpc\":\"2.0\",\"id\":{d},\"method\":\"tools/call\",\"params\":{{\"name\":\"{s}\",\"arguments\":{s}}}}}", .{ id, tool, arguments });
        return self.exchange(line);
    }
};
