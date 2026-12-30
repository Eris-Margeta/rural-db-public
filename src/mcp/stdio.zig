//! Newline-delimited MCP stdio adapter. Callers feed stdin bytes and write the
//! returned protocol bytes to stdout; diagnostic strings are returned separately
//! for stderr. It deliberately has no HTTP Content-Length parser.

const std = @import("std");
const framing = @import("framing.zig");
const server = @import("server.zig");

pub const Session = struct {
    allocator: std.mem.Allocator,
    framer: framing.Framer,
    gateway: *server.Gateway,

    pub fn init(allocator: std.mem.Allocator, gateway: *server.Gateway) !Session {
        return .{ .allocator = allocator, .framer = try framing.Framer.init(allocator, .{}), .gateway = gateway };
    }
    pub fn deinit(self: *Session) void {
        self.framer.deinit();
        self.* = undefined;
    }

    /// Processes complete input records. `output` receives only JSON-RPC plus LF.
    pub fn feed(self: *Session, bytes: []const u8, output: *std.array_list.Managed(u8)) !void {
        try self.framer.feed(bytes);
        while (try self.framer.next()) |frame| {
            if (try self.gateway.handle(frame)) |response| {
                defer self.allocator.free(response);
                try output.appendSlice(response);
                try output.append('\n');
            }
        }
    }

    pub fn finish(self: *Session) !void {
        try self.framer.finish();
    }
};

test "stdio emits one newline JSON-RPC response and no Content-Length framing" {
    const tools = @import("tools.zig");
    const Demo = struct {
        fn call(_: ?*anyopaque, _: tools.Scope, _: tools.Invocation) ![]const u8 {
            return "{}";
        }
    };
    var gateway = server.Gateway{ .allocator = std.testing.allocator, .scope = .{ .authority_epoch = 1 }, .dispatcher = .{ .call = Demo.call } };
    var session = try Session.init(std.testing.allocator, &gateway);
    defer session.deinit();
    var output = std.array_list.Managed(u8).init(std.testing.allocator);
    defer output.deinit();
    try session.feed("{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"initialize\",\"params\":{\"protocolVersion\":\"2025-11-25\",\"capabilities\":{},\"clientInfo\":{\"name\":\"test\",\"version\":\"1\"}}}\n", &output);
    try session.finish();
    try std.testing.expect(std.mem.endsWith(u8, output.items, "\n"));
    try std.testing.expect(std.mem.indexOf(u8, output.items, "Content-Length") == null);
}
