//! Bounded owned request/response queues.  A future thread owns service I/O;
//! the render thread only submits and drains already-owned values.
const std = @import("std");
const contracts = @import("../product/contracts.zig");

pub const capacity = 16;

pub const Request = struct { generation: u64, operation: []u8 };
pub const OwnedPacket = struct {
    stamp: contracts.ViewStamp,
    generation: u64,
    selected_id: ?[]u8,
    records: [][]u8,
    diagnostics: [][]u8,

    pub fn clone(allocator: std.mem.Allocator, packet: contracts.ViewPacket) !OwnedPacket {
        const records = try allocator.alloc([]u8, packet.records.len);
        errdefer allocator.free(records);
        const diagnostics = try allocator.alloc([]u8, packet.diagnostics.len);
        var result: OwnedPacket = .{ .stamp = packet.stamp, .generation = packet.generation, .selected_id = null, .records = records, .diagnostics = diagnostics };
        errdefer {
            if (result.selected_id) |value| allocator.free(value);
            for (result.records) |value| allocator.free(value);
            for (result.diagnostics) |value| allocator.free(value);
            allocator.free(diagnostics);
        }
        for (result.records) |*item| item.* = &.{};
        for (result.diagnostics) |*item| item.* = &.{};
        if (packet.selected_id) |id| result.selected_id = try allocator.dupe(u8, id);
        for (packet.records, 0..) |record, index| result.records[index] = try allocator.dupe(u8, record);
        for (packet.diagnostics, 0..) |diagnostic, index| result.diagnostics[index] = try allocator.dupe(u8, diagnostic);
        return result;
    }
    pub fn deinit(self: *OwnedPacket, allocator: std.mem.Allocator) void {
        if (self.selected_id) |value| allocator.free(value);
        for (self.records) |value| allocator.free(value);
        for (self.diagnostics) |value| allocator.free(value);
        allocator.free(self.records);
        allocator.free(self.diagnostics);
    }
};

pub const Response = struct { generation: u64, packet: OwnedPacket };

pub const Worker = struct {
    allocator: std.mem.Allocator,
    requests: [capacity]?Request = [_]?Request{null} ** capacity,
    responses: [capacity]?Response = [_]?Response{null} ** capacity,
    request_head: usize = 0,
    request_tail: usize = 0,
    request_count: usize = 0,
    response_head: usize = 0,
    response_tail: usize = 0,
    response_count: usize = 0,
    joined: bool = false,

    pub fn init(allocator: std.mem.Allocator) Worker {
        return .{ .allocator = allocator };
    }
    pub fn deinit(self: *Worker) void {
        self.join();
        while (self.popRequest()) |request| self.allocator.free(request.operation);
        while (self.popResponse()) |response_value| {
            var response = response_value;
            response.packet.deinit(self.allocator);
        }
    }
    pub fn join(self: *Worker) void {
        self.joined = true;
    }
    pub fn submit(self: *Worker, generation: u64, operation: []const u8) !void {
        if (self.joined) return error.WorkerStopped;
        if (self.request_count == capacity) return error.QueueFull;
        const copy = try self.allocator.dupe(u8, operation);
        self.requests[self.request_tail] = .{ .generation = generation, .operation = copy };
        self.request_tail = (self.request_tail + 1) % capacity;
        self.request_count += 1;
    }
    pub fn popRequest(self: *Worker) ?Request {
        if (self.request_count == 0) return null;
        const result = self.requests[self.request_head].?;
        self.requests[self.request_head] = null;
        self.request_head = (self.request_head + 1) % capacity;
        self.request_count -= 1;
        return result;
    }
    pub fn deliver(self: *Worker, response: Response) !void {
        if (self.joined) return error.WorkerStopped;
        if (self.response_count == capacity) return error.QueueFull;
        self.responses[self.response_tail] = response;
        self.response_tail = (self.response_tail + 1) % capacity;
        self.response_count += 1;
    }
    pub fn deliverBorrowed(self: *Worker, generation: u64, packet: contracts.ViewPacket) !void {
        var copy = try OwnedPacket.clone(self.allocator, packet);
        errdefer copy.deinit(self.allocator);
        try self.deliver(.{ .generation = generation, .packet = copy });
    }
    pub fn popResponse(self: *Worker) ?Response {
        if (self.response_count == 0) return null;
        const result = self.responses[self.response_head].?;
        self.responses[self.response_head] = null;
        self.response_head = (self.response_head + 1) % capacity;
        self.response_count -= 1;
        return result;
    }
};
