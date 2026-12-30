//! An ordered, bounded sequence inside encrypted UDP data frames. One state
//! per bound life. The transport counter is fresh on every transmission,
//! including retries. Only take/consume advances the receive frontier.
//! A datagram acknowledgment cannot release a durable application receipt.
const std = @import("std");
const frame = @import("pipe_frame.zig");
pub const width = 32;
pub const header_len = 24;
pub const max_fragment = 1232 - 34 - header_len;
const limit = 1 << 20;
const initial_delay_ms = 100;
const Header = struct {
    data: bool,
    serial: u64,
    delivered: u64,
    held: u32,

    fn write(self: Header, out: *[header_len]u8) void {
        out[0..4].* = .{ 1, @intFromBool(self.data), 0, 0 };
        std.mem.writeInt(u64, out[4..12], self.serial, .little);
        std.mem.writeInt(u64, out[12..20], self.delivered, .little);
        std.mem.writeInt(u32, out[20..24], self.held, .little);
    }
    fn read(bytes: []const u8) !Header {
        if (bytes.len < header_len or bytes.len > header_len + max_fragment or bytes[0] != 1 or bytes[1] > 1 or
            bytes[2] != 0 or bytes[3] != 0 or (bytes[1] == 1) != (bytes.len > header_len)) return error.BadDatagram;
        const h: Header = .{
            .data = bytes[1] == 1,
            .serial = std.mem.readInt(u64, bytes[4..12], .little),
            .delivered = std.mem.readInt(u64, bytes[12..20], .little),
            .held = std.mem.readInt(u32, bytes[20..24], .little),
        };
        if (h.serial >= limit or (!h.data and h.serial != 0)) return error.BadDatagram;
        return h;
    }
};
const Payload = struct {
    bytes: [max_fragment]u8 = undefined,
    len: u16 = 0,
    fn set(self: *Payload, data: []const u8) void {
        @memcpy(self.bytes[0..data.len], data);
        self.len = @intCast(data.len);
    }
    fn view(self: *const Payload) []const u8 {
        return self.bytes[0..self.len];
    }
    fn clear(self: *Payload) void {
        std.crypto.secureZero(u8, self.bytes[0..self.len]);
        self.len = 0;
    }
};
/// Local metadata only. An ordinary fragment cannot acquire a setup
/// exemption because the session advanced while it was queued.
pub const Admission = enum { ordinary, bootstrap };
pub const Pending = struct { bytes: []const u8, admission: Admission };
const Sent = struct {
    admission: Admission = .ordinary,
    payload: Payload = .{},
    due_ms: u64 = 0,
    backoff: u3 = 0,
};
fn slot(n: u64) usize {
    return @intCast(n % width);
}
fn bit(i: u64) u32 {
    return @as(u32, 1) << @intCast(i);
}

pub const State = struct {
    owner: ?*anyopaque = null,
    tx: [width]Sent = @splat(.{}),
    rx: [width]Payload = @splat(.{}),
    // sent is the first queued but unsent sequence, end the next new one.
    start: u64 = 0,
    sent: u64 = 0,
    end: u64 = 0,
    peer_held: u32 = 0,
    received: u64 = 0,
    held: u32 = 0,
    acknowledge: bool = false,
    congestion: u8 = 4,
    credit: u8 = 0,
    last_tick: u64 = 0,

    pub fn attach(self: *State, owner: *anyopaque) !void {
        if (self.owner != null) return error.AlreadyBound;
        self.* = .{ .owner = owner };
    }
    pub fn detach(self: *State, owner: *anyopaque) void {
        if (self.owner != owner) return;
        std.crypto.secureZero(u8, std.mem.asBytes(self));
        self.* = .{};
    }
    pub fn inFlight(self: *const State) u64 {
        return self.end - self.start;
    }
    pub fn queue(self: *State, data: []const u8) !void {
        return self.queueAdmitted(data, .ordinary);
    }
    pub fn queueAdmitted(self: *State, data: []const u8, admission: Admission) !void {
        if (data.len == 0 or data.len > max_fragment) return error.BadDatagram;
        if (self.inFlight() >= width) return error.WindowFull;
        if (self.end == limit) return error.RekeyRequired;
        const entry = &self.tx[slot(self.end)];
        entry.payload.set(data);
        entry.admission = admission;
        self.end += 1;
    }
    // When all packets are held, probe the oldest until a cumulative ACK
    // arrives. Losing the final ACK must not wedge the connection.
    fn retry(self: *const State) ?u64 {
        if (self.start == self.sent) return null;
        var chosen: ?u64 = null;
        var i = self.start;
        while (i < self.sent) : (i += 1) {
            if (self.peer_held & bit(i - self.start) != 0) continue;
            if (chosen == null or self.tx[slot(i)].due_ms < self.tx[slot(chosen.?)].due_ms) chosen = i;
        }
        return chosen orelse self.start;
    }
    fn canSend(self: *const State) bool {
        return self.sent < self.end and self.sent - self.start < self.congestion;
    }
    /// Absolute monotonic milliseconds. Zero means ready, null means idle.
    pub fn nextWake(self: *const State) ?u64 {
        if (self.acknowledge or self.canSend()) return 0;
        const id = self.retry() orelse return null;
        return self.tx[slot(id)].due_ms;
    }
    fn select(self: *const State, now_ms: u64) ?u64 {
        if (self.retry()) |id| if (self.tx[slot(id)].due_ms <= now_ms) return id;
        if (self.canSend()) return self.sent;
        return null;
    }

    /// The serialized owner rechecks data policy for this exact fragment
    /// immediately before emit, including on a resend after loss.
    pub fn pending(self: *const State, now_ms: u64) ?Pending {
        const id = self.select(now_ms) orelse return null;
        const entry = &self.tx[slot(id)];
        return .{ .bytes = entry.payload.view(), .admission = entry.admission };
    }

    /// A successful call consumes one transport counter even if the socket
    /// write later fails. Scheduling time never changes ticket validity.
    pub fn emit(self: *State, sender: *frame.Sender, now_ms: u64, out: []u8) !?[]const u8 {
        if (now_ms < self.last_tick) return error.TimeReversed;
        if (sender.mode != .udp) return error.WrongTransport;
        self.last_tick = now_ms;
        const candidate = self.select(now_ms);
        const lost = if (candidate) |i| i < self.sent else false;
        const data = candidate != null;
        if (!data and !self.acknowledge) return null;
        const id = candidate orelse 0;
        var payload: [header_len + max_fragment]u8 = undefined;
        defer std.crypto.secureZero(u8, &payload);
        const h: Header = .{ .data = data, .serial = id, .delivered = self.received, .held = self.held };
        h.write(payload[0..header_len]);
        var n: usize = header_len;
        if (data) {
            const frag = self.tx[slot(id)].payload.view();
            @memcpy(payload[n..][0..frag.len], frag);
            n += frag.len;
        }
        const wire = try sender.seal(payload[0..n], out);
        self.acknowledge = false;
        if (data) {
            const p = &self.tx[slot(id)];
            if (lost) {
                p.backoff = @min(p.backoff +| 1, 6);
                if (self.peer_held & bit(id - self.start) == 0) {
                    self.congestion = @max(1, self.congestion / 2);
                    self.credit = 0;
                }
            } else self.sent += 1;
            p.due_ms = now_ms +| (@as(u64, initial_delay_ms) << p.backoff);
        }
        return wire;
    }

    fn acknowledgeSent(self: *State, h: Header) !void {
        if (h.delivered > self.sent) return error.InvalidAcknowledgment;
        const outstanding = self.sent - h.delivered;
        if (outstanding < width and (h.held >> @intCast(outstanding)) != 0) return error.InvalidAcknowledgment;
        if (h.delivered < self.start) return;
        while (self.start < h.delivered) : (self.start += 1) {
            const p = &self.tx[slot(self.start)];
            p.payload.clear();
            p.admission = .ordinary;
            p.backoff = 0;
            self.peer_held >>= 1;
            self.credit += 1;
            if (self.credit >= self.congestion) {
                self.credit = 0;
                self.congestion = @min(self.congestion + 1, width);
            }
        }
        self.peer_held |= h.held;
    }
    /// Only call after successful carrier authentication. The owner fences
    /// the life on an invalid authenticated record.
    pub fn accept(self: *State, bytes: []const u8) !void {
        const h = try Header.read(bytes);
        if (h.data and h.serial >= self.received + width) return error.OutsideWindow;
        if (h.data and h.serial >= self.received and self.held & bit(h.serial - self.received) != 0 and
            !std.mem.eql(u8, self.rx[slot(h.serial)].view(), bytes[header_len..])) return error.ConflictingDatagram;
        try self.acknowledgeSent(h);
        if (!h.data) return;
        self.acknowledge = true;
        if (h.serial < self.received) return;
        const mark = bit(h.serial - self.received);
        if (self.held & mark == 0) {
            self.rx[slot(h.serial)].set(bytes[header_len..]);
            self.held |= mark;
        }
    }
    pub fn peek(self: *const State) ?[]const u8 {
        if (self.held & 1 == 0) return null;
        return self.rx[slot(self.received)].view();
    }
    pub fn consume(self: *State) void {
        std.debug.assert(self.held & 1 != 0);
        self.rx[slot(self.received)].clear();
        self.held >>= 1;
        self.received += 1;
        self.acknowledge = true;
    }
};
