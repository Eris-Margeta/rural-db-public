//! RU-08 framing inside an already authenticated, ordered carrier. This
//! module does not authenticate peers or authorize objects and record proofs.
//! Each Receiver belongs to one peer life and is used by one serialized owner.
const std = @import("std");

pub const header_size = 32;
// The existing pipe transport takes 34 bytes for its outer header, inner
// length and authentication tag in both the UDP and TCP buckets.
pub const max_outer_payload = 16_384 - 34;
pub const max_udp_payload = 1_232 - 34;
pub const max_control_body = 1 << 20;
pub const max_part_data = 8 << 20;
pub const max_part_descriptors = 64 << 10;
pub const max_requests = 32;
pub const max_in_flight_decoded = 16 << 20;

pub const Life = [16]u8;
pub const Role = enum { initiator, responder };
pub const Class = enum { control, data };

pub const Kind = enum(u16) {
    hello = 1,
    policy = 2,
    have = 3,
    fetch = 4,
    records = 5,
    want = 6,
    part = 7,
    ack = 8,
    credit = 9,
    cancel = 10,
    failure = 11,
    fence = 12,
    close = 13,

    pub fn class(self: Kind) Class {
        return switch (self) {
            .records, .part => .data,
            else => .control,
        };
    }

    fn sessionControl(self: Kind) bool {
        return switch (self) {
            .hello, .policy, .credit, .cancel, .failure, .close => true,
            else => false,
        };
    }

    fn requiresZero(self: Kind) bool {
        return switch (self) {
            .hello, .credit, .cancel, .close => true,
            else => false,
        };
    }
};

pub const Limits = struct {
    /// Negotiated authenticated outer payload bytes, including our header.
    outer_payload: u32,
    control_body: u32 = max_control_body,
    records_body: u32 = max_in_flight_decoded,
    part_body: u32 = max_part_data + max_part_descriptors,
    requests: u8 = max_requests,
    in_flight_decoded: u32 = max_in_flight_decoded,

    pub fn validate(self: Limits) !void {
        if (self.outer_payload <= header_size or self.outer_payload > max_outer_payload or
            self.control_body == 0 or self.control_body > max_control_body or
            self.records_body == 0 or self.records_body > max_in_flight_decoded or
            self.part_body == 0 or self.part_body > max_part_data + max_part_descriptors or
            self.requests == 0 or self.requests > max_requests or
            self.in_flight_decoded < self.control_body or self.in_flight_decoded > max_in_flight_decoded)
            return error.InvalidLimits;
    }

    fn bodyLimit(self: Limits, kind: Kind) u32 {
        return switch (kind) {
            .records => self.records_body,
            .part => self.part_body,
            else => self.control_body,
        };
    }
};

pub const Header = struct {
    version: u16,
    kind: Kind,
    request_id: u64,
    stream_id: u64,
    total: u32,
    offset: u32,
    length: u32,

    fn validate(self: Header, version: u16, limits: Limits) !void {
        if (version == 0 or self.version != version) return error.VersionUnsupported;
        if ((self.request_id == 0 and !self.kind.sessionControl()) or
            (self.request_id != 0 and self.kind.requiresZero())) return error.InvalidRequestId;
        if (self.total > limits.bodyLimit(self.kind) or self.length > limits.outer_payload - header_size)
            return error.FrameTooLarge;
        switch (self.kind) {
            .credit => if (self.total != Credit.wire_size) return error.Malformed,
            .cancel => if (self.total != Cancel.wire_size) return error.Malformed,
            else => {},
        }
        // Every registered kind has at least one required body field.
        if (self.total == 0 or self.length == 0 or self.offset >= self.total or
            self.length > self.total - self.offset) return error.Malformed;
    }

    /// The caller appends exactly length body bytes to this header.
    pub fn encode(self: Header, version: u16, limits: Limits) ![header_size]u8 {
        try limits.validate();
        try self.validate(version, limits);
        var bytes: [header_size]u8 = undefined;
        std.mem.writeInt(u16, bytes[0..2], self.version, .little);
        std.mem.writeInt(u16, bytes[2..4], @intFromEnum(self.kind), .little);
        std.mem.writeInt(u64, bytes[4..12], self.request_id, .little);
        std.mem.writeInt(u64, bytes[12..20], self.stream_id, .little);
        std.mem.writeInt(u32, bytes[20..24], self.total, .little);
        std.mem.writeInt(u32, bytes[24..28], self.offset, .little);
        std.mem.writeInt(u32, bytes[28..32], self.length, .little);
        return bytes;
    }
};

pub const Fragment = struct {
    header: Header,
    /// Borrows the authenticated outer payload supplied by the caller.
    bytes: []const u8,
};

/// Parse one entire authenticated outer payload. Adjacent messages and pipe
/// padding belong to the carrier, and cannot follow this fragment here.
pub fn decode(bytes: []const u8, version: u16, limits: Limits) !Fragment {
    try limits.validate();
    if (bytes.len < header_size) return error.Malformed;
    if (bytes.len > limits.outer_payload) return error.FrameTooLarge;
    const header: Header = .{
        .version = std.mem.readInt(u16, bytes[0..2], .little),
        .kind = std.enums.fromInt(Kind, std.mem.readInt(u16, bytes[2..4], .little)) orelse return error.UnknownKind,
        .request_id = std.mem.readInt(u64, bytes[4..12], .little),
        .stream_id = std.mem.readInt(u64, bytes[12..20], .little),
        .total = std.mem.readInt(u32, bytes[20..24], .little),
        .offset = std.mem.readInt(u32, bytes[24..28], .little),
        .length = std.mem.readInt(u32, bytes[28..32], .little),
    };
    try header.validate(version, limits);
    if (bytes.len - header_size != header.length) return error.Malformed;
    return .{ .header = header, .bytes = bytes[header_size..] };
}

/// Encode one fragment into caller-owned storage. Payload and destination
/// must not overlap.
pub fn encode(output: []u8, fragment: Fragment, version: u16, limits: Limits) ![]u8 {
    if (fragment.bytes.len != fragment.header.length) return error.Malformed;
    const header = try fragment.header.encode(version, limits);
    const length = header.len + fragment.bytes.len;
    if (output.len < length) return error.BufferTooSmall;
    @memcpy(output[0..header.len], &header);
    @memcpy(output[header.len..length], fragment.bytes);
    return output[0..length];
}

/// Validate the two independent Part bounds once the body codec has identified
/// its descriptors and data. A small data section cannot enlarge descriptors.
pub fn checkPartLengths(descriptors: usize, data: usize, total: usize) !void {
    if (descriptors > max_part_descriptors or data > max_part_data) return error.FrameTooLarge;
    if (descriptors + data != total) return error.Malformed;
}

pub const Cost = struct {
    wire: u64 = 0,
    decoded: u64 = 0,
    visits: u64 = 0,

    fn add(self: Cost, more: Cost) !Cost {
        return .{
            .wire = std.math.add(u64, self.wire, more.wire) catch return error.CreditOverflow,
            .decoded = std.math.add(u64, self.decoded, more.decoded) catch return error.CreditOverflow,
            .visits = std.math.add(u64, self.visits, more.visits) catch return error.CreditOverflow,
        };
    }

    fn fits(self: Cost, ceiling: Cost) bool {
        return self.wire <= ceiling.wire and self.decoded <= ceiling.decoded and self.visits <= ceiling.visits;
    }
};

pub const Credit = struct {
    stream_id: u64,
    ceiling: Cost,

    pub const wire_size = 32;

    pub fn encode(self: Credit) [wire_size]u8 {
        var bytes: [wire_size]u8 = undefined;
        std.mem.writeInt(u64, bytes[0..8], self.stream_id, .little);
        std.mem.writeInt(u64, bytes[8..16], self.ceiling.wire, .little);
        std.mem.writeInt(u64, bytes[16..24], self.ceiling.decoded, .little);
        std.mem.writeInt(u64, bytes[24..32], self.ceiling.visits, .little);
        return bytes;
    }

    pub fn decode(bytes: []const u8) !Credit {
        if (bytes.len != wire_size) return error.Malformed;
        return .{
            .stream_id = std.mem.readInt(u64, bytes[0..8], .little),
            .ceiling = .{
                .wire = std.mem.readInt(u64, bytes[8..16], .little),
                .decoded = std.mem.readInt(u64, bytes[16..24], .little),
                .visits = std.mem.readInt(u64, bytes[24..32], .little),
            },
        };
    }
};

/// Maintain separate sender and receiver ledgers. Apply a peer's Credit
/// to the sender ledger. The local host determines its receive credit.
pub const CreditLedger = struct {
    life: Life,
    stream_id: u64,
    ceiling: Cost = .{},
    used: Cost = .{},

    pub fn update(self: *CreditLedger, life: Life, credit: Credit) !bool {
        if (!std.mem.eql(u8, &self.life, &life)) return error.StaleLife;
        if (credit.stream_id != self.stream_id) return error.WrongStream;
        if (!self.ceiling.fits(credit.ceiling)) return error.StaleCredit;
        if (std.meta.eql(self.ceiling, credit.ceiling)) return false;
        self.ceiling = credit.ceiling;
        return true;
    }

    pub fn charge(self: *CreditLedger, cost: Cost) !void {
        const used = try self.used.add(cost);
        if (!used.fits(self.ceiling)) return error.CreditExceeded;
        self.used = used;
    }
};

pub const Cancel = struct {
    request_id: u64,
    last_boundary: u64,

    pub const wire_size = 16;

    pub fn encode(self: Cancel) ![wire_size]u8 {
        if (self.request_id == 0) return error.InvalidRequestId;
        var bytes: [wire_size]u8 = undefined;
        std.mem.writeInt(u64, bytes[0..8], self.request_id, .little);
        std.mem.writeInt(u64, bytes[8..16], self.last_boundary, .little);
        return bytes;
    }

    pub fn decode(bytes: []const u8) !Cancel {
        if (bytes.len != wire_size) return error.Malformed;
        const id = std.mem.readInt(u64, bytes[0..8], .little);
        if (id == 0) return error.InvalidRequestId;
        return .{ .request_id = id, .last_boundary = std.mem.readInt(u64, bytes[8..16], .little) };
    }
};

/// Optional bulk staging. The owner can hash or write each fragment before
/// the next call. The payload is uncommitted until application validation.
/// append borrows its bytes only for the call. abort discards partial staging.
/// Both callbacks run on the serialized owner and must not reenter it.
pub const Staging = struct {
    context: *anyopaque,
    append: *const fn (*anyopaque, []const u8) anyerror!void,
    abort: *const fn (*anyopaque) void,
};

pub const Ticket = struct { life: Life, index: u8, serial: u64 };
/// complete marks only frame reassembly. The application still verifies its
/// contents and decides whether any transfer is durable.
pub const Receipt = struct { ticket: Ticket, complete: bool };
pub const Message = struct {
    ticket: Ticket,
    kind: Kind,
    request_id: u64,
    stream_id: u64,
    total: u32,
    /// Borrows Receiver storage until release. Null means use the staging
    /// context bound to this request. A canceled lease remains valid to read
    /// until release, but may not be processed or charged for new work.
    body: ?[]const u8,
};

const State = enum { awaiting, assembling, ready, leased, canceled_lease };
const Active = struct {
    serial: u64,
    kind: Kind,
    id: u64,
    stream: u64,
    reservation: u64,
    budget: ?Cost = null,
    used: Cost = .{},
    total: u32 = 0,
    received: u32 = 0,
    body: std.ArrayList(u8) = .empty,
    stage: ?Staging = null,
    state: State,
};

/// Request introductions in this v1 profile advance within each parity.
/// Interleaved fragments and replies to any live local request keep their
/// original identities, regardless of more recent introductions.
pub const Receiver = struct {
    allocator: std.mem.Allocator,
    life: Life,
    version: u16,
    role: Role,
    limits: Limits,
    slots: [max_requests + 1]?Active = @splat(null),
    // One session-control fragment can be retained even if the heap used
    // for other traffic is exhausted.
    control_frame: [max_outer_payload - header_size]u8 = undefined,
    last_local: u64 = 0,
    last_remote: u64 = 0,
    tickets: u64 = 0,
    in_flight: u64 = 0,
    data_in_flight: u64 = 0,
    data_requests: u8 = 0,
    /// Count observed wire bytes, including malformed and duplicate frames
    /// within this life. Bulk credit is accounted separately per stream.
    observed_wire: u64 = 0,

    pub fn init(a: std.mem.Allocator, life: Life, version: u16, role: Role, limits: Limits) !Receiver {
        try limits.validate();
        if (version == 0) return error.VersionUnsupported;
        return .{ .allocator = a, .life = life, .version = version, .role = role, .limits = limits };
    }

    /// The owner joins consumers of leased messages before destruction.
    pub fn deinit(self: *Receiver) void {
        for (0..self.slots.len) |index| self.drop(index, true);
        self.* = undefined;
    }

    fn localId(self: *const Receiver, id: u64) bool {
        return (id & 1 == 1) == (self.role == .initiator);
    }

    fn checkLife(self: *const Receiver, life: Life) !void {
        if (!std.mem.eql(u8, &self.life, &life)) return error.StaleLife;
    }

    fn indexOf(self: *const Receiver, id: u64) ?usize {
        if (id == 0) return if (self.slots[max_requests] != null) max_requests else null;
        for (self.slots[0..self.limits.requests], 0..) |active, index| {
            if (active) |entry| if (entry.id == id) return index;
        }
        return null;
    }

    fn insert(self: *Receiver, entry: Active) !usize {
        const data = entry.kind.class() == .data;
        if (entry.reservation > @as(u64, self.limits.in_flight_decoded) - self.in_flight)
            return error.DecodedCapacity;
        if (data) {
            // Reserve a complete control body and one numbered control slot
            // independently of bulk. Request zero also has its own slot.
            if (entry.reservation > @as(u64, self.limits.in_flight_decoded - self.limits.control_body) - self.data_in_flight)
                return error.DecodedCapacity;
            if (self.data_requests == self.limits.requests - 1) return error.RequestCapacity;
        }
        const index = if (entry.id == 0) block: {
            if (self.slots[max_requests] != null) return error.RequestCapacity;
            break :block max_requests;
        } else for (self.slots[0..self.limits.requests], 0..) |active, index| {
            if (active == null) break index;
        } else return error.RequestCapacity;
        const serial = std.math.add(u64, self.tickets, 1) catch return error.TicketExhausted;
        self.slots[index] = entry;
        self.slots[index].?.serial = serial;
        self.tickets = serial;
        self.in_flight += entry.reservation;
        if (data) {
            self.data_in_flight += entry.reservation;
            self.data_requests += 1;
        }
        return index;
    }

    fn drop(self: *Receiver, index: usize, abort: bool) void {
        var entry = self.slots[index] orelse return;
        if (abort) if (entry.stage) |stage| stage.abort(stage.context);
        entry.body.deinit(self.allocator);
        self.in_flight -= entry.reservation;
        if (entry.kind.class() == .data) {
            self.data_in_flight -= entry.reservation;
            self.data_requests -= 1;
        }
        self.slots[index] = null;
    }

    fn ticket(self: *const Receiver, index: usize) Ticket {
        return .{ .life = self.life, .index = @intCast(index), .serial = self.slots[index].?.serial };
    }

    fn indexForTicket(self: *const Receiver, token: Ticket) !usize {
        try self.checkLife(token.life);
        if (token.index >= self.slots.len) return error.StaleTicket;
        const entry = self.slots[token.index] orelse return error.StaleTicket;
        if (entry.serial != token.serial) return error.StaleTicket;
        return token.index;
    }

    /// Register the negotiated reply kind, stream and caller budget before
    /// sending a request. Prefer staging for bulk. This reserves accounting
    /// credit without allocating any announced remote body length.
    pub fn expectReply(self: *Receiver, id: u64, stream_id: u64, kind: Kind, budget: Cost, stage: ?Staging) !Ticket {
        if (id == 0 or !self.localId(id) or kind.requiresZero()) return error.InvalidRequestId;
        if (id <= self.last_local) return error.StaleRequest;
        if (budget.wire < header_size + 1 or budget.decoded == 0) return error.CallerCreditExceeded;
        const index = try self.insert(.{
            .id = id,
            .serial = 0,
            .kind = kind,
            .stream = stream_id,
            .reservation = budget.decoded,
            .budget = budget,
            .stage = stage,
            .state = .awaiting,
        });
        self.last_local = id;
        return self.ticket(index);
    }

    fn introduce(self: *Receiver, header: Header) !usize {
        if (header.request_id != 0) {
            if (header.request_id <= self.last_remote) return error.StaleRequest;
        }
        if (header.kind.class() == .data) return error.UnexpectedReply;
        if (header.offset != 0) return error.FragmentOrder;
        const index = try self.insert(.{
            .id = header.request_id,
            .serial = 0,
            .kind = header.kind,
            .stream = header.stream_id,
            .reservation = header.total,
            .state = .awaiting,
        });
        if (header.request_id != 0) self.last_remote = header.request_id;
        return index;
    }

    fn charge(entry: *Active, cost: Cost, ledger: ?*CreditLedger) !void {
        if (ledger) |credit| try credit.charge(cost);
        const used = try entry.used.add(cost);
        if (entry.budget) |budget| if (!used.fits(budget)) return error.CallerCreditExceeded;
        entry.used = used;
    }

    fn streamLedger(self: *const Receiver, class: Class, stream: u64, ledger: ?*CreditLedger) !?*CreditLedger {
        if (class == .control) return null;
        const credit = ledger orelse return error.CreditRequired;
        try self.checkLife(credit.life);
        if (credit.stream_id != stream) return error.WrongStream;
        return credit;
    }

    /// The host passes the verified life, one authenticated payload and the
    /// actual covered wire bytes, including carrier overhead when available.
    /// Any protocol error requires the host to close this peer life. Bulk wire
    /// credit is charged before offsets and request IDs are trusted.
    pub fn accept(self: *Receiver, life: Life, bytes: []const u8, wire_bytes: u64, ledger: ?*CreditLedger) !Receipt {
        try self.checkLife(life);
        if (wire_bytes < bytes.len) return error.InvalidWireCount;
        self.observed_wire = std.math.add(u64, self.observed_wire, wire_bytes) catch return error.CreditOverflow;

        const fragment = try decode(bytes, self.version, self.limits);
        const header = fragment.header;
        const credit = try self.streamLedger(header.kind.class(), header.stream_id, ledger);
        if (credit) |bulk| try bulk.charge(.{ .wire = wire_bytes });
        const index = self.indexOf(header.request_id) orelse block: {
            if (header.request_id != 0 and self.localId(header.request_id)) {
                if (header.request_id <= self.last_local) return error.StaleRequest;
                return error.UnexpectedReply;
            }
            break :block try self.introduce(header);
        };
        const entry = &self.slots[index].?;
        if (entry.stream != header.stream_id) return error.FragmentMismatch;
        if (entry.kind != header.kind) {
            if (header.kind != .failure or header.request_id == 0 or
                !self.localId(header.request_id) or entry.state != .awaiting)
                return error.FragmentMismatch;
            try self.beginFailure(entry, header);
        }
        try charge(entry, .{ .wire = wire_bytes }, null);
        switch (entry.state) {
            .awaiting => {
                if (header.offset != 0) return error.FragmentOrder;
                if (header.total > entry.reservation - entry.used.decoded) return error.CallerCreditExceeded;
            },
            .assembling => if (header.offset != entry.received or header.total != entry.total) return error.FragmentOrder,
            .ready, .leased, .canceled_lease => return error.StaleRequest,
        }
        try charge(entry, .{ .decoded = header.length }, credit);
        self.append(entry, fragment.bytes, header.total) catch |err| {
            self.drop(index, true);
            return err;
        };
        entry.total = header.total;
        entry.received = header.offset + header.length;
        const complete = entry.received == entry.total;
        entry.state = if (complete) .ready else .assembling;
        return .{ .ticket = self.ticket(index), .complete = complete };
    }

    fn beginFailure(self: *Receiver, entry: *Active, header: Header) !void {
        if (header.offset != 0) return error.FragmentOrder;
        const other = self.in_flight - entry.reservation;
        if (header.total > @as(u64, self.limits.in_flight_decoded) - other) return error.DecodedCapacity;
        if (entry.kind.class() == .data) {
            self.data_in_flight -= entry.reservation;
            self.data_requests -= 1;
        }
        // A terminal control reply is independent of the abandoned bulk
        // reply's staging and credit. Reserve only the control body.
        if (entry.stage) |stage| stage.abort(stage.context);
        entry.stage = null;
        self.in_flight = other + header.total;
        entry.reservation = header.total;
        entry.kind = .failure;
        entry.budget = null;
        entry.used = .{};
    }

    fn inlineControl(self: *const Receiver, entry: *const Active, total: u32) bool {
        return entry.id == 0 and total <= self.limits.outer_payload - header_size;
    }

    fn append(self: *Receiver, entry: *Active, bytes: []const u8, total: u32) !void {
        if (self.inlineControl(entry, total)) {
            @memcpy(self.control_frame[entry.received..][0..bytes.len], bytes);
            return;
        }
        if (entry.stage) |stage| return stage.append(stage.context, bytes);
        const length = entry.body.items.len + bytes.len;
        if (length > entry.body.capacity) {
            const capacity = @min(total, @max(length, entry.body.capacity * 2));
            try entry.body.ensureTotalCapacityPrecise(self.allocator, capacity);
        }
        entry.body.appendSliceAssumeCapacity(bytes);
    }

    /// Charge additional decoding and traversal before performing it. Count
    /// decompression output and visits even when a cache supplies the result.
    pub fn chargeWork(self: *Receiver, token: Ticket, ledger: *CreditLedger, decoded: u64, visits: u64) !void {
        const index = try self.indexForTicket(token);
        const entry = &self.slots[index].?;
        if (entry.state == .canceled_lease) return error.Canceled;
        if (entry.kind.class() != .data) return error.WrongClass;
        const credit = try self.streamLedger(.data, entry.stream, ledger);
        const work: Cost = .{ .decoded = decoded, .visits = visits };
        const proposed = try entry.used.add(work);
        // Keep credit for the remainder of an announced body.
        const remaining = entry.total - entry.received;
        const committed = try proposed.add(.{ .decoded = remaining });
        if (!committed.fits(entry.budget.?)) return error.CallerCreditExceeded;
        try charge(entry, work, credit);
    }

    /// Control is serviced ahead of queued bulk. A leased message holds its
    /// memory reservation until the serialized owner releases it.
    pub fn take(self: *Receiver) ?Message {
        var selected: ?usize = null;
        if (self.slots[max_requests]) |session| {
            if (session.state == .ready) selected = max_requests;
        }
        if (selected == null) {
            for (self.slots[0..self.limits.requests], 0..) |active, index| {
                const entry = active orelse continue;
                if (entry.state != .ready) continue;
                if (selected == null or entry.kind.class() == .control) selected = index;
                if (entry.kind.class() == .control) break;
            }
        }
        const index = selected orelse return null;
        const entry = &self.slots[index].?;
        entry.state = .leased;
        return .{
            .ticket = self.ticket(index),
            .kind = entry.kind,
            .request_id = entry.id,
            .stream_id = entry.stream,
            .total = entry.total,
            .body = if (entry.stage != null)
                null
            else if (self.inlineControl(entry, entry.total))
                self.control_frame[0..entry.total]
            else
                entry.body.items,
        };
    }

    /// The application owns the meaning of last_boundary and verifies it
    /// against its durable state. Cancellation changes no storage frontier.
    pub fn cancel(self: *Receiver, life: Life, command: Cancel) !void {
        try self.checkLife(life);
        if (command.request_id == 0) return error.InvalidRequestId;
        const index = self.indexOf(command.request_id) orelse return error.StaleRequest;
        const entry = &self.slots[index].?;
        switch (entry.state) {
            .leased => entry.state = .canceled_lease,
            .canceled_lease => {},
            else => self.drop(index, true),
        }
    }

    pub fn canceled(self: *const Receiver, token: Ticket) !bool {
        return self.slots[try self.indexForTicket(token)].?.state == .canceled_lease;
    }

    /// Release the caller's lease. An application refusal discards any bulk
    /// staging; successful import takes responsibility for the staged bytes.
    pub fn release(self: *Receiver, token: Ticket, accepted: bool) !void {
        const index = try self.indexForTicket(token);
        switch (self.slots[index].?.state) {
            .canceled_lease => self.drop(index, true),
            .leased => self.drop(index, !accepted),
            else => return error.NotLeased,
        }
    }
};

const testing = std.testing;
const life_a: Life = @splat(1);
const life_b: Life = @splat(2);
const test_limits: Limits = .{ .outer_payload = 128 };
const permissive: Cost = .{ .wire = 1 << 20, .decoded = 1 << 20, .visits = 1 << 20 };

fn packet(out: []u8, kind: Kind, id: u64, stream_id: u64, total: u32, at: u32, body: []const u8) ![]u8 {
    return encode(out, .{
        .header = .{ .version = 1, .kind = kind, .request_id = id, .stream_id = stream_id, .total = total, .offset = at, .length = @intCast(body.len) },
        .bytes = body,
    }, 1, test_limits);
}

fn testLedger(stream_id: u64) CreditLedger {
    return .{ .life = life_a, .stream_id = stream_id, .ceiling = permissive };
}

fn accept(receiver: *Receiver, bytes: []const u8, credit: ?*CreditLedger) !Receipt {
    return receiver.accept(life_a, bytes, bytes.len, credit);
}

test "peer frame exact little-endian fixture rejects malformed bounds and suffixes" {
    const expected = [_]u8{
        1,    0,    7, 0,
        3,    0,    0, 0,
        0,    0,    0, 0,
        0x11, 0x22, 0, 0,
        0,    0,    0, 0,
        4,    0,    0, 0,
        2,    0,    0, 0,
        2,    0,    0, 0,
        'c',  'd',
    };
    var buffer: [128]u8 = undefined;
    const bytes = try packet(&buffer, .part, 3, 0x2211, 4, 2, "cd");
    try testing.expectEqualSlices(u8, &expected, bytes);
    const decoded = try decode(bytes, 1, test_limits);
    try testing.expectEqualStrings("cd", decoded.bytes);
    for (0..bytes.len) |end| try testing.expectError(error.Malformed, decode(bytes[0..end], 1, test_limits));
    try testing.expectError(error.Malformed, decode(buffer[0 .. bytes.len + 1], 1, test_limits));
    try testing.expectError(error.VersionUnsupported, decode(bytes, 2, test_limits));
    try testing.expectError(error.FrameTooLarge, decode(bytes, 1, .{ .outer_payload = 33 }));

    for ([_]usize{ 20, 24, 28 }) |field| {
        var changed = expected;
        changed[field] = if (field == 20) 1 else 0xff;
        const reason = if (field == 28) error.FrameTooLarge else error.Malformed;
        try testing.expectError(reason, decode(&changed, 1, test_limits));
    }
    var changed = expected;
    changed[2] = 14;
    try testing.expectError(error.UnknownKind, decode(&changed, 1, test_limits));
    try testing.expectError(error.InvalidRequestId, packet(&buffer, .part, 0, 1, 1, 0, "x"));
    try testing.expectError(error.InvalidRequestId, packet(&buffer, .hello, 1, 0, 1, 0, "x"));
    try testing.expectError(error.Malformed, packet(&buffer, .close, 0, 0, 0, 0, ""));
    try testing.expectError(error.Malformed, packet(&buffer, .credit, 0, 0, Credit.wire_size + 1, 0, "x"));
    try testing.expectError(error.Malformed, packet(&buffer, .cancel, 0, 0, Cancel.wire_size - 1, 0, "x"));
    try testing.expectError(error.FrameTooLarge, packet(&buffer, .part, 1, 1, max_part_data + max_part_descriptors + 1, 0, "x"));
    try checkPartLengths(max_part_descriptors, max_part_data, max_part_descriptors + max_part_data);
    try testing.expectError(error.FrameTooLarge, checkPartLengths(max_part_descriptors + 1, 1, max_part_descriptors + 2));
}

test "peer frame interleaves replies and rejects stale IDs, tickets and lives" {
    var receiver = try Receiver.init(testing.allocator, life_a, 1, .initiator, test_limits);
    defer receiver.deinit();
    const budget: Cost = .{ .wire = 256, .decoded = 8, .visits = 3 };
    const first = try receiver.expectReply(1, 4, .part, budget, null);
    const second = try receiver.expectReply(3, 5, .records, budget, null);
    try testing.expectError(error.StaleRequest, receiver.expectReply(1, 4, .part, budget, null));
    try testing.expectError(error.InvalidRequestId, receiver.expectReply(4, 4, .part, budget, null));
    var stream_a = testLedger(4);
    var stream_b = testLedger(5);
    var buffer: [128]u8 = undefined;

    const first_frame = try packet(&buffer, .part, 1, 4, 4, 0, "ab");
    try testing.expectError(error.StaleLife, receiver.accept(life_b, first_frame, first_frame.len, &stream_a));
    try testing.expectEqual(0, stream_a.used.wire);
    try testing.expectEqual(first, (try accept(&receiver, first_frame, &stream_a)).ticket);
    const second_frame = try packet(&buffer, .records, 3, 5, 2, 0, "xy");
    try testing.expect((try accept(&receiver, second_frame, &stream_b)).complete);
    const later_request = try packet(&buffer, .fetch, 10, 5, 1, 0, "u");
    try testing.expect((try accept(&receiver, later_request, null)).complete);
    const control = receiver.take().?;
    try testing.expectEqual(Kind.fetch, control.kind);
    try testing.expectEqual(10, control.request_id);
    try receiver.release(control.ticket, true);
    const old_request = try packet(&buffer, .have, 8, 4, 1, 0, "u");
    try testing.expectError(error.StaleRequest, accept(&receiver, old_request, null));
    const completed_b = receiver.take().?;
    try testing.expectEqual(second, completed_b.ticket);
    try testing.expectEqualStrings("xy", completed_b.body.?);
    try receiver.release(second, true);
    try testing.expectError(error.StaleTicket, receiver.release(second, false));

    try testing.expect((try accept(&receiver, try packet(&buffer, .part, 1, 4, 4, 2, "cd"), &stream_a)).complete);
    const completed_a = receiver.take().?;
    try testing.expectEqualStrings("abcd", completed_a.body.?);
    try receiver.release(completed_a.ticket, true);
    const attempted = try packet(&buffer, .part, 1, 4, 4, 0, "ab");
    const prior_wire = stream_a.used.wire;
    try testing.expectError(error.StaleRequest, accept(&receiver, attempted, &stream_a));
    try testing.expectEqual(prior_wire + attempted.len, stream_a.used.wire);
    try testing.expectEqual(4, stream_a.used.decoded);
}

test "peer frame rejects a gap, duplicate or wrong continuation while charging received wire" {
    const bad = enum { gap, duplicate, wrong_stream, wrong_kind, wrong_total };
    for (std.enums.values(bad)) |which| {
        var receiver = try Receiver.init(testing.allocator, life_a, 1, .responder, test_limits);
        defer receiver.deinit();
        const token = try receiver.expectReply(2, 5, .part, .{ .wire = 256, .decoded = 16 }, null);
        var stream = testLedger(5);
        var other = testLedger(6);
        var bytes: [128]u8 = undefined;
        const first = try packet(&bytes, .part, 2, 5, 10, 0, "abc");
        _ = try accept(&receiver, first, &stream);
        const wrong = switch (which) {
            .gap => try packet(&bytes, .part, 2, 5, 10, 4, "def"),
            .duplicate => try packet(&bytes, .part, 2, 5, 10, 0, "abc"),
            .wrong_stream => try packet(&bytes, .part, 2, 6, 10, 3, "def"),
            .wrong_kind => try packet(&bytes, .records, 2, 5, 10, 3, "def"),
            .wrong_total => try packet(&bytes, .part, 2, 5, 11, 3, "def"),
        };
        const credit = if (which == .wrong_stream) &other else &stream;
        const previous_wire = credit.used.wire;
        const reason = if (which == .wrong_stream or which == .wrong_kind) error.FragmentMismatch else error.FragmentOrder;
        try testing.expectError(reason, accept(&receiver, wrong, credit));
        try testing.expectEqual(previous_wire + wrong.len, credit.used.wire);
        try testing.expectEqual(3, stream.used.decoded);
        try testing.expect(receiver.take() == null);
        try receiver.cancel(life_a, .{ .request_id = 2, .last_boundary = 0 });
        try testing.expectError(error.StaleTicket, receiver.release(token, false));
    }
}

test "peer frame protects control turns under a full bulk reservation and zero bulk wire credit" {
    const capped: Limits = .{ .outer_payload = 128, .control_body = 40, .in_flight_decoded = 100, .requests = 3 };
    var receiver = try Receiver.init(testing.allocator, life_a, 1, .initiator, capped);
    defer receiver.deinit();
    var first = testLedger(4);
    var second = testLedger(5);
    _ = try receiver.expectReply(1, 4, .part, .{ .wire = 128, .decoded = 30 }, null);
    _ = try receiver.expectReply(3, 5, .records, .{ .wire = 128, .decoded = 30 }, null);
    try testing.expectError(error.DecodedCapacity, receiver.expectReply(5, 6, .part, .{ .wire = 128, .decoded = 1 }, null));
    var buffer: [128]u8 = undefined;
    try testing.expect((try accept(&receiver, try packet(&buffer, .records, 3, 5, 1, 0, "x"), &second)).complete);

    first.ceiling = .{};
    const credit: Credit = .{ .stream_id = 4, .ceiling = .{ .wire = 100, .decoded = 30, .visits = 1 } };
    try testing.expect((try accept(&receiver, try packet(&buffer, .credit, 0, 0, 32, 0, &credit.encode()), null)).complete);
    const control = receiver.take().?;
    try testing.expectEqual(Kind.credit, control.kind);
    try testing.expect(try first.update(life_a, try Credit.decode(control.body.?)));
    try receiver.release(control.ticket, true);
    try testing.expect((try accept(&receiver, try packet(&buffer, .part, 1, 4, 1, 0, "x"), &first)).complete);
    try testing.expect((try accept(&receiver, try packet(&buffer, .have, 2, 4, 1, 0, "h"), null)).complete);
    const numbered_control = receiver.take().?;
    try testing.expectEqual(Kind.have, numbered_control.kind);
    try receiver.release(numbered_control.ticket, true);
    const data = receiver.take().?;
    try testing.expectEqual(Class.data, data.kind.class());
    try receiver.release(data.ticket, true);

    _ = try receiver.expectReply(5, 6, .part, .{ .wire = 128, .decoded = 30 }, null);
    try testing.expect((try accept(&receiver, try packet(&buffer, .failure, 5, 6, 4, 0, "stop"), null)).complete);
    const failure = receiver.take().?;
    try testing.expectEqual(Kind.failure, failure.kind);
    try testing.expectEqualStrings("stop", failure.body.?);
    try receiver.release(failure.ticket, true);
}

test "peer frame credit updates are cumulative and work obeys both caller and stream ceilings" {
    var stream_credit: CreditLedger = .{ .life = life_a, .stream_id = 3 };
    const advertised: Credit = .{ .stream_id = 3, .ceiling = .{ .wire = 82, .decoded = 12, .visits = 3 } };
    try testing.expect(try stream_credit.update(life_a, try Credit.decode(&advertised.encode())));
    try testing.expect(!(try stream_credit.update(life_a, advertised)));
    try testing.expectError(error.StaleCredit, stream_credit.update(life_a, .{ .stream_id = 3, .ceiling = .{ .wire = 90, .decoded = 11, .visits = 3 } }));
    try testing.expectError(error.StaleLife, stream_credit.update(life_b, advertised));
    try testing.expectError(error.WrongStream, stream_credit.update(life_a, .{ .stream_id = 4, .ceiling = advertised.ceiling }));
    try testing.expectError(error.Malformed, Credit.decode(advertised.encode()[0..31]));

    var receiver = try Receiver.init(testing.allocator, life_a, 1, .initiator, test_limits);
    defer receiver.deinit();
    const token = try receiver.expectReply(1, 3, .part, .{ .wire = 82, .decoded = 10, .visits = 2 }, null);
    var buffer: [128]u8 = undefined;
    const bytes = try packet(&buffer, .part, 1, 3, 6, 0, "abc");
    _ = try receiver.accept(life_a, bytes, 42, &stream_credit);
    try testing.expectError(error.CallerCreditExceeded, receiver.chargeWork(token, &stream_credit, 5, 1));
    try receiver.chargeWork(token, &stream_credit, 3, 1);
    try receiver.chargeWork(token, &stream_credit, 0, 1); // A traversal cache hit still counts.
    try testing.expectError(error.CallerCreditExceeded, receiver.chargeWork(token, &stream_credit, 0, 1));
    try testing.expect(!(try stream_credit.update(life_a, advertised)));
    const last = try packet(&buffer, .part, 1, 3, 6, 3, "def");
    try testing.expect((try receiver.accept(life_a, last, 40, &stream_credit)).complete);
    try testing.expectEqual(Cost{ .wire = 82, .decoded = 9, .visits = 2 }, stream_credit.used);
    try testing.expectError(error.CreditExceeded, accept(&receiver, last, &stream_credit));

    const max = std.math.maxInt(u64);
    var full: CreditLedger = .{ .life = life_a, .stream_id = 3, .ceiling = .{ .wire = max } };
    try full.charge(.{ .wire = max });
    try testing.expectError(error.CreditOverflow, full.charge(.{ .wire = 1 }));
    try testing.expectEqual(max, full.used.wire);
}

test "peer frame cancellation respects leased bytes and low memory keeps no receive allocation" {
    var failure = testing.FailingAllocator.init(testing.allocator, .{ .fail_index = 0 });
    var stalled = try Receiver.init(failure.allocator(), life_a, 1, .initiator, test_limits);
    defer stalled.deinit();
    const token = try stalled.expectReply(1, 2, .part, .{ .wire = 100, .decoded = 12 }, null);
    var stream_credit = testLedger(2);
    var buffer: [128]u8 = undefined;
    try testing.expectError(error.OutOfMemory, accept(&stalled, try packet(&buffer, .part, 1, 2, 12, 0, "abc"), &stream_credit));
    try testing.expectEqual(0, stalled.in_flight);
    try testing.expectError(error.StaleTicket, stalled.release(token, false));
    try testing.expectEqual(3, stream_credit.used.decoded);
    const credit: Credit = .{ .stream_id = 2, .ceiling = permissive };
    _ = try accept(&stalled, try packet(&buffer, .credit, 0, 0, 32, 0, &credit.encode()), null);
    const control = stalled.take().?;
    try testing.expectEqual(credit, try Credit.decode(control.body.?));
    try stalled.release(control.ticket, true);

    var receiver = try Receiver.init(testing.allocator, life_a, 1, .initiator, test_limits);
    defer receiver.deinit();
    const lease = try receiver.expectReply(1, 2, .part, .{ .wire = 100, .decoded = 3 }, null);
    try testing.expect((try accept(&receiver, try packet(&buffer, .part, 1, 2, 3, 0, "xyz"), &stream_credit)).complete);
    const ready = receiver.take().?;
    try testing.expectEqual(lease, ready.ticket);
    const cancel = try Cancel.decode(&try (Cancel{ .request_id = 1, .last_boundary = 7 }).encode());
    try testing.expectError(error.StaleLife, receiver.cancel(life_b, cancel));
    try receiver.cancel(life_a, cancel);
    try testing.expect(try receiver.canceled(lease));
    try testing.expectEqualStrings("xyz", ready.body.?);
    try testing.expectError(error.Canceled, receiver.chargeWork(lease, &stream_credit, 0, 1));
    try receiver.release(lease, true);
    try testing.expectEqual(0, receiver.in_flight);
    try testing.expectError(error.StaleRequest, receiver.cancel(life_a, cancel));
}

test "peer frame stages bulk fragments without allocating and aborts partial staging" {
    const Sink = struct {
        bytes: [32]u8 = undefined,
        length: usize = 0,
        aborted: bool = false,
        fail: bool = false,

        fn append(context: *anyopaque, body: []const u8) !void {
            const self: *@This() = @ptrCast(@alignCast(context));
            if (self.fail) return error.OutOfMemory;
            @memcpy(self.bytes[self.length..][0..body.len], body);
            self.length += body.len;
        }

        fn abort(context: *anyopaque) void {
            const self: *@This() = @ptrCast(@alignCast(context));
            self.length = 0;
            self.aborted = true;
        }

        fn stage(self: *@This()) Staging {
            return .{ .context = self, .append = append, .abort = abort };
        }
    };
    var sink: Sink = .{};
    var receiver = try Receiver.init(testing.failing_allocator, life_a, 1, .initiator, test_limits);
    defer receiver.deinit();
    const budget: Cost = .{ .wire = 128, .decoded = 8 };
    var stream_credit = testLedger(2);
    var buffer: [128]u8 = undefined;
    const token = try receiver.expectReply(1, 2, .records, budget, sink.stage());
    _ = try accept(&receiver, try packet(&buffer, .records, 1, 2, 8, 0, "abcd"), &stream_credit);
    @memset(&buffer, 0);
    try testing.expectEqualStrings("abcd", sink.bytes[0..sink.length]);
    _ = try accept(&receiver, try packet(&buffer, .records, 1, 2, 8, 4, "efgh"), &stream_credit);
    const complete = receiver.take().?;
    try testing.expectEqual(token, complete.ticket);
    try testing.expectEqual(null, complete.body);
    try receiver.release(token, true);
    try testing.expect(!sink.aborted);
    try testing.expectEqualStrings("abcdefgh", sink.bytes[0..sink.length]);

    var partial: Sink = .{};
    _ = try receiver.expectReply(3, 2, .records, budget, partial.stage());
    _ = try accept(&receiver, try packet(&buffer, .records, 3, 2, 8, 0, "abcd"), &stream_credit);
    try receiver.cancel(life_a, .{ .request_id = 3, .last_boundary = 1 });
    try testing.expect(partial.aborted);
    try testing.expectEqual(0, partial.length);
    var failing: Sink = .{ .fail = true };
    const failed = try receiver.expectReply(5, 2, .part, budget, failing.stage());
    try testing.expectError(error.OutOfMemory, accept(&receiver, try packet(&buffer, .part, 5, 2, 8, 0, "abcd"), &stream_credit));
    try testing.expect(failing.aborted);
    try testing.expectEqual(0, receiver.in_flight);
    try testing.expectError(error.StaleTicket, receiver.release(failed, true));
}

test "peer frame older interleaved requests stay live and request identifiers cannot wrap" {
    var receiver = try Receiver.init(testing.allocator, life_a, 1, .initiator, test_limits);
    defer receiver.deinit();
    var buf: [128]u8 = undefined;

    const first = try accept(&receiver, try packet(&buf, .fetch, 2, 1, 2, 0, "a"), null);
    try testing.expect(!first.complete);
    const second = try accept(&receiver, try packet(&buf, .want, 4, 1, 1, 0, "x"), null);
    try testing.expect(second.complete);
    const finished = try accept(&receiver, try packet(&buf, .fetch, 2, 1, 2, 1, "b"), null);
    try testing.expect(finished.complete);
    try testing.expectEqual(first.ticket, finished.ticket);
    const ready = receiver.take().?;
    try testing.expectEqualStrings("ab", ready.body.?);
    try receiver.release(ready.ticket, true);
    try testing.expectError(error.StaleRequest, accept(&receiver, try packet(&buf, .fetch, 2, 1, 1, 0, "a"), null));

    const maximum = std.math.maxInt(u64);
    _ = try receiver.expectReply(maximum, 1, .part, .{ .wire = 80, .decoded = 5 }, null);
    try testing.expectError(error.StaleRequest, receiver.expectReply(1, 1, .part, .{ .wire = 80, .decoded = 5 }, null));
    const opened = try accept(&receiver, try packet(&buf, .have, maximum - 1, 1, 1, 0, "a"), null);
    try testing.expect(opened.complete);
    try testing.expectError(error.StaleRequest, accept(&receiver, try packet(&buf, .fetch, 6, 1, 1, 0, "a"), null));
}
