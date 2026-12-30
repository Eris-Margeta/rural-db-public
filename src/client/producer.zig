//! Owner-only head-free intake producer; retries retain the original identity.
const std = @import("std");
const client = @import("client.zig");
const Session = @import("session.zig").Session;
const wire = @import("../product/wire.zig");
const hash = @import("../product/request_hash.zig");
const Outbox = @import("../sky/outbox.zig").Outbox;
const Route = @import("connection.zig").Route;
const A = std.mem.Allocator;
pub const Event = struct { event_id: []const u8, metric_id: []const u8, metric_version: []const u8, units: []const u8, event_time_ms: []const u8, kind: []const u8 };
const Arguments = struct { source_id: []const u8, events: []const Event };
const Request = struct { protocol: []const u8, receipt_epoch: []const u8, store_id: []const u8, request_id: []const u8, branch_id: []const u8, operation: []const u8, arguments: Arguments };
/// Bounded same-identity retries of a proven busy refusal within one drain.
pub const max_busy_retries = 64;
pub const Delivery = struct { accepted: u64, duplicates: u64, replayed_batches: u64 = 0 };
pub const Totals = Delivery;
const spool_name = "producer.outbox";
const pin_name = "producer-store.json";
const Pin = struct { format: []const u8, store_id: []const u8 };
pub const Exchange = *const fn (A, std.Io, []const u8, [16]u8, Route, []const u8) anyerror!client.Response;

fn exchange(a: A, io: std.Io, profile: []const u8, store: [16]u8, route: Route, body: []const u8) !client.Response {
    const session = try Session.load(a, io, profile);
    if (!std.mem.eql(u8, &session.descriptor.store_id, &store)) return error.StoreMismatch;
    return session.send(a, io, route, body, 10_000);
}
fn syncDir(io: std.Io, dir: std.Io.Dir) !void {
    const file = try dir.openFile(io, ".", .{ .allow_directory = true });
    defer file.close(io);
    try file.sync(io);
}
fn read(a: A, io: std.Io, dir: std.Io.Dir, name: []const u8, limit: usize) ![]u8 {
    const file = try dir.openFile(io, name, .{ .follow_symlinks = false });
    defer file.close(io);
    const stat = try file.stat(io);
    if (stat.kind != .file or stat.size > limit) return error.InvalidSpool;
    const bytes = try a.alloc(u8, @intCast(stat.size));
    errdefer a.free(bytes);
    if (try file.readPositionalAll(io, bytes, 0) != bytes.len or (try file.stat(io)).size != stat.size) return error.InvalidSpool;
    return bytes;
}
fn validate(args: Arguments) !void {
    const valid = @import("../sky/sources.zig").validId;
    if (!valid(args.source_id) or args.events.len == 0 or args.events.len > 64) return error.InvalidEvents;
    for (args.events) |event| {
        if (!valid(event.event_id) or !valid(event.metric_id) or !std.mem.eql(u8, event.kind, "raw")) return error.InvalidEvents;
        const version = try wire.parseDecimal(event.metric_version);
        if (version == 0 or version > std.math.maxInt(u32)) return error.InvalidEvents;
        _ = try wire.parseSignedInteger(event.units);
        _ = try wire.parseSignedInteger(event.event_time_ms);
    }
}
fn parse(a: A, raw: []const u8, store: [16]u8, id: []const u8) !std.json.Parsed(Request) {
    var parsed = try std.json.parseFromSlice(Request, a, raw, .{ .duplicate_field_behavior = .@"error" });
    errdefer parsed.deinit();
    const r = parsed.value;
    if (!std.mem.eql(u8, r.protocol, client.protocol) or !std.mem.eql(u8, r.operation, "ingest_events") or !std.mem.eql(u8, r.branch_id, "1") or !std.mem.eql(u8, r.request_id, id) or !std.mem.eql(u8, &(try wire.parseRequestId(r.store_id)), &store)) return error.InvalidSpool;
    _ = try wire.parseRequestId(r.request_id);
    if (try wire.parseDecimal(r.receipt_epoch) == 0) return error.InvalidReceiptEpoch;
    try validate(r.arguments);
    return parsed;
}
pub const Producer = struct {
    allocator: A,
    io: std.Io,
    profile: []u8,
    directory: std.Io.Dir,
    lock: std.Io.File,
    store_id: [16]u8,
    receipt_epoch: u64,
    outbox: Outbox,
    poisoned: bool = false,
    /// Server hint from the last proven busy refusal, in milliseconds.
    retry_after_ms: u64 = 0,
    exchange_fn: Exchange = exchange,
    save_fn: *const fn (*const Outbox, std.Io, std.Io.Dir, []const u8) anyerror!void = Outbox.save,

    pub fn init(a: A, io: std.Io, profile: []const u8, spool: []const u8, receipt_epoch: u64) !Producer {
        if (receipt_epoch == 0) return error.InvalidReceiptEpoch;
        const dir = try std.Io.Dir.cwd().openDir(io, spool, .{ .follow_symlinks = false });
        errdefer dir.close(io);
        const lock = dir.createFile(io, ".producer.lock", .{ .read = true, .exclusive = true, .permissions = .fromMode(0o600) }) catch |err| switch (err) {
            error.PathAlreadyExists => try dir.openFile(io, ".producer.lock", .{ .mode = .read_write, .follow_symlinks = false }),
            else => return err,
        };
        errdefer lock.close(io);
        const lock_stat = try lock.stat(io);
        if (lock_stat.kind != .file or lock_stat.size != 0) return error.InvalidSpool;
        if (!(try lock.tryLock(io, .exclusive))) return error.ProducerBusy;
        errdefer lock.unlock(io);
        const stage = dir.openFile(io, ".rural-outbox-staging-producer.outbox", .{ .follow_symlinks = false }) catch |err| switch (err) {
            error.FileNotFound => null,
            else => return err,
        };
        if (stage) |file| {
            file.close(io);
            return error.ForeignStaging;
        }
        var box = try Outbox.load(a, io, dir, spool_name);
        errdefer box.deinit();
        const session = try Session.load(a, io, profile);
        const store = session.descriptor.store_id;
        const pin = read(a, io, dir, pin_name, 1024) catch |err| switch (err) {
            error.FileNotFound => null,
            else => return err,
        };
        if (pin) |bytes| {
            defer a.free(bytes);
            var parsed = try std.json.parseFromSlice(Pin, a, bytes, .{ .duplicate_field_behavior = .@"error" });
            defer parsed.deinit();
            if (!std.mem.eql(u8, parsed.value.format, "1") or !std.mem.eql(u8, &(try wire.parseRequestId(parsed.value.store_id)), &store)) return error.StoreMismatch;
        } else {
            if (box.first() != null) return error.MissingStorePin;
            const bytes = try std.json.Stringify.valueAlloc(a, Pin{ .format = "1", .store_id = &std.fmt.bytesToHex(store, .lower) }, .{});
            defer a.free(bytes);
            const file = try dir.createFile(io, pin_name, .{ .exclusive = true, .permissions = .fromMode(0o600) });
            defer file.close(io);
            try file.writePositionalAll(io, bytes, 0);
            try file.sync(io);
            try syncDir(io, dir);
        }
        for (box.pending.items) |entry| {
            var checked = try parse(a, entry.payload, store, entry.request_id);
            checked.deinit();
        }
        return .{ .allocator = a, .io = io, .profile = try a.dupe(u8, profile), .directory = dir, .lock = lock, .store_id = store, .receipt_epoch = receipt_epoch, .outbox = box };
    }
    pub fn deinit(self: *Producer) void {
        self.outbox.deinit();
        self.allocator.free(self.profile);
        self.lock.unlock(self.io);
        self.lock.close(self.io);
        self.directory.close(self.io);
    }
    fn candidate(self: *Producer) !Outbox {
        var box = Outbox.init(self.allocator);
        errdefer box.deinit();
        for (self.outbox.pending.items) |item| try box.enqueue(item.request_id, item.payload);
        return box;
    }
    fn publish(self: *Producer, box: *Outbox) !void {
        self.save_fn(box, self.io, self.directory, spool_name) catch |err| {
            if (err == error.SaveOutcomeUnknown) self.poisoned = true;
            return err;
        };
        std.mem.swap(Outbox, box, &self.outbox);
    }
    fn encode(self: *Producer, args: Arguments) ![]u8 {
        var id: [16]u8 = undefined;
        try self.io.randomSecure(&id);
        var epoch_buffer: [20]u8 = undefined;
        return std.json.Stringify.valueAlloc(self.allocator, Request{ .receipt_epoch = try std.fmt.bufPrint(&epoch_buffer, "{d}", .{self.receipt_epoch}), .protocol = client.protocol, .branch_id = "1", .operation = "ingest_events", .store_id = &std.fmt.bytesToHex(self.store_id, .lower), .request_id = &std.fmt.bytesToHex(id, .lower), .arguments = args }, .{ .emit_null_optional_fields = false });
    }
    pub fn enqueue(self: *Producer, source: []const u8, events: []const Event) !void {
        if (self.poisoned) return error.ProducerPoisoned;
        const args: Arguments = .{ .source_id = source, .events = events };
        try validate(args);
        const raw = try self.encode(args);
        defer self.allocator.free(raw);
        var parsed = try std.json.parseFromSlice(Request, self.allocator, raw, .{});
        defer parsed.deinit();
        var box = try self.candidate();
        defer box.deinit();
        try box.enqueue(parsed.value.request_id, raw);
        try self.publish(&box);
    }
    pub fn sendFirst(self: *Producer) !?Delivery {
        if (self.poisoned) return error.ProducerPoisoned;
        const entry = self.outbox.first() orelse return null;
        var response = try self.exchange_fn(self.allocator, self.io, self.profile, self.store_id, .command, entry.payload);
        defer response.deinit();
        if (!std.mem.eql(u8, response.request_id, entry.request_id)) return error.InvalidReceipt;
        if (!response.ok) {
            const err_value = response.parsed.value.object.get("error") orelse return error.ServiceRejected;
            const proof = if (err_value == .object) err_value.object.get("rejection_proven") else null;
            const proven = proof != null and proof.? == .bool and proof.?.bool;
            if (proven and std.mem.eql(u8, response.errorCode() orelse "", "busy")) {
                const hint = if (err_value.object.get("retry_after_ms")) |value| (if (value == .string) value.string else "") else "";
                self.retry_after_ms = wire.parseDecimal(hint) catch 100;
                return error.Busy;
            }
            return error.ServiceRejected;
        }
        const delivery = try validateReceipt(self.allocator, &response, self.store_id, entry.request_id, entry.payload);
        var box = try self.candidate();
        defer box.deinit();
        try box.acknowledge(entry.request_id);
        try self.publish(&box);
        return delivery;
    }
    pub fn drain(self: *Producer) !Totals {
        var total: Totals = .{ .accepted = 0, .duplicates = 0 };
        var busy: usize = 0;
        while (true) {
            const delivery = self.sendFirst() catch |err| switch (err) {
                error.Busy => {
                    busy += 1;
                    if (busy > max_busy_retries) return error.BusyLimit;
                    // Full jitter around the server hint, capped at one second.
                    var noise: [1]u8 = undefined;
                    self.io.random(&noise);
                    const wait = @min(1000, self.retry_after_ms / 2 + self.retry_after_ms * noise[0] / 255);
                    try std.Io.sleep(self.io, .fromMilliseconds(@intCast(@max(1, wait))), .awake);
                    continue;
                },
                else => return err,
            } orelse break;
            total.accepted += delivery.accepted;
            total.duplicates += delivery.duplicates;
            total.replayed_batches += delivery.replayed_batches;
        }
        return total;
    }
};
fn string(value: std.json.Value, key: []const u8) ![]const u8 {
    if (value != .object) return error.InvalidReceipt;
    const v = value.object.get(key) orelse return error.InvalidReceipt;
    return if (v == .string) v.string else error.InvalidReceipt;
}
fn hex64(bytes: []const u8) bool {
    if (bytes.len != 64) return false;
    for (bytes) |c| if (!std.ascii.isDigit(c) and !(c >= 'a' and c <= 'f')) return false;
    return true;
}
pub fn validateReceipt(a: A, response: *const client.Response, store: [16]u8, id: []const u8, raw: []const u8) !Delivery {
    if (!response.ok or !std.mem.eql(u8, response.request_id, id)) return error.InvalidReceipt;
    var request = try parse(a, raw, store, id);
    defer request.deinit();
    const root = response.parsed.value;
    const receipt = root.object.get("receipt") orelse return error.InvalidReceipt;
    if (receipt != .object or receipt.object.count() != 8) return error.InvalidReceipt;
    if (!std.mem.eql(u8, try string(receipt, "store_id"), &std.fmt.bytesToHex(store, .lower)) or !std.mem.eql(u8, try string(receipt, "request_id"), id) or !std.mem.eql(u8, try string(receipt, "branch_id"), "1")) return error.InvalidReceipt;
    if (try wire.parseDecimal(try string(receipt, "receipt_epoch")) != try wire.parseDecimal(request.value.receipt_epoch)) return error.ReceiptEpochMismatch;
    const committed = try wire.parseDecimal(try string(receipt, "committed_head"));
    const durable = try wire.parseDecimal(try string(receipt, "durable_position"));
    if (committed == 0 or durable != committed) return error.InvalidReceipt;
    const logical = try string(receipt, "logical_request_hash");
    if (!hex64(logical) or !hex64(try string(receipt, "engine_command_hash"))) return error.InvalidReceipt;
    var value = try std.json.parseFromSlice(std.json.Value, a, raw, .{ .parse_numbers = false });
    defer value.deinit();
    if (!std.mem.eql(u8, logical, &std.fmt.bytesToHex(try hash.logicalHash(a, "owner", value.value), .lower))) return error.InvalidReceipt;
    const result = root.object.get("result") orelse return error.InvalidReceipt;
    if (result != .object or result.object.count() != 3) return error.InvalidReceipt;
    const replayed = result.object.get("replayed") orelse return error.InvalidReceipt;
    if (replayed != .bool) return error.InvalidReceipt;
    const accepted = try wire.parseDecimal(try string(result, "accepted"));
    const duplicates = try wire.parseDecimal(try string(result, "duplicates"));
    if (accepted > 64 or duplicates > 64 or accepted + duplicates != request.value.arguments.events.len) return error.InvalidReceipt;
    return .{ .accepted = accepted, .duplicates = duplicates, .replayed_batches = @intFromBool(replayed.bool) };
}
pub fn execute(init: std.process.Init, args: []const []const u8) !void {
    if (args.len != 5) return error.InvalidArguments;
    const a = init.gpa;
    const io = init.io;
    const bytes = try read(a, io, std.Io.Dir.cwd(), args[4], 16 * 1024 * 1024);
    defer a.free(bytes);
    const parse_storage = try a.alloc(u8, 32 * 1024 * 1024);
    defer a.free(parse_storage);
    var bounded = std.heap.FixedBufferAllocator.init(parse_storage);
    var fixture = try std.json.parseFromSlice(Arguments, bounded.allocator(), bytes, .{ .duplicate_field_behavior = .@"error" });
    defer fixture.deinit();
    if (fixture.value.events.len > 20_000 or !@import("../sky/sources.zig").validId(fixture.value.source_id)) return error.InvalidEvents;
    var check_offset: usize = 0;
    while (check_offset < fixture.value.events.len) {
        const end = @min(check_offset + 64, fixture.value.events.len);
        try validate(.{ .source_id = fixture.value.source_id, .events = fixture.value.events[check_offset..end] });
        check_offset = end;
    }
    // Capture the current namespace once for new intents; retained spool
    // payloads continue to carry their original epochs through every retry.
    const session = try Session.load(a, io, args[2]);
    var status = try session.send(a, io, .status, "{}", 10_000);
    defer status.deinit();
    if (!status.ok) return error.ServiceRejected;
    const result = status.parsed.value.object.get("result") orelse return error.InvalidReceipt;
    if (result != .object or !std.mem.eql(u8, &(try wire.parseRequestId(try string(result, "store_id"))), &session.descriptor.store_id)) return error.StoreMismatch;
    const epoch = try wire.parseDecimal(try string(result, "receipt_epoch"));
    var producer = try Producer.init(a, io, args[2], args[3], epoch);
    defer producer.deinit();
    var total = try producer.drain();
    var offset: usize = 0;
    while (offset < fixture.value.events.len) {
        const end = @min(offset + 64, fixture.value.events.len);
        try producer.enqueue(fixture.value.source_id, fixture.value.events[offset..end]);
        const batch = try producer.drain();
        total.accepted += batch.accepted;
        total.duplicates += batch.duplicates;
        total.replayed_batches += batch.replayed_batches;
        offset = end;
    }
    const output = try std.fmt.allocPrint(a, "{{\"ok\":true,\"attempted\":\"{d}\",\"accepted\":\"{d}\",\"duplicates\":\"{d}\",\"replayed_batches\":\"{d}\",\"pending\":\"0\"}}\n", .{ total.accepted + total.duplicates, total.accepted, total.duplicates, total.replayed_batches });
    defer a.free(output);
    try stdoutResult(std.Io.File.stdout().writeStreamingAll(io, output));
}

/// A closed output pipe ends the producer successfully, as in the service entry.
fn stdoutResult(result: std.Io.File.Writer.Error!void) std.Io.File.Writer.Error!void {
    result catch |err| switch (err) {
        error.BrokenPipe => std.process.exit(0),
        else => return err,
    };
}
