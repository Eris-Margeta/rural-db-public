//! Standalone negative control. This root is built as a Zig test only.
//! The parent supplies an empty private sandbox, records the observed reply
//! outside the store and kills this child at a real Format-2 boundary.
const std = @import("std");
const Io = std.Io;
const io = std.testing.io;
const a = std.testing.allocator;
const host = @import("server/legacy_host.zig");
const adapter = @import("server/frame_adapter.zig");
const abi = @import("grove_abi.zig").legacy_server;
const receipts = @import("storage/receipt_log.zig");
const fault = @import("storage/grove_fault_io.zig");
const Mode = enum { early, lost };

const Control = struct {
    mode: Mode,
    socket: Io.net.Stream,
    receipt: receipts.Receipt,

    fn visit(context: *const anyopaque, point: fault.Point, _: u64) fault.Action {
        const self: *const Control = @ptrCast(@alignCast(context));
        switch (self.mode) {
            .early => if (point != .parent_create) return .proceed,
            .lost => if (point != .acknowledge) return .proceed,
        }
        self.pause() catch |err| std.debug.panic("ack control failed: {s}", .{@errorName(err)});
        @panic("ack control missed parent kill");
    }

    fn pause(self: *const Control) !void {
        switch (self.mode) {
            .early => {
                // The native engine has assigned a receipt. Manufacture the
                // exact RUR1 reply *before* persistBatch writes it. Production
                // never takes this path. The Python observer knows every byte.
                var packet: [512]u8 = undefined;
                const len = receipts.encodedLen(self.receipt);
                std.mem.writeInt(u32, packet[0..4], 0, .little);
                std.mem.writeInt(u32, packet[4..8], @intCast(len), .little);
                receipts.encodeInto(packet[8..][0..len], self.receipt);
                var buf: [1024]u8 = undefined;
                var output = self.socket.writer(io, &buf);
                try adapter.send(&output.interface, adapter.frame.max_message_payload, .{ .kind = .answer, .operation = .log_append, .number = 1, .code = 0 }, packet[0 .. 8 + len]);
                try output.interface.flush();
            },
            .lost => {
                // Only the independent observer learns we reached this cut.
                // The client has received no result for its request.
                try Io.Dir.cwd().writeFile(io, .{ .sub_path = "durable-ready", .data = "", .flags = .{ .exclusive = true, .permissions = .fromMode(0o600) } });
            },
        }
        try Io.sleep(io, .fromSeconds(45), .awake);
    }
};

test "RUR1 independent acknowledgment control child" {
    const variant = std.c.getenv("RURAL_ACK_TEST") orelse return error.MissingTestMarker;
    const mode = std.meta.stringToEnum(Mode, std.mem.span(variant)) orelse return error.UnknownTestControl;
    const cwd = Io.Dir.cwd();
    const marker = try cwd.readFileAlloc(io, "ack-test-only", a, .limited(64));
    defer a.free(marker);
    if (!std.mem.eql(u8, marker, "RURAL-ACK-TEST-1")) return error.MissingTestMarker;
    // Refuse existing stores, including an empty pre-existing directory.
    try cwd.createDir(io, "store", .fromMode(0o700));
    var store_path: [4096]u8 = undefined;
    var run_path: [4096]u8 = undefined;
    const store = store_path[0..try cwd.realPathFile(io, "store", &store_path)];
    const runtime = run_path[0..try cwd.realPathFile(io, "runtime", &run_path)];
    const server = try host.Host.open(a, io, store, "local", runtime);
    defer server.close();
    const receipt = try abi.planAppend(a, server.writer, "local", "note", "2026-12-26T00:00:00Z", "{\"id\":314159}");
    if (receipt.seq != 1) return error.NonemptyTestStore;
    const stream = try server.address.accept();
    const control: Control = .{ .mode = mode, .socket = stream, .receipt = receipt };
    server.writer.durable.?.fault = .{ .context = &control, .callback = Control.visit };
    defer server.writer.durable.?.fault = .{};
    try server.serve(stream);
    return error.TestCutNotReached;
}
