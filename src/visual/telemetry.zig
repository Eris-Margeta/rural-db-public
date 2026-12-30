//! P02-compatible bounded frame-draw telemetry. Samples are frame_start→draw_end
//! timings only — not input-event→visible-effect latency.
const std = @import("std");
const contracts = @import("../product/contracts.zig");

pub const max_samples = 256;
pub const schema = "rural-native-frame-telemetry/v1";
pub const sample_kind = "frame_draw";

pub const Collector = struct {
    samples: [max_samples]contracts.FrameTelemetry = undefined,
    next: usize = 0,
    count: usize = 0,
    run_id: []const u8 = "",
    baseline_id: []const u8 = "",

    pub fn sink(self: *Collector) contracts.TelemetrySink {
        return .{ .context = self, .record = record };
    }
    fn record(context: ?*anyopaque, sample: contracts.FrameTelemetry) void {
        const self: *Collector = @ptrCast(@alignCast(context orelse return));
        self.samples[self.next] = sample;
        self.next = (self.next + 1) % max_samples;
        self.count = @min(self.count + 1, max_samples);
    }

    /// Emits schema/kind/clock headers plus frame_draw durations for evidence writers.
    pub fn writeMetadata(self: *const Collector, writer: anytype) !void {
        try writer.print("schema={s}\n", .{schema});
        try writer.print("kind={s}\n", .{sample_kind});
        try writer.print("clock=awake\n", .{});
        try writer.print("unit=ns\n", .{});
        if (self.run_id.len != 0) try writer.print("run_id={s}\n", .{self.run_id});
        if (self.baseline_id.len != 0) try writer.print("baseline_id={s}\n", .{self.baseline_id});
        try writer.print("samples={d}\n", .{self.count});
        var i: usize = 0;
        while (i < self.count) : (i += 1) {
            const index = (self.next + max_samples - self.count + i) % max_samples;
            const item = self.samples[index];
            // frame_draw_ns: start→visible; clamps backwards clocks instead of wrapping.
            try writer.print("frame_draw_ns={d} frame_ns={d}\n", .{ @max(item.visible_applied_ns -| item.input_started_ns, 0), item.frame_duration_ns });
        }
    }
};

test "visual telemetry is bounded and contains frame_draw metadata" {
    var collector = Collector{};
    const sink = collector.sink();
    sink.record(sink.context, .{ .input_started_ns = 4, .visible_applied_ns = 9, .frame_duration_ns = 3 });
    var output: std.Io.Writer.Allocating = .init(std.testing.allocator);
    defer output.deinit();
    try collector.writeMetadata(&output.writer);
    try std.testing.expect(std.mem.indexOf(u8, output.written(), "schema=rural-native-frame-telemetry/v1") != null);
    try std.testing.expect(std.mem.indexOf(u8, output.written(), "kind=frame_draw") != null);
    try std.testing.expect(std.mem.indexOf(u8, output.written(), "samples=1") != null);
    try std.testing.expect(std.mem.indexOf(u8, output.written(), "frame_draw_ns=5") != null);
    try std.testing.expect(std.mem.indexOf(u8, output.written(), "input_visible_ns=") == null);
}

test "telemetry clamps a backwards clock sample instead of wrapping latency" {
    var collector = Collector{};
    const sink = collector.sink();
    sink.record(sink.context, .{ .input_started_ns = 9, .visible_applied_ns = 4, .frame_duration_ns = 3 });
    var output: std.Io.Writer.Allocating = .init(std.testing.allocator);
    defer output.deinit();
    try collector.writeMetadata(&output.writer);
    try std.testing.expect(std.mem.indexOf(u8, output.written(), "frame_draw_ns=0") != null);
    try std.testing.expect(std.mem.indexOf(u8, output.written(), "184467") == null);
}

test "telemetry provenance ids appear when bound" {
    var collector: Collector = .{ .run_id = "run-a", .baseline_id = "base-b" };
    var output: std.Io.Writer.Allocating = .init(std.testing.allocator);
    defer output.deinit();
    try collector.writeMetadata(&output.writer);
    try std.testing.expect(std.mem.indexOf(u8, output.written(), "run_id=run-a") != null);
    try std.testing.expect(std.mem.indexOf(u8, output.written(), "baseline_id=base-b") != null);
}
