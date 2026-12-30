//! Pure provenance assertions for visual frame telemetry (sprint 36N-A).
//! No GUI/load measurement.
const std = @import("std");
const rural = @import("rural");

test "frame telemetry emits v1 schema and frame_draw labels" {
    var collector = rural.visual_telemetry.Collector{};
    const sink = collector.sink();
    sink.record(sink.context, .{ .input_started_ns = 10, .visible_applied_ns = 25, .frame_duration_ns = 15 });
    var output: std.Io.Writer.Allocating = .init(std.testing.allocator);
    defer output.deinit();
    try collector.writeMetadata(&output.writer);
    const text = output.written();
    try std.testing.expect(std.mem.indexOf(u8, text, "schema=rural-native-frame-telemetry/v1") != null);
    try std.testing.expect(std.mem.indexOf(u8, text, "kind=frame_draw") != null);
    try std.testing.expect(std.mem.indexOf(u8, text, "frame_draw_ns=15") != null);
    try std.testing.expect(std.mem.indexOf(u8, text, "input_visible_ns=") == null);
}

test "bound run and baseline ids are emitted" {
    var collector: rural.visual_telemetry.Collector = .{ .run_id = "r1", .baseline_id = "b1" };
    var output: std.Io.Writer.Allocating = .init(std.testing.allocator);
    defer output.deinit();
    try collector.writeMetadata(&output.writer);
    try std.testing.expect(std.mem.indexOf(u8, output.written(), "run_id=r1") != null);
    try std.testing.expect(std.mem.indexOf(u8, output.written(), "baseline_id=b1") != null);
}
