//! Fixed native promise runner. Runtime success requires at least one passed test.
const std = @import("std");
const builtin = @import("builtin");
var errors: usize = 0;
pub const std_options: std.Options = .{ .logFn = log };

fn log(comptime level: std.log.Level, comptime scope: @EnumLiteral(), comptime format: []const u8, args: anytype) void {
    if (level == .err) errors += 1;
    std.log.defaultLog(level, scope, format, args);
}

pub fn main(init: std.process.Init.Minimal) void {
    var passed: usize = 0;
    var skipped: usize = 0;
    var failed: usize = 0;
    var leaks: usize = 0;
    for (builtin.test_functions) |t| {
        std.testing.allocator_instance = .{};
        std.testing.io_instance = .init(std.testing.allocator, .{ .argv0 = .init(init.args), .environ = init.environ });
        std.testing.environ = init.environ;
        std.testing.log_level = .warn;
        if (t.func()) |_| {
            passed += 1;
            std.debug.print("PROMISE PASS {s}\n", .{t.name});
        } else |err| switch (err) {
            error.SkipZigTest => {
                skipped += 1;
                std.debug.print("PROMISE SKIP {s}\n", .{t.name});
            },
            else => {
                failed += 1;
                std.debug.print("FAIL {s}: {t}\n", .{ t.name, err });
                if (@errorReturnTrace()) |trace| std.debug.dumpErrorReturnTrace(trace);
            },
        }
        std.testing.io_instance.deinit();
        if (std.testing.allocator_instance.deinit() == .leak) leaks += 1;
    }
    std.debug.print("PROMISE tests: {d} passed; {d} skipped; {d} failed; {d} leaks; {d} log errors\n", .{ passed, skipped, failed, leaks, errors });
    if (passed == 0) std.debug.print("REFUSE empty or all-skipped promise execution\n", .{});
    if (passed == 0 or failed != 0 or leaks != 0 or errors != 0) std.process.exit(1);
}
