const std = @import("std");
const stdoutResult = @import("service/entry.zig").stdoutResult;
const build_options = @import("build_options");
const product_version = @import("product_version.zig");

var debug_allocator: std.heap.DebugAllocator(.{}) = .init;

/// The one process-allocator choice for `rural` (ADR-003). `-Dallocator`
/// selects it at build time; start code's implicit pick (DebugAllocator in a
/// libc-free ReleaseSafe build) is never used. Tests do not come through here.
pub fn main(minimal: std.process.Init.Minimal) !void {
    const gpa = switch (build_options.allocator) {
        .libc => std.heap.c_allocator,
        .smp => std.heap.smp_allocator,
        .debug => debug_allocator.allocator(),
    };
    defer if (build_options.allocator == .debug) {
        _ = debug_allocator.deinit(); // Leaks are reported; they do not change the exit code.
    };
    var arena = std.heap.ArenaAllocator.init(std.heap.page_allocator);
    defer arena.deinit();
    var threaded: std.Io.Threaded = .init(gpa, .{ .argv0 = .init(minimal.args), .environ = minimal.environ });
    defer threaded.deinit();
    var environ_map = try std.process.Environ.createMap(minimal.environ, gpa);
    defer environ_map.deinit();
    try run(.{
        .minimal = minimal,
        .arena = &arena,
        .gpa = gpa,
        .io = threaded.io(),
        .environ_map = &environ_map,
        .preopens = try std.process.Preopens.init(arena.allocator()),
    });
}

fn run(init: std.process.Init) !void {
    const args = try init.minimal.args.toSlice(init.arena.allocator());
    if (try @import("service/entry.zig").execute(init, args)) return;
    if (args.len == 2 and std.mem.eql(u8, args[1], "version")) {
        try stdoutResult(std.Io.File.stdout().writeStreamingAll(init.io, product_version.line(build_options.product_version, @tagName(build_options.allocator))));
        return;
    }
    try std.Io.File.stderr().writeStreamingAll(init.io, "Usage: rural produce <profile-dir> <trusted-spool-dir> <fixture.json>\n       rural mcp <profile-dir> <collection>\n       rural serve <existing-parent> <store> [port | --port <port>] [--bind <127.0.0.1|localhost>]\n       rural request <profile-dir> <command|query|status> <json-file>\n       rural status <profile-dir>\n       rural backup <profile-dir> <request-id>\n       rural checkpoint <existing-parent> <store>\n       rural compact <existing-parent> <store> <target-parent> <target-store>\n       rural restore <backup-file> <existing-parent> <new-directory-name>\n       rural version\n");
    std.process.exit(2);
}
