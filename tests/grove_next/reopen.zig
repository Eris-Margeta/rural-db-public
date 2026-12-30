//! Bounded serving reopen through the authoritative two-file slot loader.
const std = @import("std");
const s = @import("subject");
const f = @import("grove_format");

test "checkpoint thresholds equality overflow and publication cuts across rolls" {
    try s.reopenCheckpointIntegration(f);
}
test "historical damage is verified on access and torn checkpoint tail refuses" {
    try s.reopenDamageIntegration(f);
}
test "200k and 2m equal suffix bound open plus first head and historical read" {
    const a = std.testing.allocator;
    const io = std.testing.io;
    // A retained ignored fixture allows five independent process measurements.
    if (std.testing.environ.getAlloc(a, "R06_STORE")) |path| {
        defer a.free(path);
        const dir = try std.Io.Dir.cwd().openDir(io, path, .{});
        defer dir.close(io);
        if (std.testing.environ.getAlloc(a, "R06_BUILD")) |flag| {
            defer a.free(flag);
            try s.reopenFixture(f, dir, 2_000_000);
        } else |_| try s.reopenMeasure(f, dir, 2_000_000);
        return;
    } else |_| {}
    for ([_]u64{ 200_000, 2_000_000 }) |count| {
        var tmp = std.testing.tmpDir(.{});
        defer tmp.cleanup();
        try s.reopenFixture(f, tmp.dir, count);
        try s.reopenMeasure(f, tmp.dir, count);
    }
}
test "best effort metadata survives checkpoint rolls and serving reopen" {
    try s.bestEffortIntegration(f);
}
