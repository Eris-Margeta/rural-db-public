const s = @import("subject");
const f = @import("grove_format");
test "every final-frame byte cut and ordered mixed-stream whole-pass recovery" {
    try s.integration.recoveryByteIntegration(f);
}
test "all recovery and COMMIT cuts including second failure on retry" {
    try s.integration.recoveryFaultIntegration(f);
}
test "authoritative damage and forged or conflicting intent refuse without mutation" {
    try s.integration.recoveryInvalidIntegration(f);
}
test "failed pre-intent allocations never mutate" {
    try s.integration.recoveryAllocationIntegration(f);
}
test "every torn-audit byte prefix reuses its unchanged original intent" {
    try s.integration.recoveryTornAuditIntegration(f);
}
test "unsettled plans refuse every user operation even on an existing handle" {
    try s.integration.recoveryAdmissionIntegration(f);
}
test "torn slot creation discards the entire unacknowledged import once" {
    try s.integration.recoverySlotIntegration(f);
}
test "destroyed best effort slots retain acknowledged generations and reject torn candidate frames" {
    try s.integration.bestEffortUnackedIntegration(f);
}
test "proof publication settlement admission and restart at every completion cut" {
    try s.integration.recoverySettlementIntegration(f);
}
test "sparse recovery proof index splits and seeks without replaying history" {
    try s.integration.recoveryProofIndexIntegration(f);
}
test "R08c settlement subprocess entry" {
    const std = @import("std");
    const a = std.testing.allocator;
    if (std.testing.environ.getAlloc(a, "R08C_STORE")) |path| {
        defer a.free(path);
        const mode = try std.testing.environ.getAlloc(a, "R08C_MODE");
        defer a.free(mode);
        try s.integration.recoverySettlementProcessIntegration(f, path, mode);
    } else |_| {
        var tmp = std.testing.tmpDir(.{});
        defer tmp.cleanup();
        var path: [std.fs.max_path_bytes]u8 = undefined;
        const length = try tmp.dir.realPath(std.testing.io, &path);
        for ([_][]const u8{ "prepare", "audit", "settle", "settle" }) |mode|
            try s.integration.recoverySettlementProcessIntegration(f, path[0..length], mode);
    }
}
