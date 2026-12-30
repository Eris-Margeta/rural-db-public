// This unnamed shim makes the two existing test roots visible to Zig's test discovery.
test {
    _ = @import("prototype/consent_records.zig");
    _ = @import("prototype/wallet_records.zig");
}
