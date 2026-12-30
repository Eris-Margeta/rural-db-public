//! Private registrar shared with the trusted rotation journal. Never export on the wire.
const std = @import("std");
const t = @import("transaction_types.zig");
pub const prefix = "\x00rural/rotation/1/";
pub var token: u8 = 0;

pub fn authorized(q: t.Commit, registrar: ?*const anyopaque) bool {
    if (registrar == @as(?*const anyopaque, &token)) return true;
    for (q.writes) |w| if (std.mem.startsWith(u8, w.key, prefix)) return false;
    for (q.facts) |f| if (std.mem.startsWith(u8, f.stream, prefix)) return false;
    return true;
}
