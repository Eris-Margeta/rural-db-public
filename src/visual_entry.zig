const visual = @import("visual/main.zig");

pub fn main(init: @import("std").process.Init) !void {
    try visual.main(init);
}
