//! Root of the KV module (spec: design note KV-0).
//! The `test` block below imports every KV file, so that `zig build` runs the
//! tests in it. A file that is missing there is not tested.
//!
//! The public names of the module are below.
//! No KV behaviour lives in this file.

// Public surface for users of the `rural` module (through `@import("rural").kv`).
pub const write = @import("write.zig");
pub const read = @import("read.zig");
pub const Store = write.Store;
pub const Op = write.Op;
pub const Options = write.Options;
pub const Result = write.Result;

test {
    // New KV files add `_ = @import("<file>.zig");` lines here.
    _ = @import("codec.zig");
    _ = @import("codec_test.zig");
    _ = @import("crash_test.zig");
    _ = @import("read.zig");
    _ = @import("read_test.zig");
    _ = @import("recover.zig");
    _ = @import("write.zig");
    _ = @import("write_test.zig");
}
