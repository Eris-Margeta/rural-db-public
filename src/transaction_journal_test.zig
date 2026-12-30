//! Test root so the RU-05 journal can import the sibling storage modules.
test {
    _ = @import("server/request_journal.zig");
}
