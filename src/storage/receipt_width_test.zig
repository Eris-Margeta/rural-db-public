test "RU-19 format-2 read refuses a narrow result before allocation" {
    try @import("receipt_log.zig").narrowReadTest(@import("grove_format.zig"));
}
