//! Registers one explicit read-only source observation in an isolated RURAL store.
const std = @import("std");
const rural = @import("rural");
const project = rural.project_import;

const observation_schema = rural.document_schema.Definition{
    .id = "project-observation",
    .version = 1,
    .fields = &.{
        .{ .name = "kind", .primitive = .string, .required = true, .max_len = 64 },
        .{ .name = "project_id", .primitive = .string, .required = true, .max_len = 160 },
        .{ .name = "island_id", .primitive = .string, .required = true, .max_len = 160 },
        .{ .name = "main_floor_id", .primitive = .string, .required = true, .max_len = 160 },
        .{ .name = "source_root", .primitive = .string, .required = true, .max_len = 4096 },
        .{ .name = "source_revision", .primitive = .string, .required = true, .max_len = 160 },
        .{ .name = "captured_at_unix_ms", .primitive = .string, .required = true, .max_len = 20 },
        .{ .name = "source_sha256", .primitive = .string, .required = true, .max_len = 64 },
        .{ .name = "files", .primitive = .array, .required = true },
    },
};

pub fn main(init: std.process.Init) !void {
    const allocator = init.gpa;
    const args = try init.minimal.args.toSlice(init.arena.allocator());
    if (args.len != 5) return usage();
    const store_path = args[1];
    const source_root = args[2];
    const allowlist_path = args[3];
    const source_revision = args[4];
    const bytes = try std.Io.Dir.cwd().readFileAlloc(init.io, allowlist_path, allocator, .limited(project.max_file_bytes));
    defer allocator.free(bytes);
    var allowlist = try project.parseAllowlist(allocator, bytes);
    defer allowlist.deinit(allocator);
    const now_ms = std.Io.Clock.real.now(init.io).toMilliseconds();
    var captured = try project.capture(allocator, init.io, &allowlist, source_root, source_revision, now_ms);
    defer captured.deinit(allocator);
    const body = try project.bodyJson(allocator, &captured);
    defer allocator.free(body);

    const store = try std.Io.Dir.openDirAbsolute(init.io, store_path, .{});
    defer store.close(init.io);
    var database = try rural.database.Database.open(allocator, init.io, store, "project-registration", .{ .journal = .{ .max_payload = 1024 * 1024, .max_log_bytes = 4 * 1024 * 1024 } });
    defer database.close();
    var service = rural.service_wiring.LocalDocumentService.init(allocator, &database);
    const status = try database.status();
    _ = try service.create(.{
        .request_id = registrationRequestId(captured.source_sha256),
        .branch_id = 1,
        .expected_head = status.sequence,
        .collection = "project-observations",
        .id = captured.project_id,
        .schema = observation_schema,
        .owner_id = "local-owner",
        .scope_id = captured.main_floor_id,
        .body_json = body,
    });
    try project.verifyUnchanged(allocator, init.io, &captured);
    var hash: [64]u8 = undefined;
    hexLower(&hash, captured.source_sha256);
    var output: [192]u8 = undefined;
    const line = try std.fmt.bufPrint(&output, "registered {s} source_sha256={s} unchanged=true\n", .{ captured.project_id, &hash });
    try std.Io.File.stdout().writeStreamingAll(init.io, line);
}

fn usage() error{InvalidArguments}!void {
    std.debug.print("usage: register-project <isolated-store-dir> <source-root> <allowlist.json> <source-revision>\n", .{});
    return error.InvalidArguments;
}

fn registrationRequestId(source_hash: [32]u8) rural.product_contracts.RequestId {
    var id: rural.product_contracts.RequestId = undefined;
    @memcpy(&id, source_hash[0..16]);
    return id;
}

fn hexLower(output: *[64]u8, digest: [32]u8) void {
    const alphabet = "0123456789abcdef";
    for (digest, 0..) |byte, index| {
        output[index * 2] = alphabet[byte >> 4];
        output[index * 2 + 1] = alphabet[byte & 0x0f];
    }
}
