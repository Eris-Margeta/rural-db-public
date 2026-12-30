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

test "import: finite allowlisted observation persists provenance and leaves source unchanged" {
    var source = std.testing.tmpDir(.{});
    defer source.cleanup();
    try source.dir.writeFile(std.testing.io, .{ .sub_path = "README.md", .data = "UNIVERSE pilot\n" });
    try source.dir.writeFile(std.testing.io, .{ .sub_path = "package.json", .data = "{\"name\":\"universe-25\"}\n" });
    const source_path = try source.parent_dir.realPathFileAlloc(std.testing.io, &source.sub_path, std.testing.allocator);
    defer std.testing.allocator.free(source_path);

    const fixture = try std.Io.Dir.cwd().readFileAlloc(std.testing.io, "tests/fixtures/prototype/v1/project-allowlist.json", std.testing.allocator, .limited(project.max_file_bytes));
    defer std.testing.allocator.free(fixture);
    var allowlist = try project.parseAllowlist(std.testing.allocator, fixture);
    defer allowlist.deinit(std.testing.allocator);
    var captured = try project.capture(std.testing.allocator, std.testing.io, &allowlist, source_path, "fixture-revision-1", 1_789_000_000_000);
    defer captured.deinit(std.testing.allocator);
    try project.verifyUnchanged(std.testing.allocator, std.testing.io, &captured);

    const body = try project.bodyJson(std.testing.allocator, &captured);
    defer std.testing.allocator.free(body);
    try std.testing.expect(std.mem.indexOf(u8, body, "read-only-project-observation") != null);
    try std.testing.expect(std.mem.indexOf(u8, body, "fixture-revision-1") != null);
    try std.testing.expect(std.mem.indexOf(u8, body, "README.md") != null);

    var store = std.testing.tmpDir(.{});
    defer store.cleanup();
    var database = try rural.database.Database.open(std.testing.allocator, std.testing.io, store.dir, "import", .{ .journal = .{ .max_payload = 1024 * 1024, .max_log_bytes = 4 * 1024 * 1024 } });
    defer database.close();
    var service = rural.service_wiring.LocalDocumentService.init(std.testing.allocator, &database);
    const status = try database.status();
    _ = try service.create(.{ .incarnation = status.store_id, .receipt_epoch = status.receipt_epoch }, .{
        .request_id = .{23} ** 16,
        .branch_id = 1,
        .expected_head = 0,
        .collection = "project-observations",
        .id = "universe-25",
        .schema = observation_schema,
        .owner_id = "local-owner",
        .scope_id = "main-floor",
        .body_json = body,
    });
    const stored = (try service.get(1, "project-observations", "universe-25")).?;
    defer std.testing.allocator.free(stored);
    try std.testing.expect(std.mem.indexOf(u8, stored, "source_sha256") != null);
    try project.verifyUnchanged(std.testing.allocator, std.testing.io, &captured);
}

test "import: allowlist fails closed for hidden traversal and credential-like paths" {
    try std.testing.expectError(error.InvalidAllowlist, project.parseAllowlist(std.testing.allocator, "{\"schema_version\":1,\"project_id\":\"u\",\"island_id\":\"i\",\"main_floor_id\":\"m\",\"files\":[\"../README.md\"]}"));
    try std.testing.expectError(error.InvalidAllowlist, project.parseAllowlist(std.testing.allocator, "{\"schema_version\":1,\"project_id\":\"u\",\"island_id\":\"i\",\"main_floor_id\":\"m\",\"files\":[\"api-token.txt\"]}"));
}

test "import: changed allowlisted source is detected" {
    var source = std.testing.tmpDir(.{});
    defer source.cleanup();
    try source.dir.writeFile(std.testing.io, .{ .sub_path = "README.md", .data = "before" });
    const source_path = try source.parent_dir.realPathFileAlloc(std.testing.io, &source.sub_path, std.testing.allocator);
    defer std.testing.allocator.free(source_path);
    var allowlist = try project.parseAllowlist(std.testing.allocator, "{\"schema_version\":1,\"project_id\":\"u\",\"island_id\":\"i\",\"main_floor_id\":\"m\",\"files\":[\"README.md\"]}");
    defer allowlist.deinit(std.testing.allocator);
    var captured = try project.capture(std.testing.allocator, std.testing.io, &allowlist, source_path, "fixture-revision", 1);
    defer captured.deinit(std.testing.allocator);
    try source.dir.writeFile(std.testing.io, .{ .sub_path = "README.md", .data = "after" });
    try std.testing.expectError(error.SourceChanged, project.verifyUnchanged(std.testing.allocator, std.testing.io, &captured));
}
