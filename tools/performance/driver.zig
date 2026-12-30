//! PF01 native boundary probe. Runs on a caller-owned disposable directory.
//! Each measured call crosses LocalDocumentService; writes include durable sync.
//! The get call is read-only. Setup,
//! payload construction and correctness checks are outside those clocks.
const std = @import("std");
const rural = @import("rural");

const schema = rural.document_schema.Definition{
    .id = "benchmark",
    .version = 1,
    .fields = &.{.{ .name = "value", .primitive = .integer, .required = true }},
};

pub const Result = struct {
    format: []const u8 = "rural-native-result/2",
    measurement: []const u8 = rural.performance_contract.measurement_version,
    boundary: []const u8 = "native_kernel_call",
    fixture_descriptor: []const u8 = "bench/one|value=1|create,get,delete",
    create_ns: u64,
    get_ns: u64,
    delete_ns: u64,
    verified: bool,
};

fn write(id: u8, head: u64) rural.documents.Write {
    // Fixed synthetic caller identities let replay resolve before re-lowering
    // against changed state. They include operation, schema and write contents.
    const canonical = switch (id) {
        1 => "bench/one|create|head=0|benchmark/1|owner=benchmark|scope=synthetic|value=1",
        2 => "bench/one|delete|head=1|benchmark/1|owner=benchmark|scope=synthetic|value=1",
        else => unreachable,
    };
    var logical: rural.state_engine.Hash = undefined;
    std.crypto.hash.sha2.Sha256.hash(canonical, &logical, .{});
    return .{ .request_id = .{id} ** 16, .logical_request_hash = logical, .branch_id = 1, .expected_head = head,
        .collection = "bench", .id = "one", .schema = schema,
        .owner_id = "benchmark", .scope_id = "synthetic", .body_json = "{\"value\":1}" };
}

fn elapsed(start: std.Io.Clock.Timestamp, io: std.Io) u64 {
    return @intCast(@max(0, start.durationTo(std.Io.Clock.Timestamp.now(io, .awake)).raw.nanoseconds));
}

fn verifyReopened(db: *rural.database.Database, namespace: rural.documents.Namespace, sequence: u64) !void {
    const status = try db.status();
    if (!std.mem.eql(u8, &status.store_id, &namespace.incarnation) or status.receipt_epoch != namespace.receipt_epoch or
        status.sequence != sequence or status.receipts != sequence) return error.RecoveryMismatch;
    const branch = try db.branchInfo(1, status.context);
    if (branch.head != sequence) return error.RecoveryMismatch;
}

pub fn run(allocator: std.mem.Allocator, io: std.Io, parent: std.Io.Dir, name: []const u8) !Result {
    const options: rural.database.Options = .{ .journal = .{ .max_payload = 256 * 1024, .max_log_bytes = 4 * 1024 * 1024 } };
    try parent.createDir(io, name, .fromMode(0o700));
    var namespace: rural.documents.Namespace = undefined;
    const create_intent = write(1, 0);
    const delete_intent = write(2, 1);
    var created: rural.documents.Result = undefined;
    var deleted: rural.documents.Result = undefined;
    var create_ns: u64 = undefined;
    var get_ns: u64 = undefined;
    var delete_ns: u64 = undefined;
    {
        var db = try rural.database.Database.open(allocator, io, parent, name, options);
        defer db.close();
        var service = rural.service_wiring.LocalDocumentService.init(allocator, &db);
        const status = try db.status();
        // Capture authenticated namespace once; pending retries never retag.
        namespace = .{ .incarnation = status.store_id, .receipt_epoch = status.receipt_epoch };
        var start = std.Io.Clock.Timestamp.now(io, .awake);
        created = try service.create(namespace, create_intent);
        create_ns = elapsed(start, io);
        if (created.receipt.head != 1 or created.replayed) return error.CreationMismatch;
        start = std.Io.Clock.Timestamp.now(io, .awake);
        const stored = (try service.get(1, "bench", "one")) orelse return error.MissingRecord;
        get_ns = elapsed(start, io);
        defer allocator.free(stored);
        if (std.mem.indexOf(u8, stored, "\"value\":1") == null) return error.RecordMismatch;
    }
    // Recovery and exact retry checks deliberately remain outside call clocks.
    {
        var db = try rural.database.Database.open(allocator, io, parent, name, options);
        defer db.close();
        try verifyReopened(&db, namespace, 1);
        var service = rural.service_wiring.LocalDocumentService.init(allocator, &db);
        const stored = (try service.get(1, "bench", "one")) orelse return error.MissingRecord;
        defer allocator.free(stored);
        if (std.mem.indexOf(u8, stored, "\"value\":1") == null) return error.RecordMismatch;
        const replay = try service.create(namespace, create_intent);
        if (!replay.replayed or !std.meta.eql(replay.receipt, created.receipt)) return error.RecoveryMismatch;
        try verifyReopened(&db, namespace, 1);
        const start = std.Io.Clock.Timestamp.now(io, .awake);
        deleted = try service.delete(namespace, delete_intent);
        delete_ns = elapsed(start, io);
        if (deleted.receipt.head != 2 or deleted.replayed) return error.DeletionMismatch;
    }
    {
        var db = try rural.database.Database.open(allocator, io, parent, name, options);
        defer db.close();
        try verifyReopened(&db, namespace, 2);
        var service = rural.service_wiring.LocalDocumentService.init(allocator, &db);
        const absent = try service.get(1, "bench", "one");
        defer if (absent) |value| allocator.free(value);
        if (absent != null) return error.DeletionMismatch;
        const replay = try service.delete(namespace, delete_intent);
        if (!replay.replayed or !std.meta.eql(replay.receipt, deleted.receipt)) return error.RecoveryMismatch;
        try verifyReopened(&db, namespace, 2);
    }
    return .{ .create_ns = create_ns, .get_ns = get_ns, .delete_ns = delete_ns, .verified = true };
}

/// Separate raw paged kernel profile; it does not imply document facade parity.
pub fn runNative(allocator: std.mem.Allocator, io: std.Io, parent: std.Io.Dir, name: []const u8) !Result {
    var options: rural.native_backend.Options = .{
        .mode = .create, .store_id = .{31} ** 16, .incarnation = .{32} ** 16,
        .receipt_cap = 16,
        .limits = .{ .max_records = 16, .max_file_bytes = 256 * 1024, .max_read_bytes = 1024 * 1024, .max_write_bytes = 256 * 1024 },
        .max_total_read_bytes = 64 * 1024 * 1024, .max_total_write_bytes = 16 * 1024 * 1024,
    };
    try parent.createDir(io, name, .fromMode(0o700));
    const create_command: rural.state_engine.Command = .{ .batch = .{ .branch_id = 1, .expected_head = 0,
        .mutations = &.{.{ .create = .{ .key = "bench/one", .value = "1" } }} } };
    const delete_command: rural.state_engine.Command = .{ .batch = .{ .branch_id = 1, .expected_head = 1,
        .mutations = &.{.{ .delete = "bench/one" }} } };
    var create_request: rural.state_engine.Request = undefined;
    var delete_request: rural.state_engine.Request = undefined;
    var namespace: rural.documents.Namespace = undefined;
    var created: rural.database.CommitResult = undefined;
    var deleted: rural.database.CommitResult = undefined;
    var create_ns: u64 = undefined;
    var get_ns: u64 = undefined;
    var delete_ns: u64 = undefined;
    {
        var db = try rural.database.Database.openNative(allocator, io, parent, name, options);
        defer db.close();
        const status = try db.status();
        namespace = .{ .incarnation = status.store_id, .receipt_epoch = status.receipt_epoch };
        create_request = .{ .context = status.context, .receipt_epoch = status.receipt_epoch, .request_id = .{1} ** 16,
            .request_hash = rural.state_engine.Engine.hashCommand(create_command), .command = create_command };
        const start = std.Io.Clock.Timestamp.now(io, .awake);
        created = try db.transact(namespace.incarnation, create_request);
        create_ns = elapsed(start, io);
        if (created.replayed or created.receipt.head != 1) return error.CreationMismatch;
        const read_start = std.Io.Clock.Timestamp.now(io, .awake);
        var handle = try db.nativeRead(1);
        defer handle.deinit();
        var buffer: [8192]u8 = undefined;
        const source: rural.read_view.Source = .{ .disk = &handle.view };
        const value = (try source.getInto("bench/one", &buffer, null)) orelse return error.MissingRecord;
        get_ns = elapsed(read_start, io);
        if (!std.mem.eql(u8, value.value, "1")) return error.RecordMismatch;
    }
    options.mode = .existing;
    {
        var db = try rural.database.Database.openNative(allocator, io, parent, name, options);
        defer db.close();
        try verifyReopened(&db, namespace, 1);
        {
            var handle = try db.nativeRead(1);
            defer handle.deinit();
            var buffer: [8192]u8 = undefined;
            const source: rural.read_view.Source = .{ .disk = &handle.view };
            const recovered = (try source.getInto("bench/one", &buffer, null)) orelse return error.MissingRecord;
            if (!std.mem.eql(u8, recovered.value, "1")) return error.RecordMismatch;
        }
        const replay = try db.transact(namespace.incarnation, create_request);
        if (!replay.replayed or !std.meta.eql(replay.receipt, created.receipt)) return error.RecoveryMismatch;
        try verifyReopened(&db, namespace, 1);
        const current = try db.status();
        delete_request = .{ .context = current.context, .receipt_epoch = current.receipt_epoch, .request_id = .{2} ** 16,
            .request_hash = rural.state_engine.Engine.hashCommand(delete_command), .command = delete_command };
        const start = std.Io.Clock.Timestamp.now(io, .awake);
        deleted = try db.transact(namespace.incarnation, delete_request);
        delete_ns = elapsed(start, io);
        if (deleted.replayed or deleted.receipt.head != 2) return error.DeletionMismatch;
    }
    {
        var db = try rural.database.Database.openNative(allocator, io, parent, name, options);
        defer db.close();
        try verifyReopened(&db, namespace, 2);
        {
            var handle = try db.nativeRead(1);
            defer handle.deinit();
            var buffer: [8192]u8 = undefined;
            const source: rural.read_view.Source = .{ .disk = &handle.view };
            if (try source.getInto("bench/one", &buffer, null) != null) return error.DeletionMismatch;
        }
        const replay = try db.transact(namespace.incarnation, delete_request);
        if (!replay.replayed or !std.meta.eql(replay.receipt, deleted.receipt)) return error.RecoveryMismatch;
        try verifyReopened(&db, namespace, 2);
    }
    return .{ .format = "rural-native-kernel-result/1", .boundary = "native_paged_kernel_call",
        .fixture_descriptor = "bench/one|value=1|batch-create,native-read,batch-delete|reopen",
        .create_ns = create_ns, .get_ns = get_ns, .delete_ns = delete_ns, .verified = true };
}

pub fn main(init: std.process.Init) !void {
    const args = try init.minimal.args.toSlice(init.arena.allocator());
    if (args.len != 3 or (!std.mem.eql(u8, args[1], "--profile") and !std.mem.eql(u8, args[1], "--native-profile"))) {
        std.debug.print("usage: rural-performance-driver <--profile|--native-profile> DISPOSABLE_DIRECTORY\n", .{});
        return error.InvalidArguments;
    }
    // The caller creates the profile parent; this probe creates exactly one
    // fresh child store. Never attach to an existing application profile.
    const parent = try std.Io.Dir.cwd().openDir(init.io, args[2], .{ .follow_symlinks = false });
    defer parent.close(init.io);
    const report = if (std.mem.eql(u8, args[1], "--native-profile"))
        try runNative(init.gpa, init.io, parent, "native-probe")
    else try run(init.gpa, init.io, parent, "native-probe");
    var output: [512]u8 = undefined;
    const line = try std.fmt.bufPrint(&output,
        "{{\"format\":\"{s}\",\"measurement\":\"{s}\",\"boundary\":\"{s}\",\"fixture_descriptor\":\"{s}\",\"create_ns\":{d},\"get_ns\":{d},\"delete_ns\":{d},\"verified\":{}}}\n",
        .{ report.format, report.measurement, report.boundary, report.fixture_descriptor, report.create_ns, report.get_ns, report.delete_ns, report.verified });
    try std.Io.File.stdout().writeStreamingAll(init.io, line);
}
