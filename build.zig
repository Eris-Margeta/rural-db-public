const std = @import("std");

pub fn build(b: *std.Build) void {
    const target = b.standardTargetOptions(.{});
    const optimize = b.option(std.builtin.OptimizeMode, "optimize", "Build mode (default: ReleaseSafe)") orelse .ReleaseSafe;
    const rural = b.addModule("rural", .{
        .root_source_file = b.path("src/root.zig"),
        .target = target,
        .optimize = optimize,
    });

    const grove_options = b.addOptions();
    grove_options.addOption(bool, "grove_v1", true);
    const abi = b.createModule(.{
        .root_source_file = b.path("src/grove_abi.zig"),
        .target = target,
        .optimize = optimize,
        .link_libc = true,
        .pic = true,
    });
    abi.addOptions("grove_build", grove_options);
    const library = b.addLibrary(.{ .name = "rural", .linkage = .static, .root_module = abi });
    library.bundle_compiler_rt = true;
    b.installArtifact(library);
    b.getInstallStep().dependOn(&b.addInstallLibFile(library.getEmittedBin(), "librural_grove.a").step);
    b.installFile("include/rural.h", "include/rural.h");
    b.installFile("include/rural_grove.h", "include/rural_grove.h");

    const service_options = b.addOptions();
    const Allocator = enum { libc, smp, debug };
    const use_libc = target.result.os.tag.isDarwin() or target.result.isGnuLibC();
    service_options.addOption(Allocator, "allocator", if (optimize == .Debug) .debug else if (use_libc) .libc else .smp);
    service_options.addOption([]const u8, "product_version", std.mem.trim(u8, @embedFile("VERSION"), &std.ascii.whitespace));
    const service = b.addExecutable(.{ .name = "rural", .root_module = b.createModule(.{
        .root_source_file = b.path("src/main.zig"),
        .target = target,
        .optimize = optimize,
        .link_libc = optimize != .Debug and use_libc,
    }) });
    service.root_module.addOptions("build_options", service_options);
    b.installArtifact(service);

    const format = b.createModule(.{ .root_source_file = b.path("src/storage/grove_format.zig"), .target = target, .optimize = optimize });
    const maintenance = b.createModule(.{ .root_source_file = b.path("src/storage/grove_maintenance.zig"), .target = target, .optimize = optimize });
    const fsck = b.addExecutable(.{ .name = "rural-grove-fsck", .root_module = b.createModule(.{
        .root_source_file = b.path("tools/grove/fsck.zig"),
        .target = target,
        .optimize = optimize,
        .imports = &.{
            .{ .name = "grove_format", .module = format },
            .{ .name = "grove_maintenance", .module = maintenance },
        },
    }) });
    b.installArtifact(fsck);

    const hello = b.addExecutable(.{ .name = "rural-hello", .root_module = b.createModule(.{
        .target = target,
        .optimize = optimize,
        .link_libc = true,
    }) });
    hello.root_module.addIncludePath(b.path("include"));
    hello.root_module.addCSourceFile(.{
        .file = b.path("examples/hello.c"),
        .flags = &.{ "-std=c11", "-Wall", "-Wextra", "-Werror" },
    });
    hello.root_module.linkLibrary(library);
    b.step("example", "Build the embedded C example").dependOn(&b.addInstallArtifact(hello, .{}).step);

    const tests = b.step("test", "Run the public native tests");
    const abi_tests = b.step("test-abi", "Run the C ABI regression tests");
    addTest(b, abi_tests, "c-abi", abi, &.{"C ABI"});
    tests.dependOn(abi_tests);

    const core = b.step("test-core", "Test the embedded key-value store and vector search");
    addTest(b, core, "kv", rural, &.{"kv "});
    const vector = b.createModule(.{
        .root_source_file = b.path("tests/csm_vector_tests.zig"),
        .target = target,
        .optimize = optimize,
        .imports = &.{.{ .name = "rural", .module = rural }},
    });
    addTest(b, core, "vector", vector, &.{});
    tests.dependOn(core);

    const native_test = b.createModule(.{
        .root_source_file = b.path("src/inline_all_test.zig"),
        .target = target,
        .optimize = optimize,
        .link_libc = true,
    });
    native_test.addOptions("grove_build", grove_options);
    const storage = b.step("test-storage", "Test transaction publication, recovery and crash cuts");
    addTest(b, storage, "storage", native_test, &.{ "transaction cut", "transaction certified" });
    const process = b.step("test-transaction-process", "Recover abrupt writer exits and lost replies");
    const process_test = b.createModule(.{
        .root_source_file = b.path("src/transaction_process_test.zig"),
        .target = target,
        .optimize = optimize,
        .link_libc = true,
    });
    addTest(b, process, "crash-recovery", process_test, &.{"transaction process "});
    storage.dependOn(process);
    tests.dependOn(storage);

    const distributed = b.step("test-distributed", "Test supervised majority decisions and verified peer transfers");
    addTest(b, distributed, "distributed", native_test, &.{ "transaction majority ", "RU-09 import ", "RLO1 transfer " });
    tests.dependOn(distributed);

    const streaming = b.step("test-streaming", "Test multipart uploads, pinned ranges and streamed recovery");
    addTest(b, streaming, "streaming", native_test, &.{ "RLO1 upload ", "RLO1 range pin ", "transaction streaming " });
    tests.dependOn(streaming);

    const service_tests = b.step("test-service", "Test documents, queries, branches and service admission");
    for ([_][]const u8{ "documents", "query_graph", "branches", "service" }) |name| {
        const test_module = b.createModule(.{
            .root_source_file = b.path(b.fmt("tests/prototype/{s}.zig", .{name})),
            .target = target,
            .optimize = optimize,
            .imports = &.{.{ .name = "rural", .module = rural }},
        });
        addTest(b, service_tests, name, test_module, &.{});
    }
    tests.dependOn(service_tests);

    const recovery = b.createModule(.{
        .root_source_file = b.path("tests/prototype/streaming_recovery.zig"),
        .target = target,
        .optimize = optimize,
        .imports = &.{.{ .name = "rural", .module = rural }},
    });
    // Zig 0.16's Darwin renamePreserve uses hard links, which cannot publish directories.
    const recovery_filters: []const []const u8 = if (target.result.os.tag == .linux) &.{} else &.{
        "full journal open admits",
        "actual full recovery owns",
        "streamed inspection preserves",
        "full recovery retains",
        "full frame reader cancellation",
    };
    addTest(b, streaming, "streamed-recovery", recovery, recovery_filters);

    const video_fixture = b.addExecutable(.{ .name = "rural-media-fixture", .root_module = b.createModule(.{
        .root_source_file = b.path("src/transaction_media_fixture.zig"),
        .target = target,
        .optimize = optimize,
        .link_libc = true,
    }) });
    const media_frames = b.addSystemCommand(&.{ "python3", "-BI" });
    media_frames.addFileArg(b.path("tests/media/stream.py"));
    media_frames.addArtifactArg(video_fixture);
    b.step("test-media-frames", "Compare simultaneous RLO1 video seeks with FFmpeg").dependOn(&media_frames.step);

    const native_models = b.step("test-trinity-native", "Check native behavior against model predictions");
    addTest(b, native_models, "native-models", native_test, &.{"Bend2"});
    for ([_][2][]const u8{
        .{ "abi16", "src/u1203_trinity_abi16_test.zig" },
        .{ "abi17", "src/u1203_trinity_abi17_test.zig" },
        .{ "rs08", "src/u1204_trinity_rs08_test.zig" },
    }) |model| {
        const model_test = b.createModule(.{
            .root_source_file = b.path(model[1]),
            .target = target,
            .optimize = optimize,
            .link_libc = true,
            .pic = true,
        });
        model_test.addOptions("grove_build", grove_options);
        const step = b.step(b.fmt("test-trinity-{s}", .{model[0]}), "Check native ABI model predictions");
        addTest(b, step, model[0], model_test, &.{});
    }

    const transaction_options = b.addOptions();
    transaction_options.addOption(bool, "grove_v1", true);
    transaction_options.addOption(bool, "transactions", true);
    const transaction_abi = b.createModule(.{
        .root_source_file = b.path("src/grove_abi.zig"),
        .target = target,
        .optimize = optimize,
        .link_libc = true,
        .pic = true,
        .strip = true,
    });
    transaction_abi.addOptions("grove_build", transaction_options);
    const transaction_library = b.addLibrary(.{ .name = "rural", .linkage = .static, .root_module = transaction_abi });
    transaction_library.bundle_compiler_rt = true;
    const kit = b.step("test-transaction-kit", "Install the experimental transaction test library and headers");
    kit.dependOn(&b.addInstallArtifact(transaction_library, .{}).step);
    kit.dependOn(&b.addInstallLibFile(transaction_library.getEmittedBin(), "librural_grove.a").step);
    for ([_][]const u8{ "rural.h", "rural_grove.h", "rural_transactions.h" }) |header| {
        const path = b.fmt("include/{s}", .{header});
        kit.dependOn(&b.addInstallFile(b.path(path), path).step);
    }

    const socket = b.step("test-transaction-socket", "Check socket recovery through a C consumer");
    const socket_test = b.createModule(.{
        .root_source_file = b.path("src/transaction_socket_abi_test.zig"),
        .target = target,
        .optimize = optimize,
        .link_libc = true,
    });
    socket_test.addOptions("grove_build", transaction_options);
    socket_test.addIncludePath(b.path("include"));
    socket_test.addCSourceFile(.{
        .file = b.path("tests/transactions/client.c"),
        .flags = &.{ "-std=c11", "-Wall", "-Wextra", "-Werror", "-DRURAL_TX_SOCKET_TEST=1" },
    });
    addTest(b, socket, "transaction-socket", socket_test, &.{"transaction socket ABI"});
}

fn addTest(b: *std.Build, step: *std.Build.Step, name: []const u8, root: *std.Build.Module, filters: []const []const u8) void {
    const run = b.addRunArtifact(b.addTest(.{ .name = name, .root_module = root, .filters = filters }));
    step.dependOn(&run.step);
}
