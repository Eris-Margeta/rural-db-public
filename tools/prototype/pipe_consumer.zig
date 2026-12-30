//! Run only under a supervisor with a fresh private working directory.
//! Compile as an ordinary consumer so that test-only approval is unavailable.
const std = @import("std");
const rural = @import("rural");
const dev = rural.experimental_pipe;
const pipe = dev.adapter;
const tx = rural.transactions;

fn identity(seed: u8) !dev.Identity {
    return .{
        .dh = try std.crypto.dh.X25519.KeyPair.generateDeterministic(@splat(seed)),
        .kem = try std.crypto.kem.ml_kem.MLKem768.KeyPair.generateDeterministic(@splat(seed + 1)),
    };
}

fn fixtureApproval(_: *anyopaque, _: *const pipe.Route, _: rural.peer_frames.Role) !bool {
    return error.TestHookCalled;
}

fn noApproval(ctx: *anyopaque, _: *const pipe.Route, _: rural.peer_frames.Role) !?dev.declaration.Observation {
    const count: *u32 = @ptrCast(@alignCast(ctx));
    count.* += 1;
    return null;
}

fn classify(_: *anyopaque, _: rural.peer_session.AuthenticatedChannel, _: dev.Direction, _: rural.peer_frames.Fragment) !dev.declaration.Flow {
    return error.UnexpectedFragment;
}

fn denied(host: *const pipe.Host, io: std.Io, expected: anyerror) !void {
    var dial = host.begin(io) catch |err| {
        if (err != expected) return err;
        return;
    };
    defer dial.deinit();
    return error.UnexpectedAdmission;
}

pub fn main(init: std.process.Init) !void {
    if (@import("builtin").is_test) @compileError("requires a non-test consumer");
    const config: tx.Config = .{ .scope = .{ .store_id = @splat(1), .tenant_id = @splat(2), .domain_id = @splat(3) }, .epoch = 7, .authority = @splat(4), .max_replies = 2 };
    const access: tx.Access = .{ .scope = config.scope, .epoch = config.epoch, .authority = config.authority, .client = @splat(5), .read = true, .write = true, .maintain = true };
    const cwd = std.Io.Dir.cwd();
    try tx.create(init.gpa, init.io, cwd, "pipe-consumer", config, &.{});
    var store = try tx.open(init.gpa, init.io, cwd, "pipe-consumer", config);
    defer store.close();
    var one = try identity(11);
    defer one.deinit();
    var two = try identity(29);
    defer two.deinit();
    const route: pipe.Route = .{
        .store = config.scope.store_id,
        .declaration = @splat(18),
        .suite = .chacha20_poly1305,
        .mode = .tcp,
        .witness_epoch = 345,
        .initiator = .{ .device = .{ .node = try rural.peer_session.Name.init("one"), .machine = @splat(1), .key = @splat(2) }, .key = one.public() },
        .responder = .{ .device = .{ .node = try rural.peer_session.Name.init("two"), .machine = @splat(3), .key = @splat(4) }, .key = two.public() },
    };
    const journal: dev.Journal = .{ .store = &store, .local = one.dh.public_key, .access = access };
    var calls: u32 = 0;
    const legacy: pipe.Host = .{ .route = route, .local = &one, .journal = journal, .context = &calls, .approve = fixtureApproval };
    try denied(&legacy, init.io, error.DeclarationRequired);
    var gate: dev.declaration.Gate = .{ .context = &calls, .resolve = noApproval };
    var accounting = access;
    accounting.client = @splat(6);
    var meter: dev.Meter = .{ .store = &store, .local = journal.local, .access = accounting, .declaration = route.declaration, .limit = 4096 };
    const traffic: pipe.Traffic = .{ .gate = &gate, .meter = &meter, .context = &calls, .classify = classify };
    const host = pipe.Host.declared(route, &one, journal, &traffic);
    try denied(&host, init.io, error.UnapprovedPipe);
    if (calls != 1 or (try store.describe(access, .{ .scope = access.scope })).generation != 0) return error.UnexpectedEffect;
    std.debug.print("RU-08 non-test approval guard PASS\n", .{});
}
