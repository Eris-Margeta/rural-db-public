//! Managed provider contract over real existing RSSL envelopes. The in-memory
//! owner is deliberately synthetic. This fixture establishes no key durability.
const std = @import("std");
const so = @import("security/sealed_object.zig");
const session = @import("security/sealed_session.zig");
const verify = @import("security/rotation_verify.zig");
const rlo = @import("storage/large_object.zig");
const t = @import("storage/transaction_types.zig");
const arena = @import("storage/arena.zig");
const e = std.testing;
const a = e.allocator;
const io = e.io;

const scope: t.Scope = .{ .store_id = @splat(1), .tenant_id = @splat(2), .domain_id = @splat(3) };
const before: so.KeyRef = .{ .id = @splat(30), .version = 1 };
const after: so.KeyRef = .{ .id = before.id, .version = 2 };
const writer: t.Id = @splat(31);
const reader: t.Id = @splat(32);
const stranger: t.Id = @splat(33);
const block = [_]u8{'a'} ** rlo.min_part_size;
const tail = "sealed tail";
const bodies = [_][]const u8{ &block, &block, tail };

const Policy = struct {
    current: t.Id,
    revoked: bool = false,

    fn access(self: *Policy) so.Access {
        return .{ .principal = self.current, .role = .trusted_endpoint, .context = self, .allow = allow };
    }

    fn allow(context: *anyopaque, req: so.Request) bool {
        const self: *const Policy = @ptrCast(@alignCast(context));
        return !self.revoked and std.meta.eql(self.current, req.principal);
    }
};

const Fault = enum { none, short, oversized, bad_magic, bad_version, bad_algorithm, bad_length, wrong_plaintext, revoke_provider, revoke_host, revoke_host_on_authorize };

const Service = struct {
    owners: [2]session.Session = @splat(.{}),
    objects: [2]so.Object = undefined,
    wrapper: so.KeyRef = before,
    policy: *Policy,
    fault: Fault = .none,
    revoked: bool = false,
    calls: usize = 0,
    opens: usize = 0,
    seals: usize = 0,

    fn init(self: *Service, root: t.Hash) !void {
        for (0..self.owners.len) |i| {
            errdefer for (self.owners[0..i]) |*owner| owner.close() catch unreachable;
            try self.owners[i].init(io);
            self.objects[i] = .{
                .scope = scope,
                .root = root,
                .generation = 7,
                .kind = .file,
                .class = .private,
                .representation = @splat(@intCast(10 + i)),
                .key = .{ .id = @splat(@intCast(20 + i)), .version = 1 },
                .part_size = rlo.min_part_size,
                .length = block.len * 2 + tail.len,
            };
        }
    }

    fn deinit(self: *Service) void {
        for (&self.owners) |*owner| owner.close() catch unreachable;
    }
};

const Endpoint = struct {
    service: *Service,
    principal: t.Id,
    permitted: [2]bool,
    may_seal: bool,

    fn key(self: *Endpoint, object: so.Object) so.ManagedKey {
        return .{
            .scope = object.scope,
            .reference = object.key,
            .wrapper = self.service.wrapper,
            .provider = .{ .context = self, .authorize = authorize, .open = open, .seal = if (self.may_seal) seal else null },
        };
    }

    fn admitted(self: *Endpoint, part: so.ManagedPart, operation: so.Operation) !*session.Session {
        const request = part.request;
        if (self.service.revoked or !std.meta.eql(request.principal, self.principal) or
            request.operation != operation or (operation == .seal and !self.may_seal)) return error.ProviderDenied;
        if (!std.meta.eql(part.wrapper, self.service.wrapper)) return error.StaleWrapper;
        if (request.index >= bodies.len) return error.ProviderDenied;
        const bytes = bodies[request.index];
        if (part.length != bytes.len or !std.meta.eql(part.address, arena.blake3Multihash(bytes))) return error.ProviderDenied;
        for (self.service.objects, 0..) |object, i| {
            if (self.permitted[i] and std.meta.eql(object, request.object)) return &self.service.owners[i];
        }
        return error.ProviderDenied;
    }

    fn authorize(context: *anyopaque, part: so.ManagedPart) !void {
        const self: *Endpoint = @ptrCast(@alignCast(context));
        self.service.calls += 1;
        _ = try self.admitted(part, part.request.operation);
        if (self.service.fault == .revoke_host_on_authorize) self.service.policy.revoked = true;
    }

    fn open(context: *anyopaque, part: so.ManagedPart, ciphertext: []const u8, out: []u8) !usize {
        const self: *Endpoint = @ptrCast(@alignCast(context));
        const owner = try self.admitted(part, .open);
        self.service.opens += 1;
        const plaintext = try owner.open(a, ciphertext, part.aad);
        defer {
            std.crypto.secureZero(u8, plaintext);
            a.rawFree(plaintext, .fromByteUnits(@alignOf(u8)), @returnAddress());
        }
        try e.expectEqual(out.len, plaintext.len);
        @memcpy(out, plaintext);
        switch (self.service.fault) {
            .short => return out.len - 1,
            .oversized => return out.len + 1,
            .wrong_plaintext => out[0] ^= 1,
            .revoke_provider => self.service.revoked = true,
            .revoke_host => self.service.policy.revoked = true,
            else => {},
        }
        return out.len;
    }

    fn seal(context: *anyopaque, part: so.ManagedPart, plaintext: []const u8, out: []u8) !usize {
        const self: *Endpoint = @ptrCast(@alignCast(context));
        const owner = try self.admitted(part, .seal);
        self.service.seals += 1;
        const ciphertext = try owner.seal(a, plaintext, part.aad);
        defer a.free(ciphertext);
        try e.expectEqual(out.len, ciphertext.len);
        @memcpy(out, ciphertext);
        switch (self.service.fault) {
            .short => return out.len - 1,
            .oversized => return out.len + 1,
            .bad_magic => out[0] ^= 1,
            .bad_version => out[4] ^= 1,
            .bad_algorithm => out[5] ^= 1,
            .bad_length => out[34] ^= 1,
            .revoke_provider => self.service.revoked = true,
            .revoke_host => self.service.policy.revoked = true,
            else => {},
        }
        return out.len;
    }
};

const Manifest = struct {
    buffer: [rlo.max_page_bytes]u8 = undefined,
    len: usize = 0,
    root: t.Hash = undefined,
    reads: usize = 0,

    fn init(self: *Manifest) !void {
        const bytes = try rlo.encode(&self.buffer, .{ .level = 0, .length = block.len * 2 + tail.len, .part_size = rlo.min_part_size }, &.{ arena.blake3Multihash(&block), arena.blake3Multihash(&block), arena.blake3Multihash(tail) }, .root);
        self.len = bytes.len;
        self.root = arena.blake3Multihash(bytes);
    }

    fn source(self: *Manifest) rlo.Source {
        return .{ .context = self, .readFn = fetch };
    }

    fn fetch(context: *anyopaque, hash: t.Hash, out: []u8) !usize {
        const self: *Manifest = @ptrCast(@alignCast(context));
        self.reads += 1;
        if (!std.meta.eql(hash, self.root)) return error.NotFound;
        @memcpy(out[0..self.len], self.buffer[0..self.len]);
        return self.len;
    }
};

const Sink = struct {
    expected: []const u8 = tail,
    calls: usize = 0,

    fn visitor(self: *Sink) so.Visitor {
        return .{ .context = self, .receive = receive };
    }

    fn receive(context: *anyopaque, bytes: []const u8) !void {
        const self: *Sink = @ptrCast(@alignCast(context));
        try e.expectEqualSlices(u8, self.expected, bytes);
        self.calls += 1;
    }
};

const Envelopes = struct {
    parts: [bodies.len][]u8 = undefined,
    initialized: usize = 0,
    reads: usize = 0,
    reverse: bool = false,
    missing: ?u64 = null,

    fn init(self: *Envelopes, policy: *Policy, owner: *Endpoint, manifest: *Manifest, object: so.Object) !void {
        errdefer self.deinit();
        for (bodies, 0..) |body, i| {
            self.parts[i] = try so.sealManagedPart(a, policy.access(), owner.key(object), manifest.source(), object, i, body);
            self.initialized += 1;
        }
    }

    fn deinit(self: *Envelopes) void {
        for (self.parts[0..self.initialized]) |part| a.free(part);
    }

    fn source(self: *Envelopes) verify.Source {
        self.reads = 0;
        return .{ .context = self, .read = read };
    }

    fn read(context: *anyopaque, index: u64, out: []u8) !usize {
        const self: *Envelopes = @ptrCast(@alignCast(context));
        self.reads += 1;
        if (index >= self.initialized or index == self.missing) return error.NotFound;
        const input = self.parts[if (self.reverse and index < 2) 1 - index else index];
        if (input.len != out.len) return error.InvalidPartLength;
        @memcpy(out, input);
        return input.len;
    }

    fn holderAddress(self: Envelopes) !t.Hash {
        var preimage: std.ArrayList(u8) = .empty;
        defer preimage.deinit(a);
        try preimage.appendSlice(a, "rural/rotation-ciphertext/1\x00\x03\x00\x00\x00\x00\x00\x00\x00");
        for (self.parts) |part| {
            var len: [4]u8 = undefined;
            std.mem.writeInt(u32, &len, @intCast(part.len), .little);
            try preimage.appendSlice(a, &len);
            try preimage.appendSlice(a, part);
        }
        return arena.blake3Multihash(preimage.items);
    }
};

test "RU-12 managed RSSL keeps existing bytes and binds recovery to the current wrapper and key" {
    var manifest: Manifest = .{};
    try manifest.init();
    var policy: Policy = .{ .current = writer };
    var service: Service = .{ .policy = &policy };
    try service.init(manifest.root);
    defer service.deinit();
    var sealing: Endpoint = .{ .service = &service, .principal = writer, .permitted = .{ true, true }, .may_seal = true };
    var recovery: Endpoint = .{ .service = &service, .principal = reader, .permitted = .{ true, false }, .may_seal = false };
    const object = service.objects[0];
    const other = service.objects[1];
    var envelopes: Envelopes = .{};
    try envelopes.init(&policy, &sealing, &manifest, object);
    defer envelopes.deinit();
    const legacy: so.LocalKey = .{ .scope = scope, .reference = object.key, .owner = &service.owners[0] };
    const sealed_legacy = try so.sealPart(a, policy.access(), legacy, manifest.source(), object, 2, tail);
    defer a.free(sealed_legacy);
    const sealed_other = try so.sealManagedPart(a, policy.access(), sealing.key(other), manifest.source(), other, 2, tail);
    defer a.free(sealed_other);
    const expected = try envelopes.holderAddress();

    policy.current = reader;
    var sink: Sink = .{};
    const earlier = recovery.key(object);
    try so.openManagedPart(a, policy.access(), earlier, manifest.source(), object, 2, sealed_legacy, sink.visitor());
    try so.openPart(a, policy.access(), legacy, manifest.source(), object, 2, envelopes.parts[2], sink.visitor());
    try e.expectEqual(2, sink.calls);
    try e.expectError(error.ProviderDenied, so.openManagedPart(a, policy.access(), recovery.key(other), manifest.source(), other, 2, sealed_other, sink.visitor()));

    service.wrapper = after;
    try e.expectError(error.StaleWrapper, so.openManagedPart(a, policy.access(), earlier, manifest.source(), object, 2, sealed_legacy, sink.visitor()));
    const current = recovery.key(object);
    try so.openManagedPart(a, policy.access(), current, manifest.source(), object, 2, envelopes.parts[2], sink.visitor());
    try e.expectEqual(3, sink.calls);
    try verify.verifyManaged(a, policy.access(), current, manifest.source(), object, envelopes.source(), expected);
    try e.expectEqual(bodies.len, envelopes.reads);
    try e.expectError(error.StaleWrapper, verify.verifyManaged(a, policy.access(), earlier, manifest.source(), object, envelopes.source(), expected));
    try e.expectError(error.AddressMismatch, verify.verifyManaged(a, policy.access(), current, manifest.source(), object, envelopes.source(), arena.blake3Multihash("wrong holder")));
    envelopes.reverse = true;
    try e.expectError(error.AuthenticationFailed, verify.verifyManaged(a, policy.access(), current, manifest.source(), object, envelopes.source(), expected));
    envelopes.reverse = false;
    envelopes.missing = 2;
    try e.expectError(error.NotFound, verify.verifyManaged(a, policy.access(), current, manifest.source(), object, envelopes.source(), expected));
}

test "RU-12 managed RSSL checks keeper, real principal, exact context, and live authorization" {
    var manifest: Manifest = .{};
    try manifest.init();
    var policy: Policy = .{ .current = writer };
    var service: Service = .{ .policy = &policy };
    try service.init(manifest.root);
    defer service.deinit();
    var sealing: Endpoint = .{ .service = &service, .principal = writer, .permitted = .{ true, false }, .may_seal = true };
    var recovery: Endpoint = .{ .service = &service, .principal = reader, .permitted = .{ true, false }, .may_seal = false };
    const object = service.objects[0];
    const ciphertext = try so.sealManagedPart(a, policy.access(), sealing.key(object), manifest.source(), object, 2, tail);
    defer a.free(ciphertext);
    var sink: Sink = .{};
    const key = recovery.key(object);
    policy.current = reader;
    var blind = policy.access();
    blind.role = .blind_holder;
    const before_reads = manifest.reads;
    const before_calls = service.calls;
    try e.expectError(error.AccessDenied, so.openManagedPart(a, blind, key, manifest.source(), object, 2, ciphertext, sink.visitor()));
    try e.expectError(error.AccessDenied, so.sealManagedPart(a, policy.access(), key, manifest.source(), object, 2, tail));
    var exposed = key;
    exposed.provider.seal = Endpoint.seal;
    try e.expectError(error.ProviderDenied, so.sealManagedPart(a, policy.access(), exposed, manifest.source(), object, 2, tail));
    try e.expectEqual(before_reads + 1, manifest.reads);
    try e.expectEqual(before_calls + 1, service.calls);
    try e.expectEqual(1, service.seals);

    policy.current = stranger;
    try e.expectError(error.ProviderDenied, so.openManagedPart(a, policy.access(), key, manifest.source(), object, 2, ciphertext, sink.visitor()));
    policy.current = reader;
    var changed = object;
    changed.scope.tenant_id[0] ^= 1;
    try e.expectError(error.KeyUnavailable, so.openManagedPart(a, policy.access(), key, manifest.source(), changed, 2, ciphertext, sink.visitor()));
    var cross_scope = key;
    cross_scope.scope = changed.scope;
    try e.expectError(error.ProviderDenied, so.openManagedPart(a, policy.access(), cross_scope, manifest.source(), changed, 2, ciphertext, sink.visitor()));
    changed = object;
    changed.key.version += 1;
    var stale_key = key;
    stale_key.reference = changed.key;
    try e.expectError(error.ProviderDenied, so.openManagedPart(a, policy.access(), stale_key, manifest.source(), changed, 2, ciphertext, sink.visitor()));
    // The independent service can authorize a different object class. Its
    // approval cannot make the prior class's RSSL tag authenticate the new one.
    changed = object;
    changed.class = .scoped;
    service.objects[0] = changed;
    try e.expectError(error.AuthenticationFailed, so.openManagedPart(a, policy.access(), key, manifest.source(), changed, 2, ciphertext, sink.visitor()));
    service.objects[0] = object;

    const mutated = try a.dupe(u8, ciphertext);
    defer a.free(mutated);
    mutated[session.header_bytes] ^= 1;
    try e.expectError(error.AuthenticationFailed, so.openManagedPart(a, policy.access(), key, manifest.source(), object, 2, mutated, sink.visitor()));
    policy.revoked = true;
    try e.expectError(error.AccessDenied, so.openManagedPart(a, policy.access(), key, manifest.source(), object, 2, ciphertext, sink.visitor()));
    policy.revoked = false;
    service.revoked = true;
    try e.expectError(error.ProviderDenied, so.openManagedPart(a, policy.access(), key, manifest.source(), object, 2, ciphertext, sink.visitor()));
    service.revoked = false;
    service.fault = .revoke_host_on_authorize;
    const opens = service.opens;
    try e.expectError(error.AccessDenied, so.openManagedPart(a, policy.access(), key, manifest.source(), object, 2, ciphertext, sink.visitor()));
    try e.expectEqual(opens, service.opens);
    policy.revoked = false;
    service.fault = .revoke_provider;
    try e.expectError(error.ProviderDenied, so.openManagedPart(a, policy.access(), key, manifest.source(), object, 2, ciphertext, sink.visitor()));
    service.revoked = false;
    service.fault = .revoke_host;
    try e.expectError(error.AccessDenied, so.openManagedPart(a, policy.access(), key, manifest.source(), object, 2, ciphertext, sink.visitor()));
    try e.expectEqual(0, sink.calls);
}

test "RU-12 managed RSSL rejects malformed provider results and wrong plaintext before delivery" {
    var manifest: Manifest = .{};
    try manifest.init();
    var policy: Policy = .{ .current = writer };
    var service: Service = .{ .policy = &policy };
    try service.init(manifest.root);
    defer service.deinit();
    var endpoint: Endpoint = .{ .service = &service, .principal = writer, .permitted = .{ true, false }, .may_seal = true };
    const object = service.objects[0];
    const key = endpoint.key(object);
    const ciphertext = try so.sealManagedPart(a, policy.access(), key, manifest.source(), object, 2, tail);
    defer a.free(ciphertext);
    const seals = service.seals;
    try e.expectError(error.AddressMismatch, so.sealManagedPart(a, policy.access(), key, manifest.source(), object, 2, "wrong bytes"));
    try e.expectEqual(seals, service.seals);
    const bad_seal = [_]struct { fault: Fault, err: anyerror }{
        .{ .fault = .short, .err = error.InvalidPartLength },
        .{ .fault = .oversized, .err = error.InvalidPartLength },
        .{ .fault = .bad_magic, .err = error.InvalidEnvelope },
        .{ .fault = .bad_version, .err = error.UnsupportedVersion },
        .{ .fault = .bad_algorithm, .err = error.UnsupportedAlgorithm },
        .{ .fault = .bad_length, .err = error.InvalidEnvelope },
        .{ .fault = .revoke_provider, .err = error.ProviderDenied },
        .{ .fault = .revoke_host, .err = error.AccessDenied },
    };
    for (bad_seal) |example| {
        service.fault = example.fault;
        const result = so.sealManagedPart(a, policy.access(), key, manifest.source(), object, 2, tail);
        defer if (result) |unexpected| a.free(unexpected) else |_| {};
        try e.expectError(example.err, result);
        service.revoked = false;
        policy.revoked = false;
    }
    var sink: Sink = .{};
    service.fault = .short;
    try e.expectError(error.InvalidPartLength, so.openManagedPart(a, policy.access(), key, manifest.source(), object, 2, ciphertext, sink.visitor()));
    service.fault = .oversized;
    try e.expectError(error.InvalidPartLength, so.openManagedPart(a, policy.access(), key, manifest.source(), object, 2, ciphertext, sink.visitor()));
    service.fault = .wrong_plaintext;
    try e.expectError(error.AddressMismatch, so.openManagedPart(a, policy.access(), key, manifest.source(), object, 2, ciphertext, sink.visitor()));
    const calls = service.calls;
    ciphertext[0] ^= 1;
    try e.expectError(error.InvalidEnvelope, so.openManagedPart(a, policy.access(), key, manifest.source(), object, 2, ciphertext, sink.visitor()));
    try e.expectEqual(calls, service.calls);
    try e.expectEqual(0, sink.calls);
}
