//! Disposable software custody provider for RU-12 tests. Use fresh private
//! directories outside the application store. Owner methods are serialized
//! by the test and the owner must stay at the same address.
const std = @import("std");
const builtin = @import("builtin");
const so = @import("security/sealed_object.zig");
const arena = @import("storage/arena.zig");
const rlo = @import("storage/large_object.zig");
const Aead = std.crypto.aead.chacha_poly.ChaCha20Poly1305;
const Io = std.Io;

comptime {
    if (!builtin.is_test) @compileError("managed custody fixture is test-only");
}

pub const provider_key_filename = "ru12-provider-key";
pub const capsule_filename = "ru12-capsule";
const capsule_magic = "RUCAPS1\x00";
const capsule_label = "RURAL RU12 fixture capsule v1\x00";
const part_label = "RURAL RLO1 sealed part\x00";
const rssl_magic = "RSSL";
const rssl_header_len = 38;
const rssl_overhead = rssl_header_len + Aead.tag_length;
const epoch_len = 16;
const material_len = Aead.key_length + epoch_len;
const object_identity_len = 2 + 48 + 34 + 8 + 2 + 16 + 32 + 8 + 4 + 8;
const capsule_aad_len = capsule_label.len + object_identity_len + 32 + 8 + 16;
const part_aad_len = part_label.len + object_identity_len + 8 + 4 + 34;
const nonce_end = capsule_magic.len + Aead.nonce_length;
const material_end = nonce_end + material_len;
const capsule_len = material_end + Aead.tag_length;

const Binding = struct {
    object: so.Object,
    wrapper: so.KeyRef,
    principal: [16]u8,
};

const State = enum { unused, closed, provisioned, recovered };

pub const Owner = struct {
    address: usize = 0,
    state: State = .unused,
    binding: ?Binding = null,
    material: [material_len]u8 = @splat(0),
    next_index: u64 = 0,

    /// Provisions a fresh data key and RSSL epoch. Each custodian gets its
    /// own independently generated wrapping key and a distinct capsule.
    pub fn provision(self: *Owner, io: Io, dirs: [2]Io.Dir, object: so.Object, wrapper: so.KeyRef, principal: [16]u8) !void {
        const binding: Binding = .{ .object = object, .wrapper = wrapper, .principal = principal };
        try self.begin(binding);
        errdefer self.close();
        const first = try privateDirectory(io, dirs[0]);
        const second = try privateDirectory(io, dirs[1]);
        if (first.inode == second.inode) return error.CustodiansNotIndependent;
        for (dirs) |dir| try requireFreshDirectory(io, dir);
        try io.randomSecure(&self.material);
        try writeCustodian(io, dirs[0], binding, &self.material);
        errdefer removeCustodian(io, dirs[0]);
        try writeCustodian(io, dirs[1], binding, &self.material);
        self.state = .provisioned;
    }

    /// The returned capability borrows the owner and expires when it closes.
    /// Durable recovery never restores or admits a sealing counter.
    pub fn key(self: *Owner) so.ManagedKey {
        const denied: so.KeyRef = .{ .id = @splat(0), .version = 0 };
        return .{
            .scope = if (self.binding) |binding| binding.object.scope else std.mem.zeroes(@FieldType(so.Object, "scope")),
            .reference = if (self.binding) |binding| binding.object.key else denied,
            .wrapper = if (self.binding) |binding| binding.wrapper else denied,
            .provider = .{
                .context = self,
                .authorize = authorize,
                .open = openManaged,
                .seal = if (self.address == @intFromPtr(self) and self.state == .provisioned) sealManaged else null,
            },
        };
    }

    /// Irreversibly invalidates a capability issued at this owner address.
    /// A recovery attempt uses a new default owner.
    pub fn close(self: *Owner) void {
        std.crypto.secureZero(u8, &self.material);
        self.address = @intFromPtr(self);
        self.state = .closed;
    }

    pub fn recover(self: *Owner, io: Io, dir: Io.Dir, object: so.Object, wrapper: so.KeyRef, principal: [16]u8) !void {
        const binding: Binding = .{ .object = object, .wrapper = wrapper, .principal = principal };
        try self.begin(binding);
        errdefer self.close();
        _ = try privateDirectory(io, dir);
        var wrapping_secret: [Aead.key_length]u8 = @splat(0);
        defer std.crypto.secureZero(u8, &wrapping_secret);
        try readPrivate(io, dir, provider_key_filename, &wrapping_secret);
        var capsule: [capsule_len]u8 = undefined;
        try readPrivate(io, dir, capsule_filename, &capsule);
        if (!std.mem.eql(u8, capsule[0..capsule_magic.len], capsule_magic)) return error.InvalidCapsule;
        try Aead.decrypt(
            &self.material,
            capsule[nonce_end..material_end],
            capsule[material_end..].*,
            &capsuleAad(binding),
            capsule[capsule_magic.len..nonce_end].*,
            wrapping_secret,
        );
        self.state = .recovered;
    }

    fn begin(self: *Owner, binding: Binding) !void {
        if (self.address != 0 and self.address != @intFromPtr(self)) return error.OwnerMoved;
        if (self.state != .unused or self.address != 0) return error.AlreadyInitialized;
        self.address = @intFromPtr(self);
        // An unsuccessful attempt is unusable, even if it provisioned part of
        // a capsule or authenticated none of the recovered material.
        self.state = .closed;
        try validateBinding(binding);
        self.binding = binding;
    }

    fn check(self: *const Owner, part: so.ManagedPart, operation: so.Operation) !void {
        if (self.address != @intFromPtr(self) or (self.state != .provisioned and self.state != .recovered))
            return error.AccessDenied;
        const binding = self.binding orelse return error.AccessDenied;
        if (part.request.operation != operation or (operation == .seal and self.state != .provisioned) or
            !std.meta.eql(part.request.principal, binding.principal) or
            !std.meta.eql(binding.object, part.request.object) or !std.meta.eql(binding.wrapper, part.wrapper))
            return error.AccessDenied;
        const index = part.request.index;
        const object = binding.object;
        if (object.length == 0 or index > (object.length - 1) / object.part_size) return error.InvalidPartLength;
        const expected = @min(object.part_size, object.length - index * object.part_size);
        if (part.length != expected or !validAddress(part.address)) return error.InvalidPartLength;
        if (!std.mem.eql(u8, part.aad, &partAad(part))) return error.AccessDenied;
    }

    fn authorize(context: *anyopaque, part: so.ManagedPart) !void {
        const self: *const Owner = @ptrCast(@alignCast(context));
        try self.check(part, part.request.operation);
    }

    fn sealManaged(context: *anyopaque, part: so.ManagedPart, plaintext: []const u8, envelope: []u8) !usize {
        const self: *Owner = @ptrCast(@alignCast(context));
        try self.check(part, .seal);
        try verifyPlaintext(part, plaintext);
        if (envelope.len != plaintext.len + rssl_overhead) return error.InvalidPartLength;
        if (part.request.index != self.next_index) return error.NonceOutOfOrder;
        self.next_index += 1;

        envelope[0..4].* = rssl_magic.*;
        envelope[4..6].* = .{ 1, 1 };
        envelope[6..22].* = self.material[Aead.key_length..].*;
        std.mem.writeInt(u96, envelope[22..34], part.request.index, .little);
        std.mem.writeInt(u32, envelope[34..38], part.length, .little);
        const aad = envelope[0..rssl_header_len].* ++ partAad(part);
        const tag_start = rssl_header_len + plaintext.len;
        Aead.encrypt(
            envelope[rssl_header_len..tag_start],
            envelope[tag_start..][0..Aead.tag_length],
            plaintext,
            &aad,
            envelope[22..34].*,
            self.material[0..Aead.key_length].*,
        );
        return envelope.len;
    }

    fn openManaged(context: *anyopaque, part: so.ManagedPart, envelope: []const u8, plaintext: []u8) !usize {
        const self: *const Owner = @ptrCast(@alignCast(context));
        try self.check(part, .open);
        if (plaintext.len != part.length or envelope.len != plaintext.len + rssl_overhead) return error.InvalidPartLength;
        if (!std.mem.eql(u8, envelope[0..4], rssl_magic) or !std.mem.eql(u8, envelope[4..6], &.{ 1, 1 }) or
            std.mem.readInt(u32, envelope[34..38], .little) != part.length) return error.InvalidEnvelope;
        if (!std.mem.eql(u8, envelope[6..22], self.material[Aead.key_length..]) or
            std.mem.readInt(u96, envelope[22..34], .little) != part.request.index) return error.AuthenticationFailed;

        errdefer std.crypto.secureZero(u8, plaintext);
        const aad = envelope[0..rssl_header_len].* ++ partAad(part);
        const tag_start = rssl_header_len + plaintext.len;
        try Aead.decrypt(
            plaintext,
            envelope[rssl_header_len..tag_start],
            envelope[tag_start..][0..Aead.tag_length].*,
            &aad,
            envelope[22..34].*,
            self.material[0..Aead.key_length].*,
        );
        try verifyPlaintext(part, plaintext);
        return plaintext.len;
    }
};

fn validAddress(address: [34]u8) bool {
    return address[0] == 0x1e and address[1] == 0x20;
}

fn verifyPlaintext(part: so.ManagedPart, plaintext: []const u8) !void {
    if (plaintext.len != part.length) return error.InvalidPartLength;
    if (!std.meta.eql(part.address, arena.blake3Multihash(plaintext))) return error.AddressMismatch;
}

fn validateBinding(binding: Binding) !void {
    const object = binding.object;
    if (object.format != so.version or !validAddress(object.root) or object.generation == 0 or
        object.part_size > so.max_part_size or object.key.version == 0 or binding.wrapper.version == 0)
        return error.InvalidObject;
    _ = try rlo.rootLevel(object.part_size, object.length);
    for ([_][]const u8{
        &object.scope.store_id, &object.scope.tenant_id, &object.scope.domain_id, &object.representation,
        &object.key.id,         &binding.wrapper.id,     &binding.principal,
    }) |bytes| {
        if (std.mem.allEqual(u8, bytes, 0)) return error.InvalidObject;
    }
}

fn number(comptime T: type, value: T) [@sizeOf(T)]u8 {
    var bytes: [@sizeOf(T)]u8 = undefined;
    std.mem.writeInt(T, &bytes, value, .big);
    return bytes;
}

fn objectIdentity(object: so.Object) [object_identity_len]u8 {
    return number(u16, object.format) ++ object.scope.store_id ++ object.scope.tenant_id ++ object.scope.domain_id ++
        object.root ++ number(u64, object.generation) ++ [_]u8{ @intFromEnum(object.kind), @intFromEnum(object.class) } ++
        object.representation ++ object.key.id ++ number(u64, object.key.version) ++ number(u32, object.part_size) ++
        number(u64, object.length);
}

fn capsuleAad(binding: Binding) [capsule_aad_len]u8 {
    return capsule_label.* ++ objectIdentity(binding.object) ++ binding.wrapper.id ++ number(u64, binding.wrapper.version) ++ binding.principal;
}

fn partAad(part: so.ManagedPart) [part_aad_len]u8 {
    return part_label.* ++ objectIdentity(part.request.object) ++ number(u64, part.request.index) ++ number(u32, part.length) ++ part.address;
}

fn privateDirectory(io: Io, dir: Io.Dir) !Io.Dir.Stat {
    const stat = try dir.stat(io);
    if (stat.kind != .directory or stat.permissions.toMode() & 0o077 != 0) return error.UnsafeProviderDirectory;
    return stat;
}

fn requireFreshDirectory(io: Io, dir: Io.Dir) !void {
    const readable = try dir.openDir(io, ".", .{ .iterate = true, .follow_symlinks = false });
    defer readable.close(io);
    var entries = readable.iterate();
    if (try entries.next(io) != null) return error.ProviderDirectoryNotEmpty;
}

fn syncDir(io: Io, dir: Io.Dir) !void {
    const file = try dir.openFile(io, ".", .{ .allow_directory = true, .follow_symlinks = false });
    defer file.close(io);
    try file.sync(io);
}

fn writePrivate(io: Io, dir: Io.Dir, name: []const u8, bytes: []const u8) !void {
    const file = try dir.createFile(io, name, .{ .exclusive = true, .permissions = .fromMode(0o600) });
    errdefer dir.deleteFile(io, name) catch {};
    defer file.close(io);
    try file.writePositionalAll(io, bytes, 0);
    try file.sync(io);
}

fn privateFile(stat: Io.File.Stat, length: usize) bool {
    return stat.kind == .file and stat.nlink == 1 and stat.size == length and stat.permissions.toMode() & 0o177 == 0;
}

fn readPrivate(io: Io, dir: Io.Dir, name: []const u8, out: []u8) !void {
    const entry = try dir.statFile(io, name, .{ .follow_symlinks = false });
    if (!privateFile(entry, out.len)) return error.UnsafeProviderFile;
    const file = try dir.openFile(io, name, .{ .allow_directory = false, .follow_symlinks = false });
    defer file.close(io);
    const stat = try file.stat(io);
    if (!privateFile(stat, out.len) or stat.inode != entry.inode) return error.UnsafeProviderFile;
    if (try file.readPositionalAll(io, out, 0) != out.len) return error.UnsafeProviderFile;
    var extra: [1]u8 = @splat(0);
    defer std.crypto.secureZero(u8, &extra);
    if (try file.readPositionalAll(io, &extra, out.len) != 0) return error.UnsafeProviderFile;
}

fn writeCustodian(io: Io, dir: Io.Dir, binding: Binding, material: *const [material_len]u8) !void {
    var wrapping_secret: [Aead.key_length]u8 = @splat(0);
    defer std.crypto.secureZero(u8, &wrapping_secret);
    try io.randomSecure(&wrapping_secret);
    var capsule: [capsule_len]u8 = undefined;
    capsule[0..capsule_magic.len].* = capsule_magic.*;
    try io.randomSecure(capsule[capsule_magic.len..nonce_end]);
    Aead.encrypt(
        capsule[nonce_end..material_end],
        capsule[material_end..][0..Aead.tag_length],
        material,
        &capsuleAad(binding),
        capsule[capsule_magic.len..nonce_end].*,
        wrapping_secret,
    );
    try writePrivate(io, dir, provider_key_filename, &wrapping_secret);
    errdefer dir.deleteFile(io, provider_key_filename) catch {};
    try writePrivate(io, dir, capsule_filename, &capsule);
    errdefer dir.deleteFile(io, capsule_filename) catch {};
    try syncDir(io, dir);
}

fn removeCustodian(io: Io, dir: Io.Dir) void {
    dir.deleteFile(io, capsule_filename) catch {};
    dir.deleteFile(io, provider_key_filename) catch {};
    syncDir(io, dir) catch {};
}
