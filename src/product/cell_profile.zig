//! Pure companion-profile admission. Trusted runtime capture is supplied by the
//! embedding owner; neither descriptor grants rights nor adds durable encoding.
const std = @import("std");
const state = @import("../engine/state.zig");
const store_limits = @import("../storage/store_limits.zig");

pub const version: u32 = 1;
pub const value_contract = "rural.current-values/1";
pub const Backing = enum { native_local, ram_ephemeral, browser_memory, replicated_group, offline_peer };
pub const Publication = enum { single_owner_cell, coordinated_group };
pub const Durability = enum { journal_synced, ephemeral };
pub const Availability = enum { local_owner_only };
pub const Descriptor = struct {
    version: u32 = 1,
    cell_id: [16]u8,
    backing_kind: Backing,
    publication_scope: Publication = .single_owner_cell,
    durability: Durability,
    availability: Availability = .local_owner_only,
    value_contract: []const u8 = "rural.current-values/1",
    catalog_version: u64,
    authority_epoch: u64,
    limits: state.Limits,
};
/// Borrowed owner capture, not a credential or descriptor-derived runtime.
/// Actual constructor custody/browser qualification belongs to its caller.
pub const Runtime = struct {
    cell_id: [16]u8,
    backing_kind: Backing,
    catalog_version: u64,
    authority_epoch: u64,
    limits: state.Limits,
};
pub const Capabilities = struct { durability: Durability, availability: Availability };
pub const Error = error{ UnsupportedDescriptorVersion, UnsupportedProfile, UnsupportedPublicationScope, UnsupportedValueContract, InvalidCellIdentity, InvalidEpoch, RuntimeMismatch, InvalidLimits };

pub fn validate(descriptor: Descriptor, runtime: Runtime) Error!Capabilities {
    if (descriptor.version != version) return error.UnsupportedDescriptorVersion;
    const durability: Durability = switch (descriptor.backing_kind) {
        .native_local => .journal_synced,
        .ram_ephemeral, .browser_memory => .ephemeral,
        .replicated_group, .offline_peer => return error.UnsupportedProfile,
    };
    if (descriptor.publication_scope != .single_owner_cell) return error.UnsupportedPublicationScope;
    if (!std.mem.eql(u8, descriptor.value_contract, value_contract)) return error.UnsupportedValueContract;
    if (zero(descriptor.cell_id) or zero(runtime.cell_id)) return error.InvalidCellIdentity;
    if (descriptor.catalog_version == 0 or descriptor.authority_epoch == 0 or runtime.catalog_version == 0 or runtime.authority_epoch == 0) return error.InvalidEpoch;
    if (descriptor.backing_kind != runtime.backing_kind or descriptor.durability != durability or
        !std.mem.eql(u8, &descriptor.cell_id, &runtime.cell_id) or
        descriptor.catalog_version != runtime.catalog_version or descriptor.authority_epoch != runtime.authority_epoch) return error.RuntimeMismatch;
    inline for (std.meta.fields(state.Limits)) |field| {
        const requested = @field(descriptor.limits, field.name);
        const captured = @field(runtime.limits, field.name);
        if (requested == 0 or captured == 0 or requested > captured) return error.InvalidLimits;
    }
    if (descriptor.backing_kind == .native_local) {
        try store_limits.validate(descriptor.limits.max_receipts);
        try store_limits.validate(runtime.limits.max_receipts);
    }
    return .{ .durability = durability, .availability = descriptor.availability };
}

fn zero(id: [16]u8) bool {
    for (id) |byte| if (byte != 0) return false;
    return true;
}

test "validate rejects unsupported value contract on both length sides" {
    var descriptor = std.mem.zeroes(Descriptor);
    descriptor.version = version;
    descriptor.backing_kind = .native_local;
    descriptor.publication_scope = .single_owner_cell;
    const runtime = std.mem.zeroes(Runtime);

    descriptor.value_contract = "rural.current-values/";
    try std.testing.expectError(error.UnsupportedValueContract, validate(descriptor, runtime));

    descriptor.value_contract = "rural.current-values/10";
    try std.testing.expectError(error.UnsupportedValueContract, validate(descriptor, runtime));
}
