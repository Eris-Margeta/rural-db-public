//! Service-owned, bounded credential authority. Engine freshness is never used
//! as an authorization grant.

const std = @import("std");

pub const max_credentials = 16;

pub const Capability = struct {
    can_write: bool,
    branch_id: ?u64 = null,
    collection: ?[]const u8 = null,
    expires_at_unix_ms: ?u64 = null,
    epoch: u64,
};

pub const Credential = struct {
    token: []const u8,
    principal_id: []const u8,
    capability: Capability,
};

pub const Resolved = struct {
    principal_id: []const u8,
    capability: Capability,
};

pub const Authority = struct {
    entries: [max_credentials]Credential = undefined,
    count: usize = 0,
    epoch: u64 = 1,

    pub fn init(owner: Credential) !Authority {
        if (owner.token.len == 0 or owner.principal_id.len == 0 or !owner.capability.can_write) return error.InvalidOwner;
        var value: Authority = .{};
        value.entries[0] = owner;
        value.count = 1;
        value.epoch = owner.capability.epoch;
        return value;
    }

    pub fn issueReadOnly(self: *Authority, credential: Credential) !void {
        if (credential.capability.can_write) return error.WriteCredentialForbidden;
        if (credential.token.len == 0 or credential.principal_id.len == 0) return error.InvalidCredential;
        if (self.count == max_credentials) return error.CredentialLimit;
        self.entries[self.count] = credential;
        self.count += 1;
    }

    pub fn resolve(self: *const Authority, token: []const u8, now_unix_ms: u64) ?Resolved {
        var result: ?Resolved = null;
        for (self.entries[0..self.count]) |entry| {
            if (entry.token.len == token.len and equal(entry.token, token) and
                (entry.capability.expires_at_unix_ms == null or now_unix_ms <= entry.capability.expires_at_unix_ms.?))
                result = .{ .principal_id = entry.principal_id, .capability = entry.capability };
        }
        return result;
    }

    pub fn revokeAllReaders(self: *Authority) void {
        self.count = 1;
        self.epoch += 1;
    }
};

fn equal(a: []const u8, b: []const u8) bool {
    if (a.len != b.len) return false;
    var difference: u8 = 0;
    for (a, b) |left, right| difference |= left ^ right;
    return difference == 0;
}

test "owner and scoped read-only credentials remain distinct" {
    var authority = try Authority.init(.{ .token = "owner-token", .principal_id = "owner", .capability = .{ .can_write = true, .epoch = 7 } });
    try authority.issueReadOnly(.{ .token = "reader-token", .principal_id = "fixture", .capability = .{ .can_write = false, .branch_id = 1, .epoch = 7 } });
    try std.testing.expect((authority.resolve("owner-token", 0).?).capability.can_write);
    try std.testing.expect(!(authority.resolve("reader-token", 0).?).capability.can_write);
    try std.testing.expect(authority.resolve("wrong-token", 0) == null);
}
