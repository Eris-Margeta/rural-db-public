//! Explicit mandates bind authority to a particular Compass revision.

const compass = @import("compass.zig");

pub const max_participants = 8;

pub const Status = enum { active, paused, retired, exited };
pub const Adoption = enum { exact_revision, explicit_amendment };

pub const Mandate = struct {
    owner_id: []const u8,
    scope_id: []const u8,
    compass_revision: u64,
    adoption: Adoption,
    permitted_evidence: []const u8,
    permitted_actions: []const u8,
    resource_ceiling: u64,
    expires_at_ms: u64,
    revision: u64 = 1,
    status: Status = .active,
    participants: [max_participants][]const u8 = undefined,
    participant_count: usize = 0,

    pub fn init(owner_id: []const u8, scope_id: []const u8, compass_revision: u64, expires_at_ms: u64) !Mandate {
        if (owner_id.len == 0 or scope_id.len == 0 or compass_revision == 0 or expires_at_ms == 0) return error.InvalidMandate;
        return .{ .owner_id = owner_id, .scope_id = scope_id, .compass_revision = compass_revision, .adoption = .exact_revision, .permitted_evidence = "", .permitted_actions = "", .resource_ceiling = 0, .expires_at_ms = expires_at_ms };
    }

    pub fn addParticipant(self: *Mandate, principal_id: []const u8) !void {
        if (principal_id.len == 0 or self.status == .retired or self.status == .exited) return error.InvalidParticipant;
        if (self.participant_count == max_participants) return error.ParticipantLimit;
        for (self.participants[0..self.participant_count]) |existing|
            if (std.mem.eql(u8, existing, principal_id)) return error.DuplicateParticipant;
        const revision = try compass.nextRevision(self.revision);
        self.participants[self.participant_count] = principal_id;
        self.participant_count += 1;
        self.revision = revision;
    }

    pub fn amend(self: *Mandate, accepted_compass_revision: u64) !void {
        if (self.status != .active or accepted_compass_revision == 0) return error.MandateUnavailable;
        if (self.compass_revision == accepted_compass_revision and self.adoption == .explicit_amendment) return;
        const revision = try compass.nextRevision(self.revision);
        self.compass_revision = accepted_compass_revision;
        self.adoption = .explicit_amendment;
        self.revision = revision;
    }

    pub fn exit(self: *Mandate, principal_id: []const u8) !void {
        var index: ?usize = null;
        for (self.participants[0..self.participant_count], 0..) |participant, i| {
            if (std.mem.eql(u8, participant, principal_id)) index = i;
        }
        const remove = index orelse return error.NotParticipant;
        const revision = try compass.nextRevision(self.revision);
        self.participant_count -= 1;
        self.participants[remove] = self.participants[self.participant_count];
        self.revision = revision;
        if (self.participant_count == 0 and self.status != .retired) self.status = .exited;
    }

    pub fn retire(self: *Mandate) !void {
        if (self.status == .retired) return;
        const revision = try compass.nextRevision(self.revision);
        self.status = .retired;
        self.revision = revision;
    }

    /// Queued work must call this again immediately before dispatch.
    /// Binds Compass identity, not caller identity; the caller authenticates actors.
    pub fn permits(self: *const Mandate, current: *const compass.Compass, action: []const u8, now_ms: u64) bool {
        if (self.status != .active or now_ms >= self.expires_at_ms) return false;
        if (!std.mem.eql(u8, current.owner_id, self.owner_id) or !std.mem.eql(u8, current.context, self.scope_id)) return false;
        if (!current.canUse(self.compass_revision)) return false;
        return action.len != 0 and std.mem.eql(u8, self.permitted_actions, action);
    }
};

const std = @import("std");
