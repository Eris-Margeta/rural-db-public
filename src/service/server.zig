//! Route-aware authenticated local service adapter. Domain lowering remains at
//! the coordinator-owned service seam; this layer admits only authenticated,
//! bounded requests and never exposes administrative engine operations.

const transport = @import("../transport/loopback.zig");

pub const RouteHandler = struct {
    context: ?*anyopaque = null,
    function: *const fn (?*anyopaque, transport.RequestContext) anyerror!transport.Response,
};

pub const Handlers = struct {
    command: ?RouteHandler = null,
    query: ?RouteHandler = null,
    events_batch: ?RouteHandler = null,
    status: ?RouteHandler = null,
    changes: ?RouteHandler = null,
};

pub fn dispatch(raw: ?*anyopaque, request: transport.RequestContext) !transport.Response {
    const handlers: *const Handlers = @ptrCast(@alignCast(raw.?));
    const selected: ?RouteHandler = switch (request.route) {
        .command => handlers.command,
        .query => handlers.query,
        .events_batch => handlers.events_batch,
        .status => handlers.status,
        .changes => handlers.changes,
    };
    const handler = selected orelse return error.RouteUnconfigured;
    if (!request.can_write and switch (request.route) {
        .command, .events_batch => true,
        else => false,
    }) return error.Forbidden;
    return handler.function(handler.context, request);
}
