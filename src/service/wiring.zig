//! Local service seam. A local client calls this adapter rather
//! than manipulating command modules directly, so every listener keeps
//! the same command/query boundary.
//!
//! Typed `contracts.DetailedServicePort` is provided by an immobilized
//! Application owner via `ApplicationServicePort`. `LocalDocumentService`
//! remains the trusted raw embedded document facade.
const contracts = @import("../product/contracts.zig");
const std = @import("std");
const database = @import("../engine/database.zig");
const Database = database.Database;
const documents = @import("../commands/documents.zig");
const state = @import("../engine/state.zig");
const relations = @import("../graph/relations.zig");
const query_plan = @import("../query/plan.zig");
const query_execute = @import("../query/execute.zig");
const application = @import("application.zig");
const application_port = @import("application_port.zig");

pub const Error = error{PortClosed};

/// Immobilized Application + adapter owner for the typed product ServicePort.
/// Callers must not move this struct while a returned `ServicePort` is live.
/// Shutdown: stop admission (`close`), drain/release owned query results, then
/// `deinit`. Do not free the Application/database while the port is live.
pub const ApplicationServicePort = struct {
    app: *application.Application,
    adapter: application_port.Adapter,

    pub fn init(app: *application.Application) ApplicationServicePort {
        return .{
            .app = app,
            .adapter = application_port.Adapter.init(app),
        };
    }

    pub fn detailedPort(self: *ApplicationServicePort) Error!contracts.DetailedServicePort {
        if (self.adapter.isClosed()) return error.PortClosed;
        return self.adapter.detailedPort();
    }

    pub fn inventoryPort(self: *ApplicationServicePort) Error!contracts.InventoryPort {
        if (self.adapter.isClosed()) return error.PortClosed;
        return self.adapter.inventoryPort();
    }

    /// Reject new admission and drain active calls/releases; held views survive.
    pub fn close(self: *ApplicationServicePort) void {
        self.adapter.close();
    }

    pub fn tryDeinit(self: *ApplicationServicePort) error{ResultsOutstanding}!void {
        try self.adapter.tryDeinit();
    }

    pub fn deinit(self: *ApplicationServicePort) void {
        self.adapter.deinit();
    }
};

/// Separate v2 capability with per-call refusal/retry details and query identity.
pub fn detailedApplicationServicePort(owner: *ApplicationServicePort) Error!contracts.DetailedServicePort {
    return owner.detailedPort();
}

/// Additive bounded inventory capability; shares the immobilized result owner.
pub fn inventoryApplicationServicePort(owner: *ApplicationServicePort) Error!contracts.InventoryPort {
    return owner.inventoryPort();
}

/// Sole in-process command/query adapter used by a local client.
/// It borrows the database owner; callers do not receive mutable engine state.
/// Keep this shared instance immovable while in use; all mutations to the
/// borrowed database must enter this gate. Allocator/IO/database outlive calls.
pub const LocalDocumentService = struct {
    allocator: std.mem.Allocator,
    database: *Database,
    mutation_gate: std.Io.Mutex = .init,

    pub fn init(allocator: std.mem.Allocator, opened: *Database) LocalDocumentService {
        return .{ .allocator = allocator, .database = opened };
    }

    pub fn create(self: *LocalDocumentService, namespace: documents.Namespace, write: documents.Write) !documents.Result {
        try self.mutation_gate.lock(self.database.io);
        defer self.mutation_gate.unlock(self.database.io);
        return documents.create(self.allocator, self.database, namespace, write);
    }

    pub fn replace(self: *LocalDocumentService, namespace: documents.Namespace, write: documents.Write) !documents.Result {
        try self.mutation_gate.lock(self.database.io);
        defer self.mutation_gate.unlock(self.database.io);
        return documents.replace(self.allocator, self.database, namespace, write);
    }

    pub fn delete(self: *LocalDocumentService, namespace: documents.Namespace, write: documents.Write) !documents.Result {
        try self.mutation_gate.lock(self.database.io);
        defer self.mutation_gate.unlock(self.database.io);
        return documents.delete(self.allocator, self.database, namespace, write);
    }

    pub fn get(self: *LocalDocumentService, branch_id: u64, collection: []const u8, id: []const u8) !?[]u8 {
        return documents.get(self.allocator, self.database, branch_id, collection, id);
    }

    pub fn list(self: *LocalDocumentService, branch_id: u64, collection: []const u8, output: *std.array_list.Managed([]u8)) !void {
        return documents.list(self.allocator, self.database, branch_id, collection, output);
    }

    /// Owns the returned rows; release with query_execute.deinitResults using
    /// this service allocator. Evaluation and caller budget callbacks run without
    /// the mutation gate; the retained snapshot is released on every exit.
    pub fn query(self: *LocalDocumentService, plan: query_plan.Plan, limits: query_execute.Limits) !std.array_list.Managed(query_execute.Result) {
        const context = (try self.database.status()).context;
        var snapshot = try self.database.snapshot(plan.branch_id, context);
        defer snapshot.deinit();
        return query_execute.run(self.allocator, &snapshot, plan, limits);
    }

    /// Creates the authoritative edge and its forward/reverse indexes in one
    /// durable batch. Endpoints must be already committed ordinary documents.
    pub fn createRelation(self: *LocalDocumentService, namespace: documents.Namespace, request_id: state.RequestId, branch_id: u64, expected_head: u64, edge: relations.Edge) !state.Receipt {
        const committed = try self.createRelationResult(namespace, request_id, branch_id, expected_head, edge);
        return committed.receipt;
    }

    /// Same lowering as `createRelation`, including `replayed`. One `relations.createPlan` path.
    pub fn createRelationResult(self: *LocalDocumentService, namespace: documents.Namespace, request_id: state.RequestId, branch_id: u64, expected_head: u64, edge: relations.Edge) !database.CommitResult {
        try self.mutation_gate.lock(self.database.io);
        defer self.mutation_gate.unlock(self.database.io);
        const context = (try self.database.status()).context;
        var snapshot = try self.database.snapshot(branch_id, context);
        defer snapshot.deinit();
        var plan = try relations.createPlan(self.allocator, &snapshot, edge);
        defer plan.deinit();
        const command: state.Command = .{ .batch = .{ .branch_id = branch_id, .expected_head = expected_head, .mutations = plan.mutations } };
        return self.database.transact(namespace.incarnation, .{ .receipt_epoch = namespace.receipt_epoch, .context = context, .request_id = request_id, .request_hash = state.Engine.hashCommand(command), .command = command });
    }
};
