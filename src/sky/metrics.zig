//! Versioned metric definitions keep units and aggregation meaning explicit.

const std = @import("std");

pub const max_definitions = 64;

pub const Unit = struct {
    asset: []const u8,
    scale: u8,

    pub fn eql(a: Unit, b: Unit) bool {
        return a.scale == b.scale and std.mem.eql(u8, a.asset, b.asset);
    }
};

pub const Aggregation = enum { count, sum };

pub const Definition = struct {
    id: []const u8,
    version: u32,
    source_metric: []const u8,
    aggregation: Aggregation,
    unit: ?Unit = null,
};

pub const Registry = struct {
    entries: [max_definitions]Definition = undefined,
    count: usize = 0,

    pub fn add(self: *Registry, definition: Definition) !void {
        if (definition.id.len == 0 or definition.source_metric.len == 0 or definition.version == 0)
            return error.InvalidMetric;
        if (definition.aggregation == .sum and definition.unit == null) return error.InvalidMetric;
        if (self.count == max_definitions) return error.MetricLimit;
        if (self.get(definition.id, definition.version) != null) return error.MetricAlreadyDefined;
        self.entries[self.count] = definition;
        self.count += 1;
    }

    pub fn get(self: *const Registry, id: []const u8, version: u32) ?Definition {
        for (self.entries[0..self.count]) |definition|
            if (definition.version == version and std.mem.eql(u8, definition.id, id)) return definition;
        return null;
    }
};
