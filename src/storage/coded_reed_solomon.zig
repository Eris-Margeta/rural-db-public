//! Systematic Reed–Solomon erasure coding over GF(2^8), polynomial 0x11d.
//! Row i evaluates at i + 1. Normalizing the Vandermonde matrix by its
//! first k rows makes indices 0..k the unchanged data shards.
const std = @import("std");

pub const max_k = 10;
pub const max_n = 14;
const Row = [max_k]u8;
const Matrix = [max_n]Row;

const Tables = struct {
    powers: [510]u8,
    logs: [256]u8,
};

const tables: Tables = blk: {
    var result: Tables = .{ .powers = undefined, .logs = @splat(0) };
    var x: u16 = 1;
    for (0..255) |index| {
        result.powers[index] = @intCast(x);
        result.powers[index + 255] = @intCast(x);
        result.logs[x] = @intCast(index);
        x <<= 1;
        if (x & 0x100 != 0) x ^= 0x11d;
    }
    break :blk result;
};

fn multiply(a: u8, b: u8) u8 {
    if (a == 0 or b == 0) return 0;
    return tables.powers[@as(usize, tables.logs[a]) + tables.logs[b]];
}

fn inverse(a: u8) u8 {
    std.debug.assert(a != 0);
    return tables.powers[255 - @as(usize, tables.logs[a])];
}

fn invert(rows: *const Matrix, k: usize) error{DependentPieces}!Matrix {
    var aug: [max_k][2 * max_k]u8 = @splat(@splat(0));
    for (aug[0..k], rows[0..k], 0..) |*row, input, i| {
        @memcpy(row[0..k], input[0..k]);
        row[k + i] = 1;
    }
    for (0..k) |col| {
        for (col..k) |candidate| {
            if (aug[candidate][col] == 0) continue;
            std.mem.swap(@TypeOf(aug[0]), &aug[col], &aug[candidate]);
            break;
        } else return error.DependentPieces;
        const scale = inverse(aug[col][col]);
        for (aug[col][0 .. 2 * k]) |*value| value.* = multiply(value.*, scale);
        for (aug[0..k], 0..) |*row, i| {
            if (i == col) continue;
            const factor = row[col];
            if (factor == 0) continue;
            for (row[0 .. 2 * k], aug[col][0 .. 2 * k]) |*value, pivot| value.* ^= multiply(pivot, factor);
        }
    }
    var result: Matrix = @splat(@splat(0));
    for (result[0..k], aug[0..k]) |*row, input| @memcpy(row[0..k], input[k .. 2 * k]);
    return result;
}

fn generator(k: usize, n: usize) Matrix {
    @setEvalBranchQuota(20_000);
    var vandermonde: Matrix = @splat(@splat(0));
    for (vandermonde[0..n], 1..) |*row, i| {
        var power: u8 = 1;
        for (row[0..k]) |*value| {
            value.* = power;
            power = multiply(power, @intCast(i));
        }
    }
    const transform = invert(&vandermonde, k) catch unreachable;
    var result: Matrix = @splat(@splat(0));
    for (result[0..n], vandermonde[0..n]) |*row, input| {
        for (0..k) |col| {
            for (input[0..k], transform[0..k]) |value, transform_row| {
                row[col] ^= multiply(value, transform_row[col]);
            }
        }
    }
    return result;
}

const laboratory = generator(3, 5);
const production = generator(10, 14);

fn codeMatrix(k: usize) *const Matrix {
    return switch (k) {
        3 => &laboratory,
        10 => &production,
        else => unreachable,
    };
}

fn linearCombination(dst: []u8, coefficients: []const u8, pieces: []const []const u8) void {
    @memset(dst, 0);
    for (coefficients, pieces) |coefficient, bytes| switch (coefficient) {
        0 => {},
        1 => for (dst, bytes) |*value, byte| {
            value.* ^= byte;
        },
        else => for (dst, bytes) |*value, byte| {
            value.* ^= multiply(coefficient, byte);
        },
    };
}

pub fn encode(storage: []u8, k: usize, n: usize, width: usize) void {
    var pieces: [max_k][]const u8 = undefined;
    for (pieces[0..k], 0..) |*piece, index| piece.* = storage[index * width ..][0..width];
    const matrix = codeMatrix(k);
    for (k..n) |index| linearCombination(storage[index * width ..][0..width], matrix[index][0..k], pieces[0..k]);
}

/// The caller verifies and selects k distinct indices before invoking decode.
pub fn decode(storage: []u8, indices: []const u8, pieces: []const []const u8, width: usize) !void {
    const k = indices.len;
    const matrix = codeMatrix(k);
    var selected: Matrix = undefined;
    for (selected[0..k], indices) |*row, index| row.* = matrix[index];
    const transform = try invert(&selected, k);
    for (0..k) |index| linearCombination(storage[index * width ..][0..width], transform[index][0..k], pieces);
}
