//! Restricted HTTP/1.1 framing for bounded local POST connections.
//! No listener, JSON parsing, authentication policy, or database dispatch lives here.

const std = @import("std");

pub const Limits = struct {
    max_request_bytes: usize = 1024 * 1024 + 16 * 1024,
    max_header_bytes: usize = 16 * 1024,
    max_request_line_bytes: usize = 2048,
    max_header_line_bytes: usize = 4096,
    max_headers: usize = 32,
    max_target_bytes: usize = 1024,
    max_body_bytes: usize = 1024 * 1024,
};

pub const ParseError = error{
    InvalidLimits,
    Failed,
    AlreadyComplete,
    InputShrank,
    IncompleteRequest,
    RequestTooLarge,
    HeadersTooLarge,
    RequestLineTooLong,
    HeaderLineTooLong,
    TooManyHeaders,
    BodyTooLarge,
    InvalidLineEnding,
    InvalidRequestLine,
    InvalidMethod,
    UnsupportedMethod,
    InvalidTarget,
    UnsupportedVersion,
    InvalidHeaderName,
    InvalidHeaderValue,
    ObsoleteLineFolding,
    DuplicateHeader,
    MissingHost,
    InvalidHost,
    MissingContentLength,
    InvalidContentLength,
    AmbiguousLength,
    UnsupportedTransferEncoding,
    UnsupportedContentEncoding,
    UnsupportedExpectation,
    UnsupportedUpgrade,
    TrailingBytes,
};

pub const Request = struct {
    method: enum { POST } = .POST,
    target: []const u8,
    host: []const u8,
    authorization: ?[]const u8,
    origin: ?[]const u8,
    content_type: ?[]const u8,
    body: []const u8,
    connection_close: bool = false,

    /// Media-type check only; arbitrary body bytes still need JSON validation.
    pub fn isJson(self: Request) bool {
        return isJsonContentType(self.content_type);
    }
};

/// A complete frame borrows only its exact bytes; any following bytes belong
/// to the next request and must be reparsed with a fresh Parser.
pub const Frame = struct { request: Request, consumed: usize };

const Range = struct {
    start: usize,
    end: usize,

    fn slice(self: Range, input: []const u8) []const u8 {
        return input[self.start..self.end];
    }
};

pub const Parser = struct {
    limits: Limits,
    stage: enum { request_line, headers, body, complete, failed } = .request_line,
    cursor: usize = 0,
    line_start: usize = 0,
    observed_len: usize = 0,
    header_count: usize = 0,
    target: Range = .{ .start = 0, .end = 0 },
    host: ?Range = null,
    authorization: ?Range = null,
    origin: ?Range = null,
    content_type: ?Range = null,
    content_length: ?usize = null,
    transfer_encoding: bool = false,
    connection_close: ?bool = null,
    body_start: usize = 0,
    expected_bytes: usize = 0,

    pub fn init(limits: Limits) ParseError!Parser {
        if (limits.max_request_bytes == 0 or limits.max_header_bytes == 0 or
            limits.max_header_bytes > limits.max_request_bytes or
            limits.max_request_line_bytes == 0 or limits.max_request_line_bytes > limits.max_header_bytes or
            limits.max_header_line_bytes == 0 or limits.max_header_line_bytes > limits.max_header_bytes or
            limits.max_headers == 0 or limits.max_target_bytes == 0 or
            limits.max_target_bytes > limits.max_request_line_bytes or limits.max_body_bytes > limits.max_request_bytes)
            return error.InvalidLimits;
        return .{ .limits = limits };
    }

    /// Input is the accumulated request, not just the newest chunk. Its existing
    /// prefix must remain unchanged; relocation is allowed. No allocations occur.
    /// Null means need-more. A returned request borrows only the current input.
    pub fn parse(self: *Parser, input: []const u8) ParseError!?Request {
        if (self.stage == .failed) return error.Failed;
        if (self.stage == .complete and input.len == self.expected_bytes) return error.AlreadyComplete;
        return self.parseInner(input, false) catch |err| {
            self.stage = .failed;
            return err;
        };
    }

    /// Explicit sequential-connection API. Strict parse() still rejects all
    /// trailing bytes. A caller must drain/send this frame before parsing the
    /// returned suffix with a new Parser.
    pub fn parseFrame(self: *Parser, input: []const u8) ParseError!?Frame {
        if (self.stage == .failed) return error.Failed;
        if (self.stage == .complete) return error.AlreadyComplete;
        const bounded = input[0..@min(input.len, self.limits.max_request_bytes)];
        const request = self.parseInner(bounded, true) catch |err| {
            self.stage = .failed;
            return err;
        } orelse return null;
        return .{ .request = request, .consumed = self.expected_bytes };
    }

    /// EOF before a complete request is terminal, including an empty stream.
    pub fn finish(self: *Parser) ParseError!void {
        if (self.stage == .failed) return error.Failed;
        if (self.stage != .complete) {
            self.stage = .failed;
            return error.IncompleteRequest;
        }
    }

    fn parseInner(self: *Parser, input: []const u8, allow_trailing: bool) ParseError!?Request {
        if (input.len < self.observed_len) return error.InputShrank;
        if (input.len > self.limits.max_request_bytes) return error.RequestTooLarge;
        self.observed_len = input.len;

        while (self.stage == .request_line or self.stage == .headers) {
            if (self.cursor == input.len) {
                if (self.cursor == self.limits.max_header_bytes) return error.HeadersTooLarge;
                return null;
            }
            if (self.cursor >= self.limits.max_header_bytes) return error.HeadersTooLarge;
            const line_limit = if (self.stage == .request_line)
                self.limits.max_request_line_bytes
            else
                self.limits.max_header_line_bytes;
            const byte = input[self.cursor];
            if (byte == '\r') {
                if (self.cursor + 1 == input.len) {
                    if (self.cursor + 1 == self.limits.max_header_bytes) return error.HeadersTooLarge;
                    return null;
                }
                if (input[self.cursor + 1] != '\n') return error.InvalidLineEnding;
                if (self.cursor + 1 >= self.limits.max_header_bytes) return error.HeadersTooLarge;
                const line_end = self.cursor;
                self.cursor += 2;
                if (self.stage == .request_line) {
                    try self.parseRequestLine(input[self.line_start..line_end]);
                    self.stage = .headers;
                } else if (line_end == self.line_start) {
                    try self.endHeaders();
                } else {
                    if (self.header_count == self.limits.max_headers) return error.TooManyHeaders;
                    self.header_count += 1;
                    try self.parseHeader(input, .{ .start = self.line_start, .end = line_end });
                }
                self.line_start = self.cursor;
            } else {
                if (byte == '\n') return error.InvalidLineEnding;
                if ((byte < 0x20 and byte != '\t') or byte >= 0x7f) return error.InvalidHeaderValue;
                if (self.cursor - self.line_start == line_limit)
                    return if (self.stage == .request_line) error.RequestLineTooLong else error.HeaderLineTooLong;
                self.cursor += 1;
            }
        }
        if (input.len < self.expected_bytes) return null;
        if (!allow_trailing and input.len > self.expected_bytes) return error.TrailingBytes;
        self.stage = .complete;
        return .{
            .target = self.target.slice(input),
            .host = self.host.?.slice(input),
            .authorization = if (self.authorization) |range| range.slice(input) else null,
            .origin = if (self.origin) |range| range.slice(input) else null,
            .content_type = if (self.content_type) |range| range.slice(input) else null,
            .body = input[self.body_start..self.expected_bytes],
            .connection_close = self.connection_close orelse false,
        };
    }

    fn parseRequestLine(self: *Parser, line: []const u8) ParseError!void {
        const first_space = std.mem.indexOfScalar(u8, line, ' ') orelse return error.InvalidRequestLine;
        const method = line[0..first_space];
        if (!isToken(method)) return error.InvalidMethod;
        if (!std.mem.eql(u8, method, "POST")) return error.UnsupportedMethod;
        const target_start = first_space + 1;
        const second_space = target_start + (std.mem.indexOfScalar(u8, line[target_start..], ' ') orelse
            return error.InvalidRequestLine);
        const target = line[target_start..second_space];
        if (target.len > self.limits.max_target_bytes or !validTarget(target)) return error.InvalidTarget;
        const version = line[second_space + 1 ..];
        if (std.mem.indexOfAny(u8, version, " \t") != null) return error.InvalidRequestLine;
        if (!std.mem.eql(u8, version, "HTTP/1.1")) return error.UnsupportedVersion;
        self.target = .{ .start = target_start, .end = second_space };
    }

    fn parseHeader(self: *Parser, input: []const u8, range: Range) ParseError!void {
        const line = range.slice(input);
        if (line[0] == ' ' or line[0] == '\t') return error.ObsoleteLineFolding;
        const colon = std.mem.indexOfScalar(u8, line, ':') orelse return error.InvalidHeaderName;
        const name = line[0..colon];
        if (!isToken(name)) return error.InvalidHeaderName;
        var value = Range{ .start = range.start + colon + 1, .end = range.end };
        while (value.start < value.end and isOws(input[value.start])) value.start += 1;
        while (value.end > value.start and isOws(input[value.end - 1])) value.end -= 1;
        const text = value.slice(input);
        if (std.ascii.eqlIgnoreCase(name, "host")) {
            if (self.host != null) return error.DuplicateHeader;
            if (!validHost(text)) return error.InvalidHost;
            self.host = value;
        } else if (std.ascii.eqlIgnoreCase(name, "content-length")) {
            if (self.content_length != null) return error.DuplicateHeader;
            self.content_length = try parseLength(text);
        } else if (std.ascii.eqlIgnoreCase(name, "authorization")) {
            if (self.authorization != null) return error.DuplicateHeader;
            self.authorization = value;
        } else if (std.ascii.eqlIgnoreCase(name, "origin")) {
            if (self.origin != null) return error.DuplicateHeader;
            self.origin = value;
        } else if (std.ascii.eqlIgnoreCase(name, "content-type")) {
            if (self.content_type != null) return error.DuplicateHeader;
            self.content_type = value;
        } else if (std.ascii.eqlIgnoreCase(name, "transfer-encoding")) {
            if (self.transfer_encoding) return error.DuplicateHeader;
            self.transfer_encoding = true;
        } else if (std.ascii.eqlIgnoreCase(name, "content-encoding")) {
            return error.UnsupportedContentEncoding;
        } else if (std.ascii.eqlIgnoreCase(name, "expect")) {
            return error.UnsupportedExpectation;
        } else if (std.ascii.eqlIgnoreCase(name, "upgrade") or std.ascii.eqlIgnoreCase(name, "proxy-connection")) {
            return error.UnsupportedUpgrade;
        } else if (std.ascii.eqlIgnoreCase(name, "trailer") or std.ascii.eqlIgnoreCase(name, "te")) {
            return error.UnsupportedTransferEncoding;
        } else if (std.ascii.eqlIgnoreCase(name, "connection")) {
            if (self.connection_close != null) return error.DuplicateHeader;
            // Connection options must not nominate security/framing fields or upgrades.
            if (!std.ascii.eqlIgnoreCase(text, "close") and !std.ascii.eqlIgnoreCase(text, "keep-alive"))
                return error.UnsupportedUpgrade;
            self.connection_close = std.ascii.eqlIgnoreCase(text, "close");
        }
    }

    fn endHeaders(self: *Parser) ParseError!void {
        if (self.transfer_encoding) return if (self.content_length != null)
            error.AmbiguousLength
        else
            error.UnsupportedTransferEncoding;
        if (self.host == null) return error.MissingHost;
        const length = self.content_length orelse return error.MissingContentLength;
        if (length > self.limits.max_body_bytes) return error.BodyTooLarge;
        if (length > self.limits.max_request_bytes - self.cursor) return error.RequestTooLarge;
        self.body_start = self.cursor;
        self.expected_bytes = self.cursor + length;
        self.stage = .body;
    }
};

/// Convenience for a complete buffer or occasional prefix inspection. Reuse a
/// Parser when receiving fragments to avoid repeatedly scanning the same headers.
pub fn parseRequest(input: []const u8, limits: Limits) ParseError!?Request {
    var parser = try Parser.init(limits);
    return parser.parse(input);
}

fn isOws(byte: u8) bool {
    return byte == ' ' or byte == '\t';
}

fn isToken(text: []const u8) bool {
    if (text.len == 0) return false;
    for (text) |byte| {
        if (!std.ascii.isAlphanumeric(byte) and std.mem.indexOfScalar(u8, "!#$%&'*+-.^_`|~", byte) == null)
            return false;
    }
    return true;
}

fn validTarget(target: []const u8) bool {
    if (target.len == 0 or target[0] != '/') return false;
    if (target.len == 1) return true;
    var segments = std.mem.splitScalar(u8, target[1..], '/');
    while (segments.next()) |segment| {
        if (segment.len == 0 or std.mem.eql(u8, segment, ".") or std.mem.eql(u8, segment, "..")) return false;
        for (segment) |byte| {
            if (!std.ascii.isAlphanumeric(byte) and std.mem.indexOfScalar(u8, "-._~", byte) == null) return false;
        }
    }
    return true;
}

fn validHost(host: []const u8) bool {
    if (host.len == 0) return false;
    var port: ?[]const u8 = null;
    if (host[0] == '[') {
        const close = std.mem.indexOfScalar(u8, host, ']') orelse return false;
        const address = host[1..close];
        if (std.mem.indexOfScalar(u8, address, '%') != null) return false;
        _ = std.Io.net.Ip6Address.parse(address, 0) catch return false;
        if (close + 1 < host.len) {
            if (host[close + 1] != ':') return false;
            port = host[close + 2 ..];
        }
    } else {
        const colon = std.mem.indexOfScalar(u8, host, ':');
        const name = if (colon) |c| host[0..c] else host;
        if (name.len == 0 or name.len > 253) return false;
        var labels = std.mem.splitScalar(u8, name, '.');
        while (labels.next()) |label| {
            if (label.len == 0 or label.len > 63 or !std.ascii.isAlphanumeric(label[0]) or
                !std.ascii.isAlphanumeric(label[label.len - 1])) return false;
            for (label) |byte| if (!std.ascii.isAlphanumeric(byte) and byte != '-') return false;
        }
        if (colon) |c| port = host[c + 1 ..];
    }
    if (port) |text| {
        const number = parseLength(text) catch return false;
        if (number == 0 or number > 65535) return false;
    }
    return true;
}

fn parseLength(text: []const u8) ParseError!usize {
    if (text.len == 0) return error.InvalidContentLength;
    var result: usize = 0;
    for (text) |byte| {
        if (!std.ascii.isDigit(byte)) return error.InvalidContentLength;
        const digit: usize = byte - '0';
        if (result > (std.math.maxInt(usize) - digit) / 10) return error.InvalidContentLength;
        result = result * 10 + digit;
    }
    return result;
}

pub fn isJsonContentType(content_type: ?[]const u8) bool {
    const text = content_type orelse return false;
    var pieces = std.mem.splitScalar(u8, text, ';');
    if (!std.ascii.eqlIgnoreCase(std.mem.trim(u8, pieces.next().?, " \t"), "application/json")) return false;
    if (pieces.next()) |parameter| {
        const trimmed = std.mem.trim(u8, parameter, " \t");
        if (!std.ascii.eqlIgnoreCase(trimmed, "charset=utf-8") and
            !std.ascii.eqlIgnoreCase(trimmed, "charset=\"utf-8\"")) return false;
        if (pieces.next() != null) return false;
    }
    return true;
}

pub const max_bearer_token_bytes = 1024;

pub fn isValidBearerToken(token: []const u8) bool {
    if (token.len == 0 or token.len > max_bearer_token_bytes or token[0] == '=') return false;
    var padding = false;
    for (token) |byte| {
        if (byte == '=') {
            padding = true;
        } else if (padding or (!std.ascii.isAlphanumeric(byte) and
            std.mem.indexOfScalar(u8, "-._~+/", byte) == null)) return false;
    }
    return true;
}

/// Public syntax/length checks precede a fixed-size timing-safe digest comparison.
/// This does not generate/store tokens, rate-limit requests, or establish scope.
pub fn bearerMatches(authorization: ?[]const u8, expected_token: []const u8) bool {
    if (!isValidBearerToken(expected_token)) return false;
    const header = authorization orelse return false;
    // Bound this helper independently of HTTP parser use.
    if (header.len > max_bearer_token_bytes + 32) return false;
    if (header.len < 8 or !std.ascii.eqlIgnoreCase(header[0..6], "Bearer") or header[6] != ' ') return false;
    var token_start: usize = 7;
    while (token_start < header.len and header[token_start] == ' ') token_start += 1;
    const token = header[token_start..];
    if (!isValidBearerToken(token)) return false;
    var expected_digest: [32]u8 = undefined;
    var token_digest: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash(expected_token, &expected_digest, .{});
    std.crypto.hash.sha2.Sha256.hash(token, &token_digest, .{});
    return std.crypto.timing_safe.eql([32]u8, expected_digest, token_digest);
}

pub const Status = enum(u16) {
    ok = 200,
    created = 201,
    accepted = 202,
    bad_request = 400,
    unauthorized = 401,
    forbidden = 403,
    not_found = 404,
    method_not_allowed = 405,
    conflict = 409,
    length_required = 411,
    payload_too_large = 413,
    unsupported_media_type = 415,
    expectation_failed = 417,
    unprocessable_content = 422,
    too_many_requests = 429,
    request_header_fields_too_large = 431,
    internal_server_error = 500,
    not_implemented = 501,
    service_unavailable = 503,
    http_version_not_supported = 505,

    fn reason(self: Status) []const u8 {
        return switch (self) {
            .ok => "OK",
            .created => "Created",
            .accepted => "Accepted",
            .bad_request => "Bad Request",
            .unauthorized => "Unauthorized",
            .forbidden => "Forbidden",
            .not_found => "Not Found",
            .method_not_allowed => "Method Not Allowed",
            .conflict => "Conflict",
            .length_required => "Length Required",
            .payload_too_large => "Payload Too Large",
            .unsupported_media_type => "Unsupported Media Type",
            .expectation_failed => "Expectation Failed",
            .unprocessable_content => "Unprocessable Content",
            .too_many_requests => "Too Many Requests",
            .request_header_fields_too_large => "Request Header Fields Too Large",
            .internal_server_error => "Internal Server Error",
            .not_implemented => "Not Implemented",
            .service_unavailable => "Service Unavailable",
            .http_version_not_supported => "HTTP Version Not Supported",
        };
    }
};

/// The caller supplies already-serialized JSON. Fixed headers cannot incorporate
/// body data. Output and body must not alias. A short output is left unchanged.
pub fn encodeJsonResponse(output: []u8, status: Status, serialized_json: []const u8) error{OutputTooSmall}![]const u8 {
    return encodeJsonResponseMode(output, status, serialized_json, true);
}

pub fn encodeJsonResponseMode(output: []u8, status: Status, serialized_json: []const u8, close: bool) error{OutputTooSmall}![]const u8 {
    return encodeJsonResponseRetry(output, status, serialized_json, close, null);
}

/// RFC 9110 Retry-After carries whole delay-seconds only, and only on 429/503
/// here; finer hints belong in the JSON body. Other statuses ignore the value.
pub fn encodeJsonResponseRetry(output: []u8, status: Status, serialized_json: []const u8, close: bool, retry_after_seconds: ?u32) error{OutputTooSmall}![]const u8 {
    const extra = switch (status) {
        .unauthorized => "WWW-Authenticate: Bearer\r\n",
        .method_not_allowed => "Allow: POST\r\n",
        else => "",
    };
    var retry_buffer: [32]u8 = undefined;
    const retry = if (retry_after_seconds) |seconds| switch (status) {
        .too_many_requests, .service_unavailable => std.fmt.bufPrint(&retry_buffer, "Retry-After: {d}\r\n", .{seconds}) catch unreachable,
        else => "",
    } else "";
    var header_buffer: [512]u8 = undefined;
    const header = std.fmt.bufPrint(
        &header_buffer,
        "HTTP/1.1 {d} {s}\r\nContent-Type: application/json\r\nContent-Length: {d}\r\nConnection: {s}\r\nCache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\n{s}{s}\r\n",
        .{ @intFromEnum(status), status.reason(), serialized_json.len, if (close) "close" else "keep-alive", extra, retry },
    ) catch unreachable;
    if (serialized_json.len > output.len or header.len > output.len - serialized_json.len) return error.OutputTooSmall;
    @memcpy(output[0..header.len], header);
    @memcpy(output[header.len..][0..serialized_json.len], serialized_json);
    return output[0 .. header.len + serialized_json.len];
}

const testing = std.testing;
const base = "POST /v1/execute HTTP/1.1\r\nHost: localhost:8080\r\nContent-Length: 2\r\n";

test "incremental parsing handles every byte prefix including CRLF and binary body" {
    const wire = "POST /v1/execute HTTP/1.1\r\nhOsT: [::1]:8080\r\nContent-Length: 4\r\nAuthorization: Bearer secret\r\nContent-Type: application/json\r\n\r\n\x00\r\n\xff";
    var parser = try Parser.init(.{});
    for (0..wire.len) |end| try testing.expectEqual(@as(?Request, null), try parser.parse(wire[0..end]));
    const request = (try parser.parse(wire)).?;
    try testing.expectEqualStrings("/v1/execute", request.target);
    try testing.expectEqualStrings("[::1]:8080", request.host);
    try testing.expectEqualStrings("Bearer secret", request.authorization.?);
    try testing.expectEqualStrings("\x00\r\n\xff", request.body);
    try testing.expect(request.isJson());
    try parser.finish();
    try testing.expectError(error.AlreadyComplete, parser.parse(wire));
}

test "parser tracks offsets rather than retaining prior input addresses" {
    const wire = base ++ "\r\n{}";
    var first: [wire.len]u8 = undefined;
    var second: [wire.len]u8 = undefined;
    @memcpy(&first, wire);
    @memcpy(&second, wire);
    var parser = try Parser.init(.{});
    try testing.expectEqual(@as(?Request, null), try parser.parse(first[0 .. wire.len - 1]));
    @memset(&first, 'x');
    const request = (try parser.parse(&second)).?;
    try testing.expectEqualStrings("localhost:8080", request.host);
    try testing.expectEqualStrings("{}", request.body);
}

test "header names values lengths and line folding reject ambiguity" {
    const cases = .{
        .{ "POST / HTTP/1.1\n", error.InvalidLineEnding },
        .{ "POST / HTTP/1.1\rX", error.InvalidLineEnding },
        .{ base ++ "Bad Name: x\r\n\r\n{}", error.InvalidHeaderName },
        .{ base ++ "Host : x\r\n\r\n{}", error.InvalidHeaderName },
        .{ base ++ ": x\r\n\r\n{}", error.InvalidHeaderName },
        .{ base ++ " Fold: x\r\n\r\n{}", error.ObsoleteLineFolding },
        .{ base ++ "\tFold: x\r\n\r\n{}", error.ObsoleteLineFolding },
        .{ base ++ "X: \x00\r\n\r\n{}", error.InvalidHeaderValue },
        .{ base ++ "X: \x7f\r\n\r\n{}", error.InvalidHeaderValue },
        .{ base ++ "X: \xff\r\n\r\n{}", error.InvalidHeaderValue },
        .{ base ++ "HOST: localhost\r\n\r\n{}", error.DuplicateHeader },
        .{ base ++ "content-length: 2\r\n\r\n{}", error.DuplicateHeader },
        .{ base ++ "Authorization: Bearer a\r\nauthorization: Bearer b\r\n\r\n{}", error.DuplicateHeader },
        .{ base ++ "Origin: http://localhost\r\norigin: http://evil.test\r\n\r\n{}", error.DuplicateHeader },
        .{ base ++ "Content-Type: application/json\r\nContent-Type: text/plain\r\n\r\n{}", error.DuplicateHeader },
    };
    inline for (cases) |case| try testing.expectError(case[1], parseRequest(case[0], .{}));
}

test "unsupported framing encodings expectations and upgrades fail closed" {
    const cases = .{
        .{ base ++ "Transfer-Encoding: chunked\r\n\r\n{}", error.AmbiguousLength },
        .{ "POST / HTTP/1.1\r\nHost: localhost\r\nTransfer-Encoding: identity\r\n\r\n", error.UnsupportedTransferEncoding },
        .{ base ++ "Content-Encoding: gzip\r\n\r\n{}", error.UnsupportedContentEncoding },
        .{ base ++ "Content-Encoding: identity\r\n\r\n{}", error.UnsupportedContentEncoding },
        .{ base ++ "Expect: 100-continue\r\n\r\n{}", error.UnsupportedExpectation },
        .{ base ++ "Upgrade: websocket\r\n\r\n{}", error.UnsupportedUpgrade },
        .{ base ++ "Connection: content-length\r\n\r\n{}", error.UnsupportedUpgrade },
        .{ base ++ "Trailer: Host\r\n\r\n{}", error.UnsupportedTransferEncoding },
        .{ "POST / HTTP/1.1\r\nContent-Length: 0\r\n\r\n", error.MissingHost },
        .{ "POST / HTTP/1.1\r\nHost: localhost\r\n\r\n", error.MissingContentLength },
    };
    inline for (cases) |case| try testing.expectError(case[1], parseRequest(case[0], .{}));
}

test "content length is one complete unsigned decimal with checked arithmetic" {
    for ([_][]const u8{ "", "-1", "+2", "0x2", "2 2", "2,2", "2\t", "2x", "1844674407370955161600000" }) |text| {
        try testing.expectError(error.InvalidContentLength, parseLength(text));
    }
    try testing.expectEqual(@as(usize, 2), try parseLength("0002"));
    const request = (try parseRequest("POST / HTTP/1.1\r\nHost: localhost\r\nContent-Length:\t 0002 \t\r\n\r\n{}", .{})).?;
    try testing.expectEqualStrings("{}", request.body);
    const max_text = try std.fmt.allocPrint(testing.allocator, "{d}", .{std.math.maxInt(usize)});
    defer testing.allocator.free(max_text);
    try testing.expectEqual(std.math.maxInt(usize), try parseLength(max_text));
    const huge_request = try std.fmt.allocPrint(testing.allocator, "POST / HTTP/1.1\r\nHost: localhost\r\nContent-Length: {s}\r\n\r\n", .{max_text});
    defer testing.allocator.free(huge_request);
    try testing.expectError(error.BodyTooLarge, parseRequest(huge_request, .{}));
}

test "request lines methods versions and canonical route targets are bounded" {
    const cases = .{
        .{ "GET / HTTP/1.1", error.UnsupportedMethod },
        .{ "P(OST / HTTP/1.1", error.InvalidMethod },
        .{ " POST / HTTP/1.1", error.InvalidMethod },
        .{ "POST / HTTP/1.0", error.UnsupportedVersion },
        .{ "POST / HTTP/2.0", error.UnsupportedVersion },
        .{ "POST / HTTP/1.1 extra", error.InvalidRequestLine },
        .{ "POST /\t HTTP/1.1", error.InvalidTarget },
        .{ "POST  / HTTP/1.1", error.InvalidTarget },
        .{ "POST http://localhost/ HTTP/1.1", error.InvalidTarget },
        .{ "POST //host HTTP/1.1", error.InvalidTarget },
        .{ "POST /a/../b HTTP/1.1", error.InvalidTarget },
        .{ "POST /a%2fb HTTP/1.1", error.InvalidTarget },
        .{ "POST /a?b=c HTTP/1.1", error.InvalidTarget },
        .{ "POST /a#b HTTP/1.1", error.InvalidTarget },
        .{ "POST /a\\b HTTP/1.1", error.InvalidTarget },
    };
    inline for (cases) |case| try testing.expectError(case[1], parseRequest(case[0] ++ "\r\nHost: localhost\r\nContent-Length: 0\r\n\r\n", .{}));
}

test "host syntax is validated without resolving or granting its authority" {
    for ([_][]const u8{ "localhost", "localhost:8080", "127.0.0.1:65535", "[::1]", "[2001:db8::1]:443", "example.test" }) |host|
        try testing.expect(validHost(host));
    for ([_][]const u8{ "", "localhost:", "localhost:0", "localhost:65536", "localhost:+80", "a b", "a,b", "a/b", "user@host", "a..b", "-host", "host-", "[:::]", "[::1", "::1", "[::1]x", "[fe80::1%en0]" }) |host|
        try testing.expect(!validHost(host));
}

test "exact independent budgets succeed and one-over fails before completion" {
    const wire = "POST / HTTP/1.1\r\nHost: x\r\nContent-Length: 2\r\n\r\n{}";
    const limits = Limits{
        .max_request_bytes = wire.len,
        .max_header_bytes = wire.len - 2,
        .max_request_line_bytes = "POST / HTTP/1.1".len,
        .max_header_line_bytes = "Content-Length: 2".len,
        .max_headers = 2,
        .max_target_bytes = 1,
        .max_body_bytes = 2,
    };
    try testing.expect((try parseRequest(wire, limits)) != null);
    var tight = limits;
    tight.max_headers = 1;
    try testing.expectError(error.TooManyHeaders, parseRequest(wire, tight));
    tight = limits;
    tight.max_header_line_bytes -= 1;
    try testing.expectError(error.HeaderLineTooLong, parseRequest(wire, tight));
    tight = limits;
    tight.max_request_line_bytes -= 1;
    try testing.expectError(error.RequestLineTooLong, parseRequest(wire, tight));
    tight = limits;
    tight.max_header_bytes -= 1;
    try testing.expectError(error.HeadersTooLarge, parseRequest(wire, tight));
    tight = limits;
    tight.max_body_bytes = 1;
    try testing.expectError(error.BodyTooLarge, parseRequest(wire, tight));
    tight = limits;
    tight.max_request_bytes -= 1;
    try testing.expectError(error.RequestTooLarge, parseRequest(wire[0 .. wire.len - 1], tight));
    try testing.expectError(error.RequestTooLarge, parseRequest(wire ++ "x", limits));
    try testing.expectError(error.InvalidLimits, Parser.init(.{ .max_header_bytes = 0 }));
    try testing.expectError(error.InvalidLimits, Parser.init(.{ .max_request_bytes = 1 }));
}

test "extra bytes EOF and input shrink cannot create a second request" {
    const wire = base ++ "\r\n{}";
    try testing.expectError(error.TrailingBytes, parseRequest(wire ++ "x", .{}));
    try testing.expectError(error.TrailingBytes, parseRequest(wire ++ wire, .{}));
    for (0..wire.len) |end| {
        var parser = try Parser.init(.{});
        _ = try parser.parse(wire[0..end]);
        try testing.expectError(error.IncompleteRequest, parser.finish());
        try testing.expectError(error.Failed, parser.parse(wire));
    }
    var shrinking = try Parser.init(.{});
    _ = try shrinking.parse(wire[0..10]);
    try testing.expectError(error.InputShrank, shrinking.parse(wire[0..9]));
    try testing.expectError(error.Failed, shrinking.finish());
    var complete = try Parser.init(.{});
    _ = try complete.parse(wire);
    try testing.expectError(error.TrailingBytes, complete.parse(wire ++ "x"));
}

test "JSON content type requires an explicit supported media type" {
    try testing.expect(!isJsonContentType(null));
    for ([_][]const u8{ "application/json", "Application/JSON", "application/json; charset=utf-8", "application/json; charset=\"UTF-8\"" }) |text|
        try testing.expect(isJsonContentType(text));
    for ([_][]const u8{ "", "text/plain", "application/jsonp", "application/json; charset=latin1", "application/json;", "application/json; charset=utf-8; x=y" }) |text|
        try testing.expect(!isJsonContentType(text));
}

test "bearer comparison rejects absent empty malformed and different secrets" {
    try testing.expect(bearerMatches("Bearer abc._~-+/==", "abc._~-+/=="));
    try testing.expect(bearerMatches("bEaReR   secret", "secret"));
    try testing.expect(!bearerMatches(null, "secret"));
    try testing.expect(!bearerMatches("Bearer ", ""));
    try testing.expect(!bearerMatches("Bearer secret", "different"));
    for ([_][]const u8{ "Basic secret", "Bearer\tsecret", "Bearer secret ", "Bearer secret,other", "Bearer secr=et", "Bearer =", "Bearer secret\r\nX: y" }) |header|
        try testing.expect(!bearerMatches(header, "secret"));
    for ([_][]const u8{ "", "=", "a=b", "contains space", "has\ttab", "secret\r\n" }) |token|
        try testing.expect(!isValidBearerToken(token));
    const max_token = [_]u8{'a'} ** max_bearer_token_bytes;
    const max_header = "Bearer " ++ max_token;
    try testing.expect(bearerMatches(max_header, &max_token));
    try testing.expect(!bearerMatches(max_header ++ "a", &max_token));
    try testing.expect(!isValidBearerToken(max_token ++ "a"));
    const secret = "abcdefgh";
    for (0..secret.len) |index| {
        var changed = secret.*;
        changed[index] = 'x';
        const header = try std.fmt.allocPrint(testing.allocator, "Bearer {s}", .{changed});
        defer testing.allocator.free(header);
        try testing.expect(!bearerMatches(header, secret));
    }
}

test "responses have fixed headers exact body length and atomic output bounds" {
    const body = "{\"text\":\"x\\r\\nX-Evil: yes\"}";
    var storage: [1024]u8 = undefined;
    const response = try encodeJsonResponse(&storage, .unauthorized, body);
    const separator = std.mem.indexOf(u8, response, "\r\n\r\n").?;
    try testing.expect(std.mem.startsWith(u8, response, "HTTP/1.1 401 Unauthorized\r\n"));
    try testing.expect(std.mem.indexOf(u8, response[0..separator], "X-Evil") == null);
    try testing.expect(std.mem.indexOf(u8, response[0 .. separator + 2], "WWW-Authenticate: Bearer\r\n") != null);
    try testing.expect(std.mem.indexOf(u8, response[0..separator], "Connection: close\r\n") != null);
    try testing.expectEqualStrings(body, response[separator + 4 ..]);
    const length_header = try std.fmt.allocPrint(testing.allocator, "Content-Length: {d}\r\n", .{body.len});
    defer testing.allocator.free(length_header);
    try testing.expect(std.mem.indexOf(u8, response, length_header) != null);
    const exact_len = response.len;
    try testing.expectEqual(exact_len, (try encodeJsonResponse(storage[0..exact_len], .unauthorized, body)).len);
    @memset(&storage, 0xaa);
    try testing.expectError(error.OutputTooSmall, encodeJsonResponse(storage[0 .. exact_len - 1], .unauthorized, body));
    for (storage) |byte| try testing.expectEqual(@as(u8, 0xaa), byte);
    const binary_response = try encodeJsonResponse(&storage, .ok, "\r\nInjected: value\r\n\x00");
    const opaque_start = std.mem.indexOf(u8, binary_response, "\r\n\r\n").? + 4;
    try testing.expectEqualStrings("\r\nInjected: value\r\n\x00", binary_response[opaque_start..]);
}

test "overload refusals carry whole-second Retry-After only on 429 and 503" {
    var storage: [1024]u8 = undefined;
    const refused = try encodeJsonResponseRetry(&storage, .service_unavailable, "{}", false, 1);
    try testing.expect(std.mem.startsWith(u8, refused, "HTTP/1.1 503 Service Unavailable\r\n"));
    try testing.expect(std.mem.indexOf(u8, refused, "Connection: keep-alive\r\nCache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\nRetry-After: 1\r\n\r\n{}") != null);
    const quota = try encodeJsonResponseRetry(&storage, .too_many_requests, "{}", true, 7);
    try testing.expect(std.mem.indexOf(u8, quota, "Retry-After: 7\r\n") != null);
    const ok = try encodeJsonResponseRetry(&storage, .ok, "{}", false, 3);
    try testing.expect(std.mem.indexOf(u8, ok, "Retry-After") == null);
    var other: [1024]u8 = undefined;
    try testing.expectEqualSlices(u8, try encodeJsonResponseMode(&storage, .service_unavailable, "{}", true), try encodeJsonResponseRetry(&other, .service_unavailable, "{}", true, null));
}
