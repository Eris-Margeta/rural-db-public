//! Darwin RS-04 watcher of the live NOTIFY vnode. The engine owns both the
//! vnode descriptor and this queue. Callers wait on their own queue duplicate
//! and let the engine consume events while holding its mutex.
const std = @import("std");

const c = std.c;
const Kevent = std.posix.Kevent;
const terminal = c.NOTE.DELETE | c.NOTE.RENAME | c.NOTE.REVOKE;
const no_wait: c.timespec = .{ .sec = 0, .nsec = 0 };

pub const Watch = struct {
    fd: c_int = -1,
    invalidated: bool = false,

    pub fn close(self: *Watch) void {
        if (self.fd >= 0) _ = c.close(self.fd);
        self.fd = -1;
    }

    pub fn duplicate(self: *Watch, vnode: std.posix.fd_t) error{NotifyUnavailable}!c_int {
        if (self.invalidated) return error.NotifyUnavailable;
        if (self.fd < 0) {
            const fd = c.kqueue();
            if (fd < 0) return error.NotifyUnavailable;
            errdefer _ = c.close(fd);
            if (c.fcntl(fd, c.F.SETFD, @as(c_int, std.posix.FD_CLOEXEC)) < 0)
                return error.NotifyUnavailable;
            const changes = [_]Kevent{.{
                .ident = @intCast(vnode),
                .filter = c.EVFILT.VNODE,
                .flags = c.EV.ADD | c.EV.CLEAR,
                .fflags = c.NOTE.WRITE | c.NOTE.EXTEND | c.NOTE.ATTRIB | terminal,
                .data = 0,
                .udata = 0,
            }};
            var no_events: [0]Kevent = .{};
            while (true) {
                switch (c.errno(c.kevent(fd, &changes, changes.len, &no_events, 0, &no_wait))) {
                    .SUCCESS => break,
                    .INTR => continue,
                    else => return error.NotifyUnavailable,
                }
            }
            self.fd = fd;
        }
        const caller = c.fcntl(self.fd, c.F.DUPFD_CLOEXEC, @as(c_int, 0));
        if (caller < 0) return error.NotifyUnavailable;
        return caller;
    }

    pub fn drain(self: *Watch) error{NotifyUnavailable}!void {
        if (self.invalidated) return error.NotifyUnavailable;
        if (self.fd < 0) return;
        const no_changes: [0]Kevent = .{};
        // Exactly one EV_CLEAR filter. One retrieval consumes its coalesced
        // event without chasing an active writer. The caller reads the
        // generation next, so a publication after that read leaves an event.
        var events: [1]Kevent = undefined;
        while (true) {
            const n = c.kevent(self.fd, &no_changes, 0, &events, events.len, &no_wait);
            switch (c.errno(n)) {
                .INTR => continue,
                .SUCCESS => {
                    if (n == 0) return;
                    const event = events[0];
                    if (event.flags & (c.EV.ERROR | c.EV.EOF) == 0 and event.fflags & terminal == 0)
                        return;
                },
                else => {},
            }
            // This descriptor watched an inode. It cannot safely follow a
            // replaced pathname. Require a fresh engine and subscription.
            self.invalidated = true;
            self.close();
            return error.NotifyUnavailable;
        }
    }
};
