const std = @import("std");
const Router = @import("router");

const ControlLog = Router.Debug.ControlLog;
const IPv4 = Router.Protocols.IPv4.IPv4;
const Mac = Router.Protocols.Ethernet.Mac;
const NicApi = Router.Nic.Api.Api;

const requestFrame = Router.Protocols.Arp.requestFrame;
const sameVlan = Router.Protocols.Ethernet.sameVlan;

pub const DhcpTable = struct {
    pub const lease_bank_size = LeaseStore.bank_size;
    pub const MAX_CLIENT_ID_LEN = 255;

    pub const Client = union(enum) {
        id: []const u8,
        mac: Mac,
    };

    pub const OwnedClient = union(enum) {
        id: struct {
            len: u8,
            bytes: [MAX_CLIENT_ID_LEN]u8,
        },
        mac: Mac,
    };

    pub const LeaseState = enum {
        unassigned,
        probing,
        offered,
        bound,
        quarantined,

        fn assigned(self: LeaseState) bool {
            return switch (self) {
                .probing, .offered, .bound => true,
                .unassigned, .quarantined => false,
            };
        }
    };

    pub const Entry = struct {
        ip: IPv4,
        last_owner: Mac = unknown_mac,
        state: LeaseState = .unassigned,
        client: OwnedClient = .{ .mac = unknown_mac },
        mac: Mac = unknown_mac,
        deadline: std.Io.Timestamp = .zero,
        probe: ?Probe = null,
        offered_vlan_tags: ?[]u8 = null,
        quarantine: ?Quarantine = null,
    };

    pub const LanRequest = struct {
        xid: u32,
        client_ip: IPv4,
        broadcast_flag: bool,
        vlan_tags: []u8,
    };

    const Probe = struct {
        request: LanRequest,
        kind: enum { offer, ack },
        sent_at: ?std.Io.Timestamp = null,
    };

    const Quarantine = struct {
        quarantine_seconds: i64 = initial_quarantine_seconds,
        // A null VLAN stack keeps the address unavailable until it can be verified.
        vlan_tags: ?[]u8 = null,
        probes_sent: u2 = 0,
    };

    pub const Offer = union(enum) {
        unavailable,
        probing,
        ready: IPv4,
    };

    pub const Table = std.MultiArrayList(Entry);
    pub const IpPool = std.ArrayList(IPv4);

    const initial_quarantine_seconds = 600;
    const unknown_mac: Mac = @splat(0);

    alloc: std.mem.Allocator,
    reclaim: ?usize = null,
    reclaim_at: std.Io.Timestamp = .zero,
    io: std.Io,
    table: Table,
    lease_store: ?LeaseStore = null,
    pending_probes: usize = 0,

    pub fn init(alloc: std.mem.Allocator, io: std.Io, ip_pool: IpPool) !DhcpTable {
        var table: Table = .empty;
        try table.setCapacity(alloc, ip_pool.items.len);
        for (ip_pool.items) |ip| table.appendAssumeCapacity(.{ .ip = ip });

        var pool = ip_pool;
        pool.deinit(alloc);
        return .{ .alloc = alloc, .io = io, .table = table };
    }

    pub fn attachLeaseStore(
        self: *DhcpTable,
        file: std.Io.File,
        banks: [2][]u8,
        lan_ip: IPv4,
    ) !void {
        const store: LeaseStore = .{
            .io = self.io,
            .file = file,
            .banks = banks,
            .lan_ip = lan_ip,
        };
        std.debug.assert(self.lease_store == null and self.count(.unassigned) == self.table.len);

        for (self.table.items(.ip), 0..) |ip, index| {
            const saved = store.read(ip) catch |err| switch (err) {
                error.CorruptLeaseRecord => {
                    std.log.scoped(.dhcp).warn(
                        "keeping {f} unavailable because neither lease copy is valid",
                        .{ControlLog.ip(ip)},
                    );
                    self.table.set(index, .{ .ip = ip, .state = .quarantined, .quarantine = .{} });
                    continue;
                },
                else => return err,
            };
            const record = saved orelse continue;
            var entry: Entry = .{ .ip = ip, .last_owner = record.last_owner };
            const deadline = std.Io.Timestamp.fromNanoseconds(
                @as(i96, record.deadline_ms) * std.time.ns_per_ms,
            );
            switch (record.kind) {
                .free => {},
                .mac, .client_id => {
                    if (!self.isExpired(deadline)) {
                        const client: Client = if (record.kind == .mac)
                            .{ .mac = record.last_owner }
                        else
                            .{ .id = record.data[0..record.len] };
                        if (self.lookupByClient(client) != null) return error.DuplicateSavedLease;
                        entry.state = .bound;
                        entry.client = try ownedClient(client);
                        entry.mac = record.last_owner;
                        entry.deadline = deadline;
                    }
                },
                .quarantine, .quarantine_vlan => {
                    if (record.quarantine_seconds < initial_quarantine_seconds or
                        record.quarantine_seconds > 3600)
                        return error.InvalidSavedQuarantine;

                    entry.state = .quarantined;
                    entry.deadline = deadline;
                    entry.quarantine = .{
                        .quarantine_seconds = record.quarantine_seconds,
                        .vlan_tags = if (record.kind == .quarantine_vlan)
                            try self.alloc.dupe(u8, record.data[0..record.len])
                        else
                            null,
                    };
                },
            }
            self.table.set(index, entry);
        }
        self.lease_store = store;
    }

    fn commit(self: *DhcpTable, entry: Entry) !void {
        const store = if (self.lease_store) |*value| value else return;
        var record: LeaseStore.Record = .{
            .kind = .free,
            .deadline_ms = entry.deadline.toMilliseconds(),
            .last_owner = entry.last_owner,
        };
        switch (entry.state) {
            .unassigned => {},
            .bound => {
                record.kind = .mac;
                switch (entry.client) {
                    .mac => {},
                    .id => |id| {
                        record.kind = .client_id;
                        record.len = id.len;
                        @memcpy(record.data[0..id.len], id.bytes[0..id.len]);
                    },
                }
            },
            .quarantined => {
                record.kind = .quarantine;
                const quarantine = entry.quarantine.?;
                record.quarantine_seconds = @intCast(quarantine.quarantine_seconds);
                if (quarantine.vlan_tags) |tags| {
                    if (tags.len <= record.data.len) {
                        record.kind = .quarantine_vlan;
                        record.len = @intCast(tags.len);
                        @memcpy(record.data[0..tags.len], tags);
                    }
                }
            },
            .probing, .offered => unreachable,
        }
        try store.commit(entry.ip, record);
    }

    pub fn deinit(self: *DhcpTable, alloc: std.mem.Allocator) void {
        for (0..self.table.len) |index| self.freePending(index);
        self.table.deinit(alloc);
    }

    fn freePending(self: *DhcpTable, index: usize) void {
        if (self.table.items(.probe)[index]) |probe| {
            self.alloc.free(probe.request.vlan_tags);
            self.pending_probes -= 1;
        }
        if (self.table.items(.offered_vlan_tags)[index]) |tags| self.alloc.free(tags);
        if (self.table.items(.quarantine)[index]) |quarantine| {
            if (quarantine.vlan_tags) |tags| self.alloc.free(tags);
        }
    }

    pub fn count(self: *const DhcpTable, state: LeaseState) usize {
        return std.mem.countScalar(LeaseState, self.table.items(.state), state);
    }

    pub fn assignedCount(self: *const DhcpTable) usize {
        return self.table.len - self.count(.unassigned) - self.count(.quarantined);
    }

    pub fn slot(self: *const DhcpTable, ip: IPv4) ?usize {
        for (self.table.items(.ip), 0..) |candidate, index| {
            if (std.meta.eql(candidate, ip)) return index;
        }
        return null;
    }

    fn isExpired(self: *DhcpTable, deadline: std.Io.Timestamp) bool {
        return deadline.untilNow(self.io, .real).toNanoseconds() >= 0;
    }

    fn checkExpiry(self: *DhcpTable, index: usize) void {
        const state = self.table.items(.state)[index];
        if (!state.assigned() or !self.isExpired(self.table.items(.deadline)[index])) return;

        const entry = self.table.get(index);
        ControlLog.event(.dhcp, .lan, "lease_expired ip={f} mac={x} previous={t}", .{
            ControlLog.ip(entry.ip), &entry.mac, entry.state,
        });
        self.freePending(index);
        self.table.set(index, .{ .ip = entry.ip, .last_owner = entry.last_owner });
    }

    fn sameClient(a: OwnedClient, b: Client) bool {
        return switch (a) {
            .id => |id| switch (b) {
                .id => |bytes| std.mem.eql(u8, id.bytes[0..id.len], bytes),
                .mac => false,
            },
            .mac => |mac| switch (b) {
                .id => false,
                .mac => |other| std.meta.eql(mac, other),
            },
        };
    }

    fn ownedClient(client: Client) !OwnedClient {
        return switch (client) {
            .mac => |mac| .{ .mac = mac },
            .id => |bytes| blk: {
                if (bytes.len > MAX_CLIENT_ID_LEN) return error.ClientIdTooLong;
                var id: OwnedClient = .{ .id = .{
                    .len = @intCast(bytes.len),
                    .bytes = undefined,
                } };
                @memcpy(id.id.bytes[0..bytes.len], bytes);
                break :blk id;
            },
        };
    }

    pub fn lookupByClient(self: *DhcpTable, client: Client) ?usize {
        for (self.table.items(.client), 0..) |owner, index| {
            if (!self.table.items(.state)[index].assigned() or !sameClient(owner, client)) continue;
            self.checkExpiry(index);
            if (self.table.items(.state)[index].assigned()) return index;
        }
        return null;
    }

    pub fn lookupByIp(self: *DhcpTable, ip: IPv4) ?usize {
        const index = self.slot(ip) orelse return null;
        self.checkExpiry(index);
        return if (self.table.items(.state)[index].assigned()) index else null;
    }

    fn reserve(
        self: *DhcpTable,
        index: usize,
        client: Client,
        mac: Mac,
        duration: std.Io.Duration,
        pending: ?Probe,
    ) !void {
        const previous = self.table.get(index);
        var entry: Entry = .{
            .ip = previous.ip,
            .last_owner = previous.last_owner,
            .client = try ownedClient(client),
            .mac = mac,
            .state = if (pending == null) .offered else .probing,
            .deadline = std.Io.Timestamp.now(self.io, .real).addDuration(duration),
            .probe = pending,
        };
        if (entry.probe) |*probe| {
            probe.request.vlan_tags = try self.alloc.dupe(u8, probe.request.vlan_tags);
            self.pending_probes += 1;
        }

        if (previous.state == .offered and !sameClient(previous.client, client)) {
            ControlLog.event(.dhcp, .lan, "lease_evicted ip={f} mac={x} previous=offered", .{
                ControlLog.ip(previous.ip), &previous.mac,
            });
        }
        self.freePending(index);
        self.table.set(index, entry);
        ControlLog.event(.dhcp, .lan, "lease_{t} ip={f} mac={x} duration_s={d}", .{
            entry.state, ControlLog.ip(entry.ip), &mac, duration.toSeconds(),
        });
    }

    pub fn offer(
        self: *DhcpTable,
        client: Client,
        mac: Mac,
        preferred_ip: ?IPv4,
        duration: std.Io.Duration,
        request: ?LanRequest,
    ) !Offer {
        const pending: ?Probe = if (self.lease_store != null and request != null)
            .{ .request = request.?, .kind = .offer }
        else
            null;
        if (self.lookupByClient(client)) |index| {
            const entry = self.table.get(index);
            if (entry.state == .probing) {
                if (pending) |probe| self.refreshProbe(index, mac, probe);
                return .probing;
            }
            if (pending) |probe| {
                if (entry.offered_vlan_tags) |tags| {
                    if (!sameVlan(tags, probe.request.vlan_tags)) {
                        if (!std.meta.eql(entry.mac, mac)) return .unavailable;
                        try self.reserve(index, client, mac, duration, probe);
                        return .probing;
                    }
                }
            }
            return .{ .ready = entry.ip };
        }

        const selected = pick: {
            var requested: ?usize = null;
            var unused: ?usize = null;
            var available: ?usize = null;
            var oldest_offer: ?usize = null;
            for (0..self.table.len) |index| {
                self.checkExpiry(index);
                const entry = self.table.get(index);
                switch (entry.state) {
                    .unassigned => {
                        if (std.meta.eql(entry.last_owner, unknown_mac)) {
                            if (unused == null) unused = index;
                        } else if (std.meta.eql(entry.last_owner, mac)) {
                            break :pick index;
                        }
                        if (preferred_ip) |ip| {
                            if (std.meta.eql(entry.ip, ip)) requested = index;
                        }
                        if (available == null) available = index;
                    },
                    .offered => {
                        if (oldest_offer == null or
                            entry.deadline.toNanoseconds() <
                                self.table.items(.deadline)[oldest_offer.?].toNanoseconds())
                            oldest_offer = index;
                    },
                    .bound, .probing, .quarantined => {},
                }
            }
            if (requested orelse unused orelse available orelse oldest_offer) |index|
                break :pick index;
            self.startReclaim();
            return .unavailable;
        };

        try self.reserve(selected, client, mac, duration, pending);
        return if (pending != null) .probing else .{ .ready = self.table.items(.ip)[selected] };
    }

    fn refreshProbe(self: *DhcpTable, index: usize, mac: Mac, pending: Probe) void {
        const probe = &self.table.items(.probe)[index].?;
        if (probe.kind != pending.kind or !std.meta.eql(self.table.items(.mac)[index], mac)) return;
        if (probe.request.vlan_tags.len != pending.request.vlan_tags.len or
            !sameVlan(probe.request.vlan_tags, pending.request.vlan_tags)) return;
        probe.request.xid = pending.request.xid;
        probe.request.client_ip = pending.request.client_ip;
        probe.request.broadcast_flag = pending.request.broadcast_flag;
        @memcpy(probe.request.vlan_tags, pending.request.vlan_tags);
    }

    /// Returns false while an unassigned address is being checked.
    pub fn bindLan(
        self: *DhcpTable,
        client: Client,
        mac: Mac,
        ip: IPv4,
        duration: std.Io.Duration,
        offer_duration: std.Io.Duration,
        request: LanRequest,
    ) !bool {
        if (self.lease_store != null) {
            const pending: Probe = .{ .request = request, .kind = .ack };
            if (self.lookupByClient(client)) |index| {
                const entry = self.table.get(index);
                if (entry.state == .probing) {
                    if (!std.meta.eql(entry.ip, ip)) return error.InvalidIP;
                    if (!std.meta.eql(entry.mac, mac)) return error.InvalidMac;
                    self.refreshProbe(index, mac, pending);
                    return false;
                }
                if (entry.offered_vlan_tags) |tags| {
                    if (!sameVlan(tags, request.vlan_tags)) {
                        if (!std.meta.eql(entry.ip, ip)) return error.InvalidIP;
                        if (!std.meta.eql(entry.mac, mac)) return error.InvalidMac;
                        try self.reserve(index, client, mac, offer_duration, pending);
                        return false;
                    }
                }
            } else {
                const index = self.slot(ip) orelse return error.InvalidIP;
                self.checkExpiry(index);
                if (self.table.items(.state)[index] != .unassigned) return error.InvalidIP;
                try self.reserve(index, client, mac, offer_duration, pending);
                return false;
            }
        }
        try self.bindOrRenew(client, mac, ip, duration);
        return true;
    }

    /// The table retains the VLAN bytes for an offer. The caller owns them for an ACK.
    pub fn tickProbe(self: *DhcpTable, device: NicApi, offer_duration: std.Io.Duration) !?Entry {
        if (self.pending_probes == 0) return null;
        const now = std.Io.Timestamp.now(self.io, .boot);
        for (0..self.table.len) |index| {
            const pending = self.table.items(.probe);
            if (pending[index] == null) continue;
            self.checkExpiry(index);
            const probe = if (pending[index]) |*value| value else continue;
            if (probe.sent_at) |sent| {
                if (sent.durationTo(now).toNanoseconds() < std.time.ns_per_s) continue;

                const entry = self.table.get(index);
                pending[index] = null;
                self.pending_probes -= 1;
                self.table.items(.state)[index] = .offered;
                const now_real = std.Io.Timestamp.now(self.io, .real);
                self.table.items(.deadline)[index] = now_real.addDuration(offer_duration);
                if (entry.probe.?.kind == .offer) {
                    self.table.items(.offered_vlan_tags)[index] = entry.probe.?.request.vlan_tags;
                    ControlLog.event(.dhcp, .lan, "lease_offered ip={f} mac={x} duration_s={d}", .{
                        ControlLog.ip(entry.ip), &entry.mac, offer_duration.toSeconds(),
                    });
                }
                return entry;
            }
            const ip = self.table.items(.ip)[index];
            device.transmit(try requestFrame(device, .lan, .{0} ** 4, ip, probe.request.vlan_tags));
            probe.sent_at = std.Io.Timestamp.now(self.io, .boot);
        }
        return null;
    }

    /// With a mapped store, commit the lease before the caller can acknowledge it.
    pub fn bindOrRenew(
        self: *DhcpTable,
        client: Client,
        mac: Mac,
        ip: IPv4,
        duration: std.Io.Duration,
    ) !void {
        const index = self.slot(ip) orelse return error.InvalidIP;
        const current = self.lookupByClient(client);
        self.checkExpiry(index);
        var entry = self.table.get(index);
        if (current) |existing| {
            if (existing != index) return error.InvalidIP;
            if (!std.meta.eql(entry.mac, mac)) return error.InvalidMac;
            if (entry.state == .probing) return error.ProbePending;
        } else if (entry.state != .unassigned) {
            return error.InvalidIP;
        }

        const renewing = entry.state == .bound;
        entry.state = .bound;
        entry.client = try ownedClient(client);
        entry.mac = mac;
        entry.last_owner = mac;
        entry.deadline = std.Io.Timestamp.now(self.io, .real).addDuration(duration);
        try self.commit(entry);
        if (entry.offered_vlan_tags) |tags| self.alloc.free(tags);
        entry.offered_vlan_tags = null;
        self.table.set(index, entry);
        ControlLog.event(.dhcp, .lan, "lease_{s} ip={f} mac={x} duration_s={d}", .{
            if (renewing) "renewed" else "bound", ControlLog.ip(ip), &mac, duration.toSeconds(),
        });
    }

    fn matchingLease(self: *DhcpTable, client: Client, mac: Mac, ip: IPv4) ?usize {
        const index = self.lookupByIp(ip) orelse return null;
        const entry = self.table.get(index);
        if (!sameClient(entry.client, client) or !std.meta.eql(entry.mac, mac)) return null;
        return index;
    }

    pub fn matchesOffer(self: *DhcpTable, client: Client, mac: Mac, ip: IPv4, vlan_tags: []const u8) bool {
        const index = self.matchingLease(client, mac, ip) orelse return false;
        const entry = self.table.get(index);
        if (entry.state != .offered) return false;
        return if (entry.offered_vlan_tags) |tags| sameVlan(tags, vlan_tags) else vlan_tags.len == 0;
    }

    pub fn release(self: *DhcpTable, client: Client, mac: Mac, ip: IPv4) void {
        const index = self.matchingLease(client, mac, ip) orelse
            return ControlLog.event(.dhcp, .lan, "release_ignored ip={f} mac={x}", .{ ControlLog.ip(ip), &mac });
        const entry = self.table.get(index);
        const available: Entry = .{ .ip = ip, .last_owner = entry.last_owner };
        self.commit(available) catch |err| {
            std.log.scoped(.dhcp).err("persisting release for {f}: {t}", .{
                ControlLog.ip(ip),
                err,
            });
            return;
        };
        self.freePending(index);
        self.table.set(index, available);
        ControlLog.event(.dhcp, .lan, "lease_released ip={f} mac={x} previous={t}", .{
            ControlLog.ip(ip),
            &mac,
            entry.state,
        });
    }

    pub fn decline(
        self: *DhcpTable,
        client: Client,
        mac: Mac,
        ip: IPv4,
        vlan_tags: []const u8,
    ) void {
        const index = self.matchingLease(client, mac, ip) orelse
            return ControlLog.event(.dhcp, .lan, "decline_ignored ip={f} mac={x}", .{ ControlLog.ip(ip), &mac });
        self.quarantineSlot(index, vlan_tags);
    }

    fn quarantineSlot(self: *DhcpTable, index: usize, vlan_tags: []const u8) void {
        const previous = self.table.get(index);
        const tags = self.alloc.dupe(u8, vlan_tags) catch blk: {
            std.log.scoped(.dhcp).warn(
                "iface=lan ip={f} keeping declined address excluded, could not save VLAN tags",
                .{ControlLog.ip(previous.ip)},
            );
            break :blk null;
        };
        const entry: Entry = .{
            .ip = previous.ip,
            .last_owner = previous.last_owner,
            .state = .quarantined,
            .deadline = std.Io.Timestamp.now(self.io, .real).addDuration(
                .fromSeconds(initial_quarantine_seconds),
            ),
            .quarantine = .{ .vlan_tags = tags },
        };
        self.commit(entry) catch |err|
            std.log.scoped(.dhcp).err(
                "persisting quarantine for {f}: {t}",
                .{ ControlLog.ip(entry.ip), err },
            );
        self.freePending(index);
        self.table.set(index, entry);
        ControlLog.event(.dhcp, .lan, "quarantined ip={f} seconds={d}", .{
            ControlLog.ip(entry.ip),
            initial_quarantine_seconds,
        });
    }

    fn probeDelay(self: *DhcpTable, min_ms: u32) std.Io.Duration {
        const source: std.Random.IoSource = .{ .io = self.io };
        return .fromMilliseconds(source.interface().intRangeAtMost(u32, min_ms, min_ms + 1000));
    }

    pub fn nextWork(self: *DhcpTable) ?std.Io.Timestamp {
        var next: ?std.Io.Timestamp = if (self.reclaim != null) self.reclaim_at else null;
        if (self.pending_probes == 0) return next;
        for (self.table.items(.probe)) |pending| {
            const probe = pending orelse continue;
            const at: std.Io.Timestamp = if (probe.sent_at) |sent| sent.addDuration(.fromSeconds(1)) else .zero;
            if (next == null or at.nanoseconds < next.?.nanoseconds) next = at;
        }
        return next;
    }

    fn startReclaim(self: *DhcpTable) void {
        if (self.reclaim != null) return;
        for (self.table.items(.quarantine), 0..) |*quarantine, index| {
            const excluded = if (quarantine.*) |*entry| entry else continue;
            if (excluded.vlan_tags == null or
                !self.isExpired(self.table.items(.deadline)[index]))
                continue;
            self.reclaim_at = std.Io.Timestamp.now(self.io, .boot).addDuration(self.probeDelay(0));
            excluded.probes_sent = 0;
            self.reclaim = index;
            ControlLog.event(.dhcp, .lan, "reclaim_started ip={f}", .{
                ControlLog.ip(self.table.items(.ip)[index]),
            });
            return;
        }
    }

    pub fn tickReclaim(self: *DhcpTable, device: NicApi) !void {
        const index = self.reclaim orelse return;
        if (self.reclaim_at.nanoseconds > std.Io.Timestamp.now(self.io, .boot).nanoseconds) return;
        const ip = self.table.items(.ip)[index];
        const quarantine = &self.table.items(.quarantine)[index].?;
        errdefer self.reclaim = null;
        if (quarantine.probes_sent == 3) {
            const available: Entry = .{
                .ip = ip,
                .last_owner = self.table.items(.last_owner)[index],
            };
            try self.commit(available);
            self.freePending(index);
            self.table.set(index, available);
            self.reclaim = null;
            ControlLog.event(.dhcp, .lan, "reclaimed ip={f}", .{ControlLog.ip(ip)});
            return;
        }

        device.transmit(try requestFrame(device, .lan, .{0} ** 4, ip, quarantine.vlan_tags.?));
        quarantine.probes_sent += 1;
        const delay: std.Io.Duration = if (quarantine.probes_sent == 3)
            .fromSeconds(2)
        else
            self.probeDelay(1000);
        self.reclaim_at = std.Io.Timestamp.now(self.io, .boot).addDuration(delay);
    }

    pub fn observeConflict(self: *DhcpTable, ip: IPv4, mac: Mac, vlan_tags: []const u8) void {
        if (self.pending_probes == 0 and self.reclaim == null) return;
        const index = self.slot(ip) orelse return;
        var entry = self.table.get(index);
        if (entry.probe) |probe| {
            if (!std.meta.eql(entry.mac, mac) and sameVlan(probe.request.vlan_tags, vlan_tags))
                self.quarantineSlot(index, vlan_tags);
            return;
        }

        const reclaim = self.reclaim orelse return;
        if (reclaim != index) return;
        const quarantine = &entry.quarantine.?;
        if (!sameVlan(quarantine.vlan_tags.?, vlan_tags)) return;
        quarantine.quarantine_seconds = @min(2 * quarantine.quarantine_seconds, 3600);
        quarantine.probes_sent = 0;
        entry.deadline = std.Io.Timestamp.now(self.io, .real).addDuration(
            .fromSeconds(quarantine.quarantine_seconds),
        );
        self.commit(entry) catch |err|
            std.log.scoped(.dhcp).err("persisting quarantine for {f}: {t}", .{
                ControlLog.ip(ip),
                err,
            });
        self.table.set(index, entry);
        self.reclaim = null;
        std.log.scoped(.dhcp).warn("iface=lan arp_conflict ip={f} mac={x} quarantine_s={d}", .{
            ControlLog.ip(ip), &mac, quarantine.quarantine_seconds,
        });
    }
};

/// A record starts at generation 1 in B. Even generations belong to A.
fn RecordPair(comptime Record: type) type {
    const size = @sizeOf(Record);
    const crc_offset = @offsetOf(Record, "crc_le");
    comptime {
        std.debug.assert(@offsetOf(Record, "generation_le") == 0);
        std.debug.assert(crc_offset + @sizeOf(u32) == size);
    }

    return struct {
        banks: [2]*[size]u8,

        pub fn at(banks: [2][]u8, offset: usize) @This() {
            return .{ .banks = .{
                banks[0][offset..][0..size],
                banks[1][offset..][0..size],
            } };
        }

        fn generation(self: @This(), bank: usize) u64 {
            const bytes = self.banks[bank];
            const record = std.mem.bytesAsValue(Record, bytes);
            const gen = std.mem.littleToNative(u64, record.generation_le);
            if (gen == 0 or gen & 1 != bank) return 0;
            const crc = std.mem.littleToNative(u32, record.crc_le);
            return if (std.hash.Crc32.hash(bytes[0..crc_offset]) == crc) gen else 0;
        }

        pub fn read(self: @This()) ?*align(1) const Record {
            const a = self.generation(0);
            const b = self.generation(1);
            if (a == 0 and b == 0) return null;
            return std.mem.bytesAsValue(Record, self.banks[@intFromBool(b > a)]);
        }

        pub fn write(self: @This(), record: Record) void {
            var stored = record;
            const gen = @max(self.generation(0), self.generation(1)) + 1;
            stored.generation_le = std.mem.nativeToLittle(u64, gen);
            const bytes = std.mem.asBytes(&stored);
            stored.crc_le = std.mem.nativeToLittle(u32, std.hash.Crc32.hash(bytes[0..crc_offset]));
            self.banks[gen & 1].* = bytes.*;
        }
    };
}

const LeaseStore = struct {
    const record_size = @sizeOf(DiskRecord);
    const bank_size = 256 * record_size;

    const max_data_len = 255;
    const Kind = enum(u8) { free, mac, client_id, quarantine, quarantine_vlan };
    const Record = struct {
        kind: Kind,
        deadline_ms: i64 = 0,
        // Free and quarantined addresses retain the MAC of their last binding.
        last_owner: Mac = @splat(0),
        quarantine_seconds: u16 = 0,
        len: u8 = 0,
        data: [max_data_len]u8 = @splat(0),
    };

    const DiskRecord = extern struct {
        generation_le: u64 = 0,
        deadline_ms_le: i64,
        ip: IPv4,
        last_owner: Mac,
        quarantine_seconds_le: u16,
        kind: u8,
        len: u8,
        data: [max_data_len]u8 = @splat(0),
        reserved: [31]u8 = @splat(0),
        crc_le: u32 = 0,
    };

    comptime {
        std.debug.assert(record_size == 320);
        std.debug.assert(@offsetOf(DiskRecord, "data") == 30);
    }

    io: std.Io,
    file: std.Io.File,
    banks: [2][]u8,
    lan_ip: [4]u8,
    failed: bool = false,

    fn pair(self: *const LeaseStore, ip: [4]u8) RecordPair(DiskRecord) {
        return RecordPair(DiskRecord).at(self.banks, @as(usize, ip[3]) * record_size);
    }

    pub fn read(self: *const LeaseStore, ip: [4]u8) !?Record {
        if (!std.mem.eql(u8, ip[0..3], self.lan_ip[0..3])) return error.InvalidLeaseAddress;
        const slots = self.pair(ip);
        const disk = slots.read() orelse {
            if (std.mem.allEqual(u8, slots.banks[0], 0) and
                std.mem.allEqual(u8, slots.banks[1], 0))
                return null;
            return error.CorruptLeaseRecord;
        };
        if (!std.mem.eql(u8, &disk.ip, &ip) or disk.kind > @intFromEnum(Kind.quarantine_vlan))
            return error.CorruptLeaseRecord;
        return .{
            .kind = @enumFromInt(disk.kind),
            .deadline_ms = std.mem.littleToNative(i64, disk.deadline_ms_le),
            .last_owner = disk.last_owner,
            .quarantine_seconds = std.mem.littleToNative(u16, disk.quarantine_seconds_le),
            .len = disk.len,
            .data = disk.data,
        };
    }

    pub fn commit(self: *LeaseStore, ip: [4]u8, record: Record) !void {
        if (self.failed) return error.LeaseStoreWriteFailed;
        _ = try self.read(ip);
        var disk: DiskRecord = .{
            .deadline_ms_le = std.mem.nativeToLittle(i64, record.deadline_ms),
            .ip = ip,
            .last_owner = record.last_owner,
            .quarantine_seconds_le = std.mem.nativeToLittle(u16, record.quarantine_seconds),
            .kind = @intFromEnum(record.kind),
            .len = record.len,
        };
        @memcpy(disk.data[0..record.len], record.data[0..record.len]);
        self.pair(ip).write(disk);

        errdefer self.failed = true;
        try self.file.sync(self.io);
    }
};

const test_ip1: IPv4 = .{ 192, 168, 1, 10 };
const test_ip2: IPv4 = .{ 192, 168, 1, 11 };
const test_ip3: IPv4 = .{ 192, 168, 1, 12 };
const test_mac: Mac = .{ 1, 2, 3, 4, 5, 6 };

fn testTable(ips: []const IPv4) !DhcpTable {
    const alloc = std.testing.allocator;
    var pool: DhcpTable.IpPool = .empty;
    errdefer pool.deinit(alloc);
    try pool.appendSlice(alloc, ips);
    return DhcpTable.init(alloc, std.testing.io, pool);
}

fn testOffer(
    table: *DhcpTable,
    client: DhcpTable.Client,
    mac: Mac,
    preferred_ip: ?IPv4,
    duration: std.Io.Duration,
) !?IPv4 {
    return switch (try table.offer(client, mac, preferred_ip, duration, null)) {
        .ready => |ip| ip,
        .unavailable => null,
        .probing => unreachable,
    };
}

test "DHCP offer, bind, reconnect, and renew keep an active client's address" {
    const alloc = std.testing.allocator;
    var table = try testTable(&.{ test_ip1, test_ip2 });
    defer table.deinit(alloc);
    const client: DhcpTable.Client = .{ .id = "client-a" };

    try std.testing.expectEqual(
        test_ip1,
        try testOffer(&table, client, test_mac, test_ip1, .fromSeconds(30)),
    );
    const offer_index = table.lookupByClient(client).?;
    try std.testing.expectEqual(DhcpTable.LeaseState.offered, table.table.items(.state)[offer_index]);

    try std.testing.expectEqual(
        test_ip1,
        try testOffer(&table, client, test_mac, test_ip2, .fromSeconds(30)),
    );
    try std.testing.expectEqual(@as(usize, 1), table.assignedCount());
    try table.bindOrRenew(client, test_mac, test_ip1, .fromSeconds(60));
    const bound_entry = table.table.get(table.lookupByClient(client).?);
    try std.testing.expectEqual(DhcpTable.LeaseState.bound, bound_entry.state);

    try std.testing.expectEqual(
        test_ip1,
        try testOffer(&table, client, test_mac, test_ip2, .fromSeconds(30)),
    );
    const reconnected_entry = table.table.get(table.lookupByClient(client).?);
    try std.testing.expectEqual(bound_entry.deadline, reconnected_entry.deadline);
    try std.testing.expectEqual(DhcpTable.LeaseState.bound, reconnected_entry.state);

    try table.bindOrRenew(client, test_mac, test_ip1, .fromSeconds(120));
    const renewed_entry = table.table.get(table.lookupByClient(client).?);
    try std.testing.expect(renewed_entry.deadline.toNanoseconds() > bound_entry.deadline.toNanoseconds());
    try std.testing.expectEqual(@as(usize, 1), table.assignedCount());
    try std.testing.expectEqual(@as(usize, 1), table.count(.unassigned));
}

test "DHCP rejects another client's address and invalid renewals without changing the lease" {
    const alloc = std.testing.allocator;
    var table = try testTable(&.{ test_ip1, test_ip2 });
    defer table.deinit(alloc);
    const client_a: DhcpTable.Client = .{ .id = "client-a" };
    const other_mac: Mac = .{ 6, 5, 4, 3, 2, 1 };
    const client_b: DhcpTable.Client = .{ .mac = other_mac };

    try table.bindOrRenew(client_a, test_mac, test_ip1, .fromSeconds(60));
    try std.testing.expectError(
        error.InvalidIP,
        table.bindOrRenew(client_b, other_mac, test_ip1, .fromSeconds(30)),
    );
    try std.testing.expectError(
        error.InvalidMac,
        table.bindOrRenew(client_a, other_mac, test_ip1, .fromSeconds(60)),
    );
    try std.testing.expectError(
        error.InvalidIP,
        table.bindOrRenew(client_a, test_mac, test_ip2, .fromSeconds(60)),
    );
    table.release(client_b, test_mac, test_ip1);
    table.release(client_a, test_mac, test_ip2);
    try std.testing.expectEqual(@as(usize, 1), table.assignedCount());
    try std.testing.expectEqual(test_ip1, table.table.items(.ip)[0]);

    table.release(client_a, test_mac, test_ip1);
    try std.testing.expectEqual(@as(usize, 0), table.assignedCount());
    try std.testing.expectEqual(
        test_ip1,
        try testOffer(&table, client_b, other_mac, test_ip1, .fromSeconds(30)),
    );
}

test "DHCP expiry reclaims multiple addresses while retaining a live lease" {
    const alloc = std.testing.allocator;
    var table = try testTable(&.{ test_ip1, test_ip2, test_ip3 });
    defer table.deinit(alloc);
    const client_a: DhcpTable.Client = .{ .id = "client-a" };
    const client_b: DhcpTable.Client = .{ .id = "client-b" };
    const client_c: DhcpTable.Client = .{ .id = "client-c" };

    // Bind these so the full-pool case is not eligible for oldest-offer
    // reclamation; this test is about expiry.
    try table.bindOrRenew(client_a, test_mac, test_ip1, .fromSeconds(60));
    try table.bindOrRenew(client_b, test_mac, test_ip2, .fromSeconds(60));
    try table.bindOrRenew(client_c, test_mac, test_ip3, .fromSeconds(60));
    const replacement: DhcpTable.Client = .{ .id = "client-d" };
    try std.testing.expect(
        try testOffer(&table, replacement, test_mac, null, .fromSeconds(60)) == null,
    );

    table.table.items(.deadline)[table.lookupByClient(client_a).?] = .fromNanoseconds(0);
    table.table.items(.deadline)[table.lookupByClient(client_b).?] = .fromNanoseconds(0);
    try std.testing.expectEqual(
        test_ip1,
        try testOffer(&table, replacement, test_mac, null, .fromSeconds(60)),
    );
    table.release(replacement, test_mac, test_ip1);

    try std.testing.expect(table.lookupByClient(client_a) == null);
    try std.testing.expect(table.lookupByClient(client_b) == null);
    try std.testing.expect(table.lookupByClient(client_c) != null);
    try std.testing.expectEqual(@as(usize, 1), table.assignedCount());
    try std.testing.expectEqual(@as(usize, 2), table.count(.unassigned));

    try table.bindOrRenew(client_a, test_mac, test_ip1, .fromSeconds(60));
    try std.testing.expectEqual(
        test_ip2,
        try testOffer(&table, client_b, test_mac, test_ip2, .fromSeconds(60)),
    );
    try std.testing.expectEqual(@as(usize, 3), table.assignedCount());
}

test "DHCP decline excludes an address and release makes another address reusable" {
    const alloc = std.testing.allocator;
    var table = try testTable(&.{ test_ip1, test_ip2 });
    defer table.deinit(alloc);
    const client_a: DhcpTable.Client = .{ .id = "client-a" };
    const client_b: DhcpTable.Client = .{ .id = "client-b" };

    _ = try testOffer(&table, client_a, test_mac, test_ip1, .fromSeconds(60));
    table.decline(client_b, test_mac, test_ip1, &.{});
    try std.testing.expectEqual(@as(usize, 0), table.count(.quarantined));
    try std.testing.expectEqual(@as(usize, 1), table.assignedCount());

    table.decline(client_a, test_mac, test_ip1, &.{});
    try std.testing.expectEqual(@as(usize, 1), table.count(.quarantined));
    try std.testing.expectEqual(
        DhcpTable.LeaseState.quarantined,
        table.table.items(.state)[table.slot(test_ip1).?],
    );
    table.table.items(.deadline)[table.slot(test_ip1).?] = .zero;
    try std.testing.expectEqual(
        test_ip2,
        try testOffer(&table, client_b, test_mac, test_ip1, .fromSeconds(60)),
    );
    try std.testing.expect(table.reclaim == null);
    table.release(client_b, test_mac, test_ip2);
    try std.testing.expectEqual(@as(usize, 1), table.count(.unassigned));
    try std.testing.expectEqual(
        DhcpTable.LeaseState.unassigned,
        table.table.items(.state)[table.slot(test_ip2).?],
    );
}

test "DHCP table owns client identifier bytes" {
    const alloc = std.testing.allocator;
    var table = try testTable(&.{test_ip1});
    defer table.deinit(alloc);
    var client_bytes = [_]u8{ 'a', 'b', 'c' };
    const client: DhcpTable.Client = .{ .id = client_bytes[0..] };

    _ = try testOffer(&table, client, test_mac, test_ip1, .fromSeconds(60));
    client_bytes[0] = 'x';
    try std.testing.expect(table.lookupByClient(.{ .id = "abc" }) != null);
    try std.testing.expect(table.lookupByClient(.{ .id = "xbc" }) == null);
}

test "DHCP client identifiers survive removal and slot reuse" {
    const alloc = std.testing.allocator;
    var table = try testTable(&.{ test_ip1, test_ip2 });
    defer table.deinit(alloc);
    const first: DhcpTable.Client = .{ .id = "first" };
    const second: DhcpTable.Client = .{ .id = "second" };
    const third: DhcpTable.Client = .{ .id = "third" };

    _ = try testOffer(&table, first, test_mac, test_ip1, .fromSeconds(60));
    _ = try testOffer(&table, second, test_mac, test_ip2, .fromSeconds(60));
    table.release(first, test_mac, test_ip1);
    try std.testing.expect(table.lookupByClient(second) != null);
    _ = try testOffer(&table, third, test_mac, test_ip1, .fromSeconds(60));
    try std.testing.expect(table.lookupByClient(second) != null);
    try std.testing.expect(table.lookupByClient(third) != null);
}

test "DHCP client identifier storage is bounded by the option length" {
    const alloc = std.testing.allocator;
    var table = try testTable(&.{test_ip1});
    defer table.deinit(alloc);
    const max_id = [_]u8{42} ** DhcpTable.MAX_CLIENT_ID_LEN;
    const too_long = [_]u8{42} ** (DhcpTable.MAX_CLIENT_ID_LEN + 1);

    try std.testing.expectError(
        error.ClientIdTooLong,
        testOffer(&table, .{ .id = &too_long }, test_mac, test_ip1, .fromSeconds(60)),
    );
    try std.testing.expectEqual(@as(usize, 0), table.assignedCount());
    try std.testing.expectEqual(@as(usize, 1), table.count(.unassigned));
    _ = try testOffer(&table, .{ .id = &max_id }, test_mac, test_ip1, .fromSeconds(60));
    try std.testing.expect(table.lookupByClient(.{ .id = &max_id }) != null);
}

test "pool pressure starts a probe only after the decline quarantine" {
    const alloc = std.testing.allocator;
    var table = try testTable(&.{test_ip1});
    defer table.deinit(alloc);
    const client: DhcpTable.Client = .{ .id = "self-decliner" };
    const other: DhcpTable.Client = .{ .id = "next-client" };

    _ = try testOffer(&table, client, test_mac, test_ip1, .fromSeconds(60));
    table.decline(client, test_mac, test_ip1, &.{});
    try std.testing.expectEqual(@as(usize, 1), table.count(.quarantined));

    try std.testing.expect(
        (try testOffer(&table, other, test_mac, null, .fromSeconds(60))) == null,
    );

    try std.testing.expect(table.reclaim == null);
    table.table.items(.deadline)[table.slot(test_ip1).?] = .fromNanoseconds(0);
    try std.testing.expect(try testOffer(&table, other, test_mac, null, .fromSeconds(60)) == null);
    try std.testing.expect(table.reclaim != null);
}

test "restart keeps committed leases, quarantines, and the last owner of available addresses" {
    const Client = DhcpTable.Client;
    const IpPool = DhcpTable.IpPool;
    const LeaseState = DhcpTable.LeaseState;
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    var tmp = std.testing.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();
    const lan_ip: IPv4 = .{ 192, 168, 1, 1 };
    const first: Client = .{ .id = "committed-client" };
    const second: Client = .{ .mac = .{ 2, 0, 0, 0, 0, 2 } };
    const third: Client = .{ .mac = .{ 2, 0, 0, 0, 0, 3 } };
    const fourth: Client = .{ .mac = .{ 2, 0, 0, 0, 0, 4 } };
    const expired_ip: IPv4 = .{ 192, 168, 1, 13 };
    const duration: std.Io.Duration = .fromSeconds(3600);

    const file = try tmp.dir.createFile(io, "leases", .{ .read = true });
    defer file.close(io);
    try file.setLength(io, 2 * LeaseStore.bank_size);

    for (0..3) |run| {
        var map = try file.createMemoryMap(io, .{ .len = 2 * LeaseStore.bank_size });
        defer map.destroy(io);
        var pool: IpPool = .empty;
        try pool.appendSlice(allocator, &.{ test_ip1, test_ip2, test_ip3, expired_ip });
        var table = DhcpTable.init(allocator, io, pool) catch |err| {
            pool.deinit(allocator);
            return err;
        };
        defer table.deinit(allocator);
        try table.attachLeaseStore(
            file,
            .{
                map.memory[0..LeaseStore.bank_size],
                map.memory[LeaseStore.bank_size..],
            },
            lan_ip,
        );

        switch (run) {
            0 => {
                try table.bindOrRenew(first, test_mac, test_ip1, duration);
                try std.testing.expectEqual(
                    test_ip2,
                    try testOffer(&table, second, second.mac, test_ip2, duration),
                );
                try table.bindOrRenew(third, third.mac, test_ip3, duration);
                table.decline(third, third.mac, test_ip3, &.{ 0x81, 0x00, 0x00, 0x07 });
                try table.bindOrRenew(fourth, fourth.mac, expired_ip, .zero);
            },
            1 => {
                const index = table.lookupByClient(first).?;
                try std.testing.expectEqual(test_ip1, table.table.items(.ip)[index]);
                try std.testing.expectEqual(LeaseState.bound, table.table.items(.state)[index]);
                try std.testing.expectEqual(
                    test_ip2,
                    try testOffer(&table, second, second.mac, test_ip1, duration),
                );
                try std.testing.expectEqual(@as(usize, 1), table.count(.quarantined));
                try std.testing.expectEqualSlices(
                    u8,
                    &.{ 0x81, 0x00, 0x00, 0x07 },
                    table.table.items(.quarantine)[table.slot(test_ip3).?].?.vlan_tags.?,
                );
                try std.testing.expectEqual(
                    third.mac,
                    table.table.items(.last_owner)[table.slot(test_ip3).?],
                );
                try std.testing.expect(table.lookupByClient(fourth) == null);
                try std.testing.expectEqual(
                    expired_ip,
                    try testOffer(&table, fourth, fourth.mac, null, duration),
                );
                table.release(first, test_mac, test_ip1);
            },
            2 => {
                try std.testing.expect(table.lookupByClient(first) == null);
                try std.testing.expectEqual(
                    test_ip2,
                    try testOffer(&table, second, second.mac, null, duration),
                );
                try std.testing.expectEqual(
                    test_ip1,
                    try testOffer(&table, first, test_mac, expired_ip, duration),
                );
            },
            else => unreachable,
        }
    }
}

test "mapped leases recover the other generation when the updated slot tears" {
    const io = std.testing.io;
    var tmp = std.testing.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();
    const lan_ip = [4]u8{ 192, 168, 86, 1 };
    const ip = [4]u8{ 192, 168, 86, 246 };

    const file = try tmp.dir.createFile(io, "leases", .{ .read = true });
    defer file.close(io);
    try file.setLength(io, 2 * LeaseStore.bank_size);
    {
        var map = try file.createMemoryMap(io, .{ .len = 2 * LeaseStore.bank_size });
        defer map.destroy(io);
        var store: LeaseStore = .{
            .io = io,
            .file = file,
            .banks = .{ map.memory[0..LeaseStore.bank_size], map.memory[LeaseStore.bank_size..] },
            .lan_ip = lan_ip,
        };
        try std.testing.expect((try store.read(ip)) == null);
        try store.commit(ip, .{ .kind = .mac, .deadline_ms = 1000, .last_owner = .{2} ** 6 });
        try store.commit(ip, .{ .kind = .mac, .deadline_ms = 2000, .last_owner = .{2} ** 6 });
        const pair = store.pair(ip);
        try std.testing.expectEqual(@as(u64, 1), pair.generation(1));
        try std.testing.expectEqual(@as(u64, 2), pair.generation(0));
        pair.banks[0][@offsetOf(LeaseStore.DiskRecord, "deadline_ms_le")] ^= 1;
        try file.sync(io);
    }

    var map = try file.createMemoryMap(io, .{ .len = 2 * LeaseStore.bank_size });
    defer map.destroy(io);
    var store: LeaseStore = .{
        .io = io,
        .file = file,
        .banks = .{ map.memory[0..LeaseStore.bank_size], map.memory[LeaseStore.bank_size..] },
        .lan_ip = lan_ip,
    };
    try std.testing.expectEqual(@as(i64, 1000), (try store.read(ip)).?.deadline_ms);
    try std.testing.expectEqual([_]u8{2} ** 6, (try store.read(ip)).?.last_owner);
    try store.commit(ip, .{ .kind = .free });
    try std.testing.expectEqual(LeaseStore.Kind.free, (try store.read(ip)).?.kind);

    store.pair(ip).banks[0][@offsetOf(LeaseStore.DiskRecord, "deadline_ms_le")] ^= 1;
    store.pair(ip).banks[1][@offsetOf(LeaseStore.DiskRecord, "deadline_ms_le")] ^= 1;
    try std.testing.expectError(error.CorruptLeaseRecord, store.read(ip));
}
