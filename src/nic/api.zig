const Mac = @import("../protocols/ethernet.zig").Mac;

pub const IFace = enum {
    lan,
    wan,
};

pub const Api = struct {
    ptr: *anyopaque,
    vtable: *const VTable,

    pub const VTable = struct {
        receive: *const fn (ctx: *anyopaque, iface: IFace) ?[]u8,
        nextTxBuffer: *const fn (ctx: *anyopaque, iface: IFace) []u8,
        macAddress: *const fn (ctx: *anyopaque, iface: IFace) Mac,
        release: *const fn (ctx: *anyopaque, buffer: []u8) void,
        transmit: *const fn (ctx: *anyopaque, buffer: []u8) void,
    };

    pub fn receive(self: Api, iface: IFace) ?[]u8 {
        return self.vtable.receive(self.ptr, iface);
    }

    pub fn nextTxBuffer(self: Api, iface: IFace) []u8 {
        return self.vtable.nextTxBuffer(self.ptr, iface);
    }

    pub fn macAddress(self: Api, iface: IFace) Mac {
        return self.vtable.macAddress(self.ptr, iface);
    }

    pub fn release(self: Api, buffer: []u8) void {
        self.vtable.release(self.ptr, buffer);
    }

    /// Consumes the original buffer, optionally shortened from the end. RX buffers
    /// transmit on the opposite interface. Buffers from nextTxBuffer transmit on
    /// the requested interface. The NIC supplies any required Ethernet padding.
    pub fn transmit(self: Api, buffer: []u8) void {
        self.vtable.transmit(self.ptr, buffer);
    }
};
