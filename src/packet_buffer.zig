const Router = @import("router");

const NicApi = Router.Nic.Api.Api;

pub const PacketBuffer = union(enum) {
    nic: []u8,
    /// Borrowed until the next append to this interface's reassembly table.
    reassembly: []u8,

    pub fn bytes(self: PacketBuffer) []u8 {
        return switch (self) {
            .nic, .reassembly => |data| data,
        };
    }

    pub fn release(self: PacketBuffer, device: NicApi) void {
        switch (self) {
            .nic => |data| device.release(data),
            .reassembly => {},
        }
    }
};
