const std = @import("std");

pub fn build(b: *std.Build) void {
    const target = b.standardTargetOptions(.{});
    const optimize = b.standardOptimizeOption(.{});

    const router = b.createModule(.{
        .root_source_file = b.path("../../src/router.zig"),
        .target = target,
        .optimize = optimize,
    });
    router.addImport("router", router);

    const dns = b.addExecutable(.{
        .name = "router-dns",
        .root_module = b.createModule(.{
            .root_source_file = b.path("src/service.zig"),
            .target = target,
            .optimize = optimize,
        }),
    });
    dns.root_module.addImport("router", router);
    b.installArtifact(dns);

    const download = b.addExecutable(.{
        .name = "router-blocklist",
        .root_module = b.createModule(.{
            .root_source_file = b.path("src/download.zig"),
            .target = target,
            .optimize = optimize,
        }),
    });
    const install_download = b.addInstallArtifact(download, .{});
    b.step("blocklist", "Build the Pi blocklist downloader").dependOn(&install_download.step);

    const tests = b.addTest(.{ .root_module = dns.root_module });
    b.step("test", "Run DNS service tests").dependOn(&b.addRunArtifact(tests).step);

    const router_binary: std.Build.LazyPath = if (b.option([]const u8, "router-bin", "Path to the built router-v1 executable")) |path|
        .{ .cwd_relative = path }
    else
        b.path("../../zig-out/bin/router-v1");
    const smoke = b.addSystemCommand(&.{"sh"});
    smoke.addFileArg(b.path("../../test_fixtures/v1_smoke.sh"));
    smoke.addFileArg(router_binary);
    smoke.addArtifactArg(dns);
    smoke.addFileArg(b.path("../../tools/v1-trial/dns-link"));
    smoke.addFileArg(b.path("test/v1_dns.py"));
    b.step("test-integration", "Exercise DNS over isolated router links").dependOn(&smoke.step);
}
