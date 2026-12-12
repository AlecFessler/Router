# V1 DNS

The router advertises its LAN address in DHCP option 6. The trial deploy script starts
`router-dns` with a private Linux network stack and connects it to the packet loop using
`dns-link`. The resolver accepts UDP and TCP on `192.168.86.1:53`. Allowed queries go
to the upstream IPv4 resolvers through the router's own WAN NAT. The management Pi
participates only in list distribution.

Build the mini-router binaries from the repository root.

```sh
zig build v1 -Dtarget=x86_64-linux-musl -Dcpu=baseline -Doptimize=ReleaseSafe
(cd services/dns && zig build -Dtarget=x86_64-linux-musl -Dcpu=baseline -Doptimize=ReleaseSafe)
```
Install both binaries, `tools/v1-trial/{deploy,restore-bridge,dns-link}`, BusyBox and
the router configuration in the trial directory. Include those files in `SHA256SUMS`.
For the DNS smoke test on Linux, build the native router with `zig build v1`, then run
`(cd services/dns && zig build test-integration)`. The test requires ethtool.

## Blocklist distribution

Build the downloader with
`(cd services/dns && zig build blocklist -Dtarget=aarch64-linux-musl -Dcpu=baseline -Doptimize=ReleaseSafe)`.
Install `router-blocklist` in the Pi user's `~/.local/bin` and the service and timer in
`/etc/systemd/system`. The service uses the Pi's trusted mini-router host key and a
dedicated SSH key at `~/.ssh/router-blocklist`. Authorize its public key on the mini-router
with the prefix `from="192.168.1.101",restrict,command="/home/alec/router-v1/receive-blocklist"`.
Install the executable receiver at that path. Enable the timer with
`sudo systemctl enable --now router-blocklist.timer`; run the service once for the first download.

The Pi checks HaGeZi Multi LIGHT's declared entry count and domain syntax before transfer.
The receiver verifies the SHA-256 and atomically replaces `~/router-v1/dns-blocklist.txt`.
Place a symlink to that file in the resolver's working directory if the trial bundle lives
elsewhere. The resolver checks for replacements every ten seconds. It starts forwarding if
the file is absent and keeps the last loaded list if a subsequent refresh fails.

## Trial

Run `./deploy` on the mini-router from bridge mode. To switch directly from the original
active v1 trial, run `./handoff` from the DNS bundle. It starts the resolver, replaces
the router in the existing network namespace, and waits up to 120 seconds for a WAN
lease. The mini-router runs the handoff independently of the SSH session.

While Google Wifi is routing, select
*ISP’s DNS* in Google Home to use v1's DHCP-advertised address. Check `dns-events.log`
in the trial directory for blocked names, client addresses, record types and transports.
Google-proxied queries carry Google's client address. Filtering applies to names queried
through this resolver. A client using a separate DNS or encrypted DNS service chooses
its own policy.

Run `./restore-bridge` from the same bundle to stop the resolver and restore both
physical ports. Google Wifi's ISP DNS setting also follows the upstream lease after rollback.
