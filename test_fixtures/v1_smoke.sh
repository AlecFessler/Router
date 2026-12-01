#!/bin/sh
# zig build test-v1 gives the router and its two peers private network namespaces.
set -eu
binary=$(realpath "${1:-zig-out/bin/router-v1}")
test -x "$binary"
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

timeout 100 unshare --user --map-root-user --net --pid --fork --kill-child --mount-proc \
    sh -eu -s -- "$binary" "$work" <<'NETNS'
binary=$1
work=$2
trap 'if [ "$?" -ne 0 ]; then cat "$work"/*.log >&2; fi' EXIT
cd "$work"

unshare -n sh -c 'touch client.ready; exec sleep 100' & client=$!
unshare -n sh -c 'touch isp.ready; exec sleep 100' & isp=$!
until [ -f client.ready ] && [ -f isp.ready ]; do sleep 0.02; done
lan() { nsenter -t "$client" -n "$@"; }
wan() { nsenter -t "$isp" -n "$@"; }

ip link add lan type veth peer name phone netns "$client"
ip link add wan type veth peer name gateway netns "$isp"
ip link set lan up
ip link set wan up
lan ip link set phone up
wan ip link set gateway up
wan ip link set lo up
wan ip addr add 198.51.100.1/24 dev gateway
wan ip addr add 8.8.8.8/32 dev lo

# veth peers can deliver unfinished transport checksums across a virtual cable.
# Request wire-format checksums from the two endpoint kernels (ETHTOOL_STXCSUM).
cat > wire_checksums.py <<'PY'
import ctypes, fcntl, socket, struct, sys
with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
    feature = ctypes.create_string_buffer(struct.pack("II", 0x17, 0))
    request = struct.pack("16sP", sys.argv[1].encode(), ctypes.addressof(feature)).ljust(40, b"\0")
    fcntl.ioctl(sock, 0x8946, request)
PY
lan python3 wire_checksums.py phone
wan python3 wire_checksums.py gateway

wan dnsmasq --no-daemon --conf-file=/dev/null --user=root --group=root --no-resolv --no-hosts \
    --dhcp-range=198.51.100.25,198.51.100.25,255.255.255.0,2m --dhcp-option=3,198.51.100.1 \
    --dhcp-leasefile="$work/leases" --pid-file="$work/dnsmasq.pid" --address=/v1.test/198.51.100.1 >isp.log 2>&1 &
dd if=/dev/urandom of=payload bs=64K count=1 status=none
wan python3 -u -m http.server 8080 --bind 198.51.100.1 >http.log 2>&1 &
"$binary" lan wan >router.log 2>&1 & router=$!

cat > lease-hook <<'SH'
#!/bin/sh
set -eu
case "$1" in
    bound|renew)
        printf '%s\n' "$ip" > "$interface.lease"
        ip addr replace "$ip/24" dev "$interface"
        if [ "$interface" = phone ]; then ip route replace default via "${router%% *}" dev phone; fi
        ;;
esac
SH
chmod +x lease-hook
lan busybox udhcpc -f -q -n -t 5 -T 1 -i phone -s "$work/lease-hook"
lan ip link add link phone name tablet type macvlan mode bridge
lan ip link set tablet up
lan busybox udhcpc -f -q -n -t 5 -T 1 -i tablet -s "$work/lease-hook"
test "$(cat phone.lease)" != "$(cat tablet.lease)"
# Only the phone is needed for the routed traffic below.
lan ip link set tablet down
until grep -q 'DHCPACK.*198.51.100.25' isp.log; do sleep 0.1; done

lan ip link add link phone name phone.7 type vlan id 7
lan ip link set phone.7 up
lan ip addr add 192.168.86.200/32 dev phone.7
lan busybox arping -c 1 -w 3 -I phone.7 -s 192.168.86.200 192.168.86.1

lan ping -4 -c 3 -W 1 198.51.100.1
lan busybox nslookup -type=A v1.test 192.168.86.1 | grep -F 'Address: 198.51.100.1'
lan curl -4 --noproxy '*' --max-time 5 -fsS http://198.51.100.1:8080/payload -o received
cmp payload received
grep '^198.51.100.25 .*GET /payload HTTP/1.1" 200' http.log

# The WAN worker must renew even when both packet sockets are idle.
until [ "$(grep -c 'DHCPACK.*198.51.100.25' isp.log)" -ge 2 ]; do sleep 1; done
lan ping -4 -c 1 -W 1 198.51.100.1
kill -TERM "$router"
wait "$router"
echo 'WAN lease acquired and renewed, two LAN leases, tagged ARP, DNS and bidirectional IPv4 NAT passed.'
NETNS
