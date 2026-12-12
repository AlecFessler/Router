#!/bin/sh
# zig build test-v1 gives the router and its two peers private network namespaces.
set -eu
binary=$(realpath "${1:-zig-out/bin/router-v1}")
test -x "$binary"
dns_binary=
dns_link=
dns_test=
if [ "$#" -eq 4 ]; then
    dns_binary=$(realpath "$2")
    dns_link=$(realpath "$3")
    dns_test=$(realpath "$4")
    test -x "$dns_binary"
else
    test "$#" -le 1
fi
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

timeout 100 unshare --user --map-root-user --net --pid --fork --kill-child --mount-proc \
    sh -eu -s -- "$binary" "$work" "$dns_binary" "$dns_link" "$dns_test" <<'NETNS'
binary=$1
work=$2
dns_binary=$3
dns_link=$4
dns_test=$5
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

wan dnsmasq --log-queries --no-daemon --conf-file=/dev/null --user=root --group=root --no-resolv --no-hosts \
    --dhcp-range=198.51.100.25,198.51.100.25,255.255.255.0,2m --dhcp-option=3,198.51.100.1 \
    --dhcp-leasefile="$work/leases" --pid-file="$work/dnsmasq.pid" --address=/v1.test/198.51.100.1 >isp.log 2>&1 &
dd if=/dev/urandom of=payload bs=64K count=1 status=none
wan python3 -u -m http.server 8080 --bind 198.51.100.1 >http.log 2>&1 &
set -- "$binary" lan wan
if [ -n "$dns_binary" ]; then
    unshare -n sh -c 'touch dns.ready; exec sleep 100' & resolver=$!
    until [ -f dns.ready ]; do sleep 0.02; done
    "$dns_link" "$(command -v busybox)" "$$" "$resolver"
    nsenter -t "$resolver" -n "$dns_binary" >dns.log 2>&1 &
    printf '{}' > empty.json
    set -- "$@" empty.json dns-port
fi
python3 - "$work/notify.sock" <<'PYTHON' &
import socket
import sys

with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as notify:
    notify.bind(sys.argv[1])
    notify.settimeout(5)
    if notify.recv(256) != b"READY=1":
        raise SystemExit("Unexpected systemd readiness message")
PYTHON
notify=$!
for n in 1 2 3 4 5 6 7 8 9 10; do
    if [ -S "$work/notify.sock" ]; then break; fi
    sleep 0.05
done
test -S "$work/notify.sock"
NOTIFY_SOCKET="$work/notify.sock" "$@" >router.log 2>&1 & router=$!
wait "$notify"

cat > lease-hook <<'SH'
#!/bin/sh
set -eu
case "$1" in
    bound|renew)
        test "$dns" = 192.168.86.1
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
for n in 1 2 3 4 5 6 7 8; do
    lan busybox arping -f -c 1 -w 3 -I phone.7 -s 192.168.86.200 192.168.86.1 >>arping.log
done
events=router-events.log
test "$(grep -c 'arp iface=lan rx request sender=192.168.86.200 .* target=192.168.86.1 .* vlan=7 result=received' "$events")" -eq 8
test "$(grep -c 'arp iface=lan tx reply sender=192.168.86.1 .* target=192.168.86.200 .* vlan=7 result=sent' "$events")" -eq 8

lan ping -4 -c 3 -W 1 198.51.100.1
lan busybox nslookup -type=A v1.test 192.168.86.1 | grep -F 'Address: 198.51.100.1'
if [ -n "$dns_test" ]; then
    lan python3 "$dns_test"
    grep -q 'blocked client=192.168.86.* name=img.blocked.v1.test type=1 transport=udp' dns.log
    grep -q 'blocked client=192.168.86.* name=img.blocked.v1.test type=28 transport=tcp' dns.log
    if grep -E 'query.*img.blocked.v1.test ' isp.log; then exit 1; fi
fi
lan curl -4 --noproxy '*' --max-time 5 -fsS http://198.51.100.1:8080/payload -o received
cmp payload received
grep '^198.51.100.25 .*GET /payload HTTP/1.1" 200' http.log

# The WAN worker must renew even when both packet sockets are idle.
until [ "$(grep -c 'DHCPACK.*198.51.100.25' isp.log)" -ge 2 ]; do sleep 1; done
lan ping -4 -c 1 -W 1 198.51.100.1
kill -TERM "$router"
wait "$router"
test "$(stat -c %a "$events")" = 600
for exchange in 'wan tx discover' 'wan rx offer' 'wan tx request' 'wan rx ack' \
                'lan rx discover' 'lan tx offer' 'lan rx request' 'lan tx ack'; do
    grep -q "dhcp iface=$exchange xid=0x" "$events"
done
grep -q 'dhcp iface=wan lease_bound .*ip=198.51.100.25 .*gateway=198.51.100.1' "$events"
grep -q 'dhcp iface=wan lease_renewed .*ip=198.51.100.25' "$events"
for lease in phone.lease tablet.lease; do
    grep -Fq "dhcp iface=lan lease_bound ip=$(cat "$lease") " "$events"
done
grep -q 'arp iface=wan tx request .*target=198.51.100.1 ' "$events"
grep -q 'arp iface=wan rx reply sender=198.51.100.1 ' "$events"
grep -q 'arp iface=wan learned ip=198.51.100.1 ' "$events"

"$binary" lan wan >>router.log 2>&1 & router=$!
until [ "$(grep -c ' cutover start ' "$events")" -eq 2 ]; do sleep 0.05; done

# A third client asks for the original phone's address before the phone renews.
saved_phone_ip=$(cat phone.lease)
lan ip link add link phone name newcomer type macvlan mode bridge
lan ip link set newcomer up
lan busybox udhcpc -f -q -n -t 5 -T 1 -i newcomer -r "$saved_phone_ip" -s "$work/lease-hook"
test "$(cat newcomer.lease)" != "$saved_phone_ip"
lan busybox udhcpc -f -q -n -t 5 -T 1 -i phone -r "$saved_phone_ip" -s "$work/lease-hook"
test "$(cat phone.lease)" = "$saved_phone_ip"
until [ "$(grep -c 'dhcp iface=wan lease_bound ' "$events")" -ge 2 ]; do sleep 0.05; done
lan ping -4 -c 1 -W 1 198.51.100.1

kill -TERM "$router"
wait "$router"
test "$(grep -c ' cutover stop$' "$events")" -eq 2
echo 'WAN renewal, LAN leases, ARP, DNS, IPv4 NAT, the live event log and LAN lease recovery passed.'
NETNS
