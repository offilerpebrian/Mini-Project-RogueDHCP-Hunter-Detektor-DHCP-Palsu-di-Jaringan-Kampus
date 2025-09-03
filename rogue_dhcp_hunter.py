import argparse, datetime, json, os
from collections import defaultdict
from scapy.all import sniff, BOOTP, DHCP, Ether, wrpcap, PcapWriter

ALERTS_FILE = "alerts.jsonl"

def now_iso():
    return datetime.datetime.utcnow().isoformat() + "Z"

def log_alert(event):
    with open(ALERTS_FILE, "a", encoding="utf-8") as f:
        f.write(json.dumps(event, ensure_ascii=False) + "\n")

def parse_dhcp(pkt):
    dhcp = pkt[DHCP].options if DHCP in pkt else []
    opts = {}
    for k, v in dhcp:
        if k == "end": break
        if isinstance(k, str):
            opts[k] = v
        else:
            opts[str(k)] = v
    # Normalisasi beberapa opsi penting
    msg_type = opts.get("message-type")
    si = opts.get("server_id") or opts.get("54")
    dns = opts.get("name_server") or opts.get("domain_name_server") or opts.get("6")
    router = opts.get("router") or opts.get("3")
    lease = opts.get("lease_time") or opts.get("51")
    return {
        "message_type": msg_type.decode() if isinstance(msg_type, bytes) else msg_type,
        "server_id": si if not isinstance(si, bytes) else ".".join(str(b) for b in si),
        "dns": dns,
        "router": router,
        "lease_time": lease,
        "raw": opts
    }

def is_offer_or_ack(pkt):
    if DHCP not in pkt: return False
    for k, v in pkt[DHCP].options:
        if k == "message-type":
            # 2 = Offer, 5 = ACK (sesuai RFC 2132)
            num = v if isinstance(v, int) else (v[0] if isinstance(v, bytes) and v else None)
            if num in (2, 5): return True
    return False

def main():
    ap = argparse.ArgumentParser(description="RogueDHCP Hunter — Detektor DHCP server palsu")
    ap.add_argument("-i", "--interface", help="Interface untuk sniff (mis. wlan0, eth0)", required=False)
    ap.add_argument("--whitelist-mac", nargs="*", default=[], help="MAC address DHCP server yang diizinkan")
    ap.add_argument("--whitelist-ip", nargs="*", default=[], help="IP DHCP server yang diizinkan")
    ap.add_argument("--pcap-out", default=None, help="Simpan paket mencurigakan ke file PCAP")
    ap.add_argument("--threshold", type=int, default=2, help="Ambang alert per sumber baru (default 2 OFFER/ACK)")
    args = ap.parse_args()

    whitelist_mac = set(m.lower() for m in args.whitelist_mac)
    whitelist_ip = set(args.whitelist_ip)

    print("🔎 RogueDHCP Hunter berjalan...")
    print(f"   Whitelist MAC : {sorted(whitelist_mac) if whitelist_mac else '(kosong)'}")
    print(f"   Whitelist IP  : {sorted(whitelist_ip) if whitelist_ip else '(kosong)'}")
    print(f"   Interface     : {args.interface or '(auto)'}")
    print(f"   PCAP out      : {args.pcap_out or '(tidak menyimpan)'}\n")

    pcap_writer = None
    if args.pcap_out:
        pcap_writer = PcapWriter(args.pcap_out, append=True, sync=True)

    offer_ack_count = defaultdict(int)

    def handler(pkt):
        try:
            if not (BOOTP in pkt and DHCP in pkt):
                return
            if not is_offer_or_ack(pkt):
                return

            eth = pkt[Ether] if Ether in pkt else None
            src_mac = eth.src.lower() if eth else "unknown"
            parsed = parse_dhcp(pkt)
            server_ip = parsed.get("server_id") or pkt[BOOTP].siaddr
            server_ip = server_ip if isinstance(server_ip, str) else (server_ip if server_ip else "")
            msg_type = parsed.get("message_type")

            key = (src_mac, server_ip)
            offer_ack_count[key] += 1

            # Keputusan: rogue jika MAC/IP tidak ada di whitelist
            mac_ok = (src_mac in whitelist_mac) if whitelist_mac else False
            ip_ok = (server_ip in whitelist_ip) if whitelist_ip else False
            rogue = not (mac_ok or ip_ok)

            if rogue and offer_ack_count[key] >= args.threshold:
                event = {
                    "time": now_iso(),
                    "type": "ROGUE_DHCP_DETECTED",
                    "src_mac": src_mac,
                    "server_ip": server_ip,
                    "message_type": msg_type,
                    "router": parsed.get("router"),
                    "dns": parsed.get("dns"),
                    "lease_time": parsed.get("lease_time"),
                    "count_seen": offer_ack_count[key]
                }
                print(f"🚨 {event['type']} | MAC={src_mac} IP={server_ip} msg={msg_type} count={offer_ack_count[key]}")
                log_alert(event)
                if pcap_writer:
                    pcap_writer.write(pkt)

        except Exception as e:
            print(f"Handler error: {e}")

    # Filter BPF untuk DHCP (UDP 67/68)
    bpf = "udp and (port 67 or 68)"
    sniff(prn=handler, store=0, filter=bpf, iface=args.interface)

if __name__ == "__main__":
    main()
