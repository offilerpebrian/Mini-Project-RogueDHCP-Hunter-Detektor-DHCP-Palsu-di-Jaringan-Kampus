# 🕵️ RogueDHCP Hunter — Detektor DHCP Palsu

Deteksi **DHCP server palsu (rogue)** di jaringan LAN/Wi-Fi yang sering dipakai untuk serangan **MITM** (memberi gateway/DNS palsu). Tool ini memantau **DHCP OFFER/ACK**, membandingkan sumber (MAC/IP) dengan whitelist, dan memicu **alert** bila sumber tidak dikenal.

---

## ✨ Fitur
- Pantau **DHCP OFFER/ACK** secara real-time.
- **Whitelist** berbasis MAC Address dan/atau IP Server DHCP.
- Threshold agar tidak bising: alert setelah beberapa paket dari sumber sama.
- Opsi **simpan paket** mencurigakan ke **PCAP** untuk forensik.
- Log ke **JSON Lines** (`alerts.jsonl`) agar mudah dianalisis / di-ingest.

---

## 🛠 Instalasi
```bash
python -m venv .venv
# Windows: .\.venv\Scripts\Activate.ps1
# Linux/macOS: source .venv/bin/activate
pip install -r requirements.txt
