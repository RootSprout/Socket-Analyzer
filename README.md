# What Happens to a Network Packet Inside Linux? (From NIC to Application)

![What Happens to a Network Packet Inside Linux?](assets/thumbnail.png)

This repository contains the **Layer 2 Raw Socket Packet Analyzer (`packet_analyzer.c`)** built in the video, tapping directly into the Linux kernel's receive path via `AF_PACKET` (`SOCK_RAW`) to dissect live **Ethernet**, **IPv4**, and **TCP** headers byte by byte.

---

## How a Packet Travels Inside Linux

1. **NIC & Hardware Gates (Layer 1 & 2):** The PHY decodes copper voltages / fiber light pulses into bits, and the MAC validates the CRC-32 Frame Check Sequence (FCS) and Destination MAC address.
2. **DMA & RX Ring Buffer:** Without waking the CPU, the NIC's DMA engine writes the frame over PCIe directly into a pre-allocated slot in the kernel's circular **RX Ring Buffer** in RAM.
3. **Hard IRQ & NAPI Polling:** The NIC fires a single MSI-X Hard IRQ, which masks further RX interrupts and schedules `NET_RX_SOFTIRQ`. `net_rx_action()` polls up to **64 packets** per budget (yielding to `ksoftirqd/0` under heavy load).
4. **`struct sk_buff` (Zero-Copy):** Instead of `memcpy`-ing payload bytes at each layer, Linux slides `skb->data` across headers in $O(1)$ pointer arithmetic via `skb_pull()`.
5. **`netif_receive_skb()` & `ptype_all`:** Before IP touches the packet, Linux clones a lightweight reference for packet taps like `tcpdump`, Wireshark, and **`AF_PACKET` raw sockets** — which is exactly where `packet_analyzer.c` hooks in!
6. **IPv4 (`ip_rcv`) & TCP (`tcp_v4_rcv`):** Validates headers, runs Netfilter hooks (`PRE_ROUTING` / `LOCAL_IN`), looks up the 4-tuple socket, enqueues onto `sk_receive_queue`, wakes the app via `sk_data_ready()`, and performs the single `copy_to_user()` into user space.

---

## How `packet_analyzer.c` Parses Raw Bytes

- **Layer 2 (`struct ethhdr`):** Always `14` bytes. Converts `eth->h_proto` from Big-Endian (Network Byte Order) using `ntohs()` to match `ETH_P_IP` (`0x0800`).
- **Layer 3 (`struct iphdr`):** Variable length due to IP options. Length in bytes is `ip->ihl * 4` (since `ihl` counts 32-bit words). Filters for `ip->protocol == IPPROTO_TCP` (`6`).
- **Layer 4 (`struct tcphdr`):** Variable length due to TCP options. Length in bytes is `tcp->doff * 4`. Extracts ports (`ntohs`), sequence/ack numbers (`ntohl`), and TCP flags (`SYN`, `ACK`, `PSH`, `FIN`, `RST`).

---

## Build & Run (Linux)

> Requires Linux kernel headers (`<linux/if_ether.h>`, `<linux/ip.h>`, `<linux/tcp.h>`) and `CAP_NET_RAW` privileges (`sudo`).

```bash
# Compile
make
# or: gcc -Wall -Wextra -O2 packet_analyzer.c -o packet_analyzer

# Run (requires sudo for AF_PACKET / SOCK_RAW)
sudo ./packet_analyzer
```

In a second terminal, trigger an HTTP request to watch the 3-way handshake (`[SYN]`, `[SYN ACK]`, `[ACK]`) and HTTP payload (`[ACK PSH]`) in real time:

```bash
curl -I http://example.com
```
