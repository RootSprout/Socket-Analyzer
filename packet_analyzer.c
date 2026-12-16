#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <arpa/inet.h>
#include <sys/socket.h>
#include <linux/if_ether.h>
#include <linux/ip.h>
#include <linux/tcp.h>

#define BUFFER_SIZE 65536

void print_mac(const unsigned char *mac) {
    printf("%02x:%02x:%02x:%02x:%02x:%02x",
           mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]);
}

int main(void) {
    // 1. Create a raw socket at Layer 2 (AF_PACKET) for all protocols (ETH_P_ALL)
    int raw_sock = socket(AF_PACKET, SOCK_RAW, htons(ETH_P_ALL));
    if (raw_sock < 0) {
        perror("Socket creation failed (Did you run with sudo?)");
        return EXIT_FAILURE;
    }

    unsigned char *buffer = (unsigned char *)malloc(BUFFER_SIZE);
    if (!buffer) {
        perror("Memory allocation failed");
        close(raw_sock);
        return EXIT_FAILURE;
    }

    printf("Listening for TCP/IP packets on all interfaces... (Press Ctrl+C to stop)\n\n");

    while (1) {
        ssize_t data_size = recvfrom(raw_sock, buffer, BUFFER_SIZE, 0, NULL, NULL);
        if (data_size < 0) {
            perror("recvfrom failed");
            break;
        }

        // Bounds check: ensure we have at least an Ethernet header
        if (data_size < (ssize_t)sizeof(struct ethhdr)) {
            continue;
        }

        // 2. Parse Ethernet Header (Layer 2)
        struct ethhdr *eth = (struct ethhdr *)buffer;

        // Filter for IPv4 packets only (EtherType 0x0800)
        if (ntohs(eth->h_proto) != ETH_P_IP) {
            continue;
        }

        // Bounds check: ensure we have at least Ethernet + minimum IP header
        if (data_size < (ssize_t)(sizeof(struct ethhdr) + sizeof(struct iphdr))) {
            continue;
        }

        // 3. Parse IPv4 Header (Layer 3)
        struct iphdr *ip = (struct iphdr *)(buffer + sizeof(struct ethhdr));
        unsigned int ip_header_len = ip->ihl * 4;

        // Filter for TCP packets only (Protocol 6)
        if (ip->protocol != IPPROTO_TCP) {
            continue;
        }

        // Bounds check: ensure we have Ethernet + full IP + minimum TCP header
        if (data_size < (ssize_t)(sizeof(struct ethhdr) + ip_header_len + sizeof(struct tcphdr))) {
            continue;
        }

        // 4. Parse TCP Header (Layer 4)
        struct tcphdr *tcp = (struct tcphdr *)(buffer + sizeof(struct ethhdr) + ip_header_len);
        unsigned int tcp_header_len = tcp->doff * 4;

        // Convert binary IPs to readable strings
        char src_ip[INET_ADDRSTRLEN];
        char dst_ip[INET_ADDRSTRLEN];
        inet_ntop(AF_INET, &(ip->saddr), src_ip, INET_ADDRSTRLEN);
        inet_ntop(AF_INET, &(ip->daddr), dst_ip, INET_ADDRSTRLEN);

        // Calculate payload size
        int total_headers_size = sizeof(struct ethhdr) + ip_header_len + tcp_header_len;
        int payload_size = data_size - total_headers_size;
        if (payload_size < 0) payload_size = 0;

        // 5. Print the dissected packet
        printf("============================================================\n");
        printf("[L2 Ethernet] ");
        print_mac(eth->h_source);
        printf(" -> ");
        print_mac(eth->h_dest);
        printf(" | Type: 0x%04x\n", ntohs(eth->h_proto));

        printf("[L3 IPv4]     %s -> %s | TTL: %u | Header: %uB | Total: %uB\n",
               src_ip, dst_ip, ip->ttl, ip_header_len, ntohs(ip->tot_len));

        printf("[L4 TCP]      Port %u -> %u | Seq: %u | Ack: %u | Flags: [%s%s%s%s%s]\n",
               ntohs(tcp->source),
               ntohs(tcp->dest),
               ntohl(tcp->seq),
               ntohl(tcp->ack_seq),
               tcp->syn ? "SYN " : "",
               tcp->ack ? "ACK " : "",
               tcp->psh ? "PSH " : "",
               tcp->fin ? "FIN " : "",
               tcp->rst ? "RST " : "");

        printf("[Payload]     %d bytes\n", payload_size);
    }

    free(buffer);
    close(raw_sock);
    return EXIT_SUCCESS;
}
