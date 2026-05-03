#pragma once
#include <stdint.h>

// 패딩 끔
#pragma pack(push, 1)

typedef struct {
    uint8_t  dst_mac[6];/* destination ethernet address */
    uint8_t  src_mac[6];/* source ethernet address */
    uint16_t protocol;                 /* protocol */
}eth_hdr;

typedef struct {
    //리틀 엔디안을 맞춰주기 위해 version과 ihl 순서 반대로
    uint8_t ihl : 4, version : 4;
    uint8_t tos;       /* type of service */
    uint16_t tot_len;         /* total length */
    uint16_t id;          /* identification */
    uint16_t offset;
    uint8_t ttl;          /* time to live */
    uint8_t protocol;            /* protocol */
    uint16_t hdr_checksum;         /* checksum */
    uint32_t src_add; /* source address */
    uint32_t dst_add; /* dest address */
}ipv4_hdr;

typedef struct {
    uint16_t src_port;       /* source port */
    uint16_t dst_port;       /* destination port */
    uint32_t seq_num;          /* sequence number */
    uint32_t ack_num;          /* acknowledgement number */
    //리틀 엔디안을 맞춰주기 위해 reserved와 data_offset 순서 반대로
    uint8_t reserved : 4, data_offset : 4;        /* data offset */
    uint8_t  flags;       /* control flags */
    uint16_t window;         /* window */
    uint16_t checksum;         /* checksum */
    uint16_t urgent_p;         /* urgent pointer */
}tcp_hdr;

typedef struct {
    uint16_t hw_type;
    uint16_t proto_type;
    uint8_t hw_len;
    uint8_t proto_len;
    uint16_t operation;
    uint8_t sender_mac[6];
    uint32_t sender_ip;
    uint8_t target_mac[6];
    uint32_t target_ip;
}arp_hdr;

typedef struct {
    eth_hdr eth;
    arp_hdr arp;
} EthArpPacket;

typedef struct {
    eth_hdr eth;
    ipv4_hdr ip;
} EthIpPacket;

#pragma pack(pop) //패딩 복구
