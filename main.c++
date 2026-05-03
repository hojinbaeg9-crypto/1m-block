#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>
#include <netinet/in.h>
#include <linux/types.h>
#include <linux/netfilter.h>		/* for NF_ACCEPT */
#include <errno.h>
#include <libnetfilter_queue/libnetfilter_queue.h>
#include <string.h>
#include <iostream>
#include <unordered_set>
#include <fstream>
#include <string>
#include <sstream>
#include <chrono>
#include "nethdrs.h"

/* returns packet id */
static u_int32_t print_pkt(struct nfq_data* tb)
{
	int id = 0;
	struct nfqnl_msg_packet_hdr* ph;
	struct nfqnl_msg_packet_hw* hwph;
	u_int32_t mark, ifi;
	int ret;
	unsigned char* data;

	ph = nfq_get_msg_packet_hdr(tb);
	if (ph) {
		id = ntohl(ph->packet_id);
		printf("hw_protocol=0x%04x hook=%u id=%u ",
			ntohs(ph->hw_protocol), ph->hook, id);
	}

	hwph = nfq_get_packet_hw(tb);
	if (hwph) {
		int i, hlen = ntohs(hwph->hw_addrlen);

		printf("hw_src_addr=");
		for (i = 0; i < hlen - 1; i++)
			printf("%02x:", hwph->hw_addr[i]);
		printf("%02x ", hwph->hw_addr[hlen - 1]);
	}

	mark = nfq_get_nfmark(tb);
	if (mark)
		printf("mark=%u ", mark);

	ifi = nfq_get_indev(tb);
	if (ifi)
		printf("indev=%u ", ifi);

	ifi = nfq_get_outdev(tb);
	if (ifi)
		printf("outdev=%u ", ifi);
	ifi = nfq_get_physindev(tb);
	if (ifi)
		printf("physindev=%u ", ifi);

	ifi = nfq_get_physoutdev(tb);
	if (ifi)
		printf("physoutdev=%u ", ifi);

	ret = nfq_get_payload(tb, &data);
	if (ret >= 0)
		printf("payload_len=%d\n", ret);

	fputc('\n', stdout);

	return id;
}

static int cb(struct nfq_q_handle* qh, // 큐 핸들
	struct nfgenmsg* nfmsg,  // netfilter 메시지
	struct nfq_data* nfa,    // 패킷 데이터
	void* data)              // 사용자 데이터
{
	
	unsigned char* data1;
	u_int32_t id = print_pkt(nfa);
	/*
	 * int nfq_get_payload(struct nfq_data *nfad, // 패킷 데이터
	 *                     unsigned char **data); //패킷 데이터의 포인터를 저장할 변수
	 */
	u_int32_t len = nfq_get_payload(nfa, &data1);

	auto* bad_hosts = (std::unordered_set<std::string>*)data;

	if (len > 0) {
		ipv4_hdr* ip = (ipv4_hdr*)data1;
		if (ip->protocol == 6) { // TCP
			tcp_hdr* tcp = (tcp_hdr*)(data1 + ip->ihl * 4);
			if (ntohs(tcp->dst_port) == 80) { // HTTP
				unsigned char* payload = (unsigned char*)(data1 + ip->ihl * 4 + tcp->data_offset * 4);
				int payload_len = len - ip->ihl * 4 - tcp->data_offset * 4;
				for (int i = 0; i < payload_len - 6; i++) {
					if (payload[i] == 0x48 && payload[i + 1] == 0x6F &&
						payload[i + 2] == 0x73 && payload[i + 3] == 0x74 &&
						payload[i + 4] == 0x3A && payload[i + 5] == 0x20) {
						unsigned char* host = &payload[i + 6];
						int host_len = 0;
						while ((i + 6 + host_len) < payload_len && host[host_len] != 0x0d) host_len++;
						std::string str_host(reinterpret_cast<const char*>(host), host_len);	
						auto t1 = std::chrono::high_resolution_clock::now();
						if (bad_hosts->find(str_host) != bad_hosts->end()) {
							auto t2 = std::chrono::high_resolution_clock::now();
							auto dt = std::chrono::duration_cast<std::chrono::nanoseconds>(t2 - t1);
							printf("lookup: %ld ns\n", dt.count());
							printf("Blocking HTTP request to %s\n", str_host.c_str());
							return nfq_set_verdict(qh, id, NF_DROP, 0, NULL);
						}
						break;
					}
				}
			}
		}
	}
	return nfq_set_verdict(qh, id, NF_ACCEPT, 0, NULL); // 패킷 허용
}

int main(int argc, char** argv)
{
	struct nfq_handle* h;
	struct nfq_q_handle* qh;
	struct nfnl_handle* nh;
	int fd;
	int rv;
	char buf[4096] __attribute__((aligned));

	printf("opening library handle\n");
	h = nfq_open(); // 핸들
	if (!h) {
		fprintf(stderr, "error during nfq_open()\n");
		exit(1);
	}

	printf("unbinding existing nf_queue handler for AF_INET (if any)\n");
	if (nfq_unbind_pf(h, AF_INET) < 0) {
		fprintf(stderr, "error during nfq_unbind_pf()\n");
		exit(1);
	}

	printf("binding nfnetlink_queue as nf_queue handler for AF_INET\n");
	if (nfq_bind_pf(h, AF_INET) < 0) {
		fprintf(stderr, "error during nfq_bind_pf()\n");
		exit(1);
	}

	printf("binding this socket to queue '0'\n");
	/*
	struct nfq_q_handle* nfq_create_queue(
		struct nfq_handle* h, // 라이브러리 핸들
		uint16_t num,		  // 큐 번호
		nfq_callback * cb,	  // 콜백 함수 포인터
		void* data);		  // 사용자 데이터
	*/

	char* filename = argv[1];
	std::unordered_set<std::string> bad_hosts;
	auto load_start = std::chrono::high_resolution_clock::now(); //시간	측정 시작
	std::ifstream file(filename);
	if (file.is_open()) {
		std::string line;
		while (std::getline(file, line)) {
			std::stringstream ss(line);
			std::string colA, colB;
			std::getline(ss, colA, ',');
			std::getline(ss, colB);
			if (colB.back() == '\r') colB.pop_back(); // 윈도우에서 줄바꿈 문자 제거
			bad_hosts.insert(colB);
		}
		file.close();
	}
	auto load_end = std::chrono::high_resolution_clock::now();
	auto load_duration = std::chrono::duration_cast<std::chrono::milliseconds>(load_end - load_start);
	printf("Load time: %ld ms\n", load_duration.count());
	printf("Total hosts loaded: %lu\n", bad_hosts.size());

	qh = nfq_create_queue(h, 0, &cb, &bad_hosts); // 큐 생성
	if (!qh) {
		fprintf(stderr, "error during nfq_create_queue()\n");
		exit(1);
	}

	printf("setting copy_packet mode\n");
	if (nfq_set_mode(qh, NFQNL_COPY_PACKET, 0xffff) < 0) { // 패킷 복사 모드 설정
		fprintf(stderr, "can't set packet_copy mode\n");
		exit(1);
	}

	fd = nfq_fd(h); // 핸들에서 파일 디스크립터 가져오기

	for (;;) {
		/*
		* ssize_t recv(int sockfd,	// 소켓 파일 디스크립터
						void *buf,	// 버퍼의 시작 주소
						size_t len, // 버퍼의 크기
						int flags);	// 보통 0
		*/
		if ((rv = recv(fd, buf, sizeof(buf), 0)) >= 0) {
			printf("pkt received\n");
			/*
			* int nfq_handle_packet(struct nfq_handle *h,	// 라이브러리 핸들
									char *buf,				// 패킷 데이터가 담긴 버퍼
									int len);				// 패킷 데이터의 길이
			*/
			nfq_handle_packet(h, buf, rv); // cb 함수 호출
			continue;
		}
		/* if your application is too slow to digest the packets that
		 * are sent from kernel-space, the socket buffer that we use
		 * to enqueue packets may fill up returning ENOBUFS. Depending
		 * on your application, this error may be ignored. nfq_nlmsg_verdict_putPlease, see
		 * the doxygen documentation of this library on how to improve
		 * this situation.
		 */
		if (rv < 0 && errno == ENOBUFS) {
			printf("losing packets!\n");
			continue;
		}
		perror("recv failed");
		break;
	}

	printf("unbinding from queue 0\n");
	nfq_destroy_queue(qh);

	printf("closing library handle\n");
	nfq_close(h);

	exit(0);
}

