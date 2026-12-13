/*
 * traceroute - find the routers on the path to a host with ICMP echo probes
 * and a growing IP TTL.
 *
 * A raw ICMP socket both sends the probes and receives the ICMP answers: a
 * router that drops the probe because the TTL expired answers with time
 * exceeded, whose outer IPv4 source is the hop.
 */
#include <arpa/inet.h>
#include <errno.h>
#include <netdb.h>
#include <netinet/in.h>
#include <poll.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

#define ICMP_ECHO_REQUEST 8
#define ICMP_ECHO_REPLY 0
#define ICMP_DEST_UNREACH 3
#define ICMP_TIME_EXCEEDED 11

/* Values from <astia/api/aio.h>: the kernel ABI. */
#define ASTIA_IP_TTL 2

struct icmp_echo {
    uint8_t  type;
    uint8_t  code;
    uint16_t checksum;
    uint16_t identifier;
    uint16_t sequence;
    uint8_t  payload[32];
};

static uint16_t internet_checksum(const void* data, size_t length) {
    const uint8_t* bytes = data;
    uint32_t       sum   = 0;

    while (length > 1) {
        sum += ((uint32_t) bytes[0] << 8) | bytes[1];
        bytes += 2;
        length -= 2;
    }

    if (length == 1)
        sum += (uint32_t) bytes[0] << 8;

    while (sum >> 16)
        sum = (sum & 0xffff) + (sum >> 16);

    return (uint16_t) ~sum;
}

static int resolve(const char* name, struct sockaddr_in* out) {
    if (inet_pton(AF_INET, name, &out->sin_addr) == 1) {
        out->sin_family = AF_INET;

        return 0;
    }

    struct addrinfo hints;
    struct addrinfo* result = NULL;

    memset(&hints, 0, sizeof hints);
    hints.ai_family = AF_INET;
    hints.ai_socktype = SOCK_RAW;

    if (getaddrinfo(name, NULL, &hints, &result) != 0 || result == NULL)
        return -1;

    *out = *(struct sockaddr_in*) result->ai_addr;

    freeaddrinfo(result);

    return 0;
}

static double milliseconds_between(const struct timespec* from,
                                   const struct timespec* to) {
    return (double) (to->tv_sec - from->tv_sec) * 1000.0 +
           (double) (to->tv_nsec - from->tv_nsec) / 1000000.0;
}

int main(int argc, char** argv) {
    int max_hops = 30;

    if (argc < 2) {
        fprintf(stderr, "usage: traceroute [-m MAX_HOPS] HOST\n");
        return 2;
    }

    const char* host = argv[1];

    if (argc >= 4 && strcmp(argv[1], "-m") == 0) {
        max_hops = atoi(argv[2]);
        host     = argv[3];
    }

    struct sockaddr_in destination;

    if (resolve(host, &destination) != 0) {
        fprintf(stderr, "traceroute: cannot resolve %s\n", host);
        return 2;
    }

    const int fd = socket(AF_INET, SOCK_RAW, IPPROTO_ICMP);

    if (fd < 0) {
        perror("traceroute: socket");
        return 2;
    }

    char text[INET_ADDRSTRLEN] = {0};

    inet_ntop(AF_INET, &destination.sin_addr, text, sizeof text);
    printf("traceroute to %s (%s), %d hops max\n", host, text, max_hops);

    const uint16_t identifier = (uint16_t) getpid();

    for (int ttl = 1; ttl <= max_hops; ++ttl) {
        int value = ttl;

        if (setsockopt(fd, IPPROTO_IP, ASTIA_IP_TTL, &value, sizeof value) < 0) {
            perror("traceroute: setsockopt IP_TTL");
            break;
        }

        struct icmp_echo request;

        memset(&request, 0, sizeof request);

        request.type       = ICMP_ECHO_REQUEST;
        request.identifier = identifier;
        request.sequence   = (uint16_t) ttl;
        request.checksum   = htons(internet_checksum(&request, sizeof request));

        struct timespec sent;

        clock_gettime(CLOCK_MONOTONIC, &sent);

        if (sendto(fd, &request, sizeof request, 0,
                   (const struct sockaddr*) &destination, sizeof destination) < 0) {
            perror("traceroute: sendto");
            break;
        }

        struct pollfd wait = {.fd = fd, .events = POLLIN, .revents = 0};

        if (poll(&wait, 1, 1000) <= 0) {
            printf("%2d  *\n", ttl);
            continue;
        }

        uint8_t reply[1500];

        const ssize_t length = recvfrom(fd, reply, sizeof reply, 0, NULL, NULL);

        if (length < 28) {
            printf("%2d  *\n", ttl);
            continue;
        }

        struct timespec now;

        clock_gettime(CLOCK_MONOTONIC, &now);

        const size_t header_length = (size_t) (reply[0] & 0x0f) * 4;
        const uint8_t* icmp = reply + header_length;
        const uint8_t  type = icmp[0];

        char hop[INET_ADDRSTRLEN] = {0};

        inet_ntop(AF_INET, reply + 12, hop, sizeof hop);

        if (type == ICMP_ECHO_REPLY) {
            printf("%2d  %s  %.2f ms\n", ttl, hop, milliseconds_between(&sent, &now));
            break;
        }

        if (type == ICMP_TIME_EXCEEDED) {
            printf("%2d  %s  %.2f ms\n", ttl, hop, milliseconds_between(&sent, &now));
            continue;
        }

        if (type == ICMP_DEST_UNREACH) {
            printf("%2d  %s  unreachable\n", ttl, hop);
            break;
        }

        printf("%2d  %s  icmp %u\n", ttl, hop, (unsigned) type);
    }

    close(fd);

    return 0;
}
