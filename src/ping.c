/*
 * ping - send ICMP echo requests and report the replies.
 *
 * Uses an AF_INET/SOCK_RAW socket with IPPROTO_ICMP: the kernel delivers the
 * full IPv4 datagram, header included, and prepends a header on send.
 */
#include <arpa/inet.h>
#include <errno.h>
#include <netdb.h>
#include <netinet/in.h>
#include <poll.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

#define ICMP_ECHO_REQUEST 8
#define ICMP_ECHO_REPLY 0

#define PAYLOAD_BYTES 32

struct icmp_echo {
    uint8_t  type;
    uint8_t  code;
    uint16_t checksum;
    uint16_t identifier;
    uint16_t sequence;
    struct timespec sent;
    uint8_t         payload[PAYLOAD_BYTES];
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
    const char* host  = NULL;
    int         count = 4;

    for (int index = 1; index < argc; ++index) {
        if (strcmp(argv[index], "-c") == 0 && index + 1 < argc)
            count = atoi(argv[++index]);
        else
            host = argv[index];
    }

    if (host == NULL) {
        fprintf(stderr, "usage: ping [-c COUNT] HOST\n");
        return 2;
    }

    struct sockaddr_in destination;

    if (resolve(host, &destination) != 0) {
        fprintf(stderr, "ping: cannot resolve %s\n", host);
        return 2;
    }

    const int fd = socket(AF_INET, SOCK_RAW, IPPROTO_ICMP);

    if (fd < 0) {
        perror("ping: socket");
        return 2;
    }

    char text[INET_ADDRSTRLEN] = {0};

    inet_ntop(AF_INET, &destination.sin_addr, text, sizeof text);
    printf("PING %s (%s) %zu data bytes\n", host, text, sizeof(struct icmp_echo));

    const uint16_t identifier = (uint16_t) getpid();
    int            received   = 0;

    for (int sequence = 0; sequence < count; ++sequence) {
        struct icmp_echo request;

        memset(&request, 0, sizeof request);

        request.type       = ICMP_ECHO_REQUEST;
        request.identifier = identifier;
        request.sequence   = (uint16_t) sequence;

        clock_gettime(CLOCK_MONOTONIC, &request.sent);

        for (size_t index = 0; index < sizeof request.payload; ++index)
            request.payload[index] = (uint8_t) index;

        request.checksum = htons(internet_checksum(&request, sizeof request));

        if (sendto(fd, &request, sizeof request, 0,
                   (const struct sockaddr*) &destination, sizeof destination) < 0) {
            perror("ping: sendto");
            break;
        }

        // The raw socket sees every ICMP message, including our own request
        // on loopback, so drain until the matching reply or the timeout.
        bool answered = false;

        for (int attempt = 0; attempt < 8 && !answered; ++attempt) {
            struct pollfd wait = {.fd = fd, .events = POLLIN, .revents = 0};

            if (poll(&wait, 1, 1000) <= 0)
                break;

            uint8_t reply[1500];

            const ssize_t length = recvfrom(fd, reply, sizeof reply, 0, NULL, NULL);

            if (length < 20)
                continue;

            const size_t header_length = (size_t) (reply[0] & 0x0f) * 4;
            const size_t ttl           = reply[8];

            if ((size_t) length < header_length + 8)
                continue;

            const struct icmp_echo* answer =
                (const struct icmp_echo*) (reply + header_length);

            if (answer->type != ICMP_ECHO_REPLY || answer->identifier != identifier ||
                answer->sequence != (uint16_t) sequence)
                continue;

            struct timespec now;

            clock_gettime(CLOCK_MONOTONIC, &now);

            char source[INET_ADDRSTRLEN] = {0};

            inet_ntop(AF_INET, reply + 12, source, sizeof source);

            printf("%zu bytes from %s: icmp_seq=%d ttl=%zu time=%.2f ms\n",
                   (size_t) length - header_length, source, sequence, ttl,
                   milliseconds_between(&answer->sent, &now));

            answered = true;
        }

        if (!answered) {
            printf("Request timeout for icmp_seq %d\n", sequence);
            continue;
        }

        ++received;
    }

    printf("--- %s ping statistics ---\n", host);
    printf("%d packets transmitted, %d received, %d%% packet loss\n", count,
           received, count == 0 ? 0 : (count - received) * 100 / count);

    close(fd);

    return received == 0 ? 1 : 0;
}
