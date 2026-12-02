#define _POSIX_C_SOURCE 200809L
#define _DEFAULT_SOURCE

#include "network.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <ctype.h>
#include <unistd.h>
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <sys/types.h>
#include <sys/stat.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <netdb.h>

int is_valid_port(const char *s) {
    if (s == NULL || s[0] == '\0') return 0;
    for (const char *p = s; *p; p++) {
        if (!isdigit((unsigned char)*p)) return 0;
    }
    long v = strtol(s, NULL, 10);
    return (v >= 1 && v <= 65535);
}

void usage(const char *prog) {
    fprintf(stderr, "Usage: %s -m peerport [-n DSIP] [-p DSport]\n", prog);
}

int parse_args(int argc, char *argv[], DSConfig *cfg) {
    int have_peer_port = 0;
    strncpy(cfg->ds_ip, DEFAULT_DS_IP, sizeof(cfg->ds_ip) - 1);
    strncpy(cfg->ds_port, DEFAULT_DS_PORT, sizeof(cfg->ds_port) - 1);

    int opt;
    while ((opt = getopt(argc, argv, "m:n:p:")) != -1) {
        switch (opt) {
            case 'm':
                if (!is_valid_port(optarg)) {
                    fprintf(stderr, "Invalid peerport \"%s\" (must be 1-65535).\n", optarg);
                    return -1;
                }
                strncpy(cfg->peer_port, optarg, sizeof(cfg->peer_port) - 1);
                have_peer_port = 1;
                break;
            case 'n':
                strncpy(cfg->ds_ip, optarg, sizeof(cfg->ds_ip) - 1);
                cfg->ds_ip[sizeof(cfg->ds_ip) - 1] = '\0';
                break;
            case 'p':
                if (!is_valid_port(optarg)) {
                    fprintf(stderr, "Invalid DSport \"%s\" (must be 1-65535).\n", optarg);
                    return -1;
                }
                strncpy(cfg->ds_port, optarg, sizeof(cfg->ds_port) - 1);
                cfg->ds_port[sizeof(cfg->ds_port) - 1] = '\0';
                break;
            default:
                usage(argv[0]);
                return -1;
        }
    }

    if (!have_peer_port) {
        fprintf(stderr, "Error: -m peerport is mandatory.\n");
        usage(argv[0]);
        return -1;
    }

    return 0;
}

int send_udp_request(const char *ds_ip, const char *ds_port,
                     const char *request,
                     char *reply_out, size_t reply_out_size) {
    int sockfd = socket(AF_INET, SOCK_DGRAM, 0);
    if (sockfd == -1) {
        perror("socket");
        return -1;
    }

    struct addrinfo hints, *res = NULL;
    memset(&hints, 0, sizeof(hints));
    hints.ai_family   = AF_INET;
    hints.ai_socktype = SOCK_DGRAM;

    int gai_err = getaddrinfo(ds_ip, ds_port, &hints, &res);
    if (gai_err != 0) {
        fprintf(stderr, "Error resolving DS address %s:%s -> %s\n",
                ds_ip, ds_port, gai_strerror(gai_err));
        close(sockfd);
        return -1;
    }

    struct timeval tv;
    tv.tv_sec  = UDP_TIMEOUT_S;
    tv.tv_usec = 0;
    if (setsockopt(sockfd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv)) < 0) {
        perror("setsockopt(SO_RCVTIMEO)");
    }

    char wire_msg[MAX_MSG];
    int n = snprintf(wire_msg, sizeof(wire_msg), "%s\n", request);
    if (n < 0 || (size_t)n >= sizeof(wire_msg)) {
        fprintf(stderr, "Request too long to send.\n");
        freeaddrinfo(res);
        close(sockfd);
        return -1;
    }

    int result = -1;
    char buf[MAX_UDP_REPLY];

    for (int attempt = 0; attempt < UDP_MAX_RETRIES && result != 0; attempt++) {
        ssize_t sent = sendto(sockfd, wire_msg, strlen(wire_msg), 0,
                              res->ai_addr, res->ai_addrlen);
        if (sent < 0) {
            perror("sendto");
            break;
        }

        struct sockaddr_in from_addr;
        socklen_t from_len = sizeof(from_addr);
        ssize_t recvd = recvfrom(sockfd, buf, sizeof(buf) - 1, 0,
                                 (struct sockaddr *)&from_addr, &from_len);

        if (recvd < 0) {
            if (errno == EWOULDBLOCK || errno == EAGAIN) {
                fprintf(stderr, "(no reply from DS, attempt %d/%d - retrying)\n",
                        attempt + 1, UDP_MAX_RETRIES);
                continue;
            }
            perror("recvfrom");
            break;
        }

        buf[recvd] = '\0';
        while (recvd > 0 && (buf[recvd - 1] == '\n' || buf[recvd - 1] == '\r')) {
            buf[--recvd] = '\0';
        }

        if (reply_out_size > 0) {
            strncpy(reply_out, buf, reply_out_size - 1);
            reply_out[reply_out_size - 1] = '\0';
        }
        result = 0;
    }

    freeaddrinfo(res);
    close(sockfd);
    return result;
}

/* write() may send fewer bytes than asked, so keep going until done */
static int write_all(int fd, const char *data, size_t len) {
    while (len > 0) {
        ssize_t n = write(fd, data, len);
        if (n < 0) {
            if (errno == EINTR) continue;
            return -1;
        }
        data += n;
        len  -= (size_t)n;
    }
    return 0;
}

int send_tcp_request(const char *ds_ip, const char *ds_port,
                     const char *request, char **reply_out) {
    *reply_out = NULL;

    struct addrinfo hints, *res = NULL;
    memset(&hints, 0, sizeof(hints));
    hints.ai_family   = AF_INET;
    hints.ai_socktype = SOCK_STREAM;

    int gai_err = getaddrinfo(ds_ip, ds_port, &hints, &res);
    if (gai_err != 0) {
        fprintf(stderr, "Error resolving DS address %s:%s -> %s\n",
                ds_ip, ds_port, gai_strerror(gai_err));
        return -1;
    }

    int sockfd = socket(res->ai_family, res->ai_socktype, res->ai_protocol);
    if (sockfd == -1) {
        perror("socket");
        freeaddrinfo(res);
        return -1;
    }

    struct timeval tv;
    tv.tv_sec  = TCP_TIMEOUT_S;
    tv.tv_usec = 0;
    if (setsockopt(sockfd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv)) < 0 ||
        setsockopt(sockfd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv)) < 0) {
        perror("setsockopt(timeout)");
    }

    if (connect(sockfd, res->ai_addr, res->ai_addrlen) != 0) {
        perror("connect");
        freeaddrinfo(res);
        close(sockfd);
        return -1;
    }
    freeaddrinfo(res);

    char wire_msg[MAX_MSG];
    int n = snprintf(wire_msg, sizeof(wire_msg), "%s\n", request);
    if (n < 0 || (size_t)n >= sizeof(wire_msg)) {
        fprintf(stderr, "Request too long to send.\n");
        close(sockfd);
        return -1;
    }
    if (write_all(sockfd, wire_msg, (size_t)n) != 0) {
        perror("write");
        close(sockfd);
        return -1;
    }

    /* The reply size is not known in advance: grow the buffer as needed
     * and read until the terminating '\n' arrives. */
    size_t cap = 1024, len = 0;
    char *buf = malloc(cap);
    if (buf == NULL) {
        perror("malloc");
        close(sockfd);
        return -1;
    }

    int got_newline = 0;
    while (!got_newline) {
        if (len + 1 >= cap) {
            if (cap >= MAX_TCP_REPLY) {
                fprintf(stderr, "Reply from DS is too long.\n");
                break;
            }
            char *tmp = realloc(buf, cap * 2);
            if (tmp == NULL) {
                perror("realloc");
                break;
            }
            buf = tmp;
            cap *= 2;
        }

        ssize_t r = read(sockfd, buf + len, cap - len - 1);
        if (r < 0) {
            if (errno == EINTR) continue;
            if (errno == EWOULDBLOCK || errno == EAGAIN) {
                fprintf(stderr, "(timed out waiting for DS reply)\n");
            } else {
                perror("read");
            }
            break;
        }
        if (r == 0) break; /* DS closed the connection */

        if (memchr(buf + len, '\n', (size_t)r) != NULL) got_newline = 1;
        len += (size_t)r;
    }
    close(sockfd);

    if (!got_newline) {
        free(buf);
        return -1;
    }

    buf[len] = '\0';
    char *nl = strchr(buf, '\n');
    *nl = '\0';
    if (nl > buf && nl[-1] == '\r') nl[-1] = '\0';

    *reply_out = buf;
    return 0;
}

void build_login_msg(char *out, size_t out_size,
                     const char *uid, const char *password,
                     const char *peer_port) {
    snprintf(out, out_size, "LIN %s %s %s", uid, password, peer_port);
}

void build_logout_msg(char *out, size_t out_size,
                      const char *uid, const char *password) {
    snprintf(out, out_size, "LOU %s %s", uid, password);
}

void build_unregister_msg(char *out, size_t out_size,
                         const char *uid, const char *password) {
    snprintf(out, out_size, "UNR %s %s", uid, password);
}

void build_publish_msg(char *out, size_t out_size,
                       const char *uid, const char *password,
                       const char *filename, long fsize, const char *label) {
    snprintf(out, out_size, "PUB %s %s %s %ld %s",
             uid, password, filename, fsize, label);
}

void build_remove_msg(char *out, size_t out_size,
                      const char *uid, const char *password,
                      const char *filename) {
    snprintf(out, out_size, "REM %s %s %s", uid, password, filename);
}

void build_list_msg(char *out, size_t out_size) {
    snprintf(out, out_size, "LST");
}

void build_versions_msg(char *out, size_t out_size, const char *filename) {
    snprintf(out, out_size, "VRS %s", filename);
}

void build_where_msg(char *out, size_t out_size,
                     const char *filename, const char *uid) {
    snprintf(out, out_size, "WHR %s %s", filename, uid);
}

void build_get_msg(char *out, size_t out_size, const char *filename) {
    snprintf(out, out_size, "GET %s", filename);
}

int parse_status_reply(const char *reply, char *tag_out, size_t tag_size,
                       char *status_out, size_t status_size) {
    char tag[16], status[16];
    if (sscanf(reply, "%15s %15s", tag, status) != 2) {
        return -1;
    }
    strncpy(tag_out, tag, tag_size - 1);
    tag_out[tag_size - 1] = '\0';
    strncpy(status_out, status, status_size - 1);
    status_out[status_size - 1] = '\0';
    return 0;
}

/* ====================================================================
 *  Peer-to-peer (TCP): server side (answers GET) and client side (get)
 * ==================================================================== */

/* Reads one token from fd, byte by byte, so that nothing beyond it is
 * consumed (the file data that follows the header must stay untouched).
 * The token ends at '\n' or, if stop_at_space is set, also at ' '.
 * Returns the delimiter that ended the token (' ' or '\n'), -1 on error,
 * timeout, EOF or if the token does not fit in buf. */
static int read_token(int fd, char *buf, size_t size, int stop_at_space) {
    size_t len = 0;
    while (1) {
        char c;
        ssize_t r = read(fd, &c, 1);
        if (r < 0) {
            if (errno == EINTR) continue;
            return -1;
        }
        if (r == 0) return -1;
        if (c == '\n' || (stop_at_space && c == ' ')) {
            buf[len] = '\0';
            return (unsigned char)c;
        }
        if (len + 1 >= size) return -1;
        buf[len++] = c;
    }
}

/* Same filename rules as the User commands: up to 24 chars, "base.ext",
 * base made of letters/digits/'-'/'_', ext of exactly 3 alphanumerics.
 * Rejecting everything else also blocks paths such as "../x" */
static int check_peer_filename(const char *str) {
    size_t len = strlen(str);
    if (len < 5 || len > MAX_FILENAME_LEN) return 0;
    if (str[len - 4] != '.') return 0;
    for (size_t i = 0; i < len - 4; i++) {
        unsigned char c = (unsigned char)str[i];
        if (!isalnum(c) && c != '-' && c != '_') return 0;
    }
    for (size_t i = len - 3; i < len; i++) {
        if (!isalnum((unsigned char)str[i])) return 0;
    }
    return 1;
}

int setup_peer_listener(const char *peer_port) {
    struct addrinfo hints, *res = NULL;
    memset(&hints, 0, sizeof(hints));
    hints.ai_family   = AF_INET;
    hints.ai_socktype = SOCK_STREAM;
    hints.ai_flags    = AI_PASSIVE;

    int gai_err = getaddrinfo(NULL, peer_port, &hints, &res);
    if (gai_err != 0) {
        fprintf(stderr, "Error resolving local port %s -> %s\n",
                peer_port, gai_strerror(gai_err));
        return -1;
    }

    int fd = socket(res->ai_family, res->ai_socktype, res->ai_protocol);
    if (fd == -1) {
        perror("socket");
        freeaddrinfo(res);
        return -1;
    }

    int yes = 1;
    if (setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &yes, sizeof(yes)) < 0) {
        perror("setsockopt(SO_REUSEADDR)");
    }

    if (bind(fd, res->ai_addr, res->ai_addrlen) != 0) {
        perror("bind");
        freeaddrinfo(res);
        close(fd);
        return -1;
    }
    freeaddrinfo(res);

    if (listen(fd, 10) != 0) {
        perror("listen");
        close(fd);
        return -1;
    }

    /* The children that serve the peers are never waited for: let the
     * kernel reap them so they do not stay around as zombies. */
    signal(SIGCHLD, SIG_IGN);
    return fd;
}

/* Serves one peer connection: reads "GET filename\n" and answers
 * "RGT OK Fsize Fdata\n", "RGT NOK\n" or "RGT ERR\n" */
static void serve_peer(int fd, const char *peer_ip) {
    struct timeval tv;
    tv.tv_sec  = TCP_TIMEOUT_S;
    tv.tv_usec = 0;
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));

    char req[MAX_MSG];
    if (read_token(fd, req, sizeof(req), 0) < 0) {
        write_all(fd, "RGT ERR\n", 8);
        return;
    }
    size_t rl = strlen(req);
    if (rl > 0 && req[rl - 1] == '\r') req[rl - 1] = '\0';

    if (strncmp(req, "GET ", 4) != 0 || !check_peer_filename(req + 4)) {
        write_all(fd, "RGT ERR\n", 8);
        printf("\n[peer %s] invalid request ignored\n> ", peer_ip);
        fflush(stdout);
        return;
    }
    
    char cmd[16], fname[64], extra[16];
    int n = sscanf(req, "%15s %63s %15s", cmd, fname, extra);
    if (n != 2 || strcmp(cmd, "GET") != 0 || !check_peer_filename(fname)) {
        write_all(fd, "RGT ERR\n", 8);
        printf("\n[peer %s] invalid request ignored\n> ", peer_ip);
        fflush(stdout);
        return;
    }

    struct stat st;
    int ffd = open(fname, O_RDONLY);
    if (ffd < 0 || fstat(ffd, &st) != 0 || !S_ISREG(st.st_mode)
        || st.st_size > MAX_FSIZE) {
        if (ffd >= 0) close(ffd);
        write_all(fd, "RGT NOK\n", 8);
        printf("\n[peer %s] requested \"%s\": not available\n> ", peer_ip, fname);
        fflush(stdout);
        return;
    }

    long fsize = (long)st.st_size;
    char header[64];
    int hn = snprintf(header, sizeof(header), "RGT OK %ld ", fsize);
    int ok = (write_all(fd, header, (size_t)hn) == 0);

    /* Send exactly fsize bytes of the file */
    char buf[8192];
    long remaining = fsize;
    while (ok && remaining > 0) {
        size_t want = remaining > (long)sizeof(buf) ? sizeof(buf)
                                                    : (size_t)remaining;
        ssize_t r = read(ffd, buf, want);
        if (r < 0) {
            if (errno == EINTR) continue;
            ok = 0;
        } else if (r == 0) {
            ok = 0;                 /* file shrank while being sent */
        } else if (write_all(fd, buf, (size_t)r) != 0) {
            ok = 0;
        } else {
            remaining -= r;
        }
    }
    if (ok && write_all(fd, "\n", 1) != 0) ok = 0;
    close(ffd);

    /* the requesting side closes the connection: wait for
     * its EOF (bounded by the receive timeout) before closing ours */
    if (ok) {
        char tail;
        while (read(fd, &tail, 1) > 0) { }
    }

    if (ok) {
        printf("\n[peer %s] sent \"%s\" (%ld bytes)\n> ", peer_ip, fname, fsize);
    } else {
        printf("\n[peer %s] transfer of \"%s\" interrupted\n> ", peer_ip, fname);
    }
    fflush(stdout);
}

void accept_peer_connection(int listen_fd) {
    struct sockaddr_in addr;
    socklen_t alen = sizeof(addr);
    int connfd;

    do {
        connfd = accept(listen_fd, (struct sockaddr *)&addr, &alen);
    } while (connfd < 0 && errno == EINTR);
    if (connfd < 0) {
        perror("accept");
        return;
    }

    char ip[INET_ADDRSTRLEN] = "?";
    inet_ntop(AF_INET, &addr.sin_addr, ip, sizeof(ip));

    fflush(stdout);                 /* do not duplicate buffered output */
    pid_t pid = fork();
    if (pid < 0) {
        perror("fork");
        close(connfd);
        return;
    }
    if (pid == 0) {                 /* child: serves this peer only */
        close(listen_fd);
        serve_peer(connfd, ip);
        close(connfd);
        fflush(stdout);
        _exit(0);
    }
    close(connfd);                  /* parent: back to the main loop */
}

int peer_download(const char *ip, const char *port,
                  const char *filename, long *size_out) {
    *size_out = 0;

    struct addrinfo hints, *res = NULL;
    memset(&hints, 0, sizeof(hints));
    hints.ai_family   = AF_INET;
    hints.ai_socktype = SOCK_STREAM;

    int gai_err = getaddrinfo(ip, port, &hints, &res);
    if (gai_err != 0) {
        fprintf(stderr, "Error resolving peer address %s:%s -> %s\n",
                ip, port, gai_strerror(gai_err));
        return PEER_NET_ERR;
    }

    int sockfd = socket(res->ai_family, res->ai_socktype, res->ai_protocol);
    if (sockfd == -1) {
        perror("socket");
        freeaddrinfo(res);
        return PEER_NET_ERR;
    }

    struct timeval tv;
    tv.tv_sec  = TCP_TIMEOUT_S;
    tv.tv_usec = 0;
    if (setsockopt(sockfd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv)) < 0 ||
        setsockopt(sockfd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv)) < 0) {
        perror("setsockopt(timeout)");
    }

    if (connect(sockfd, res->ai_addr, res->ai_addrlen) != 0) {
        if (errno == EINPROGRESS || errno == EWOULDBLOCK || errno == EAGAIN
            || errno == ETIMEDOUT) {
            fprintf(stderr, "Timed out connecting to peer %s:%s (peer behind "
                    "NAT/firewall, or port not forwarded?)\n", ip, port);
        } else if (errno == ECONNREFUSED) {
            fprintf(stderr, "Peer %s:%s refused the connection (its User "
                    "application is not listening there).\n", ip, port);
        } else {
            perror("connect");
        }
        freeaddrinfo(res);
        close(sockfd);
        return PEER_NET_ERR;
    }
    freeaddrinfo(res);

    /* ---- request: GET filename\n ---- */
    char msg[MAX_MSG], wire_msg[MAX_MSG];
    build_get_msg(msg, sizeof(msg), filename);
    int n = snprintf(wire_msg, sizeof(wire_msg), "%s\n", msg);
    if (n < 0 || (size_t)n >= sizeof(wire_msg)
        || write_all(sockfd, wire_msg, (size_t)n) != 0) {
        close(sockfd);
        return PEER_NET_ERR;
    }

    /* ---- reply header: RGT status [Fsize ] ---- */
    char tag[16], status[16], sz[16];
    int d = read_token(sockfd, tag, sizeof(tag), 1);
    if (d < 0 || strcmp(tag, "RGT") != 0 || d != ' ') {
        close(sockfd);
        return PEER_PROTO_ERR;
    }
    d = read_token(sockfd, status, sizeof(status), 1);
    if (d < 0) {
        close(sockfd);
        return PEER_PROTO_ERR;
    }
    if (strcmp(status, "NOK") == 0) {
        close(sockfd);
        return PEER_NOK;
    }
    if (strcmp(status, "OK") != 0 || d != ' ') {
        close(sockfd);
        return PEER_PROTO_ERR;           /* ERR or anything unexpected */
    }

    d = read_token(sockfd, sz, sizeof(sz), 1);

    if (d < 0) {
    close(sockfd);
    return PEER_PROTO_ERR;
    }

    size_t szlen = strlen(sz);
    if (d < 0 || szlen < 1 || szlen > 8) {
        close(sockfd);
        return PEER_PROTO_ERR;
    }
    for (size_t i = 0; i < szlen; i++) {
        if (!isdigit((unsigned char)sz[i])) {
            close(sockfd);
            return PEER_PROTO_ERR;
        }
    }
    long fsize = strtol(sz, NULL, 10);
    if (fsize > MAX_FSIZE || (d == '\n' && fsize != 0)) {
        close(sockfd);
        return PEER_PROTO_ERR;
    }

    /* ---- file data: stored in a temporary file, renamed when complete,
     *      so a broken transfer never leaves a truncated file behind ---- */
    /* Downloads go to the "get" folder (created on first use) */
    if (mkdir(DOWNLOAD_DIR, 0755) != 0 && errno != EEXIST) {
        perror("mkdir " DOWNLOAD_DIR);
        close(sockfd);
        return PEER_FILE_ERR;
    }
    char final_name[96], tmp_name[128];
    snprintf(final_name, sizeof(final_name), "%s/%s", DOWNLOAD_DIR, filename);
    snprintf(tmp_name, sizeof(tmp_name), "%s.part", final_name);
    FILE *fp = fopen(tmp_name, "wb");
    if (fp == NULL) {
        perror("fopen");
        close(sockfd);
        return PEER_FILE_ERR;
    }

    int result = PEER_OK;
    char buf[8192];
    long remaining = (d == ' ') ? fsize : 0;
    while (remaining > 0) {
        size_t want = remaining > (long)sizeof(buf) ? sizeof(buf)
                                                    : (size_t)remaining;
        ssize_t r = read(sockfd, buf, want);
        if (r < 0) {
            if (errno == EINTR) continue;
            if (errno == EWOULDBLOCK || errno == EAGAIN) {
                fprintf(stderr, "(timed out waiting for file data)\n");
            } else {
                perror("read");
            }
            result = PEER_NET_ERR;
            break;
        }
        if (r == 0) {                    /* peer closed before sending all */
            result = PEER_NET_ERR;
            break;
        }
        if (fwrite(buf, 1, (size_t)r, fp) != (size_t)r) {
            perror("fwrite");
            result = PEER_FILE_ERR;
            break;
        }
        remaining -= r;
    }

    if (fclose(fp) != 0 && result == PEER_OK) {
        perror("fclose");
        result = PEER_FILE_ERR;
    }
    close(sockfd);                       /* requesting side closes */

    if (result != PEER_OK) {
        remove(tmp_name);
        return result;
    }
    if (rename(tmp_name, final_name) != 0) {
        perror("rename");
        remove(tmp_name);
        return PEER_FILE_ERR;
    }

    *size_out = fsize;
    return PEER_OK;
}
