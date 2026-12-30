#include <arpa/inet.h>
#include <errno.h>
#include <getopt.h>
#include <netinet/in.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <time.h>
#include <unistd.h>

#include "dns.h"

#define DEFAULT_SERVER "8.8.8.8"
#define DEFAULT_PORT 53
#define DEFAULT_TIMEOUT_S 5
#define MDNS_ADDR "224.0.0.251"
#define MDNS_PORT 5353
#define MDNS_TIMEOUT_S 2

struct type_entry {
  const char *name;
  uint16_t type;
};

static const struct type_entry TYPES[] = {
    {"A", DNS_TYPE_A},     {"NS", DNS_TYPE_NS},     {"CNAME", DNS_TYPE_CNAME},
    {"SOA", DNS_TYPE_SOA}, {"PTR", DNS_TYPE_PTR},   {"MX", DNS_TYPE_MX},
    {"TXT", DNS_TYPE_TXT}, {"AAAA", DNS_TYPE_AAAA}, {"SRV", DNS_TYPE_SRV},
    {"ANY", DNS_TYPE_ANY},
};

static int parse_type(const char *s, uint16_t *out) {
  for (size_t i = 0; i < sizeof(TYPES) / sizeof(TYPES[0]); i++) {
    if (strcasecmp(s, TYPES[i].name) == 0) {
      *out = TYPES[i].type;
      return 0;
    }
  }
  char *end;
  long n = strtol(s, &end, 10);
  if (*end || n < 0 || n > 65535) return -1;
  *out = (uint16_t)n;
  return 0;
}

static const char *type_name(uint16_t type) {
  for (size_t i = 0; i < sizeof(TYPES) / sizeof(TYPES[0]); i++) {
    if (TYPES[i].type == type) return TYPES[i].name;
  }
  return NULL;
}

static const char *rcode_name(int rcode) {
  switch (rcode) {
    case DNS_RCODE_NOERROR:  return "NOERROR";
    case DNS_RCODE_FORMERR:  return "FORMERR";
    case DNS_RCODE_SERVFAIL: return "SERVFAIL";
    case DNS_RCODE_NXDOMAIN: return "NXDOMAIN";
    case DNS_RCODE_NOTIMP:   return "NOTIMP";
    case DNS_RCODE_REFUSED:  return "REFUSED";
    default: return "?";
  }
}

static void print_rdata_raw(const dns_slice_t *rdata) {
  if (rdata->len <= 32) {
    for (size_t i = 0; i < rdata->len; i++) printf("%02x", rdata->str[i]);
    printf("\n");
  } else {
    printf("<rdata: %zu bytes>\n", rdata->len);
  }
}

/* Example of a custom RR parser for when dns_rr_* is not provided by the library. */
static int parse_soa(const dns_rr_t *rr, dns_name_t mname, dns_name_t rname, uint32_t *serial, uint32_t *refresh,
		uint32_t *retry, uint32_t *expire, uint32_t *minimum) {
  dns_rr_iter_t it;
  dns_rr_iter(rr, &it);
  if (dns_rr_name(&it, mname) != DNS_OK ||
      dns_rr_name(&it, rname) != DNS_OK ||
      dns_rr_u32(&it, serial) != DNS_OK ||
      dns_rr_u32(&it, refresh) != DNS_OK ||
      dns_rr_u32(&it, retry) != DNS_OK ||
      dns_rr_u32(&it, expire) != DNS_OK ||
      dns_rr_u32(&it, minimum) != DNS_OK ||
      dns_rr_done(&it) != DNS_OK) return DNS_FORMAT;
  return DNS_OK;
}

static int parse_mx(const dns_rr_t *rr, uint16_t* preference, dns_name_t exchange) {
  dns_rr_iter_t it;
  dns_rr_iter(rr, &it);
  if (dns_rr_u16(&it, preference) != DNS_OK ||
      dns_rr_name(&it, exchange) != DNS_OK ||
      dns_rr_done(&it) != DNS_OK) return DNS_FORMAT;
  return DNS_OK;
}

static void print_rr(const dns_rr_t *rr) {
  const char *tn = type_name(rr->type);
  if (tn) printf("%s %u %s ", rr->name, rr->ttl, tn);
  else    printf("%s %u TYPE%u ", rr->name, rr->ttl, rr->type);

  switch (rr->type) {
    case DNS_TYPE_A: {
      dns_ipv4_t a;
      if (dns_rr_a(rr, a) == DNS_OK)
        printf("%u.%u.%u.%u\n", a[0], a[1], a[2], a[3]);
      else
        print_rdata_raw(&rr->rdata);
      break;
    }
    case DNS_TYPE_NS:
    case DNS_TYPE_CNAME:
    case DNS_TYPE_PTR: {
      dns_name_t n;
      int rc = (rr->type == DNS_TYPE_NS)    ? dns_rr_ns(rr, n)
             : (rr->type == DNS_TYPE_CNAME) ? dns_rr_cname(rr, n)
                                            : dns_rr_ptr(rr, n);
      if (rc == DNS_OK) printf("%s\n", n);
      else print_rdata_raw(&rr->rdata);
      break;
    }
    case DNS_TYPE_TXT: {
      dns_rr_iter_t it;
      dns_rr_iter(rr, &it);
      dns_slice_t chunk;
      bool first = true;
      while (1) {
        int rc = dns_txt_next(&it, &chunk);
        if (rc == DNS_DONE) break;
        if (rc != DNS_OK) { printf("(parse error)\n"); return; }
        if (!first) printf(" ");
        printf("\"%.*s\"", (int)chunk.len, chunk.str);
        first = false;
      }
      printf("\n");
      break;
    }
    case DNS_TYPE_SRV: {
      uint16_t prio = 0, weight = 0, port = 0;
      dns_name_t target;
      if (dns_rr_srv(rr, &prio, &weight, &port, target) == DNS_OK)
        printf("%u %u %u %s\n", prio, weight, port, target);
      else print_rdata_raw(&rr->rdata);
      break;
    }
    case DNS_TYPE_SOA: {
       dns_name_t mname, rname;
       uint32_t serial, refresh, retry, expire, minimum;
       if (parse_soa(rr, mname, rname, &serial, &refresh, &retry, &expire, &minimum) == DNS_OK) {
	 printf("%s %s %u %u %u %u %u\n", mname, rname, serial, refresh, retry, expire, minimum);
       } else print_rdata_raw(&rr->rdata);
       break;
    }
    case DNS_TYPE_MX: {
       uint16_t preference;
       dns_name_t exchange;
       if (parse_mx(rr, &preference, exchange) == DNS_OK) {
	 printf("%u %s\n", preference, exchange);
       } else print_rdata_raw(&rr->rdata);
       break;
    }
    default:
      print_rdata_raw(&rr->rdata);
      break;
  }
}

typedef int (*section_fn)(const dns_slice_t *, dns_iter_t *, dns_rr_t *);

/* Returns 0, or 1 if the section is malformed. */
static int dump_section(const dns_slice_t *packet, const char *label,
                        section_fn setup) {
  dns_iter_t it;
  dns_rr_t rr;
  bool header_printed = false;
  for (setup(packet, &it, &rr); !dns_iter_end(&it); dns_iter_next(&it, &rr)) {
    if (!header_printed) {
      printf("%s:\n", label);
      header_printed = true;
    }
    printf("  ");
    print_rr(&rr);
  }
  if (dns_iter_error(&it)) {
    fprintf(stderr, "parse error in %s section: %d\n", label, dns_iter_error(&it));
    return 1;
  }
  return 0;
}

static void print_header(const dns_header_t *hdr) {
  printf("HEADER: id %u, opcode %u, rcode %s, flags", hdr->id,
         dns_opcode(hdr->flags), rcode_name(dns_rcode(hdr->flags)));
  if (hdr->flags & DNS_F_QR) printf(" qr");
  if (hdr->flags & DNS_F_AA) printf(" aa");
  if (hdr->flags & DNS_F_TC) printf(" tc");
  if (hdr->flags & DNS_F_RD) printf(" rd");
  if (hdr->flags & DNS_F_RA) printf(" ra");
  printf("\n");
}

/* Returns 0, or 1 if any part of the packet is malformed. */
static int print_response(const uint8_t *buf, size_t len) {
  dns_slice_t packet;
  dns_slice_init(&packet, buf, len);
  dns_header_t hdr;
  if (dns_header(&packet, &hdr) != DNS_OK) {
    fprintf(stderr, "malformed response (header)\n");
    return 1;
  }
  print_header(&hdr);
  unsigned rcode = dns_rcode(hdr.flags);
  if (hdr.flags & DNS_F_TC) {
    fprintf(stderr, "warning: response truncated (TC=1)\n");
  }
  if (rcode != DNS_RCODE_NOERROR) {
    fprintf(stderr, "status: %s\n", rcode_name(rcode));
  }

  int failed = 0;
  dns_q_t q;
  int rc = dns_question(&packet, &q);
  if (rc == DNS_OK) {
    const char *tn = type_name(q.type);
    if (tn) printf("QUESTION:\n  %s %s\n", q.name, tn);
    else    printf("QUESTION:\n  %s TYPE%u\n", q.name, q.type);
  } else if (rc != DNS_NOTFOUND) {
    fprintf(stderr, "parse error in QUESTION section: %d\n", rc);
    failed = 1;
  }
  failed |= dump_section(&packet, "ANSWER",     dns_answers);
  failed |= dump_section(&packet, "AUTHORITY",  dns_authorities);
  failed |= dump_section(&packet, "ADDITIONAL", dns_additional);
  return failed;
}

/* The file holds one raw DNS message, e.g. a UDP payload. */
static int print_file(const char *path) {
  static uint8_t buf[65536];  /* larger than any DNS message (max 65535) */
  FILE *f = fopen(path, "rb");
  if (!f) {
    perror(path);
    return 1;
  }
  size_t len = fread(buf, 1, sizeof(buf), f);
  if (ferror(f)) {
    perror(path);
    fclose(f);
    return 1;
  }
  fclose(f);
  if (len == sizeof(buf)) {
    fprintf(stderr, "%s: too large for a DNS message\n", path);
    return 1;
  }
  return print_response(buf, len);
}

static int build_query(dns_querybuf_t qbuf, size_t *qlen, const char *name,
                       uint16_t type, bool recurse) {
  dns_header_t hdr;
  hdr.id = (uint16_t)(getpid() ^ time(NULL));
  hdr.flags = recurse ? DNS_F_RD : 0;

  int rc = dns_query(qbuf, qlen, &hdr, DNS_CLASS_IN, type, name);
  if (rc != DNS_OK) {
    fprintf(stderr, "failed to build query (rc=%d)\n", rc);
    return -1;
  }
  return 0;
}

static int open_unicast(const char *server_ip, uint16_t port,
                        struct sockaddr_in *dst) {
  int sock = socket(AF_INET, SOCK_DGRAM, 0);
  if (sock < 0) {
    perror("socket");
    return -1;
  }
  memset(dst, 0, sizeof(*dst));
  dst->sin_family = AF_INET;
  dst->sin_port = htons(port);
  if (inet_pton(AF_INET, server_ip, &dst->sin_addr) != 1) {
    fprintf(stderr, "invalid server address: %s\n", server_ip);
    close(sock);
    return -1;
  }
  return sock;
}

/* Full mDNS listener: bind 5353, join group. Used for sniff-only mode. */
static int open_mdns_listen(void) {
  int sock = socket(AF_INET, SOCK_DGRAM, 0);
  if (sock < 0) {
    perror("socket");
    return -1;
  }
  int one = 1;
  setsockopt(sock, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
#ifdef SO_REUSEPORT
  setsockopt(sock, SOL_SOCKET, SO_REUSEPORT, &one, sizeof(one));
#endif
  struct sockaddr_in bind_addr = {0};
  bind_addr.sin_family = AF_INET;
  bind_addr.sin_port = htons(MDNS_PORT);
  bind_addr.sin_addr.s_addr = htonl(INADDR_ANY);
  if (bind(sock, (struct sockaddr *)&bind_addr, sizeof(bind_addr)) < 0) {
    perror("bind 5353");
    close(sock);
    return -1;
  }
  struct ip_mreq mreq = {0};
  mreq.imr_multiaddr.s_addr = inet_addr(MDNS_ADDR);
  mreq.imr_interface.s_addr = htonl(INADDR_ANY);
  if (setsockopt(sock, IPPROTO_IP, IP_ADD_MEMBERSHIP, &mreq, sizeof(mreq)) < 0) {
    perror("IP_ADD_MEMBERSHIP");
    close(sock);
    return -1;
  }
  return sock;
}

/* One-shot mDNS querier (RFC 6762 §5.1): ephemeral source port, no group
 * join. Responders see source port != 5353 and reply unicast, echoing the
 * query ID — so we receive only our own replies. */
static int open_mdns_oneshot(struct sockaddr_in *dst) {
  int sock = socket(AF_INET, SOCK_DGRAM, 0);
  if (sock < 0) {
    perror("socket");
    return -1;
  }
  memset(dst, 0, sizeof(*dst));
  dst->sin_family = AF_INET;
  dst->sin_port = htons(MDNS_PORT);
  dst->sin_addr.s_addr = inet_addr(MDNS_ADDR);
  return sock;
}

static long elapsed_ms(const struct timeval *start) {
  struct timeval now;
  gettimeofday(&now, NULL);
  return (now.tv_sec - start->tv_sec) * 1000L +
         (now.tv_usec - start->tv_usec) / 1000L;
}

/* timeout_ms < 0 means run forever (SIGINT to stop).
 * filter_id < 0 disables ID filtering. */
static int receive_loop(int sock, int timeout_ms, bool keep_going, int filter_id) {
  struct timeval start;
  gettimeofday(&start, NULL);
  bool got_any = false;
  bool no_timeout = timeout_ms < 0;
  while (1) {
    int poll_ms = -1;
    if (!no_timeout) {
      long remaining = timeout_ms - elapsed_ms(&start);
      if (remaining <= 0) break;
      poll_ms = (int)remaining;
    }
    struct pollfd pfd = {.fd = sock, .events = POLLIN};
    int prc = poll(&pfd, 1, poll_ms);
    if (prc < 0) {
      if (errno == EINTR) continue;
      perror("poll");
      return 1;
    }
    if (prc == 0) break;
    uint8_t buf[4096];
    ssize_t got = recvfrom(sock, buf, sizeof(buf), 0, NULL, NULL);
    if (got < 0) {
      perror("recvfrom");
      return 1;
    }
    if (filter_id >= 0) {
      dns_slice_t pkt;
      dns_slice_init(&pkt, buf, (size_t)got);
      dns_header_t hdr;
      if (dns_header(&pkt, &hdr) != DNS_OK) continue;
      if (hdr.id != (uint16_t)filter_id) continue;
    }
    print_response(buf, (size_t)got);
    got_any = true;
    if (!keep_going) break;
  }
  if (!got_any && !no_timeout) {
    fprintf(stderr, "no packets within %dms\n", timeout_ms);
    return 1;
  }
  return 0;
}

static void usage(const char *argv0) {
  fprintf(stderr,
          "Usage: %s [options] [NAME]\n"
          "       %s -r FILE...\n"
          "  -r, --read      parse files that each hold one raw DNS message\n"
          "                  (e.g. a UDP payload) instead of querying\n"
          "  -s SERVER       DNS server (default %s)\n"
          "  -p PORT         server port (default %d)\n"
          "  -t TYPE         record type, name or number (default A)\n"
          "  --no-recurse    clear RD bit\n"
          "  --mdns          query 224.0.0.251:5353 and print every (unicast) reply\n"
          "                  until the timeout;\n"
          "                  with no NAME: sniff multicast traffic until Ctrl+C\n"
          "  --timeout SECS  override receive timeout (default %ds query, %ds mdns;\n"
          "                  sniff mode runs until Ctrl+C unless set)\n"
          "  -h, --help      this help\n",
          argv0, argv0, DEFAULT_SERVER, DEFAULT_PORT, DEFAULT_TIMEOUT_S,
          MDNS_TIMEOUT_S);
}

int main(int argc, char **argv) {
  const char *server = DEFAULT_SERVER;
  uint16_t port = DEFAULT_PORT;
  uint16_t type = DNS_TYPE_A;
  bool recurse = true;
  bool mdns = false;
  bool read_files = false;
  int timeout_s = -1;

  enum { OPT_NO_RECURSE = 256, OPT_MDNS, OPT_TIMEOUT };
  static struct option longopts[] = {
      {"read", no_argument, NULL, 'r'},
      {"no-recurse", no_argument, NULL, OPT_NO_RECURSE},
      {"mdns", no_argument, NULL, OPT_MDNS},
      {"timeout", required_argument, NULL, OPT_TIMEOUT},
      {"help", no_argument, NULL, 'h'},
      {NULL, 0, NULL, 0},
  };
  int opt;
  while ((opt = getopt_long(argc, argv, "rs:p:t:h", longopts, NULL)) != -1) {
    switch (opt) {
      case 'r': read_files = true; break;
      case 's': server = optarg; break;
      case 'p': port = (uint16_t)atoi(optarg); break;
      case 't':
        if (parse_type(optarg, &type) != 0) {
          fprintf(stderr, "unknown type: %s\n", optarg);
          return 1;
        }
        break;
      case OPT_NO_RECURSE: recurse = false; break;
      case OPT_MDNS: mdns = true; break;
      case OPT_TIMEOUT: timeout_s = atoi(optarg); break;
      case 'h': usage(argv[0]); return 0;
      default: usage(argv[0]); return 1;
    }
  }

  if (read_files) {
    if (optind >= argc) {
      usage(argv[0]);
      return 1;
    }
    setvbuf(stdout, NULL, _IOLBF, 0);  /* keep errors next to their file */
    int failed = 0;
    for (int i = optind; i < argc; i++) {
      if (argc - optind > 1) printf("%s:\n", argv[i]);
      failed |= print_file(argv[i]);
    }
    return failed;
  }

  bool sniff_only = mdns && optind >= argc;
  if (!sniff_only && optind >= argc) {
    usage(argv[0]);
    return 1;
  }

  int timeout_ms;
  if (timeout_s >= 0) {
    timeout_ms = timeout_s * 1000;
  } else if (sniff_only) {
    timeout_ms = -1;  /* run until Ctrl+C */
  } else {
    timeout_ms = (mdns ? MDNS_TIMEOUT_S : DEFAULT_TIMEOUT_S) * 1000;
  }

  int sock;
  struct sockaddr_in dst;
  int filter_id = -1;

  if (sniff_only) {
    sock = open_mdns_listen();
  } else if (mdns) {
    sock = open_mdns_oneshot(&dst);
  } else {
    sock = open_unicast(server, port, &dst);
  }
  if (sock < 0) return 1;

  if (!sniff_only) {
    const char *name = argv[optind];
    dns_querybuf_t qbuf;
    size_t qlen;
    if (build_query(qbuf, &qlen, name, type, recurse) != 0) {
      close(sock);
      return 1;
    }
    dns_slice_t qpkt;
    dns_slice_init(&qpkt, qbuf, qlen);
    dns_header_t qhdr;
    if (dns_header(&qpkt, &qhdr) != DNS_OK) {
      fprintf(stderr, "internal: built query is unparseable\n");
      close(sock);
      return 1;
    }
    if (mdns) filter_id = qhdr.id;

    ssize_t sent = sendto(sock, qbuf, qlen, 0, (struct sockaddr *)&dst, sizeof(dst));
    if (sent < 0) {
      perror("sendto");
      close(sock);
      return 1;
    }
  }

  /* Several mDNS responders can answer one query: collect until the timeout. */
  int rc = receive_loop(sock, timeout_ms, mdns, filter_id);
  close(sock);
  return rc;
}
