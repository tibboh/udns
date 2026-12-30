#ifndef DNS_H_
#define DNS_H_
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef enum {
  DNS_OK = 0,
  DNS_OVERRUN = -100,
  DNS_TOODEEP,
  DNS_FORMAT,
  DNS_NOTFOUND,
  DNS_DONE
} dns_error_t;

/* RR types (RFC 1035 §3.2.2, RFC 3596 for AAAA, RFC 2782 for SRV). */
enum {
  DNS_TYPE_A = 1,
  DNS_TYPE_NS = 2,
  DNS_TYPE_CNAME = 5,
  DNS_TYPE_SOA = 6,
  DNS_TYPE_PTR = 12,
  DNS_TYPE_MX = 15,
  DNS_TYPE_TXT = 16,
  DNS_TYPE_AAAA = 28,
  DNS_TYPE_SRV = 33,
  DNS_TYPE_ANY = 255,
};

/* RR classes (RFC 1035 §3.2.4). */
enum {
  DNS_CLASS_IN = 1,
  DNS_CLASS_CH = 3,
  DNS_CLASS_HS = 4,
  DNS_CLASS_ANY = 255,
};

/* Header flag masks (RFC 1035 §4.1.1). */
enum {
  DNS_F_QR = 0x8000,
  DNS_F_AA = 0x0400,
  DNS_F_TC = 0x0200,
  DNS_F_RD = 0x0100,
  DNS_F_RA = 0x0080,
};

enum { DNS_OPCODE_QUERY = 0, DNS_OPCODE_IQUERY = 1, DNS_OPCODE_STATUS = 2 };
enum {
  DNS_RCODE_NOERROR = 0,
  DNS_RCODE_FORMERR = 1,
  DNS_RCODE_SERVFAIL = 2,
  DNS_RCODE_NXDOMAIN = 3,
  DNS_RCODE_NOTIMP = 4,
  DNS_RCODE_REFUSED = 5,
};

static inline unsigned dns_opcode(uint16_t flags) {
  return (flags >> 11) & 0xF;
}
static inline unsigned dns_rcode(uint16_t flags) { return flags & 0xF; }

typedef struct {
  const uint8_t* str;
  size_t len;
} dns_slice_t;

void dns_slice_init(dns_slice_t* slice, const uint8_t* str, size_t len);

typedef struct {
  const dns_slice_t* slice;
  size_t pos;
} dns_slice_iter_t;

#define DNS_MAX_NAME_LENGTH 255  // rfc1035
typedef char dns_name_t[DNS_MAX_NAME_LENGTH];

typedef struct {
  int status;
  uint16_t remaining;
  dns_slice_iter_t packet;
} dns_iter_t;

typedef struct {
  uint16_t id;
  uint16_t flags;
} dns_header_t;

typedef struct {
  uint16_t type;
  uint16_t rclass;
  dns_name_t name;
} dns_q_t;

typedef struct {
  uint16_t type;
  uint16_t rclass;
  uint32_t ttl;
  dns_name_t name;
  dns_slice_t rdata;
  dns_slice_t parent;
} dns_rr_t;

int dns_header(const dns_slice_t* packet, dns_header_t* header);
/* The first question; DNS_NOTFOUND if the packet has none. */
int dns_question(const dns_slice_t* packet, dns_q_t* q);
int dns_answers(const dns_slice_t* packet, dns_iter_t* iter, dns_rr_t* rr);
int dns_authorities(const dns_slice_t* packet, dns_iter_t* iter, dns_rr_t* rr);
int dns_additional(const dns_slice_t* packet, dns_iter_t* iter, dns_rr_t* rr);
bool dns_iter_end(const dns_iter_t* iter);
int dns_iter_error(const dns_iter_t* iter);
int dns_iter_next(dns_iter_t* iter, dns_rr_t* rr);

typedef unsigned char dns_ipv4_t[4];
int dns_rr_a(const dns_rr_t* rr, dns_ipv4_t addr);
int dns_rr_cname(const dns_rr_t* rr, dns_name_t name);
int dns_rr_ptr(const dns_rr_t* rr, dns_name_t ptr);
int dns_rr_ns(const dns_rr_t* rr, dns_name_t ns);
int dns_rr_srv(const dns_rr_t* rr, uint16_t* priority, uint16_t* weight,
               uint16_t* port, dns_name_t target);

int dns_rr_txt(const dns_rr_t* rr, dns_slice_t* chunk);

typedef struct {
  dns_slice_iter_t si;
  const dns_rr_t* rr;
} dns_rr_iter_t;

void dns_rr_iter(const dns_rr_t* rr, dns_rr_iter_t* iter);
int dns_txt_next(dns_rr_iter_t* iter, dns_slice_t* chunk);
int dns_rr_name(dns_rr_iter_t* iter, dns_name_t name);
int dns_rr_u8(dns_rr_iter_t* it, uint8_t* out);
int dns_rr_u16(dns_rr_iter_t* it, uint16_t* out);
int dns_rr_u32(dns_rr_iter_t* it, uint32_t* out);
int dns_rr_bytes(dns_rr_iter_t* it, unsigned char* out, size_t outlen);
/* DNS_OK if all of the RDATA has been read, DNS_FORMAT if bytes are left over.
 */
int dns_rr_done(const dns_rr_iter_t* it);

typedef unsigned char dns_querybuf_t[272];
int dns_query(dns_querybuf_t out, size_t* out_len, const dns_header_t* header,
              uint16_t rclass, uint16_t type, const char* name);

#ifdef __cplusplus
}
#endif

#endif
