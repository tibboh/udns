#include "dns.h"

#include <string.h>

#if DEBUG
#include <stdio.h>
#define dprintf(...) do { printf("DEBUG: "); printf(__VA_ARGS__); } while (0)
#else
#define dprintf(...) ((void)0)
#endif

#define CHECK(x)                       \
  do {                                 \
    int res = (x);                     \
    dprintf(#x " returned %d\n", res); \
    if (res < DNS_OK) return res;      \
  } while (0)

#if defined(__GNUC__) || defined(__clang__)
#define MUST_USE __attribute__((warn_unused_result))
#define MAYBE_UNUSED __attribute__((unused))
#else
#define MUST_USE
#define MAYBE_UNUSED
#endif


typedef struct {
  unsigned char *cur;
  size_t remaining;
} strbuf_t;

static void strbuf_init(strbuf_t *buf, unsigned char *str, size_t len) {
  buf->cur = str;
  buf->remaining = len;
}

MUST_USE static int strbuf_add_u8(strbuf_t *buf, uint8_t c) {
  if (buf->remaining < sizeof(c)) return DNS_OVERRUN;
  *(buf->cur++) = c;
  buf->remaining--;
  return DNS_OK;
}

MUST_USE static int strbuf_add_bytes(strbuf_t *buf, const void *bytes, size_t len) {
  if (buf->remaining < len) return DNS_OVERRUN;
  memcpy(buf->cur, bytes, len);
  buf->cur += len;
  buf->remaining -= len;
  return DNS_OK;
}

MUST_USE static int strbuf_add_u16(strbuf_t *buf, uint16_t value) {
  CHECK(strbuf_add_u8(buf, value >> 8));
  CHECK(strbuf_add_u8(buf, value & 0xFF));
  return DNS_OK;
}

void dns_slice_init(dns_slice_t *slice, const unsigned char *str, size_t len) {
  slice->str = str;
  slice->len = len;
}

static void si_init(dns_slice_iter_t *si, const dns_slice_t *slice) {
  si->slice = slice;
  si->pos = 0;
}

MAYBE_UNUSED static inline size_t si_pos(const dns_slice_iter_t *si) { return si->pos; }

MUST_USE static int si_seek(dns_slice_iter_t *si, size_t pos) {
  if (pos > si->slice->len) return DNS_OVERRUN;
  si->pos = pos;
  return DNS_OK;
}

MUST_USE static int si_advance(dns_slice_iter_t *si, size_t by) {
  if (by > si->slice->len - si->pos) return DNS_OVERRUN;
  si->pos += by;
  return DNS_OK;
}

static size_t si_remaining(const dns_slice_iter_t *si) {
  return si->slice->len - si->pos;
}

MUST_USE static int si_get_uint8(dns_slice_iter_t *si, uint8_t *dest) {
  if (si->pos >= si->slice->len) return DNS_OVERRUN;
  *dest = si->slice->str[si->pos++];
  return DNS_OK;
}

MUST_USE static int si_get_uint16_host(dns_slice_iter_t *si, uint16_t *dest) {
  uint8_t hi, lo;
  CHECK(si_get_uint8(si, &hi));
  CHECK(si_get_uint8(si, &lo));
  *dest = (uint16_t)(((unsigned)hi << 8) | lo);
  return DNS_OK;
}

MUST_USE static int si_get_uint32_host(dns_slice_iter_t *si, uint32_t *dest) {
  uint8_t a, b, c, d;
  CHECK(si_get_uint8(si, &a));
  CHECK(si_get_uint8(si, &b));
  CHECK(si_get_uint8(si, &c));
  CHECK(si_get_uint8(si, &d));
  *dest = ((uint32_t)a << 24) | ((uint32_t)b << 16) | ((uint32_t)c << 8) | d;
  return DNS_OK;
}

MUST_USE static int si_get_bytes(dns_slice_iter_t *si, size_t len, strbuf_t *target) {
  if (len > si->slice->len - si->pos) return DNS_OVERRUN;
  CHECK(strbuf_add_bytes(target, si->slice->str + si->pos, len));
  si->pos += len;
  return DNS_OK;
}

// Each label's length byte is written as a placeholder and filled in when the
// label ends, so labels are copied straight into the output. "" and "." are
// the root name; a trailing dot is optional.
MUST_USE static int strbuf_add_name(strbuf_t *buf, const char *name) {
  const unsigned char *start = buf->cur;
  unsigned char *len_pos = buf->cur;
  uint8_t label_len = 0;
  CHECK(strbuf_add_u8(buf, 0));
  if (name[0] == '.' && name[1] == '\0') return DNS_OK;

  for (size_t i = 0; i < DNS_MAX_NAME_LENGTH; i++) {
    unsigned char c = (unsigned char)name[i];
    if (c == '\0') {
      if (label_len > 0) {
        *len_pos = label_len;
        CHECK(strbuf_add_u8(buf, 0));
      }
      // The placeholder after a trailing dot is already the root byte.
      return (size_t)(buf->cur - start) <= DNS_MAX_NAME_LENGTH ? DNS_OK : DNS_FORMAT;
    }
    if (c == '.') {
      if (label_len == 0) return DNS_FORMAT;  // empty label
      *len_pos = label_len;
      len_pos = buf->cur;
      CHECK(strbuf_add_u8(buf, 0));
      label_len = 0;
    } else {
      if (label_len == 63) return DNS_FORMAT;
      CHECK(strbuf_add_u8(buf, c));
      label_len++;
    }
  }
  return DNS_FORMAT;  // no NUL within DNS_MAX_NAME_LENGTH bytes
}

static const int kMaxLoops = 128;

int dns_header(const dns_slice_t *packet, dns_header_t *header) {
  dns_slice_iter_t it;
  si_init(&it, packet);
  CHECK(si_get_uint16_host(&it, &header->id));
  CHECK(si_get_uint16_host(&it, &header->flags));
  return DNS_OK;
}

MUST_USE inline static int dns_label_valid(dns_slice_iter_t *si, uint8_t len) {
  if (len > si->slice->len - si->pos) return DNS_OVERRUN;
  unsigned const char* c = si->slice->str + si->pos;
  for (uint8_t i = 0; i < len; i++) {
    if ((*c == '.') || (*c == '\0')) return DNS_FORMAT;
    c++;
  }
  return DNS_OK;
}

MUST_USE static int _dns_copy_name(dns_slice_iter_t *si, const dns_slice_t *packet,
                  dns_name_t target) {
  int loops = 0;
  strbuf_t out;
  dns_slice_iter_t *it = si;
  dns_slice_iter_t ctx;
  si_init(&ctx, packet);
  strbuf_init(&out, (unsigned char *)target, sizeof(dns_name_t));
  dprintf("Entering dns_copy_name at position: %zu\n", si_pos(it));
  while (1) {
    uint8_t len;
    if (loops++ > kMaxLoops) {
      return DNS_TOODEEP;
    }
    CHECK(si_get_uint8(it, &len));
    dprintf("Read len=%d\n", len);
    while (len >= 192) {
      if (loops++ > kMaxLoops) {
        return DNS_TOODEEP;
      }
      len -= 192;
      uint8_t pos;
      CHECK(si_get_uint8(it, &pos));
      it = &ctx;
      dprintf("Pointer: len=%d, pos=%d, moving to %d/%zu\n", len, pos,
              (len << 8) + pos, it->slice->len);
      CHECK(si_seek(it, (len << 8) + pos));
      CHECK(si_get_uint8(it, &len));
    }
    dprintf("After pointer resolution, len=%d\n", len);
    if (len > 63) return DNS_FORMAT;
    if (len == 0) {
      CHECK(strbuf_add_u8(&out, '\0'));
      return DNS_OK;
    }
    CHECK(dns_label_valid(it, len));
    CHECK(si_get_bytes(it, len, &out));
    CHECK(strbuf_add_u8(&out, '.'));
  }
}

MUST_USE static int dns_copy_name(dns_slice_iter_t *si, const dns_slice_t *packet,
                  dns_name_t target) {
  int rc = _dns_copy_name(si, packet, target);
  if (rc != DNS_OK) target[0] = '\0';
  return rc;
}

MUST_USE static int _skip_name(dns_slice_iter_t *si) {
  while (true) {
    dprintf("_skip_name reads segment at offset %zu\n", si_pos(si));
    uint8_t len;
    CHECK(si_get_uint8(si, &len));
    dprintf("_skip_name read len=%d\n", len);
    if (len >= 192) {
      CHECK(si_advance(si, 1));
      dprintf(" -> _skip_name pointer, all done\n");
      return DNS_OK;
    }
    if (len > 63) return DNS_FORMAT;
    if (len == 0) return DNS_OK;
    CHECK(si_advance(si, len));
  }
}

MUST_USE static int skip_questions(dns_slice_iter_t *si, uint16_t n) {
  while (n--) {
    CHECK(_skip_name(si));
    CHECK(si_advance(si, 4));
  }
  return DNS_OK;
}

MUST_USE static int skip_rrs(dns_slice_iter_t *si, uint16_t n) {
  while (n--) {
    CHECK(_skip_name(si));
    CHECK(si_advance(si, 8));  // type(2) class(2) ttl(4)
    uint16_t rdlen;
    CHECK(si_get_uint16_host(si, &rdlen));
    CHECK(si_advance(si, rdlen));
  }
  return DNS_OK;
}

int dns_question(const dns_slice_t *packet, dns_q_t *q) {
  uint16_t nquestions;
  dns_slice_iter_t it;
  si_init(&it, packet);
  CHECK(si_seek(&it, 4));
  CHECK(si_get_uint16_host(&it, &nquestions));
  if (nquestions == 0) {
    return DNS_NOTFOUND;
  }
  CHECK(si_advance(&it, 6));
  CHECK(dns_copy_name(&it, packet, q->name));
  CHECK(si_get_uint16_host(&it, &q->type));
  CHECK(si_get_uint16_host(&it, &q->rclass));
  return DNS_OK;
}

int dns_answers(const dns_slice_t *packet, dns_iter_t *iter, dns_rr_t *rr) {
  uint16_t nquestions;
  si_init(&iter->packet, packet);
  iter->status = DNS_OK;
  if (si_seek(&iter->packet, 4) != DNS_OK ||
      si_get_uint16_host(&iter->packet, &nquestions) != DNS_OK ||
      si_get_uint16_host(&iter->packet, &iter->remaining) != DNS_OK ||
      si_advance(&iter->packet, 4) != DNS_OK ||
      skip_questions(&iter->packet, nquestions) != DNS_OK) {
    return iter->status = DNS_FORMAT;
  }
  return dns_iter_next(iter, rr);
}

int dns_authorities(const dns_slice_t *packet, dns_iter_t *iter, dns_rr_t *rr) {
  uint16_t nquestions, nanswers;
  si_init(&iter->packet, packet);
  iter->status = DNS_OK;
  if (si_seek(&iter->packet, 4) != DNS_OK ||
      si_get_uint16_host(&iter->packet, &nquestions) != DNS_OK ||
      si_get_uint16_host(&iter->packet, &nanswers) != DNS_OK ||
      si_get_uint16_host(&iter->packet, &iter->remaining) != DNS_OK ||
      si_advance(&iter->packet, 2) != DNS_OK ||
      skip_questions(&iter->packet, nquestions) != DNS_OK ||
      skip_rrs(&iter->packet, nanswers) != DNS_OK) {
    return iter->status = DNS_FORMAT;
  }
  return dns_iter_next(iter, rr);
}

int dns_additional(const dns_slice_t *packet, dns_iter_t *iter, dns_rr_t *rr) {
  uint16_t nquestions, nanswers, nauthorities;
  si_init(&iter->packet, packet);
  iter->status = DNS_OK;
  if (si_seek(&iter->packet, 4) != DNS_OK ||
      si_get_uint16_host(&iter->packet, &nquestions) != DNS_OK ||
      si_get_uint16_host(&iter->packet, &nanswers) != DNS_OK ||
      si_get_uint16_host(&iter->packet, &nauthorities) != DNS_OK ||
      si_get_uint16_host(&iter->packet, &iter->remaining) != DNS_OK ||
      skip_questions(&iter->packet, nquestions) != DNS_OK ||
      skip_rrs(&iter->packet, nanswers) != DNS_OK ||
      skip_rrs(&iter->packet, nauthorities) != DNS_OK) {
    return iter->status = DNS_FORMAT;
  }
  return dns_iter_next(iter, rr);
}

static int iter_parse(dns_iter_t *iter, dns_rr_t *rr) {
  dprintf("iter_parse starts at pos=%zu\n", si_pos(&iter->packet));
  uint16_t rdlen;
  CHECK(dns_copy_name(&iter->packet, iter->packet.slice, rr->name));
  dprintf("iter_parse read name=%s, position now: %zu\n", rr->name,
          si_pos(&iter->packet));
  CHECK(si_get_uint16_host(&iter->packet, &rr->type));
  dprintf("iter_parse read type=%d\n", rr->type);
  CHECK(si_get_uint16_host(&iter->packet, &rr->rclass));
  dprintf("iter_parse read class=%d\n", rr->rclass);
  CHECK(si_get_uint32_host(&iter->packet, &rr->ttl));
  dprintf("iter_parse read ttl=%lu\n", (unsigned long)rr->ttl);
  CHECK(si_get_uint16_host(&iter->packet, &rdlen));
  dprintf("iter_parse read rdlen=%d\n", rdlen);
  if (rdlen > si_remaining(&iter->packet)) {
    dprintf("Not enough bytes left, want %d, remaining %zu\n", rdlen,
            si_remaining(&iter->packet));
    return DNS_OVERRUN;
  }
  dns_slice_init(&rr->rdata, iter->packet.slice->str + iter->packet.pos, rdlen);
  rr->parent = *iter->packet.slice;
  CHECK(si_advance(&iter->packet, rdlen));
  iter->remaining--;
  return DNS_OK;
}

int dns_iter_next(dns_iter_t *iter, dns_rr_t *rr) {
  if (iter->status != DNS_OK) return iter->status;
  iter->status = iter->remaining == 0 ? DNS_DONE : iter_parse(iter, rr);
  return iter->status;
}

bool dns_iter_end(const dns_iter_t *iter) { return iter->status != DNS_OK; }

int dns_iter_error(const dns_iter_t *iter) { return (iter->status == DNS_DONE)?DNS_OK:iter->status; }

int dns_rr_u8(dns_rr_iter_t *it, uint8_t *out) {
  return si_get_uint8(&it->si, out);
}

int dns_rr_u16(dns_rr_iter_t *it, uint16_t *out) {
  return si_get_uint16_host(&it->si, out);
}

int dns_rr_u32(dns_rr_iter_t *it, uint32_t *out) {
  return si_get_uint32_host(&it->si, out);
}

int dns_rr_bytes(dns_rr_iter_t *it, unsigned char *out, size_t outlen) {
  strbuf_t buf;
  strbuf_init(&buf, out, outlen);
  return si_get_bytes(&it->si, outlen, &buf);
}

int dns_rr_done(const dns_rr_iter_t *it) {
  return si_remaining(&it->si) == 0 ? DNS_OK : DNS_FORMAT;
}

int dns_rr_name(dns_rr_iter_t *it, dns_name_t name) {
  return dns_copy_name(&it->si, &it->rr->parent, name);
}

int dns_rr_a(const dns_rr_t *rr, dns_ipv4_t ip4_addr) {
  dns_rr_iter_t it;
  dns_rr_iter(rr, &it);
  CHECK(dns_rr_bytes(&it, ip4_addr, 4));
  return dns_rr_done(&it);
}

inline static int just_name(const dns_rr_t *rr, dns_name_t name) {
  dns_rr_iter_t it;
  dns_rr_iter(rr, &it);
  CHECK(dns_rr_name(&it, name));
  return dns_rr_done(&it);
}

int dns_rr_cname(const dns_rr_t *rr, dns_name_t cname) {
  return just_name(rr, cname);
}

int dns_rr_ptr(const dns_rr_t *rr, dns_name_t ptr) {
  return just_name(rr, ptr);
}

int dns_rr_ns(const dns_rr_t *rr, dns_name_t ns) { return just_name(rr, ns); }

int dns_rr_srv(const dns_rr_t *rr, uint16_t *priority, uint16_t *weight,
               uint16_t *port, dns_name_t target) {
  dns_rr_iter_t it;
  dns_rr_iter(rr, &it);
  CHECK(dns_rr_u16(&it, priority));
  CHECK(dns_rr_u16(&it, weight));
  CHECK(dns_rr_u16(&it, port));
  CHECK(dns_rr_name(&it, target));
  return dns_rr_done(&it);
}

void dns_rr_iter(const dns_rr_t *rr, dns_rr_iter_t *iter) {
  si_init(&iter->si, &rr->rdata);
  iter->rr = rr;
}

int dns_txt_next(dns_rr_iter_t *iter, dns_slice_t *chunk) {
  dns_slice_iter_t* si = &iter->si;
  if (si_remaining(si) == 0) return DNS_DONE;
  uint8_t len;
  CHECK(si_get_uint8(si, &len));
  const uint8_t *start = si->slice->str + si->pos;
  CHECK(si_advance(si, len));
  chunk->str = start;
  chunk->len = len;
  return DNS_OK;
}

int dns_rr_txt(const dns_rr_t *rr, dns_slice_t *chunk) {
  dns_rr_iter_t it;
  dns_rr_iter(rr, &it);
  int rc = dns_txt_next(&it, chunk);
  return rc == DNS_DONE ? DNS_NOTFOUND : rc;
}

int dns_query(dns_querybuf_t q, size_t *out_len, const dns_header_t *header,
              uint16_t rclass, uint16_t type, const char *name) {
  strbuf_t buf;
  strbuf_init(&buf, q, sizeof(dns_querybuf_t));
  CHECK(strbuf_add_u16(&buf, header->id));
  CHECK(strbuf_add_u16(&buf, header->flags));
  CHECK(strbuf_add_u16(&buf, 1));
  CHECK(strbuf_add_u16(&buf, 0));
  CHECK(strbuf_add_u16(&buf, 0));
  CHECK(strbuf_add_u16(&buf, 0));
  CHECK(strbuf_add_name(&buf, name));
  CHECK(strbuf_add_u16(&buf, type));
  CHECK(strbuf_add_u16(&buf, rclass));
  *out_len = sizeof(dns_querybuf_t) - buf.remaining;
  return DNS_OK;
}
