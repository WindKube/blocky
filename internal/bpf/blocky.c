//go:build ignore

// blocky BPF program — TC clsact egress filter for per-container name (TLS SNI,
// HTTP Host), port and CIDR policy.
//
// Map design (storing names as VALUES, not embedded in KEYS, keeps loops simple):
//   policy_meta[ifindex]              = {mode, n_exact, n_suffix, n_ports, observe, n_cidrs, gen}
//   policy_exact[{gen, idx}]          = {len, name}
//   policy_suffix[{gen, idx}]         = {len, name}
//   policy_ports[{gen, port}]         = 1
//   policy_resolvers[{gen, ip}]       = 1   DNS servers allowed when n_ports == 0
//   policy_inbound[{gen, port, proto}] = 1  exposed ports inbound flows may use
//   policy_cidrs[{gen, ip}/32+len]    = 1   LPM_TRIE: any flow to the range passes
//   ct[{ifindex,gen,sip,sport,dip,dport,proto}] = {verdict}  LRU_HASH, BLOCKY_CT_MAP_SIZE
//   events                                                            RINGBUF 256 KiB
//   excl_cidrs[ip/len], excl_ports[port], excl_hits[slot]   global exclusions:
//                                     events emit() leaves out (never a verdict)
//
// Userspace writes a new policy under a fresh gen, flips policy_meta[ifindex]
// (one element update), then deletes the old gen. A packet therefore sees
// either the old or the new policy, and ct entries of the old gen miss.

#include "headers/vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_endian.h>

#define ETH_P_IP    0x0800
#define ETH_P_ARP   0x0806
#define ETH_P_IPV6  0x86DD
#define IPPROTO_TCP 6
#define IPPROTO_UDP 17

#define __unused __attribute__((unused))

#define TC_ACT_OK   0
#define TC_ACT_SHOT 2

#define MODE_PASS       0
#define MODE_DENY       1
#define MODE_QUARANTINE 2 /* policy could not be applied: drop all but ARP */

#define MAX_RULES     8
#define MAX_PORTS     16
#define MAX_RESOLVERS 8
#define MAX_INBOUND   64
#define MAX_CIDRS     64
/* Practical hostname cap. RFC permits 253; we limit to 31 so the loops fit
 * the BPF verifier's 1M-insn budget. Real SNIs (e.g. www.googleapis.com) are
 * comfortably under this. */
#define MAX_NAME_LEN  31
#define NAME_BUF_LEN  32 /* pow-2 for verifier-friendly masking */
#define NAME_BUF_MASK (NAME_BUF_LEN - 1)
#define MAX_TLS_EXTS  20
#define MAX_SNI_PROBE 32

#define EXCL_MAX_RULES    256
#define EXCL_SLOT_MASK    0x7fff
#define EXCL_HIDE_BLOCKED 0x8000

#define VERDICT_PENDING 0
#define VERDICT_ALLOW   1
#define VERDICT_DENY    2

#define REASON_NO_POLICY          0
#define REASON_DNS_EXEMPT         1
#define REASON_SNI_ALLOWED        2
#define REASON_SNI_BLOCKED        3
#define REASON_NON_TLS_RESTRICTED 4
#define REASON_TLS_PARSE_FAILED   5
#define REASON_CT_ALLOWED         6
#define REASON_CT_DENIED          7
#define REASON_PORT_ALLOWED       8
#define REASON_PORT_BLOCKED       9
#define REASON_QUARANTINED        10
#define REASON_IPV6_BLOCKED       11
#define REASON_DNS_BLOCKED        12
#define REASON_CIDR_ALLOWED       13
#define REASON_SNI_DENIED         14
#define REASON_PORT_DENIED        15
#define REASON_CIDR_DENIED        16
#define REASON_INGRESS            17
#define REASON_HOST_ALLOWED       18
#define REASON_HOST_BLOCKED       19
#define REASON_HOST_DENIED        20
#define REASON_HTTP_PARSE_FAILED  21

/* Deny rules live in the same maps as allow rules, keyed by gen | GEN_DENY.
 * Gens come from a counter that never gets near bit 31. */
#define GEN_DENY 0x80000000u

/* parse_sni sets this bit in *out_len when the name was longer than
 * MAX_NAME_LEN: the buffer then holds its last NAME_BUF_LEN bytes. */
#define SNI_TRUNC    0x80
#define SNI_LEN_MASK 0x3f
/* Set in a flow event's sni_len when the name is an HTTP Host, not an SNI. */
#define NAME_HTTP    0x40

#define MATCH_NONE  0
#define MATCH_ALLOW 1
#define MATCH_DENY  2

char LICENSE[] SEC("license") = "GPL";

struct policy_meta_t {
    __u8 mode;
    __u8 n_exact;
    __u8 n_suffix;
    __u8 n_ports; /* 0 = legacy mode (DNS+443 hardcoded); >0 = port allowlist */
    __u8 observe; /* 1 = observe-only: emit but never drop */
    __u8 n_cidrs; /* allow and deny entries */
    __u8 n_deny_exact;
    __u8 n_deny_suffix;
    __u32 gen;
};

struct port_key_t {
    __u32 gen;
    __u16 port;
    __u16 _pad;
};

struct resolver_key_t {
    __u32 gen;
    __u32 ip;
};

struct inbound_key_t {
    __u32 gen;
    __u16 port;
    __u8 proto;
    __u8 _pad;
};

/* LPM key: prefixlen counts gen (always all 32 bits) plus the CIDR's bits. */
struct cidr_key_t {
    __u32 prefixlen;
    __u32 gen;
    __u32 ip; /* network byte order, as iphdr->daddr */
};

struct excl_cidr_key_t {
    __u32 prefixlen;
    __u32 ip; /* network byte order */
};

struct excl_port_t {
    __u16 tcp;
    __u16 udp;
};

struct rule_key_t {
    __u32 gen;
    __u8 idx;
    __u8 _pad[3];
};

struct rule_val_t {
    __u16 len;
    __u8 _pad[2];
    char name[NAME_BUF_LEN];
};

struct ct_key_t {
    __u32 ifindex;
    __u32 gen;
    __u32 sip;
    __u32 dip;
    __u16 sport;
    __u16 dport;
    __u8 proto;
    __u8 _pad[3];
};

struct ct_val_t {
    __u8 verdict;
    __u8 _pad[3];
};

struct flow_event_t {
    __u64 ts_ns;
    __u32 ifindex;
    __u32 sip;
    __u32 dip;
    __u16 sport;
    __u16 dport;
    __u8 proto;
    __u8 verdict;
    __u8 reason;
    __u8 sni_len;
    char sni[MAX_SNI_PROBE];
};

/* One A-record observation. Userspace inserts {ifindex, ip} -> name into its
 * per-container LRU cache so subsequent non-DNS flows can be enriched with the
 * domain the container resolved earlier. */
struct dns_resolved_event_t {
    __u64 ts_ns;
    __u32 ifindex;
    __u32 ip; /* network byte order, raw from the A-record RDATA */
    __u8 name_len;
    __u8 _pad[3];
    char name[NAME_BUF_LEN];
};

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __type(key, __u32);
    __type(value, struct policy_meta_t);
    __uint(max_entries, 4096);
    __uint(map_flags, BPF_F_NO_PREALLOC);
} policy_meta SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __type(key, struct rule_key_t);
    __type(value, struct rule_val_t);
    __uint(max_entries, 4096 * MAX_RULES);
    __uint(map_flags, BPF_F_NO_PREALLOC);
} policy_exact SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __type(key, struct rule_key_t);
    __type(value, struct rule_val_t);
    __uint(max_entries, 4096 * MAX_RULES);
    __uint(map_flags, BPF_F_NO_PREALLOC);
} policy_suffix SEC(".maps");

/* Port allowlist membership: presence of key {gen, port} ⇒ allowed.
 * policy_meta.n_ports == 0 means "no port filter, apply legacy DNS/443 mode". */
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __type(key, struct port_key_t);
    __type(value, __u8);
    __uint(max_entries, 4096 * MAX_PORTS);
    __uint(map_flags, BPF_F_NO_PREALLOC);
} policy_ports SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __type(key, struct resolver_key_t);
    __type(value, __u8);
    __uint(max_entries, 4096 * MAX_RESOLVERS);
    __uint(map_flags, BPF_F_NO_PREALLOC);
} policy_resolvers SEC(".maps");

/* Container ports a flow may be opened to from outside (its exposed ports):
 * presence of {gen, port, proto} lets blocky_response record the flow. */
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __type(key, struct inbound_key_t);
    __type(value, __u8);
    __uint(max_entries, 4096 * MAX_INBOUND);
    __uint(map_flags, BPF_F_NO_PREALLOC);
} policy_inbound SEC(".maps");

/* Value 1. Allow ranges are keyed by gen, deny ranges by gen | GEN_DENY, so a
 * deny beats an allow whatever their prefix lengths. */
struct {
    __uint(type, BPF_MAP_TYPE_LPM_TRIE);
    __type(key, struct cidr_key_t);
    __type(value, __u8);
    __uint(max_entries, 4096 * MAX_CIDRS);
    __uint(map_flags, BPF_F_NO_PREALLOC);
} policy_cidrs SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __type(key, struct ct_key_t);
    __type(value, struct ct_val_t);
    __uint(max_entries, 16384); /* default; New() sets BLOCKY_CT_MAP_SIZE */
} ct SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 256 * 1024);
} events SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 256 * 1024);
} dns_resolved SEC(".maps");

/* Global exclusions. A value is the rule's counter slot + 1, with
 * EXCL_HIDE_BLOCKED when the rule also hides dropped flows. Only emit()
 * reads them: an excluded flow is enforced exactly like any other. */
struct {
    __uint(type, BPF_MAP_TYPE_LPM_TRIE);
    __type(key, struct excl_cidr_key_t);
    __type(value, __u16);
    __uint(max_entries, EXCL_MAX_RULES);
    __uint(map_flags, BPF_F_NO_PREALLOC);
} excl_cidrs SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __type(key, __u32);
    __type(value, struct excl_port_t);
    __uint(max_entries, 65536);
} excl_ports SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __type(key, __u32);
    __type(value, __u64);
    __uint(max_entries, EXCL_MAX_RULES);
} excl_hits SEC(".maps");

static __always_inline int excl_hides(__u16 v, __u8 verdict)
{
    return v && (verdict != VERDICT_DENY || (v & EXCL_HIDE_BLOCKED));
}

/* Global (not inlined) so the verifier checks it once, not at every emit. */
__attribute__((noinline)) int excluded(__u32 dip, __u16 dport, __u8 proto, __u8 verdict)
{
    struct excl_cidr_key_t k = {.prefixlen = 32, .ip = dip};
    __u16 *v = bpf_map_lookup_elem(&excl_cidrs, &k);
    __u16 hit = v ? *v : 0;
    if (!excl_hides(hit, verdict) && (proto == IPPROTO_TCP || proto == IPPROTO_UDP)) {
        __u32 port = dport;
        struct excl_port_t *p = bpf_map_lookup_elem(&excl_ports, &port);
        hit = 0;
        if (p) {
            hit = proto == IPPROTO_TCP ? p->tcp : p->udp;
        }
    }
    if (!excl_hides(hit, verdict)) {
        return 0;
    }
    __u32 slot = (hit & EXCL_SLOT_MASK) - 1;
    __u64 *n = bpf_map_lookup_elem(&excl_hits, &slot);
    if (n) {
        *n += 1;
    }
    return 1;
}

static __always_inline void emit(__u32 ifindex, __u32 sip, __u32 dip, __u16 sport, __u16 dport,
                                 __u8 proto, __u8 verdict, __u8 reason, const char *sni,
                                 __u8 sni_len)
{
    if (excluded(dip, dport, proto, verdict)) {
        return;
    }
    struct flow_event_t *e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
    if (!e) {
        return;
    }
    e->ts_ns = bpf_ktime_get_ns();
    e->ifindex = ifindex;
    e->sip = sip;
    e->dip = dip;
    e->sport = sport;
    e->dport = dport;
    e->proto = proto;
    e->verdict = verdict;
    e->reason = reason;
    e->sni_len = sni_len;
    /* Constant-size copy keeps the verifier insn count flat. All callers pass
     * either NULL (no name) or a NAME_BUF_LEN-sized stack buffer, which is the
     * same size as e->sni. The buffers are zero-initialised by the caller, so
     * copying the full MAX_SNI_PROBE bytes is safe — sni_len bounds the valid
     * prefix for consumers. */
    if (sni) {
        __builtin_memcpy(e->sni, sni, MAX_SNI_PROBE);
    } else {
        __builtin_memset(e->sni, 0, MAX_SNI_PROBE);
    }
    bpf_ringbuf_submit(e, 0);
}

/* Bounds for verifier sanity. */
#define MAX_CIPHER_LEN     512
#define MAX_COMPR_LEN      16
#define MAX_SESSION_ID_LEN 32
#define MAX_EXT_TOTAL_LEN  16384 /* TLS record limit; a post-quantum key share alone is 1220 bytes */

#define DNS_HEADER_LEN 12
#define DNS_LABEL_MAX  31
#define DNS_SCAN_LEN   64 /* pow-2; one-shot helper-call sized buffer */
#define DNS_SCAN_MASK  (DNS_SCAN_LEN - 1)

/* Context for the bpf_loop-driven QNAME walker. Lives on the BPF stack so the
 * callback body is verified once instead of unrolled. */
struct dns_parse_ctx_t {
    __u8 buf[DNS_SCAN_LEN]; /* 64-byte snapshot of the DNS payload */
    char out[NAME_BUF_LEN]; /* dotted, lowercased output */
    __u32 pos;              /* read cursor inside buf */
    __u32 written;          /* write cursor inside out */
    __u8 label_left;        /* bytes still to copy from the current label */
    __u8 done;              /* sticky stop flag (also signals error) */
};

/* Walker state lives in a per-CPU map, not on the stack: the verifier treats
 * map loads as unknown scalars, so the bpf_loop callback converges after a
 * pass or two instead of being explored once per constant cursor value. */
struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __type(key, __u32);
    __type(value, struct dns_parse_ctx_t);
    __uint(max_entries, 1);
} dns_query_scratch SEC(".maps");

/* One byte per call: a length byte opens a label, then each label byte is
 * copied on its own call. No inner loop, so the verifier checks the callback
 * once instead of exploring every label length. */
static long dns_label_cb(__u32 index __unused, void *arg __unused)
{
    __u32 zero = 0;
    struct dns_parse_ctx_t *ctx = bpf_map_lookup_elem(&dns_query_scratch, &zero);
    if (!ctx || ctx->done) return 1;
    __u32 pos = ctx->pos;
    if (pos >= DNS_SCAN_LEN - 1) {
        ctx->done = 1;
        return 1;
    }
    __u8 b = ctx->buf[pos & DNS_SCAN_MASK];

    if (ctx->label_left == 0) {
        if (b == 0 || (b & 0xC0) || b > DNS_LABEL_MAX) {
            ctx->done = 1;
            return 1;
        }
        if (pos + 1u + (__u32)b > DNS_SCAN_LEN) {
            ctx->done = 1;
            return 1;
        }
        __u32 needed = (__u32)b + (ctx->written > 0 ? 1u : 0u);
        /* Output would overflow: stop cleanly, keep the valid prefix. */
        if (ctx->written + needed >= MAX_NAME_LEN) {
            ctx->done = 1;
            return 1;
        }
        if (ctx->written > 0) {
            ctx->out[ctx->written & NAME_BUF_MASK] = '.';
            ctx->written++;
        }
        ctx->label_left = b;
        ctx->pos = pos + 1u;
        return 0;
    }

    if (b >= 'A' && b <= 'Z') b += 32;
    ctx->out[ctx->written & NAME_BUF_MASK] = (char)b;
    ctx->written++;
    ctx->label_left--;
    ctx->pos = pos + 1u;
    return 0;
}

/* Parse the QNAME of the first question in a DNS query payload and write a
 * lowercased dotted form into `out` (NAME_BUF_LEN bytes). Returns 0 on success,
 * -1 if no QNAME could be extracted. */
static __always_inline int parse_dns_qname(struct __sk_buff *skb, __u32 payload_off, char *out,
                                           __u8 *out_len)
{
    __u32 zero = 0;
    struct dns_parse_ctx_t *ctx = bpf_map_lookup_elem(&dns_query_scratch, &zero);
    if (!ctx) return -1;
    __builtin_memset(ctx, 0, sizeof(*ctx));

    /* Real DNS queries are often shorter than DNS_SCAN_LEN bytes — a query for
     * "www.google.com" without EDNS0 is ~32 bytes total. bpf_skb_load_bytes
     * fails the whole load if any byte is past skb->len, so cap the requested
     * size at skb->len - payload_off. Bytes beyond the load remain zero from
     * the struct initializer above, which acts as a natural QNAME terminator. */
    __u32 skb_len = skb->len;
    if (skb_len <= payload_off) return -1;
    __u32 avail = skb_len - payload_off;
    if (avail < DNS_HEADER_LEN + 2u) return -1;
    __u32 to_load = avail < DNS_SCAN_LEN ? avail : DNS_SCAN_LEN;
    /* Keep clang from folding away bounds the verifier needs to see. */
    asm volatile("" : "+r"(to_load));
    if (to_load < DNS_HEADER_LEN + 2u || to_load > DNS_SCAN_LEN) return -1;
    if (bpf_skb_load_bytes(skb, payload_off, ctx->buf, to_load) < 0) return -1;

    /* QDCOUNT at offset 4..6 of the DNS header, big-endian. */
    __u16 qdcount = ((__u16)ctx->buf[4] << 8) | (__u16)ctx->buf[5];
    if (qdcount == 0) return -1;

    ctx->pos = DNS_HEADER_LEN;
    bpf_loop(DNS_SCAN_LEN, dns_label_cb, NULL, 0);

    __u32 written = ctx->written;
    if (written == 0) return -1;
    __builtin_memcpy(out, ctx->out, NAME_BUF_LEN);
    *out_len = (__u8)(written > MAX_NAME_LEN ? MAX_NAME_LEN : written);
    return 0;
}

/* ============================================================================
 * DNS response parsing (UDP/53 traffic going TO the container).
 * ============================================================================
 *
 * We need a bigger buffer than the query parser because responses include the
 * question echoed back PLUS the answer section. Typical A-record responses are
 * 80–200 bytes; we cap at 256.
 */
#define DNS_RESP_SCAN_LEN  256
#define DNS_RESP_SCAN_MASK (DNS_RESP_SCAN_LEN - 1)
#define MAX_DNS_ANSWERS    4

/* Context for the bpf_loop-driven question-QNAME walker over the bigger
 * response buffer. Same shape as dns_parse_ctx_t but with DNS_RESP_SCAN_LEN. */
struct dns_resp_ctx_t {
    __u8 buf[DNS_RESP_SCAN_LEN];
    char qname[NAME_BUF_LEN]; /* parsed question QNAME */
    __u32 pos;
    __u32 qname_written;
    __u8 label_left;
    __u8 qname_done;
    __u8 qname_overflow; /* set when truncation happened in qname */
};

struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __type(key, __u32);
    __type(value, struct dns_resp_ctx_t);
    __uint(max_entries, 1);
} dns_resp_scratch SEC(".maps");

/* Same one-byte-per-call shape as dns_label_cb. On overflow it keeps walking
 * (without copying) so pos still ends at the answer section. */
static long resp_qname_cb(__u32 index __unused, void *arg __unused)
{
    __u32 zero = 0;
    struct dns_resp_ctx_t *ctx = bpf_map_lookup_elem(&dns_resp_scratch, &zero);
    if (!ctx || ctx->qname_done) return 1;
    __u32 pos = ctx->pos;
    if (pos >= DNS_RESP_SCAN_LEN - 1) {
        ctx->qname_done = 1;
        return 1;
    }
    __u8 b = ctx->buf[pos & DNS_RESP_SCAN_MASK];

    if (ctx->label_left == 0) {
        if (b == 0) {
            ctx->pos = pos + 1u;
            ctx->qname_done = 1;
            return 1;
        }
        if (b & 0xC0) {
            /* Compression pointer: 2-byte field terminates the QNAME. */
            ctx->pos = pos + 2u;
            ctx->qname_done = 1;
            return 1;
        }
        if (b > DNS_LABEL_MAX) {
            ctx->qname_done = 1;
            return 1;
        }
        if (pos + 1u + (__u32)b > DNS_RESP_SCAN_LEN) {
            ctx->qname_done = 1;
            return 1;
        }
        __u32 needed = (__u32)b + (ctx->qname_written > 0 ? 1u : 0u);
        if (ctx->qname_written + needed >= MAX_NAME_LEN) {
            ctx->qname_overflow = 1;
            ctx->pos = pos + 1u + (__u32)b;
            return 0;
        }
        if (ctx->qname_written > 0) {
            ctx->qname[ctx->qname_written & NAME_BUF_MASK] = '.';
            ctx->qname_written++;
        }
        ctx->label_left = b;
        ctx->pos = pos + 1u;
        return 0;
    }

    if (b >= 'A' && b <= 'Z') b += 32;
    ctx->qname[ctx->qname_written & NAME_BUF_MASK] = (char)b;
    ctx->qname_written++;
    ctx->label_left--;
    ctx->pos = pos + 1u;
    return 0;
}

/* Context for the answer-section walker. Holds the skb so each answer is
 * read via bpf_skb_load_bytes — that avoids the verifier-pessimal pattern of
 * variable-offset reads off a single large stack buffer. */
struct dns_ans_ctx_t {
    struct __sk_buff *skb;
    const char *qname;
    __u32 pos; /* absolute byte offset into the skb */
    __u32 skb_len;
    __u32 ifindex;
    __u32 qwire; /* wire length of the question's QNAME */
    __u8 qname_len;
};

/* The answer-section walker reads directly from the skb via fixed-size loads
 * into small stack buffers, sidestepping the verifier's struggles with
 * variable-offset reads off larger stack buffers. An answer NAME is either a
 * 2-byte compression pointer or, from servers that don't compress (CoreDNS
 * and other miekg/dns servers), the question's name written out again. Any
 * other inline name (e.g. a CNAME target) stops the walk. */
static long resp_answer_cb(__u32 index __unused, struct dns_ans_ctx_t *ctx)
{
    __u32 pos = ctx->pos;
    __u32 skb_len = ctx->skb_len;
    /* Need at least 2 (NAME compression pointer) + 10 (RR header). */
    if (pos + 12u > skb_len) return 1;
    if (pos + 12u < pos) return 1; /* defensive: wrap guard */

    /* Load NAME(2) + TYPE(2) + CLASS(2) + TTL(4) + RDLEN(2) in one helper call. */
    __u8 hdr[12];
    if (bpf_skb_load_bytes(ctx->skb, pos, hdr, 12) < 0) return 1;

    /* Skip NAME. For an inline name, move to its last two bytes so hdr
     * still holds TYPE..RDLEN at offset 2. */
    if ((hdr[0] & 0xC0) != 0xC0) {
        __u32 qw = ctx->qwire;
        if (hdr[0] == 0 || qw < 2u || qw > DNS_RESP_SCAN_LEN) return 1;
        pos += qw - 2u;
        if (pos + 12u > skb_len) return 1;
        if (bpf_skb_load_bytes(ctx->skb, pos, hdr, 12) < 0) return 1;
        if (hdr[1] != 0) return 1; /* names end with the root label */
    }
    __u16 rtype = ((__u16)hdr[2] << 8) | (__u16)hdr[3];
    __u16 rclass = ((__u16)hdr[4] << 8) | (__u16)hdr[5];
    __u16 rdlen = ((__u16)hdr[10] << 8) | (__u16)hdr[11];

    __u32 rdata_off = pos + 12u;
    __u32 next_pos = rdata_off + (__u32)rdlen;
    if (next_pos > skb_len || next_pos < rdata_off) return 1;

    if (rtype == 1 && rclass == 1 && rdlen == 4) {
        __u8 ipbuf[4];
        if (bpf_skb_load_bytes(ctx->skb, rdata_off, ipbuf, 4) >= 0) {
            __u32 ip = (__u32)ipbuf[0] | ((__u32)ipbuf[1] << 8) | ((__u32)ipbuf[2] << 16) |
                       ((__u32)ipbuf[3] << 24);
            struct dns_resolved_event_t *e = bpf_ringbuf_reserve(&dns_resolved, sizeof(*e), 0);
            if (e) {
                e->ts_ns = bpf_ktime_get_ns();
                e->ifindex = ctx->ifindex;
                e->ip = ip;
                e->name_len = ctx->qname_len;
                __builtin_memcpy(e->name, ctx->qname, NAME_BUF_LEN);
                bpf_ringbuf_submit(e, 0);
            }
        }
    }

    ctx->pos = next_pos;
    return 0;
}

/* Read primitives use bpf_skb_load_bytes — no pkt-pointer arithmetic; the
 * helper handles bounds internally so the verifier just tracks stack buffers. */
#define LD_U8(off, dst)                                                                            \
    do {                                                                                           \
        __u8 tmp_;                                                                                 \
        if (bpf_skb_load_bytes(skb, (__u32)(off), &tmp_, 1) < 0) return -1;                        \
        (dst) = tmp_;                                                                              \
    } while (0)

#define LD_U16(off, dst)                                                                           \
    do {                                                                                           \
        __u8 tmp_[2];                                                                              \
        if (bpf_skb_load_bytes(skb, (__u32)(off), tmp_, 2) < 0) return -1;                         \
        (dst) = ((__u16)tmp_[0] << 8) | ((__u16)tmp_[1]);                                          \
    } while (0)

static __always_inline int parse_sni(struct __sk_buff *skb, __u32 payload_off, char *out,
                                     __u8 *out_len)
{
    __u8 rec_type, hs_type;

    LD_U8(payload_off + 0, rec_type);
    if (rec_type != 0x16) return -1;

    LD_U8(payload_off + 5, hs_type);
    if (hs_type != 0x01) return -1;

    __u8 sid_len;
    LD_U8(payload_off + 5 + 4 + 2 + 32, sid_len);
    if (sid_len > MAX_SESSION_ID_LEN) return -1;

    __u32 off = payload_off + 5 + 4 + 2 + 32 + 1 + (__u32)sid_len;
    if (off > 2048) return -1;

    __u16 cs_len;
    LD_U16(off, cs_len);
    if (cs_len > MAX_CIPHER_LEN) return -1;
    off += 2u + (__u32)cs_len;
    if (off > 2048) return -1;

    __u8 cm_len;
    LD_U8(off, cm_len);
    if (cm_len > MAX_COMPR_LEN) return -1;
    off += 1u + (__u32)cm_len;
    if (off > 2048) return -1;

    __u16 ext_total;
    LD_U16(off, ext_total);
    if (ext_total > MAX_EXT_TOTAL_LEN) return -1;
    off += 2u;

    __u32 ext_remaining = ext_total;
    for (int i = 0; i < MAX_TLS_EXTS; i++) {
        if (ext_remaining < 4) return -1;
        __u16 ext_type, ext_len;
        LD_U16(off, ext_type);
        LD_U16(off + 2u, ext_len);
        if ((__u32)ext_len + 4u > ext_remaining) return -1;

        if (ext_type == 0x0000) {
            if (ext_len < 5) return -1;
            __u32 sn_off = off + 4u;
            __u8 name_type;
            LD_U8(sn_off + 2u, name_type);
            if (name_type != 0x00) return -1;
            __u16 name_len;
            LD_U16(sn_off + 3u, name_len);
            if (name_len == 0) return -1;
            __u32 name_off = sn_off + 5u;

            __u32 n = name_len;
            __u8 trunc = 0;
            if (n > MAX_NAME_LEN) {
                /* Keep the tail: wildcard rules can match it, exact ones never do. */
                if (bpf_skb_load_bytes(skb, name_off + n - NAME_BUF_LEN, out, NAME_BUF_LEN) < 0)
                    return -1;
                n = NAME_BUF_LEN;
                trunc = SNI_TRUNC;
            } else if (bpf_skb_load_bytes(skb, name_off, out, NAME_BUF_LEN) < 0) {
                /* If the packet has fewer than NAME_BUF_LEN bytes left,
                 * load only n bytes (n is bounded to MAX_NAME_LEN). */
                for (__u32 j = 0; j < NAME_BUF_LEN; j++) {
                    if (j >= n) break;
                    __u8 ch;
                    if (bpf_skb_load_bytes(skb, name_off + j, &ch, 1) < 0) return -1;
                    out[j & NAME_BUF_MASK] = (char)ch;
                }
            }
            /* Lowercase in place. */
            for (__u32 j = 0; j < NAME_BUF_LEN; j++) {
                if (j >= n) break;
                char c = out[j & NAME_BUF_MASK];
                if (c >= 'A' && c <= 'Z') c += 32;
                out[j & NAME_BUF_MASK] = c;
            }
            *out_len = (__u8)n | trunc;
            return 0;
        }
        off += 4u + (__u32)ext_len;
        ext_remaining -= 4u + (__u32)ext_len;
    }
    return -1;
}

#undef LD_U8
#undef LD_U16

/* HTTP/1.x name of the first request on a tcp/80 flow: the authority of an
 * absolute-form target ("GET http://host/ ...", which a server must prefer
 * over Host) or of an authority-form one (CONNECT host:port), else the first
 * Host header. Port and userinfo are dropped, the name is lowercased. Only
 * the first HTTP_SCAN_LEN bytes of the first segment are read (no
 * reassembly): a name outside them is a parse failure. */
#define HTTP_SCAN_LEN   1024
#define HTTP_SCAN_MASK  (HTTP_SCAN_LEN - 1)
#define HTTP_METHOD_MAX 16

#define HS_METHOD    0 /* request method token */
#define HS_TARGET    1 /* first byte of the request target */
#define HS_SCHEME    2 /* "http://" or "https://" of an absolute target */
#define HS_AUTH      3 /* host of an authority (target or Host value) */
#define HS_AUTH_PORT 4 /* after ':' in an authority: port, or userinfo up to '@' */
#define HS_LINE      5 /* rest of a line that doesn't matter */
#define HS_HDR       6 /* header name, matched against "host:" */
#define HS_HOST_OWS  7 /* whitespace before the Host value */

#define HTTP_MORE  0
#define HTTP_FOUND 1
#define HTTP_NONE  2

struct http_ctx_t {
    __u8 buf[HTTP_SCAN_LEN];
    char out[NAME_BUF_LEN]; /* name byte i at i & NAME_BUF_MASK: keeps the tail */
    __u32 len;              /* bytes loaded into buf */
    __u32 pos;
    __u32 written; /* name bytes seen, may exceed NAME_BUF_LEN */
    __u32 mark;    /* start of the request target, where HS_SCHEME rewinds to */
    __u8 state;
    __u8 idx; /* bytes matched of "http://" or "host:" */
    __u8 done;
    __u8 _pad;
};

/* Per-CPU like the other walkers, so http_cb's states converge. */
struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __type(key, __u32);
    __type(value, struct http_ctx_t);
    __uint(max_entries, 1);
} http_scratch SEC(".maps");

static __always_inline __u8 http_lower(__u8 b)
{
    return (b >= 'A' && b <= 'Z') ? b + 32 : b;
}

/* One authority byte. A '\\' ends the host too: some URL parsers read it as
 * '/'. Any other byte outside printable ASCII fails the parse. */
static __always_inline long http_auth(struct http_ctx_t *c, __u8 b)
{
    if (b == '@') {
        c->written = 0;
        c->state = HS_AUTH;
        return 0;
    }
    if (b == ' ' || b == '\t' || b == '\r' || b == '\n' || b == '/' || b == '?' || b == '#' ||
        b == '\\') {
        c->done = c->written > 0 ? HTTP_FOUND : HTTP_NONE;
        return 1;
    }
    if (b < ' ' || b >= 0x7f) {
        c->done = HTTP_NONE; /* a cut name could match a rule the server never sees */
        return 1;
    }
    if (c->state == HS_AUTH_PORT) return 0;
    if (b == ':') {
        c->state = HS_AUTH_PORT;
        return 0;
    }
    if (b == '[' && c->written == 0) {
        c->done = HTTP_NONE; /* IPv6 literal: not a name */
        return 1;
    }
    c->out[c->written & NAME_BUF_MASK] = (char)http_lower(b);
    c->written++;
    return 0;
}

static long http_cb(__u32 index __unused, void *arg __unused)
{
    __u32 zero = 0;
    struct http_ctx_t *c = bpf_map_lookup_elem(&http_scratch, &zero);
    if (!c || c->done) return 1;
    __u32 pos = c->pos;
    if (pos >= c->len || pos >= HTTP_SCAN_LEN) {
        c->done = HTTP_NONE;
        return 1;
    }
    __u8 b = c->buf[pos & HTTP_SCAN_MASK];
    __u8 l = http_lower(b);
    __u8 idx = c->idx;
    c->pos = pos + 1;

    switch (c->state) {
    case HS_METHOD:
        if (b >= 'A' && b <= 'Z' && idx < HTTP_METHOD_MAX) {
            c->idx = idx + 1;
            return 0;
        }
        if (b == ' ' && idx > 0) {
            c->state = HS_TARGET;
            c->mark = pos + 1;
            return 0;
        }
        break;
    case HS_TARGET:
        if (b == '/' || b == '*') {
            c->state = HS_LINE;
            return 0;
        }
        if (l == 'h') {
            c->state = HS_SCHEME;
            c->idx = 1;
            return 0;
        }
        c->state = HS_AUTH;
        return http_auth(c, b);
    case HS_SCHEME: {
        /* idx: 1-3 "ttp", 4 's' or ':', 5 ':' after "https", 6-7 "//" */
        __u8 next = 0;
        if ((idx == 1 || idx == 2) && l == 't')
            next = idx + 1;
        else if (idx == 3 && l == 'p')
            next = 4;
        else if (idx == 4 && l == 's')
            next = 5;
        else if ((idx == 4 || idx == 5) && b == ':')
            next = 6;
        else if (idx == 6 && b == '/')
            next = 7;
        else if (idx == 7 && b == '/') {
            c->state = HS_AUTH;
            return 0;
        }
        if (next) {
            c->idx = next;
            return 0;
        }
        /* Not a scheme: the target is an authority from its first byte. */
        c->state = HS_AUTH;
        c->pos = c->mark;
        return 0;
    }
    case HS_AUTH:
    case HS_AUTH_PORT:
        return http_auth(c, b);
    case HS_LINE:
        if (b == '\n') {
            c->state = HS_HDR;
            c->idx = 0;
        }
        return 0;
    case HS_HDR: {
        if (b == '\n') {
            if (idx == 0) break; /* bare LF ends the headers */
            c->idx = 0;
            return 0;
        }
        if (idx == 0 && b == '\r') break; /* blank line: no Host header */
        /* "host:" one byte per idx, little end first */
        __u8 want = (__u8)(0x3a74736f68ULL >> ((idx & 7) * 8));
        if (l != want) {
            c->state = HS_LINE;
            return 0;
        }
        if (idx == 4) {
            c->state = HS_HOST_OWS;
            return 0;
        }
        c->idx = idx + 1;
        return 0;
    }
    case HS_HOST_OWS:
        if (b == ' ' || b == '\t') return 0;
        c->state = HS_AUTH;
        return http_auth(c, b);
    default:
        break;
    }
    c->done = HTTP_NONE;
    return 1;
}

/* Fills out like parse_sni: a name over MAX_NAME_LEN is its last
 * NAME_BUF_LEN bytes with SNI_TRUNC in *out_len. avail is the segment's
 * payload length. */
static __always_inline int parse_http_host(struct __sk_buff *skb, __u32 payload_off, __u32 avail,
                                           char *out, __u8 *out_len)
{
    __u32 zero = 0;
    struct http_ctx_t *c = bpf_map_lookup_elem(&http_scratch, &zero);
    if (!c) return -1;
    if (avail == 0) return -1;
    /* The helper length is (n - 1) masked, plus 1: [1, HTTP_SCAN_LEN] by
     * construction. Bound checks on n itself don't survive spills and older
     * verifiers (6.6) don't turn n != 0 into a lower bound. The barrier keeps
     * clang from folding the mask away. */
    __u64 n1 = (avail > HTTP_SCAN_LEN ? HTTP_SCAN_LEN : avail) - 1;
    asm volatile("" : "+r"(n1));
    n1 &= HTTP_SCAN_MASK;
    if (bpf_skb_load_bytes(skb, payload_off, c->buf, n1 + 1) < 0) return -1;
    __builtin_memset(c->out, 0, NAME_BUF_LEN);
    c->len = (__u32)n1 + 1;
    c->pos = 0;
    c->written = 0;
    c->mark = 0;
    c->state = HS_METHOD;
    c->idx = 0;
    c->done = HTTP_MORE;
    /* Each call reads one byte; HS_SCHEME rewinds at most 7 bytes, once. */
    bpf_loop(HTTP_SCAN_LEN + 8, http_cb, NULL, 0);
    if (c->done != HTTP_FOUND) return -1;
    __u32 w = c->written;
    if (w == 0) return -1;
    if (w <= MAX_NAME_LEN) {
        __builtin_memcpy(out, c->out, NAME_BUF_LEN);
        *out_len = (__u8)w;
        return 0;
    }
    for (__u32 i = 0; i < NAME_BUF_LEN; i++) {
        out[i] = c->out[(w + i) & NAME_BUF_MASK];
    }
    *out_len = NAME_BUF_LEN | SNI_TRUNC;
    return 0;
}

/* Matcher state. Rules are walked deny first, so the first match decides:
 * deny exact, deny suffix, allow exact, allow suffix. It lives in a per-CPU
 * map like the DNS walkers, so the bpf_loop callback sees unknown scalars
 * and its states converge. */
struct match_ctx_t {
    char sni[NAME_BUF_LEN];
    __u32 sni_len; /* bytes in sni, at most NAME_BUF_LEN */
    __u32 gen;
    __u32 end_deny_exact; /* cumulative index bounds of the four rule lists */
    __u32 end_deny_suffix;
    __u32 end_exact;
    __u8 trunc; /* sni is the tail of a longer name */
    __u8 found; /* MATCH_* */
    __u8 _pad[2];
};

struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __type(key, __u32);
    __type(value, struct match_ctx_t);
    __uint(max_entries, 1);
} match_scratch SEC(".maps");

/* A suffix rule "example.com" (from *.example.com) matches example.com and
 * any name ending in ".example.com". */
static __always_inline int rule_matches(const struct match_ctx_t *ctx, const struct rule_val_t *v,
                                        int suffix)
{
    __u32 n = ctx->sni_len;
    __u32 sl = v->len;
    if (sl == 0 || sl > MAX_NAME_LEN || n > NAME_BUF_LEN || n < sl) return 0;
    __u32 off = 0;
    if (!suffix) {
        if (ctx->trunc || n != sl) return 0;
    } else if (n > sl) {
        if (ctx->sni[(n - sl - 1) & NAME_BUF_MASK] != '.') return 0;
        off = n - sl;
    }
    for (__u32 i = 0; i < NAME_BUF_LEN; i++) {
        if (i >= sl) break;
        if (ctx->sni[(off + i) & NAME_BUF_MASK] != v->name[i & NAME_BUF_MASK]) return 0;
    }
    return 1;
}

static long match_cb(__u32 index, void *arg __unused)
{
    __u32 zero = 0;
    struct match_ctx_t *ctx = bpf_map_lookup_elem(&match_scratch, &zero);
    if (!ctx) return 1;
    struct rule_key_t k = {};
    __u8 verdict = MATCH_DENY;
    int suffix = 0;
    k.gen = ctx->gen | GEN_DENY;
    if (index < ctx->end_deny_exact) {
        k.idx = (__u8)index;
    } else if (index < ctx->end_deny_suffix) {
        k.idx = (__u8)(index - ctx->end_deny_exact);
        suffix = 1;
    } else if (index < ctx->end_exact) {
        k.idx = (__u8)(index - ctx->end_deny_suffix);
        k.gen = ctx->gen;
        verdict = MATCH_ALLOW;
    } else {
        k.idx = (__u8)(index - ctx->end_exact);
        k.gen = ctx->gen;
        verdict = MATCH_ALLOW;
        suffix = 1;
    }

    struct rule_val_t *v;
    if (suffix) {
        v = bpf_map_lookup_elem(&policy_suffix, &k);
    } else {
        v = bpf_map_lookup_elem(&policy_exact, &k);
    }
    if (v && rule_matches(ctx, v, suffix)) {
        ctx->found = verdict;
        return 1;
    }
    return 0;
}

/* match_names returns MATCH_DENY, MATCH_ALLOW or MATCH_NONE for the name in
 * match_scratch. counts packs n_deny_exact, n_deny_suffix, n_exact and
 * n_suffix, one byte each. Global (not inlined) so the verifier checks the
 * rule walk once instead of on every path that reaches it. */
__attribute__((noinline)) int match_names(__u32 gen, __u32 counts)
{
    __u32 zero = 0;
    struct match_ctx_t *ctx = bpf_map_lookup_elem(&match_scratch, &zero);
    if (!ctx) return MATCH_NONE;
    ctx->gen = gen;
    ctx->found = MATCH_NONE;
    ctx->end_deny_exact = counts & 0xff;
    ctx->end_deny_suffix = ctx->end_deny_exact + ((counts >> 8) & 0xff);
    ctx->end_exact = ctx->end_deny_suffix + ((counts >> 16) & 0xff);
    __u32 total = ctx->end_exact + ((counts >> 24) & 0xff);
    bpf_loop(total, match_cb, NULL, 0);
    return ctx->found;
}

/* Puts a name as parse_sni returned it (sni_len may carry SNI_TRUNC) into
 * match_scratch and matches it against m's rules. */
static __always_inline int match_sni(const struct policy_meta_t *m, const char *sni, __u8 sni_len)
{
    __u32 zero = 0;
    struct match_ctx_t *ctx = bpf_map_lookup_elem(&match_scratch, &zero);
    if (!ctx) return MATCH_NONE;
    __builtin_memcpy(ctx->sni, sni, NAME_BUF_LEN);
    __u32 n = sni_len & SNI_LEN_MASK;
    ctx->sni_len = n > NAME_BUF_LEN ? NAME_BUF_LEN : n;
    ctx->trunc = (sni_len & SNI_TRUNC) ? 1 : 0;
    __u32 counts = (__u32)m->n_deny_exact | ((__u32)m->n_deny_suffix << 8) |
                   ((__u32)m->n_exact << 16) | ((__u32)m->n_suffix << 24);
    return match_names(m->gen, counts);
}

/* Insert a verdict into the connection-tracking map. Wrapped to keep the call
 * sites readable. */
static __always_inline void ct_put_flags(const struct ct_key_t *ck, __u8 verdict, __u64 flags)
{
    struct ct_val_t v = {.verdict = verdict};
    bpf_map_update_elem(&ct, ck, &v, flags);
}

static __always_inline void ct_put(const struct ct_key_t *ck, __u8 verdict)
{
    ct_put_flags(ck, verdict, BPF_ANY);
}

SEC("tc")
int blocky_egress(struct __sk_buff *skb)
{
    __u32 ifindex = skb->ifindex;

    struct policy_meta_t *mp = bpf_map_lookup_elem(&policy_meta, &ifindex);
    if (!mp || mp->mode == MODE_PASS) {
        return TC_ACT_OK;
    }
    /* One snapshot so gen and the counts always belong to the same write. */
    struct policy_meta_t meta = *mp;
    const struct policy_meta_t *m = &meta;

    /* Reload packet pointers AFTER any helper call: the verifier invalidates
     * pkt-typed registers across helpers. */
    void *data = (void *)(long)skb->data;
    void *data_end = (void *)(long)skb->data_end;

    if (data + sizeof(struct ethhdr) > data_end) return TC_ACT_OK;
    struct ethhdr *eth = data;
    void *l3 = data + sizeof(struct ethhdr);
    /* Policies are IPv4-only: unless observing, only IPv4 and ARP leave. */
    if (eth->h_proto != bpf_htons(ETH_P_IP)) {
        if (m->observe || eth->h_proto == bpf_htons(ETH_P_ARP)) {
            return TC_ACT_OK;
        }
        if (eth->h_proto == bpf_htons(ETH_P_IPV6) && l3 + sizeof(struct ipv6hdr) + 4 <= data_end) {
            struct ipv6hdr *ip6 = l3;
            if (ip6->nexthdr == IPPROTO_TCP || ip6->nexthdr == IPPROTO_UDP) {
                __u16 *ports = (void *)(ip6 + 1);
                emit(ifindex, 0, 0, bpf_ntohs(ports[0]), bpf_ntohs(ports[1]), ip6->nexthdr,
                     VERDICT_DENY,
                     m->mode == MODE_QUARANTINE ? REASON_QUARANTINED : REASON_IPV6_BLOCKED, 0, 0);
            }
        }
        return TC_ACT_SHOT;
    }

    /* Before any header validation: malformed packets must not slip past. */
    if (m->mode == MODE_QUARANTINE) {
        __u32 qsip = 0, qdip = 0;
        __u8 qproto = 0;
        if (l3 + sizeof(struct iphdr) <= data_end) {
            struct iphdr *qip = l3;
            qsip = qip->saddr;
            qdip = qip->daddr;
            qproto = qip->protocol;
        }
        emit(ifindex, qsip, qdip, 0, 0, qproto, VERDICT_DENY, REASON_QUARANTINED, 0, 0);
        return TC_ACT_SHOT;
    }

    if (l3 + sizeof(struct iphdr) > data_end) return TC_ACT_OK;
    struct iphdr *ip = l3;
    if (ip->ihl < 5) return TC_ACT_OK;
    __u32 ip_hlen = (__u32)ip->ihl * 4;
    void *l4 = l3 + ip_hlen;
    if (l4 > data_end) return TC_ACT_OK;

    __u32 sip = ip->saddr;
    __u32 dip = ip->daddr;
    __u8 proto = ip->protocol;
    __u32 ip_len = bpf_ntohs(ip->tot_len);
    __u16 sport = 0, dport = 0;
    __u32 tcp_hlen = 0;
    int tcp_syn = 0; /* SYN without ACK: a new connection */

    if (proto == IPPROTO_TCP) {
        if (l4 + sizeof(struct tcphdr) > data_end) return TC_ACT_OK;
        struct tcphdr *tcp = l4;
        sport = bpf_ntohs(tcp->source);
        dport = bpf_ntohs(tcp->dest);
        tcp_hlen = (__u32)tcp->doff * 4;
        if (tcp_hlen < 20 || tcp_hlen > 60) return TC_ACT_OK;
        tcp_syn = tcp->syn && !tcp->ack;
    } else if (proto == IPPROTO_UDP) {
        if (l4 + sizeof(struct udphdr) > data_end) return TC_ACT_OK;
        struct udphdr *u = l4;
        sport = bpf_ntohs(u->source);
        dport = bpf_ntohs(u->dest);
    }

    /* ct lookup short-circuits established flows without re-emitting. We skip
     * the cache for UDP/53 so every DNS query surfaces its QNAME — different
     * queries often reuse the same 5-tuple. A SYN is always judged: it starts
     * a new connection, which must not inherit the verdict of an earlier one
     * on the same 5-tuple, nor an inbound entry planted by blocky_response. */
    int is_dns_query = (proto == IPPROTO_UDP && dport == 53);
    struct ct_key_t ck = {
        .ifindex = ifindex,
        .gen = m->gen,
        .sip = sip,
        .dip = dip,
        .sport = sport,
        .dport = dport,
        .proto = proto,
    };
    if (!is_dns_query && !tcp_syn) {
        struct ct_val_t *cv = bpf_map_lookup_elem(&ct, &ck);
        if (cv) {
            if (cv->verdict == VERDICT_ALLOW) return TC_ACT_OK;
            if (cv->verdict == VERDICT_DENY) return TC_ACT_SHOT;
        }
    }

    /* Deny rules beat every allow rule and apply in observe mode too. */
    int cidr_ok = 0;
    if (m->n_cidrs > 0) {
        struct cidr_key_t dk = {.prefixlen = 64, .gen = m->gen | GEN_DENY, .ip = dip};
        if (bpf_map_lookup_elem(&policy_cidrs, &dk)) {
            emit(ifindex, sip, dip, sport, dport, proto, VERDICT_DENY, REASON_CIDR_DENIED, 0, 0);
            ct_put(&ck, VERDICT_DENY);
            return TC_ACT_SHOT;
        }
        struct cidr_key_t lk = {.prefixlen = 64, .gen = m->gen, .ip = dip};
        cidr_ok = bpf_map_lookup_elem(&policy_cidrs, &lk) != 0;
    }
    if (proto == IPPROTO_TCP || proto == IPPROTO_UDP) {
        struct port_key_t dpk = {.gen = m->gen | GEN_DENY, .port = dport};
        if (bpf_map_lookup_elem(&policy_ports, &dpk)) {
            emit(ifindex, sip, dip, sport, dport, proto, VERDICT_DENY, REASON_PORT_DENIED, 0, 0);
            ct_put(&ck, VERDICT_DENY);
            return TC_ACT_SHOT;
        }
    }

    __u32 allow_names = (__u32)m->n_exact + m->n_suffix;
    __u32 deny_names = (__u32)m->n_deny_exact + m->n_deny_suffix;
    int tls443 = (proto == IPPROTO_TCP && dport == 443);
    int http80 = (proto == IPPROTO_TCP && dport == 80);
    int named = tls443 || http80; /* names apply: SNI on 443, Host on 80 */

    /* A CIDR rule allows any flow to its range, before the port gate and
     * the name check. DNS queries still go on to the QNAME parser below, and
     * HTTPS and HTTP go on to the name check when a name is denied. */
    if (cidr_ok && !is_dns_query && !(named && deny_names > 0)) {
        emit(ifindex, sip, dip, sport, dport, proto, VERDICT_ALLOW, REASON_CIDR_ALLOWED, 0, 0);
        ct_put(&ck, VERDICT_ALLOW);
        return TC_ACT_OK;
    }

    /* Port gate. n_ports == 0 keeps the legacy hard-coded DNS/443 path
     * (backwards compatible with single-label deployments). In observe mode
     * every otherwise-blocked decision becomes an emit-and-allow so the
     * operator can see what the container is doing without breaking it.
     * A DNS query to an allowed range skips both. */
    if (!cidr_ok && m->n_ports > 0) {
        struct port_key_t pk = {.gen = m->gen, .port = dport};
        if (!bpf_map_lookup_elem(&policy_ports, &pk)) {
            if (m->observe) {
                emit(ifindex, sip, dip, sport, dport, proto, VERDICT_ALLOW, REASON_PORT_ALLOWED, 0,
                     0);
                ct_put(&ck, VERDICT_ALLOW);
                return TC_ACT_OK;
            }
            emit(ifindex, sip, dip, sport, dport, proto, VERDICT_DENY, REASON_PORT_BLOCKED, 0, 0);
            ct_put(&ck, VERDICT_DENY);
            return TC_ACT_SHOT;
        }
    } else if (!cidr_ok) {
        /* Legacy mode rejects anything that isn't DNS, TCP/443 or TCP/80. DNS is
         * exempt only towards the container's own resolvers, or port 53
         * would carry any protocol to any host. The DNS branches fall
         * through to the per-protocol emit blocks below. */
        int is_dns = (dport == 53 && (proto == IPPROTO_UDP || proto == IPPROTO_TCP));
        if (is_dns && !m->observe) {
            struct resolver_key_t rk = {.gen = m->gen, .ip = dip};
            if (!bpf_map_lookup_elem(&policy_resolvers, &rk)) {
                emit(ifindex, sip, dip, sport, dport, proto, VERDICT_DENY, REASON_DNS_BLOCKED, 0,
                     0);
                ct_put(&ck, VERDICT_DENY);
                return TC_ACT_SHOT;
            }
        }
        /* Without allowed names (a CIDR-only policy) HTTPS and HTTP are not
         * exempt. */
        int by_name = named && (allow_names > 0 || m->observe);
        if (!is_dns && !by_name) {
            if (m->observe) {
                emit(ifindex, sip, dip, sport, dport, proto, VERDICT_ALLOW, REASON_PORT_ALLOWED, 0,
                     0);
                ct_put(&ck, VERDICT_ALLOW);
                return TC_ACT_OK;
            }
            emit(ifindex, sip, dip, sport, dport, proto, VERDICT_DENY, REASON_NON_TLS_RESTRICTED, 0,
                 0);
            ct_put(&ck, VERDICT_DENY);
            return TC_ACT_SHOT;
        }
    }

    /* UDP/53: parse QNAME, emit dns-exempt, never ct (per-packet visibility). */
    if (is_dns_query) {
        __u32 udp_payload_off =
            (__u32)sizeof(struct ethhdr) + ip_hlen + (__u32)sizeof(struct udphdr);
        char q_buf[NAME_BUF_LEN] = {0};
        __u8 q_len = 0;
        (void)parse_dns_qname(skb, udp_payload_off, q_buf, &q_len);
        emit(ifindex, sip, dip, sport, dport, proto, VERDICT_ALLOW, REASON_DNS_EXEMPT, q_buf,
             q_len);
        return TC_ACT_OK;
    }

    /* TCP/53: no QNAME parser yet, emit unnamed dns-exempt. */
    if (proto == IPPROTO_TCP && dport == 53) {
        emit(ifindex, sip, dip, sport, dport, proto, VERDICT_ALLOW, REASON_DNS_EXEMPT, 0, 0);
        ct_put(&ck, VERDICT_ALLOW);
        return TC_ACT_OK;
    }

    /* TCP/443 (SNI) and TCP/80 (HTTP Host) with a non-empty domain list ⇒
     * name matching applies. We also parse in observe-only mode so the
     * dashboard sees which domains a container is talking to even though
     * every flow is allowed. A flow the port gate or a CIDR already allowed
     * only goes through the deny names; without a readable name it keeps
     * that verdict. */
    int name_active = named && (allow_names > 0 || deny_names > 0 || m->observe);
    int passed = m->observe || cidr_ok || allow_names == 0;
    __u8 pass_reason = cidr_ok ? REASON_CIDR_ALLOWED : REASON_PORT_ALLOWED;
    if (name_active) {
        __u32 payload_off = sizeof(struct ethhdr) + ip_hlen + tcp_hlen;
        /* skb->len can carry link-layer padding; tot_len is the IP packet
         * (0 for a GSO packet over 64 KiB: then trust skb->len). */
        __u32 avail = skb->len > payload_off ? skb->len - payload_off : 0;
        __u32 hdrs = ip_hlen + tcp_hlen;
        if (ip_len >= hdrs && ip_len - hdrs < avail) avail = ip_len - hdrs;
        /* SYN/ACK/FIN with no payload: pass, marking the flow pending so the
         * next (ClientHello or request) packet runs the full pipeline. The
         * entry also stops blocky_response from taking a flow the container
         * opened (e.g. a simultaneous-open SYN back through NAT) for an
         * inbound one. */
        if (avail < 5u) {
            ct_put_flags(&ck, VERDICT_PENDING, tcp_syn ? BPF_ANY : BPF_NOEXIST);
            return TC_ACT_OK;
        }
        char name[NAME_BUF_LEN] = {0};
        __u8 name_len = 0;
        int rc;
        if (http80) {
            rc = parse_http_host(skb, payload_off, avail, name, &name_len);
        } else {
            rc = parse_sni(skb, payload_off, name, &name_len);
        }
        if (rc != 0 || name_len == 0) {
            if (passed) {
                emit(ifindex, sip, dip, sport, dport, proto, VERDICT_ALLOW, pass_reason, 0, 0);
                ct_put(&ck, VERDICT_ALLOW);
                return TC_ACT_OK;
            }
            emit(ifindex, sip, dip, sport, dport, proto, VERDICT_DENY,
                 http80 ? REASON_HTTP_PARSE_FAILED : REASON_TLS_PARSE_FAILED, 0, 0);
            ct_put(&ck, VERDICT_DENY);
            return TC_ACT_SHOT;
        }
        int r = match_sni(m, name, name_len);
        __u8 ev_len = name_len | (http80 ? NAME_HTTP : 0);
        if (r == MATCH_DENY) {
            ct_put(&ck, VERDICT_DENY);
            emit(ifindex, sip, dip, sport, dport, proto, VERDICT_DENY,
                 http80 ? REASON_HOST_DENIED : REASON_SNI_DENIED, name, ev_len);
            return TC_ACT_SHOT;
        }
        if (r == MATCH_ALLOW || passed) {
            __u8 reason = pass_reason;
            if (r == MATCH_ALLOW || m->observe) {
                reason = http80 ? REASON_HOST_ALLOWED : REASON_SNI_ALLOWED;
            }
            ct_put(&ck, VERDICT_ALLOW);
            emit(ifindex, sip, dip, sport, dport, proto, VERDICT_ALLOW, reason, name, ev_len);
            return TC_ACT_OK;
        }
        ct_put(&ck, VERDICT_DENY);
        emit(ifindex, sip, dip, sport, dport, proto, VERDICT_DENY,
             http80 ? REASON_HOST_BLOCKED : REASON_SNI_BLOCKED, name, ev_len);
        return TC_ACT_SHOT;
    }

    /* Port gate matched, no L7 inspection applies: emit one allow event per
     * new flow and let subsequent packets short-circuit via ct. */
    emit(ifindex, sip, dip, sport, dport, proto, VERDICT_ALLOW, REASON_PORT_ALLOWED, 0, 0);
    ct_put(&ck, VERDICT_ALLOW);
    return TC_ACT_OK;
}

/* blocky_response runs on the inverse TCX direction of the same veth — packets
 * heading TO the container. It records inbound flows in ct so their replies
 * pass, emits an ingress event (REASON_INGRESS) for each new inbound flow, and
 * extracts A-record {ip ↦ qname} pairs from UDP/53 responses for the userspace
 * IP→domain cache. It never drops or rewrites; always TC_ACT_OK.
 *
 * Ingress events are written from the container's side: sip/sport are the
 * container's address and the peer's port, dip is the peer, dport the
 * container's port, so excluded() and userspace judge the peer and the
 * service port. A new UDP flow is one with no ct entry for its reverse; to a
 * port that is not exposed nothing is planted, so each packet is reported
 * until the container answers. */
SEC("tc")
int blocky_response(struct __sk_buff *skb)
{
    __u32 ifindex = skb->ifindex;

    /* Only attached containers get DNS-response parsing. Unmanaged containers
     * don't even reach this program (the manager only attaches when there's a
     * policy), but cheap to verify. */
    struct policy_meta_t *m = bpf_map_lookup_elem(&policy_meta, &ifindex);
    if (!m || m->mode == MODE_PASS) return TC_ACT_OK;

    void *data = (void *)(long)skb->data;
    void *data_end = (void *)(long)skb->data_end;
    if (data + sizeof(struct ethhdr) > data_end) return TC_ACT_OK;
    struct ethhdr *eth = data;
    if (eth->h_proto != bpf_htons(ETH_P_IP)) return TC_ACT_OK;

    void *l3 = data + sizeof(struct ethhdr);
    if (l3 + sizeof(struct iphdr) > data_end) return TC_ACT_OK;
    struct iphdr *ip = l3;
    if (ip->ihl < 5) return TC_ACT_OK;
    __u32 ip_hlen = (__u32)ip->ihl * 4;
    void *l4 = l3 + ip_hlen;
    if (l4 > data_end) return TC_ACT_OK;

    /* A flow opened from outside to one of the container's exposed ports is
     * allowed: record its reverse as ALLOW so the container's replies hit ct
     * in blocky_egress. NOEXIST: never override a verdict made there. Only
     * exposed ports: the source address is whatever the sender wrote, so a
     * neighbour spoofing it would otherwise open any destination. */
    if (ip->protocol == IPPROTO_TCP) {
        if (l4 + sizeof(struct tcphdr) > data_end) return TC_ACT_OK;
        struct tcphdr *tcp = l4;
        if (!tcp->syn || tcp->ack) return TC_ACT_OK;
        __u16 dport = bpf_ntohs(tcp->dest);
        struct ct_key_t rk = {
            .ifindex = ifindex,
            .gen = m->gen,
            .sip = ip->daddr,
            .dip = ip->saddr,
            .sport = dport,
            .dport = bpf_ntohs(tcp->source),
            .proto = IPPROTO_TCP,
        };
        /* An entry means the container opened this tuple (PENDING) or the
         * SYN is a retransmit: not a new inbound flow. */
        if (bpf_map_lookup_elem(&ct, &rk)) return TC_ACT_OK;
        struct inbound_key_t ik = {.gen = m->gen, .port = dport, .proto = IPPROTO_TCP};
        if (bpf_map_lookup_elem(&policy_inbound, &ik)) {
            ct_put_flags(&rk, VERDICT_ALLOW, BPF_NOEXIST);
        }
        emit(ifindex, ip->daddr, ip->saddr, rk.dport, dport, IPPROTO_TCP, VERDICT_ALLOW,
             REASON_INGRESS, 0, 0);
        return TC_ACT_OK;
    }
    if (ip->protocol != IPPROTO_UDP) return TC_ACT_OK;

    if (l4 + sizeof(struct udphdr) > data_end) return TC_ACT_OK;
    struct udphdr *u = l4;
    __u16 sport = bpf_ntohs(u->source);
    if (sport != 53) {
        __u16 dport = bpf_ntohs(u->dest);
        struct ct_key_t rk = {
            .ifindex = ifindex,
            .gen = m->gen,
            .sip = ip->daddr,
            .dip = ip->saddr,
            .sport = dport,
            .dport = sport,
            .proto = IPPROTO_UDP,
        };
        if (bpf_map_lookup_elem(&ct, &rk)) return TC_ACT_OK;
        struct inbound_key_t ik = {.gen = m->gen, .port = dport, .proto = IPPROTO_UDP};
        if (bpf_map_lookup_elem(&policy_inbound, &ik)) {
            ct_put_flags(&rk, VERDICT_ALLOW, BPF_NOEXIST);
        }
        emit(ifindex, ip->daddr, ip->saddr, sport, dport, IPPROTO_UDP, VERDICT_ALLOW,
             REASON_INGRESS, 0, 0);
        return TC_ACT_OK;
    }

    __u32 payload_off = (__u32)sizeof(struct ethhdr) + ip_hlen + (__u32)sizeof(struct udphdr);
    __u32 skb_len = skb->len;
    if (skb_len <= payload_off) return TC_ACT_OK;
    __u32 avail = skb_len - payload_off;
    if (avail < DNS_HEADER_LEN + 4u) return TC_ACT_OK;
    __u32 to_load = avail < DNS_RESP_SCAN_LEN ? avail : DNS_RESP_SCAN_LEN;
    asm volatile("" : "+r"(to_load));
    if (to_load < DNS_HEADER_LEN + 4u || to_load > DNS_RESP_SCAN_LEN) return TC_ACT_OK;

    __u32 zero = 0;
    struct dns_resp_ctx_t *rctx = bpf_map_lookup_elem(&dns_resp_scratch, &zero);
    if (!rctx) return TC_ACT_OK;
    __builtin_memset(rctx, 0, sizeof(*rctx));
    if (bpf_skb_load_bytes(skb, payload_off, rctx->buf, to_load) < 0) {
        return TC_ACT_OK;
    }

    /* Bail unless it's a response with at least one question and one answer. */
    __u16 qdcount = ((__u16)rctx->buf[4] << 8) | (__u16)rctx->buf[5];
    __u16 ancount = ((__u16)rctx->buf[6] << 8) | (__u16)rctx->buf[7];
    if (qdcount == 0 || ancount == 0) return TC_ACT_OK;

    /* Walk the question's QNAME on the buffer copy to extract its text and
     * find where the answer section starts (QNAME terminator + 4 bytes
     * QTYPE/QCLASS). The answer-walker then reads from the skb directly. */
    rctx->pos = DNS_HEADER_LEN;
    bpf_loop(DNS_RESP_SCAN_LEN, resp_qname_cb, NULL, 0);
    __u32 qname_written = rctx->qname_written;
    __u32 qpos = rctx->pos;
    if (qname_written == 0) return TC_ACT_OK;
    if (qpos > DNS_RESP_SCAN_LEN - 4u) return TC_ACT_OK;
    __u32 ans_off = payload_off + qpos + 4u; /* abs offset of 1st answer */

    /* Bound the answer count by both the wire-format counter and the local
     * iteration cap so the verifier sees a constant outer bound. */
    __u32 n = ancount < MAX_DNS_ANSWERS ? ancount : MAX_DNS_ANSWERS;
    if (n > MAX_DNS_ANSWERS) n = MAX_DNS_ANSWERS; /* verifier hint */

    struct dns_ans_ctx_t actx = {};
    actx.skb = skb;
    actx.qname = rctx->qname;
    actx.qname_len = (__u8)(qname_written > MAX_NAME_LEN ? MAX_NAME_LEN : qname_written);
    actx.pos = ans_off;
    actx.skb_len = skb_len;
    actx.ifindex = ifindex;
    actx.qwire = qpos - DNS_HEADER_LEN;
    bpf_loop(n, resp_answer_cb, &actx, 0);

    return TC_ACT_OK;
}
