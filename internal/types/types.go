// Package types holds value types shared across blocky packages.
//
// Kept dependency-free to avoid import cycles between bpf, reconciler, tap, and api.
package types

import "time"

// Verdict is the outcome of the BPF program for a single flow.
type Verdict string

// Verdict values.
const (
	VerdictAllow Verdict = "allow"
	VerdictDrop  Verdict = "drop"
)

// Reason names the rule that produced the verdict. Stable strings — clients filter on them.
type Reason string

// Reason values mirror the BPF program's REASON_* constants.
const (
	ReasonNoPolicy         Reason = "no-policy"
	ReasonDNSExempt        Reason = "dns-exempt"
	ReasonSNIAllowed       Reason = "sni-allowed"
	ReasonSNIBlocked       Reason = "sni-blocked"
	ReasonNonTLSRestricted Reason = "non-tls-restricted"
	ReasonTLSParseFailed   Reason = "tls-parse-failed"
	ReasonCTAllowed        Reason = "ct-allowed"
	ReasonCTDenied         Reason = "ct-denied"
	ReasonPortAllowed      Reason = "port-allowed"
	ReasonPortBlocked      Reason = "port-blocked"
	ReasonQuarantined      Reason = "quarantined"
	ReasonIPv6Blocked      Reason = "ipv6-blocked"
	ReasonDNSBlocked       Reason = "dns-blocked"
	ReasonCIDRAllowed      Reason = "cidr-allowed"
	ReasonSNIDenied        Reason = "sni-denied"
	ReasonPortDenied       Reason = "port-denied"
	ReasonCIDRDenied       Reason = "cidr-denied"
	// ReasonIngress marks a new flow into the container. Ingress is
	// observe-only: always VerdictAllow, never enforced.
	ReasonIngress         Reason = "ingress"
	ReasonHostAllowed     Reason = "host-allowed"
	ReasonHostBlocked     Reason = "host-blocked"
	ReasonHostDenied      Reason = "host-denied"
	ReasonHTTPParseFailed Reason = "http-parse-failed"
)

// Direction says which end opened a flow.
type Direction string

// Direction values. An empty Direction is egress.
const (
	DirEgress  Direction = "egress"
	DirIngress Direction = "ingress"
)

// NameSource tells where a flow's Name came from.
type NameSource string

// NameSource values. The kernel reads SNI and Host and judges the flow by
// them; a DNS answer only labels a flow the kernel saw no name in.
const (
	NameSourceSNI       NameSource = "sni"        // TLS ClientHello, tcp/443
	NameSourceHTTPHost  NameSource = "http-host"  // HTTP request target or Host header, tcp/80
	NameSourceDNSQuery  NameSource = "dns-query"  // the question of a DNS query (the flow is the query)
	NameSourceDNSAnswer NameSource = "dns-answer" // an earlier DNS answer for the destination IP
)

// Policy is the compiled allowlist for one container.
//
// Exact and Suffix come from blocky.allowed-https-domains and drive the TLS-SNI
// matcher on tcp/443. Ports comes from blocky.allowed-ports and gates traffic
// at L4 before the SNI matcher runs. A non-empty Ports list switches the BPF
// program out of "legacy" mode where DNS and tcp/443 are hard-coded — every
// allowed port must then be listed explicitly, including 53 and 443.
//
// Observe (set when the container opts in via blocky.enabled=true but
// supplies no other policy labels) flips the BPF program to observe-only:
// every drop becomes an allow, but the per-flow event is still emitted so
// the operator can inspect what the container does in the dashboard.
type Policy struct {
	Exact  []string `json:"exact"`
	Suffix []string `json:"suffix"`
	Ports  []uint16 `json:"ports,omitempty"`
	// CIDRs are IPv4 prefixes ("10.0.0.0/8", "1.2.3.4/32") any flow to
	// which is allowed, whatever the port or SNI.
	CIDRs []string `json:"cidrs,omitempty"`
	// Deny rules beat every allow rule and are enforced in observe mode too.
	DenyExact  []string `json:"deny_exact,omitempty"`
	DenySuffix []string `json:"deny_suffix,omitempty"`
	DenyPorts  []uint16 `json:"deny_ports,omitempty"`
	DenyCIDRs  []string `json:"deny_cidrs,omitempty"`
	Observe    bool     `json:"observe,omitempty"`
	// Resolvers are the IPv4 DNS servers the container may query when no
	// port list is set. Filled in from the container's resolv.conf.
	Resolvers []string `json:"resolvers,omitempty"`
	// Inbound are the container's exposed ports ("80/tcp", "53/udp"):
	// flows opened to them from outside, and the replies, are not filtered.
	Inbound []string `json:"inbound,omitempty"`
}

// HasRules reports whether the policy has any allow entries (Exact/Suffix/
// Ports/CIDRs). Observe-only policies return false here.
func (p Policy) HasRules() bool {
	return len(p.Exact)+len(p.Suffix)+len(p.Ports)+len(p.CIDRs) > 0
}

// IsActive reports whether the BPF program should be attached for this
// policy: true when there's a rule list or when the container is in
// observe-only mode.
func (p Policy) IsActive() bool {
	return p.HasRules() || p.HasDeny() || p.Observe
}

// HasDeny reports whether the policy has any deny entries.
func (p Policy) HasDeny() bool {
	return len(p.DenyExact)+len(p.DenySuffix)+len(p.DenyPorts)+len(p.DenyCIDRs) > 0
}

// Container is the registry view of a managed container.
type Container struct {
	ID        string    `json:"id"`
	Name      string    `json:"name"`
	Image     string    `json:"image,omitempty"`
	HasPolicy bool      `json:"has_policy"`
	Policy    Policy    `json:"policy"`
	Origin    string    `json:"origin,omitempty"` // config source the policy came from
	Ifindex   int       `json:"ifindex"`          // first of Ifindexes
	Ifindexes []int     `json:"-"`                // host-side veth of every interface
	PID       int       `json:"-"`
	IPs       []string  `json:"ips,omitempty"`
	Status    string    `json:"status"` // active|quarantined|paused|failed|skipped
	CreatedAt time.Time `json:"created_at,omitempty"`
	UpdatedAt time.Time `json:"updated_at"`
}

// TruncatedName prefixes a flow's name when the kernel only saw the tail of
// a longer SNI.
const TruncatedName = "…"

// FlowEvent is one row in the live tap stream.
//
// Seq is assigned by the tap hub in monotonic order as it consumes events from
// the BPF manager. It lets WS replay subscribers de-dup events they already
// received via the historical snapshot. Zero on events that haven't yet passed
// through the hub.
type FlowEvent struct {
	Seq           uint64     `json:"seq,omitempty"`
	Timestamp     time.Time  `json:"ts"`
	ContainerID   string     `json:"container_id"`
	ContainerName string     `json:"container_name"`
	Ifindex       int        `json:"ifindex"`
	SrcIP         string     `json:"src_ip"`
	SrcPort       uint16     `json:"src_port"`
	DstIP         string     `json:"dst_ip"`
	DstPort       uint16     `json:"dst_port"`
	Protocol      string     `json:"protocol"` // tcp|udp
	Name          string     `json:"name,omitempty"`
	NameSource    NameSource `json:"name_source,omitempty" enum:"sni,http-host,dns-query,dns-answer"`
	Verdict       Verdict    `json:"verdict"`
	Reason        Reason     `json:"reason"`
	// Direction is ingress for a flow a peer opened to the container. Such
	// an event is written from the container's side: DstIP is the peer,
	// DstPort the container's port, SrcPort the peer's port.
	Direction Direction `json:"direction,omitempty"`
}

// Ingress reports whether a peer opened the flow.
func (e *FlowEvent) Ingress() bool { return e.Direction == DirIngress }
