# Design: container connection graph ("service map")

Status: phase 1 implemented · Date: 2026-12-05

## 0. Phase 1 as built

Where the implementation differs from the proposal below, and why:

| Proposal | Built | Why |
|---|---|---|
| Cytoscape.js + dagre from jsDelivr | Plain SVG in `static/map.js` (~350 lines), fixed Hubble-style columns: sources left, destinations grouped by kind right | Dashboard assets are vendored, never CDN-loaded (`AGENTS.md`). Deterministic column placement needs no layout engine, so ~400 KB of vendored JS buys nothing. SVG nodes are DOM elements, so they are Playwright-testable, keyboard-focusable and themed by the existing CSS variables. |
| Container → container edges in phase 3 | Phase 1 | The reconciler records each attached container's Docker network IPs (`types.Container.IPs`), and `dstOf` maps a destination IP to `c:<id12>` when it belongs to another attached container. The edge exists only on the sender's side, because blocky emits egress events only. |
| ETag = graph revision | ETag = hash of the filtered nodes and edges | Edges age out of the window without a revision bump, so a revision ETag would serve a stale 304. |
| Verdict `allow\|drop\|audit` | `allow\|drop` | Observe mode still reports `allow` from the kernel (§2 gap 1). `audit` lands with the phase-2 flag, so phase 1 never claims a verdict it cannot see. |
| gzip of the response | Not done | ≤ 500 edges by default, and the API had no compression middleware to reuse. |
| Ports per edge unbounded | At most 64 per edge, the rest as port 0; a flow from one of the container's exposed ports is a `reply` on that port | Since inbound replies are allowed via `policy_inbound`, they emit nothing unless their ct entry is gone (policy change) or the port isn't exposed, and then each one targets a new ephemeral port. |
| `/api/v1/graph/flows` | As proposed | `/api/v1/flows` still has no filters. |
| Page | `/map`, sidebar "Map" under *Monitor*; filters (container, verdict, IP-only, DNS) mirrored in the URL and carried by the range buttons; click to highlight a neighbourhood and open the side panel, double-click or "Show only" to focus a container | |

## 1. Goal

A Hubble-UI-style interactive graph in the dashboard. For each managed container it shows:

- which destinations the container talks to: domains, bare IPs, DNS resolvers, and (later) other containers;
- on which ports and protocols;
- whether those connections were allowed, dropped, or would have been dropped (observe mode);
- volume and recency.

It is filterable by container, time window and verdict.

## 2. What exists today (and what it already gives us)

| Piece | Where | Relevance |
|---|---|---|
| TCX program `blocky_egress` on the **ingress** of the container's host-side veth | `internal/bpf/blocky.c:640`, attach in `internal/bpf/manager.go:145` | Sees every container egress packet: sip, dip, sport, dport, proto, verdict, reason, and SNI (tcp/443) or QNAME (udp/53). Emits **one event per new flow** (ct short-circuits the rest). |
| `ct` LRU map (16384) | `blocky.c:154` | Per-5-tuple verdict cache. `ct_val_t` has `last_seen_ns`, which is set only on insert. It holds no counters. |
| TCX program `blocky_response` on veth **egress** (packets to the container) | `blocky.c` end | Snoops UDP/53 responses. Emits `{ifindex, A-record IP, qname}` on the `dns_resolved` ringbuf. Caps: first question, ≤4 answers, qname ≤31 bytes, compressed answer names only, **no TTL forwarded**, IPv4 only. |
| `dns.Cache` per-ifindex LRU (IP → last name) | `internal/dns/cache.go` | Used by `tap.Hub.decorate` to fill `FlowEvent.Name` at **flow time** when the kernel did not supply one. |
| `tap.Hub` | `internal/tap/hub.go` | Single goroutine. It decorates each event with the container and name, assigns `Seq`, appends to `FlowCache`, and fans out. `publish()` holds the hub lock, which makes it a natural O(1) hook point. |
| `FlowCache` ring (5000 events) | `internal/tap/cache.go` | Feeds the dashboard aggregates (`stats.go`) and `/v1/flows`. Its window coverage depends on traffic rate, so a busy host may have only a few minutes of history. |
| API | `internal/api` (gin + huma), `/v1/...` | Another session is adding `/api/v1`. The graph endpoints should be registered with huma in the same style. |
| Dashboard | templ + htmx-ws + uPlot, vendored in `static/vendor`, `static/app.js` with no bundler | No CDN: a graph library would have to be vendored. |

**Conclusion: the data path needs no new eBPF hook.** The existing TC hook already yields src container (via ifindex → registry), dst IP, port, protocol and verdict, plus a name at flow time. Phase 1 can be userspace-only. eBPF changes are about accuracy and volume (§4.3), not feasibility.

### Data-quality gaps found while reading the code

1. **Observe mode hides would-be drops.** When observe mode turns a block into an allow, the event is emitted as `VERDICT_ALLOW` with `REASON_PORT_ALLOWED` or `REASON_SNI_ALLOWED` (`blocky.c` port gate, SNI branch). The graph cannot show "this would be blocked under the current labels", which is the most useful view for the observe-then-lock-down workflow.
2. **Denied flows are counted once.** A `ct` hit on `VERDICT_DENY` returns `TC_ACT_SHOT` silently, so SYN retries are invisible. "Dropped" therefore means distinct 5-tuples, not attempts.
3. **No counters.** There are no packets, bytes or hit counts anywhere, so edge "weight" can only be the flow count.
4. **Name truncation is silent.** Names longer than 31 bytes are cut, with no flag telling the reader.
5. **The DNS cache is last-write-wins per (ifindex, IP), with no TTL.** That is fine for labelling because the name is captured at flow time and SNI takes priority on 443. It is wrong for long-lived IPs that change ownership, and it can mislabel shared CDN IPs on non-443 ports.
6. **`MAX_DNS_ANSWERS = 4`.** CNAME chains (2–4 CNAMEs before the A record are common on CDNs) use up the budget, so A records are lost and the flow stays unnamed.

## 3. Upstream reference points

- **Hubble / Hubble UI.** Flows come from the Cilium datapath through Hubble Relay. The hubble-ui backend aggregates them into *services* (identities) and *links* (source identity → destination identity + port + protocol, with verdicts), then streams state changes (added, modified, deleted) to the React frontend. The service map draws one card per identity, lists ports on the receiving card, colours dropped links red, and puts "world" (external) destinations in their own placement group instead of free force layout. The takeaway is a stable **aggregated link model** and a **deterministic, column-style placement**, not a hairball force layout. I took this from the docs and the project description; I did not read hubble-ui's placement code line by line.
- **Cilium FQDN.** Cilium maps IPs to names through a userspace DNS proxy. It keeps per-endpoint caches with a **minimum TTL** (`--tofqdns-min-ttl`, default 3600 s), a per-domain IP cap (default 50), and **zombie** retention for IPs whose TTL expired but which still back a live connection (cleaned up by a ct-GC-driven garbage collector). Blocky should copy the *policy* (TTL floor, per-name IP cap, keep-while-live) without the proxy. A DNS proxy is on the README roadmap and is out of scope here.

### 3.1 Cilium and Kubeshark: what we borrow and what we deliberately don't

| Source idea | Decision | Why |
|---|---|---|
| **Cilium policy model.** CiliumNetworkPolicy egress uses `toFQDNs` (`matchName` exact / `matchPattern` wildcard), `toPorts`, `toCIDR`/`toCIDRSet`, `toEntities` (`world`, `host`, `cluster`…). An endpoint becomes default-deny once any rule selects it. | **Borrow the vocabulary, not the CRD.** Blocky policies (labels, YAML file, API, dashboard) already map 1:1: HTTPS domains ≈ `toFQDNs.matchName` (`*.` wildcards ≈ `matchPattern` are rejected until the kernel matcher exists), and allowed ports ≈ `toPorts`. Setting either is default-deny, as in Cilium. Graph node kinds mirror entities: `ip` with `scope: public` ≈ `world`, `scope: private` ≈ `cluster`, `dns`. Each edge shows *which rule* matched (reason), so the graph explains the policy. | The policy schema is shared by the labels, file and API; growing it is not a visualisation PR's job. `toCIDR`/`toEntities` rules are a policy feature, out of scope for a visualisation PR. Listed as follow-up. |
| **Cilium policy audit mode.** Would-be denials are reported by Hubble as verdict `AUDIT` (vs `FORWARDED`/`DROPPED`), and users go "audit → enforce" by watching AUDIT flows. | **Borrow directly.** Blocky's observe mode is audit mode, but today the kernel flattens it to `allow` (§2 gap 1). The graph's verdict enum becomes `allow \| drop \| audit`, where `audit` = allowed only because of observe. The "would-drop" wording elsewhere in this doc is the same thing, and the API field is `audit`. Phase 3 "generate labels from graph" is Cilium's *Creating Policies from Verdicts* / `hubble audit2policy` workflow, scaled to labels. | This is the highest-value view for blocky's stated use case (audit before lockdown). |
| **Cilium DNS proxy** for FQDN → IP, with min-TTL, per-name IP cap, and zombies kept while connections live. | **Borrow the cache policy, reject the proxy.** We passively snoop answers in eBPF (§4.2). | A proxy puts blocky in the DNS data path. Snooping is enough for *labelling*, and enforcement on 443 uses SNI anyway. |
| **Hubble flow model and UI.** Flows carry source and destination identity, L4, verdict and drop reason. Hubble UI aggregates them into identities and links with per-port info and red dropped links. | **Borrow.** This is our node and edge model (§5) and visual encoding (§7.3). Identity = container / domain / IP / resolver. | It fits a bipartite container → destination world well. |
| **Hubble's streaming transport** (gRPC Relay, with the UI backend pushing link state changes) | **Don't.** Poll with ETag instead (§6.1). | Single host, small aggregate, existing gin/huma stack. Streaming deltas add sync complexity for a few KB saved. |
| **Kubeshark capture and dissection.** Full L7 payload capture (AF_PACKET/eBPF, TLS via uprobes), with per-request dissection of HTTP, gRPC, Kafka, and more. | **Don't.** | Blocky is an enforcement tool with in-kernel decisions on the first packet. Storing payloads raises privacy risk, memory use and CPU cost. We keep L4 plus SNI/QNAME, which is what the policy acts on. |
| **Kubeshark workload/service map**, which updates live and **responds to the active filter** | **Borrow.** The map is driven by the same filters as the rest of the page; selecting a container or verdict re-queries the graph, not just hides nodes client-side. Kubeshark's L4 map is flagged experimental and slow on busy clusters, which is why we cap edges server-side and push users to focus mode. | Proven UX; caps learnt from their limitation. |
| **Kubeshark KFL** (CEL-based display filters, shared by dashboard, API and MCP; display filters are separate from capture targeting) | **Borrow the separation, defer the language.** Capture targeting stays the `blocky.enabled` label. The graph has *display* filters (container, verdict, window, DNS/IP toggles) expressed as query params, shared by API and UI. A `q=` CEL expression via `cel-go` over the edge model (e.g. `port == 5432 && verdict == "drop"`) is a phase-3 option. | A query language is a product in itself. Structured params cover the asked-for filters in one PR. |
| **Kubeshark config** (`~/.kubeshark/config.yaml`, CLI flags, Helm values) | **Already similar.** Blocky has env vars plus a YAML file (`settings:` and policies). The graph adds three `BLOCKY_GRAPH_*` env vars. | Consistency with the current config surface. |

## 4. Data capture

### 4.1 Hook options evaluated

| Hook | Gives | Verdict visible? | Fit for blocky |
|---|---|---|---|
| **TC/TCX on host veth (current)** | Packet 5-tuple, L7 peek (SNI, QNAME), real drop decision | Yes, it *is* the enforcement point | **Keep as the single source.** No duplication. |
| `cgroup/connect4/6` | `connect()` attempts with cgroup ID (direct container mapping), even for host-network containers | No: enforcement happens later in TC | Only useful if blocky ever supports `network_mode: host` containers, which have no veth. Not needed now. |
| `cgroup/sendmsg4/6` | Unconnected UDP destinations | No | Same as above. |
| `sock_ops` | TCP lifecycle (established, close), RTT, byte counts via `BPF_SOCK_OPS_STATE_CB` | No | Nice for byte and duration stats on TCP only, but needs a cgroup attach. Ct counters (below) are cheaper and cover UDP too. Skip. |
| Response-side TC (current `blocky_response`) | DNS answers | n/a | Keep, and extend with TTL (§4.3). |

### 4.2 Mapping a destination IP to a domain

Priority order when labelling a flow (most of this exists already):

1. **TLS SNI** from the kernel event (tcp/443): ground truth of what the client asked for.
2. **DNS snooping**: `(container, dst IP) → name` from `blocky_response`, looked up at flow time (`Hub.decorate`). The name is frozen into the event, so later cache churn cannot relabel history.
3. **Unnamed**: show the IP and classify it as private (RFC 1918 or CGNAT) or public.

Rejected options:

- **PTR lookups.** They return the wrong answer for CDNs, add egress traffic from the host, and leak which IPs containers contact.
- **Userspace DNS proxy.** Too heavy, and it changes the threat model (blocky would sit in the data path). It stays on the roadmap.

Known blind spots, to document in the UI tooltip: DoH and DoT clients bypass snooping (SNI still labels 443), and so do hard-coded IPs and resolvers reached over TCP/53 (no answer parsing there).

**TTL-aware cache** (phase 2, needs the TTL in the event):

- Store a `name → {ips, expiresAt}` and `ip → names` per container.
- `expiresAt = seen + max(ttl, 5m)`.
- Cap each name at 32 IPs.
- On lookup, prefer an unexpired entry. Fall back to an expired entry while it is still referenced by a live ct entry or an edge seen in the last 10 minutes (Cilium-style "zombie" retention). Evict after that.
- Keep the per-container entry cap (`BLOCKY_DNS_CACHE_PER_CONTAINER`).

### 4.3 eBPF changes (phase 2, a separate PR from the UI)

All of these are small and stay inside the existing programs:

1. **`dns_resolved_event_t` gains `__u32 ttl`.** The TTL is already loaded in `hdr[6..9]` by `resp_answer_cb`. The Go struct changes from 52 to 56 bytes, so keep `kernelDNSResolvedEventSize` in sync.
2. **`MAX_DNS_ANSWERS` 4 → 8.** `bpf_loop` keeps verifier cost flat. CNAME RRs are skipped already, and later A records are attributed to the question qname, which is the name the app asked for. That is correct.
3. **Would-drop flag.** Add `REASON_OBSERVE_PORT` and `REASON_OBSERVE_SNI`, or a `flags` bit `FLAG_OBSERVE_WOULD_DROP` in the event's padding. Emit it in the observe branches instead of the misleading `*_ALLOWED`. Userspace maps it to `Verdict: allow` and `WouldDrop: true`.
4. **Name-truncated flag.** Use a `flags` bit `FLAG_NAME_TRUNCATED`, set from `qname_overflow` / `name_len > MAX_NAME_LEN`.
5. **Counters in `ct_val_t`.** Add `__u32 packets; __u64 bytes;` and refresh `last_seen_ns` on every hit (`__sync_fetch_and_add` on the existing lookup path, so no extra map op). The deny-hit path increments `packets`, which gives retried attempts to blocked destinations.
   - Userspace walks `ct` with `BatchLookup` every 10 s (16k entries is about 1 ms), computes deltas per 5-tuple, and attributes them to the edge through the 5-tuple carried in the original flow event.
   - The final delta is lost when the LRU evicts an entry. That is acceptable.
   - Reply-direction bytes would need a reverse-key lookup in `blocky_response` on every inbound packet. Defer that.

Flags fit in the existing `flow_event_t` padding if `sni_len` stays and a `__u8 flags` replaces one byte of the reserved space. Otherwise the struct grows to 64 bytes, which is still fine for the 256 KiB ringbuf (about 4k events of headroom).

## 5. Aggregation model

New package `internal/graph`. The hub calls `graph.Observe(ev)` inside `publish()`, next to `flowCache.Add`. It must **not** be a hub subscriber, because subscribers drop the oldest events on overflow.

### 5.1 Identities (nodes)

Node IDs are stable strings, so the browser can diff without re-layout.

| Kind | ID | Created from |
|---|---|---|
| `container` | `c:<id12>` | `ev.ContainerID`, or `if:<ifindex>` if the registry missed |
| `domain` | `d:<fqdn>` | `ev.Name` (SNI or DNS-derived). **Shared across containers**, so two containers talking to `api.github.com` converge on one node. Holds the set of IPs seen (cap 16). |
| `ip` | `ip:<addr>` | No name. `scope: private\|public` |
| `dns` | `dns:<resolver-ip>` | `dport == 53`. The QNAME is *not* a destination: the container talked to the resolver *about* that name. The top-N queried names are recorded on the edge instead, and a domain node that was only resolved and never connected to is marked `queried_only` (useful: "resolved but blocked or never used"). |
| `container` (peer) | `c:<id12>` | Phase 3: dst IP matches a managed container's IP (needs IPs in the reconciler registry). This gives real container → container edges. |
| `other` | `o:<cid>` | Overflow bucket when a container exceeds its destination cap |

### 5.2 Edges

The key is `(src node, dst node)`. Ports go *inside* the edge, which mirrors Hubble listing ports on the receiver card and keeps the edge count down.

```go
type Edge struct {
    ID        string // "e:<src>><dst>"
    Src, Dst  string
    Ports     map[portKey]*PortStat // portKey{Port uint16; Proto string}
    FirstSeen time.Time
    LastSeen  time.Time
    Queries   []string // dns edges only, MRU, cap 8
}

type PortStat struct {
    Flows, Allowed, Dropped, Audit uint64 // Audit = would-drop in observe mode
    Packets, Bytes                     uint64 // phase 2 (ct counters)
    Reasons                            uint16 // bitset of types.Reason
    LastSeen                           time.Time
}
```

The derived edge verdict is `allow`, `drop`, or `mixed`. `would-drop` counts as drop-ish for colouring when the "show observe violations" toggle is on.

### 5.3 Time

- **Phase 1:** each edge and port carries `FirstSeen`/`LastSeen` plus counters accumulated since first seen. The window filter means "edges active in the window" (`LastSeen ≥ now−window`). The counters are cumulative within retention, and the UI says so ("since 14:02").
- **Phase 2:** add per-edge minute buckets, a ring of 60 holding allow, drop and would-drop counts (≈720 B per edge), so counts are truly windowed for ranges ≤ 1h. Ranges above 1h fall back to cumulative counts.

### 5.4 Memory bounds and cardinality

| Limit | Default | Env |
|---|---|---|
| Max edges (global) | 20 000 | `BLOCKY_GRAPH_MAX_EDGES` |
| Max distinct destinations per container | 1 000 | `BLOCKY_GRAPH_MAX_DEST_PER_CONTAINER` |
| Idle retention (edge evicted when `LastSeen` is older) | 24h | `BLOCKY_GRAPH_RETENTION` |
| IPs per domain node | 16 | constant |
| DNS queries recorded per dns edge | 8 | constant |

- When the per-container cap is hit, new destinations fold into that container's `o:<cid>` node, still keyed per port, so the counts stay honest. One scanner or crawler container cannot evict everyone else's edges.
- The global cap evicts by oldest `LastSeen`.
- A janitor sweeps once a minute and also drops nodes with no edges.
- When a container detaches, its node and edges are kept until retention (history matters) and marked `status: gone`.
- **Cost:** about 300 B per edge plus ports, so roughly 6–8 MB at the global cap. `Observe` is O(1) map work under the hub lock, which is the same order as `FlowCache.Add`.

### 5.5 Storage: in-memory, not SQLite

The recommendation is **in-memory only**.

- Blocky has zero persistence today.
- The binary is `CGO_ENABLED=0` static, so `mattn/go-sqlite3` is out and `modernc.org/sqlite` adds several MB.
- Per-flow inserts add write amplification for a single-host tool that is explicitly "not for production".
- The aggregate is bounded (above), so a ring or map is the right structure.

If surviving a restart becomes a requirement, the cheap step is a periodic `encoding/gob` snapshot of the edge table to `/var/lib/blocky/graph.gob` (every 60 s and on shutdown), not a database.

## 6. Transport and API

### 6.1 Polling, not SSE or WebSocket

The graph is **aggregate state**, not an event stream. Pushing deltas means client-side state sync, reconnect and resync logic, and ordering concerns, all to save a few KB every 5 s. Recommendation:

- The browser polls `GET /api/v1/graph` every 5 s, using **ETag = graph revision**. The revision counter bumps on any `Observe` or eviction, so an idle graph returns 304. Huma supports conditional requests (`huma/conditional`).
- Use gzip. A 500-edge response is about 100 KB raw and about 15 KB gzipped.
- An optional later "pulse" (edge flashes on new flow) can reuse the **existing** `/v1/tap` JSON WebSocket filtered by container. It is cosmetic only, and the graph state still comes from the poll.

This is the same choice as today's overview card, which polls an htmx fragment rather than streaming.

### 6.2 Endpoints (huma, under the `/api/v1` group the other session is adding)

**`GET /api/v1/graph`**

| Query | Default | Meaning |
|---|---|---|
| `window` | `1h` | `5m\|15m\|1h\|6h\|24h`, the same set as the dashboard range |
| `container` | all | ID prefix or name; repeatable |
| `verdict` | all | `allow\|drop\|audit`; repeatable (`audit` = would have been dropped, observe mode; Cilium naming) |
| `include_dns` | `false` | include `dns:` nodes and edges |
| `include_ip` | `true` | include unnamed `ip:` nodes |
| `limit` | `500` | max edges returned, ranked by `LastSeen` then flows. `truncated: true` when exceeded |

```json
{
  "revision": 18342,
  "generated_at": "2026-12-05T12:00:00Z",
  "window": "1h",
  "truncated": false,
  "nodes": [
    {"id": "c:3f2a9b1c0d11", "kind": "container", "label": "api", "image": "acme/api:1.4", "mode": "enforce", "status": "active"},
    {"id": "d:api.github.com", "kind": "domain", "label": "api.github.com", "ips": ["140.82.121.6"], "truncated_name": false},
    {"id": "ip:10.0.3.7", "kind": "ip", "label": "10.0.3.7", "scope": "private"},
    {"id": "dns:8.8.8.8", "kind": "dns", "label": "8.8.8.8"}
  ],
  "edges": [
    {"id": "e:c:3f2a9b1c0d11>d:api.github.com", "source": "c:3f2a9b1c0d11", "target": "d:api.github.com",
     "verdict": "allow", "first_seen": "…", "last_seen": "…",
     "ports": [{"port": 443, "proto": "tcp", "flows": 41, "allowed": 41, "dropped": 0, "audit": 0,
                "reasons": ["sni-allowed"], "last_seen": "…"}]}
  ]
}
```

**`GET /api/v1/graph/flows?container=&node=&limit=50`** is the drill-down for the side panel. It scans `FlowCache` for events matching the container and destination node, newest first. If the other session's `/api/v1/flows` grows equivalent filters, drop this endpoint and use that one.

Keep these JSON types in `internal/graph` and decoupled from `types.FlowEvent`, so a future `blocky graph` CLI command could reuse them.

## 7. UI

### 7.1 Library choice

| Option | Verdict |
|---|---|
| **Cytoscape.js + cytoscape-dagre** | **Recommended.** Canvas renderer, mature, small API, and incremental `cy.add`/`cy.remove`/`ele.data()` keyed by our stable IDs. Built-in styling by data selectors gives verdict colours without custom drawing. Dagre `rankDir: 'LR'` produces the Hubble-like "containers on the left, destinations on the right" columns. Both load from jsDelivr like htmx and uPlot (pin exact versions at implementation time; Cytoscape ≈120 KB gzipped, so confirm when pinning). Comfortable up to a couple of thousand elements on canvas, and 3.31+ has a WebGL preview for more. |
| Cytoscape.js + ELK (elkjs) | Better layered layout (port-aware edges, fewer crossings) but about an order of magnitude bigger than dagre, and best run in a Web Worker. Keep it as an upgrade path if dagre output gets ugly at high fan-out. |
| D3-force | Low-level: we would hand-write rendering, hit-testing, zoom and labels. Force layout gives a non-deterministic hairball for bipartite graphs and jumps between polls. Not worth it. |
| vis-network | Physics-first, heavy, and its maintenance history is patchy. No advantage over Cytoscape here. |

### 7.2 Layout strategy (Hubble-inspired)

- **Default "all containers" view:** dagre LR, so containers form rank 0 and destinations rank 1. Destination nodes are grouped visually by kind via compound parent nodes (`Domains`, `IPs (private)`, `IPs (public)`, `DNS`), much as Hubble groups "world".
- **Focus mode** (click a container, or pick one in the filter): show that container's ego graph only, using `concentric` or dagre with that container as root. This is the main mode on busy hosts.
- **Re-layout only when the set of node IDs changes.** For counter-only updates, change data and styles in place, so positions never jump. Run the layout with `animate: false` and `fit` only on first load.
- **Cap rendering at about 1 500 elements.** Above that, show a banner ("narrow by container or window") using the API's `truncated` flag.

### 7.3 Visual encoding

- **Nodes:** containers are rounded rectangles labelled with name and image, with a mode badge (`observe`/`enforce`). Domains are pills. IPs are mono-font pills (private vs public tint). DNS nodes are small circles.
- **Edges:** colour encodes verdict (green allow, red drop, amber mixed, dashed red-outline would-drop). Width is log(flows). The label shows ports (`443/tcp · 80/tcp`) and appears on hover or zoom > 1.
- **Theme:** read the existing CSS custom properties through `getComputedStyle`, as `app.js` does, and rebuild the Cytoscape stylesheet on theme toggle.

### 7.4 Page sketch: `/map`, a new sidebar item "Map" under *Monitor*

```
┌ Map ───────────────────────────────────── [5m 15m 1h 6h 24h] ┐
│ Container [all ▾]  Verdict [✓allow ✓drop ✓audit]            │
│ [ ] DNS  [✓] IP-only   Layout [overview|focus]   ⟳ 5s  ⏸     │
├──────────────────────────────────────────────┬───────────────┤
│                                              │ Edge detail   │
│  ┌──────────┐ 443/tcp  ( api.github.com )    │ api → github  │
│  │ api      │────────▶ ( pypi.org )          │ 443/tcp 41 ✓  │
│  │ observe  │ ─ ─ ─ ─▶ ( evil.example ) ⚠    │ first 14:02   │
│  └──────────┘          [ 10.0.3.7 ]          │ last  14:31   │
│  ┌──────────┐ 5432/tcp ↗                     │ reasons: sni- │
│  │ worker   │━━━━━━━━▶ [ 52.1.2.3 ] ✗        │ allowed       │
│  └──────────┘                                │ ─ recent flows│
│                                              │ 14:31 …:51234 │
└──────────────────────────────────────────────┴───────────────┘
```

- The time range reuses the header range buttons (`?range=`) for consistency with other pages.
- Clicking a node highlights its neighbourhood and dims the rest. Clicking an edge opens the side panel (from `/api/v1/graph/flows`). Double-clicking a container enters focus mode.
- Filters are client state mirrored in the URL query string, so views are linkable.
- **Implementation:** `views/map.templ` holds the chrome and filter form and contains the `<script>` tags for cytoscape and dagre, so they do not load on other pages. `static/map.js` (about 250 lines, no bundler) handles fetching with ETag, diffing elements, styling and the side panel.

## 8. Performance limits (expected)

| Dimension | Limit | Basis |
|---|---|---|
| Ingest | Bounded by the ringbuf and hub, as today; `Observe` adds about 1 µs per event | Map lookups under the existing hub lock |
| New flows per second | Low thousands sustained before ringbuf loss (256 KiB ≈ 4k events of headroom) | Unchanged by this work |
| Graph memory | ≤ about 8 MB at 20k edges | §5.4 |
| API response | ≤ 500 edges by default, about 15 KB gzipped; 304 when idle | §6.1 |
| Browser | Smooth up to about 1 500 elements (canvas); layout 50–300 ms for dagre at a few hundred nodes, run only on topology change | Cytoscape/dagre characteristics; verify with a synthetic 1k-edge fixture |
| Accuracy | "Dropped" counts distinct flows (not retries) until phase-2 ct counters land. Names are capped at 31 bytes. IPv4 only. | §2 gaps |

## 9. Phased plan

### Phase 1: one PR, userspace only, works with today's kernel data

1. `internal/graph`: `Graph{Observe, Snapshot(filter), Sweep}`, node and edge model, caps, janitor. Table tests cover: identity resolution (SNI vs DNS-derived vs IP vs dns:53), per-container overflow into `o:`, global eviction, retention sweep, window filter, revision bumps.
2. Hook: in `tap.Hub.publish`, call `graph.Observe(ev)`. Wire it in `daemon.go` via `do`, and add the 3 env vars to `config.go`.
3. API: `GET /api/v1/graph` (with ETag/304) and `GET /api/v1/graph/flows`, registered with huma next to whatever `/api/v1` group lands. If that PR has not merged, register on the same engine and rebase. Add handler tests with `humatest`.
4. UI: `views/map.templ`, a sidebar entry, `static/map.js`, and Cytoscape + dagre from jsDelivr (pinned). Extend `render_test.go` to check the page renders, and add one `e2e` chromedp test asserting that a container node and a domain edge appear after a curl.
5. Docs: one README row per new endpoint and env var, plus a screenshot.

Estimated size: about 900–1 100 LOC including tests. No BPF regeneration.

### Phase 2: eBPF accuracy (separate PR)

- TTL in `dns_resolved_event_t`, then a TTL-aware cache with min-TTL and keep-while-live.
- `MAX_DNS_ANSWERS` 8.
- Would-drop and name-truncated flags, so the graph shows observe violations.
- Ct `packets`/`bytes` plus a refreshed `last_seen`, and a userspace ct poller feeding `PortStat.Packets/Bytes`, so blocked attempts count retries.
- Per-edge minute buckets for true windowed counts.

### Phase 3: nice-to-have

- Container → container edges (reconciler indexes container IPs from Docker inspect).
- Live pulse over `/v1/tap`.
- ELK layout if dagre struggles.
- Gob snapshot for restart persistence.
- "Generate labels from graph": turn observed allowed domains and ports into a suggested `blocky.allowed-https-domains` / `blocky.allowed-ports` label set. This is the natural payoff of observe mode.

## 10. Decisions

- `/api/v1` is settled: the graph endpoints are huma operations in the same group, behind the same auth and cross-origin middleware.
- Container → container edges are in phase 1.
- Page name: "Map".
