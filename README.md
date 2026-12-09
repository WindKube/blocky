<h1 align="center">Blocky</h1>

<p align="center">
  <b>Per-container egress firewall for Docker.</b><br/>
  eBPF-enforced, label-driven, TLS-SNI aware.
</p>

<p align="center">
  <a href="LICENSE"><img alt="License" src="https://img.shields.io/badge/license-Apache%202.0-blue.svg"></a>
  <img alt="Go" src="https://img.shields.io/badge/go-1.26-00ADD8?logo=go&logoColor=white">
  <img alt="Platform" src="https://img.shields.io/badge/platform-linux-lightgrey">
  <img alt="Status" src="https://img.shields.io/badge/status-experimental-orange">
</p>

<p align="center">
  <img src="docs/screenshots/dashboard.png" alt="Blocky dashboard" width="820"/>
</p>

> [!IMPORTANT]
> Blocky was developed with substantial AI assistance and is offered as-is for
> experimentation. **Do not run it in production.**

---

## Overview

Blocky locks down what your Docker containers are allowed to reach on the
network, without modifying the workload, terminating TLS, or routing traffic
through a userspace proxy. An eBPF program is attached to each container's
host-side veth and decides — per flow, in-kernel — whether the packet may
leave the host.

Policy is expressed through Docker labels, a YAML file, the REST API, or the dashboard
(see [Policy sources](#policy-sources)). The model is inspired by
Cilium's FQDN policy, scaled down to fit a single-host Docker workflow.

Typical use cases:

- Running third-party container images you don't fully trust.
- Auditing the egress footprint of a service before tightening its policy.
- Hardening CI runners, build agents, or sandboxed tooling.

## Features

- **Simple policy.** No sidecars, no daemon-set, no DSL: three Docker labels, or the same fields in a YAML file or the dashboard.
- **Name allow- and deny-lists** on the TLS SNI (tcp/443, no TLS termination) and the HTTP Host (tcp/80).
- **L4 port allow-listing** for everything else.
- **Observe-only mode** for discovery before lockdown.
- **In-kernel enforcement** via TCX (Linux ≥ 6.6), CO-RE compiled.
- **Live dashboard and WebSocket tap** of every new outbound flow, per container.
- **DNS-aware events** — SNI, HTTP Host and DNS QNAME share a single event stream, each flow tagged with where its name came from.
- **Connection map** — per container, the domains, IPs, resolvers and other containers it reached, on which ports, allowed or dropped.
- **Traffic history** — kept on disk for 7 days: each container's page charts its allowed, blocked and observed flows and lists every domain and IP it reached (and every peer that connected to it, recorded but never blocked), with first/last seen and the rule that matched; the Destinations view shows the same across containers, down to one domain's ports, addresses and containers.

## How it works

Blocky watches the Docker event stream. For each container labelled
`blocky.enabled=true`, or named by a policy in the YAML file or dashboard
(and, with `BLOCKY_SCOPE=all` or `selected`, other containers observe-only,
see [Scope](#scope)):

1. The reconciler resolves the host-side end of each of the container's veth
   pairs (one per network, also after `docker network connect`).
2. A CO-RE eBPF program is attached to the veth with TCX.
3. The program parses the TLS ClientHello on tcp/443 to extract SNI (and the
   first HTTP request on tcp/80 to extract its Host), falls
   back to the port allow-list for other traffic, and consults a
   connection-tracking map so only the first packet of each flow incurs full
   inspection.
4. Verdicts are emitted to userspace via a BPF ring buffer and surfaced over
   the HTTP and WebSocket API, and on the bundled dashboard.
5. A second program on the other direction of the same veth lets replies to
   exposed ports through, reports new inbound connections (observe-only) and
   reads DNS answers for the IP-to-name cache.

## Requirements

- Linux kernel ≥ 6.6 (TCX links; the program also needs `bpf_loop`, 5.17). CI runs the BPF tests on 6.6, 6.12, 6.18 and the latest stable kernel.
- BTF available at `/sys/kernel/btf/vmlinux` at runtime (CO-RE relocations).
- Build toolchain: `clang`, `libbpf-dev` — installed by `task install:prereqs`.
  `vmlinux.h` is vendored per-arch under `internal/bpf/headers/`, refreshed
  with `task refresh:vmlinux`.
- Runtime capabilities: `CAP_BPF`, `CAP_NET_ADMIN`, `CAP_SYS_ADMIN`.

## Quick start

```sh
# One-time: install build prerequisites.
task install:prereqs

# Generate BPF bindings, templ, and tailwind output.
task gen

# Build the binary.
task build

# Start the daemon.
sudo BLOCKY_LOG_FORMAT=console ./blocky run

# In a separate shell, follow live verdicts...
./blocky tap --format pretty

# ...or open the dashboard.
open http://localhost:8080/
```

### Running in Docker

```sh
# Build the image and start the daemon. vmlinux.h is vendored, so the build
# is self-contained — no host BTF is read at build time.
docker compose up -d --build
```

The compose file runs with `network_mode: host`, `pid: host`, and
`privileged: true` so the daemon can attach BPF programs to other
containers' host-side veths. The Docker socket, `/sys/kernel/btf`, and
`/sys/fs/bpf` are bind-mounted in. See `compose.yaml` for the explicit
capability list if you want to drop `privileged`.

## Labels

`blocky.enabled=true` is the opt-in marker. Without it (and without a policy
from another source), the container is ignored entirely — no BPF attach, no
dashboard entry, no events — unless `BLOCKY_SCOPE` is `all` or `selected`.
The rule labels
compose independently on top of `enabled`.

| Label                            | Description                                                                                                                  |
| -------------------------------- | ---------------------------------------------------------------------------------------------------------------------------- |
| `blocky.enabled`                 | Required opt-in. Accepts `true`, `1`, `yes`, `on` (case-insensitive). Anything else means the container is not managed.      |
| `blocky.allowed-https-domains`   | Name allow-list, matched on the TLS SNI of tcp/443 and the HTTP Host of tcp/80. Comma-separated names; `*.example.com` matches `example.com` and every name under it. Max 16 entries, each ≤ 31 bytes. |
| `blocky.allowed-ports`           | L4 destination-port allow-list. Comma-separated. Max 16 ports. **53 and 443 must be listed explicitly if needed.**            |
| `blocky.allowed-cidrs`           | Destination allow-list: comma-separated IPv4 addresses (a /32) or CIDR ranges. Any flow to them passes, whatever the port or SNI. Max 64. |
| `blocky.denied-https-domains`    | Name deny-list (SNI and HTTP Host), same syntax as `allowed-https-domains`. Max 16.                                          |
| `blocky.denied-ports`            | Destination ports dropped (tcp and udp), whatever the allow rules say. Max 16.                                               |
| `blocky.denied-cidrs`            | IPv4 addresses or ranges dropped, whatever the allow rules say. Max 64.                                                      |
| `blocky.ignore`                  | With `BLOCKY_SCOPE=all` or `selected`, don't observe this container. Never exempts it from a policy.                         |
| `blocky.observe`                 | With `BLOCKY_SCOPE=selected`, observe this container (never blocked or paused). Not a policy: it doesn't enroll it.          |

### Policy modes

Assumes `blocky.enabled=true`. Without it, the row does not exist as far as
blocky is concerned.

| `allowed-https-domains` | `allowed-ports` | Behaviour                                                                                                                        |
| ----------------------- | --------------- | -------------------------------------------------------------------------------------------------------------------------------- |
| absent                  | absent          | **Observe-only.** BPF attached, every flow allowed, every flow emitted. Use this to see what a container does before locking it down. |
| set                     | absent          | **Legacy mode.** DNS (udp+tcp/53) to the container's resolvers exempt; tcp/443 must match SNI, tcp/80 must match the HTTP Host; everything else dropped. |
| absent                  | set             | **Port-only mode.** Port in list ⇒ allowed (any payload); not in list ⇒ dropped. No SNI parsing.                                 |
| set                     | set             | Port allow-list gates first. On tcp/443 the SNI, on tcp/80 the HTTP Host must also match. Other allowed ports pass without L7 inspection. |

`allowed-cidrs` is added to any of these (like Cilium's `toCIDR` without
`toPorts`): a flow to a listed range passes on any port, with no SNI check,
reason `cidr-allowed`; everything else goes through the table above. CIDRs
alone are legacy mode without names: DNS to the resolvers and the listed
ranges pass, nothing else (not even tcp/443). Ranges must have zero host bits
(`10.0.0.0/8`, not `10.0.0.1/8`); `0.0.0.0/0` is refused, since allowing
everything is what no policy does; IPv6 is refused until IPv6 is filtered.
To carve a hole in an allowed range, deny the smaller range (`denied-cidrs`).

In legacy mode, port 53 is allowed only to the container's own DNS servers,
read from its `/etc/resolv.conf` when blocky first sees it and remembered in
`$BLOCKY_DATA_DIR` until the container is removed (for Docker's
embedded DNS at `127.0.0.11`, the upstreams on its `# ExtServers:` line,
written by Docker 25+). Port 53 to anything else is dropped with reason
`dns-blocked`. With `allowed-ports`, listing 53 still allows it to any IP.

Rules are IPv4-only. Except in observe-only mode, a container's IPv6 traffic
(and anything else that is neither IPv4 nor ARP) is dropped; IPv6 TCP/UDP
shows up with reason `ipv6-blocked`.

For any container under one of the policy modes above, the tap emits one
event per **new** outbound flow. Subsequent packets of an established flow
are short-circuited by the connection-tracking map and don't re-emit.

### Deny rules and wildcards

The `denied-*` lists drop what they match before any allow rule is looked
at, whatever the prefix length or wildcard: `allowed-https-domains:
*.github.com` with `denied-https-domains: gist.github.com` allows
`api.github.com` and drops `gist.github.com` (reason `sni-denied`). Deny rules
are enforced on observe policies too, and a policy with only deny rules
observes everything else. A denied port or range drops the flow on any port
or protocol (`port-denied`, `cidr-denied`), DNS to the resolvers included.

Names are matched on the TLS SNI of tcp/443 and the HTTP Host of tcp/80
(see [Plain HTTP](#plain-http)), so a denied name is enforced on those flows
when they carry one; a flow without a ClientHello or request the kernel can
read keeps the verdict of the port and CIDR rules. A wildcard `*.example.com`
matches the apex and any name ending in `.example.com`, never
`badexample.com`. SNIs longer than 31 bytes are matched by their last 32
bytes: suffix rules (allow and deny) still apply to them, exact names never
match, and the flow shows the name as `…` plus that tail.

### Plain HTTP

On tcp/80 the name is read from the first request of the connection, the way
the SNI is read from the ClientHello on tcp/443, and goes through the same
allow, deny and wildcard rules (reasons `host-allowed`, `host-blocked`,
`host-denied`). It is the authority of an absolute-form target
(`GET http://example.com/ HTTP/1.1`, which a server must prefer over Host) or
of a `CONNECT example.com:443`, else the first `Host` header, with its port
and any `user@` dropped and lowercased. Names longer than 31 bytes are
matched by their tail as for the SNI.

Limits, all by design of a single-packet, in-kernel check:

- Only the first TCP segment is read, and only its first 1024 bytes: a
  request whose name is in a later segment (a client that writes the headers
  in pieces) or past 1024 bytes (a very long URL before `Host`) is dropped
  with `http-parse-failed` when the name must match, like a ClientHello the
  kernel can't read. curl, browsers and the common HTTP libraries send the
  request line and `Host` in the first segment.
- Anything else on tcp/80 (HTTP/2 with prior knowledge, which carries no
  `Host` line, TLS, other protocols, a `Host` with an IPv6 literal or bytes
  outside printable ASCII) is `http-parse-failed` too.
- Only the first request is checked: later requests on a keep-alive
  connection reuse its verdict, and could name another virtual host on the
  same server. As with the SNI, the name is what the client says: a client
  that wants to can send an allowed name to any address. Name rules keep an
  honest client in line; against a hostile one, pair them with
  `allowed-cidrs`/`denied-cidrs`.
- Only tcp/80 is inspected; HTTP on another allowed port passes by its port.
- Like tcp/443, an enforced policy change cuts open tcp/80 connections that
  are name-checked (the next segment isn't a request start).
- A legacy-mode policy (names, no port list) now also lets HTTP to an allowed
  name through, as it does HTTPS. List ports (without 80) to keep plain HTTP
  out.

Live traffic and the container page's history show where each flow's
name came from (for history, the destination's latest flow): `sni`, `host` (the HTTP
request), or `dns`. A `dns` name is either the question of a DNS query, or,
for a flow the kernel saw no name in, the name the container last resolved
the destination IP to; that one is only a label, domain rules never matched
it. The tap and API carry it as `name_source` (`sni`, `http-host`,
`dns-query`, `dns-answer`).

## Policy sources

A policy targets one container by name and has the same rule fields as the
labels, plus `observe` (not available as a label): when true the rules are
not enforced, and the dashboard shows which flows they would block. It can
come from:

| Source        | How                                                                 | Editable in the dashboard |
| ------------- | ------------------------------------------------------------------- | ------------------------- |
| Docker labels | the labels above                                                    | no                        |
| YAML file     | `blocky run --config FILE` or `BLOCKY_CONFIG_FILE`; re-read every 2s | no                        |
| REST API      | `/api/v1/policies` (see [HTTP API](#http-api)); stored in `$BLOCKY_DATA_DIR/api-policies.json` | yes, unless `BLOCKY_LOCK_API_OBJECTS` is on |
| Dashboard     | Rules page; stored in `$BLOCKY_DATA_DIR/ui-policies.json`           | yes                       |

The Rules page form has the three allow lists, the three deny lists and a
default action: **deny** everything not allowed (enforce) or **allow**
everything not denied and report what the allow lists would block
(`observe`). A policy with no allow entries only observes, but still drops what
it denies.

```yaml
containers:
  - container: web
    allowed-https-domains: [www.google.com]
    allowed-ports: [53, 443]
    allowed-cidrs: [10.0.0.0/8, 192.168.1.10]
    denied-cidrs: [10.0.5.0/24]
  - container: scraper   # no rules: observe-only
  - container: api
    allowed-https-domains: [api.github.com]
    observe: true        # rules shown, not enforced
```

If two sources define the same container name, the whole policy from the
highest one wins: **Docker labels › YAML file › API › dashboard**. Fields are never
merged; the losing policies are shown as shadowed on the Rules page. An
invalid label policy never hides a valid one from the file or dashboard: the
next valid source applies instead. The
dashboard and the API refuse to create a policy for a name another source
already defines. Docker label and YAML policies are read-only in both. The
dashboard can edit API policies (they stay API policies) unless
`BLOCKY_LOCK_API_OBJECTS` is on, in which case they are shown as managed by
infrastructure as code. Updating a dashboard policy through the API moves it
to the API.

### Allow and block from live traffic

On the Live traffic page each row has a control for its destination: the TLS
SNI name for HTTPS, the Host for HTTP, the destination port and IP for
anything else (an HTTPS or HTTP flow without a name included), and both the queried name and port 53 for DNS.
Allowing an IP adds it as a /32 CIDR rule, for every port; flows with a name
get no IP control, since a name rule covers every IP the name resolves to. The control shows whether the
container's policy allows it (`allowed`, `blocked`, `would block` in observe
mode, `denied`, `no rules`); **+** allows it and **−** blocks it, as a
dashboard edit (`ui`) through the same rules as the Rules page:

- A container with no policy gets a new dashboard policy in observe mode, as
  does a rule added to an observe-only policy: allowing one destination never
  starts blocking the others. Switch to enforce on the Rules page.
- Allowing a name on a policy with a port list also adds 443 (80 for a name
  from an HTTP row). Ports can't be
  added to a DNS+HTTPS (domains-only) policy here, since a port list must name
  53 and 443 too. Allowing something denied removes its deny entry first;
  one denied only by a broader entry (a wildcard, a range, its port) is
  refused.
- Blocking removes the destination from the allow-list when the enforced
  policy then drops it; otherwise (observe mode, or allowed by a broader rule)
  it adds a deny entry: the name, the address as a /32, or the port.
- Policies from labels, the YAML file, or locked API policies show disabled
  controls saying where to change them; no shadowed dashboard policy is created.
- Changing an enforced policy asks for confirmation, since it cuts the
  container's open HTTPS (and name-checked HTTP) connections. Each change can be undone from the
  notice it shows, unless the policy changed again since, and is logged with
  the admin user and client address. New rows wait while the pointer is over
  the table, so a button never moves under the cursor.

The YAML file and the dashboard are validated as a whole: an invalid entry
(bad hostname or port, duplicate name, or a malformed `*.` wildcard) rejects the edit and the previous policies stay
in force. An invalid file at startup stops the daemon.
Write the YAML file atomically (write a temporary file, then `mv` it over the
old one): blocky may read it mid-write. A file with neither a `containers:`
nor an `exclusions:` list is taken for an unfinished write and ignored; use
`containers: []` to remove every file policy.

A policy change is swapped into the kernel atomically: every packet sees either
the old or the new policy, never a mix. Verdicts cached under the old policy
are dropped, so the container's open connections are judged again; open tcp/443
connections can't be re-checked mid-stream (no ClientHello) and are cut, and
clients reconnect under the new policy. A container whose policy can't be
applied (an invalid label with no valid policy from another source, or a
failed BPF map write) is **quarantined**: all its traffic but ARP is dropped with
reason `quarantined` until the policy is fixed. A container with a policy that
blocky can't attach to at all (no host-side veth: `--network host`, a
macvlan, ipvlan or overlay network (Swarm or attachable overlay: the veth's
peer is in the overlay's namespace, not the host's), or `--network container:...`, which shares another
container's veth) is **paused** (`docker pause`, status `paused:*`) instead of running unfiltered;
blocky unpauses it once the policy is removed, also across daemon restarts
(it remembers which containers it paused in `$BLOCKY_DATA_DIR`). `--network none` containers are
left alone (`skipped:no-network`).

A policy restricts the connections a container opens. Connections opened *to*
one of its exposed ports (`EXPOSE` in the image, `--expose`, compose `expose:`,
or a published `-p` port) are not filtered, and neither are the container's
replies on them. A server on a port that isn't exposed can't answer under a
policy: expose it. Only the port is checked, not the peer (a neighbour can
spoof any source address), so treat an exposed UDP port as a way out to
whoever can send to it. At most 64 exposed ports (port ranges count each port)
can be filtered this way; a container with more is quarantined.

Connections into a container are recorded, never blocked: each new inbound
TCP connection (SYN) or UDP flow on any port is reported as an `ingress` flow
from the peer's address to the container's port, on live traffic (Direction
column and filter), in Top destinations and in the traffic history. Ingress
is reported for every attached container, enforced, observed or quarantined.
A UDP flow to a port that isn't exposed is reported per packet until the
container answers. Exclusions apply to the peer's address and the
container's port, so `10.0.0.0/8` also hides connections from that range.

Stopping, restarting or crashing the daemon does not lift any policy: the
programs, the policy maps and the connection-tracking map are pinned under
`BLOCKY_BPF_PIN_DIR` and stay attached; flows are just not reported while it is
down. On start blocky adopts them and detaches those whose container is gone;
an unchanged policy is not rewritten, so open connections keep their verdicts
(including tcp/443 flows a rewrite would cut).
`blocky cleanup` (with the daemon stopped) removes everything. An upgrade that
changes the maps' layout, or a new `BLOCKY_CT_MAP_SIZE`, starts with empty maps,
so containers pass unfiltered until the first sync re-applies their policies.

### Exclusions

Exclusions keep noise out of what blocky collects: an excluded flow is not in
live traffic, `/api/v1/flows`, the stats, the DNS view or the map. They are
observability only: an excluded flow is allowed or blocked exactly as the
policy says. Each matches one of

- an IPv4 address or CIDR range: `192.168.0.0/16`, `10.0.0.5`,
- a destination port or range, optionally per protocol: `53`, `8000-9000/tcp`,
- a domain (the SNI or DNS name of the flow): `example.com`, or
  `*.example.com` for its subdomains (not `example.com` itself),

for every container or, with `container:`, for one. Blocked flows stay visible
unless `hide-blocked` is set: a blocked connection is usually a signal worth
seeing (a misconfigured policy or something trying to get out), and hiding it
should be a deliberate choice. IP and port exclusions for every container are
applied in the kernel, so their events never take ring-buffer space; domain
and per-container exclusions are applied when the event reaches userspace.
Adding one removes what was already collected and matches it. The Rules page
lists them with how many flows each hid since the daemon started.

```yaml
exclusions:
  - match: 192.168.0.0/16
  - match: 8000-9000/tcp
    hide-blocked: true
  - match: "*.internal.example.com"
    container: web
```

They come from the YAML file (`exclusions:`, re-read like `containers:`),
`/api/v1/exclusions` (`$BLOCKY_DATA_DIR/api-exclusions.json`) and the
dashboard (the Rules page, or ⊘ on a live traffic row;
`$BLOCKY_DATA_DIR/ui-exclusions.json`), with the same precedence and
ownership as policies. An exclusion is identified by its match and container.
At most 256 are in effect. The kernel's parsers keep names up to 31
characters, so a domain exclusion can't match a longer one.

### Traffic history

Live traffic and the map only hold recent flows in memory. The traffic
history keeps each container's past traffic in `$BLOCKY_DATA_DIR/history.db`
(SQLite), across restarts: flows per minute for the last two hours and per
hour for `BLOCKY_HISTORY_RETENTION` (default 7 days), split into allowed,
blocked and observed (flows of an observe-mode container, and ingress), and
one row per destination (domain or IP, port, protocol, direction) with first
and last seen. For ingress the destination is the peer's address and the
port the container's own: the page calls it a peer. It stores counts, not single flows, so its size depends on how many
destinations containers reach, not on how much traffic they send; a
container's destinations beyond `BLOCKY_HISTORY_MAX_DEST_PER_CONTAINER` are
counted as one "other destinations" row. Excluded traffic is never recorded,
and adding an exclusion removes what it matches from the history as well.
The history is keyed by container name, so a recreated container keeps it.
Click a container on the Containers page for its history (allow or block a
destination from there as from live traffic); the Destinations page lists
every destination across containers, and selecting one (or a name in Top
destinations) shows its traffic over time, unique containers, ports,
addresses and the containers reaching it.
If the file can't be opened, blocky logs an error and runs without history.

### Scope

`BLOCKY_SCOPE` picks which containers blocky watches:

- `labeled` (default): only containers with a policy, from a
  `blocky.enabled` label or any other source.
- `all`: every running container. One without a policy is attached
  observe-only (status `observed`): its traffic shows up in live traffic,
  stats and DNS, and is never blocked. Create a dashboard or API policy for
  it, or allow a destination from its live traffic (which creates an
  observe-mode dashboard policy), to start managing it. Label policies work
  as in `labeled`. Blocky's own container and containers labelled
  `blocky.ignore=true` are skipped. An observed container blocky can't attach
  to (host network, macvlan, `container:` netns, ...) is never paused: it is
  listed as not observable (`unobservable:<reason>`).
- `selected`: like `all`, but only for the containers you pick; every other
  container without a policy is left alone, as in `labeled`. A container is
  selected by the label `blocky.observe=true`, or by name in
  `BLOCKY_OBSERVE` (comma-separated) or `settings.observe` in the YAML file,
  which needs no change to the watched container. A name in the list wins
  over `blocky.ignore=true`; the label doesn't. Selected containers get the
  observe-only treatment of `all`: never blocked, quarantined or paused, and
  `unobservable:<reason>` when blocky can't attach (retried on the next
  Docker event or config change).

Selection never enrolls a container. A selected container that also has a
policy (a `blocky.enabled` label, a YAML entry, an API or dashboard policy,
including an empty observe-only one) is managed like any other policy
container: enforced and fail-closed, so it is paused when blocky can't
attach and quarantined when the policy is invalid. Delete the policy and it
goes back to observed. To watch a container without any risk of pausing it,
select it and give it no policy.

```yaml
settings:
  scope: selected
  observe: [atlantis]
```

`BLOCKY_OBSERVE` (or `observe:`) with a scope other than `selected` is a
startup error.

Scope `all` (and `selected`, for the selected containers) costs one TC program per container veth, each packet one hash
lookup more, and observed traffic shares blocky's limits with enforced
traffic: at most 4096 attached interfaces (`policy_meta`; once observed
containers fill it, a container given a policy is paused), one
connection-tracking entry per observed flow (raise `BLOCKY_CT_MAP_SIZE`, or
busy observed containers evict enforced flows, see ¹ below), one 256 KiB
event ring buffer (events beyond it are lost under bursts), and the same
`BLOCKY_FLOW_CACHE_SIZE` history and `BLOCKY_DNS_CACHE_PER_CONTAINER`
entries per container.

Blocky attaches from Docker events, so a container's first packets after
`start` leave before the filter is in place. If the Docker event stream breaks
(a Docker restart), blocky lists the running containers again on reconnect and
detaches the ones that are gone.

## Examples

```sh
# Observe-only: BPF attached, nothing dropped, every flow visible in the UI.
docker run --rm \
  --label blocky.enabled=true \
  --dns=8.8.8.8 alpine/curl -sSf https://anything.example.com
```

```sh
# SNI allow-list only (legacy mode).
docker run --rm \
  --label blocky.enabled=true \
  --label blocky.allowed-https-domains=www.google.com \
  alpine/curl -sSf https://www.google.com   # succeeds

docker run --rm \
  --label blocky.enabled=true \
  --label blocky.allowed-https-domains=www.google.com \
  alpine/curl -sSf https://www.bing.com     # fails (SNI mismatch)
```

```sh
# Port-only allow-list — any HTTPS site reachable, no SNI inspection.
docker run --rm \
  --label blocky.enabled=true \
  --label blocky.allowed-ports=53,443 \
  --dns=8.8.8.8 alpine/curl -sSf https://www.bing.com
```

```sh
# Combined: ports gate everything; SNI also restricts tcp/443.
docker run --rm \
  --label blocky.enabled=true \
  --label blocky.allowed-ports=53,443 \
  --label blocky.allowed-https-domains=www.google.com \
  --dns=8.8.8.8 alpine/curl -sSf https://www.google.com   # succeeds

docker run --rm \
  --label blocky.enabled=true \
  --label blocky.allowed-ports=53,443 \
  --label blocky.allowed-https-domains=www.google.com \
  --dns=8.8.8.8 alpine/curl -sSf https://www.bing.com     # fails (SNI mismatch)
```

## CLI

```
blocky run        Start the daemon.
blocky tap        Stream live flow events from a running daemon.
blocky cleanup    Detach the BPF programs a stopped daemon left attached.
blocky version    Print build information.
```

Run `blocky <command> --help` for flags.

## HTTP API

The daemon listens on `BLOCKY_API_ADDR` (default `127.0.0.1:8080`) and serves
the REST API, the WebSocket tap, and the dashboard. To reach it from other
hosts, set e.g. `0.0.0.0:8080` and configure an admin user: without one,
anyone who can reach the port reads every flow and edits policies (blocky
logs a warning). WebSocket handshakes from a browser page on another origin
are refused.

The REST API is versioned under `/api/v1`. Its OpenAPI description is served
at `/api/v1/openapi.json` (docs at `/api/v1/docs`) and committed as
[`docs/openapi.yaml`](docs/openapi.yaml). The old `/v1/...` paths still work.

| Method | Path                         | Description                                                              |
| ------ | ---------------------------- | ------------------------------------------------------------------------ |
| GET    | `/api/v1/health`             | Health probe; never needs credentials.                                   |
| GET    | `/api/v1/policies`           | Policies from every source, with `origin`, `active`, `read_only`, `locked`. |
| POST   | `/api/v1/policies`           | Create; 409 if any source defines the name.                              |
| GET    | `/api/v1/policies/{name}`    | Policy in effect (or `?origin=` a given source's); 404 if none.          |
| PUT    | `/api/v1/policies/{name}`    | Idempotent create (201) or replace (200); 409 for label/YAML policies.   |
| DELETE | `/api/v1/policies/{name}`    | 204; 404 if none; 409 for label/YAML policies.                           |
| GET    | `/api/v1/exclusions[/{id}]`  | Exclusions from every source, with `origin`, `read_only`, `locked` and `hits`. |
| POST   | `/api/v1/exclusions`         | Create; 409 if any source holds the same match and container.            |
| PUT    | `/api/v1/exclusions/{id}`    | Replace (a new match or container gives a new `id`); 409 for YAML ones.  |
| DELETE | `/api/v1/exclusions/{id}`    | 204; 404 if none; 409 for YAML ones.                                     |
| GET    | `/api/v1/containers[/{id}]`  | Known containers, their policy and status.                               |
| GET    | `/api/v1/flows`              | Recent flow events.                                                      |
| GET    | `/api/v1/stats?window=1h`    | Counts, top destinations and per-container verdicts (the overview).      |
| GET    | `/api/v1/dns/cache`          | IP→name mappings learned from DNS.                                       |
| GET    | `/api/v1/graph`              | Connection graph (the Map page). `window=`, `container=`, `verdict=allow\|drop`, `include_dns=`, `include_ip=`, `limit=`; ETag. |
| GET    | `/api/v1/graph/flows`        | Recent flows behind a graph edge: `container=`, `node=`.                 |
| GET    | `/api/v1/containers/{id}/history` | A container's flows per minute (`range=1h`) or hour (`24h`, `7d`), allowed/blocked/observed; `direction=`. |
| GET    | `/api/v1/containers/{id}/destinations` | Domains and IPs it reached: port, protocol, direction, first/last seen, counts, verdict, matching rule; `range=`, `search=`, `direction=`. |
| GET    | `/api/v1/destinations`       | The same across containers, with a container count; `range=`, `search=`, `direction=`. |
| GET    | `/api/v1/destinations/{host}/stats` | One domain's or IP's flows over time, unique containers, ports, addresses and containers. |
| GET    | `/api/v1/settings`           | `auth_enabled`, `lock_api_objects` and limits.                           |
| POST   | `/api/v1/auth/token`         | Bearer token for the admin user.                                         |
| GET    | `/api/v1/tap`                | WebSocket; per-flow events. Query params: `container=`, `verdict=allow\|drop`. |

The container name is the policy's ID. Invalid policies get 422.

### Authentication

By default nothing needs credentials. Set an admin user to protect the API
and the dashboard:

```sh
BLOCKY_ADMIN_USERNAME=admin
BLOCKY_ADMIN_PASSWORD_HASH='$2y$10$...'   # htpasswd -nbBC 10 "" 'secret' | cut -d: -f2
# or BLOCKY_ADMIN_PASSWORD=secret
```

API clients send HTTP Basic credentials, or `Authorization: Bearer <token>`
with the token from `POST /api/v1/auth/token`. The token is derived from the
credentials and a random key blocky keeps in `$BLOCKY_DATA_DIR/api-token.key`:
it doesn't expire, and changing the password or deleting that file revokes
it. The dashboard asks for a login and keeps the token in an HttpOnly cookie.
`blocky tap` uses `--token`/`$BLOCKY_API_TOKEN`, or else `BLOCKY_ADMIN_USERNAME`
and the plain `BLOCKY_ADMIN_PASSWORD`; with only a password hash set, pass the
token. The password is never logged or shown.

Tap events carry a single `name` field that holds the TLS SNI (for tcp/443),
the HTTP Host (for tcp/80) or the DNS QNAME (for udp/53) — so `blocky tap`
shows both what was resolved and what was connected to for the same
container. `name_source` says which one it is (see [Plain HTTP](#plain-http)).

<p align="center">
  <img src="docs/screenshots/live-traffic.png" alt="Live traffic view" width="820"/>
</p>

<p align="center">
  <img src="docs/screenshots/dns.png" alt="DNS view" width="820"/>
</p>

The Map page draws `GET /api/v1/graph`: containers on the left, what they
reached on the right (domains, IPs, other blocky containers, and DNS
resolvers on demand), one edge per pair with per-port counts. Counts are
distinct flows since the edge was first seen, not packets, and the graph is
in memory only.

<p align="center">
  <img src="docs/screenshots/map.png" alt="Map view" width="820"/>
</p>

## Configuration

Daemon settings are environment variables. Policies are covered in
[Policy sources](#policy-sources).

| Variable                         | Default                       | Description                                  |
| -------------------------------- | ----------------------------- | -------------------------------------------- |
| `BLOCKY_API_ADDR`                | `127.0.0.1:8080`              | Listen address for the HTTP/WebSocket API.   |
| `BLOCKY_LOG_LEVEL`               | `info`                        | `debug`, `info`, `warn`, `error`.            |
| `BLOCKY_LOG_FORMAT`              | `json`                        | `json` or `console`.                         |
| `BLOCKY_DOCKER_HOST`             | `unix:///var/run/docker.sock` | Docker daemon endpoint.                      |
| `BLOCKY_MAX_RULES_PER_CONTAINER` | `16`                          | Cap on rules per container.                  |
| `BLOCKY_CT_MAP_SIZE`             | `16384`                       | Connection-tracking map capacity (LRU)¹.     |
| `BLOCKY_BPF_PIN_DIR`             | `/sys/fs/bpf/blocky`          | Pins that keep policies across restarts (bpffs); empty detaches on stop. |
| `BLOCKY_DNS_CACHE_PER_CONTAINER` | `1024`                        | Per-container DNS cache size.                |
| `BLOCKY_GRAPH_MAX_EDGES`         | `20000`                       | Connection map edges kept; the least recently seen go first. |
| `BLOCKY_GRAPH_MAX_DEST_PER_CONTAINER` | `1000`                   | Destinations per container; more are counted as one "other" node. |
| `BLOCKY_GRAPH_RETENTION`         | `24h`                         | Connection map edges idle this long are dropped. |
| `BLOCKY_HISTORY_MAX_DEST_PER_CONTAINER` | `1000`                 | Destinations per container in the traffic history; more are counted as one "other destinations" row. |
| `BLOCKY_CONFIG_FILE`             | unset                         | YAML policy file; `--config` overrides it.   |
| `BLOCKY_DATA_DIR`                | `/var/lib/blocky`             | Dashboard/API policies, the API token key and the traffic history. |
| `BLOCKY_SCOPE`                   | `labeled`                     | `labeled`, `all` or `selected`, see [Scope](#scope). |
| `BLOCKY_OBSERVE`                 | unset                         | Container names `selected` observes, comma-separated. |
| `BLOCKY_HISTORY_RETENTION`       | `168h`                        | How long the traffic history is kept, see [Traffic history](#traffic-history). At least `1h`. |
| `BLOCKY_LOCK_API_OBJECTS`        | `false`                       | Make API policies read-only in the dashboard. |
| `BLOCKY_ADMIN_USERNAME`          | unset                         | Admin user; enables authentication.          |
| `BLOCKY_ADMIN_PASSWORD`          | unset                         | Admin password (or use the hash below).      |
| `BLOCKY_ADMIN_PASSWORD_HASH`     | unset                         | bcrypt hash of the admin password.           |

¹ A full map evicts the least recently used flow. An evicted tcp/443
connection that is still open can't be re-judged mid-stream (no ClientHello)
and is cut with reason `tls-parse-failed` (a name-checked tcp/80 one with
`http-parse-failed`), so size it above the number of
concurrent flows on the host. A new TCP connection (SYN) is always judged
again, even if its 5-tuple has a cached verdict.

The last seven can also be set in the YAML config file; the environment wins.
They are read at startup only:

```yaml
settings:
  scope: selected
  observe: [atlantis]
  history-retention: 72h
  lock-api-objects: true
  admin:
    username: admin
    password-hash: "$2y$10$..."
```

## Building from source

The Go module is named `blocky`. To vendor it under your own path, update
`go.mod` and the `PKG` variable in `Taskfile.yaml`.

## Roadmap

Out of scope today, possibly later:

- IPv6 rules (IPv6 is dropped under a policy today).
- Name rules for traffic without a readable name (other ports, raw TCP/UDP,
  HTTP/2 cleartext, TLS without SNI) by DNS-answer correlation or a DNS
  proxy (Cilium-style).
- Multi-host mode.
- Exact matching of hostnames longer than 31 bytes (only their tail is
  matched today).

## License

Apache License 2.0. See [LICENSE](LICENSE).
