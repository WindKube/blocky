# AGENTS.md

## Build and generated code

- `*_templ.go` files are committed. The templ CLI is pinned as a `tool` in go.mod (`go tool templ`), so a Dependabot bump of `github.com/a-h/templ` needs `task gen:templ` in the same PR; stale output stops compiling (e.g. `undefined: templ.JoinURLErrs`). CI job `generated code` catches this.
- Dependabot patch/minor PRs merge only after CI passes: `dependabot-auto-merge.yml` waits for the `ci` run on the PR's head commit and then squash-merges that exact commit. If that run fails and a re-run passes, re-run the auto-merge job too.
- bpf2go output (`internal/bpf/blockybpf_*_bpfel.{go,o}`) is gitignored: run `go generate ./...` before `go build`, `go vet` or golangci-lint, or `internal/bpf` fails to type-check.
- No clang locally? For type-checking only, a gitignored `internal/bpf/blockybpf_<arch>_bpfel.go` stub declaring `blockyBPFObjects`, `loadBlockyBPFObjects` and the `blockyBPF*T` key/value structs is enough for `go build`/`go vet`/unit tests. Never commit it.
- No root and no Docker: `apt-get download clang-18 libclang-cpp18 libllvm18 libclang-common-18-dev llvm-18 llvm-18-linker-tools libclang1-18 libbpf-dev`, `dpkg -x` each into one dir, and put wrappers named `clang` (adding `-I<dir>/usr/include`) and `llvm-strip` on PATH that set `LD_LIBRARY_PATH` to its `usr/lib/<triplet>` and `usr/lib/llvm-18/lib`; `go generate ./...` then builds the real bindings.
- `blocky.c` needs clang >= 18. Debian bookworm's clang-14 fails (the Dockerfile pulls clang-18 from apt.llvm.org); Ubuntu 24.04's default apt `clang` is 18 and works.
- `internal/web/static/tailwind.css` is committed but built with the `latest` tailwind release, so it is not reproducible and CI does not drift-check it.

## Tests

- Unit tests: `go test -race ./cmd/... ./internal/...`.
- Build tags: `integration` (BPF tests, root + kernel), `e2e` (`./e2e`, see below). Lint and vet run with `-tags e2e` so the suite is checked without running it.

## CI

- Runners are GitHub-hosted only (`ubuntu-latest`, `ubuntu-24.04-arm` for native arm64 builds); no Blacksmith runners or `useblacksmith/*` actions (owner decision).
- Actions are pinned to commit SHAs with a trailing `# vX.Y.Z` comment.
- No ruleset or required checks on `main` (owner decision; `allow_auto_merge` stays off). The only CI gate is the one in `dependabot-auto-merge.yml`; human PRs rely on reading `gh pr checks` before merging.
- Auto-merges are done with `GITHUB_TOKEN`, and GitHub doesn't start workflows for pushes made with that token, so a Dependabot merge triggers neither `ci` nor `release-drafter` on `main`. Accepted (no PAT/App): the PR was already tested, and the draft release is rebuilt from all merged PRs on the next non-bot push to `main`. Until then the draft's Dependencies section is stale; run `release-drafter` via workflow_dispatch to refresh it sooner.
- CI job `bpf load and policy swap` is the only place the program goes through the verifier: `go test -c -tags integration` as the user, then `sudo ./bpf.test` (a `go test` under sudo loses the setup-go PATH). It attaches to a veth in a throwaway netns; ports used there need a listener, so a failed connect means a drop.

## Releases

- Release Drafter keeps a draft `vX.Y.Z` release up to date from merged PRs; publishing it triggers `release.yml` (GHCR image). Version bump and category come from PR labels, which the autolabeler sets from conventional PR titles (not on fork PRs: label those by hand).

## Config sources (`internal/configsrc`)

- Policies are keyed by container *name*, not ID. The reconciler feeds Docker labels into the store (`DockerLabels.Set/Upsert/Remove`); that source doesn't talk to Docker itself.
- Precedence is whole-object: docker › file › api › ui, no field merging. Change `configsrc.Precedence` and the README table together.
- Every source except Docker labels is all-or-nothing on reload: one bad object keeps the previous snapshot. Docker labels stay per container: an invalid label is kept with `Error` set, `Resolve` skips it in favour of the next valid source, and only with no valid source is the container quarantined (status `quarantined:invalid-label`).
- `*.` wildcards are rejected everywhere (`Object.Policy` returns `ErrWildcard`) because the kernel suffix matcher is a no-op; `FromLabels` also sets `Error` so a wildcard label is invalid like a bad port. `policy.ParseDomains` still parses them for the future hash matcher.
- A plain write (`os.WriteFile`, editors, `cat >`) truncates first, so the poller can read an empty or cut-off file. After the first load `File` rejects a document without a `containers:` list (empty, `containers:` null, settings only) and the previous policies stay; `containers: []` is the explicit "no file policies". A file cut between list items still parses, which no reader-side check can tell from an edit, hence README asks for atomic writes (temp file + `mv`; polling sees renames and ConfigMap symlink swaps). Don't reintroduce timing heuristics: a stalled writer beats any settle delay. The poller ignores ticks until the first `Load`.
- yaml.v3 `Decode` returns `io.EOF` for a file with only comments or whitespace; treat it as an empty config at startup, not a parse error.
- `Source.Watch` must return immediately (start a goroutine if needed): the store registers watchers before the first load so no change is missed.
- Writes only go through `Store.Create/Update/Upsert/Delete(actor, ...)`; who may edit whom is `Store.CanEdit`, so the dashboard and the API share the same rules. An edit is stored in the higher-precedence of actor and owner: dashboard edits of API objects stay `api`, API updates of dashboard objects move them to `api`.

- `Object.Observe` keeps rules unenforced (not a label). Every path that rebuilds an Object from input (rule form checkbox, API `PolicySpec.observe`) must carry it, or an edit silently switches the policy to enforce.
- Allow/block from live traffic is `Store.Edit` (read-modify-write under the store lock, ReadOnlyError if the policy in effect isn't the actor's to edit, nil result deletes) with `Object.Allow/Block`. `Object.Passes` mirrors `blocky_egress` (legacy DNS+443 vs port-list mode); change it with the datapath.
- CIDR rules (`allowed-cidrs`): only Docker labels are stored canonical; file/API/ui objects keep what was written (a bare IP is a /32). Compare with `sameCIDR`/`inCIDRs`, never string equality. `policy.ParseCIDRs` rejects /0, host bits set and IPv6.
- An IP `Target` is the flow's address, port *and* protocol (`ip:A.B.C.D:N/tcp`): `Passes` = in a CIDR or passes by port, except tcp/443 under a port list with names (no SNI on that row, so the datapath drops it); `Allow` adds the /32; `Block` gives `ErrNotListed` when the port lets it through anyway or only a wider range lists it. Adding a port to any port-less object with rules (domains or CIDRs) is `ErrModeChange`: it would drop legacy DNS-to-resolvers.

## BPF policy maps (`internal/bpf`)

- Rule and port keys are `{gen, ...}`, not `{ifindex, ...}`; `policy_meta[ifindex].gen` selects them. Never update rules in place: write a new gen, flip `policy_meta`, delete the old gen (`policyTable.write`). A failed write leaves the old policy live.
- Gens come from one counter per daemon and are never reused, so `ct` (keyed by gen) needs no flush on policy change or ifindex reuse. Side effect: a policy change cuts that container's open tcp/443 flows (the next data packet isn't a ClientHello, so `tls-parse-failed`). Unchanged policies are not rewritten: the reconciler compares before attaching, and `policyTable.write` returns early when the incoming policy (sets sorted) equals the live `generation`. The second check is what keeps open flows across a daemon restart (`byID` is empty, so every policy is re-applied): `restoreGens` rebuilds the full policy from the pinned maps, so keep it in step with every field `write` stores.
- The policy maps are `BPF_F_NO_PREALLOC`: a preallocated hash map recycles a deleted element at once, under a program still reading it.
- `blocky_egress` copies `policy_meta` to the stack once; read `m->gen` and the counts from that copy only.
- Inbound flows: `blocky_response` (host veth egress = towards the container) writes `ct[reverse tuple] = ALLOW` with `BPF_NOEXIST` on an inbound TCP SYN without ACK, or on an inbound UDP packet (not from :53) with no ct entry, but only to a port in `policy_inbound[{gen, port, proto}]` (`types.Policy.Inbound` = Docker `Config.ExposedPorts`, max 64). Never plant for any port: the source is unauthenticated, so a neighbour spoofing it would open egress to any address. This lets a server's replies pass the egress port gate. NOEXIST plus the `PENDING` entry that `blocky_egress` writes for every no-payload tcp/443 packet keep a flow the container opened from being re-labelled inbound (a cooperating remote can send a simultaneous-open SYN back through Docker's NAT). Any egress path that passes a packet without a ct entry reopens that hole. `blocky_egress` also ignores ct for a SYN without ACK (and resets the entry), so an inbound-planted ALLOW can never authorize a connection the container opens on that tuple; for UDP there is no such marker, so a peer that can reach an exposed port can always receive from it (inbound + replies are unfiltered by design).
- `ct` max_entries comes from `BLOCKY_CT_MAP_SIZE` (`spec.Maps["ct"]` set before load); the 16384 in `blocky.c` is only the default. A ct miss mid-stream is never allowed: the container has `CAP_NET_RAW` by default and could talk SYN-less TCP to a cooperating remote.
- Pinning (`BLOCKY_BPF_PIN_DIR`, `pin.go`): only the policy maps and `ct` are pinned (not ring buffers or scratch maps); links are pinned as `links/<ifindex>-{egress,response}`. `Close` never detaches a pinned link, and `Detach` must `Unpin` before `Close`. `New` adopts links whose `Info().TCX().Ifindex` still matches (a link whose veth is gone reports 0) and `Update`s them to the new programs. It also rebuilds `policyTable.live` and continues `lastGen` above every gen in the maps *and in `ct` keys*: restarting the counter at 0 would reuse a live gen, and the swap would then delete the rules it just wrote. The reconciler detaches restored links nobody claims after its first sync. `ErrMapIncompatible` (layout change, new ct size) recreates the maps empty.
- Tests that pass a `PinDir` must `bpf.Cleanup` it, or the next run adopts their links.
- `MODE_QUARANTINE` (2) drops all IPv4 with reason `quarantined` (10), checked right after the ethertype, before any header validation (the parser passes malformed packets in other modes). Reason values are mirrored in `events.go` and `types.Reason`.
- Legacy-mode DNS is exempt only to `policy_resolvers[{gen, ip}]`, filled from `types.Policy.Resolvers`. The reconciler reads them from `/proc/<pid>/root/etc/resolv.conf` once per container ID and persists them in `$BLOCKY_DATA_DIR/reconciler-state.json` until `destroy` (not `die`: Docker keeps a modified resolv.conf across a container restart), so a compromised container can't add one by rewriting the bind-mounted, writable file and waiting for a daemon or container restart. A malicious image could still rewrite it before the first read, and losing the data dir means a re-read. Loopback servers are skipped (they never cross the veth) except Docker's `127.0.0.11`, whose `# ExtServers:` upstreams (Docker 25+) are queried from the container netns; `host(...)` ones are queried from the host and skipped. IPs are stored as the raw `iphdr->daddr` u32 (`binary.LittleEndian` of the 4 bytes).
- Non-IPv4 frames: under a policy only ARP passes (observe-only passes everything); IPv6 TCP/UDP is emitted as `ipv6-blocked` (11, `quarantined` in quarantine) with zero IPs, since the event struct only holds IPv4. ICMPv6/NDP is dropped silently. The integration test gives the veth `nodad` IPv6 addresses so a connect fails only by a drop.
- Recent kernels verify a `bpf_loop` callback until its states converge. State kept on the stack with constant cursors (pos 12, 13, ...) never converges and hits the 1M-insn limit; keep walker state in a per-CPU scratch map (`dns_query_scratch`, `dns_resp_scratch`) so the callback sees unknown scalars. Only the CI job `bpf load and policy swap` catches this.
- Quarantine needs the veth. Without one the reconciler `docker pause`s the container (`paused:veth-not-found`, `paused:unfilterable-interface` for host netns, macvlan/ipvlan or overlay networks (their veth peer is in the overlay sandbox netns), `paused:shared-netns` for `container:` mode, also `paused:bpf-attach-failed`) and unpauses it once no policy applies; only a failed pause leaves it running (`failed:*`). The IDs blocky paused itself are persisted in `$BLOCKY_DATA_DIR/reconciler-state.json` so a restart can still unpause them; a container someone else paused is shown as `paused:*` but never adopted or unpaused. Pause decisions use the cached `State.Status` (`setStatus` updates it after blocky's own pause/unpause), so a container unpaused behind blocky's back (`unpause` event, or while the daemon was down) is paused again. `--network none` is skipped.
- No local clang: `docker build --target builder -t blocky-builder .`, then `docker cp` `/src/internal/bpf/blockybpf_{arm64,x86}_bpfel.{go,o}` out of a `docker create`d container to get the real bindings (works on rootless Docker; loading BPF does not).
- DNS answers: CoreDNS and other miekg/dns servers don't compress, so an answer's NAME is the question's name written out. `resp_answer_cb` accepts that or a compression pointer and stops at any other inline name (e.g. a CNAME target). Without it, nothing from those servers reaches the IP→name cache.
- `policy_cidrs` is an LPM trie keyed `{prefixlen, gen, ip}`: prefixlen counts gen's 32 bits too (store 32 + bits, look up with 64). Value 1 = allow; other values are reserved for a future `except` (a longer deny prefix). `n_cidrs` took a pad byte of `policy_meta_t`, so the struct size and pinned-map compatibility are unchanged (old entries read 0).
- The CIDR check runs after the ct lookup and before the port gate; a hit passes any port without SNI (`cidr-allowed`), except a UDP/53 query, which skips the gates but still goes through the QNAME parser. Legacy mode exempts tcp/443 only when the policy has names (or observes): a CIDR-only policy must not pass HTTPS to everyone.

## REST API and auth (`internal/api`, `internal/auth`)

- Everything is under `/api/v1`; `/v1/*` is rewritten to it with `engine.HandleContext`, so middleware runs twice (skip `/v1/` in it).
- `docs/openapi.yaml` is generated from the huma operations and checked by `TestOpenAPISpecUpToDate`; regenerate with `task gen:openapi` after changing any operation or response type.
- huma schema names are global: a response type named like another type in the graph (e.g. `Policy` vs `types.Policy`) panics at registration with `duplicate name`.
- huma ignores path params declared in an embedded struct; declare `path:"..."` fields directly in the input struct.
- Response lists are always `[]`, never `null` (Terraform providers diff them).
- Auth is global middleware; public paths are listed in `public()`. Cross-site unsafe requests are rejected for every route (`http.CrossOriginProtection`), which matters because the dashboard cookie also authenticates the API.
- The bearer token is HMAC(key = random `$BLOCKY_DATA_DIR/api-token.key`, username + password or hash). Never key it with the bcrypt hash alone: the hash would then work as a password. Revoked by a password change or deleting the key file.
- `settings:` env override: an env admin password or hash clears the *other* secret read from the file, or `checkAdmin` sees both and refuses to start.
- `http.CrossOriginProtection` skips GETs, so it does not cover WebSocket handshakes: the upgraders (`/ws`, `/api/v1/tap`) rely on gorilla's default `CheckOrigin` (Origin host must equal Host; no Origin, as from `blocky tap`, passes). Never set `CheckOrigin` to return true. This doesn't stop DNS rebinding against an unauthenticated daemon, hence the `127.0.0.1:8080` default bind.
- bcrypt check results are cached (last good password) in `auth.Auth`; without it every Basic-auth API call costs ~50ms.
- `settings:` in the YAML config file is read once at startup by `config.Load`; the policy watcher ignores it (`fileDoc.Settings`). In compose files write bcrypt hashes with `$$` to escape `$`.

## E2E suite (`e2e/`, `-tags e2e`)

- Needs rootful Docker. blocky runs privileged with host network and PID (like `compose.yaml`); rootless Docker can't load BPF, and its "host" network is rootlesskit's, so neither blocky nor the host-network Chromium is reachable from the test process.
- `BLOCKY_E2E_IMAGE` skips building the Dockerfile (CI builds it with the `container` job's GHA cache).
- No test traffic leaves the host: Caddy serves TLS for `allowed.test`/`blocked.test` on 443 and HTTP on 8080, CoreDNS resolves both. The BPF program exempts no destinations, so bridge-local traffic is filtered like internet traffic.
- A blocked TLS flow hangs (SYN passes, the ClientHello is dropped), so curl runs with `-m 3`. Pair every "blocked" assertion with an "allowed" one from the same client, or a dead target passes the test.
- The YAML file is polled every 2s; rewrite it in place (`os.WriteFile`) so the bind mount keeps seeing it.
- playwright-go's module path is now `github.com/mxschmitt/playwright-go` (the playwright-community path fails with a module path mismatch). Only the driver is installed; the browser is `chromedp/headless-shell` reached with `ConnectOverCDP`, so the host needs no browser or GTK libs.
- Playwright `Fill` sends no key events: filters must trigger on `input`/`change`, not `keyup`.
- A `<select>` nested in its `<label>` gets the selected option in its accessible name ("Container all"), so `GetByLabel(..., Exact)` misses it: use `for`/`id`.
- gorilla/websocket: once a read deadline expires the conn is dead, so a "nothing else arrives" read must be the last read.
- The curl image's busybox `nslookup` rejects `-retry=0`; `-timeout=2 -retry=1` fails in 2s. Docker `--network host`/`none` clients cover the pause/skip paths: no veth there.

## Dashboard (`internal/web`)

- htmx, its ws extension and uPlot are vendored in `static/vendor`, not loaded from a CDN. Reference assets only through `static.URL(name)`: content-hashed, served pre-gzipped with `Cache-Control: immutable`.
- Live rows are out-of-band swaps by the ws extension; `htmx:beforeSwap` never fires for them. Cancel `htmx:wsBeforeMessage` to drop them (pause).
- WS replay sends at most `maxReplayRows` (ws.go), which must equal `MAX_ROWS` in app.js. A filter message replays the flow cache under the new filter; app.js clears the table on `htmx:wsConfigSend`.
- `--text-faint` is the lowest-contrast text colour; keep it ≥ 4.5:1 on `--bg-elev` and `--bg-sunken` in both themes (axe `color-contrast`).
- Observe-mode flows are all emitted as `allow` (`sni-allowed`/`port-allowed`/`cidr-allowed`); "would block" is computed from `Object.Passes`, never read from the event.
- Live-traffic policy controls share one CSS class per (container, target) (`ctlKey`); on every store change the `/ws` handler re-sends the ones it rendered as `hx-swap-oob="outerHTML:.pc-…"` (htmx 1.9 swaps every match), but only controls whose state changed: the store notifies on every Docker event (label resync), and a button replaced between mousedown and mouseup gets no click. Pause drops only messages starting with `<tbody`.
- htmx-driven writes answer 200 with an error toast: htmx doesn't swap 4xx, and Chrome logs a 4xx as a console error, which the e2e `watch` reports.
- Unavailable controls use `aria-disabled` (a `disabled` button shows no tooltip). Playwright treats `aria-disabled="true"` as disabled, so clicking one needs `Force`.
- While the pointer is over a table with policy controls, app.js holds incoming rows (inserted on `mouseout`, taking the current control state), so a row prepended under the cursor can't put another row's button there.
- The filter form fires `change` on blur even when nothing changed, and each `ws-send` clears and replays the table. app.js drops a send identical to the last one; without that, clicking a row button right after typing a filter removes the button between mousedown and mouseup and the click is lost (no dialog, no request).
- Plain CSS added to `tailwind.src.css` can be copied into `tailwind.css` by hand; keep both in step.
- IP controls (`ip:A.B.C.D:PORT/PROTO`) appear only on flows without a domain target and not to port 53: a name rule is the better rule, and a resolver /32 is noise.

## Reconciler (`internal/reconciler`)

- `Run` subscribes to Docker events before `List`, then runs `seed` again after every reconnect: `seed` is a full resync (replaces `running`, detaches records whose container is gone), not a one-off. Events missed while the stream was down are never replayed.
- Every veth in the container netns is filtered (one policy_meta/gen per host-side ifindex), and Docker `network connect`/`disconnect` events re-run `reconcile`. Only veths whose link netnsid equals the host's (`GetNetNsIdByFd` from inside, read *after* `LinkList`: the dump allocates the id, before it you get -1) count: never trust a bare `ParentIndex`, it is an ifindex in *some* namespace (macvlan's is the host NIC, and a veth pair made inside a `NET_ADMIN` container names an unrelated host ifindex). `netns.FindHostVeths` refuses the host netns too, since it is full of other containers' veths. If it can't `setns` back to the host it leaves its goroutine locked, so the runtime kills the thread instead of reusing it in the container netns.
- A failure path after a partial `Attach` must `track` the new ifindexes first: `record` keeps only the record's existing `Ifindexes`, and anything missing there is never detached.
- `types.Container.Ifindex` (API) is the first of `Ifindexes` (`json:"-"`); detach and `byIfindex` use `Ifindexes`.
- A dockerd restart without `live-restore` restarts containers under the **same ID** with a new PID and veth. `reconcile`'s unchanged-policy short-circuit therefore also compares the ifindexes and `types.Container.PID` (`json:"-"`); without it the new veth is never attached.

## Scope (`BLOCKY_SCOPE`)

- "Enrolled" = `store.Resolve` finds a policy (any source), not "has the label": `labeled` scope is exactly the pre-scope behaviour. `all` additionally attaches every other container with `types.Policy{Observe: true}`, status `observed`, `HasPolicy=false`, `Origin=""`.
- Fail-closed (pause, quarantine) is for enrolled containers only: `failClosed(enrolled=false)` detaches (`record` keeps old ifindexes, so without it a container that lost its policy would keep enforcing it while shown as unobservable), records `unobservable:<reason>` and unpauses what blocky paused. `blocky.ignore` only removes a container from `all`; it never exempts a policy, since policies come from the admin and labels from whoever runs the container.
- `policy_meta` (4096) and `ct` are shared with observed containers: observed veths can exhaust `policy_meta` so a later enrolled container fails to attach (and is paused), and observed flows evict enforced ct entries. Keep README "Scope" in step when changing map sizes.
- Blocky's own container is found from `/proc/self/mountinfo` (`/containers/<id>/hostname|hosts|resolv.conf`, `docker.SelfID`); it is host-network, so without the check it shows as `unobservable`. `e2e` `Daemon.ID` asserts it is not recorded.
- `config.Scope` has no `envDefault`: `withFileSettings` re-runs `env.Parse`, which would overwrite the file's `scope:` with the default. `Load` defaults it to `labeled` afterwards.

## Connection graph (`internal/graph`, Map page)

- `Graph.Observe` is called from `tap.Hub.publish` under the hub lock, not as a subscriber (subscribers drop events on overflow). Keep it O(1) and non-blocking. It may call `Registry.LookupByIP`/`Get` (reconciler RLock, map hits: `byIP` is kept in step with `byID` by `setIPsLocked` in reconcile, record and detach, never a scan); it must never call back into the hub.
- Container-to-container edges map a destination IP to an attached container through the Docker network IPs recorded at reconcile (`types.Container.IPs`). Only the sender's edge exists, because events are egress only. `IPs` are refreshed when `network connect`/`disconnect` re-runs `reconcile` (the veth set changes, so the unchanged-policy short-circuit doesn't apply).
- Replies to inbound connections normally emit nothing (blocky_response's ct entry short-circuits them). They surface only when that entry is gone (policy change: new gen) or the port isn't exposed, judged as a new flow to the client's ephemeral port. The graph keys a flow whose source port is in `Policy.Inbound` by that port with `reply: true`, and folds ports beyond `maxPortsPerEdge` into port 0, so ephemeral ports can't grow an edge without bound.
- Observed containers (scope `all`) get `Policy.Inbound` too (unless they expose more than `bpf.MaxInbound` ports, which would fail the attach): without it every reply of an observed server is a new allow flow to an ephemeral port, in live traffic and on the map. In e2e scope `all`, Caddy and CoreDNS are observed containers, so flows to them end at `c:` nodes, not `d:` ones.
- `GET /api/v1/graph`'s ETag hashes the filtered nodes and edges, not `revision`: edges age out of the window without a revision bump.
- No `audit` verdict yet: observe mode reports `allow` from the kernel. Add it with the kernel flag (design doc §4.3), not by guessing in userspace.
- huma schema names `Node`, `Edge` and `PortStat` are taken by the graph types.
- The map is plain SVG (no vendored graph library). e2e finds elements by node ID: `#map .node[data-id='d:<name>']`, `#map .edge[data-target=...]`. IDs are `c:<id12>`, `d:<name>`, `ip:<addr>`, `dns:<addr>`, `o:<id12>` (per-container overflow) and `if:<ifindex>` (unknown container).
- e2e: a dropped connection to another container needs no listener there (the SYN is dropped), so a plain curl client works as the target.
- Previewing the dashboard without BPF or rootful Docker: a throwaway `main` that calls `api.New` with a graph filled by `Observe`, plus `chromedp/headless-shell` run with its default entrypoint and `-p 9222:9222` (passing `--remote-debugging-port` breaks its socat 9222→9223 proxy), reached over the host's LAN IP.

## Stacked PRs

- `gh stack init` branches from the *local* `main`, which can be stale (and checked out in another worktree, so `git branch -f main` fails). Check `git log -1` after init and `git reset --hard origin/main` if needed.

## BPF tooling

- bpf2go builds with `-Wall -Wextra -Werror`. `headers/vmlinux.h` carries `#pragma clang system_header` so the vendored snapshots' warnings don't count; keep it when refreshing them. Unused bpf_loop callback params take `__unused`.
- `task lint:bpf` / `task fmt:bpf`: clang-format and clang-tidy with `internal/bpf/.clang-format`, `.clang-tidy` and `compile_flags.txt` (flags for tidy and clangd, x86). CI job `bpf clang-format and clang-tidy` runs Ubuntu 24.04's `clang-format-18`/`clang-tidy-18` on `ubuntu-24.04` (not `-latest`): another clang-format major reformats. With the local extracted toolchain, pass `--extra-arg=-I<dir>/usr/include` to clang-tidy for the libbpf headers.
- `TestProgRun` (`internal/bpf/prog_integration_test.go`, `integration` tag) runs `blocky_egress`/`blocky_response` on gopacket-built frames through `BPF_PROG_TEST_RUN`: no veth or netns, but still root, so it runs in the `bpf load and policy swap` job (`task test:integration` locally). The test skb's device is loopback, so policies go to ifindex 1 via `m.policies.write`. Steps of a case share ct and a rewrite of an equal policy keeps the gen: give each flow its own source port. Build frames without gopacket's Ethernet layer: it pads to 60 bytes, and the program reads anything after the headers as payload (a SYN then looks like a ClientHello). The kernel refuses (`EINVAL`) IPv4 frames shorter than a whole IP header, so malformed-header cases use `ihl < 5` or a cut TCP header.
- `parse_sni` sees only the first TCP segment (no reassembly): an SNI past it is `tls-parse-failed`. Extension bodies are skipped whatever their length; a post-quantum key share (X25519MLKEM768) is 1220 bytes and browsers shuffle extension order.
- CI job `bpf verifier budget` loads `blockybpf_x86_bpfel.o` with a pinned veristat release (static binary, sha256-checked; the tarball's file has no exec bit, hence `install -m 0755`) and compares with `internal/bpf/veristat.csv`. It fails on more than +20% verified instructions for a program, more than 800k (of the 1M limit), a verifier rejection, or a program added or removed (in v0.5.1 compare mode a row present on one side only passes every `-f` filter, so it always lands in `over.csv`; checked with the binary, not the source). Counts depend on the kernel's verifier, so the baseline is recorded on the `ubuntu-24.04` runner kernel (7.0 when recorded): to refresh after an intended change or a runner kernel bump, copy the CSV the job prints into `veristat.csv` (`task veristat:baseline` gives the same on a similar kernel, as root).
