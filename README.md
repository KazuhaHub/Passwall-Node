# Passwall-Node

A node backend driven by an external control plane. The production daemon runs
an audited Xray or sing-box version, applies only PSP-owned desired state, and
reports what the selected core actually applied and counted.

**Status: the Xray and sing-box production paths are implemented.** `cmd/node`
wires outbound HTTPS synchronization, SQLite schema v9, exact checksum-pinned core install,
full-config compilation, atomic process/config replacement with rollback,
offline expiry/quota enforcement, core-specific telemetry, durable issue
delivery, a durable capability-negotiated task journal, and graceful shutdown.
sing-box accounting uses its authenticated loopback daemon API and a crash-safe connection journal; a stream gap is
reported instead of silently under-counting. `cmd/contract-agent` remains the
deterministic coreless cross-repository contract harness.

## What this is

A control plane decides *who may use the network and how much*. This runs on the
machine that actually carries the traffic and does what it is told:

| | |
|---|---|
| **The control plane decides** | who the users are, their quota, their expiry, what the listeners should be |
| **This executes** | runs the core, admits or refuses connections, counts bytes, reports |

It never decides anything on its own. The strongest way to say that: the report
message has **no field in which it can state its own configuration** — see
`protocol.NodeReport`.

## Shape of the protocol

**The node dials out.** It connects to the control plane on the interval the
response supplies (30 seconds by default); the full enumeration defaults to 60
seconds. The
control plane never connects to it. So a node needs no public address, no
inbound management port and no certificate. The cost is that "this node did not
check in" cannot be the node's own admission — the control plane times it out
independently.

**One round trip carries everything.** The node reports; the response carries
three independently-versioned streams:

| stream | contents | changes |
|---|---|---|
| `config` | which listeners to serve | rarely |
| `roster` | which clients live here | often |
| `directives` | values that need summing across nodes | possibly every round |

They are separate so that disabling one user cannot invalidate the listener
configuration — if it could, one diff bug would mean a core reload per user
disabled.

**Content-addressed.** Each stream carries a version and an ETag that is a pure
digest of its content. Unchanged means no body. Minting is content-idempotent:
recomputing the same bytes mints no new version.

### Rule-hit records

With the `audit.hits.v1` capability the Node reports which destination rules
fired (`NodeReport.Audit`): hits per hour, rule, action, account, destination
and port, with no source address. The receiver is a unix socket in the data
directory; a node that cannot listen on one declares no capability and records
nothing. The record is not durable: a restart loses what has not been sent.

With the `audit.hits.egress.v1` capability (declared together with
`audit.hits.v1`) a hit can also say which link the connection left through
(`AuditHit.Egress`; empty means the server itself). The policy asks for it with
`audit_egress`, which PSP sets only for an Xray entry that has egress bindings.
The entry then splits its block rules per link, as it already does for allow and
report-only rules, so a block's outbound tag (`psp-deny-<rule>~lnk_<id>`) names
the link the connection would have left through; verdicts and rule order do not
change. The receiver keeps the suffix only when it is one of the links of the
running or the staged config (anything else is counted as unmatched), and rows are aggregated
per egress. With the flag off, or without tunnels, the compiled config and the
rows are exactly what they were. sing-box records no hits.

A batch that has only counters (events dropped because a table was full, or
that could not be attributed) and no rows is never sent on its own. The counters
stay on the node and ride with the next batch that has rows.

Delivery from the core is best-effort. Xray posts each hit once and does not
retry a failed post, and it logs the failure only at `info`. In a 5-minute load
test at 1000 blocked connections per second (Xray 26.6.27, linux/arm64)
goroutines and descriptors stayed bounded and returned to baseline, but one
unexplained burst lost 4 of 300,000 hits. Counts are therefore a record, not an
invoice: enforcement never depends on them.

### Per-site usage

With the `audit.usage.v1` capability, an Xray node whose policy asks for
`hits_and_usage` also counts connections per hour, account and site (the
registrable domain, or the host itself when it has none: a single label, a
public suffix or a rejected name; `(ip)` for a connection to an address). It is
a count of connections, not of bytes, and it keeps no port, path, full host name or source
address. Xray reports it through a webhook on every rule that sends traffic to
`direct` (the exempt step and the allow rules) and on a final `psp-usage` rule
that matches the rest, so `log.access` stays `none` and no access log is ever
written. Blocked and report-only connections are counted as rule hits only.
sing-box has no webhook and records no usage.

Members of a group on trial get no per-account usage for traffic outside the
group's list: it goes to the group's observe rule and is folded into the
unattributed trial rows. An unconditional observe rule removes usage for what it
matches.

The record is as best-effort as the rule hits: a lost post is not retried, a
restart loses what has not been sent, and every loss that the node can see is
counted (`unmatched`, `dropped_usage`). The receiver holds at most 50,000
distinct (hour, account, site) rows between two reports.

**It costs proxy CPU.** Xray makes one webhook post per counted connection. In a
worst-case measurement (Linux arm64, 4 CPUs, Xray 26.6.27, 20,000 connections at
200 per second, every one of them counted) Xray used about 43% more CPU with
usage on than with it off; the agent's receiver adds its own share on top. Loss
in that run was 0.005%. Usage is switched on per node, so only nodes that ask
for it pay this; on a busy node, expect the proxy to need noticeably more CPU.

### Destination policy: hostnames and IP rules

A destination rule that names addresses (`cidrs`, `private`) is tried on the
destination as the client asked for it. By default (`resolve` absent, "AsIs")
nothing resolves a hostname when routing, so a name that resolves into a blocked
range is not matched by that rule, on either engine. On Xray the injected
sniffing also rewrites a connection to the Host or SNI it carries, and no
address rule sees the address that name resolves to.

A policy whose `resolve` is `on_demand` makes both engines resolve the hostname
the first time an address rule is reached, once per connection, and try every
address rule on the same result in rule order; any resolved address matching is
a match. The node declares `policy.destination.resolve.v1`, meaning it compiles
this on every engine it runs. `if_non_match`, Xray's third strategy, is not
offered: it runs the rules without addresses first, so an address block ahead of
a report-only domain rule is skipped whenever the report-only rule hits, and
report-only would change a verdict. The live tests pin that behaviour down
(`TestRealXrayRoutingDomainStrategies`) so the reason is a fact about the
shipped cores.

| | AsIs (default) | `on_demand`, Xray | `on_demand`, sing-box |
|---|---|---|---|
| Compiled as | `routing.domainStrategy: "AsIs"` | `routing.domainStrategy: "IPOnDemand"` | one `{"action":"resolve"}` before the first rule with an `ip_cidr`, searched through logical rules, in pass A or pass B, whichever the connection meets first |
| DNS cost | none | one uncached system lookup per hostname connection that reaches an address rule, plus the one freedom does when it dials | one lookup (the core's DNS cache applies), and the dial reuses it |
| Lookup fails | not applicable | the address rules miss and the connection is let through (fail open); freedom resolves the name again when it dials (usually failing too) | the connection fails (fail closed), for every connection that reaches the resolve, not only those an address rule would have judged |
| Address matched is the address dialed | not applicable | not guaranteed: two separate lookups, so a rebinding or round-robin name can differ | yes: the direct outbound dials the stored addresses |
| Inbound with `routeOnly: true` sniffing | fine | refused with `sniffing_insufficient` wherever an address rule applies; the error message names the listener and the reason (`route_only_resolve`) | not applicable: sing-box takes no per-inbound sniffing |
| Sniffing the node adds | none | none for an address-only policy (disabled or `metadataOnly` sniffing is fine); the usual injection for domain rules | none |

Caveats worth repeating to an operator:

- Xray's `domainStrategy` is one value for the whole router, so on Xray the
  setting is per node, not per rule.
- A `routeOnly: true` inbound cannot run `on_demand` on Xray: the sniffed name
  replaces the real destination for the lookup, so a connection to a blocked
  address that claims a harmless name would be judged on the name's addresses and
  let through (pinned by the `on_demand_route_only` live case).
- The node adds no `dns` block and does not change freedom's `domainStrategy`:
  routing uses whatever DNS the operator already runs, and a failed or slow
  resolver therefore slows or (on sing-box) breaks hostname connections.
- A policy with `on_demand` and no address rule looks nothing up: sing-box's
  route is byte-identical to AsIs, and Xray's `IPOnDemand` has no rule that asks
  for addresses.
- sing-box's `resolve` action exists from 1.11; the core catalog offers only
  1.14 and a test fails if an older release becomes selectable.

### Destination policy: sources by country

A source rule may name countries (`source_countries`, their ranges carried once
per policy in `countries`), which it unions with `source_extra_cidrs`, and may
be negated (`source_not`: every source NOT in that set). Such a rule never
carries `source_cidrs`, so an agent from before these fields refuses it instead
of reading a different rule. The node declares `policy.source.countries.v1` for
both engines. A plain `source_cidrs` rule compiles as it did before. The core
holds each distinct set once and every rule or segment refers to it:

- **sing-box** gets an inline rule set. A negated rule is a logical `and` whose
  source member alone is inverted.
- **Xray** gets `sourceIP: ["ext:psp-source-<hash>.dat:<set>"]` (or `:!<set>`)
  and a data file in `geoip.dat` format holding the sets. Xray matches no address
  of a family a set has no range of, negated or not, so a negated set is given
  the unspecified address of a missing family; otherwise a negated IPv4-only set
  would admit every IPv6 source.

The file lives in `runtime/xray/assets/` under the data directory (0600), named
by the hash of its content. It is written before a configuration is checked or
started, and `XRAY_LOCATION_ASSET` points the core there **only** for a
configuration that names such a file. A core is never started when the file is
missing or does not match its name. Every convergence, online or not, looks at
the files of the running configuration (size and time; the content hourly or
when those change) and writes a lost or damaged one again without restarting
the core; `source_set_file_failed` is reported if it cannot. Files that neither
the current nor the previous configuration names are removed after a successful
switch.

A second copy is kept beside the running Xray executable. An agent rolled back
to a release without this feature checks the stored compiled configuration with
Xray before it reads any policy, without `XRAY_LOCATION_ASSET`; without the copy
it would fail that check on every start. With it, it starts, keeps enforcing the
rule and refuses the new policy fields. Copies in other versions' directories,
and all of them once the node runs sing-box, are removed.

A source rule judges the address the core sees. On sing-box every HTTP transport
(WebSocket, HTTPUpgrade, HTTP, gRPC), and on Xray a listener with
`trustedXForwardedFor` or one that accepts a PROXY header, takes that address
from the client. The rules are compiled there all the same, and the node reports
`source_rule_spoofable` for each such listener.

While a country rule is in force, an operator's own `geoip.dat` or `geosite.dat`
placed beside the Xray executable is not searched, because the asset directory is
ours; Xray's system-wide locations (`/usr/share/xray` and the like, not on
Windows) still are.

### Link probes

An agent that declares `transit.probe.v1` (both engines do) self-tests the lines
it is the entry of when the panel sends `Transit.Probe`, and reports the result
in `NodeReport.Probes` on full reports only.

- `transport`: a plain TCP connect from the agent to each outgoing link's exit.
- `e2e` (only with a `link_url`): an HTTP(S) GET of the URL **through the core and
  the link**, via a loopback probe inbound (`127.0.0.1:31000-31999`, one per link,
  tagged `transit-probe-<link>`, routed first to that link's outbound, so the
  destination policy never judges it and it is never audited). With no free port
  the link reports `probe_unavailable`; the configuration is never rejected.
- `forward`: per named forward, `tcp` (connect to the target), `quic` (a Version
  Negotiation probe) or `tls` (a ClientHello naming the front route's server
  name, success on a ServerHello).

Each result summarizes the last 20 attempts (min/median/max RTT of the
successes, failure count, last error class, last success time), is kept in
memory only and starts over when the probed object's configuration changes.
The probe port range (127.0.0.1:31000-31999) sits below Linux's default ephemeral
range (32768-60999). The
allocator avoids only binds the compile knows, so an unrelated local process
listening in 31000-31999 would make the core refuse that inbound; reserve the
range with `net.ipv4.ip_local_reserved_ports=31000-31999`. A port collision
between two links is resolved by key order, so a port can move when links are
added or removed. The probe inbound has no authentication: any local process
can reach the link URL's host and port through the exit (acceptable on a
single-tenant node). An explicit link URL port must be between 1 and 65535.
The next interval starts after a round ends; a round runs at most 8 attempts at once, each bounded by the
timeout, so with every line timing out it lasts about ceil(N/8) x timeout. The
response body is never downloaded: the probe stops at the headers.
Probe traffic is metered as the link's own and never as a user's. Without
`Transit.Probe` the compiled configuration is byte-identical to before.

### Routing by destination (`transit.route.v1`)

An agent that declares `transit.route.v1` (both engines do) compiles
`Transit.Routes`: one listener leaves through different exits depending on where
the connection is going (streaming through one link, mail from the node itself,
the rest through the listener's egress binding), and a policy rule may be scoped
to those exits (`DestinationRule.Exits`). The exit is the first route rule that
matches, else the listener's default (its egress link, else `local`). A listener
without routes compiles exactly as before; the golden artifacts are unchanged.

For each routed listener, after the transit rules and in this order, both
engines emit (the protocol's compile contract):

1. for each route rule k, in order: **segment k**, every policy rule whose `exits`
   is empty or names exit k, in policy order and with its own action, ANDed with
   route k; then a **catch-all** on route k to exit k;
2. the **default segment**: the rules whose `exits` allow the default exit, as the
   egress split gives them, ending with the link catch-all.

An earlier segment's catch-all consumes the traffic of its route rule, which is
what makes "first match wins" hold for a connection that also matches a later
rule. Permit rules (allow, the exempt step, the usage catch-all) go to the
segment's exit; a report-only rule goes to a report-only outbound whose dialer is
the exit's link (the plain one for `local`); a block keeps its blackhole, split
per link under `audit_egress`. A route whose exit link is not in the compile
rejects its listener (a `config` object error); nothing falls back to `local`.

- **sing-box** ANDs exactly with `logical`/`and` rules, so nothing is approximated.
  A route rule's destination is written once, as an inline rule set
  (`route.rule_set`, tag `psp-route-<group>-<id>`), and the segments refer to it,
  so the size grows with routes plus rules, not their product. Under `on_demand`
  the routed listeners get a `resolve` action of their own, scoped to their
  inbounds, ahead of their first address rule; the unrouted listeners keep exactly
  the resolve they had.
- **Sniffing on sing-box.** sing-box dials the destination the client asked for
  and cannot dial a sniffed name (Xray can), so with a policy that needs the sniff
  the route, the policy and the dial must not be allowed to read different names.
  A routed listener is therefore split by what the client asked for. A connection
  that asked for a **domain** is decided entirely before the sniff, on that name
  (segments, then a catch-all gated on `domain_regex "."`), and never reaches the
  sniff, so a Host or SNI it writes changes neither its exit nor which exit-scoped
  rule applies. Rules that name a protocol still apply to it: when the policy has
  one, a BitTorrent-only `sniff` (`"sniffer":["bittorrent"]`, which sets the
  protocol and not the domain) runs for requested domains on the routed inbounds
  ahead of the segments. A connection that asked for an **address** goes
  through the general sniff. When that sniff leaves UDP unclassified and a
  protocol rule is present, a BitTorrent-only sniff runs before the address
  segments. The live test checks that a uTP SYN is blocked and ordinary UDP
  still reaches the routed exit. After sniffing, route rules use only addresses,
  ports and network. On Xray the claimed name is the one dialed.
- **Xray** ANDs with `protocol.IntersectDestinations`, one (policy rule, route
  rule) pair at a time. When the result is not exact it is a superset: a **block**
  keeps it (it can only over-block); an **allow** or **report-only** copy is left
  out of that segment (fail closed, so the traffic falls to later rules) and the
  agent reports the issue `route_policy_approximate`, keyed by the listener, with
  the rule and route ids. A route's own `ports` and `network` always intersect
  exactly. Under `on_demand`, a rule that names hostnames only against a route
  that names addresses is exact after all: "the hostname AND it resolves into the
  route's CIDRs" is one Xray rule with a `domain` and an `ip` field, which Xray
  ANDs, so it is kept whatever its action. The trailing-dot guard is intersected by hand (it is a block on every
  dotted hostname; `IntersectDestinations` would turn it into a block of the
  whole route).
- **Tags.** Segment rule tags carry `~<exit>~r<k>` (`~lnk_8~r1`, `~local~r2`; the
  default segment is `~<exit>~r0`), after the rule id and the `a`/`b` half, since
  Xray refuses a repeated rule tag. Listeners that route identically share one
  group's rules; a further group adds `~g<n>`. Outbound tags keep what the audit
  receiver reads: `psp-deny-<id>~lnk_<n>` for a link's segment under
  `audit_egress`, the plain name for `local` (no egress).
- **Budget.** A routed compile may generate at most 20,000 core rules per
  listener group, 32 MiB of configuration and about 1,000,000 destination
  entries (domains and CIDRs, summed over groups). The cap is enforced as the
  entries are appended (a budget the builders count into), so memory is bounded
  whatever the shape; a cheap estimate before building only refuses the obvious.
  Past any the routed listener (the first of the offending group) is
  rejected as itself (config object error). On sing-box a policy rule's matcher of
  16 or more entries is written once, as an inline rule set, and the segments
  refer to it, so a 50,000-domain block list against 64 routes is 2.7 MB and
  about 12 MiB of heap; Xray has no shared matcher, so the same compile is
  refused up front (about 3.25 million entries).
- **Scoping.** With routed listeners every other rule names its inbounds, so no
  rule of the unrouted list can judge a routed listener ahead of its segments.
  A rule with `exits` also scopes an unrouted listener, by its default exit.
- **Resolve.** A route's CIDRs meet a hostname only under `on_demand` (Xray
  `IPOnDemand`, sing-box `resolve`), as a policy rule's do; under as-is a name
  never matches them.
- **Sniffing.** Xray's sniffing check is made on the whole policy, so it may ask
  for sniffing on a listener whose rules all sit in segments it never reaches.

### SNI fronts (`transit.sni.v1`, Xray only)

An agent declares `transit.sni.v1` **while the engine its desired config selects is
Xray** (it is asked for on every report, so a switch to sing-box withdraws it on
the next one; before the first convergence it is not declared) and compiles
`Transit.Fronts` on **Xray**: one TCP port, normally 443, is shared by several
TLS or REALITY uses, and each raw connection is routed on the SNI of its
ClientHello without decrypting anything. A listener keeps its public port in its
own config (subscriptions still say 443); the agent binds it to
`127.0.0.1:<loopback_port>` and the front hands it the connection with PROXY
protocol v2, so the listener still sees the client's own address (online IPs and
source-CIDR rules are right). A forward behind a front is relayed byte for byte
and keeps its counters (they are read off the relay's outbound); an incoming
link behind a front is moved to a loopback port the agent picks from the probe
range; everything the routes do not name, an absent SNI included, goes to the
default, and a default that is `external` is dialed at its own address, never at
the name the client sent. A front's connections are never a user's and are not
judged by the destination policy; the user connection a fronted listener
receives is.

- **Fail closed.** A fronted listener must be enabled, TCP, TLS or REALITY, have
  the front's port as its own, and not accept PROXY protocol itself
  (`sockopt.acceptProxyProtocol`, or the same in `rawSettings`/`tcpSettings`): the
  front prefixes its own header and the listener would expect two. Its loopback
  port must not collide with any other bind (the core's API and the probe range
  included; a fronted link's port is picked after every other bind is claimed). An
  `external` default must not be one of this host's own interface addresses on the
  front's port when the front listens on every address or on that one (the
  connection would come straight back; IPv4-mapped spellings are normalised).
  A public address the host only owns through NAT is on no interface and is not
  seen here: the panel, which knows the address the server is observed at, must
  check it. A front that fails any of these, on Xray as on sing-box, is left out
  with everything it fronts and reported rejected as config objects; the other
  fronts and the rest of the configuration compile and are deployed.
- **sing-box.** It cannot front. Each front and everything it fronts (its
  listeners, forwards and links) is left out of the compile and reported rejected
  as a config object (`SNI fronts require Xray`); **the rest of the configuration
  compiles and is deployed**, and no fronted listener is bound on its public port
  by itself. The panel should still send `Fronts` only to a node that declared
  `transit.sni.v1`.
- **Clients.** A client must not split its ClientHello across several TLS
  records: the front reads the SNI from the first one, and a hello in two records
  does not reach its route. (A hello split across TCP segments is fine.)
- **Plain HTTP.** A probe that sends nothing TLS-shaped (plain HTTP, a port scan)
  is handed to the default only when the sniff gives up, about one second later.
- **Probe.** `ProbeMethodTLS` on a forward behind a front sends a ClientHello
  with the route's first server name to the front and passes if a ServerHello
  comes back through the relay.
- **Duplicate credentials.** Two enabled clients of one listener with the same
  credential are one user to the core, so the **later** one (clients are in key
  order) is left off that listener and reported rejected as a per-client roster
  error naming the earlier one; the first is served and **the rest of the
  configuration compiles and is deployed**. The comparison is the engine's: on
  Xray a VLESS UUID is compared with bytes 6 and 7 masked (Xray keys its users that
  way); on sing-box VLESS, and for VMess on both, the whole UUID; Trojan and
  Shadowsocks compare the password. The same credential on different listeners is
  fine, and an empty credential is reported as missing ("UUID is required"), not as
  a duplicate. (No compiler here supports Hysteria 2.)

Without `Fronts` the compiled configuration is byte-identical to before.

### Source guard (`transit.source_guard.v1`)

Direct, plain-forward and CDN lines end on one landing listener, so the listener
cannot tell which line a connection came through. The panel sends named source
sets (`Transit.SourceSets`) and tags each client with a guard
(`Client.SourceGuard`); the agent compiles them into routing rules, placed after
the transit rule and before the destination policy, that refuse a connection
whose source address does not fit the client's line.

- **`allow_from`**: the client is accepted only from inside the set, on any of its
  listeners. A set missing from the config refuses the client entirely (fail
  closed). **`deny_from`**: refused from inside any listed set; missing sets are
  ignored. The source is the address the core sees; behind a front it is the one
  in the PROXY protocol header.
- **Which listeners can be guarded.** The guard only ever judges the socket peer,
  or the PROXY header Passwall's own front writes. A listener whose source can
  come from something the client sends is not guardable, and the guard is never
  silently absent on it:
  - an **`allow_from`** client attached to it is **rejected on that listener**
    (left off it, so it cannot connect there) and reported rejected against the
    client, with the reason `source guard: listener lst_X takes its source address
    from X-Forwarded-For; this client's line cannot be served on it` (or `accepts
    a PROXY protocol header from its clients ...`). The rest of the configuration
    deploys, and the client stays served on its other, guardable listeners. The
    rejection is re-evaluated whenever the config or the roster changes and after
    an engine switch, and lifts when the cause is gone.
  - a **`deny_from`** client is served there and its guard is simply not applied
    to that listener (no rule names it). The panel only allows lines whose
    factors are equal on such a listener, so nothing is lost, and a legacy client
    attached to several listeners does not take the non-guardable one down.
  No guard reason fails the whole compile. Not guardable:
  - **sing-box**: every listener with a `transport`, that is `ws`, `httpupgrade`,
    `http`/`h2` and `grpc`. On sing-box 1.14 each of them replaces the connection's
    source with the first `X-Forwarded-For` value, and there is no inbound option
    to turn that off (checked with the real binary). Guardable: plain TCP (the
    default transport and `raw`), with or without TLS or REALITY. Behind a CDN
    (WebSocket, HTTPUpgrade) a sing-box listener therefore cannot carry a guard.
  - **Xray**: a listener with a non-empty `trustedXForwardedFor` (Xray then takes
    the source from the header), and a listener that already accepts a PROXY
    protocol header (`acceptProxyProtocol` set to true), since any client could
    forge its source with one. Xray reads configuration keys case-insensitively
    (`TrustedXForwardedFor`, `Sockopt`, `StreamSettings` and so on are all
    honoured), so both are matched without regard to case, anywhere in the
    listener's stream settings (`sockopt` or any transport's settings) or its
    inbound `settings`. Xray ignores `X-Forwarded-For` otherwise, so every other
    transport (tcp/raw, ws, httpupgrade, grpc, xhttp) is guardable. The PROXY
    header a Passwall front adds to the listener it fronts is its own and does
    not count; a front already refuses a listener that sets `acceptProxyProtocol`
    itself.
  A panel can mirror this: offer an `allow_from` guard only to a client whose
  listeners are all guardable.
- **Xray** has no "not in" source condition, so an allow rule's source is the
  complement of the set (every address outside it, as the fewest canonical
  prefixes), one rule per allow set and one per distinct deny combination, each
  with a blackhole outbound of its own (`psp-guard-allow-<set>`,
  `psp-guard-deny-<hash>`). A deny rule is named by its content, the first 12 hex
  digits of the SHA-256 of its sorted set keys joined by NUL, never by position,
  so a tag means the same combination in every plan (the receiver reads a
  rolling deployment's old and new events by it). An allow set that covers every
  address emits no rule.
- **sing-box** writes the allow rule as a logical AND of the user and inbound match
  with an inverted `source_ip_cidr`, and rejects.
- **Refusals are reported on Xray only.** Each guard rule carries a webhook to the
  audit socket's `/guard` path (when the socket exists); the receiver keeps at
  most 256 distinct (set, listener, source) entries with a count and a last-seen
  time, evicting the oldest, and ages an entry out 24 hours after it was last
  seen. The aggregate is attached to every full report as `source_guard_hits`
  and is not cleared when sent. sing-box refuses connections at routing, before
  they enter the ledger the telemetry reads, and has no rule webhook, so it
  enforces the guard and reports no hits. Under size pressure the hits are
  dropped after host telemetry and before the audit batch.
- **Interface addresses.** Full reports carry `interface_addresses`: the node's
  own global unicast addresses, minus loopback, link-local, multicast, private
  (RFC 1918, ULA), shared (CGNAT) and documentation ranges, sorted, at most 64.
  The panel uses them as the source set of a relay line this node is the entry of.
  Host telemetry separately lists every interface's addresses, public and
  private, under `host.interface_addresses.v1` (see below).
- The capability is declared while the selected engine is Xray or sing-box, and a
  node with no guarded client compiles byte-identical configuration.
- Real-core tests (skipped when the variables are unset): `PSP_TEST_XRAY_BIN`
  (Xray server), `PSP_TEST_SING_BOX_BIN` and `PSP_TEST_XRAY_CLIENT_BIN` (an Xray
  used as the client); run `go test ./internal/core/xray ./internal/core/singbox
  -run SourceGuard`. They connect from 127.0.0.1 through seven guarded and
  unguarded clients, check the refusals, and (Xray) the `/guard` webhook.

### Interface addresses in host telemetry (`host.interface_addresses.v1`)

Declared with `host.telemetry.v1`. Each interface in the host sample carries its
unicast addresses with prefix length (`10.0.0.5/8`, `2001:db8::1/64`), IPv4 and
IPv6, public and private, read with `net.Interfaces` in the agent's own network
namespace and joined to the sysfs interface table by ifindex and name. IPv6
link-local, loopback and multicast addresses are left out. At most 32 per
interface and 256 per sample, spent in ifindex order; a cut list sets
`addresses_truncated`. A failed read adds the `network.addresses` unavailable
token and leaves the lists empty. In a container with its own network namespace
these are the container's addresses, not the host's. Tentative or
DAD-failed IPv6 addresses are listed like any other (no address flags are read).

### Compressed sync (`sync.gzip.v1`)

The agent declares `sync.gzip.v1` and can exchange `/v1/node/sync` bodies with
`Content-Encoding: gzip`, so the panel can send a roster larger than the 16 MiB
wire limit (decoded bodies are capped at 64 MiB). Negotiation is two-sided and never
guessed: the first report is plain; a panel that accepts compressed requests says
so with `Accept-Encoding: gzip` on a 2xx response, and only then does the agent
compress. Only a 2xx response changes that state; any other answer or a failed
connection leaves it alone, apart from the plain resend below. Any non-2xx answer
to a compressed
request (other than the transients 408, 429, 500, 502, 503, 504 and a CDN's
520-530, and other than 401/407, which a plain resend would hit too) is answered
by resending the same report once in plain, within the same round. Only if that
plain resend succeeds was the coding refused (a panel without gzip answers 400
or 415; a WAF or proxy that passes plain POSTs may answer 403, 406, 411, 501,
...): the agent then stays plain for one hour, and tries gzip again on what it
learned when the hour ends. If the plain resend fails too, nothing changes and
the next round is compressed again, so a refusal unrelated to the coding never
costs an hour without compression; one that keeps coming (an invalid report, a
WAF blocking everything) costs two requests a round instead of one. A proxy that
refuses gzip by dropping the connection gets no plain resend: a failed
connection says nothing about the coding. During the hour a 2xx without the
advertisement still switches gzip off, so a panel rolled back to one without
gzip stops getting compressed requests. The state lives in memory: the agent
starts plain at every start and learns gzip from its first 2xx, so a report
that fits a proxy's body limit only compressed fails until that first 2xx. The
agent sends `Accept-Encoding: gzip` on its own requests, so the panel may
compress responses; the HTTP transport has `DisableCompression` set and every
body is decoded by `protocol.DecodeSyncBody` under the protocol limits, never by
Go's unlimited automatic inflation. A panel that does not advertise sees exactly
the plain behaviour it always did. The learned state changes only after a 2xx
body has been read and decoded in full. `last_request_bytes` and
`last_response_bytes` are wire sizes (compressed when compressed); a round that
was rejected and resent plain records the plain retry. `MaxResponseBytes` bounds
wire bytes and is clamped to the 16 MiB protocol limit.

Compression does not raise the limit on the agent's own report: it is still
16 MiB of plain JSON, whether or not it is sent compressed. A full
report costs about 220 bytes per client, so it reaches that limit at roughly
73k clients on one node; past it the node can no longer send a full report and
stops receiving roster updates and reporting traffic. Keep a node below about
50k clients. Paged full reports, which remove this limit, are planned for 4.4
(Passwall-Protocol issue #16).

## Design record

The protocol was not designed here. It was derived from three years of a real
panel's failures, and the reasoning lives with that panel:

- [`psp-node-agent.md §8`](https://github.com/KazuhaHub/Passwall-Sub-Panel/blob/main/docs/psp-node-agent.md) — the protocol, and why each part is shaped the way it is
- [`ADR 0024`](https://github.com/KazuhaHub/Passwall-Sub-Panel/blob/main/docs/adr/0024-psp-native-node-backend.md) — why a native backend at all
- [`ADR 0025`](https://github.com/KazuhaHub/Passwall-Sub-Panel/blob/main/docs/adr/0025-push-pull-decision-rule.md) — how push-vs-pull is decided, and what a dial-direction flip costs

Every doc comment in `protocol/` names the decision it implements. If a type
looks over-specified, the comment says which failure it is holding shut.

## Using it from another control plane

`protocol` is the whole contract and depends on nothing. Import it, validate
untrusted reports with `protocol.ValidateNodeReport`, serve one endpoint, and
any Passwall-Node will talk to you.

That is the point of this repository being separate: the protocol is a public
contract rather than an internal detail. It carries a real obligation —
documented, versioned, with a deprecation cycle for breaking changes.

## Run the production daemon

The build toolchain is pinned to `go1.26.11` in `go.mod` (`go 1.26.0` is the
minimum language/toolchain requirement). CI selects that preferred toolchain
without automatic switching and inspects all six release binaries. Source
container builds use the same compiler; both container paths use Alpine
`3.24.1`. `v0.0.1-beta1` remains testing-only because it was built with the
older Go/Alpine baselines; its published artifacts are not replaced.

Create a **PSP Node** on PSP's Servers page. PSP assigns a stable agent ID and a
long-lived credential for that logical server. Authentication uses its SHA-256
digest; the administrator can retrieve the same credential/private installer
later from an encrypted recovery copy. Save the credential as a private regular
file through a private channel (not a shell command containing the value), then
start the daemon:

```bash
install -d -m 0700 /etc/passwall-node /var/lib/passwall-node
install -m 0600 /private/path/to/credential /etc/passwall-node/credential

passwall-node \
  --endpoint https://panel.example/v1/node/sync \
  --agent-id agt_REPLACE_WITH_THE_ASSIGNED_ID \
  --credential-file /etc/passwall-node/credential \
  --data-dir /var/lib/passwall-node
```

Plain HTTP is rejected by default. `--allow-insecure-http` exists only for an
explicit local-development deployment. The data directory holds the SQLite
state, downloaded core versions, last confirmed runtime configuration, and a
generated private sing-box API secret; back it up and keep it private.

The daemon refuses symlink credentials and, on Unix, any credential readable
by group or others. On restart it launches a prior configuration only when its
bytes match the last durably confirmed digest. A stale, orphaned or modified
configuration degrades closed instead of being executed.

## Docker Compose

The container image is Linux `amd64` + `arm64`. Native release archives also
cover Linux, macOS and Windows on both architectures.

```bash
cp compose.example.yaml compose.yaml
install -d -m 0700 config data upgrades
install -m 0600 /private/path/to/credential config/node-credential.txt
export PSP_NODE_ENDPOINT=https://panel.example/v1/node/sync
export PSP_NODE_AGENT_ID=agt_REPLACE_WITH_THE_ASSIGNED_ID
export NODE_VERSION=vREPLACE_WITH_AN_EXPLICIT_PUBLISHED_RELEASE
docker compose up -d
```

The example uses host networking because PSP can change the listener set and
ports dynamically; a fixed bridge-mode port list cannot represent that. The
entrypoint copies the read-only credential into a private tmpfs file, repairs
only the persistent data-directory ownership, then drops permanently to UID/GID
10001. The root filesystem is read-only and the service keeps only the three
capabilities needed for that startup transition. Keep the credential mount
read-only: the Agent never needs to modify it. The data mount must be writable.
The generated/default Compose consistently mounts explicit project directories:
`./config` read-only, `./data` read-write, and `./upgrades` for the optional
updater. The root entrypoint repairs the bind-directory owner before dropping
privileges; on storage that forbids ownership changes, set `PUID` and `PGID` to
the directory owner. Create the regular `./config/node-credential.txt` before
the first `docker compose up`. Mounting the directory instead of an individual
host file prevents NAS Compose implementations from turning a missing file bind
source into a directory.

Agent-owned log lines use a UTC timestamp, severity and component in the same
line-oriented shape Xray and the panel use, so a managed core and the Agent read
as one stream in the journal:

```
2026/09/17 08:15:36.091882 [Info] passwall-node: sync completed
```

Core subprocesses retain their upstream log format. Xray's per-connection
access log is off (`"access": "none"`): it carried every user's email and
destination into journald or `docker logs`. Upgrading to a release with this
change alters the compiled config, so each node's core restarts once, and access
lines can still appear for about one sync period while the agent starts the core
from the previously deployed artifact. The Compose example also bounds Docker's
`json-file` logs to three 10 MiB files.

The optional `passwall-node-updater` service enables PSP's authenticated remote
upgrade task for Docker deployments. The network-facing Agent never receives
the Docker socket. Only the isolated, network-disabled updater mounts it; Docker
socket access is nevertheless root-equivalent on the host, so deploy this helper
only on a trusted node host. It accepts official exact release tags, retains the
stopped previous container, and commits only after the replacement Agent has
authenticated to PSP and converged its core configuration. A failed or timed-out
replacement is removed and the retained container is restored automatically.
If the Docker Engine fails part-way through that rollback, the task ends
`indeterminate` for an operator to inspect, but the updater first starts one
container so the node keeps serving and can report; the task's error names it.
When that is the previous container still running under its
`passwall-node-agent-upgrade-…` backup name, rename it back to
`passwall-node-agent` before the next `docker compose up`. Otherwise Compose
starts a second Agent with the same identity beside it.

The Agent offers remote upgrade to PSP only while the updater is ready: its
control directory and marker are intact and its heartbeat is less than 30
seconds old. That is re-checked for every sync report, not once at startup, so
an updater that starts after the Agent — which can happen when the Docker daemon
restarts both containers after a host or NAS reboot — or that is repaired later
is picked up at the next sync without restarting the Agent, and one that stops
is withdrawn the same way. The Agent logs the first result and each change, not
every sync; search its log for `remote agent upgrade` to see why PSP offers only
a manual upgrade.

When the updater refuses an upgrade or rolls one back, the Agent reports why to
PSP with the failed task. A PSP release whose agent-upgrade dialog shows the
node's reported reason displays it there, so a node with no shell needs none to
find out; an older PSP stores the reason with the task but still shows just
"failed". The task's error is the Agent's sentence, then the helper's error code
and reason:

```
agent upgrade failed; previous release retained or restored: agent_upgrade_installation_invalid: managed Docker container labels do not bind the expected agent and contract: io.kazuhahub.passwall-node.agent-id is "agt_old" (want "agt_new")
```

A refusal begins with the same sentence as before and then names every check of
that kind that failed — each label, security setting, mount, the image reference,
`PSP_NODE_AGENT_ID` or `PSP_NODE_DOCKER_REMOTE_UPGRADE` — with what it found and
what it wanted. Found values are quoted and cut at 64 bytes, and no other
environment variable is ever named. The updater logs the same text after
`upgrade request held:`. The systemd helper's reasons reach PSP the same way.

On Linux hosts where unprivileged processes cannot bind ports below 1024, use
listener ports at or above 1024 or deliberately configure the host's
`net.ipv4.ip_unprivileged_port_start`. The container does not retain root merely
to make port 443 convenient.

### The updater follows the Agent

After a remote Agent upgrade from PSP has succeeded, the updater moves itself
onto the image the Agent now runs, so a fix to the updater reaches the node with
an ordinary Agent upgrade. Nothing is pulled and no registry is contacted: it is
the image the updater itself pulled, checked and proved as the Agent. The
updater starts a copy of its own container on that image under a temporary name,
`<name>-next-<8 hex>`. The copy proves that it runs the very binary the Agent
proved readiness with, that it would accept the Agent as its target and that it
can do the updater's job, all without writing anything the Agent can see. Only
then does the old updater hand over; the new one stops and removes it and takes
its container name. Any failure before the hand-over removes the copy and leaves
the old updater exactly as it was. Stopping the old updater in the meantime
leaves the copy for whichever updater runs next: the old one, started again,
removes it; if the old one is removed instead, the copy, once it has proven
itself, takes over. The Agent is only ever inspected, and keeps serving
throughout. For about fifteen seconds two updater containers exist; only the one
holding the lock in `./upgrades/updater/` acts.

It follows only:

- an Agent image that an updater's own successful upgrade installed, so an image
  changed through Compose is never followed — update the updater the same way;
- a strictly newer release, never an older one;
- an image built for this host's architecture whose
  `io.kazuhahub.passwall-node.updater-handover` label lists the handover protocol
  the running updater speaks;
- an updater container that is safe to copy: not privileged, not on the host
  network, and sharing no mount with the Agent except `./upgrades`. The copy
  keeps the updater's Compose profile exactly as it is.

The updater looks about 30 seconds after it starts, after every successful Agent
upgrade and every 10 minutes, so one restarted between the Agent's upgrade and
its own move catches up. A failed attempt is retried after 10 minutes and then
after an hour, at most three times for one updater and image; giving way to an
Agent upgrade request does not count. To switch following off, set
`PSP_NODE_UPDATER_FOLLOW_AGENT: "false"` in the updater service's environment and
recreate it.

This widens what the Agent upgrade's trust reaches, not the trust itself. The
updater holds the Docker socket, and it now also runs any release that PSP — or
whoever can make an Agent upgrade succeed — installed as the Agent, provided it
is an official exact release, newer, labelled for the handover and already
proven on this host as the Agent, with the Agent's binary digest. Images are not
pinned by digest or verified by signature, here or in the Agent upgrade.

**An updater from 4.0.1.6 or earlier has to be recreated once.** It has no
handover code, and nothing remote can reach code that is not there. Recreate it
onto a release whose image carries the label above; after that it keeps up by
itself. With a `:beta` or `:latest` tag, use the NAS project's update or rebuild,
or:

```bash
docker compose -f compose.yaml pull passwall-node-updater
docker compose -f compose.yaml up -d --no-deps --force-recreate passwall-node-updater
```

A Compose file pinned to an exact version needs its tag changed first. A plain
`docker compose up -d` afterwards leaves an updater that has moved alone, since
the copy carries the original's Compose labels unchanged; `pull` and `up -d`
after the tag moved recreate both services on one new image.

PSP does not show the updater's version; its log does. Search it for `handover`:

```
handover: enabled self=<12 hex> lock=ok
handover <id>: following agent <version> (image <12 hex>); successor <name>-next-<id> created
handover <id>: successor proven; committed
handover <id>: took over from <12 hex> (<version>); predecessor stopped
handover <id>: predecessor removed; renamed to <name>
handover <id>: aborted (<reason>), attempt <n>/3
handover: not following the agent (<reason>)
```

The last of these is logged once per reason. The first, or
`handover: disabled (<reason>)` in its place, is logged once at start, as soon as
the updater's lock has answered, so `lock=ok` means `flock` works under
`./upgrades`. `disabled` means following is off on this host: `opt-out`, or the
updater could not identify its own container or lock its directory — another
container runtime, a filesystem under `./upgrades` without `flock`, or an
`./upgrades` that someone other than root can write. It then works exactly as it
did before following existed, as long as no other updater can be running: one
that cannot use the lock while a handover it took part in is still recorded, or
while a container that handover named still exists, waits for the lock instead
of acting beside the updater that may hold it.

## Linux systemd installation

For a credential-free GitHub installation, run the public bootstrap on the
target Linux/systemd host. With no arguments it installs the newest Stable
release and opens `pn connect` to enter the endpoint, agent ID and credential
shown by PSP:

```bash
curl --disable --fail --silent --show-error --location --proto '=https' \
  https://raw.githubusercontent.com/KazuhaHub/Passwall-Node/main/install.sh | sudo sh
```

The credential is read from the terminal without echo and is never embedded in
that command. If setup is interrupted after the program is installed, resume
with `sudo pn connect`. The public installer never replaces an existing
installation or an unrelated `pn` command.

Prefer the explicit channel option in automation. Arguments after a shell pipe
must be passed after `sh -s --`:

```bash
curl --disable --fail --silent --show-error --location --proto '=https' \
  https://raw.githubusercontent.com/KazuhaHub/Passwall-Node/main/install.sh | \
  sudo sh -s -- --channel beta
```

Use `--channel stable` to state the default explicitly. With no channel
argument, both interactive and non-interactive runs use Stable. `PN_CHANNEL`
remains supported for compatibility, but the command-line option takes
precedence.

To install the program and `pn` command without configuring or starting the
Agent, pass `--install-only`; connect it later with `sudo pn connect`:

```bash
curl --disable --fail --silent --show-error --location --proto '=https' \
  https://raw.githubusercontent.com/KazuhaHub/Passwall-Node/main/install.sh | \
  sudo sh -s -- --install-only
```

For a host that cannot reach GitHub, download the exact Linux archive and
`SHA256SUMS.txt` on a connected administrator device, verify the archive there,
and transfer the archive to the target through a trusted channel. Extract it
without renaming the generated package directory, enter that directory, then
run the bundled public installer in offline mode:

```bash
sha256sum --check --ignore-missing SHA256SUMS.txt
tar -xzf passwall-node_vVERSION_linux_ARCH.tar.gz
cd passwall-node_vVERSION_linux_ARCH
sudo ./install.sh --offline
```

`--offline` reads only the binary, LICENSE and NOTICE beside the script and
does not contact GitHub. Combine it with `--install-only` when the PSP endpoint,
Agent ID or credential is not yet available. The PSP manual-install view lists
the exact archive/checksum links and all three connection values for the
selected server.

PSP also offers a private one-click path for an already registered identity.
That path remains version-pinned and preconfigured:

The public Go package `deployment` renders a **private** installer for an
already registered PSP identity and an explicitly selected, already published
Node release. PSP can generate it with `deployment.RenderLinux(Options{Endpoint,
AgentID, Credential, Version})`. The endpoint must use HTTPS; a PSP path prefix
before `/v1/node/sync` is supported. The version must be an explicit
`vMAJOR.MINOR.PATCH[-prerelease]`, never `latest` or an arbitrary download URL.
This does not mint an identity, redeem a bootstrap token or publish a release.

Save the rendered script as mode 0600, transfer it through a private channel,
and run `sudo sh /absolute/path/to/private-install.sh` on Linux amd64/arm64 with
systemd. The script itself contains the long-lived credential: never put its
contents in command arguments, shell history, tracing, shared logs or a public
URL. Remove that private file after use. The `deployment/install.sh` included
in release archives is an unrendered template, not a public bootstrap script.

The installer downloads only the exact release tag from this repository using
HTTPS with timeouts, selects one exact `SHA256SUMS.txt` entry, and verifies the
archive before reading only its regular binary, LICENSE and NOTICE members.
Checksums authenticate neither an independent publisher nor a compromised
GitHub release; that release and its HTTPS delivery remain trusted inputs.

Installation uses a dedicated non-login `passwall-node` account. Its credential
is mode 0600 under `/opt/passwall-node/config`; configuration and persistent
data directories are mode 0700. The systemd unit contains only the credential
file path, not its value, and gives the non-root daemon only
`CAP_NET_BIND_SERVICE` so PSP-owned listeners can use port 443 without changing
host sysctls. Existing 3X-UI/sing-box services, firewall and host networking
configuration are not taken over or modified; choose non-conflicting ports.

A same-identity/endpoint/credential/version rerun is offline and preserves state.
Any differing or incomplete installation, or unrelated systemd unit, requires
manual inspection; there is no automatic upgrade, credential rotation or
rebind. Stop the old machine before reinstalling a replacement with the same
credential; credentials bind a logical server, not a physical machine. Reusing
the same identity does not update a changed public proxy address in PSP.
Failed downloads do not publish a partial identity. A systemd failure
retains the complete installation and state so the same private script can be
retried. Back up the matching private config and data before any manually
planned upgrade or migration; never erase the database to work around a rebind.

### Local management with `pn`

Both installation paths create `/usr/local/bin/pn` as a managed link to the
installed Passwall Node binary, so the menu and daemon always upgrade together.
Run `pn` for the interactive menu or use direct commands in automation:

```text
pn status
pn start | stop | restart
pn logs --follow
pn doctor
pn connect
pn config
pn rebind
pn backup
pn repair
```

`pn connect` configures only an unconfigured installation. `pn rebind` is a
separate, explicit operation: it stops the service, retains the old identity
and runtime state in a private backup, starts with fresh runtime state, and
requires typing `REBIND`. Neither command prints the credential. If a different
program already owns the `pn` name, the installers and repair command fail
closed instead of replacing it.

`pn backup` briefly stops an active service, copies the private `config/` and
`data/` trees plus the installed service definition into a root-only snapshot
under `/opt/passwall-node/backups/`, and then restarts the service even when a
copy fails. It rejects symlinks and special files instead of following them.
Automatic restore is deliberately not offered: restoring identity and runtime
state is a maintenance operation that should be inspected and performed while
the service is stopped.

## Development and release gates

```bash
GOWORK=off go test -race -count=1 -timeout=15m ./...
GOWORK=off go vet ./...
```

Run the native-Linux official-core acceptance from the module root with the
same command as CI. The preparation step downloads and verifies the pinned
binaries. Cases use separate processes, ports and temporary directories, and
the script checks that each required test ran and passed.

```bash
(
  set -e
  export GOWORK=off
  fixture=$(mktemp -d)
  trap 'rm -rf -- "$fixture"' EXIT
  go run ./deployment/coreacceptance prepare \
    --directory "$fixture/cores" --env-file "$fixture/core.env"
  set -a
  . "$fixture/core.env"
  set +a
  bash deployment/test-official-cores.sh "$fixture/tests.json"
)
```

CI runs the suite once, under the race detector, vets it, cross-compiles
`cmd/node` for six targets, and builds the container. A `v*` tag publishes
archives plus `SHA256SUMS.txt` and a multi-architecture GHCR image, always as a
pre-release. `:latest` is stable-only; `:beta` follows the newest release of
either stability class.
The tagged commit must be on `main`, and its Test run there must have
succeeded; the release waits for that run and refuses any other conclusion, so
a cancelled or failed run is re-run first.
The image, and with it `:beta`, is pushed only after the signed release is
published. Publication needs no human approval; promotion to stable does
(`promote.yml`, in the reviewed `release-promotion` environment). If the image job fails, the release stays published
without an image, and `:beta` stays where it was, until that failed job is
re-run.
The container and installation acceptances run by themselves on amd64 and
arm64 after every release. A release becomes Stable, and `:latest` moves to
its image, only through `promote.yml`, once both have passed on it.
The Docker updater's own behaviour against a real daemon — the Docker facts the
updater's self-upgrade relies on, and that hand-over end to end — is
`docker-updater.yml`, on both architectures, for changes to the updater, the
images or the example compose, and weekly. It is not part of the Test workflow
and does not hold a release by itself: a release that changes the updater is
tagged only once it is green on the release commit (see
`internal/upgrade/ACCEPTANCE.md`).

## Contract harness

`cmd/contract-agent` deliberately uses a deterministic coreless runtime. It is
not the production daemon: it lets a control plane exercise the real agent
transport/state/apply/report stack without downloading or launching Xray.
The durable task/result protocol is implemented, but the harness advertises no
kind-specific task capability and therefore receives no tasks from a conforming
control plane. It does declare `policy.destination.v1` and reports a
PolicyStatus for the destination policy it was sent: `applied` with the
protocol's `PolicyDigest` of the stored policy (empty when it holds none), or
`rejected` when the policy does not validate. There is no core, so nothing is
enforced; the round trip is what the harness covers. Reality probing remains
unimplemented. The production daemon
registers `agent.upgrade.v1` on a managed Linux installation (systemd or
Docker), recognised from its own process identity, and advertises
`task.agent.upgrade.v1` only while that installation's root-owned upgrade
helper or Docker updater passes its readiness check, which is re-evaluated for
every sync report. The contract harness does not perform upgrades.

Deadline-aware infrastructure additionally requires `task.expiry.v1` alongside
execution and kind capabilities. `not_after_ms` is an immutable latest-start
deadline, not a completion timeout. The worker authorizes starts only from fresh
control-plane time bounds, checks again before handler entry, and never executes
an unknown expired replay or converts an already-running task into a new start.
Unknown unprovable requests produce a bounded deduplicated Issue, not a guessed
terminal result; existing terminal evidence remains replayable without a clock.

Linux/macOS have suspend-inclusive elapsed backends; Windows currently disables
expiry support without affecting proxy cores or synchronization. The daemon's
30-second anchor/RTT windows and one-second uncertainty allowance are operational
guard margins, not measured accuracy guarantees. Process restart requires a new
valid sync anchor. Database/VM restore safety and general task-journal retention
are not provided by remote upgrading; do not infer them from lifecycle settings.
Schema v9 preserves v8 journals and outbox bytes, but older binaries cannot open
the upgraded database. Roll back the matching pre-upgrade database backup too.

```bash
go run ./cmd/contract-agent \
  -endpoint http://127.0.0.1:8788/v1/node/sync \
  -agent-id agt_example \
  -state ./data/contract.db \
  -rounds 2 \
  -allow-insecure-http
```

## Remote agent upgrades (Linux/systemd)

PSP administrators request an **exact newer published PN release**, with an
expected current release and an idempotency key. The existing authenticated
sync/task channel delivers it only to agents advertising execution, expiry and
`task.agent.upgrade.v1`. There is no SSH requirement, floating `latest`, arbitrary
download URL, shell command or additional public node endpoint.

An agent advertises `task.agent.upgrade.v1` only while the helper is enabled
and the installation paths are root-owned and not writable by the daemon. It
re-checks this for every sync report and logs the first result and each change
(search its log for `remote agent upgrade`), so enabling or repairing the helper
under a running agent takes effect at its next sync without a restart.

The daemon stays non-root with its original filesystem sandbox. A separate
root-owned systemd path/oneshot controller downloads the official archive,
authenticates the release checksum manifest with the Ed25519 public key compiled
into the agent, checks the selected archive's SHA-256 and native build identity,
then stops the agent gracefully and atomically replaces its binary, version
metadata and bundled licence files. The signature is verified before the
archive is downloaded, extracted or executed; a replacement archive plus a
matching replacement checksum file is therefore rejected without the separate
release-signing key.

Agents predating signed-manifest verification cannot authenticate the first
signed release retroactively. Install that transition release through a
manually verified maintenance path; every later native upgrade then fails
closed unless the manifest has a valid release signature.

Credential, endpoint, identity, SQLite state and desired core selection are
retained. The helper confirms the new non-root MainPID/executable digest plus
fresh local activation evidence after authenticated sync and **strict** core
convergence; only then does the restarted agent return a successful task result.
PSP additionally requires a fresh matching reported version before showing
verified success. Activation evidence assumes a trusted daemon/service UID; it
is not remote attestation against an already-compromised node.

The start authorization is ten minutes, tied to same-boot suspend-inclusive time.
It is checked again after backup preparation, immediately before stopping the
daemon. Customized systemd drop-ins or an unverified current service process
require manual maintenance and are rejected before downloading or stopping it.
Download failures leave the running agent untouched. Startup/readiness failures
restore the retained previous managed files and restart them. If that restore
itself cannot run — a full disk, an I/O error — the outcome is indeterminate and
needs a person, but the daemon is still brought back first: what is installed at
that point is either the retained previous release or a target that already
passed the signed manifest, its exact digest and its own version self-report, and
one of those running beats the node sitting stopped. A binary matching neither is
not started. Interrupted tasks
read durable receipts rather than blindly download/execute again. **Only equal
state schemas and upgrade-contract versions support automatic upgrade/rollback.**
Changes to either require manual maintenance. No database/VM snapshot framework
is added. Persisted counters survive. A core that a deployment replaces is
sampled once more just before it is stopped; what it carries between that sample
and the stop is lost. Any other stop (the core dying, the agent restarting or
being upgraded) takes no such sample: on Xray what the core counted since the
last observation is lost, on sing-box the connection journal keeps it. Do not
promise lossless byte accounting.

New installations of a supporting binary configure the helper automatically.
Existing `v0.0.1-beta2` installations cannot execute an upgrade task: first
perform one manual binary maintenance update after a supporting release is
published, preserving `/opt/passwall-node/config` and `data`, then run the
installed binary as root with `--enable-remote-upgrade` and restart the agent.
The private install script deliberately refuses cross-version replacement;
do not delete state or recreate PSP server/node rows to bypass that guard.
Generated Docker installations can use the separate updater sidecar described
above. Existing single-container Docker installs and other operating systems use
host-managed/manual updates until they are deliberately migrated; never add the
Docker socket to the Agent container itself.

The helper retains at most three completed managed-file backups; it never
prunes live, indeterminate or foreign evidence. General terminal journals and
small immutable receipts are not automatically garbage-collected.
Keep disk monitoring and ordinary backups; lifecycle retention settings alone
do not constitute a GC implementation or database-restore guarantee.

### Panel / Node compatibility policy

PSP and Passwall Node do not use a lockstep version requirement. Sync documents
remain additive, and optional work is offered only when the Agent advertises the
matching capability; upgrading PSP therefore does not itself replace or disable
older connected Agents. A future incompatible wire change must ship as a new
capability or parallel protocol before the old path is retired, with an explicit
maintenance release for existing nodes.

Automatic Agent upgrades are narrower: source and target must publish the same
state-schema and upgrade-contract numbers. A release that changes either number
is deliberately refused by both the systemd helper and Docker updater and must
be migrated manually. Floating `latest` / `beta` image tags select an installation
channel, but PSP always dispatches an audited exact release to the upgrade task.

## Licence

Passwall-Node's own code, including `protocol` and `corecatalog`, is licensed
under the [Apache License, Version 2.0](LICENSE). See [NOTICE](NOTICE) for
project attribution. Passwall-Sub-Panel retains its existing AGPLv3 license.

Third-party dependencies and the separately installed proxy cores retain
their own licenses; this project's Apache license does not replace them:

- Xray-core: [MPL-2.0](https://github.com/XTLS/Xray-core/blob/main/LICENSE).
- sing-box: [GPL-3.0-or-later](https://github.com/SagerNet/sing-box/blob/testing/LICENSE),
  with its additional naming/association notice.

Native release archives include `LICENSE` and `NOTICE`; container images keep
them in `/usr/share/licenses/passwall-node/`. Those releases do not bundle
Xray or sing-box: the daemon downloads the exact selected core at runtime.
If you redistribute a populated data directory or an image containing those
cores, preserve their copyright/license notices and meet their respective
source-availability requirements. This attribution notice is not a complete
third-party license audit.
