// Package xray implements the Xray-core production adapter.
package xray

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"sort"
	"strings"

	"github.com/KazuhaHub/passwall-node/v4/corecatalog"
	agentcore "github.com/KazuhaHub/passwall-node/v4/internal/core"
	"github.com/KazuhaHub/passwall-protocol/protocol"
)

const (
	defaultAPIListen      = "127.0.0.1:10085"
	objectRejected        = "core_config_rejected"
	realityClientRejected = "reality_client_incompatible"
)

// Compiler emits one complete Xray JSON configuration. Full regeneration is
// intentional: Xray's HandlerService supports only a subset of protocols and
// some Shadowsocks-2022 configurations cannot accept AddUser at runtime. A
// closed snapshot keeps support uniform and lets the supervisor validate and
// roll back one artifact per sync round.
type Compiler struct {
	APIListen string
	LogLevel  string
	AccessLog string
	ErrorLog  string
	// CoreVersion selects the compatibility policy applied while compiling.
	// Empty means the release marked recommended in the shared core catalog.
	CoreVersion string
	// AllowRestrictedReality is an explicit escape hatch for operators whose
	// subscribers all use a verified target handshake: a current Xray client,
	// or compatible Mihomo with chrome plus support-x25519mlkem768. It remains
	// false by default because PSP also advertises sing-box and URI clients.
	AllowRestrictedReality bool
	// AuditSocket is the absolute path of the unix socket the hit receiver
	// listens on, and AuditToken the secret that receiver requires in the
	// X-PSP-Audit header. They are set only by a caller whose receiver is
	// already listening: a webhook towards a socket nobody holds would fail
	// every event while the panel believed hits were being recorded. Both are
	// needed for a webhook to be written, and the policy has to ask for
	// collection too.
	AuditSocket string
	AuditToken  string
}

type listenerSpec struct {
	Enabled        bool   `json:"enabled"`
	Listen         string `json:"listen"`
	Port           int    `json:"port"`
	Protocol       string `json:"protocol"`
	Remark         string `json:"remark"`
	Settings       string `json:"settings"`
	StreamSettings string `json:"stream_settings"`
	Sniffing       string `json:"sniffing"`
	Allocate       string `json:"allocate"`
	ExpiryTime     int64  `json:"expiry_time"`
}

// CompileError is retained as a source-compatible name for Xray callers.
// Runtime classification uses the core-neutral ObjectError contract.
type CompileError = agentcore.ObjectError

type xrayConfig struct {
	Log       map[string]any   `json:"log"`
	API       map[string]any   `json:"api"`
	Stats     map[string]any   `json:"stats"`
	Policy    map[string]any   `json:"policy"`
	Inbounds  []map[string]any `json:"inbounds"`
	Outbounds []map[string]any `json:"outbounds"`
	// Routing exists only for a destination policy. Without one the key is
	// absent and every connection takes the first outbound, as before.
	Routing map[string]any `json:"routing,omitempty"`
	// assets are the files the routing rules name, and setEntries how many
	// ranges they hold; neither is part of the configuration.
	assets     []agentcore.Asset
	setEntries int
}

// Compile compiles the snapshot. A front this engine finds it cannot carry (a
// listener that cannot sit behind it, a bind that collides) is left out with
// everything it fronts and reported rejected, and the compile goes ahead with
// the rest; every other error is the whole compile's.
func (c Compiler) Compile(ctx context.Context, snapshot agentcore.Snapshot) (agentcore.Artifact, error) {
	var rejected []*agentcore.ObjectError
	for {
		artifact, err := c.compile(ctx, snapshot)
		if err == nil {
			artifact.Rejected = agentcore.DedupeRejected(append(rejected, artifact.Rejected...))
			return artifact, nil
		}
		var objectErr *agentcore.ObjectError
		if !errors.As(err, &objectErr) || objectErr.Stream != protocol.StreamConfig || snapshot.Transit == nil {
			return agentcore.Artifact{}, err
		}
		next, rejection := agentcore.WithoutFront(snapshot, protocol.FrontKey(objectErr.Key), objectErr.Err)
		if rejection == nil {
			return agentcore.Artifact{}, err
		}
		rejected = append(rejected, rejection)
		snapshot = next
	}
}

func (c Compiler) compile(ctx context.Context, snapshot agentcore.Snapshot) (agentcore.Artifact, error) {
	if err := ctx.Err(); err != nil {
		return agentcore.Artifact{}, err
	}
	release, err := c.resolveCoreRelease()
	if err != nil {
		return agentcore.Artifact{}, fmt.Errorf("resolve Xray core release: %w", err)
	}
	apiListen := strings.TrimSpace(c.APIListen)
	if apiListen == "" {
		apiListen = defaultAPIListen
	}
	if err := validateLoopbackEndpoint(apiListen); err != nil {
		return agentcore.Artifact{}, fmt.Errorf("xray api listen: %w", err)
	}
	logLevel := strings.TrimSpace(c.LogLevel)
	if logLevel == "" {
		logLevel = "warning"
	}
	if !validLogLevel(logLevel) {
		return agentcore.Artifact{}, fmt.Errorf("xray log level %q is invalid", logLevel)
	}

	listeners := append([]protocol.Listener(nil), snapshot.Listeners...)
	clients := append([]protocol.Client(nil), snapshot.Clients...)
	sort.Slice(listeners, func(i, j int) bool { return listeners[i].Key < listeners[j].Key })
	sort.Slice(clients, func(i, j int) bool { return clients[i].Key < clients[j].Key })
	clientByListener := make(map[protocol.ListenerKey][]protocol.Client)
	clientByUsername := make(map[string]protocol.ClientKey, len(clients))
	for _, client := range clients {
		if _, err := client.Key.RowID(); err != nil {
			return agentcore.Artifact{}, compileClientError(client.Key, err)
		}
		if _, err := client.Subject.RowID(); err != nil {
			return agentcore.Artifact{}, compileClientError(client.Key, err)
		}
		if client.Credentials.Flow != "" && client.Credentials.Flow != "xtls-rprx-vision" {
			return agentcore.Artifact{}, compileClientError(client.Key, fmt.Errorf("unsupported VLESS flow %q", client.Credentials.Flow))
		}
		username := strings.TrimSpace(client.Credentials.Username)
		if username == "" {
			return agentcore.Artifact{}, compileClientError(client.Key, errors.New("username/email is required for stable statistics"))
		}
		if other, exists := clientByUsername[username]; exists {
			return agentcore.Artifact{}, compileClientError(client.Key, fmt.Errorf("username/email duplicates client %s", other))
		}
		clientByUsername[username] = client.Key
		if !client.Enabled || (client.ExpiresAtMS > 0 && !snapshot.Now.IsZero() && snapshot.Now.UnixMilli() >= client.ExpiresAtMS) {
			continue
		}
		seen := make(map[protocol.ListenerKey]struct{}, len(client.Listeners))
		for _, key := range client.Listeners {
			if _, exists := seen[key]; exists {
				return agentcore.Artifact{}, compileClientError(client.Key, fmt.Errorf("listener %s is repeated", key))
			}
			seen[key] = struct{}{}
			clientByListener[key] = append(clientByListener[key], client)
		}
	}

	config := xrayConfig{
		Log: map[string]any{"loglevel": logLevel},
		API: map[string]any{
			"tag": "psp-api", "listen": apiListen,
			"services": []string{"StatsService"},
		},
		Stats: map[string]any{},
		Policy: map[string]any{
			"levels": map[string]any{"0": map[string]any{
				"statsUserUplink": true, "statsUserDownlink": true, "statsUserOnline": true,
			}},
			"system": map[string]any{"statsInboundUplink": true, "statsInboundDownlink": true},
		},
		Inbounds: make([]map[string]any, 0, len(listeners)),
		Outbounds: []map[string]any{
			{"tag": "direct", "protocol": "freedom", "settings": map[string]any{}},
			{"tag": "blocked", "protocol": "blackhole", "settings": map[string]any{}},
		},
	}
	// Xray writes an access line for every connection to stdout, carrying the
	// user email and destination, unless log.access is exactly "none". The
	// agent forwards core stdout to journald or docker logs, so the default
	// must switch it off; an explicit path is still honoured.
	if c.AccessLog != "" {
		config.Log["access"] = c.AccessLog
	} else {
		config.Log["access"] = "none"
	}
	if c.ErrorLog != "" {
		config.Log["error"] = c.ErrorLog
	}

	seenListeners := make(map[protocol.ListenerKey]struct{}, len(listeners))
	binds := make(map[string]protocol.ListenerKey, len(listeners))
	served := make([]protocol.ListenerKey, 0, len(listeners))
	// guardable are the served listeners the source guard can judge.
	var guardable []protocol.ListenerKey
	// unfit says why the others are not: their clients can set the address.
	unfit := map[protocol.ListenerKey]string{}
	// A fronted listener holds no public bind: the front owns that port and the
	// listener is moved to a loopback port once the transit is planned.
	var rejected []*agentcore.ObjectError
	fronted := agentcore.FrontedListenerKeys(snapshot.Transit)
	support := agentcore.FrontSupport{Listeners: map[protocol.ListenerKey]agentcore.FrontListener{}}
	for _, listener := range listeners {
		if err := ctx.Err(); err != nil {
			return agentcore.Artifact{}, err
		}
		if _, err := listener.Key.RowID(); err != nil {
			return agentcore.Artifact{}, compileListenerError(listener.Key, err)
		}
		if _, exists := seenListeners[listener.Key]; exists {
			return agentcore.Artifact{}, compileListenerError(listener.Key, errors.New("duplicate listener key"))
		}
		seenListeners[listener.Key] = struct{}{}
		clients := clientByListener[listener.Key]
		mark := len(rejected)
		inbound, enabled, bind, err := c.compileInbound(release, listener, clients, &rejected)
		if err != nil {
			var clientErr *CompileError
			if errors.As(err, &clientErr) {
				return agentcore.Artifact{}, err
			}
			var rejected *RejectedError
			if errors.As(err, &rejected) {
				return agentcore.Artifact{}, &CompileError{
					Stream: protocol.StreamConfig, Key: string(listener.Key), Code: rejected.Code, Err: rejected,
				}
			}
			return agentcore.Artifact{}, compileListenerError(listener.Key, err)
		}
		if !enabled {
			continue
		}
		// A listener whose source a client can set cannot carry a guard: no deny
		// rule is put on it, and a client whose line is an allow_from is left off
		// it (fail closed there, reported against the client). It is compiled
		// again without those clients, so a duplicate that only they masked is
		// judged on its own.
		reason := guardUnfit(inbound)
		if reason != "" {
			unfit[listener.Key] = reason
			if kept, dropped := agentcore.SplitAllowGuarded(clients, snapshot.Now); len(dropped) > 0 {
				rejected = rejected[:mark]
				for _, client := range dropped {
					rejected = append(rejected, agentcore.UnguardableClientRejection(client.Key, listener.Key, reason))
				}
				if inbound, enabled, bind, err = c.compileInbound(release, listener, kept, &rejected); err != nil {
					return agentcore.Artifact{}, compileListenerError(listener.Key, err)
				}
			}
		} else {
			guardable = append(guardable, listener.Key)
		}
		if fronted[listener.Key] {
			port, _ := inbound["port"].(int)
			support.Listeners[listener.Key] = agentcore.FrontListener{Port: port, Unfit: frontUnfit(inbound)}
		} else {
			if other, exists := binds[bind]; exists {
				return agentcore.Artifact{}, compileListenerError(listener.Key, fmt.Errorf("bind %s conflicts with listener %s", bind, other))
			}
			binds[bind] = listener.Key
		}
		config.Inbounds = append(config.Inbounds, inbound)
		served = append(served, listener.Key)
	}
	for key := range clientByListener {
		if _, exists := seenListeners[key]; !exists {
			return agentcore.Artifact{}, &CompileError{
				Stream: protocol.StreamRoster, Key: string(key), Code: "attachment_unknown_listener",
				Err: fmt.Errorf("attachment names missing listener %s", key),
			}
		}
	}

	occupied := make(map[string]string, len(binds))
	for bind, key := range binds {
		occupied[bind] = string(key)
	}
	transit, err := agentcore.PlanTransitFronted(snapshot.Transit, occupied, served, "0.0.0.0", support, apiListen)
	if err != nil {
		return agentcore.Artifact{}, err
	}
	moveFrontedListeners(config.Inbounds, transit)
	// Outbound statistics are switched on only on an entry, or where a front
	// relays a forward (its counters are the outbound's): the system policy is
	// part of the artifact, and every other node must keep the digest it had.
	if len(transit.LinksOut) > 0 || len(transit.FrontedForwards) > 0 {
		system := config.Policy["system"].(map[string]any)
		system["statsOutboundUplink"], system["statsOutboundDownlink"] = true, true
	}
	for _, link := range transit.LinksOut {
		config.Outbounds = append(config.Outbounds, compileLinkOut(link))
	}

	// A routed listener's rules are built by applyRoutes; the policy covers the
	// rest (see applyPolicy). Without routes this is exactly what it was.
	groups := transit.RouteGroups(served)
	var policyPlan agentcore.PolicyPlan
	if snapshot.DestinationPolicy != nil || len(groups) > 0 {
		var err error
		if policyPlan, err = c.applyPolicy(&config, snapshot, served, transit); err != nil {
			return agentcore.Artifact{}, err
		}
	}
	// Transit inbounds go after the policy: it indexes Inbounds by the
	// position of each served listener.
	for _, forward := range transit.Forwards {
		config.Inbounds = append(config.Inbounds, compileForward(forward))
	}
	for _, link := range transit.LinksIn {
		inbound, err := c.compileLinkIn(release, link)
		if err != nil {
			return agentcore.Artifact{}, err
		}
		if port, behindFront := transit.LinkLoopback[link.Key]; behindFront {
			moveToLoopback(inbound, port)
		}
		config.Inbounds = append(config.Inbounds, inbound)
	}
	for _, front := range transit.Fronts {
		config.Inbounds = append(config.Inbounds, compileFront(front, transit))
	}
	for _, probe := range transit.Probes {
		config.Inbounds = append(config.Inbounds, compileProbeInbound(probe))
	}
	policy := snapshot.DestinationPolicy
	applyEgress(&config, transit.Unrouted(served), transit.Egress, policy != nil && policy.AuditEgress)
	var issues []agentcore.ArtifactIssue
	if len(groups) > 0 {
		var err error
		if issues, err = c.applyRoutes(&config, snapshot, policyPlan, transit, groups); err != nil {
			return agentcore.Artifact{}, err
		}
	}
	issues = append(issues, agentcore.SourceRuleIssues(policyPlan, served, unfit)...)
	// The guard goes first so routeTransit, which prepends, ends up ahead of it:
	// relayed traffic is never judged by it, and it precedes the policy.
	if err := c.applyGuard(&config, snapshot, guardable); err != nil {
		return agentcore.Artifact{}, err
	}
	routeTransit(&config, transitInboundTags(transit))
	routeFronts(&config, transit)
	routeProbes(&config, transit.Probes)

	encoded, err := json.MarshalIndent(config, "", "  ")
	if err != nil {
		return agentcore.Artifact{}, fmt.Errorf("encode xray config: %w", err)
	}
	encoded = append(encoded, '\n')
	if len(encoded) > agentcore.MaxRoutedConfigBytes && len(transit.Routes) > 0 {
		for _, key := range served {
			if _, routed := transit.Routes[key]; routed {
				return agentcore.Artifact{}, agentcore.ListenerError(key,
					fmt.Errorf("the compiled configuration is %d bytes, more than the %d a routed compile may take", len(encoded), agentcore.MaxRoutedConfigBytes))
			}
		}
	}
	digest := sha256.Sum256(encoded)
	return agentcore.Artifact{Config: encoded, Digest: hex.EncodeToString(digest[:]), Assets: config.assets, Issues: issues, Rejected: agentcore.DedupeRejected(rejected)}, nil
}

func (c Compiler) compileInbound(release corecatalog.Release, listener protocol.Listener, clients []protocol.Client, rejected *[]*agentcore.ObjectError) (map[string]any, bool, string, error) {
	var spec listenerSpec
	if err := strictJSON(listener.Config, &spec); err != nil {
		return nil, false, "", fmt.Errorf("decode listener config: %w", err)
	}
	if !spec.Enabled {
		return nil, false, "", nil
	}
	if spec.Port < 1 || spec.Port > 65535 {
		return nil, false, "", fmt.Errorf("port %d is outside 1..65535", spec.Port)
	}
	protocolName := strings.ToLower(strings.TrimSpace(spec.Protocol))
	switch protocolName {
	case "vless", "vmess", "trojan", "shadowsocks":
	default:
		return nil, false, "", fmt.Errorf("protocol %q is not supported by the Xray compiler", spec.Protocol)
	}
	settings, err := jsonObject(spec.Settings)
	if err != nil {
		return nil, false, "", fmt.Errorf("settings: %w", err)
	}
	users := make([]any, 0, len(clients))
	// Clients are in key order. A credential is validated first (an empty one is
	// "required"), then compared with the earlier clients': the later duplicate
	// is left off this listener and reported rejected; the rest compile.
	credentials := agentcore.NewCredentialSet(protocolName, true)
	for _, client := range clients {
		user, err := compileUser(protocolName, client)
		if err != nil {
			return nil, false, "", compileClientError(client.Key, err)
		}
		if original, duplicate := credentials.Add(client); duplicate {
			*rejected = append(*rejected, agentcore.DuplicateCredentialRejection(client.Key, original, listener.Key))
			continue
		}
		users = append(users, user)
	}
	settings["clients"] = users
	inbound := map[string]any{
		"tag": "psp-" + string(listener.Key), "port": spec.Port,
		"protocol": protocolName, "settings": settings,
	}
	listen := strings.TrimSpace(spec.Listen)
	if listen != "" {
		inbound["listen"] = listen
	}
	if stream, present, err := optionalJSONObject(spec.StreamSettings); err != nil {
		return nil, false, "", fmt.Errorf("stream_settings: %w", err)
	} else if present {
		if err := c.applyRealityCompatibility(release, stream); err != nil {
			return nil, false, "", err
		}
		inbound["streamSettings"] = stream
	}
	if sniffing, present, err := optionalJSONObject(spec.Sniffing); err != nil {
		return nil, false, "", fmt.Errorf("sniffing: %w", err)
	} else if present {
		inbound["sniffing"] = sniffing
	}
	if allocate, present, err := optionalJSONObject(spec.Allocate); err != nil {
		return nil, false, "", fmt.Errorf("allocate: %w", err)
	} else if present {
		inbound["allocate"] = allocate
	}
	bindHost := listen
	if bindHost == "" {
		bindHost = "0.0.0.0"
	}
	return inbound, true, net.JoinHostPort(bindHost, fmt.Sprintf("%d", spec.Port)), nil
}

// compileForward relays the port to the target unchanged. dokodemo-door does
// no authentication and no sniffing: the landing behind it does both.
func compileForward(forward protocol.Forward) map[string]any {
	inbound := map[string]any{
		"tag": agentcore.ForwardTag(forward.Key), "port": forward.Port, "protocol": "dokodemo-door",
		"settings": map[string]any{
			"address": forward.Target, "port": forward.TargetPort, "network": forward.Network,
		},
	}
	if forward.Listen != "" {
		inbound["listen"] = forward.Listen
	}
	return inbound
}

// routeTransit puts one rule FIRST that sends every forward and incoming link
// straight to the direct outbound. Without it, a policy rule that names no
// inbound (a CIDR or "private" block, say) would also judge relayed traffic:
// a forward's destination is always the landing, often on a private address on
// a leased line, and a link's traffic was already judged by the entry, under
// the rules of this server that PSP compiled into it. The tag stays
// "transit-forwards" so a node that only relays forwards keeps its digest.
func routeTransit(config *xrayConfig, tags []string) {
	if len(tags) == 0 {
		return
	}
	rule := map[string]any{"type": "field", "ruleTag": "transit-forwards", "inboundTag": tags, "outboundTag": "direct"}
	if config.Routing == nil {
		config.Routing = map[string]any{"domainStrategy": "AsIs", "rules": []map[string]any{rule}}
		return
	}
	rules, _ := config.Routing["rules"].([]map[string]any)
	config.Routing["rules"] = append([]map[string]any{rule}, rules...)
}

// compileProbeInbound is a link's probe inbound: a loopback dokodemo-door whose
// fixed destination is the link URL's endpoint. It has no user and no sniffing.
func compileProbeInbound(probe agentcore.ProbeInbound) map[string]any {
	return map[string]any{
		"tag": agentcore.ProbeTag(probe.Link), "listen": agentcore.ProbeListen, "port": probe.Port,
		"protocol": "dokodemo-door",
		"settings": map[string]any{"address": probe.Host, "port": probe.TargetPort, "network": "tcp"},
	}
}

// routeProbes puts one rule per probe inbound ahead of everything, the transit
// rule included: a probe leaves through the link it tests and is never judged
// by the destination policy, so a policy that blocks the link URL's address
// does not turn a healthy link into a failing one.
func routeProbes(config *xrayConfig, probes []agentcore.ProbeInbound) {
	if len(probes) == 0 {
		return
	}
	front := make([]map[string]any, 0, len(probes))
	for _, probe := range probes {
		front = append(front, map[string]any{
			"type": "field", "ruleTag": agentcore.ProbeTag(probe.Link),
			"inboundTag": []string{agentcore.ProbeTag(probe.Link)}, "outboundTag": agentcore.LinkTag(probe.Link),
		})
	}
	if config.Routing == nil {
		config.Routing = map[string]any{"domainStrategy": "AsIs", "rules": front}
		return
	}
	rules, _ := config.Routing["rules"].([]map[string]any)
	config.Routing["rules"] = append(front, rules...)
}

func compileUser(protocolName string, client protocol.Client) (map[string]any, error) {
	credential := client.Credentials
	if strings.TrimSpace(credential.Username) == "" {
		return nil, errors.New("username/email is required for stable statistics")
	}
	user := map[string]any{"email": credential.Username, "level": 0}
	switch protocolName {
	case "vless":
		if strings.TrimSpace(credential.UUID) == "" {
			return nil, errors.New("UUID is required for VLESS")
		}
		user["id"] = credential.UUID
		if credential.Flow != "" {
			user["flow"] = credential.Flow
		}
	case "vmess":
		if strings.TrimSpace(credential.UUID) == "" {
			return nil, errors.New("UUID is required for VMess")
		}
		user["id"] = credential.UUID
		user["alterId"] = 0
	case "trojan":
		if credential.Password == "" {
			return nil, errors.New("password is required for Trojan")
		}
		user["password"] = credential.Password
	case "shadowsocks":
		if credential.Password == "" {
			return nil, errors.New("password is required for Shadowsocks")
		}
		user["password"] = credential.Password
	}
	return user, nil
}

func strictJSON(raw []byte, target any) error {
	decoder := json.NewDecoder(strings.NewReader(string(raw)))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(target); err != nil {
		return err
	}
	var trailing any
	if err := decoder.Decode(&trailing); !errors.Is(err, io.EOF) {
		if err == nil {
			return errors.New("trailing JSON value")
		}
		return fmt.Errorf("trailing JSON value: %w", err)
	}
	return nil
}

func jsonObject(raw string) (map[string]any, error) {
	if strings.TrimSpace(raw) == "" {
		return map[string]any{}, nil
	}
	var result map[string]any
	if err := json.Unmarshal([]byte(raw), &result); err != nil {
		return nil, err
	}
	if result == nil {
		return nil, errors.New("must be a JSON object")
	}
	return result, nil
}

func optionalJSONObject(raw string) (map[string]any, bool, error) {
	if strings.TrimSpace(raw) == "" {
		return nil, false, nil
	}
	object, err := jsonObject(raw)
	return object, true, err
}

func validateLoopbackEndpoint(endpoint string) error {
	host, port, err := net.SplitHostPort(endpoint)
	if err != nil {
		return err
	}
	ip := net.ParseIP(host)
	if ip == nil || !ip.IsLoopback() || port == "" {
		return errors.New("must be a loopback IP and port")
	}
	return nil
}

func validLogLevel(level string) bool {
	switch level {
	case "none", "error", "warning", "info", "debug":
		return true
	default:
		return false
	}
}

func compileListenerError(key protocol.ListenerKey, err error) error {
	return &CompileError{Stream: protocol.StreamConfig, Key: string(key), Code: objectRejected, Err: err}
}

func compileClientError(key protocol.ClientKey, err error) error {
	return &CompileError{Stream: protocol.StreamRoster, Key: string(key), Code: objectRejected, Err: err}
}

var _ agentcore.Compiler = Compiler{}
