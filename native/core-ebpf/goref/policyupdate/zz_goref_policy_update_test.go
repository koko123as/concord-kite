//go:build with_ebpf && (linux || android)

// Test-only reference driver (never part of the module or any artifact). build-policy-update.sh
// copies it into an external reF1nd/sing-box @ 8fcc403 checkout as
// protocol/ebpf/zz_goref_policy_update_test.go and builds the package's test binary; run with
// -test.run '^TestGorefPolicyUpdateDriver$' and GOREF_DRIVER=1 it reads JSON-line operations on
// stdin and answers each with one "GOREF {...}" line on stdout.
//
// It drives the real *Inbound policy half (inbound_policy.go: startPolicySubscriptions,
// prepareInitialPolicyLocked / commitInitialPolicyCandidateLocked, recordInitialPolicyBackendsLocked,
// the rule-set subscription callbacks, onRouteRuleStatusChanged, reconcilePolicyLocked and
// applyCompiledPolicyToBackends) and the real action_policy.go candidate / fingerprint builder.
// Mirrored by native/core-ebpf/config/src/policy_update_goref.rs. The pieces that are not
// sing-box's own:
//   - the router is the package's dynamicPolicyTestRouter with no route rules (concord's pre-match
//     is always empty, so every scope rule set is an explicit bypass_rule_set);
//   - a rule set is gorefRuleSet below: a fixed prefix list, ExtractIPSet as one IPSet, counted
//     references and callbacks;
//   - the reconcile's only possible backend is a zero-value commonEBPF.TCBackend behind
//     newUnstartedTCRuntime (UpdatePolicy fails "uninitialized TC eBPF backend",
//     RequiresRebuild false), as dynamic_policy_test.go's rollback test does;
//   - "apply" calls applyCompiledPolicyToBackends directly with scripted compiledPolicyBackend
//     values (their apply / requiresRebuild funcs are the seam).
package ebpf

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"reflect"
	"sort"
	"testing"

	commonEBPF "github.com/CHIZI-0618/sing-ebpf"
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/log"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/common/x/list"
	"go4.org/netipx"
)

type gorefRuleSet struct {
	adapter.RuleSet // nil: the explicit-set path only calls the methods below
	name      string
	prefixes  []netip.Prefix
	refs      int
	callbacks list.List[adapter.RuleSetUpdateCallback]
}

func (s *gorefRuleSet) Name() string { return s.name }
func (s *gorefRuleSet) ExtractIPSet() []*netipx.IPSet {
	if len(s.prefixes) == 0 {
		return nil
	}
	var b netipx.IPSetBuilder
	for _, p := range s.prefixes {
		b.AddPrefix(p)
	}
	set, err := b.IPSet()
	if err != nil {
		panic(err)
	}
	return []*netipx.IPSet{set}
}
func (s *gorefRuleSet) IncRef() { s.refs++ }
func (s *gorefRuleSet) DecRef() { s.refs-- }
func (s *gorefRuleSet) RegisterCallback(cb adapter.RuleSetUpdateCallback) *list.Element[adapter.RuleSetUpdateCallback] {
	return s.callbacks.PushBack(cb)
}
func (s *gorefRuleSet) UnregisterCallback(e *list.Element[adapter.RuleSetUpdateCallback]) {
	s.callbacks.Remove(e)
}
func (s *gorefRuleSet) fire() {
	var snapshot []adapter.RuleSetUpdateCallback
	for e := s.callbacks.Front(); e != nil; e = e.Next() {
		snapshot = append(snapshot, e.Value)
	}
	for _, cb := range snapshot {
		cb(s)
	}
}

// hugePrefixes: 65537 non-adjacent IPv4 /32s, one over maxDestinationCIDRPolicyEntries, so
// CompileActionPolicy fails ("... CIDR policy exceeds map capacity", no sentinel).
func hugePrefixes() []netip.Prefix {
	out := make([]netip.Prefix, 0, 65537)
	for n := uint32(0); n < 65537; n++ {
		v := uint32(10)<<24 + 2*n
		out = append(out, netip.PrefixFrom(netip.AddrFrom4([4]byte{byte(v >> 24), byte(v >> 16), byte(v >> 8), byte(v)}), 32))
	}
	return out
}

func parsePrefixes(in []string, huge bool) []netip.Prefix {
	if huge {
		return hugePrefixes()
	}
	var out []netip.Prefix
	for _, s := range in {
		out = append(out, netip.MustParsePrefix(s))
	}
	return out
}

type gorefPUOp struct {
	Op            string              `json:"op"`
	Local         bool                `json:"local"`
	Shared        bool                `json:"shared"`
	LocalPrivate  bool                `json:"local_private"`
	SharedPrivate bool                `json:"shared_private"`
	LocalSets     []string            `json:"local_sets"`
	SharedSets    []string            `json:"shared_sets"`
	Sets          map[string][]string `json:"sets"`
	TC            bool                `json:"tc"`
	Tag           string              `json:"tag"`
	Prefixes      []string            `json:"prefixes"`
	Huge          bool                `json:"huge"`
	Retry         bool                `json:"retry"`
	Targets       []gorefPUTarget     `json:"targets"`
}

// gorefPUTarget is one scripted backend for "apply": its forward call (the first) and its revert
// call (the second) each succeed ("") or fail ("other" or "capacity").
type gorefPUTarget struct {
	Name    string `json:"name"`
	Local   bool   `json:"local"`
	Shared  bool   `json:"shared"`
	Forward string `json:"forward"`
	Revert  string `json:"revert"`
	Rebuild bool   `json:"rebuild"`
}

type gorefPUDriver struct {
	t       *testing.T
	inbound *Inbound
	router  *dynamicPolicyTestRouter
	sets    map[string]*gorefRuleSet
	tc      bool
}

func gorefOutcome(o tcSharedRewriteOutcome) string {
	switch o {
	case tcSharedRewriteSettled:
		return "settled"
	case tcSharedRewriteRecoverable:
		return "recoverable"
	case tcSharedRewriteUnrecoverable:
		return "unrecoverable"
	default:
		return fmt.Sprint("other:", int(o))
	}
}

func prefixStrings(ds []commonEBPF.CIDRDecision) []string {
	out := []string{}
	for _, d := range ds {
		out = append(out, d.Prefix.String())
	}
	return out
}

func backendJSON(v bypassRuleSetBackendVersion) map[string]any {
	return map[string]any{"known": v.known, "version": v.version}
}

func (d *gorefPUDriver) scope(s *bypassRuleSetState) map[string]any {
	var ruleSets []string
	for _, rs := range s.ruleSets {
		ruleSets = append(ruleSets, rs.Name())
	}
	subscribed := []string{}
	for tag := range s.subscriptions {
		subscribed = append(subscribed, tag)
	}
	sort.Strings(subscribed)
	fp := s.expectedFingerprint
	return map[string]any{
		"started":            s.started,
		"dirty":              s.dirty,
		"needs_retry":        s.needsRetry,
		"inconsistent":       s.inconsistent,
		"retry_count":        s.retryCount,
		"generation":         s.generation,
		"applied_generation": s.appliedGeneration,
		"policy":             prefixStrings(s.policy),
		"expected_policy":    prefixStrings(s.expectedPolicy),
		"policy_version":     s.policyVersion,
		"expected_version":   s.expectedVersion,
		"rule_sets":          append([]string{}, ruleSets...),
		"subscribed":         subscribed,
		"expected_fp_zero":   reflect.DeepEqual(fp, scopePolicyFingerprint{}),
		"confirmed_fp_zero":  reflect.DeepEqual(s.confirmedFingerprint, scopePolicyFingerprint{}),
		// P5: which fingerprint slices are nil (zero value) rather than empty
		"expected_fp_nil": map[string]bool{
			"destinations": fp.destinations == nil, "force": fp.force == nil, "ports": fp.ports == nil,
			"include_source": fp.includeSource == nil, "exclude_source": fp.excludeSource == nil,
			"include_mac": fp.includeMAC == nil, "exclude_mac": fp.excludeMAC == nil,
		},
		"tc":      backendJSON(s.tc),
		"cgroup":  backendJSON(s.cgroup),
		"rewrite": backendJSON(s.shared),
	}
}

func (d *gorefPUDriver) state() map[string]any {
	i := d.inbound
	woke := false
	select {
	case <-i.policyWake:
		woke = true
	default:
	}
	refs := map[string]int{}
	for tag, s := range d.sets {
		refs[tag] = s.refs
	}
	return map[string]any{
		"local":  d.scope(&i.localBypassRules),
		"shared": d.scope(&i.sharedBypassRules),
		"woke":   woke,
		"refs":   refs,
	}
}

func (d *gorefPUDriver) newInbound(op gorefPUOp) map[string]any {
	d.sets = map[string]*gorefRuleSet{}
	adapterSets := map[string]adapter.RuleSet{}
	for tag, prefixes := range op.Sets {
		s := &gorefRuleSet{name: tag, prefixes: parsePrefixes(prefixes, false)}
		d.sets[tag] = s
		adapterSets[tag] = s
	}
	d.router = newDynamicPolicyTestRouter(d.t, adapterSets)
	i := &Inbound{
		router:     d.router,
		logger:     log.NewNOPFactory().Logger(),
		dataPlanes: newDataPlanePlan(op.Local, localDataPlaneSocketAssign, op.Shared, ""),
		enableTCP:  true,
		enableUDP:  true,
		inboundWorkers: inboundWorkers{
			policyWake: make(chan struct{}, 1),
		},
	}
	i.localPolicy.BypassPrivateAddress = op.LocalPrivate
	i.sharedBypassPrivate = op.SharedPrivate
	for _, tag := range op.LocalSets {
		i.localBypassRules.explicitRuleSets = append(i.localBypassRules.explicitRuleSets, d.sets[tag])
	}
	for _, tag := range op.SharedSets {
		i.sharedBypassRules.explicitRuleSets = append(i.sharedBypassRules.explicitRuleSets, d.sets[tag])
	}
	d.inbound = i
	d.tc = op.TC
	i.startPolicySubscriptions()
	plan, err := i.prepareInitialPolicyLocked()
	if err != nil {
		out := d.state()
		out["error"] = err.Error()
		return out
	}
	i.commitInitialPolicyCandidateLocked(plan)
	if op.TC {
		i.tcDataPlane = newUnstartedTCRuntime(&commonEBPF.TCBackend{})
		i.recordInitialPolicyBackendsLocked()
	}
	return d.state()
}

func gorefPUError(kind, name string) error {
	switch kind {
	case "capacity":
		return E.Cause(commonEBPF.ErrPolicyCapacity, name, " cap")
	default:
		return errors.New("boom " + name)
	}
}

// apply: a fresh inbound at policy version 1 everywhere (every backend known at 1), then
// applyCompiledPolicyToBackends(targets, zero, zero, 1, 1, 2, 2).
func (d *gorefPUDriver) apply(op gorefPUOp) map[string]any {
	i := &Inbound{
		logger:     log.NewNOPFactory().Logger(),
		dataPlanes: newDataPlanePlan(op.Local, localDataPlaneSocketAssign, op.Shared, ""),
		inboundWorkers: inboundWorkers{
			policyWake: make(chan struct{}, 1),
		},
	}
	d.inbound, d.sets = i, map[string]*gorefRuleSet{}
	for _, s := range []*bypassRuleSetState{&i.localBypassRules, &i.sharedBypassRules} {
		s.policyVersion, s.expectedVersion = 1, 2
		s.tc = bypassRuleSetBackendVersion{version: 1, known: true}
		s.cgroup = bypassRuleSetBackendVersion{version: 1, known: true}
		s.shared = bypassRuleSetBackendVersion{version: 1, known: true}
	}
	var calls []string
	var targets []compiledPolicyBackend
	for _, spec := range op.Targets {
		spec := spec
		count := 0
		target := compiledPolicyBackend{
			name:   spec.Name,
			local:  spec.Local,
			shared: spec.Shared,
			apply: func(commonEBPF.CompiledPolicy) (bool, error) {
				count++
				kind := spec.Forward
				label := "forward"
				if count > 1 {
					kind, label = spec.Revert, "revert"
				}
				calls = append(calls, spec.Name+":"+label)
				if kind == "" {
					return true, nil
				}
				return false, gorefPUError(kind, spec.Name)
			},
			requiresRebuild: func() bool { return spec.Rebuild },
		}
		local, shared := &i.localBypassRules.tc, &i.sharedBypassRules.tc
		switch spec.Name {
		case "cgroup":
			local, shared = &i.localBypassRules.cgroup, &i.sharedBypassRules.cgroup
		case "packet_rewrite":
			local, shared = &i.localBypassRules.shared, &i.sharedBypassRules.shared
		}
		if spec.Local {
			target.localState = local
		}
		if spec.Shared {
			target.sharedState = shared
		}
		targets = append(targets, target)
	}
	outcome, err := i.applyCompiledPolicyToBackends(targets, commonEBPF.CompiledPolicy{}, commonEBPF.CompiledPolicy{}, 1, 1, 2, 2)
	out := d.state()
	out["outcome"] = gorefOutcome(outcome)
	out["error"] = ""
	if err != nil {
		out["error"] = err.Error()
	}
	out["calls"] = append([]string{}, calls...)
	return out
}

func (d *gorefPUDriver) handle(op gorefPUOp) map[string]any {
	switch op.Op {
	case "new":
		return d.newInbound(op)
	case "set":
		s := d.sets[op.Tag]
		s.prefixes = parsePrefixes(op.Prefixes, op.Huge)
		s.fire()
		return d.state()
	case "status":
		d.router.notifyRuleStatusChanged()
		return d.state()
	case "reconcile":
		outcome := d.inbound.reconcilePolicyLocked(op.Retry)
		out := d.state()
		out["outcome"] = gorefOutcome(outcome)
		return out
	case "apply":
		return d.apply(op)
	default:
		panic("unknown op " + op.Op)
	}
}

func TestGorefPolicyUpdateDriver(t *testing.T) {
	if os.Getenv("GOREF_DRIVER") != "1" {
		t.Skip("reference driver; run by the Rust differential test")
	}
	driver := &gorefPUDriver{t: t}
	in := bufio.NewScanner(os.Stdin)
	in.Buffer(make([]byte, 1<<20), 1<<26)
	for in.Scan() {
		var op gorefPUOp
		if err := json.Unmarshal(in.Bytes(), &op); err != nil {
			panic(err)
		}
		answer, err := json.Marshal(driver.handle(op))
		if err != nil {
			panic(err)
		}
		fmt.Printf("GOREF %s\n", answer)
	}
}
