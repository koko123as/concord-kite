//go:build with_ebpf && (linux || android)

// Test-only reference driver (never part of the module or any artifact). build.sh copies it into
// an external reF1nd/sing-ebpf @ c897f17c110c checkout as internal/core/zz_goref_driver_test.go
// and builds the package's test binary; run with -test.run '^TestGorefTCPolicyDriver$' it reads
// JSON-line operations on stdin and answers each with one "GOREF {...}" line on stdout.
//
// It drives the real (*TCBackend).UpdatePolicy (policy_update.go) and CompileActionPolicy
// (policy_compiler.go) through the policyMapOps fault-injection seam the upstream tests use
// (policy_update_test.go), over an in-memory map store with these rules, mirrored by the Rust
// side (native/core-ebpf/tc/src/policy_update_goref.rs):
//   - replaceCIDR applies destinationCIDRPolicyDelta; the forward call labelled failLabel fails
//     without writing, and when failRollback is set every later write of any map fails too;
//   - port / MAC writes fail only in that broken state;
//   - updateControl fails when failControl is set.
package core

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"slices"
	"sort"
	"testing"

	CiliumEBPF "github.com/cilium/ebpf"
)

type gorefScope struct {
	Default uint8 `json:"default"`
	UID     []struct {
		Start, End uint32
		Action     uint8
	} `json:"uid"`
	SourceCIDR []gorefCIDR `json:"source_cidr"`
	SourceMAC  []struct {
		MAC    string `json:"mac"`
		Action uint8  `json:"action"`
	} `json:"source_mac"`
	DestinationCIDR []gorefCIDR `json:"destination_cidr"`
	DestinationPort []struct {
		Protocol uint8  `json:"protocol"`
		Port     uint16 `json:"port"`
		Action   uint8  `json:"action"`
		After    bool   `json:"after"`
		Drop     bool   `json:"drop"`
	} `json:"destination_port"`
}

type gorefCIDR struct {
	Prefix string `json:"prefix"`
	Action uint8  `json:"action"`
	Echo   bool   `json:"echo"`
}

type gorefPolicy struct {
	Local  gorefScope `json:"local"`
	Shared gorefScope `json:"shared"`
}

type gorefOp struct {
	Op           string      `json:"op"`
	Policy       gorefPolicy `json:"policy"`
	EnableLocal  bool        `json:"enable_local"`
	EnableShared bool        `json:"enable_shared"`
	ICMP         bool        `json:"icmp"`
	Caps         [4]uint32   `json:"caps"`
	Flags        uint32      `json:"flags"`
	FailLabel    string      `json:"fail_label"`
	FailRollback bool        `json:"fail_rollback"`
	FailControl  bool        `json:"fail_control"`
	FailLPM      bool        `json:"fail_lpm"`
}

func (p gorefPolicy) compile() (CompiledPolicy, error) {
	conv := func(s gorefScope) ActionScope {
		out := ActionScope{Default: Decision(s.Default)}
		for _, u := range s.UID {
			out.UID = append(out.UID, UIDDecision{Start: u.Start, End: u.End, Action: Decision(u.Action)})
		}
		cidrs := func(in []gorefCIDR) (r []CIDRDecision) {
			for _, c := range in {
				r = append(r, CIDRDecision{Prefix: netip.MustParsePrefix(c.Prefix), Action: Decision(c.Action), EchoReply: c.Echo})
			}
			return
		}
		out.SourceCIDR = cidrs(s.SourceCIDR)
		out.DestinationCIDR = cidrs(s.DestinationCIDR)
		for _, m := range s.SourceMAC {
			hw, err := net.ParseMAC(m.MAC)
			if err != nil {
				panic(err)
			}
			out.SourceMAC = append(out.SourceMAC, MACDecision{Address: MACAddress(hw), Action: Decision(m.Action)})
		}
		for _, d := range s.DestinationPort {
			out.DestinationPort = append(out.DestinationPort, PortDecision{Protocol: d.Protocol, Port: d.Port,
				Action: Decision(d.Action), AfterSelectors: d.After, DropIfSelected: d.Drop})
		}
		return out
	}
	return CompileActionPolicy(ActionPolicy{Local: conv(p.Local), Shared: conv(p.Shared)})
}

var gorefTCMaps = []string{
	"tc_local_force4", "tc_local_force6", "tc_shared_force4", "tc_shared_force6",
	"tc_include_source_ipv4", "tc_include_source_ipv6", "tc_exclude_source_ipv4", "tc_exclude_source_ipv6",
	"tc_include_source_mac", "tc_exclude_source_mac",
	"tc_local_bypass_ipv4", "tc_local_bypass_ipv6", "tc_local_bypass_port",
	"tc_shared_bypass_ipv4", "tc_shared_bypass_ipv6", "tc_shared_bypass_port",
}

type gorefStore struct {
	names        map[*CiliumEBPF.Map]string
	cidr         map[string]map[netip.Prefix]struct{}
	ports        map[string]map[tcPortKey]uint8
	macs         map[string]map[MACAddress]struct{}
	failLabel    string
	failRollback bool
	broken       bool
	failControl  bool
	failLPM      bool
}

var errGorefInjected = errors.New("injected failure")
var errGorefLPM = errors.New("injected LPM refusal")

func (s *gorefStore) write() error {
	if s.broken {
		return errGorefInjected
	}
	return nil
}

func (s *gorefStore) ops() *policyMapOps {
	return &policyMapOps{
		updatePort: func(m *CiliumEBPF.Map, key tcPortKey, action uint8) error {
			if err := s.write(); err != nil {
				return err
			}
			s.ports[s.names[m]][key] = action
			return nil
		},
		deletePort: func(m *CiliumEBPF.Map, key tcPortKey) error {
			if err := s.write(); err != nil {
				return err
			}
			delete(s.ports[s.names[m]], key)
			return nil
		},
		updateMAC: func(m *CiliumEBPF.Map, key any) error {
			if err := s.write(); err != nil {
				return err
			}
			s.macs[s.names[m]][key.(*tcMACKey).Address] = struct{}{}
			return nil
		},
		deleteMAC: func(m *CiliumEBPF.Map, key any) error {
			if err := s.write(); err != nil {
				return err
			}
			delete(s.macs[s.names[m]], key.(*tcMACKey).Address)
			return nil
		},
		replaceCIDR: func(m *CiliumEBPF.Map, current, next []netip.Prefix, capacity uint32, label string) error {
			if err := s.write(); err != nil {
				return err
			}
			if label == s.failLabel {
				s.failLabel = ""
				s.broken = s.failRollback
				return errGorefInjected
			}
			additions, removals := destinationCIDRPolicyDelta(current, next)
			bucket := s.cidr[s.names[m]]
			for _, p := range removals {
				delete(bucket, p)
			}
			for _, p := range additions {
				bucket[p] = struct{}{}
			}
			return nil
		},
		checkLPMCompat: func(string, int) error {
			if s.failLPM {
				return errGorefLPM
			}
			return nil
		},
		updateControl: func() error {
			if s.failControl {
				return errGorefInjected
			}
			return nil
		},
	}
}

func (s *gorefStore) fill(p CompiledPolicy) {
	put := func(name string, prefixes []netip.Prefix) {
		for _, x := range prefixes {
			s.cidr[name][x] = struct{}{}
		}
	}
	put("tc_local_force4", p.localForce.ipv4)
	put("tc_local_force6", p.localForce.ipv6)
	put("tc_shared_force4", p.sharedForce.ipv4)
	put("tc_shared_force6", p.sharedForce.ipv6)
	put("tc_include_source_ipv4", p.includeSource.ipv4)
	put("tc_include_source_ipv6", p.includeSource.ipv6)
	put("tc_exclude_source_ipv4", p.excludeSource.ipv4)
	put("tc_exclude_source_ipv6", p.excludeSource.ipv6)
	put("tc_local_bypass_ipv4", p.localInitialBypass.ipv4)
	put("tc_local_bypass_ipv6", p.localInitialBypass.ipv6)
	put("tc_shared_bypass_ipv4", p.sharedInitialBypass.ipv4)
	put("tc_shared_bypass_ipv6", p.sharedInitialBypass.ipv6)
	for _, e := range p.localBypassPortEntries {
		s.ports["tc_local_bypass_port"][e.key] = e.action
	}
	for _, e := range p.sharedBypassPortEntries {
		s.ports["tc_shared_bypass_port"][e.key] = e.action
	}
	for _, a := range p.includeSourceMAC {
		s.macs["tc_include_source_mac"][a] = struct{}{}
	}
	for _, a := range p.excludeSourceMAC {
		s.macs["tc_exclude_source_mac"][a] = struct{}{}
	}
}

func (s *gorefStore) dump() map[string][]string {
	out := map[string][]string{}
	for name, b := range s.cidr {
		l := []string{}
		for p := range b {
			l = append(l, p.String())
		}
		sort.Strings(l)
		out[name] = l
	}
	for name, b := range s.ports {
		l := []string{}
		for k, a := range b {
			l = append(l, fmt.Sprintf("%d/%d=%d", k.Protocol, k.Port, a))
		}
		sort.Strings(l)
		out[name] = l
	}
	for name, b := range s.macs {
		l := []string{}
		for a := range b {
			l = append(l, net.HardwareAddr(a[:]).String())
		}
		sort.Strings(l)
		out[name] = l
	}
	return out
}

func TestGorefTCPolicyDriver(t *testing.T) {
	if os.Getenv("GOREF_DRIVER") != "1" {
		t.Skip("driver mode only")
	}
	in := bufio.NewScanner(os.Stdin)
	in.Buffer(make([]byte, 1<<20), 1<<24)
	var backend *TCBackend
	var store *gorefStore
	answer := func(v map[string]any) {
		b, _ := json.Marshal(v)
		fmt.Fprintf(os.Stdout, "GOREF %s\n", b)
	}
	for in.Scan() {
		var o gorefOp
		if err := json.Unmarshal(in.Bytes(), &o); err != nil {
			panic(err)
		}
		switch o.Op {
		case "init":
			initial, err := o.Policy.compile()
			if err != nil {
				backend = nil
				answer(map[string]any{"compile_err": true, "compile_msg": err.Error()})
				continue
			}
			maps := make(map[string]*CiliumEBPF.Map)
			store = &gorefStore{names: map[*CiliumEBPF.Map]string{}, cidr: map[string]map[netip.Prefix]struct{}{},
				ports: map[string]map[tcPortKey]uint8{}, macs: map[string]map[MACAddress]struct{}{}}
			for _, name := range gorefTCMaps {
				m := new(CiliumEBPF.Map)
				maps[name] = m
				store.names[m] = name
				switch {
				case slices.Contains([]string{"tc_local_bypass_port", "tc_shared_bypass_port"}, name):
					store.ports[name] = map[tcPortKey]uint8{}
				case slices.Contains([]string{"tc_include_source_mac", "tc_exclude_source_mac"}, name):
					store.macs[name] = map[MACAddress]struct{}{}
				default:
					store.cidr[name] = map[netip.Prefix]struct{}{}
				}
			}
			store.fill(initial)
			backend = &TCBackend{
				runtime:       &tcRuntime{maps: maps},
				controlMapFD:  -1,
				control:       tcControl{Enabled: 1, Flags: o.Flags},
				enableLocal:   o.EnableLocal,
				enableShared:  o.EnableShared,
				policy:        initial.clone(),
				policyOps:     store.ops(),
				localPortCap:  o.Caps[0],
				sharedPortCap: o.Caps[1],
				sourceCIDRCap: o.Caps[2],
				sourceMACCap:  o.Caps[3],
			}
			if o.ICMP {
				backend.icmpEchoReply = &ICMPEchoReplyBackend{}
			}
			answer(map[string]any{"compile_err": false})
		case "update":
			next, err := o.Policy.compile()
			if err != nil || backend == nil {
				msg := "no backend"
				if err != nil {
					msg = err.Error()
				}
				answer(map[string]any{"compile_err": true, "compile_msg": msg})
				continue
			}
			store.failLabel, store.failRollback, store.broken = o.FailLabel, o.FailRollback, false
			store.failControl, store.failLPM = o.FailControl, o.FailLPM
			changed, err := backend.UpdatePolicy(next)
			kind := ""
			switch {
			case err == nil:
			case errors.Is(err, ErrImmutablePolicy):
				kind = "immutable"
			case errors.Is(err, ErrPolicyCapacity):
				kind = "capacity"
			case errors.Is(err, errGorefLPM):
				kind = "lpm"
			default:
				kind = "other"
			}
			backend.access.Lock()
			usable := backend.requireUsableLocked() == nil
			backend.access.Unlock()
			answer(map[string]any{
				"compile_err": false, "changed": changed, "kind": kind, "usable": usable,
				"flags": backend.control.Flags, "enabled": backend.control.Enabled, "maps": store.dump(),
			})
		default:
			panic("unknown op " + o.Op)
		}
	}
}
