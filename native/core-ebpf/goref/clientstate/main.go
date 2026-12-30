// Test-only reference driver (never built into the module or any artifact): feeds JSON-line
// operations to sing-box protocol/ebpf/udp_client_state.go (with inline_map.go and
// udp_session_registry.go, reF1nd/sing-box @ 8fcc403) and prints each call's result, the
// backend calls it made and the observable state of every session generation seen so far.
// build.sh copies the three files from the external checkout, renames their package to main and
// points the sing-ebpf / sing exceptions imports at fakeebpf / fakee (the TC map operations are
// scripted per call); the logic is untouched.
package main

import (
	"bufio"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net"
	"net/netip"
	"os"
	"sort"
	"strings"

	commonEBPF "goref/clientstate/fakeebpf"
)

var keys = []udpSessionKey{
	{Source: netip.MustParseAddrPort("192.0.2.10:5000"), Scope: udpSessionScopeLocalTC},
	{Source: netip.MustParseAddrPort("[2001:db8::10]:5000"), Scope: udpSessionScopeSharedTC, SocketCookie: 9, InterfaceIndex: 2},
}

var destinations = []netip.AddrPort{
	netip.MustParseAddrPort("1.1.1.1:53"),
	netip.MustParseAddrPort("8.8.8.8:53"),
	netip.MustParseAddrPort("[2001:db8::1]:53"),
	netip.MustParseAddrPort("[::ffff:9.9.9.9]:53"),
}

var redirects = []netip.Addr{
	netip.MustParseAddr("10.0.0.1"),
	netip.MustParseAddr("fd00::1"),
	netip.MustParseAddr("::ffff:10.0.0.2"),
}

type asg struct {
	Cookie   uint64 `json:"cookie"`
	LastSeen uint64 `json:"last_seen"`
	Gen      uint64 `json:"gen"`
	Ifindex  uint32 `json:"ifindex"`
	Mac      uint8  `json:"mac"`
	Shared   bool   `json:"shared"`
	MacValid bool   `json:"mac_valid"`
	NetGen   uint32 `json:"net_gen"`
}

func (a asg) to() commonEBPF.TCAssignment {
	t := commonEBPF.TCAssignment{
		SocketCookie: a.Cookie, LastSeenNS: a.LastSeen, Generation: a.Gen, InterfaceIndex: a.Ifindex,
		SourceMAC: commonEBPF.MACAddress{2, 0, 0, 0, 0, a.Mac}, NetworkGeneration: a.NetGen,
	}
	if a.Shared {
		t.Path = commonEBPF.TCPathShared
	} else {
		t.Path = 1
	}
	if a.MacValid {
		t.SourceMACValid = 1
	}
	return t
}

func from(t commonEBPF.TCAssignment) asg {
	return asg{
		Cookie: t.SocketCookie, LastSeen: t.LastSeenNS, Gen: t.Generation, Ifindex: t.InterfaceIndex,
		Mac: t.SourceMAC[5], Shared: t.Path == commonEBPF.TCPathShared, MacValid: t.SourceMACValid != 0,
		NetGen: t.NetworkGeneration,
	}
}

type op struct {
	Op        string `json:"op"`
	Key       int    `json:"key"`
	Pick      int    `json:"pick"`
	Dest      int    `json:"dest"`
	Redir     int    `json:"redir"`
	Mac       uint8  `json:"mac"`
	Cookie    uint64 `json:"cookie"`
	Connected bool   `json:"connected"`
	Index     uint32 `json:"index"`
	Asg       asg    `json:"asg"`
	Lookup    string `json:"lookup"`
	AcqErr    bool   `json:"acq_err"`
	ReplyErr  bool   `json:"reply_err"`
}

type bindingOut struct {
	Dest      string `json:"dest"`
	Alias     bool   `json:"alias"`
	Redir     string `json:"redir"`
	PktInfo   string `json:"pkt_info"`
	Connected bool   `json:"connected"`
	KeyIndex  uint32 `json:"key_index"`
	KeyValid  bool   `json:"key_valid"`
	Asg       *asg   `json:"asg"`
	Return    bool   `json:"return"`
}

type stateOut struct {
	Closed   bool         `json:"closed"`
	NatOwned bool         `json:"nat_owned"`
	Cgroup   bool         `json:"cgroup"`
	Aliases  uint16       `json:"aliases"`
	Cookie   uint64       `json:"cookie"`
	Mac      string       `json:"mac"`
	Has4     bool         `json:"has4"`
	Has6     bool         `json:"has6"`
	Bindings []bindingOut `json:"bindings"`
}

type out struct {
	Res      any            `json:"res"`
	Calls    []string       `json:"calls"`
	Current  []int          `json:"current"`
	States   []stateOut     `json:"states"`
	Count    int            `json:"count"`
	Refs     map[string]int `json:"refs"`
}

func errKind(err error) string {
	switch {
	case err == nil:
		return ""
	case errors.Is(err, errTCUDPSessionClosed):
		return "closed"
	case errors.Is(err, commonEBPF.ErrTCAssignmentStale):
		return "stale"
	default:
		return err.Error()
	}
}

func main() {
	in := bufio.NewScanner(os.Stdin)
	in.Buffer(make([]byte, 1<<20), 1<<24)
	enc := json.NewEncoder(os.Stdout)
	table := new(udpClientTable)
	backend := new(commonEBPF.TCBackend)
	var states []*udpClientState
	seen := func(s *udpClientState) int {
		for i, x := range states {
			if x == s {
				return i
			}
		}
		states = append(states, s)
		return len(states) - 1
	}
	for in.Scan() {
		var o op
		if err := json.Unmarshal(in.Bytes(), &o); err != nil {
			panic(err)
		}
		r := out{States: []stateOut{}}
		if o.Op == "init" {
			table = new(udpClientTable)
			backend = new(commonEBPF.TCBackend)
			states = nil
		}
		backend.Log = nil
		backend.LookupMode, backend.LookupAnswer = o.Lookup, o.Asg.to()
		backend.AcquireErr, backend.ReplyErr = o.AcqErr, o.ReplyErr
		key := keys[o.Key%len(keys)]
		dest := destinations[o.Dest%len(destinations)]
		redir := redirects[o.Redir%len(redirects)]
		var picked *udpClientState
		if len(states) > 0 {
			picked = states[o.Pick%len(states)]
		}
		switch o.Op {
		case "init":
		case "direct":
			var mac net.HardwareAddr
			if o.Mac != 0 {
				mac = net.HardwareAddr{2, 0, 0, 0, 0, o.Mac}
			}
			table.setDirectBinding(key, dest, mac, o.Cookie)
		case "cgroup":
			table.setCgroupBinding(key, commonEBPF.OriginalDestination{Destination: dest, SocketCookie: o.Cookie, ConnectedUDP: o.Connected}, redir)
		case "claim":
			r.Res = seen(table.claimNATState(key))
		case "cgroup_reply":
			if picked != nil {
				r.Res = table.setCgroupReplyBinding(key, picked, dest, redir)
			}
		case "burst":
			// 70 reply aliases in a row: crosses udpReplyAliasLimit (64)
			if picked != nil {
				n := 0
				for range 70 {
					if table.setCgroupReplyBinding(key, picked, dest, redir) {
						n++
					}
				}
				r.Res = n
			}
		case "direct_reply":
			if picked != nil {
				r.Res = table.setDirectReplyBinding(key, picked, dest)
			}
		case "bind":
			r.Res = errKind(table.bindTCAssignment(key, backend, key.Source, dest, o.Index, o.Asg.to()))
		case "state_bind":
			if picked != nil {
				r.Res = errKind(picked.bindTCAssignment(backend, key.Source, dest, o.Index, o.Asg.to()))
			}
		case "retain":
			if picked != nil {
				r.Res = errKind(picked.retainTCReplyReturn(backend, dest))
			}
		case "delete":
			if picked != nil {
				c := table.deleteWithCleanup(key, picked)
				var rs, as []string
				for _, a := range c.cgroupRedirects {
					rs = append(rs, a.String())
				}
				for _, a := range c.tcAssignments {
					b, _ := json.Marshal([]any{a.destination.String(), a.keyInterfaceIndex, from(a.assignment)})
					as = append(as, string(b))
				}
				ids := []uint64{}
				for _, h := range c.tcReturns {
					ids = append(ids, h.ID)
				}
				sort.Strings(rs)
				sort.Strings(as)
				sort.Slice(ids, func(i, j int) bool { return ids[i] < ids[j] })
				r.Res = map[string]any{"redirects": strings.Join(rs, ","), "assignments": strings.Join(as, ";"), "returns": ids}
				// the inbound releases what a retired session held (tc_connection / lifecycle);
				// in id order, since tcReturns comes in map order (udp_client_state.go:452)
				sort.Slice(c.tcReturns, func(i, j int) bool { return c.tcReturns[i].ID < c.tcReturns[j].ID })
				for _, h := range c.tcReturns {
					h.Release()
				}
			}
		case "delete_unowned":
			if picked != nil {
				table.deleteIfUnownedEmpty(key, picked)
			}
		case "cached":
			k, original, ok := table.cachedCgroupOriginal(key.Source, redir)
			if ok {
				idx := -1
				for i, x := range keys {
					if x == k {
						idx = i
					}
				}
				r.Res = map[string]any{"key": idx, "dest": original.Destination.String(), "cookie": original.SocketCookie, "connected": original.ConnectedUDP}
			} else {
				r.Res = nil
			}
		default:
			panic("unknown op " + o.Op)
		}
		r.Calls = backend.Log
		if r.Calls == nil {
			r.Calls = []string{}
		}
		for _, k := range keys {
			if s, ok := table.load(k); ok {
				r.Current = append(r.Current, seen(s))
			} else {
				r.Current = append(r.Current, -1)
			}
		}
		for _, s := range states {
			so := stateOut{
				Closed: s.closed, NatOwned: s.natOwned, Cgroup: s.isCgroupDataPlane(), Aliases: s.replyAliasCount,
				Cookie: s.processSocketCookie(), Mac: hex.EncodeToString(s.sourceMACAddress()),
				Has4: s.hasAddressFamily(true), Has6: s.hasAddressFamily(false), Bindings: []bindingOut{},
			}
			for _, d := range destinations {
				b, ok := s.redirectBinding(d)
				if !ok {
					continue
				}
				bo := bindingOut{
					Dest: d.String(), Alias: b.replyAlias, PktInfo: hex.EncodeToString(b.packetInfo),
					Connected: b.connected, KeyIndex: b.tcAssignmentKeyInterfaceIndex, KeyValid: b.tcAssignmentKeyValid,
					Return: b.tcReturn.IsValid(),
				}
				if b.redirectAddress.IsValid() {
					bo.Redir = b.redirectAddress.String()
				}
				if b.tcAssignmentKeyValid {
					a := from(b.tcAssignment)
					bo.Asg = &a
				}
				so.Bindings = append(so.Bindings, bo)
			}
			r.States = append(r.States, so)
		}
		r.Count = table.count()
		r.Refs = map[string]int{}
		for id, c := range backend.Refs {
			r.Refs[strings.TrimSpace(jsonNumber(id))] = c
		}
		if err := enc.Encode(r); err != nil {
			panic(err)
		}
	}
}

func jsonNumber(v uint64) string {
	b, _ := json.Marshal(v)
	return string(b)
}
