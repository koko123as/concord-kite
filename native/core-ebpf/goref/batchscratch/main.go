// Test-only reference driver (never built into the module or any artifact): runs batches through
// sing-box protocol/ebpf/udp_batch_scratch.go (reF1nd/sing-box @ 8fcc403) and prints what each
// batch saw: groups in order with their buffers and created flags, metadata slot counts and
// emptiness, the listener's family split (listener.go:368-372). build.sh copies the file,
// renames its package to main and points the sing buf / metadata imports at stubs; the scratch
// logic is untouched. Slice capacities are not printed: Go's append growth and size classes
// differ from Vec's (port-review-udp-nat-2.md BS7).
package main

import (
	"bufio"
	"encoding/json"
	"net/netip"
	"os"

	"goref/batchscratch/buf"
	M "goref/batchscratch/metadata"
)

var sources = []netip.AddrPort{
	netip.MustParseAddrPort("10.0.0.1:1000"),
	netip.MustParseAddrPort("10.0.0.2:1000"),
	netip.MustParseAddrPort("[fd00::1]:1000"),
	netip.MustParseAddrPort("[::ffff:10.0.0.1]:1000"),
}

type op struct {
	Op    string   `json:"op"`
	Items [][2]int `json:"items"`
	Len   int      `json:"len"`
	Set   []int    `json:"set"`
}

type group struct {
	Source  string `json:"source"`
	Buffers []int  `json:"buffers"`
	Dests   int    `json:"dests"`
}

type out struct {
	Created []bool  `json:"created"`
	Groups  []group `json:"groups"`
	Infos   int     `json:"infos"`
	Srcs    int     `json:"srcs"`
	Empty   bool    `json:"empty"`
	V4      []int   `json:"v4"`
	V6      []int   `json:"v6"`
}

func ids(bs []*buf.Buffer) []int {
	r := []int{}
	for _, b := range bs {
		r = append(r, b.ID)
	}
	return r
}

func main() {
	in := bufio.NewScanner(os.Stdin)
	in.Buffer(make([]byte, 1<<20), 1<<24)
	enc := json.NewEncoder(os.Stdout)
	client := M.Socksaddr{Addr: netip.MustParseAddrPort("198.51.100.1:20000")}
	for in.Scan() {
		var o op
		if err := json.Unmarshal(in.Bytes(), &o); err != nil {
			panic(err)
		}
		r := out{Created: []bool{}, Groups: []group{}, V4: []int{}, V6: []int{}}
		switch o.Op {
		case "groups":
			s := acquireUDPPacketGroups()
			for _, it := range o.Items {
				g, created := s.group(sources[it[0]%len(sources)])
				g.buffers = append(g.buffers, &buf.Buffer{ID: it[1]})
				g.destinations = append(g.destinations, client)
				r.Created = append(r.Created, created)
			}
			for i := range s.groups {
				g := &s.groups[i]
				r.Groups = append(r.Groups, group{Source: g.source.String(), Buffers: ids(g.buffers), Dests: len(g.destinations)})
			}
			releaseUDPPacketGroups(s)
		case "metadata":
			s := acquireUDPBatchMetadata(o.Len)
			r.Infos, r.Srcs = len(s.packetInfos), len(s.sources)
			r.Empty = true
			for i := range s.packetInfos {
				if s.packetInfos[i] != nil || s.sources[i].IsValid() {
					r.Empty = false
				}
			}
			for _, i := range o.Set {
				if o.Len > 0 {
					s.packetInfos[i%o.Len] = []byte{1}
					s.sources[i%o.Len] = netip.MustParseAddr("10.0.0.9")
				}
			}
			releaseUDPBatchMetadata(s)
		case "listener":
			s := acquireUDPListenerBatch()
			for _, it := range o.Items {
				source := sources[it[0]%len(sources)].Addr()
				group := &s.ipv4
				if source.Is6() {
					group = &s.ipv6
				}
				group.buffers = append(group.buffers, &buf.Buffer{ID: it[1]})
				group.packetInfos = append(group.packetInfos, nil)
				group.destinations = append(group.destinations, client)
			}
			r.V4, r.V6 = ids(s.ipv4.buffers), ids(s.ipv6.buffers)
			releaseUDPListenerBatch(s)
		default:
			panic("unknown op " + o.Op)
		}
		if err := enc.Encode(r); err != nil {
			panic(err)
		}
	}
}
