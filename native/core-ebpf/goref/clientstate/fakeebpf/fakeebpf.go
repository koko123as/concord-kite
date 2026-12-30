// Package fakeebpf stands in for github.com/CHIZI-0618/sing-ebpf (reF1nd/sing-ebpf @ c897f17) in
// the test-only client state driver: the types udp_client_state.go reads, and a TCBackend whose
// map answers are scripted per call and whose route pins are counted, so the Rust port and the
// Go original can be fed the same backend behaviour. Shapes follow the real API:
// TCAssignment (internal/core/tc_assignment.go:78-87, compared with ==), TCReturnHandle
// (internal/core/tc_return.go:72-82: valid when it has an owner and a non-zero reference;
// Release on an invalid handle does nothing).
package fakeebpf

import (
	"errors"
	"fmt"
	"net/netip"
)

type MACAddress [6]byte

const (
	ProtocolUDP  uint8 = 17
	TCPathShared uint8 = 2
)

var ErrTCAssignmentStale = errors.New("TC assignment is stale")

type OriginalDestination struct {
	Destination  netip.AddrPort
	SocketCookie uint64
	ConnectedUDP bool
}

type TCAssignment struct {
	SocketCookie      uint64
	LastSeenNS        uint64
	Generation        uint64
	InterfaceIndex    uint32
	SourceMAC         MACAddress
	Path              uint8
	SourceMACValid    uint8
	NetworkGeneration uint32
}

type TCReturnHandle struct {
	ID    uint64
	owner *TCBackend
}

func (h TCReturnHandle) IsValid() bool { return h.owner != nil && h.ID != 0 }

func (h TCReturnHandle) Release() {
	if h.owner != nil {
		h.owner.ReleaseReturnRoute(h)
	}
}

// TCBackend: the next call's answers are set by the driver before each operation.
type TCBackend struct {
	NextID uint64
	Refs   map[uint64]int
	Log    []string
	// LookupMode: "match" answers the assignment being bound (with another LastSeenNS),
	// "other" a newer publication (Generation+1000), "err" an error.
	LookupMode   string
	LookupAnswer TCAssignment
	AcquireErr   bool
	ReplyErr     bool
}

func (b *TCBackend) pin() TCReturnHandle {
	b.NextID++
	if b.Refs == nil {
		b.Refs = map[uint64]int{}
	}
	b.Refs[b.NextID]++
	return TCReturnHandle{ID: b.NextID, owner: b}
}

func (b *TCBackend) LookupAssignment(protocol uint8, client, destination netip.AddrPort, index uint32, _ bool) (TCAssignment, error) {
	b.Log = append(b.Log, fmt.Sprintf("lookup %d %s %s %d", protocol, client, destination, index))
	switch b.LookupMode {
	case "match":
		a := b.LookupAnswer
		a.LastSeenNS += 12345
		return a, nil
	case "other":
		a := b.LookupAnswer
		a.Generation += 1000
		return a, nil
	default:
		return TCAssignment{}, errors.New("lookup failed")
	}
}

func (b *TCBackend) AcquireReturnRoute(protocol uint8, client, destination netip.AddrPort) (TCReturnHandle, error) {
	if b.AcquireErr {
		b.Log = append(b.Log, fmt.Sprintf("acquire %d %s %s err", protocol, client, destination))
		return TCReturnHandle{}, errors.New("acquire failed")
	}
	h := b.pin()
	b.Log = append(b.Log, fmt.Sprintf("acquire %d %s %s %d", protocol, client, destination, h.ID))
	return h, nil
}

// AcquireReplyRoute: like the real one it needs a retained original (tc_return.go:139-142).
// Which original is not logged: Go picks it in map order (udp_client_state.go:494).
func (b *TCBackend) AcquireReplyRoute(original TCReturnHandle, source netip.AddrPort) (TCReturnHandle, error) {
	if b.ReplyErr || original.owner != b || b.Refs[original.ID] == 0 {
		b.Log = append(b.Log, fmt.Sprintf("reply %s err", source))
		return TCReturnHandle{}, errors.New("TC return route is not retained")
	}
	h := b.pin()
	b.Log = append(b.Log, fmt.Sprintf("reply %s %d", source, h.ID))
	return h, nil
}

func (b *TCBackend) ReleaseReturnRoute(h TCReturnHandle) {
	if h.owner != b || !h.IsValid() {
		return
	}
	b.Log = append(b.Log, fmt.Sprintf("release %d", h.ID))
	switch c := b.Refs[h.ID]; {
	case c > 1:
		b.Refs[h.ID] = c - 1
	case c == 1:
		delete(b.Refs, h.ID)
	}
}
