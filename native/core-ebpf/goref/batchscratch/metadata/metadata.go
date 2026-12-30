// Package metadata stands in for github.com/sagernet/sing/common/metadata in the test-only batch
// scratch driver: udp_batch_scratch.go only stores M.Socksaddr values.
package metadata

import "net/netip"

type Socksaddr struct{ Addr netip.AddrPort }
