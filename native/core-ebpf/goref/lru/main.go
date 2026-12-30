// Test-only reference driver (never built into the module or any artifact): feeds JSON-line
// operations to sing contrab/freelru exactly as sing-box protocol/ebpf/udp_nat.go configures it
// (Must1(New(capacity, Hash32, false)), SetLifetime, SetHealthCheck, SetOnEvict) and prints what
// each call returned and evicted. build.sh copies freelru/maphash from the pinned sing module
// and swaps freelru's wall clock (lru.go `now()`) for FakeNowMs, the only change.
package main

import (
	"bufio"
	"encoding/json"
	"os"
	"sort"
	"time"

	"goref/lru/freelru"
	"goref/lru/maphash"
)

type op struct {
	Op     string `json:"op"`
	Key    uint32 `json:"key"`
	Val    uint32 `json:"val"`
	Create bool   `json:"create"`
	Life   int64  `json:"life"`
	Ms     int64  `json:"ms"`
	Cap    uint32 `json:"cap"`
}

type out struct {
	Val       uint32      `json:"val"`
	Updated   bool        `json:"updated"`
	Ok        bool        `json:"ok"`
	Expire    int64       `json:"expire"`
	Evicted   [][2]uint32 `json:"evicted"`
	Len       int         `json:"len"`
	Evictions uint64      `json:"evictions"`
}

func main() {
	in := bufio.NewScanner(os.Stdin)
	in.Buffer(make([]byte, 1<<20), 1<<24)
	enc := json.NewEncoder(os.Stdout)
	var cache *freelru.Cache[uint32, uint32]
	closed := map[uint32]bool{}
	var evicted [][2]uint32
	for in.Scan() {
		var o op
		if err := json.Unmarshal(in.Bytes(), &o); err != nil {
			panic(err)
		}
		evicted = nil
		r := out{}
		switch o.Op {
		case "init":
			freelru.FakeNowMs = 1_000_000
			closed = map[uint32]bool{}
			cache, _ = freelru.New[uint32, uint32](o.Cap, maphash.NewHasher[uint32]().Hash32, false)
			cache.SetLifetime(time.Duration(o.Life) * time.Millisecond)
			cache.SetHealthCheck(func(_ uint32, v uint32) bool { return !closed[v] })
			cache.SetOnEvict(func(k uint32, v uint32) { evicted = append(evicted, [2]uint32{k, v}) })
		case "get":
			r.Val, r.Updated, r.Ok = cache.GetAndRefreshOrAdd(o.Key, func() (uint32, bool) { return o.Val, o.Create })
		case "update":
			r.Ok = cache.UpdateLifetime(o.Key, o.Val, time.Duration(o.Life)*time.Millisecond)
		case "peek":
			var l time.Time
			r.Val, l, r.Ok = cache.PeekWithLifetime(o.Key)
			if r.Ok {
				r.Expire = l.UnixMilli()
			}
		case "remove":
			r.Ok = cache.Remove(o.Key)
		case "purge":
			cache.Purge()
		case "close":
			closed[o.Val] = true
		case "advance":
			freelru.FakeNowMs += o.Ms
		default:
			panic("unknown op " + o.Op)
		}
		sort.Slice(evicted, func(i, j int) bool {
			if evicted[i][0] != evicted[j][0] {
				return evicted[i][0] < evicted[j][0]
			}
			return evicted[i][1] < evicted[j][1]
		})
		r.Evicted = evicted
		if r.Evicted == nil {
			r.Evicted = [][2]uint32{}
		}
		r.Len = cache.Len()
		r.Evictions = cache.Metrics().Evictions
		_ = enc.Encode(r)
	}
}
