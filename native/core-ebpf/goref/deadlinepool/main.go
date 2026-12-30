// Test-only reference driver (never built into the module or any artifact): feeds JSON-line
// operations to sing-ebpf runtime/deadline_pool.go (reF1nd/sing-ebpf @ c897f17) and prints what
// each call returned, which values it closed and the pool snapshot. build.sh copies the file
// from the external checkout and swaps its wall clock (`time.Now().UnixNano()` in Acquire and
// acquireDeadlinePoolEntry) for FakeNowNs, the only change. The sweeper goroutine is not
// started: sweeps are driven through sweepIdleAt with the fake time.
package main

import (
	"bufio"
	"encoding/json"
	"errors"
	"os"
	"sort"
	"time"

	"goref/deadlinepool/pool"
)

type op struct {
	Op     string `json:"op"`
	Key    int    `json:"key"`
	Val    int    `json:"val"`
	Fail   bool   `json:"fail"`
	Lease  int    `json:"lease"`
	Ns     int64  `json:"ns"`
	Cap    int64  `json:"cap"`
	Shards int    `json:"shards"`
	Idle   int64  `json:"idle"`
	Retry  int64  `json:"retry"`
}

type out struct {
	Res      string `json:"res,omitempty"`
	Created  bool   `json:"created"`
	Val      int    `json:"val"`
	Next     *int64 `json:"next"`
	Closed   []int  `json:"closed"`
	Count    int64  `json:"count"`
	Peak     int64  `json:"peak"`
	Evicted  int64  `json:"evicted"`
	Rejected int64  `json:"rejected"`
}

type value struct{ id int }

func main() {
	in := bufio.NewScanner(os.Stdin)
	in.Buffer(make([]byte, 1<<20), 1<<24)
	enc := json.NewEncoder(os.Stdout)
	var p *pool.DeadlinePool[int, *value]
	var leases []*pool.DeadlinePoolLease[*value]
	var closed []int
	createErr := errors.New("create failed")
	for in.Scan() {
		var o op
		if err := json.Unmarshal(in.Bytes(), &o); err != nil {
			panic(err)
		}
		r := out{}
		switch o.Op {
		case "init":
			pool.FakeNowNs = 1_000_000_000
			leases = nil
			closed = nil
			p = pool.NewDeadlinePool(pool.DeadlinePoolConfig[int, *value]{
				Capacity:    o.Cap,
				Shards:      o.Shards,
				IdleTimeout: time.Duration(o.Idle),
				InUseRetry:  time.Duration(o.Retry),
				Shard:       func(key, shards int) int { return key % shards },
				Close: func(v *value) error {
					closed = append(closed, v.id)
					return nil
				},
			})
		case "acquire":
			lease, err := p.Acquire(o.Key, func(int) (*value, error) {
				r.Created = true
				if o.Fail {
					return nil, createErr
				}
				return &value{id: o.Val}, nil
			})
			switch {
			case err == nil:
				r.Res = "ok"
				r.Val = lease.Value().id
				leases = append(leases, lease)
			case errors.Is(err, pool.ErrDeadlinePoolCapacity):
				r.Res = "capacity"
			case errors.Is(err, pool.ErrDeadlinePoolClosed):
				r.Res = "closed"
			case errors.Is(err, createErr):
				r.Res = "create"
			default:
				panic(err)
			}
		case "release":
			if len(leases) > 0 {
				leases[o.Lease%len(leases)].Release()
			}
		case "advance":
			pool.FakeNowNs += o.Ns
		case "sweep":
			next, ok := p.SweepIdleAtForTest(time.Unix(0, pool.FakeNowNs))
			if ok {
				n := next.UnixNano()
				r.Next = &n
			}
		case "reset":
			_ = p.Reset()
		case "close":
			_ = p.Close()
		default:
			panic("unknown op " + o.Op)
		}
		sort.Ints(closed)
		r.Closed = closed
		if r.Closed == nil {
			r.Closed = []int{}
		}
		closed = nil
		s := p.Snapshot()
		r.Count, r.Peak, r.Evicted, r.Rejected = s.Count, s.Peak, s.Evicted, s.CapacityRejected
		if err := enc.Encode(r); err != nil {
			panic(err)
		}
	}
}
