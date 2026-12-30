// Package buf stands in for github.com/sagernet/sing/common/buf in the test-only batch scratch
// driver: udp_batch_scratch.go only stores *buf.Buffer pointers.
package buf

type Buffer struct{ ID int }
