// Package fakee stands in for github.com/sagernet/sing/common/exceptions in the test-only client
// state driver: only E.New is used by udp_client_state.go.
package fakee

import (
	"errors"
	"fmt"
)

func New(message ...any) error { return errors.New(fmt.Sprint(message...)) }
