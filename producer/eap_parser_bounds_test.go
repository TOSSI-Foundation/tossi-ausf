// SPDX-FileCopyrightText: 2026 TOSSI Foundation
// SPDX-License-Identifier: Apache-2.0

package producer

import (
	"testing"
	"time"
)

// TestDecodeResMacBounds: the attribute parser ends on every malformed input.
func TestDecodeResMacBounds(t *testing.T) {
	for name, td := range map[string][]byte{
		"valid header, AT_RES then nothing": {1, 0, 0, 3, 2, 0, 32, 1, 2, 3, 4},
		"zero-length attribute":             {1, 0, 0, 11, 0},
		"attribute past the end":            {1, 0, 0, 11, 5, 0, 0},
		"AT_RES shorter than claimed bits":  {1, 0, 0, 3, 2, 0, 1, 1, 2, 3, 4},
		"truncated attribute header":        {1, 0, 0, 3},
		"header only":                       {1, 0, 0},
	} {
		done := make(chan bool, 1)
		go func() {
			_, ok := decodeResMac(td, append([]byte{2, 1, 0, byte(5 + len(td)), 50}, td...), "k")
			done <- ok
		}()
		select {
		case ok := <-done:
			if ok {
				t.Errorf("%s: decoded as valid", name)
			}
		case <-time.After(2 * time.Second):
			t.Fatalf("%s: decodeResMac does not terminate", name)
		}
	}
}
