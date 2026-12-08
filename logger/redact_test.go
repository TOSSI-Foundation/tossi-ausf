// SPDX-FileCopyrightText: 2026 TOSSI Foundation
// SPDX-License-Identifier: Apache-2.0

package logger

import (
	"errors"
	"net/url"
	"strings"
	"testing"
)

// Synthetic sentinels, never real subscribers.
const (
	sentinelSupi = "imsi-001019999999901"
	sentinelSuci = "suci-0-001-01-0000-0-0-9999999902"
)

func TestSafeErrDropsURL(t *testing.T) {
	err := &url.Error{
		Op: "Put", URL: "http://udm:29503/nudm-ueau/v1/" + sentinelSupi + "/auth-events",
		Err: errors.New("dial tcp 10.0.0.1:29503: connect: connection refused"),
	}
	got := SafeErr(err)
	if strings.Contains(got, "999999") || strings.Contains(got, "nudm-ueau") || !strings.Contains(got, "connection refused") {
		t.Fatalf("SafeErr = %q", got)
	}
	if SafeErr(nil) != "" {
		t.Error("nil error")
	}
	for _, in := range []string{"user " + sentinelSupi + " unknown", "id " + sentinelSuci + ",", "msisdn-919999999903 x", "raw 001019999999904"} {
		if out := Redact(in); strings.Contains(out, "99999") {
			t.Errorf("Redact(%q) = %q", in, out)
		}
	}
}
