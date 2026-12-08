// SPDX-FileCopyrightText: 2026 TOSSI Foundation
// SPDX-License-Identifier: Apache-2.0

package logger

import (
	"errors"
	"net/url"
	"regexp"
)

// subscriberPattern matches subscriber identifiers as they appear in SBI paths and texts: SUPI
// and SUCI types (imsi-, nai-, suci-, msisdn-/gpsi, gli-, gci-) and long digit runs (IMSI, MSISDN).
var subscriberPattern = regexp.MustCompile(`(?i)\b(?:imsi|nai|suci|msisdn|gli|gci)-[^\s/"?&,;)]+|\d{10,}`)

// SafeErr is the text of an error for a log: the URL of a failed HTTP request is dropped (SBI
// paths carry the SUPI or SUCI) and any remaining subscriber identifier is replaced.
func SafeErr(err error) string {
	if err == nil {
		return ""
	}
	var ue *url.Error
	text := err.Error()
	if errors.As(err, &ue) {
		text = ue.Op + " <url redacted>: " + ue.Err.Error()
	}
	return Redact(text)
}

// Redact replaces subscriber identifiers in a text.
func Redact(text string) string {
	return subscriberPattern.ReplaceAllString(text, "<redacted>")
}
