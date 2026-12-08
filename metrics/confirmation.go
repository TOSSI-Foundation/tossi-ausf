// SPDX-FileCopyrightText: 2026 TOSSI Foundation
// SPDX-License-Identifier: Apache-2.0

package metrics

// Authentication completion at the AUSF: the confirmation step (5G AKA: RES* against XRES*;
// EAP-AKA': the EAP Response to the AKA'-Challenge), which ausf_ue_authentications_total (counted
// when the challenge is issued) does not cover. Labels are bounded: auth_type and result only, no
// subscriber, serving-network or instance identifier.

import "github.com/prometheus/client_golang/prometheus"

// Results of an authentication confirmation.
const (
	// ConfirmSuccess: the UE's response matched and the result was reported to the UDM.
	ConfirmSuccess = "success"
	// ConfirmFailure: the UE's response did not match (or the EAP response was not a valid
	// challenge response): the authentication failed.
	ConfirmFailure = "failure"
	// ConfirmUdmError: the response matched but reporting the result to the UDM failed; the AMF
	// gets an error, so the authentication did not complete.
	ConfirmUdmError = "udm_error"
	// ConfirmUnknownContext: no ongoing authentication for the request (expired, wrong id).
	ConfirmUnknownContext = "unknown_context"
	// ConfirmRepeated: a confirmation for an authentication that already has its outcome; not a
	// new authentication and never counted twice.
	ConfirmRepeated = "repeated"
	// ConfirmMalformed: the request could not be decoded (EAP packet parse error).
	ConfirmMalformed = "malformed"
)

var (
	authConfirmations = prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "ausf_ue_authentication_confirmations_total",
		Help: "Authentication confirmations by auth type and result (success, failure, udm_error, " +
			"unknown_context, repeated, malformed); each authentication is counted once with success, " +
			"failure or udm_error.",
	}, []string{"auth_type", "result"})
	authResyncs = prometheus.NewCounter(prometheus.CounterOpts{
		Name: "ausf_ue_authentication_resynchronisations_total",
		Help: "Authentication requests carrying resynchronisation information (AUTS) from the UE.",
	})
)

func init() {
	prometheus.MustRegister(authConfirmations, authResyncs)
}

// IncrementAuthConfirmation counts one confirmation outcome.
func IncrementAuthConfirmation(authType, result string) {
	authConfirmations.WithLabelValues(authType, result).Inc()
}

// IncrementAuthResync counts one resynchronisation request.
func IncrementAuthResync() { authResyncs.Inc() }
