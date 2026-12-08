// SPDX-FileCopyrightText: 2026 TOSSI Foundation
// SPDX-License-Identifier: Apache-2.0

package producer

// K_SEAF and the SUPI leave the AUSF only with a verified, successful confirmation. These tests
// drive both confirmation procedures with malformed packets, wrong RES*, cross-method requests
// and failed authentications, on contexts built directly (no UDM vector needed). All values are
// SYNTHETIC.

import (
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	"github.com/TOSSI-Foundation/Tossi-libs/openapi"
	"github.com/TOSSI-Foundation/Tossi-libs/openapi/models"
	ausf_context "github.com/TOSSI-Foundation/tossi-ausf/context"
)

const (
	xSeaf     = "f1f2f3f4f5f6f7f8f9fafbfcfdfeff00f1f2f3f4f5f6f7f8f9fafbfcfdfeff00"
	xXresStar = "a0a1a2a3a4a5a6a7a8a9aaabacadaeaf"
)

// udmCounter is a UDM that accepts every authentication result and counts the reports.
func udmCounter(t *testing.T) (string, *atomic.Int32) {
	t.Helper()
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusCreated)
		_, _ = w.Write([]byte(`{"nfInstanceId":"x","success":true,"timeStamp":"2026-11-26T00:00:00Z","authType":"5G_AKA","servingNetworkName":"5G:mnc001.mcc001.3gppnetwork.org"}`)) //nolint:errcheck
	}))
	t.Cleanup(srv.Close)
	return srv.URL, &hits
}

// handContext stores an authentication context of the given type and state for suci.
func handContext(t *testing.T, suci, supi string, authType models.AuthType, status models.AuthResult, udm string) {
	t.Helper()
	initProducerTestContext(t)
	c := ausf_context.NewAusfUeContext(supi)
	c.ServingNetworkName = testServingNetwork
	c.AuthStatus = status
	c.AuthType = authType
	c.UdmUeauUrl = udm
	c.Kseaf = xSeaf
	if authType == models.AUTHTYPE__5_G_AKA {
		c.XresStar = xXresStar
	}
	ausf_context.AddAusfUeContextToPool(c)
	ausf_context.AddSuciSupiPairToMap(suci, supi)
	t.Cleanup(func() {
		ausf_context.RemoveSuciSupiPairFromMap(suci)
		ausf_context.RemoveAusfUeContextFromPool(supi)
	})
}

func eapPut(suci string, pkt []byte) (*models.EapSession, *models.ProblemDetails) {
	s := models.NewEapSession(*openapi.NewNullableString(openapi.PtrString(base64.StdEncoding.EncodeToString(pkt))))
	return EapAuthComfirmRequestProcedure(*s, suci)
}

func akaPut(suci, resStar string) (*models.ConfirmationDataResponse, *models.ProblemDetails) {
	return Auth5gAkaComfirmRequestProcedure(*models.NewConfirmationData(*openapi.NewNullableString(openapi.PtrString(resStar))), suci)
}

func noKeyEap(t *testing.T, what string, rb *models.EapSession) {
	t.Helper()
	if rb != nil && (rb.HasKSeaf() || rb.HasSupi()) {
		t.Errorf("%s: K_SEAF or SUPI returned without a verified response", what)
	}
}

func noKeyAka(t *testing.T, what string, rb *models.ConfirmationDataResponse) {
	t.Helper()
	if rb != nil && (rb.HasKseaf() || rb.AuthResult == models.AUTHRESULT_AUTHENTICATION_SUCCESS) {
		t.Errorf("%s: K_SEAF or success returned without the right RES*", what)
	}
}

// malformedEap are EAP packets an attacker can send without any key: short, empty, bad length,
// a bare header, a challenge-like response without RES or MAC, and junk.
var malformedEap = map[string][]byte{
	"empty":                {},
	"two bytes":            {2, 7},
	"bare response header": {2, 7, 0, 4},
	"type only":            {2, 7, 0, 5, 50},
	"length past the end":  {2, 7, 0, 64, 50, 1, 0, 0},
	"zero-length attr":     {2, 7, 0, 12, 50, 1, 0, 0, 3, 0, 0, 0},
	"challenge, no MAC":    {2, 7, 0, 16, 50, 1, 0, 0, 3, 2, 0, 32, 1, 2, 3, 4},
	"junk":                 []byte("not an EAP packet at all"),
}

// TestNoKeyCrossMethod (H1, H4): an EAP confirmation of a 5G AKA authentication and a 5G AKA
// confirmation of an EAP-AKA' authentication are refused before any key is touched; malformed
// packets and wrong or empty RES* never return K_SEAF.
func TestNoKeyCrossMethod(t *testing.T) {
	udm, hits := udmCounter(t)
	const aka, eap = "suci-0-001-01-0000-0-0-9999999991", "suci-0-001-01-0000-0-0-9999999992"
	handContext(t, aka, "imsi-001019999999991", models.AUTHTYPE__5_G_AKA, models.AUTHRESULT_AUTHENTICATION_ONGOING, udm)
	handContext(t, eap, "imsi-001019999999992", models.AUTHTYPE_EAP_AKA_PRIME, models.AUTHRESULT_AUTHENTICATION_ONGOING, udm)

	for name, pkt := range malformedEap {
		rb, pd := eapPut(aka, pkt)
		noKeyEap(t, "EAP on a 5G AKA context, "+name, rb)
		if pd == nil {
			t.Errorf("EAP on a 5G AKA context, %s: accepted", name)
		}
	}
	for _, res := range []string{"", xXresStar, "00", "not hex"} {
		rb, pd := akaPut(eap, res)
		noKeyAka(t, "5G AKA on an EAP-AKA' context", rb)
		if pd == nil {
			t.Errorf("5G AKA on an EAP-AKA' context accepted (RES* of %d chars)", len(res))
		}
	}
	if hits.Load() != 0 {
		t.Errorf("cross-method requests reported %d results to the UDM", hits.Load())
	}
	if c := ausf_context.GetAusfUeContext("imsi-001019999999991"); c.AuthStatus != models.AUTHRESULT_AUTHENTICATION_ONGOING {
		t.Errorf("an EAP request changed a 5G AKA authentication to %s", c.AuthStatus)
	}
	for _, res := range []string{"", "00", "B0A1A2A3A4A5A6A7A8A9AAABACADAEAF", xXresStar[:31]} {
		rb, _ := akaPut(aka, res)
		noKeyAka(t, "wrong RES*", rb)
	}
}

// --- W1: packets that are not a Response to the outstanding Request ---

// TestNonResponseDiscarded: an EAP Request, Success or Failure packet changes nothing: no state
// change, no UDM report, no key; neither on an ongoing nor on a successful authentication.
func TestNonResponseDiscarded(t *testing.T) {
	udm, hits := udmCounter(t)
	for _, status := range []models.AuthResult{models.AUTHRESULT_AUTHENTICATION_ONGOING, models.AUTHRESULT_AUTHENTICATION_SUCCESS} {
		suci, supi := "suci-0-001-01-0000-0-0-9999999993", "imsi-001019999999993"
		handContext(t, suci, supi, models.AUTHTYPE_EAP_AKA_PRIME, status, udm)
		for _, code := range []byte{1, 3, 4, 5} {
			rb, pd := eapPut(suci, []byte{code, 7, 0, 8, 50, 1, 0, 0})
			noKeyEap(t, "non-Response packet", rb)
			if pd == nil || rb != nil {
				t.Errorf("%s: code %d answered", status, code)
			}
		}
		if got := ausf_context.GetAusfUeContext(supi).AuthStatus; got != status {
			t.Errorf("non-Response packets changed %s to %s", status, got)
		}
	}
	if hits.Load() != 0 {
		t.Errorf("non-Response packets reported %d results to the UDM", hits.Load())
	}
}

// --- W2: the SUPI only with a successful 5G AKA confirmation ---

// TestNoSupiWithoutSuccess: a wrong or empty RES* gets neither K_SEAF nor the SUPI (it would
// de-conceal the SUCI); the right RES* gets both.
func TestNoSupiWithoutSuccess(t *testing.T) {
	udm, _ := udmCounter(t)
	for _, res := range []string{"", "00", "b0a1a2a3a4a5a6a7a8a9aaabacadaeaf"} {
		suci := "suci-0-001-01-0000-0-0-9999999994"
		handContext(t, suci, "imsi-001019999999994", models.AUTHTYPE__5_G_AKA, models.AUTHRESULT_AUTHENTICATION_ONGOING, udm)
		rb, pd := akaPut(suci, res)
		if pd != nil {
			t.Fatalf("wrong RES*: %s", pd.GetCause())
		}
		noKeyAka(t, "wrong RES*", rb)
		if rb.HasSupi() {
			t.Errorf("SUPI returned with a failed confirmation (RES* of %d chars)", len(res))
		}
	}
	suci := "suci-0-001-01-0000-0-0-9999999995"
	handContext(t, suci, "imsi-001019999999995", models.AUTHTYPE__5_G_AKA, models.AUTHRESULT_AUTHENTICATION_ONGOING, udm)
	rb, pd := akaPut(suci, xXresStar)
	if pd != nil || rb.AuthResult != models.AUTHRESULT_AUTHENTICATION_SUCCESS || !rb.HasSupi() || rb.GetKseaf() != xSeaf {
		t.Error("the right RES* did not return success, K_SEAF and the SUPI")
	}
}
