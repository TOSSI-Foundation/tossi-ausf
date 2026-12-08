// SPDX-FileCopyrightText: 2026 TOSSI Foundation
// SPDX-License-Identifier: Apache-2.0

package producer

// ausf_ue_authentication_confirmations_total and the EAP-AKA' parser bounds. All values are
// SYNTHETIC; the UDM is an httptest server (or an unreachable address for udm_error).

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/TOSSI-Foundation/Tossi-libs/openapi"
	"github.com/TOSSI-Foundation/Tossi-libs/openapi/Nudm_UEAU"
	"github.com/TOSSI-Foundation/Tossi-libs/openapi/models"
	"github.com/prometheus/client_golang/prometheus"
)

// unreachableUDM refuses connections: the UDM cannot be told.
const unreachableUDM = "http://127.0.0.1:1"

const (
	akaType = string(models.AUTHTYPE__5_G_AKA)
	eapType = string(models.AUTHTYPE_EAP_AKA_PRIME)
)

func confirmations(t *testing.T, authType, result string) float64 {
	t.Helper()
	fams, err := prometheus.DefaultGatherer.Gather()
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range fams {
		for _, m := range f.GetMetric() {
			l := map[string]string{}
			for _, p := range m.GetLabel() {
				l[p.GetName()] = p.GetValue()
			}
			switch f.GetName() {
			case "ausf_ue_authentication_confirmations_total":
				if l["auth_type"] == authType && l["result"] == result {
					return m.GetCounter().GetValue()
				}
			case "ausf_ue_authentication_resynchronisations_total":
				if authType == "" {
					return m.GetCounter().GetValue()
				}
			}
		}
	}
	return 0
}

// delta runs fn and returns how much each (auth type, result) counter moved.
func delta(t *testing.T, fn func()) map[string]float64 {
	t.Helper()
	keys := map[string][2]string{}
	for _, at := range []string{akaType, eapType} {
		for _, r := range []string{"success", "failure", "udm_error", "unknown_context", "repeated", "malformed"} {
			keys[at+"/"+r] = [2]string{at, r}
		}
	}
	keys["resync"] = [2]string{"", ""}
	before := map[string]float64{}
	for k, v := range keys {
		before[k] = confirmations(t, v[0], v[1])
	}
	fn()
	out := map[string]float64{}
	for k, v := range keys {
		if d := confirmations(t, v[0], v[1]) - before[k]; d != 0 {
			out[k] = d
		}
	}
	return out
}

func expectDelta(t *testing.T, step string, got map[string]float64, want map[string]float64) {
	t.Helper()
	if len(got) != len(want) {
		t.Errorf("%s: counters moved %v, want %v", step, got, want)
		return
	}
	for k, v := range want {
		if got[k] != v {
			t.Errorf("%s: counters moved %v, want %v", step, got, want)
			return
		}
	}
}

func TestConfirmationOutcomes5GAKA(t *testing.T) {
	initProducerTestContext(t)
	udm := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusCreated)
		_, _ = w.Write([]byte(`{"nfInstanceId":"x","success":true,"timeStamp":"2026-11-25T00:00:00Z","authType":"5G_AKA","servingNetworkName":"5G:mnc001.mcc001.3gppnetwork.org"}`)) //nolint:errcheck
	}))
	defer udm.Close()
	origResolve, origGenerate := resolveUdmURL, executeGenerateAuthData
	t.Cleanup(func() { resolveUdmURL, executeGenerateAuthData = origResolve, origGenerate })
	udmURL := udm.URL
	resolveUdmURL = func(string) string { return udmURL }
	supi := "imsi-001019999999961"
	executeGenerateAuthData = func(_ *Nudm_UEAU.APIClient, _ string, _ models.AuthenticationInfoRequest) (*models.AuthenticationInfoResult, *http.Response, error) {
		r := models.NewAuthenticationInfoResult(models.AUTHTYPE__5_G_AKA)
		r.SetSupi(supi)
		v := models.Av5GHeAkaAsAuthenticationVector(models.NewAv5GHeAka(models.AVTYPE__5_G_HE_AKA, pRand, pXresStar, pAutn, pKausf))
		r.AuthenticationVector = &v
		return r, nil, nil
	}
	challenge := func(suci string, resync bool) {
		t.Helper()
		info := models.AuthenticationInfo{ServingNetworkName: testServingNetwork, SupiOrSuci: suci}
		if resync {
			info.ResynchronizationInfo = models.NewResynchronizationInfo(pRand2, pAuts)
		}
		if _, _, pd := UeAuthPostRequestProcedure(info); pd != nil {
			t.Fatalf("challenge: %+v", pd)
		}
	}
	confirm := func(id, res string) {
		Auth5gAkaComfirmRequestProcedure(*models.NewConfirmationData(*openapi.NewNullableString(openapi.PtrString(res))), id)
	}
	suci1, suci2, suci3 := "suci-0-001-01-0000-0-0-9999999961", "suci-0-001-01-0000-0-0-9999999962", "suci-0-001-01-0000-0-0-9999999963"

	expectDelta(t, "challenge", delta(t, func() { challenge(suci1, false) }), map[string]float64{})
	expectDelta(t, "right RES*", delta(t, func() { confirm(suci1, pXresStar) }), map[string]float64{akaType + "/success": 1})
	expectDelta(t, "repeated confirmation", delta(t, func() { confirm(suci1, pXresStar) }), map[string]float64{akaType + "/repeated": 1})
	challenge(suci2, false)
	expectDelta(t, "resync", delta(t, func() { challenge(suci2, true) }), map[string]float64{"resync": 1})
	// A resynchronisation without an earlier challenge is refused (it used to panic).
	if _, _, pd := UeAuthPostRequestProcedure(models.AuthenticationInfo{
		ServingNetworkName: testServingNetwork,
		SupiOrSuci:         "suci-0-001-01-0000-0-0-9999999968", ResynchronizationInfo: models.NewResynchronizationInfo(pRand2, pAuts),
	}); pd == nil {
		t.Error("resynchronisation without a challenge accepted")
	}
	expectDelta(t, "wrong RES*", delta(t, func() { confirm(suci2, pResStar) }), map[string]float64{akaType + "/failure": 1})
	expectDelta(t, "unknown context", delta(t, func() { confirm("suci-0-001-01-0000-0-0-9999999969", pXresStar) }), map[string]float64{akaType + "/unknown_context": 1})
	udmURL = unreachableUDM // the UDM cannot be told: the authentication does not complete
	challenge(suci3, false)
	expectDelta(t, "UDM unreachable", delta(t, func() { confirm(suci3, pXresStar) }), map[string]float64{akaType + "/udm_error": 1})
}
