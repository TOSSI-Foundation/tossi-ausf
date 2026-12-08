// SPDX-FileCopyrightText: 2026 TOSSI Foundation
// SPDX-License-Identifier: Apache-2.0

package producer

import (
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/TOSSI-Foundation/Tossi-libs/openapi"
	"github.com/TOSSI-Foundation/Tossi-libs/openapi/Nudm_UEAU"
	"github.com/TOSSI-Foundation/Tossi-libs/openapi/models"
	"github.com/TOSSI-Foundation/tossi-ausf/logger"
	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"
	"go.uber.org/zap/zaptest/observer"
)

// Synthetic sentinels (valid hex lengths so the procedures run their real code paths). None is a
// real subscriber or key.
const (
	pSupi     = "imsi-001019999999911"
	pSuci     = "suci-0-001-01-0000-0-0-9999999912"
	pRand     = "a1a2a3a4a5a6a7a8a9aaabacadaeaf10"
	pXresStar = "b1b2b3b4b5b6b7b8b9babbbcbdbebf20"
	pAutn     = "c1c2c3c4c5c6c7c8c9cacbcccdcecf30"
	pKausf    = "d1d2d3d4d5d6d7d8d9dadbdcdddedf40d1d2d3d4d5d6d7d8d9dadbdcdddedf40"
	pResStar  = "e1e2e3e4e5e6e7e8e9eaebecedeeef50"
	pRand2    = "f1f2f3f4f5f6f7f8f9fafbfcfdfeff60"
	pAuts     = "0a0b0c0d0e0f1a1b1c1d1e1f2a2b"
)

// captureAllLogs points every AUSF logger at one observer.
func captureAllLogs(t *testing.T) *observer.ObservedLogs {
	t.Helper()
	core, logs := observer.New(zapcore.DebugLevel)
	l := zap.New(core).Sugar()
	targets := []**zap.SugaredLogger{
		&logger.AppLog, &logger.InitLog, &logger.CfgLog, &logger.UeAuthPostLog, &logger.Auth5gAkaComfirmLog,
		&logger.EapAuthComfirmLog, &logger.HandlerLog, &logger.CallbackLog, &logger.ProducerLog,
		&logger.ContextLog, &logger.ConsumerLog, &logger.GinLog, &logger.PollConfigLog,
	}
	saved := make([]*zap.SugaredLogger, len(targets))
	for i, p := range targets {
		saved[i] = *p
		*p = l
	}
	t.Cleanup(func() {
		for i, p := range targets {
			*p = saved[i]
		}
	})
	return logs
}

// TestAuthenticationLogsHoldNoSecretsOrIdentifiers drives the real 5G AKA procedures (challenge,
// resynchronisation, failed and successful confirmation, unknown context, UDM unreachable so that
// the URL-carrying client errors are logged) and checks that no sentinel reaches any log entry.
func TestAuthenticationLogsHoldNoSecretsOrIdentifiers(t *testing.T) {
	initProducerTestContext(t)
	logs := captureAllLogs(t)
	origResolve, origGenerate := resolveUdmURL, executeGenerateAuthData
	t.Cleanup(func() { resolveUdmURL, executeGenerateAuthData = origResolve, origGenerate })
	resolveUdmURL = func(string) string { return unreachableUDM } // refused: url.Error with the SUPI path
	fail := false
	executeGenerateAuthData = func(_ *Nudm_UEAU.APIClient, supiOrSuci string, _ models.AuthenticationInfoRequest) (*models.AuthenticationInfoResult, *http.Response, error) {
		if fail {
			return nil, nil, &url.Error{Op: "Post", URL: "http://udm/nudm-ueau/v1/" + supiOrSuci + "/security-information/generate-auth-data", Err: errors.New("connection refused")}
		}
		r := models.NewAuthenticationInfoResult(models.AUTHTYPE__5_G_AKA)
		r.SetSupi(pSupi)
		v := models.Av5GHeAkaAsAuthenticationVector(models.NewAv5GHeAka(models.AVTYPE__5_G_HE_AKA, pRand, pXresStar, pAutn, pKausf))
		r.AuthenticationVector = &v
		return r, nil, nil
	}

	if _, _, pd := UeAuthPostRequestProcedure(models.AuthenticationInfo{ServingNetworkName: testServingNetwork, SupiOrSuci: pSuci}); pd != nil {
		t.Fatalf("challenge: %+v", pd)
	}
	resync := models.NewResynchronizationInfo(pRand2, pAuts)
	if _, _, pd := UeAuthPostRequestProcedure(models.AuthenticationInfo{
		ServingNetworkName: testServingNetwork, SupiOrSuci: pSuci,
		ResynchronizationInfo: resync,
	}); pd != nil {
		t.Fatalf("resync: %+v", pd)
	}
	wrong := models.NewConfirmationData(*openapi.NewNullableString(openapi.PtrString(pResStar)))
	Auth5gAkaComfirmRequestProcedure(*wrong, pSuci) // RES* mismatch, UDM unreachable
	right := models.NewConfirmationData(*openapi.NewNullableString(openapi.PtrString(pXresStar)))
	UeAuthPostRequestProcedure(models.AuthenticationInfo{ServingNetworkName: testServingNetwork, SupiOrSuci: pSuci}) //nolint:errcheck
	Auth5gAkaComfirmRequestProcedure(*right, pSuci)                                                                  // RES* match, UDM unreachable
	Auth5gAkaComfirmRequestProcedure(*right, "suci-0-001-01-0000-0-0-9999999913")
	fail = true
	UeAuthPostRequestProcedure(models.AuthenticationInfo{ServingNetworkName: testServingNetwork, SupiOrSuci: pSuci}) //nolint:errcheck

	if logs.Len() < 5 {
		t.Fatalf("only %d log entries: the procedures did not run", logs.Len())
	}
	sentinels := []string{
		pSupi, strings.TrimPrefix(pSupi, "imsi-"), pSuci, "9999999912", "9999999913",
		pRand, pXresStar, pAutn, pKausf, pKausf[:32], pResStar, pRand2, pAuts,
	}
	for _, e := range logs.All() {
		text := e.Message
		for _, f := range e.Context {
			text += fmt.Sprintf(" %s=%s%v", f.Key, f.String, f.Interface)
		}
		for _, s := range sentinels {
			if strings.Contains(strings.ToLower(text), strings.ToLower(s)) {
				t.Errorf("log entry contains sentinel %q: %q", s, text)
			}
		}
	}
	// Bounded context remains: outcome and procedure are still logged.
	if logs.FilterMessageSnippet("5G AKA confirmation").Len() == 0 || logs.FilterMessageSnippet("Resynchronisation").Len() == 0 {
		t.Error("bounded authentication events are no longer logged")
	}
}
