// Copyright (c) 2026 Intel Corporation
// Copyright 2019 free5GC.org
// SPDX-License-Identifier: Apache-2.0

package producer

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"math/big"
	"net/http"

	"github.com/TOSSI-Foundation/Tossi-libs/openapi"
	"github.com/TOSSI-Foundation/Tossi-libs/openapi/models"
	"github.com/TOSSI-Foundation/Tossi-libs/openapi/utils"
	"github.com/TOSSI-Foundation/Tossi-libs/util/httpwrapper"
	"github.com/TOSSI-Foundation/Tossi-libs/util/ueauth"
	ausf_context "github.com/TOSSI-Foundation/tossi-ausf/context"
	"github.com/TOSSI-Foundation/tossi-ausf/logger"
	stats "github.com/TOSSI-Foundation/tossi-ausf/metrics"
	"github.com/bronze1man/radius"
)

const (
	UPSTREAM_SERVER_ERROR                = "UPSTREAM_SERVER_ERROR"
	SERVING_NETWORK_NOT_AUTHORIZED_ERROR = "SERVING_NETWORK_NOT_AUTHORIZED"
	AV_GENERATION_PROBLEM_ERROR          = "AV_GENERATION_PROBLEM"
)

// EAP constants
const (
	EAPCodeRequest  = 1
	EAPCodeResponse = 2
	EAPCodeSuccess  = 3
	EAPCodeFailure  = 4
)

// Simple EAP packet structure
type EAPPacket struct {
	Code       uint8
	Identifier uint8
	Length     uint16
	Type       uint8
	TypeData   []byte
	Contents   []byte
}

// Generates a random int between 0 and 255
func GenerateRandomNumber() (uint8, error) {
	maximum := big.NewInt(256)
	randomNumber, err := rand.Int(rand.Reader, maximum)
	if err != nil {
		return 0, err
	}
	return uint8(randomNumber.Int64()), nil
}

func HandleEapAuthComfirmRequest(request *httpwrapper.Request) *httpwrapper.Response {
	logger.EapAuthComfirmLog.Infow("EAP-AKA' confirmation received")

	updateEapSession := request.Body.(models.EapSession)
	eapSessionID := request.Params["authCtxId"]

	response, problemDetails := EapAuthComfirmRequestProcedure(updateEapSession, eapSessionID)

	if response != nil {
		return httpwrapper.NewResponse(http.StatusOK, nil, response)
	} else if problemDetails != nil {
		return httpwrapper.NewResponse(int(problemDetails.GetStatus()), nil, problemDetails)
	}
	problemDetails = utils.ProblemDetailsUnspecified()
	return httpwrapper.NewResponse(http.StatusForbidden, nil, problemDetails)
}

func HandleAuth5gAkaComfirmRequest(request *httpwrapper.Request) *httpwrapper.Response {
	logger.Auth5gAkaComfirmLog.Infow("5G AKA confirmation received")
	updateConfirmationData := request.Body.(models.ConfirmationData)
	ConfirmationDataResponseID := request.Params["authCtxId"]

	response, problemDetails := Auth5gAkaComfirmRequestProcedure(updateConfirmationData, ConfirmationDataResponseID)
	if response != nil {
		return httpwrapper.NewResponse(http.StatusOK, nil, response)
	} else if problemDetails != nil {
		return httpwrapper.NewResponse(int(problemDetails.GetStatus()), nil, problemDetails)
	}
	problemDetails = utils.ProblemDetailsUnspecified()
	return httpwrapper.NewResponse(http.StatusForbidden, nil, problemDetails)
}

func HandleUeAuthPostRequest(request *httpwrapper.Request) *httpwrapper.Response {
	updateAuthenticationInfo := request.Body.(models.AuthenticationInfo)
	logger.UeAuthPostLog.Infow("UE authentication requested")

	response, locationURI, problemDetails := UeAuthPostRequestProcedure(updateAuthenticationInfo)
	respHeader := make(http.Header)
	respHeader.Set("Location", locationURI)

	if response != nil {
		stats.IncrementUeAuthStats(ausf_context.GetSelf().NfId, response.GetServingNetworkName(), string(response.GetAuthType()), "AUTHORIZED")
		return httpwrapper.NewResponse(http.StatusCreated, respHeader, response)
	} else if problemDetails != nil {
		stats.IncrementUeAuthStats(ausf_context.GetSelf().NfId, updateAuthenticationInfo.ServingNetworkName, "", problemDetails.GetCause())
		return httpwrapper.NewResponse(int(problemDetails.GetStatus()), nil, problemDetails)
	}
	problemDetails = utils.ProblemDetailsUnspecified()
	stats.IncrementUeAuthStats(ausf_context.GetSelf().NfId, updateAuthenticationInfo.ServingNetworkName, "", problemDetails.GetCause())
	return httpwrapper.NewResponse(http.StatusForbidden, nil, problemDetails)
}

func HandleDelete5gAkaAuthenticationResultRequest(request *httpwrapper.Request) *httpwrapper.Response {
	problemDetails := DeleteAuthenticationResultProcedure(request.Params["authCtxId"], models.AUTHTYPE__5_G_AKA)
	if problemDetails != nil {
		return httpwrapper.NewResponse(int(problemDetails.GetStatus()), nil, problemDetails)
	}
	return httpwrapper.NewResponse(http.StatusNoContent, nil, nil)
}

func HandleDeleteEapAuthenticationResultRequest(request *httpwrapper.Request) *httpwrapper.Response {
	problemDetails := DeleteAuthenticationResultProcedure(request.Params["authCtxId"], models.AUTHTYPE_EAP_AKA_PRIME)
	if problemDetails != nil {
		return httpwrapper.NewResponse(int(problemDetails.GetStatus()), nil, problemDetails)
	}
	return httpwrapper.NewResponse(http.StatusNoContent, nil, nil)
}

func HandleUeAuthenticationsDeregisterRequest(request *httpwrapper.Request) *httpwrapper.Response {
	deregistrationInfo := request.Body.(models.DeregistrationInfo)
	problemDetails := DeregisterAuthContextProcedure(deregistrationInfo)
	if problemDetails != nil {
		return httpwrapper.NewResponse(int(problemDetails.GetStatus()), nil, problemDetails)
	}
	return httpwrapper.NewResponse(http.StatusNoContent, nil, nil)
}

func deleteAuthContextLocally(authCtxID, supi string) {
	ausf_context.RemoveSuciSupiPairFromMap(authCtxID)
	if !ausf_context.HasSuciSupiPairForSupi(supi) {
		ausf_context.RemoveAusfUeContextFromPool(supi)
	}
}

func authTypeFromContext(ausfCurrentContext *ausf_context.AusfUeContext) models.AuthType {
	if ausfCurrentContext == nil {
		return models.AUTHTYPE__5_G_AKA
	}
	if ausfCurrentContext.XRES != "" || ausfCurrentContext.K_aut != "" {
		return models.AUTHTYPE_EAP_AKA_PRIME
	}
	return models.AUTHTYPE__5_G_AKA
}

func DeleteAuthenticationResultProcedure(authCtxID string, authType models.AuthType) *models.ProblemDetails {
	if !ausf_context.CheckIfSuciSupiPairExists(authCtxID) {
		return utils.ProblemDetailsUserNotFound()
	}

	currentSupi := ausf_context.GetSupiFromSuciSupiMap(authCtxID)
	if !ausf_context.CheckIfAusfUeContextExists(currentSupi) {
		return utils.ProblemDetailsUserNotFound()
	}

	ausfCurrentContext := ausf_context.GetAusfUeContext(currentSupi)
	if err := deleteAuthResultFromUDM(currentSupi, authCtxID, authType, ausfCurrentContext.ServingNetworkName,
		ausfCurrentContext.UdmUeauUrl); err != nil {
		return utils.ProblemDetailsWithCause("Upstream server error", http.StatusInternalServerError, "", UPSTREAM_SERVER_ERROR)
	}

	deleteAuthContextLocally(authCtxID, currentSupi)
	return nil
}

func DeregisterAuthContextProcedure(deregistrationInfo models.DeregistrationInfo) *models.ProblemDetails {
	supi := deregistrationInfo.GetSupi()
	authCtxIDs := ausf_context.ListSuciSupiPairsForSupi(supi)

	if len(authCtxIDs) == 0 {
		if ausf_context.CheckIfAusfUeContextExists(supi) {
			ausf_context.RemoveAusfUeContextFromPool(supi)
		}
		return nil
	}

	var ausfCurrentContext *ausf_context.AusfUeContext
	if ausf_context.CheckIfAusfUeContextExists(supi) {
		ausfCurrentContext = ausf_context.GetAusfUeContext(supi)
	}

	servingNetworkName := ""
	udmURL := resolveUdmURL(ausf_context.GetSelf().NrfUri)
	authType := authTypeFromContext(ausfCurrentContext)
	if ausfCurrentContext != nil {
		servingNetworkName = ausfCurrentContext.ServingNetworkName
		if ausfCurrentContext.UdmUeauUrl != "" {
			udmURL = ausfCurrentContext.UdmUeauUrl
		}
	}

	for _, authCtxID := range authCtxIDs {
		if err := deleteAuthResultFromUDM(supi, authCtxID, authType, servingNetworkName, udmURL); err != nil {
			return utils.ProblemDetailsWithCause("Upstream server error", http.StatusInternalServerError, "", UPSTREAM_SERVER_ERROR)
		}
	}

	for _, authCtxID := range authCtxIDs {
		ausf_context.RemoveSuciSupiPairFromMap(authCtxID)
	}
	ausf_context.RemoveAusfUeContextFromPool(supi)
	return nil
}

func UeAuthPostRequestProcedure(updateAuthenticationInfo models.AuthenticationInfo) (*models.UEAuthenticationCtx,
	string, *models.ProblemDetails,
) {
	responseBody := models.NewUEAuthenticationCtxWithDefaults()
	var authInfoReq models.AuthenticationInfoRequest

	supiOrSuci := updateAuthenticationInfo.SupiOrSuci

	snName := updateAuthenticationInfo.ServingNetworkName
	servingNetworkAuthorized := ausf_context.IsServingNetworkAuthorized(snName)
	if !servingNetworkAuthorized {
		problemDetails := utils.ProblemDetailsWithCause("Serving network not authorized", http.StatusForbidden, "", SERVING_NETWORK_NOT_AUTHORIZED_ERROR)
		logger.UeAuthPostLog.Infow("UE authentication refused: serving network not authorized", "serving_network", snName)
		return nil, "", problemDetails
	}
	logger.UeAuthPostLog.Infow("Serving network authorized", "serving_network", snName)

	responseBody.SetServingNetworkName(snName)
	authInfoReq.ServingNetworkName = snName
	self := ausf_context.GetSelf()
	authInfoReq.AusfInstanceId = self.GetSelfID()

	if updateAuthenticationInfo.ResynchronizationInfo != nil {
		stats.IncrementAuthResync()
		// A resynchronisation answers a challenge: without one for this UE there is no stored
		// RAND (GetSupiFromSuciSupiMap would panic on the missing entry).
		if !ausf_context.CheckIfSuciSupiPairExists(supiOrSuci) {
			logger.UeAuthPostLog.Infow("Resynchronisation refused: no earlier challenge for this UE")
			return nil, "", utils.ProblemDetailsUserNotFound()
		}
		// Never log AUTS, RAND or the subscriber: authentication material and identifiers.
		logger.UeAuthPostLog.Warnw("Resynchronisation asked by the UE (AUTS received)")
		ausfCurrentSupi := ausf_context.GetSupiFromSuciSupiMap(supiOrSuci)
		ausfCurrentContext := ausf_context.GetAusfUeContext(ausfCurrentSupi)
		updateAuthenticationInfo.ResynchronizationInfo.Rand = ausfCurrentContext.Rand
		logger.UeAuthPostLog.Warnw("Resynchronisation: the RAND of the failed vector goes back to the UDM")
		authInfoReq.ResynchronizationInfo = updateAuthenticationInfo.ResynchronizationInfo
	}

	udmUrl := resolveUdmURL(self.NrfUri)
	client := createClientToUdmUeau(udmUrl)
	authInfoResult, rsp, err := executeGenerateAuthData(client, supiOrSuci, authInfoReq)
	defer func() {
		if rsp == nil || rsp.Body == nil {
			return
		}
		if rspCloseErr := rsp.Body.Close(); rspCloseErr != nil {
			logger.UeAuthPostLog.Errorw("GenerateAuthDataApi response body cannot close", "error", rspCloseErr)
		}
	}()
	if err != nil {
		logger.UeAuthPostLog.Infow("UE auth post request procedure", "error", logger.SafeErr(err))
		if authInfoResult == nil || authInfoResult.AuthenticationVector == nil {
			return nil, "", utils.ProblemDetailsWithCause("AV generation problem", http.StatusInternalServerError, "", AV_GENERATION_PROBLEM_ERROR)
		} else {
			return nil, "", utils.ProblemDetailsWithCause("Upstream server error", http.StatusInternalServerError, "", UPSTREAM_SERVER_ERROR)
		}
	}

	ueid := authInfoResult.GetSupi()
	ausfUeContext := ausf_context.NewAusfUeContext(ueid)
	ausfUeContext.ServingNetworkName = snName
	ausfUeContext.AuthStatus = models.AUTHRESULT_AUTHENTICATION_ONGOING
	ausfUeContext.UdmUeauUrl = udmUrl
	ausfUeContext.AuthType = authInfoResult.AuthType

	locationURI := self.Url + "/nausf-auth/v1/ue-authentications/" + supiOrSuci
	putLink := locationURI
	switch authInfoResult.AuthType {
	case models.AUTHTYPE__5_G_AKA:
		logger.UeAuthPostLog.Infow("Authentication method: 5G AKA")
		putLink += "/5g-aka-confirmation"

		// Derive HXRES* from XRES*
		concat := authInfoResult.AuthenticationVector.Av5GHeAka.GetRand() + authInfoResult.AuthenticationVector.Av5GHeAka.GetXresStar()
		hxresStarBytes, err := hex.DecodeString(concat)
		if err != nil {
			logger.Auth5gAkaComfirmLog.Warnw("Could not decode the authentication data", "error", err)
			return nil, "", utils.ProblemDetailsWithCause("AV generation problem", http.StatusInternalServerError, "Failed to derive HXRES*", AV_GENERATION_PROBLEM_ERROR)
		}
		hxresStarAll := sha256.Sum256(hxresStarBytes)
		hxresStar := hex.EncodeToString(hxresStarAll[16:]) // last 128 bits
		logger.Auth5gAkaComfirmLog.Infow("Expected response (XRES*) received from the UDM")

		// Derive Kseaf from Kausf
		Kausf := authInfoResult.AuthenticationVector.Av5GHeAka.GetKausf()
		ausfDecode, err := hex.DecodeString(Kausf)
		if err != nil {
			logger.Auth5gAkaComfirmLog.Warnw("AUSF could not decode the authentication data", "error", err)
			return nil, "", utils.ProblemDetailsWithCause("AV generation problem", http.StatusInternalServerError, "Failed to decode Kausf", AV_GENERATION_PROBLEM_ERROR)
		}
		P0 := []byte(snName)
		Kseaf, err := ueauth.GetKDFValue(ausfDecode, ueauth.FC_FOR_KSEAF_DERIVATION, P0, ueauth.KDFLen(P0))
		if err != nil {
			logger.Auth5gAkaComfirmLog.Errorw("UE auth post request procedure failed", "error", logger.SafeErr(err))
			return nil, "", utils.ProblemDetailsWithCause("AV generation problem", http.StatusInternalServerError, "Failed to derive Kseaf", AV_GENERATION_PROBLEM_ERROR)
		}
		ausfUeContext.XresStar = authInfoResult.AuthenticationVector.Av5GHeAka.GetXresStar()
		ausfUeContext.Kausf = Kausf
		ausfUeContext.Kseaf = hex.EncodeToString(Kseaf)
		ausfUeContext.Rand = authInfoResult.AuthenticationVector.Av5GHeAka.GetRand()

		var av5gAka models.Av5gAka
		av5gAka.Rand = authInfoResult.AuthenticationVector.Av5GHeAka.GetRand()
		av5gAka.Autn = authInfoResult.AuthenticationVector.Av5GHeAka.GetAutn()
		av5gAka.HxresStar = hxresStar
		av5gAkaCtx := models.UEAuthenticationCtx5gAuthData{
			Av5gAka: &av5gAka,
		}

		responseBody.SetVar5gAuthData(av5gAkaCtx)
	case models.AUTHTYPE_EAP_AKA_PRIME:
		logger.UeAuthPostLog.Infow("Authentication method: EAP-AKA'")
		putLink += "/eap-session"

		identity := ueid
		ikPrime := authInfoResult.AuthenticationVector.AvEapAkaPrime.GetIkPrime()
		ckPrime := authInfoResult.AuthenticationVector.AvEapAkaPrime.GetCkPrime()
		RAND := authInfoResult.AuthenticationVector.AvEapAkaPrime.GetRand()
		AUTN := authInfoResult.AuthenticationVector.AvEapAkaPrime.GetAutn()
		XRES := authInfoResult.AuthenticationVector.AvEapAkaPrime.GetXres()
		ausfUeContext.XRES = XRES

		ausfUeContext.Rand = authInfoResult.AuthenticationVector.AvEapAkaPrime.GetRand()

		K_encr, K_aut, K_re, MSK, EMSK := eapAkaPrimePrf(ikPrime, ckPrime, identity)
		_, _, _, _, _ = K_encr, K_aut, K_re, MSK, EMSK
		ausfUeContext.K_aut = K_aut
		Kausf := EMSK[0:32]
		ausfUeContext.Kausf = Kausf
		if ausfDecode, err := hex.DecodeString(Kausf); err != nil {
			logger.Auth5gAkaComfirmLog.Warnw("AUSF could not decode the authentication data", "error", err)
			return nil, "", utils.ProblemDetailsWithCause("AV generation problem", http.StatusInternalServerError, "Failed to decode Kausf", AV_GENERATION_PROBLEM_ERROR)
		} else {
			P0 := []byte(snName)
			Kseaf, err := ueauth.GetKDFValue(ausfDecode, ueauth.FC_FOR_KSEAF_DERIVATION, P0, ueauth.KDFLen(P0))
			if err != nil {
				logger.Auth5gAkaComfirmLog.Errorw("UE auth post request procedure failed", "error", logger.SafeErr(err))
				return nil, "", utils.ProblemDetailsWithCause("AV generation problem", http.StatusInternalServerError, "Failed to derive Kseaf", AV_GENERATION_PROBLEM_ERROR)
			}
			ausfUeContext.Kseaf = hex.EncodeToString(Kseaf)
		}

		var eapPkt radius.EapPacket
		randIdentifier, err := GenerateRandomNumber()
		if err != nil {
			logger.Auth5gAkaComfirmLog.Warnw("Could not generate a random number", "error", err)
		}
		eapPkt.Identifier = randIdentifier
		eapPkt.Code = radius.EapCode(1)
		eapPkt.Type = radius.EapType(50) // according to RFC5448 6.1
		var atRand, atAutn, atKdf, atKdfInput, atMAC string
		if atRandTmp, err := EapEncodeAttribute("AT_RAND", RAND); err != nil {
			logger.Auth5gAkaComfirmLog.Warnw("Could not encode the EAP RAND", "error", err)
		} else {
			atRand = atRandTmp
		}
		if atAutnTmp, err := EapEncodeAttribute("AT_AUTN", AUTN); err != nil {
			logger.Auth5gAkaComfirmLog.Warnw("Could not encode the EAP AUTN", "error", err)
		} else {
			atAutn = atAutnTmp
		}
		if atKdfTmp, err := EapEncodeAttribute("AT_KDF", snName); err != nil {
			logger.Auth5gAkaComfirmLog.Warnw("Could not encode the EAP KDF", "error", err)
		} else {
			atKdf = atKdfTmp
		}
		if atKdfInputTmp, err := EapEncodeAttribute("AT_KDF_INPUT", snName); err != nil {
			logger.Auth5gAkaComfirmLog.Warnw("Could not encode the EAP KDF", "error", err)
		} else {
			atKdfInput = atKdfInputTmp
		}
		if atMACTmp, err := EapEncodeAttribute("AT_MAC", ""); err != nil {
			logger.Auth5gAkaComfirmLog.Warnw("Could not encode the EAP MAC", "error", err)
		} else {
			atMAC = atMACTmp
		}

		dataArrayBeforeMAC := atRand + atAutn + atMAC + atKdf + atKdfInput
		eapPkt.Data = []byte(dataArrayBeforeMAC)
		encodedPktBeforeMAC := eapPkt.Encode()

		MACvalue := CalculateAtMAC([]byte(K_aut), encodedPktBeforeMAC)
		atMacNum := fmt.Sprintf("%02x", ausf_context.AT_MAC_ATTRIBUTE)
		var atMACfirstRow []byte
		if atMACfirstRowTmp, err := hex.DecodeString(atMacNum + "05" + "0000"); err != nil {
			logger.Auth5gAkaComfirmLog.Warnw("Could not decode the EAP MAC", "error", err)
		} else {
			atMACfirstRow = atMACfirstRowTmp
		}
		wholeAtMAC := append(atMACfirstRow, MACvalue...)

		atMAC = string(wholeAtMAC)
		dataArrayAfterMAC := atRand + atAutn + atMAC + atKdf + atKdfInput

		eapPkt.Data = []byte(dataArrayAfterMAC)
		encodedPktAfterMAC := eapPkt.Encode()
		uEAuthenticationCtx5gAuthData := models.UEAuthenticationCtx5gAuthData{
			String: openapi.PtrString(base64.StdEncoding.EncodeToString(encodedPktAfterMAC)),
		}
		responseBody.SetVar5gAuthData(uEAuthenticationCtx5gAuthData)
	default:
		logger.UeAuthPostLog.Warnw("Unsupported authentication method", "method", authInfoResult.AuthType)
		return nil, "", utils.ProblemDetailsWithCause("Upstream server error", http.StatusInternalServerError, fmt.Sprintf("unsupported auth type: %s", authInfoResult.AuthType), UPSTREAM_SERVER_ERROR)
	}

	ausf_context.AddAusfUeContextToPool(ausfUeContext)
	logger.UeAuthPostLog.Infow("Authentication context stored", "auth_type", authInfoResult.AuthType)
	ausf_context.AddSuciSupiPairToMap(supiOrSuci, ueid)

	putLinkPtr := models.NewLink()
	putLinkPtr.SetHref(putLink)
	linksValue := models.LinksValueSchema{Link: putLinkPtr}
	responseBody.Links = make(map[string]models.LinksValueSchema)
	responseBody.Links["link"] = linksValue
	responseBody.SetAuthType(authInfoResult.AuthType)

	return responseBody, locationURI, nil
}

// func Auth5gAkaComfirmRequestProcedure(updateConfirmationData models.ConfirmationData,
//	ConfirmationDataResponseID string) (response *models.ConfirmationDataResponse,
//  problemDetails *models.ProblemDetails) {

func Auth5gAkaComfirmRequestProcedure(updateConfirmationData models.ConfirmationData,
	ConfirmationDataResponseID string,
) (*models.ConfirmationDataResponse, *models.ProblemDetails) {
	responseBody := models.NewConfirmationDataResponse(models.AUTHRESULT_AUTHENTICATION_FAILURE)
	success := false
	responseBody.AuthResult = models.AUTHRESULT_AUTHENTICATION_FAILURE

	if !ausf_context.CheckIfSuciSupiPairExists(ConfirmationDataResponseID) {
		logger.Auth5gAkaComfirmLog.Infow("5G AKA confirmation failed: unknown authentication context")
		stats.IncrementAuthConfirmation(string(models.AUTHTYPE__5_G_AKA), stats.ConfirmUnknownContext)
		return nil, utils.ProblemDetailsUserNotFound()
	}

	currentSupi := ausf_context.GetSupiFromSuciSupiMap(ConfirmationDataResponseID)
	if !ausf_context.CheckIfAusfUeContextExists(currentSupi) {
		logger.Auth5gAkaComfirmLog.Infow("5G AKA confirmation failed: no UE authentication context")
		stats.IncrementAuthConfirmation(string(models.AUTHTYPE__5_G_AKA), stats.ConfirmUnknownContext)
		return nil, utils.ProblemDetailsUserNotFound()
	}

	ausfCurrentContext := ausf_context.GetAusfUeContext(currentSupi)
	if ausfCurrentContext.AuthType != models.AUTHTYPE__5_G_AKA {
		// An EAP-AKA' context has no XRES*: comparing with it would accept an empty RES*.
		logger.Auth5gAkaComfirmLog.Infow("5G AKA confirmation failed: not a 5G AKA authentication context")
		stats.IncrementAuthConfirmation(string(models.AUTHTYPE__5_G_AKA), stats.ConfirmUnknownContext)
		return nil, utils.ProblemDetailsUserNotFound()
	}
	servingNetworkName := ausfCurrentContext.ServingNetworkName
	// Only the first confirmation of an authentication counts as its outcome; a repeated one
	// (the AMF retrying) is counted apart.
	firstConfirmation := ausfCurrentContext.AuthStatus == models.AUTHRESULT_AUTHENTICATION_ONGOING
	outcome := stats.ConfirmFailure

	// Compare the received RES* with the stored XRES*
	// RES* and XRES* are compared, never logged.
	resStar := updateConfirmationData.GetResStar()
	resMatch := resStar != "" && ausfCurrentContext.XresStar != "" &&
		subtle.ConstantTimeCompare([]byte(resStar), []byte(ausfCurrentContext.XresStar)) == 1
	logger.Auth5gAkaComfirmLog.Infow("Authentication response compared with the expected one", "match", resMatch)
	if resMatch {
		ausfCurrentContext.AuthStatus = models.AUTHRESULT_AUTHENTICATION_SUCCESS
		responseBody.AuthResult = models.AUTHRESULT_AUTHENTICATION_SUCCESS
		success = true
		outcome = stats.ConfirmSuccess
		logger.Auth5gAkaComfirmLog.Infow("5G AKA authentication succeeded")
		responseBody.SetKseaf(ausfCurrentContext.Kseaf)
		// The SUPI only with a successful result (TS 33.501 6.1.3.2): returning it on a failure
		// would de-conceal a SUCI for anyone who sends a wrong RES*.
		responseBody.SetSupi(currentSupi)
	} else {
		ausfCurrentContext.AuthStatus = models.AUTHRESULT_AUTHENTICATION_FAILURE
		responseBody.AuthResult = models.AUTHRESULT_AUTHENTICATION_FAILURE
		logConfirmFailureAndInformUDM(ConfirmationDataResponseID, models.AUTHTYPE__5_G_AKA, servingNetworkName,
			"5G AKA confirmation failed", ausfCurrentContext.UdmUeauUrl)
	}

	if sendErr := sendAuthResultToUDM(currentSupi, models.AUTHTYPE__5_G_AKA, success, servingNetworkName,
		ausfCurrentContext.UdmUeauUrl); sendErr != nil {
		logger.Auth5gAkaComfirmLog.Infow("Auth5g AKA comfirm request procedure", "error", logger.SafeErr(sendErr))
		if success {
			outcome = stats.ConfirmUdmError
		}
		countConfirmation(string(models.AUTHTYPE__5_G_AKA), firstConfirmation, outcome)
		return nil, utils.ProblemDetailsWithCause("Upstream server error", http.StatusInternalServerError, "", UPSTREAM_SERVER_ERROR)
	}
	countConfirmation(string(models.AUTHTYPE__5_G_AKA), firstConfirmation, outcome)

	return responseBody, nil
}

// return response, problemDetails
func EapAuthComfirmRequestProcedure(updateEapSession models.EapSession, eapSessionID string) (*models.EapSession,
	*models.ProblemDetails,
) {
	responseBody := models.NewEapSessionWithDefaults()

	if !ausf_context.CheckIfSuciSupiPairExists(eapSessionID) {
		logger.EapAuthComfirmLog.Infow("Authentication confirmation failed: unknown UE identity")
		stats.IncrementAuthConfirmation(string(models.AUTHTYPE_EAP_AKA_PRIME), stats.ConfirmUnknownContext)
		return nil, utils.ProblemDetailsUserNotFound()
	}

	currentSupi := ausf_context.GetSupiFromSuciSupiMap(eapSessionID)
	if !ausf_context.CheckIfAusfUeContextExists(currentSupi) {
		logger.EapAuthComfirmLog.Infow("Authentication confirmation failed: unknown SUPI")
		stats.IncrementAuthConfirmation(string(models.AUTHTYPE_EAP_AKA_PRIME), stats.ConfirmUnknownContext)
		return nil, utils.ProblemDetailsUserNotFound()
	}

	ausfCurrentContext := ausf_context.GetAusfUeContext(currentSupi)
	if ausfCurrentContext.AuthType != models.AUTHTYPE_EAP_AKA_PRIME {
		// A 5G AKA context has no K_aut (an empty MAC key) and no XRES.
		logger.EapAuthComfirmLog.Infow("Authentication confirmation failed: not an EAP-AKA' authentication context")
		stats.IncrementAuthConfirmation(string(models.AUTHTYPE_EAP_AKA_PRIME), stats.ConfirmUnknownContext)
		return nil, utils.ProblemDetailsUserNotFound()
	}
	servingNetworkName := ausfCurrentContext.ServingNetworkName
	var eapPayload []byte
	if eapPayloadTmp, err := base64.StdEncoding.DecodeString(updateEapSession.GetEapPayload()); err != nil {
		logger.EapAuthComfirmLog.Warnw("Could not decode the EAP payload", "error", err)
	} else {
		eapPayload = eapPayloadTmp
	}

	eapContent, err := parseEAPPacket(eapPayload)
	if err != nil {
		logger.EapAuthComfirmLog.Warnw("Could not parse the EAP packet", "error", err)
		stats.IncrementAuthConfirmation(string(models.AUTHTYPE_EAP_AKA_PRIME), stats.ConfirmMalformed)
		return nil, utils.ProblemDetailsWithCause("EAP packet parse error", http.StatusBadRequest, "", "EAP_PACKET_PARSE_ERROR")
	}

	// One terminal outcome per authentication: the first one counts, every later confirmation
	// of the same authentication (a retry after a UDM error, a repeat after success or failure,
	// the closing exchange) is counted as repeated.
	count := func(outcome string) {
		countConfirmation(string(models.AUTHTYPE_EAP_AKA_PRIME), !ausfCurrentContext.OutcomeCounted, outcome)
		ausfCurrentContext.OutcomeCounted = true
	}
	if eapContent.Code != EAPCodeResponse {
		// RFC 3748 4.1: a packet that is not a Response is silently discarded: no state change,
		// no UDM report, no outcome. Failing the authentication instead would let anyone who
		// knows the SUCI end it (or turn a success into a failure).
		logger.EapAuthComfirmLog.Infow("EAP packet discarded: not a response to the outstanding request")
		stats.IncrementAuthConfirmation(string(models.AUTHTYPE_EAP_AKA_PRIME), stats.ConfirmMalformed)
		return nil, utils.ProblemDetailsWithCause("EAP packet discarded", http.StatusBadRequest, "", "EAP_PACKET_DISCARDED")
	}
	switch ausfCurrentContext.AuthStatus {
	case models.AUTHRESULT_AUTHENTICATION_ONGOING:
		// K_SEAF and the SUPI go to the AMF only with a successful result (TS 33.501 6.1.3.1);
		// they used to be set before the response was verified, i.e. also on failures.
		Kautn := ausfCurrentContext.K_aut
		XRES := ausfCurrentContext.XRES
		RES, decodeOK := decodeResMac(eapContent.TypeData, eapContent.Contents, Kautn)
		if !decodeOK {
			count(stats.ConfirmFailure)
			ausfCurrentContext.AuthStatus = models.AUTHRESULT_AUTHENTICATION_FAILURE
			responseBody.SetAuthResult(models.AUTHRESULT_AUTHENTICATION_ONGOING)
			logConfirmFailureAndInformUDM(eapSessionID, models.AUTHTYPE_EAP_AKA_PRIME, servingNetworkName,
				"eap packet decode error", ausfCurrentContext.UdmUeauUrl)
			failEapAkaNoti := ConstructFailEapAkaNotification(eapContent.Identifier)
			responseBody.SetEapPayload(failEapAkaNoti)
		} else if XRES == string(RES) { // decodeOK && XRES == res, auth success
			logger.EapAuthComfirmLog.Infow("EAP-AKA' authentication succeeded")
			responseBody.SetKSeaf(ausfCurrentContext.Kseaf)
			responseBody.SetSupi(currentSupi)
			responseBody.SetAuthResult(models.AUTHRESULT_AUTHENTICATION_SUCCESS)
			eapSuccPkt := ConstructEapNoTypePkt(radius.EapCodeSuccess, eapContent.Identifier)
			responseBody.SetEapPayload(eapSuccPkt)
			udmUrl := ausfCurrentContext.UdmUeauUrl
			if sendErr := sendAuthResultToUDM(eapSessionID, models.AUTHTYPE_EAP_AKA_PRIME, true, servingNetworkName,
				udmUrl); sendErr != nil {
				// The authentication does not complete; the context stays ONGOING so that a
				// retry can complete it, but the outcome is not counted twice.
				logger.EapAuthComfirmLog.Infow("EAP auth comfirm request procedure", "error", logger.SafeErr(sendErr))
				count(stats.ConfirmUdmError)
				return nil, utils.ProblemDetailsWithCause("Upstream server error", http.StatusInternalServerError, "", UPSTREAM_SERVER_ERROR)
			}
			count(stats.ConfirmSuccess)
			ausfCurrentContext.AuthStatus = models.AUTHRESULT_AUTHENTICATION_SUCCESS
		} else {
			count(stats.ConfirmFailure)
			ausfCurrentContext.AuthStatus = models.AUTHRESULT_AUTHENTICATION_FAILURE
			responseBody.SetAuthResult(models.AUTHRESULT_AUTHENTICATION_ONGOING)
			logConfirmFailureAndInformUDM(eapSessionID, models.AUTHTYPE_EAP_AKA_PRIME, servingNetworkName,
				"Wrong RES value, EAP-AKA' auth failed", ausfCurrentContext.UdmUeauUrl)
			failEapAkaNoti := ConstructFailEapAkaNotification(eapContent.Identifier)
			responseBody.SetEapPayload(failEapAkaNoti)
		}

	case models.AUTHRESULT_AUTHENTICATION_FAILURE:
		// The EAP exchange closing an authentication that already failed: not a new outcome.
		count(stats.ConfirmRepeated)
		eapFailPkt := ConstructEapNoTypePkt(radius.EapCodeFailure, eapPayload[1])
		responseBody.SetEapPayload(eapFailPkt)
		responseBody.SetAuthResult(models.AUTHRESULT_AUTHENTICATION_FAILURE)
	}

	return responseBody, nil
}

// parseEAPPacket parses raw EAP payload into EAPPacket struct
func parseEAPPacket(payload []byte) (*EAPPacket, error) {
	if len(payload) < 4 {
		return nil, fmt.Errorf("EAP packet too short: %d bytes", len(payload))
	}

	packet := &EAPPacket{
		Code:       payload[0],
		Identifier: payload[1],
		Length:     uint16(payload[2])<<8 | uint16(payload[3]),
		Contents:   payload,
	}

	// Validate that the Length field matches the actual payload length
	if int(packet.Length) > len(payload) {
		return nil, fmt.Errorf("EAP packet Length field (%d) exceeds actual payload length (%d)",
			packet.Length, len(payload))
	}

	// Additional validation: Length should be at least 4 (header size)
	if packet.Length < 4 {
		return nil, fmt.Errorf("EAP packet Length field (%d) is less than minimum header size (4)",
			packet.Length)
	}

	// For Request and Response packets, extract Type and TypeData
	if (packet.Code == EAPCodeRequest || packet.Code == EAPCodeResponse) && len(payload) > 4 {
		packet.Type = payload[4]
		if len(payload) > 5 {
			packet.TypeData = payload[5:]
		}
	}

	return packet, nil
}

// countConfirmation counts the outcome of the first confirmation of an authentication, and a
// repeated confirmation apart, so that each authentication has exactly one outcome.
func countConfirmation(authType string, first bool, outcome string) {
	if !first {
		outcome = stats.ConfirmRepeated
	}
	stats.IncrementAuthConfirmation(authType, outcome)
}
