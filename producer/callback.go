// Copyright 2019 free5GC.org
//
// SPDX-License-Identifier: Apache-2.0
//

package producer

import (
	tossilog "github.com/TOSSI-Foundation/Tossi-libs/util/logger"
	"net/http"
	"strings"

	"github.com/TOSSI-Foundation/Tossi-libs/openapi/models"
	nrfCache "github.com/TOSSI-Foundation/Tossi-libs/openapi/nrfcache"
	"github.com/TOSSI-Foundation/Tossi-libs/openapi/utils"
	"github.com/TOSSI-Foundation/Tossi-libs/util/httpwrapper"
	"github.com/TOSSI-Foundation/tossi-ausf/consumer"
	ausfContext "github.com/TOSSI-Foundation/tossi-ausf/context"
	"github.com/TOSSI-Foundation/tossi-ausf/logger"
)

var NRFCacheRemoveNfProfileFromNrfCache = nrfCache.RemoveNfProfileFromNrfCache

func HandleNfSubscriptionStatusNotify(request *httpwrapper.Request) *httpwrapper.Response {
	logger.ProducerLog.Debugw("Handle NF Status Notify")

	notificationData := request.Body.(models.NotificationData)

	problemDetails := NfSubscriptionStatusNotifyProcedure(notificationData)
	if problemDetails != nil {
		return httpwrapper.NewResponse(int(problemDetails.GetStatus()), nil, problemDetails)
	} else {
		return httpwrapper.NewResponse(http.StatusNoContent, nil, nil)
	}
}

func NfSubscriptionStatusNotifyProcedure(notificationData models.NotificationData) *models.ProblemDetails {
	logger.ProducerLog.Debugw("NfSubscriptionStatusNotify", "nf_subscription_status_notify", tossilog.Lazy(notificationData))

	if notificationData.GetEvent() == "" || notificationData.GetNfInstanceUri() == "" {
		return utils.ProblemDetailsMandatoryIeMissing("Missing IE [Event]/[NfInstanceUri] in NotificationData")
	}
	nfInstanceURI := notificationData.GetNfInstanceUri()
	nfInstanceId := nfInstanceURI[strings.LastIndex(nfInstanceURI, "/")+1:]

	logger.ProducerLog.Infow("NF status notification from the NRF", "event", notificationData.GetEvent())
	// If nrf caching is enabled, go ahead and delete the entry from the cache.
	// This will force the AUSF to do nf discovery and get the updated nf profile from the NRF.
	if notificationData.GetEvent() == models.NOTIFICATIONEVENTTYPE_NF_DEREGISTERED {
		if ausfContext.GetSelf().EnableNrfCaching {
			ok := NRFCacheRemoveNfProfileFromNrfCache(nfInstanceId)
			logger.ProducerLog.Debugw("Nfinstance deleted from cache", "nf_instance", tossilog.Lazy(nfInstanceId), "ok", tossilog.Lazy(ok))
		}
		if nfProfile, ok := notificationData.GetNfProfileOk(); ok && nfProfile != nil && nfProfile.GetNfType() == models.NFTYPE_UDM {
			invalidateUdmCache()
		}
		if subscriptionId, ok := ausfContext.GetSelf().NfStatusSubscriptions.Load(nfInstanceId); ok {
			logger.ConsumerLog.Debugw("SubscriptionId is", "nf_instance", tossilog.Lazy(nfInstanceId), "string", tossilog.Lazy(subscriptionId.(string)))
			problemDetails, err := consumer.SendRemoveSubscription(subscriptionId.(string))
			if problemDetails != nil {
				logger.ConsumerLog.Errorw("Remove NF Subscription Failed Problem", "problem_details", tossilog.Text(problemDetails))
			} else if err != nil {
				logger.ConsumerLog.Errorw("Remove NF Subscription failed", "error", err)
			} else {
				logger.ConsumerLog.Infow("NF status subscription removed at the NRF")
				ausfContext.GetSelf().NfStatusSubscriptions.Delete(nfInstanceId)
			}
		} else {
			logger.ProducerLog.Infow("NF instance not known here", "nf_instance", nfInstanceId)
		}
	}

	return nil
}
