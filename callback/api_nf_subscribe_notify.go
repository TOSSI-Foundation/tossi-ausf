// SPDX-FileCopyrightText: 2022 Infosys Limited
// SPDX-FileCopyrightText: 2024 Canonical Ltd.
// Copyright 2019 free5GC.org
//
// SPDX-License-Identifier: Apache-2.0
//

package callback

import (
	"net/http"

	"github.com/gin-gonic/gin"
	"github.com/omec-project/ausf/logger"
	"github.com/omec-project/ausf/producer"
	"github.com/Shiva-Marshall/Tossi-libs/openapi"
	"github.com/Shiva-Marshall/Tossi-libs/openapi/models"
	"github.com/Shiva-Marshall/Tossi-libs/openapi/utils"
	"github.com/Shiva-Marshall/Tossi-libs/util/httpwrapper"
)

func HTTPNfSubscriptionStatusNotify(c *gin.Context) {
	var nfSubscriptionStatusNotification models.NotificationData

	requestBody, err := c.GetRawData()
	if err != nil {
		logger.CallbackLog.Errorf("get Request Body error: %+v", err)
		problemDetail := utils.ProblemDetailsSystemFailure(err.Error())
		c.JSON(http.StatusInternalServerError, problemDetail)
		return
	}

	err = openapi.Decode(&nfSubscriptionStatusNotification, requestBody, applicationJSON)
	if err != nil {
		problemDetail := "[Request Body] " + err.Error()
		rsp := utils.ProblemDetailsMalformedRequestSyntax(problemDetail)
		logger.CallbackLog.Errorln(problemDetail)
		c.JSON(http.StatusBadRequest, rsp)
		return
	}

	req := httpwrapper.NewRequest(c.Request, nfSubscriptionStatusNotification)

	rsp := producer.HandleNfSubscriptionStatusNotify(req)

	responseBody, err := openapi.SetBody(rsp.Body, applicationJSON)
	if err != nil {
		logger.CallbackLog.Errorln(err)
		problemDetails := utils.ProblemDetailsSystemFailure(err.Error())
		c.JSON(http.StatusInternalServerError, problemDetails)
	} else if rsp.Body != nil {
		c.Data(rsp.Status, applicationJSON, responseBody.Bytes())
	} else {
		c.Status(rsp.Status)
	}
}
