// SPDX-FileCopyrightText: 2025 Canonical Ltd

// SPDX-License-Identifier: Apache-2.0
//

package polling

import (
	"context"
	"encoding/json"
	"fmt"
	tossilog "github.com/TOSSI-Foundation/Tossi-libs/util/logger"
	"io"
	"net/http"
	"reflect"
	"strings"
	"time"

	"github.com/TOSSI-Foundation/Tossi-libs/openapi/models"
	"github.com/TOSSI-Foundation/tossi-ausf/logger"
)

const (
	initialPollingInterval = 5 * time.Second
	pollingMaxBackoff      = 40 * time.Second
	pollingBackoffFactor   = 2
	pollingPath            = "/nfconfig/plmn"
)

type nfConfigPoller struct {
	plmnConfigChan    chan<- []models.PlmnId
	currentPlmnConfig []models.PlmnId
	client            *http.Client
}

// StartPollingService initializes the polling service and starts it. The polling service
// continuously makes a HTTP GET request to the webconsole and updates the network configuration
func StartPollingService(ctx context.Context, webuiUri string, plmnConfigChan chan<- []models.PlmnId) {
	poller := nfConfigPoller{
		plmnConfigChan:    plmnConfigChan,
		currentPlmnConfig: []models.PlmnId{},
		client:            &http.Client{Timeout: initialPollingInterval},
	}
	interval := initialPollingInterval
	pollingEndpoint := webuiUri + pollingPath
	logger.PollConfigLog.Infow("Polling the NMS for configuration", "url", pollingEndpoint, "every", initialPollingInterval)
	for {
		select {
		case <-ctx.Done():
			logger.PollConfigLog.Infow("NMS configuration polling stopped")
			return
		case <-time.After(interval):
			newPlmnConfig, err := fetchPlmnConfig(&poller, pollingEndpoint)
			if err != nil {
				interval = minDuration(interval*time.Duration(pollingBackoffFactor), pollingMaxBackoff)
				logger.PollConfigLog.Errorw("Polling error. Retrying", "interval", tossilog.Text(interval), "error", err)
				continue
			}
			interval = initialPollingInterval
			poller.handlePolledPlmnConfig(newPlmnConfig)
		}
	}
}

var fetchPlmnConfig = func(p *nfConfigPoller, endpoint string) ([]models.PlmnId, error) {
	return p.fetchPlmnConfig(endpoint)
}

func (p *nfConfigPoller) fetchPlmnConfig(pollingEndpoint string) ([]models.PlmnId, error) {
	ctx, cancel := context.WithTimeout(context.Background(), initialPollingInterval)
	defer cancel()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, pollingEndpoint, nil)
	if err != nil {
		return nil, fmt.Errorf("failed to create HTTP request: %w", err)
	}
	req.Header.Set("Accept", "application/json")

	resp, err := p.client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("HTTP GET %v failed: %w", pollingEndpoint, err)
	}
	defer resp.Body.Close()

	contentType := resp.Header.Get("Content-Type")
	if !strings.Contains(contentType, "application/json") {
		return nil, fmt.Errorf("unexpected Content-Type: got %s, want application/json", contentType)
	}

	switch resp.StatusCode {
	case http.StatusOK:
		body, err := io.ReadAll(resp.Body)
		if err != nil {
			return nil, fmt.Errorf("failed to read response body: %w", err)
		}

		var config []models.PlmnId
		if err := json.Unmarshal(body, &config); err != nil {
			return nil, fmt.Errorf("failed to parse JSON response: %w", err)
		}
		return config, nil

	case http.StatusBadRequest, http.StatusInternalServerError:
		return nil, fmt.Errorf("server returned %d error code", resp.StatusCode)
	default:
		return nil, fmt.Errorf("unexpected status code: %d", resp.StatusCode)
	}
}

func (p *nfConfigPoller) handlePolledPlmnConfig(newPlmnConfig []models.PlmnId) {
	if reflect.DeepEqual(p.currentPlmnConfig, newPlmnConfig) {
		logger.PollConfigLog.Debugw("PLMN config did not change", "new_plmn_config", tossilog.Lazy(newPlmnConfig))
		return
	}
	p.currentPlmnConfig = newPlmnConfig
	logger.PollConfigLog.Infow("Plmn configuration changed by the NMS", "config", fmt.Sprintf("%+v", p.currentPlmnConfig))
	p.plmnConfigChan <- p.currentPlmnConfig
}

func minDuration(a, b time.Duration) time.Duration {
	if a < b {
		return a
	}
	return b
}
