// SPDX-FileCopyrightText: 2025 Canonical Ltd
// SPDX-FileCopyrightText: 2024 Intel Corporation
// SPDX-FileCopyrightText: 2021 Open Networking Foundation <info@opennetworking.org>
// Copyright 2019 free5GC.org
// SPDX-FileCopyrightText: 2026 coRAN LABS Private Limited
// SPDX-FileCopyrightText: 2026 TOSSI Foundation
//
// SPDX-License-Identifier: Apache-2.0
//

package service

import (
	"context"
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"sync"
	"syscall"
	"time"

	openapiLogger "github.com/TOSSI-Foundation/Tossi-libs/openapi/logger"
	"github.com/TOSSI-Foundation/Tossi-libs/openapi/models"
	nrfCache "github.com/TOSSI-Foundation/Tossi-libs/openapi/nrfcache"
	"github.com/TOSSI-Foundation/Tossi-libs/util/http2_util"
	utilLogger "github.com/TOSSI-Foundation/Tossi-libs/util/logger"
	"github.com/TOSSI-Foundation/tossi-ausf/callback"
	"github.com/TOSSI-Foundation/tossi-ausf/consumer"
	ausfContext "github.com/TOSSI-Foundation/tossi-ausf/context"
	"github.com/TOSSI-Foundation/tossi-ausf/factory"
	"github.com/TOSSI-Foundation/tossi-ausf/logger"
	"github.com/TOSSI-Foundation/tossi-ausf/metrics"
	"github.com/TOSSI-Foundation/tossi-ausf/nfregistration"
	"github.com/TOSSI-Foundation/tossi-ausf/polling"
	"github.com/TOSSI-Foundation/tossi-ausf/ueauthentication"
	"github.com/urfave/cli/v3"
)

type AUSF struct{}

type (
	// Config information.
	Config struct {
		cfg string
	}
)

var config Config

var ausfCLi = []cli.Flag{
	&cli.StringFlag{
		Name:     "cfg",
		Usage:    "ausf config file",
		Required: true,
	},
}

func (ausf *AUSF) GetCliCmd() (flags []cli.Flag) {
	return ausfCLi
}

func (ausf *AUSF) Initialize(c *cli.Command) error {
	config = Config{
		cfg: c.String("cfg"),
	}

	absPath, err := filepath.Abs(config.cfg)
	if err != nil {
		logger.CfgLog.Errorw("Initialize failed", "error", err)
		return err
	}

	if err := factory.InitConfigFactory(absPath); err != nil {
		return err
	}

	ausf.setLogLevel()

	if err := factory.CheckConfigVersion(); err != nil {
		return err
	}

	factory.AusfConfig.CfgLocation = absPath
	ausfContext.Init()
	return nil
}

func (ausf *AUSF) setLogLevel() {
	cfgLogger := factory.AusfConfig.Logger
	if cfgLogger == nil {
		logger.InitLog.Warnw("No log level in the configuration: using the default")
		return
	}

	utilLogger.ApplyLogSetting("AUSF", cfgLogger.AUSF, logger.InitLog, logger.SetLogLevel)
	utilLogger.ApplyLogSetting("OpenApi", cfgLogger.OpenApi, openapiLogger.OpenapiLog, openapiLogger.SetLogLevel)
}

func (ausf *AUSF) Start() {
	logger.InitLog.Infow("Starting the NF services")

	router := utilLogger.NewGinWithZap(logger.GinLog)
	ueauthentication.AddService(router)
	callback.AddService(router)

	go metrics.InitMetrics()

	self := ausfContext.GetSelf()
	addr := fmt.Sprintf("%s:%d", self.BindingIPv4, self.SBIPort)

	if self.EnableNrfCaching {
		logger.InitLog.Infow("NRF discovery cache on")
		nrfCache.InitNrfCaching(self.NrfCacheEvictionInterval*time.Second, consumer.SendNfDiscoveryToNrfCacheQuery)
	}

	plmnConfigChan := make(chan []models.PlmnId, 1)
	ctx, cancelServices := context.WithCancel(context.Background())
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		polling.StartPollingService(ctx, factory.AusfConfig.Configuration.WebuiUri, plmnConfigChan)
	}()
	if factory.AusfConfig.Configuration.EnableNfLoadReport {
		cpus := nfregistration.EnableLoadReport(factory.AusfConfig.Configuration.NfLoadCpus)
		logger.InitLog.Infow("NF load is reported in the NRF heartbeat, as a percentage of the CPUs", "cpus", cpus)
	}
	go func() {
		defer wg.Done()
		nfregistration.StartNfRegistrationService(ctx, plmnConfigChan)
	}()

	signalChannel := make(chan os.Signal, 1)
	signal.Notify(signalChannel, os.Interrupt, syscall.SIGTERM)
	go func() {
		<-signalChannel
		ausf.Terminate(cancelServices, &wg)
		os.Exit(0)
	}()

	sslLog := filepath.Dir(factory.AusfConfig.CfgLocation) + "/sslkey.log"
	server, err := http2_util.NewServer(addr, sslLog, router)
	if server == nil {
		logger.InitLog.Errorw("Initialize HTTP server failed", "error", err)
		return
	}

	if err != nil {
		logger.InitLog.Warnw("SBI server could not be set up", "error", err)
	}

	serverScheme := factory.AusfConfig.Configuration.Sbi.Scheme
	switch serverScheme {
	case "http":
		err = server.ListenAndServe()
	case "https":
		err = server.ListenAndServeTLS(self.PEM, self.Key)
	default:
		logger.InitLog.Fatalw("HTTP server setup failed: invalid server scheme", "server_scheme", utilLogger.Text(serverScheme))
		return
	}

	if err != nil {
		logger.InitLog.Fatalw("HTTP server setup failed", "error", err)
	}
}

func (ausf *AUSF) Terminate(cancelServices context.CancelFunc, wg *sync.WaitGroup) {
	logger.InitLog.Infow("TossiCore AUSF stopping")
	cancelServices()
	nfregistration.DeregisterNF()
	wg.Wait()
	logger.InitLog.Infow("TossiCore AUSF stopped")
}
