// SPDX-FileCopyrightText: 2024 Intel Corporation
// SPDX-FileCopyrightText: 2021 Open Networking Foundation <info@opennetworking.org>
// Copyright 2019 free5GC.org
//
// SPDX-License-Identifier: Apache-2.0

package logger

import (
	tossilog "github.com/TOSSI-Foundation/Tossi-libs/util/logger"
	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"
)

var (
	log                 *zap.Logger
	AppLog              *zap.SugaredLogger
	InitLog             *zap.SugaredLogger
	CfgLog              *zap.SugaredLogger
	UeAuthPostLog       *zap.SugaredLogger
	Auth5gAkaComfirmLog *zap.SugaredLogger
	EapAuthComfirmLog   *zap.SugaredLogger
	HandlerLog          *zap.SugaredLogger
	CallbackLog         *zap.SugaredLogger
	ProducerLog         *zap.SugaredLogger
	ContextLog          *zap.SugaredLogger
	ConsumerLog         *zap.SugaredLogger
	GinLog              *zap.SugaredLogger
	PollConfigLog       *zap.SugaredLogger
	NrfRegistrationLog  *zap.SugaredLogger
	atomicLevel         zap.AtomicLevel
)

func init() {
	atomicLevel = zap.NewAtomicLevelAt(zap.InfoLevel)
	log = tossilog.NewTossiLogger(atomicLevel)
	// P1: no subscriber identifier in any log line or field (redact_core.go).
	log = log.WithOptions(zap.WrapCore(NewRedactingCore))

	AppLog = log.Sugar().With("component", "AUSF", "category", "App")
	InitLog = log.Sugar().With("component", "AUSF", "category", "Init")
	CfgLog = log.Sugar().With("component", "AUSF", "category", "CFG")
	UeAuthPostLog = log.Sugar().With("component", "AUSF", "category", "UeAuthPost")
	Auth5gAkaComfirmLog = log.Sugar().With("component", "AUSF", "category", "5gAkaAuth")
	EapAuthComfirmLog = log.Sugar().With("component", "AUSF", "category", "EapAkaAuth")
	HandlerLog = log.Sugar().With("component", "AUSF", "category", "Handler")
	CallbackLog = log.Sugar().With("component", "AUSF", "category", "Callback")
	ProducerLog = log.Sugar().With("component", "AUSF", "category", "Producer")
	ContextLog = log.Sugar().With("component", "AUSF", "category", "ctx")
	ConsumerLog = log.Sugar().With("component", "AUSF", "category", "Consumer")
	GinLog = log.Sugar().With("component", "AUSF", "category", "GIN")
	PollConfigLog = log.Sugar().With("component", "AUSF", "category", "PollConfig")
	NrfRegistrationLog = log.Sugar().With("component", "AUSF", "category", "NrfRegistration")
}

// SetLogLevel: set the log level (panic|fatal|error|warn|info|debug)
func SetLogLevel(level zapcore.Level) {
	InitLog.Infow("Log level set", "level", level)
	atomicLevel.SetLevel(level)
}
