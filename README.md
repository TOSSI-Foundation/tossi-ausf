<!-- SPDX-FileCopyrightText: 2026 TOSSI Foundation -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

<p align="center">
  <img src="docs/images/tossi_logo.webp" width="96" alt="TOSSI logo">
</p>

<h1 align="center">TOSSI Core AUSF</h1>

<p align="center">
  The Authentication Server Function of TOSSI Core, the 5G standalone core of the TOSSI Foundation.
</p>

<p align="center">
  <a href="https://tossi.org/docs/"><b>Documentation</b></a>
  &nbsp;·&nbsp;
  <a href="https://github.com/TOSSI-Foundation/TOSSI-CORE">TOSSI Core</a>
  &nbsp;·&nbsp;
  <a href="#build-from-source">Build from source</a>
</p>

## Overview

The AUSF authenticates UEs when they register. The AMF asks it to authenticate a UE and gives the serving network
name. The AUSF checks that the serving network is allowed, gets an authentication vector from the UDM, and confirms
the result that the AMF returns from the UE.

TOSSI Core AUSF is based on the SD-Core AUSF (Open Networking Foundation), which is derived from free5GC. It runs as
one of the network functions of [TOSSI Core](https://github.com/TOSSI-Foundation/TOSSI-CORE). It registers with the
NRF, and takes its PLMN settings from TOSSI NMS.

| Item | Value |
|---|---|
| Version | 3.1.2 (see `VERSION`) |
| Go module | `github.com/TOSSI-Foundation/tossi-ausf` |
| Container image | `tossi/ausf:<version>` |
| Configuration | a YAML file (`ausf -cfg <file>`) and settings polled from TOSSI NMS |
| Licence | Apache-2.0 |

## Features

| Feature | Description |
|---|---|
| UE authentication | Serves Nausf_UEAuthentication for 3GPP and non-3GPP access. |
| Methods | 5G AKA and EAP-AKA'. |
| Authentication vectors | Requested from the UDM with Nudm_UEAuthentication. |
| Serving network check | Refuses a request from a serving network that is not allowed. |
| Network configuration | Polls TOSSI NMS every 5 seconds for the PLMNs it serves. |
| Observability | Prometheus metrics. |

## What TOSSI adds

These changes are in the git history of this repository, on top of the upstream code.

| Change | Description |
|---|---|
| NF load | With `enableNfLoadReport`, each NRF heartbeat carries the AUSF's CPU load as a percentage of `nfLoadCpus` (or of the container's CPU limit). |
| Log lines | Structured key and value log lines, a start line with version and build, a ready line, and a status line with the number of authentication contexts. `TOSSI_STATUS_INTERVAL` sets how often it is written (default 1 minute, 0 turns it off). |
| Shared libraries | Uses [tossi-libs](https://github.com/TOSSI-Foundation/tossi-libs) for OpenAPI models, authentication helpers and logging, in place of the separate upstream libraries. |

## Interfaces

| Interface | Service or protocol | Notes |
|---|---|---|
| SBI | `nausf-auth` | Address, port and scheme in `sbi`. |
| SBI (consumer) | NRF, UDM | The NRF at `nrfUri`. |
| Metrics | Prometheus `/metrics` | Port 8080. |

## Configuration

The AUSF is started with a configuration file:

```sh
ausf -cfg <ausf_config_file.yaml>
```

An example file is `factory/ausfcfg.yaml`. The main settings are under `configuration`:

| Key | Use |
|---|---|
| `sbi` | Scheme, register and bind addresses, port and TLS files of the SBI server. |
| `serviceNameList` | The SBI services this AUSF offers. |
| `groupId` | The AUSF group. |
| `nrfUri` | The NRF. |
| `enableNrfCaching`, `nrfCacheEvictionInterval` | Cache of NRF discovery results. |
| `webuiUri` | The TOSSI NMS address, with `http://` or `https://`. Default `http://webui:5001`. |
| `enableNfLoadReport`, `nfLoadCpus` | Load in the NRF heartbeat. Optional. |

If TOSSI NMS is served over HTTPS with a private certificate authority, install that CA certificate in the AUSF's
trust store.

## Build from source

The module needs [tossi-libs](https://github.com/TOSSI-Foundation/tossi-libs) next to it, because `go.mod` replaces
`github.com/TOSSI-Foundation/Tossi-libs` with `../tossi-libs`. Go 1.26 or later is required.

```sh
git clone https://github.com/TOSSI-Foundation/tossi-libs.git
git clone https://github.com/TOSSI-Foundation/tossi-ausf.git
cd tossi-ausf

make build          # bin/ausf
make test-local     # unit tests
make help           # all targets
```

To stamp the version in the start line, pass it to the linker:

```sh
make build TOSSI_LDFLAGS="-X github.com/TOSSI-Foundation/Tossi-libs/util/logger.version=$(cat VERSION)"
```

The container image is built from the `Dockerfile`. tossi-libs is a second build context:

```sh
docker build --build-context tossilibs=../tossi-libs -t tossi/ausf:$(cat VERSION) .
```

Set `--build-arg DEBUG_TOOLS=true` to add debugging tools to the image.

## Project layout

```text
ausf.go                entry point
ueauthentication/      Nausf_UEAuthentication API
callback/              NRF notifications
consumer/              clients of the NRF and UDM
context/               AUSF and UE authentication contexts
producer/              5G AKA and EAP-AKA' procedures
nfregistration/        NRF registration, heartbeat and load report
polling/               configuration from TOSSI NMS
factory/               configuration file and examples
metrics/               Prometheus metrics
service/               start-up of the server
docs/                  images and security policy
```

## License

Licensed under the Apache License, Version 2.0 (see [LICENSE](LICENSE)). This repository contains code from the
projects listed in References; their copyright notices are kept in the source files and in [NOTICE.txt](NOTICE.txt).

## References

| Project | Use in this repository | Licence |
|---|---|---|
| [SD-Core AUSF](https://github.com/omec-project/ausf) (Open Networking Foundation) | Upstream project this repository is forked from | Apache-2.0 |
| [free5GC](https://www.free5gc.org/) | Original code of SD-Core AUSF | Apache-2.0 |
| [tossi-libs](https://github.com/TOSSI-Foundation/tossi-libs) | OpenAPI models and clients, authentication helpers, logging | Apache-2.0 |
| TOSSI NMS | Source of the PLMN configuration | Apache-2.0 |
| [tossi-nrf](https://github.com/TOSSI-Foundation/tossi-nrf) | Registration and discovery of network functions | Apache-2.0 |
| [tossi-udm](https://github.com/TOSSI-Foundation/tossi-udm) | Authentication vectors | Apache-2.0 |
| [Gin](https://github.com/gin-gonic/gin) | HTTP server of the SBI | MIT |
| [bronze1man/radius](https://github.com/bronze1man/radius) | EAP packet encoding | MIT |
| [google/uuid](https://github.com/google/uuid) | Identifiers | BSD-3-Clause |
| [Prometheus Go client](https://github.com/prometheus/client_golang) | Metrics | Apache-2.0 |
| [zap](https://go.uber.org/zap) | Logging | MIT |
| [urfave/cli](https://github.com/urfave/cli) | Command line | MIT |
| [go.yaml.in/yaml](https://go.yaml.in/yaml/v4) | Configuration file | Apache-2.0 |
| 3GPP TS 33.501 | Security architecture and procedures for 5G system | Specification |
| 3GPP TS 29.509 | 5G System; Authentication Server Services; Stage 3 | Specification |
| 3GPP TS 29.503 | 5G System; Unified Data Management Services; Stage 3 | Specification |
| 3GPP TS 29.510 | 5G System; Network function repository services; Stage 3 | Specification |
