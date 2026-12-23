# EUDI Trust Validator Service

**Important!** Before you proceed, please read
the [EUDI Wallet Reference Implementation project description](https://github.com/eu-digital-identity-wallet/.github/blob/main/profile/reference-implementation.md)

[![License](https://img.shields.io/badge/License-Apache%202.0-blue.svg)](https://www.apache.org/licenses/LICENSE-2.0)

## Table of contents

* [Overview](#overview)
* [Disclaimer](#disclaimer)
* [How to build and run](#how-to-build-and-run)
* [Endpoints](#endpoints)
* [Configuration](#configuration)
* [How to contribute](#how-to-contribute)
* [License](#license)

## Overview

Trust Validator Service is a web application used to check whether an X.509 certificate chain is trusted or not. The implementation is
based on [eudi-lib-kmp-etsi-1196x2](https://github.com/eu-digital-identity-wallet/eudi-lib-kmp-etsi-1196x2).

Currently, the following sources for Trust Anchors are supported:

1. Lists of Trusted Lists (LoTLs), based on [ETSI TS 119 612](https://www.etsi.org/deliver/etsi_ts/119600_119699/119612/02.04.01_60/ts_119612v020401p.pdf)
2. Lists of Trusted Entities (LoTEs), based on [ETSI TS 119 602](https://www.etsi.org/deliver/etsi_ts/119600_119699/119602/01.01.01_60/ts_119602v010101p.pdf)
3. Java KeyStores

> [!IMPORTANT]
>
> **This application is a testing tool. Please do not deploy it in a production environment as-is.**
>
> The service is intended for development, integration testing and validation scenarios only. It is not hardened for production use: its APIs are not authenticated, and several security and operational controls that production services require are deliberately absent. The table below documents these design decisions — along with the risks they create and what must be done before any production use.
>
> | Area | Design decision / current behaviour | Production risk | Required before production use |
> | --- | --- | --- | --- |
> | Authentication | No endpoint (`POST /trust`, `/validate` UI, `/swagger-ui`, actuator) requires authentication. The only security configuration disables CSRF and opens CORS. No user store, API keys or OAuth2 is defined, and the OpenAPI spec declares no security scheme. | Anyone with network access can query trust decisions and submit expensive validations; no accountability or audit trail. | Add authentication and authorization — e.g. an authenticating reverse proxy (mTLS/OIDC) or a Spring Security filter chain — and restrict network exposure. |
> | CORS | CORS is wide open: `cors.origins=*`, `cors.originPatterns=*`, `cors.methods=*`, `cors.headers=*` in `application.properties`, and `applyPermitDefaultValues()` in the security configuration. | Any website can invoke the API from a browser (cross-origin abuse). | Restrict CORS to known origins, or remove CORS entirely for server-to-server use. |
> | Trust-source integrity | Signature verification of downloaded LoTEs is not implemented (see the [!CAUTION] note under Configuration); trust anchors are loaded from unverified remote lists. | An attacker who controls a LoTE endpoint or its transport can inject arbitrary trust anchors, making untrusted certificate chains validate as trusted. | Implement LoTE signature verification (ETSI TS 119 615) or rely only on integrity-protected sources such as signature-verified LoTLs. |
> | Abuse / DoS protection | No rate limiting, quotas or throttling; each request may trigger PKIX validation with CRL/OCSP network revocation checks; the service uses an unbounded cached thread pool. | An unauthenticated attacker can exhaust CPU, memory, network and threads. | Add rate limiting, bound the thread pool, and cache validation results. |
> | Actuator exposure | `management.endpoints.access.default=unrestricted`. | Internal details (health, metrics, configuration) are disclosed to any caller. | Restrict actuator access (authentication + explicit allowlist). |
> | Error handling | `spring.web.error.include-stacktrace=ALWAYS`, and API error descriptions echo parse exception messages. | Stack traces leak class names, file paths and library versions to clients. | Disable stack traces in error responses and return sanitized messages. |
> | Cache cleanup | Scheduled tasks delete the entire configured cache directory (`deleteRecursively()`), starting immediately at startup, with no path-safety checks. | A misconfigured cache `location` can recursively delete arbitrary directories. | Validate that the cache `location` points to a dedicated directory; prefer per-file expiration. |
> | Logging | Default configuration enables DEBUG logging for the DSS library and actuator web endpoints and logs request details (`enableLoggingRequestDetails(true)`). | Verbose logs may capture sensitive request details. | Raise log levels and disable request-detail logging. |
> | API surface | Swagger UI (`/swagger-ui`) and the OpenAPI specification (`/public/openapi.json`) are served publicly. | Full API documentation is available to attackers. | Hide behind authentication and network controls. |

## Disclaimer

The released software is an initial development release version: 
-  The initial development release is an early endeavor reflecting the efforts of a short timeboxed period, and by no means can be considered as the final product.  
-  The initial development release may be changed substantially over time, might introduce new features but also may change or remove existing ones, potentially breaking compatibility with your existing code.
-  The initial development release is limited in functional scope.
-  The initial development release may contain errors or design flaws and other problems that could cause system or other failures and data loss.
-  The initial development release has reduced security, privacy, availability, and reliability standards relative to future releases. This could make the software slower, less reliable, or more vulnerable to attacks than mature software.
-  The initial development release is not yet comprehensively documented. 
-  Users of the software must perform sufficient engineering and additional testing in order to properly evaluate their application and determine whether any of the open-sourced components is suitable for use in that application.
-  We strongly recommend to not put this version of the software into production use.
-  Only the latest version of the software will be supported

## How to build and run

To start the service use: 

```bash
./gradlew bootRun
```

To build a local docker image of the service use:

```bash
./gradlew bootBuildImage
```

## Endpoints

An OpenAPI specification of the endpoints provided by Trust Validator Service is available [here](src/main/resources/public/openapi.json).

Swagger UI is also available at `/swagger-ui`.

## Configuration

Trust Validator Service can be configured using the following *environment* variables:

### Server Configuration

Variable: `SERVER_PORT`  
Description: Port for the HTTP listener of the Verifier Endpoint application  
Default value: `8080`

### Certificate Revocation Checking

Variable: `TRUST_VALIDATOR_ENABLE_CERTIFICATE_REVOCATION_CHECK`  
Description: Enables certificate revocation checking.  
Default value: `true`

### DSS Configuration

Variable: `TRUST_VALIDATOR_DSS_FILE_CACHE_LOCATION`  
Description: Path to the directory where DSS will cache LoTLs  

Variable: `TRUST_VALIDATOR_DSS_FILE_CACHE_CLEANUP_INTERVAL`  
Description: Interval at which the DSS cache is deleted so trust lists are refreshed on the next use, accepts duration syntax  
Default value: `PT23H55M`

Variable: `TRUST_VALIDATOR_DSS_FILE_CACHE_EXPIRATION`  
Description: How long LoTL files remain valid in the DSS file cache, accepts duration syntax  
Default value: `PT24H`

Variable: `TRUST_VALIDATOR_DSS_IN_MEMORY_CACHE_EXPIRATION`  
Description: Time that LoTL trust-anchor results are retained in the in-memory cache before they are reloaded, accepts duration syntax  
Default value: `PT10M`

### LoTE Configuration

Variable: `TRUST_VALIDATOR_LOTE_FILE_CACHE_LOCATION`  
Description: Path to the directory where downloaded LoTEs are cached  

Variable: `TRUST_VALIDATOR_LOTE_FILE_CACHE_CLEANUP_INTERVAL`  
Description: Interval at which the LoTE file cache is deleted so LoTEs are refreshed on the next use, accepts duration syntax  
Default value: `PT23H55M`  

Variable: `TRUST_VALIDATOR_LOTE_FILE_CACHE_EXPIRATION`  
Description: Time that downloaded LoTE files remain valid in the file cache, accepts duration syntax  
Default value: `PT24H`  

Variable: `TRUST_VALIDATOR_LOTE_IN_MEMORY_CACHE_EXPIRATION`  
Description: Time that LoTE trust-anchor results are retained in the in-memory cache before they are reloaded, accepts duration syntax  
Default value: `PT10M`  

> [!IMPORTANT]
> 
> Each Trust Source can be configured to use Trust Anchors either:
> 
> 1. from a LoTL
> 2. from a LoTE
> 3. from both a LoTL and a LoTE

> [!CAUTION]
> 
> Signature verification for LoTEs is currently not implemented.

### Trust Sources – Wallet Providers

#### LoTL Configuration

Variable: `TRUST_VALIDATOR_TRUST_SOURCES_WALLET_PROVIDERS_LOTL_LOCATION`  
Description: URL of the LoTL from which to load Trust Anchors for Wallet Providers  

Variable: `TRUST_VALIDATOR_TRUST_SOURCES_WALLET_PROVIDERS_LOTL_SIGNATURE_VERIFICATION_LOCATION`  
Description: Location of the Java KeyStore that contains X.509 certificates that can be used to verify the signature of the LoTL, uses Spring Resource notation  

Variable: `TRUST_VALIDATOR_TRUST_SOURCES_WALLET_PROVIDERS_LOTL_SIGNATURE_VERIFICATION_KEY_STORE_TYPE`  
Description: Type of the Java KeyStore that contains X.509 certificates that can be used to verify the signature of the LoTL   
Default value: `JKS`

Variable: `TRUST_VALIDATOR_TRUST_SOURCES_WALLET_PROVIDERS_LOTL_SIGNATURE_VERIFICATION_PASSWORD`  
Description: Password of the Java KeyStore that contains X.509 certificates that can be used to verify the signature of the LoTL  

Variable: `TRUST_VALIDATOR_TRUST_SOURCES_WALLET_PROVIDERS_LOTL_ISSUANCE_SERVICE`  
Description: Service Type Identifier of the Issuance Service, must be a valid URI  

Variable: `TRUST_VALIDATOR_TRUST_SOURCES_WALLET_PROVIDERS_LOTL_REVOCATION_SERVICE`  
Description: Service Type Identifier of the Revocation Service, must be a valid URI

#### LoTE Configuration

Variable: `TRUST_VALIDATOR_TRUST_SOURCES_WALLET_PROVIDERS_LOTE_LOCATION`  
Description: URL of the LoTE from which to load Trust Anchors for Wallet Providers

Variable: `TRUST_VALIDATOR_TRUST_SOURCES_WALLET_PROVIDERS_LOTE_ISSUANCE_SERVICE`  
Description: Service Type Identifier of the Issuance Service, must be a valid URI

Variable: `TRUST_VALIDATOR_TRUST_SOURCES_WALLET_PROVIDERS_LOTE_REVOCATION_SERVICE`  
Description: Service Type Identifier of the Revocation Service, must be a valid URI

### Trust Sources – PID Providers

#### LoTL Configuration

Variable: `TRUST_VALIDATOR_TRUST_SOURCES_PID_PROVIDERS_LOTL_LOCATION`  
Description: URL of the LoTL from which to load Trust Anchors for PID Providers

Variable: `TRUST_VALIDATOR_TRUST_SOURCES_PID_PROVIDERS_LOTL_SIGNATURE_VERIFICATION_LOCATION`  
Description: Location of the Java KeyStore that contains X.509 certificates that can be used to verify the signature of the LoTL, uses Spring Resource notation

Variable: `TRUST_VALIDATOR_TRUST_SOURCES_PID_PROVIDERS_LOTL_SIGNATURE_VERIFICATION_KEY_STORE_TYPE`  
Description: Type of the Java KeyStore that contains X.509 certificates that can be used to verify the signature of the LoTL   
Default value: `JKS`

Variable: `TRUST_VALIDATOR_TRUST_SOURCES_PID_PROVIDERS_LOTL_SIGNATURE_VERIFICATION_PASSWORD`  
Description: Password of the Java KeyStore that contains X.509 certificates that can be used to verify the signature of the LoTL

Variable: `TRUST_VALIDATOR_TRUST_SOURCES_PID_PROVIDERS_LOTL_ISSUANCE_SERVICE`  
Description: Service Type Identifier of the Issuance Service, must be a valid URI

Variable: `TRUST_VALIDATOR_TRUST_SOURCES_PID_PROVIDERS_LOTL_REVOCATION_SERVICE`  
Description: Service Type Identifier of the Revocation Service, must be a valid URI

#### LoTE Configuration

Variable: `TRUST_VALIDATOR_TRUST_SOURCES_PID_PROVIDERS_LOTE_LOCATION`  
Description: URL of the LoTE from which to load Trust Anchors for PID Providers

Variable: `TRUST_VALIDATOR_TRUST_SOURCES_PID_PROVIDERS_LOTE_ISSUANCE_SERVICE`  
Description: Service Type Identifier of the Issuance Service, must be a valid URI

Variable: `TRUST_VALIDATOR_TRUST_SOURCES_PID_PROVIDERS_LOTE_REVOCATION_SERVICE`  
Description: Service Type Identifier of the Revocation Service, must be a valid URI

### Trust Sources – QEAA Providers

#### LoTL Configuration

Variable: `TRUST_VALIDATOR_TRUST_SOURCES_QEAA_PROVIDERS_LOTL_LOCATION`  
Description: URL of the LoTL from which to load Trust Anchors for QEAA Providers

Variable: `TRUST_VALIDATOR_TRUST_SOURCES_QEAA_PROVIDERS_LOTL_SIGNATURE_VERIFICATION_LOCATION`  
Description: Location of the Java KeyStore that contains X.509 certificates that can be used to verify the signature of the LoTL, uses Spring Resource notation

Variable: `TRUST_VALIDATOR_TRUST_SOURCES_QEAA_PROVIDERS_LOTL_SIGNATURE_VERIFICATION_KEY_STORE_TYPE`  
Description: Type of the Java KeyStore that contains X.509 certificates that can be used to verify the signature of the LoTL   
Default value: `JKS`

Variable: `TRUST_VALIDATOR_TRUST_SOURCES_QEAA_PROVIDERS_LOTL_SIGNATURE_VERIFICATION_PASSWORD`  
Description: Password of the Java KeyStore that contains X.509 certificates that can be used to verify the signature of the LoTL

Variable: `TRUST_VALIDATOR_TRUST_SOURCES_QEAA_PROVIDERS_LOTL_ISSUANCE_SERVICE`  
Description: Service Type Identifier of the Issuance Service, must be a valid URI

Variable: `TRUST_VALIDATOR_TRUST_SOURCES_QEAA_PROVIDERS_LOTL_REVOCATION_SERVICE`  
Description: Service Type Identifier of the Revocation Service, must be a valid URI

#### LoTE Configuration

Variable: `TRUST_VALIDATOR_TRUST_SOURCES_QEAA_PROVIDERS_LOTE_LOCATION`  
Description: URL of the LoTE from which to load Trust Anchors for QEAA Providers

Variable: `TRUST_VALIDATOR_TRUST_SOURCES_QEAA_PROVIDERS_LOTE_ISSUANCE_SERVICE`  
Description: Service Type Identifier of the Issuance Service, must be a valid URI

Variable: `TRUST_VALIDATOR_TRUST_SOURCES_QEAA_PROVIDERS_LOTE_REVOCATION_SERVICE`  
Description: Service Type Identifier of the Revocation Service, must be a valid URI

### Trust Sources – PubEAA Providers

#### LoTL Configuration

Variable: `TRUST_VALIDATOR_TRUST_SOURCES_PUB_EAA_PROVIDERS_LOTL_LOCATION`  
Description: URL of the LoTL from which to load Trust Anchors for PubEAA Providers

Variable: `TRUST_VALIDATOR_TRUST_SOURCES_PUB_EAA_PROVIDERS_LOTL_SIGNATURE_VERIFICATION_LOCATION`  
Description: Location of the Java KeyStore that contains X.509 certificates that can be used to verify the signature of the LoTL, uses Spring Resource notation

Variable: `TRUST_VALIDATOR_TRUST_SOURCES_PUB_EAA_PROVIDERS_LOTL_SIGNATURE_VERIFICATION_KEY_STORE_TYPE`  
Description: Type of the Java KeyStore that contains X.509 certificates that can be used to verify the signature of the LoTL   
Default value: `JKS`

Variable: `TRUST_VALIDATOR_TRUST_SOURCES_PUB_EAA_PROVIDERS_LOTL_SIGNATURE_VERIFICATION_PASSWORD`  
Description: Password of the Java KeyStore that contains X.509 certificates that can be used to verify the signature of the LoTL

Variable: `TRUST_VALIDATOR_TRUST_SOURCES_PUB_EAA_PROVIDERS_LOTL_ISSUANCE_SERVICE`  
Description: Service Type Identifier of the Issuance Service, must be a valid URI

Variable: `TRUST_VALIDATOR_TRUST_SOURCES_PUB_EAA_PROVIDERS_LOTL_REVOCATION_SERVICE`  
Description: Service Type Identifier of the Revocation Service, must be a valid URI

#### LoTE Configuration

Variable: `TRUST_VALIDATOR_TRUST_SOURCES_PUB_EAA_PROVIDERS_LOTE_LOCATION`  
Description: URL of the LoTE from which to load Trust Anchors for PubEAA Providers

Variable: `TRUST_VALIDATOR_TRUST_SOURCES_PUB_EAA_PROVIDERS_LOTE_ISSUANCE_SERVICE`  
Description: Service Type Identifier of the Issuance Service, must be a valid URI

Variable: `TRUST_VALIDATOR_TRUST_SOURCES_PUB_EAA_PROVIDERS_LOTE_REVOCATION_SERVICE`  
Description: Service Type Identifier of the Revocation Service, must be a valid URI

### Trust Sources – EAA Providers

Trust Validator Service allows configuring multiple EAA Providers. Each EAA Provider corresponds to a different use-case.

> [!NOTE]
> 
> Substitute `XXX` with the index of the EAA Provider you are configuring.

Variable: `TRUST_VALIDATOR_TRUST_SOURCES_EAA_PROVIDERS_XXX_USE_CASE`    
Description: The use-case of the EAA Provider  
Example: `mDL`

#### LoTL Configuration

Variable: `TRUST_VALIDATOR_TRUST_SOURCES_EAA_PROVIDERS_XXX_LOTL_LOCATION`  
Description: URL of the LoTL from which to load Trust Anchors for the current EAA Provider

Variable: `TRUST_VALIDATOR_TRUST_SOURCES_EAA_PROVIDERS_XXX_LOTL_SIGNATURE_VERIFICATION_LOCATION`  
Description: Location of the Java KeyStore that contains X.509 certificates that can be used to verify the signature of the LoTL, uses Spring Resource notation

Variable: `TRUST_VALIDATOR_TRUST_SOURCES_EAA_PROVIDERS_XXX_LOTL_SIGNATURE_VERIFICATION_KEY_STORE_TYPE`  
Description: Type of the Java KeyStore that contains X.509 certificates that can be used to verify the signature of the LoTL   
Default value: `JKS`

Variable: `TRUST_VALIDATOR_TRUST_SOURCES_EAA_PROVIDERS_XXX_LOTL_SIGNATURE_VERIFICATION_PASSWORD`  
Description: Password of the Java KeyStore that contains X.509 certificates that can be used to verify the signature of the LoTL

Variable: `TRUST_VALIDATOR_TRUST_SOURCES_EAA_PROVIDERS_XXX_LOTL_ISSUANCE_SERVICE`  
Description: Service Type Identifier of the Issuance Service, must be a valid URI

Variable: `TRUST_VALIDATOR_TRUST_SOURCES_EAA_PROVIDERS_XXX_LOTL_REVOCATION_SERVICE`  
Description: Service Type Identifier of the Revocation Service, must be a valid URI

#### LoTE Configuration

Variable: `TRUST_VALIDATOR_TRUST_SOURCES_EAA_PROVIDERS_XXX_LOTE_LOCATION`  
Description: URL of the LoTE from which to load Trust Anchors for the current EAA Provider

Variable: `TRUST_VALIDATOR_TRUST_SOURCES_EAA_PROVIDERS_XXX_LOTE_ISSUANCE_SERVICE`  
Description: Service Type Identifier of the Issuance Service, must be a valid URI

Variable: `TRUST_VALIDATOR_TRUST_SOURCES_EAA_PROVIDERS_XXX_LOTE_REVOCATION_SERVICE`  
Description: Service Type Identifier of the Revocation Service, must be a valid URI

### Trust Sources – Wallet Relying Party Access Certificate Providers

#### LoTL Configuration

Variable: `TRUST_VALIDATOR_TRUST_SOURCES_WRPAC_PROVIDERS_LOTL_LOCATION`  
Description: URL of the LoTL from which to load Trust Anchors for Wallet Relying Party Access Certificate Providers

Variable: `TRUST_VALIDATOR_TRUST_SOURCES_WRPAC_PROVIDERS_LOTL_SIGNATURE_VERIFICATION_LOCATION`  
Description: Location of the Java KeyStore that contains X.509 certificates that can be used to verify the signature of the LoTL, uses Spring Resource notation

Variable: `TRUST_VALIDATOR_TRUST_SOURCES_WRPAC_PROVIDERS_LOTL_SIGNATURE_VERIFICATION_KEY_STORE_TYPE`  
Description: Type of the Java KeyStore that contains X.509 certificates that can be used to verify the signature of the LoTL   
Default value: `JKS`

Variable: `TRUST_VALIDATOR_TRUST_SOURCES_WRPAC_PROVIDERS_LOTL_SIGNATURE_VERIFICATION_PASSWORD`  
Description: Password of the Java KeyStore that contains X.509 certificates that can be used to verify the signature of the LoTL

Variable: `TRUST_VALIDATOR_TRUST_SOURCES_WRPAC_PROVIDERS_LOTL_ISSUANCE_SERVICE`  
Description: Service Type Identifier of the Issuance Service, must be a valid URI

Variable: `TRUST_VALIDATOR_TRUST_SOURCES_WRPAC_PROVIDERS_LOTL_REVOCATION_SERVICE`  
Description: Service Type Identifier of the Revocation Service, must be a valid URI

#### LoTE Configuration

Variable: `TRUST_VALIDATOR_TRUST_SOURCES_WRPAC_PROVIDERS_LOTE_LOCATION`  
Description: URL of the LoTE from which to load Trust Anchors for Wallet Relying Party Access Certificate Providers

Variable: `TRUST_VALIDATOR_TRUST_SOURCES_WRPAC_PROVIDERS_LOTE_ISSUANCE_SERVICE`  
Description: Service Type Identifier of the Issuance Service, must be a valid URI

Variable: `TRUST_VALIDATOR_TRUST_SOURCES_WRPAC_PROVIDERS_LOTE_REVOCATION_SERVICE`  
Description: Service Type Identifier of the Revocation Service, must be a valid URI

### Trust Sources – Wallet Relying Party Registration Certificate Providers

#### LoTL Configuration

Variable: `TRUST_VALIDATOR_TRUST_SOURCES_WRPRC_PROVIDERS_LOTL_LOCATION`  
Description: URL of the LoTL from which to load Trust Anchors for Wallet Relying Party Registration Certificate Providers

Variable: `TRUST_VALIDATOR_TRUST_SOURCES_WRPRC_PROVIDERS_LOTL_SIGNATURE_VERIFICATION_LOCATION`  
Description: Location of the Java KeyStore that contains X.509 certificates that can be used to verify the signature of the LoTL, uses Spring Resource notation

Variable: `TRUST_VALIDATOR_TRUST_SOURCES_WRPRC_PROVIDERS_LOTL_SIGNATURE_VERIFICATION_KEY_STORE_TYPE`  
Description: Type of the Java KeyStore that contains X.509 certificates that can be used to verify the signature of the LoTL   
Default value: `JKS`

Variable: `TRUST_VALIDATOR_TRUST_SOURCES_WRPRC_PROVIDERS_LOTL_SIGNATURE_VERIFICATION_PASSWORD`  
Description: Password of the Java KeyStore that contains X.509 certificates that can be used to verify the signature of the LoTL

Variable: `TRUST_VALIDATOR_TRUST_SOURCES_WRPRC_PROVIDERS_LOTL_ISSUANCE_SERVICE`  
Description: Service Type Identifier of the Issuance Service, must be a valid URI

Variable: `TRUST_VALIDATOR_TRUST_SOURCES_WRPRC_PROVIDERS_LOTL_REVOCATION_SERVICE`  
Description: Service Type Identifier of the Revocation Service, must be a valid URI

#### LoTE Configuration

Variable: `TRUST_VALIDATOR_TRUST_SOURCES_WRPRC_PROVIDERS_LOTE_LOCATION`  
Description: URL of the LoTE from which to load Trust Anchors for Wallet Relying Party Registration Certificate Providers

Variable: `TRUST_VALIDATOR_TRUST_SOURCES_WRPRC_PROVIDERS_LOTE_ISSUANCE_SERVICE`  
Description: Service Type Identifier of the Issuance Service, must be a valid URI

Variable: `TRUST_VALIDATOR_TRUST_SOURCES_WRPRC_PROVIDERS_LOTE_REVOCATION_SERVICE`  
Description: Service Type Identifier of the Revocation Service, must be a valid URI

### Trust Sources – Java KeyStore

Trust Validator Service allows configuring a Java KeyStore that contains Trust Anchors. These Trust Anchors are used to verify any type of Provider.

> [!IMPORTANT]
>
> EAA Verification Contexts (`EAA` and `EAAStatus`) are bound to a use case and
> cannot be derived from the KeyStore configuration alone. To verify EAA
> attestations using the KeyStore, configure the corresponding EAA Provider with
> its use case (`TRUST_VALIDATOR_TRUST_SOURCES_EAA_PROVIDERS_XXX_USE_CASE`); no
> LoTL or LoTE needs to be configured for it.

Variable: `TRUST_VALIDATOR_TRUST_SOURCES_KEY_STORE_LOCATION`  
Description: Location of the Java KeyStore that contains Trust Anchors, uses Spring Resource notation  

Variable: `TRUST_VALIDATOR_TRUST_SOURCES_KEY_STORE_KEY_STORE_TYPE`  
Description: Type of the Java KeyStore that contains Trust Anchors   
Default value: `JKS`

Variable: `TRUST_VALIDATOR_TRUST_SOURCES_KEY_STORE_PASSWORD`  
Description: Password of the Java KeyStore that contains Trust Anchors  

## How to contribute

We welcome contributions to this project. To ensure that the process is smooth for everyone  
involved, follow the guidelines found in [CONTRIBUTING.md](CONTRIBUTING.md).

## License

### License details

Copyright (c) 2025-2026 European Commission

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
