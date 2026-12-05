## v0.23.4
### December 5, 2026

* Fix dep vulns (#429)
* VAULT-52879: Backport go-jose v3 to v4 migration (#420) to 1.19.x (#426)
* updated dependencies (#399)
* Backport #381 to 1.19.x : Add kid-based cache for multi-JWKS authentication (#387)
* allow optional access token to be used to fetch additional groups (#329) (#341)
* [Vault 1.19] update to go 1.23.8 and deps (#333)

## v0.27.3

## What's Changed
* Update go-jose dependency from v3 to v4. by @dsymonds in https://github.com/hashicorp/vault-plugin-auth-jwt/pull/420

## New Contributors
* @dsymonds made their first contribution in https://github.com/hashicorp/vault-plugin-auth-jwt/pull/420

**Full Changelog**: https://github.com/hashicorp/vault-plugin-auth-jwt/compare/v0.27.2...v0.27.3

## v0.27.2
### October 23, 2026

* upgrade dependencies (#417)
* [CHANGELOG] Prepare for v0.27.1 release (#415)

## v0.27.1
### September 11, 2026

IMPROVEMENTS:
* Updated dependencies (#414):
   * google.golang.org/grpc v1.83.1 => v1.83.2 (resolves GHSA-2v4p-qf9q-27wj)

## v0.27.0
### September 8, 2026

FEATURES:
* **Okta Provider**: Add Okta provider with group fetching from Admin API when `fetch_groups=true` and truncation is detected (#403)

IMPROVEMENTS:
* Building with go 1.27.1 (#411)
* Updated dependencies (#411):
   * golang.org/x/sync v0.20.0 => v0.22.0
   * google.golang.org/api v0.275.0 => v0.279.0
   * golang.org/x/crypto v0.50.0 => v0.56.0 (resolves GO-2026-6354, GO-2026-6355)

## v0.26.2
### May 7, 2026

IMPROVEMENTS:
* Updated dependencies (#390):
   * google.golang.org/genproto/googleapis/rpc v0.0.0-20260311181403-84a4fc48630c => v0.0.0-20260427160629-7cedc36a6bc4
   * cloud.google.com/go/auth v0.18.2 => v0.20.0
   * github.com/hashicorp/vault/sdk v0.24.0 => v0.25.1
   * google.golang.org/api v0.272.0 => v0.275.0
   * golang.org/x/text v0.35.0 => v0.36.0
   * github.com/hashicorp/go-secure-stdlib/plugincontainer v0.4.2 => v0.5.0
   * golang.org/x/sys v0.42.0 => v0.43.0
   * golang.org/x/crypto v0.49.0 => v0.50.0
   * github.com/docker/go-connections v0.5.0 => v0.6.0
   * golang.org/x/net v0.52.0 => v0.53.0
   * go.opentelemetry.io/contrib/instrumentation/net/http/otelhttp v0.61.0 => v0.67.0
   * github.com/opencontainers/image-spec v1.1.0 => v1.1.1
   * github.com/oklog/run v1.1.0 => v1.2.0
   * github.com/fatih/color v1.18.0 => v1.19.0
   * github.com/hashicorp/vault/api v1.22.0 => v1.23.0
   * cloud.google.com/go/cloudsqlconn v1.4.3 => v1.20.2
   * go.opentelemetry.io/otel v1.40.0 => v1.43.0
   * go.opentelemetry.io/otel/metric v1.40.0 => v1.43.0
   * go.opentelemetry.io/otel/trace v1.40.0 => v1.43.0
   * github.com/hashicorp/go-plugin v1.6.1 => v1.7.0
   * google.golang.org/grpc v1.79.3 => v1.80.0
   * github.com/googleapis/gax-go/v2 v2.18.0 => v2.21.0
   * github.com/go-jose/go-jose/v4 v4.1.3 => v4.1.4


## v0.26.1
### March 20, 2026

* Automated dependency upgrades (#374)
* Update changelog for v0.26.0 release (#373)

## v0.26.0
### March 18, 2026

* Prepare v0.26.0 release (#372)
* Add support for forcefetching groups directly through Graph API (#365)
* [COMPLIANCE] Update Copyright and License Headers (#363)
* chore: remove changie (#360)
* Update changelog for v0.25.0 release (#359)

## Unreleased
## v0.26.0
### March 17, 2026

IMPROVEMENTS:
* Updated dependencies (#372):
   * go 1.25.1 => 1.26.1
   * github.com/hashicorp/cap v0.10.0 => v0.11.0
   * golang.org/x/time v0.13.0 => v0.14.0
   * golang.org/x/sync v0.17.0 => v0.19.0
   * github.com/hashicorp/vault/sdk v0.19.0 => v0.23.0
   * golang.org/x/text v0.29.0 => v0.33.0
   * golang.org/x/sys v0.36.0 => v0.40.0
   * golang.org/x/crypto v0.42.0 => v0.47.0
   * golang.org/x/net v0.44.0 => v0.49.0
   * go.opentelemetry.io/auto/sdk v1.1.0 => v1.2.1
   * github.com/hashicorp/vault/api v1.21.0 => v1.22.0
   * google.golang.org/protobuf v1.36.9 => v1.36.11
   * go.opentelemetry.io/otel v1.37.0 => v1.39.0
   * go.opentelemetry.io/otel/metric v1.37.0 => v1.39.0
   * go.opentelemetry.io/otel/trace v1.37.0 => v1.39.0
   * github.com/go-jose/go-jose/v4 v4.1.1 => v4.1.3

## v0.25.0
### October 3, 2025

* Upgrade Go Version (#358)
* Automated dependency upgrades (#342)
* init changie (#354)
* Add backport assistant workflow (#353)
* Add backport assistant workflow (#352)
* [Compliance] - PR Template Changes Required (#351)

## 0.24.1
### Jun 05, 2025

IMPROVEMENTS:
* set go version in go.mod to same as [Vault](https://github.com/hashicorp/vault) 
 
## 0.24.0
### Jun 03, 2025

IMPROVEMENTS:
* auth/jwt: Support an optional access token for fetching additional Azure/Entra ID groups https://github.com/hashicorp/vault-plugin-auth-jwt/pull/329
* Building with go 1.24.3
* Updated dependencies:
  * github.com/go-jose/go-jose/v3 v3.0.3 -> v3.0.4
  * github.com/hashicorp/cap v0.8.0 -> v0.9.0
  * github.com/hashicorp/vault/api v1.15.0 -> v1.16.0
  * github.com/hashicorp/vault/sdk v0.14.1 -> v0.15.2
  * golang.org/x/oauth2 v0.25.0 -> v0.29.0
  * golang.org/x/sync v0.10.0 -> v0.13.0
  * google.golang.org/api v0.219.0 -> v0.230.0

## v0.23.2

IMPROVEMENTS:
* auth/jwt: Support an optional access token for fetching additional Azure/Entra ID groups https://github.com/hashicorp/vault-plugin-auth-jwt/pull/341
* Updated dependencies:
  * Building with go 1.23.8
  * github.com/go-jose/go-jose/v3 v3.0.3 -> v3.0.4
  * golang.org/x/oauth2 v0.25.0 -> v0.29.0
  * golang.org/x/sync v0.10.0 -> v0.13.0

## v0.23.0

IMPROVEMENTS:

* Updated dependencies (https://github.com/hashicorp/vault-plugin-auth-jwt/pull/317)

## v0.22.1

IMPROVEMENTS:
* auth/jwt: Support an optional access token for fetching additional Azure/Entra ID groups https://github.com/hashicorp/vault-plugin-auth-jwt/pull/337
* Updated dependencies:
  * Building with go 1.23.8
  * github.com/go-jose/go-jose/v3 v3.0.3 -> v3.0.4
  * github.com/stretchr/testify v1.9.0 -> v1.10.0
  * golang.org/x/oauth2 v0.23.0 -> v0.29.0
  * golang.org/x/sync v0.8.0 -> v0.13.0

## v0.22.0

IMPROVEMENTS:
* Updated dependencies:
   * `github.com/go-test/deep` v1.1.0 -> v1.1.1
   * `github.com/hashicorp/vault/api` v1.12.0 -> v1.15.0
   * `github.com/hashicorp/vault/sdk` v0.11.0 -> v0.14.0
   * `golang.org/x/oauth2` v0.21.0 -> v0.23.0
   * `golang.org/x/sync` v0.7.0 -> v0.8.0
   * `google.golang.org/api` v0.163.0 -> v0.197.0

## v0.21.0

NO CHANGES

## v0.20.3

BUG FIXES:
* Invalidate JWT with single non-empty string aud on empty bound audiences https://github.com/hashicorp/vault-plugin-auth-jwt/pull/295

## v0.20.2

IMPROVEMENTS:
* Updated dependencies:
  * `gopkg.in/square/go-jose.v2` v2.6.0 -> `gopkg.in/go-jose/go-jose.v2` v2.6.3
  * `github.com/docker/docker` v24.0.7+incompatible -> v24.0.9+incompatible
  * `golang.org/x/net` v0.22.0 -> v0.24.0
  * `golang.org/x/sys` v0.18.0 -> v0.19.0

BUG FIXES:
* Prevent error writing plugin config when run as a Vault built-in plugin for Vault version 1.16.1 https://github.com/hashicorp/vault-plugin-auth-jwt/pull/290

## v0.20.1

IMPROVEMENTS:
* Make redirect uri validation case-insensitive https://github.com/hashicorp/vault-plugin-auth-jwt/pull/282

## v0.20.0

IMPROVEMENTS:
* auth/jwt: adds the ability to specify more than one JWKS URL used to verify tokens https://github.com/hashicorp/vault-plugin-auth-jwt/pull/277
* Updated dependencies:
  * `github.com/hashicorp/vault/api` v1.10.0 -> v1.12.0
  * `github.com/hashicorp/vault/sdk` v0.10.2 -> v0.11.0
  * `golang.org/x/oauth2` v0.15.0 -> v0.17.0
  * `golang.org/x/sync` v0.5.0 -> v0.6.0
  * `google.golang.org/api` v0.154.0 -> v0.163.0

## v0.19.0

IMPROVEMENTS:
* Add support for numeric claims in `bound_claims` https://github.com/hashicorp/vault-plugin-auth-jwt/pull/265

## v0.18.0

IMPROVEMENTS:
* Include role name in Entity Alias metadata https://github.com/hashicorp/vault-plugin-auth-jwt/pull/160
* Updated dependencies:
  * `github.com/hashicorp/cap` v0.3.4 -> v0.4.0
  * `github.com/hashicorp/go-sockaddr` v1.0.2 -> v1.0.5
  * `github.com/hashicorp/vault/api` v1.9.2 -> v1.10.0
  * `github.com/hashicorp/vault/sdk` v0.9.2 -> v0.10.0
  * `golang.org/x/oauth2` v0.11.0 -> v0.12.0
  * `google.golang.org/api` v0.138.0 -> v0.143.0

FIXES:
* Add missing error check for parsing CLI flags https://github.com/hashicorp/vault-plugin-auth-jwt/pull/245

## 0.17.2

FIXES:
* Ensure SIGTSTP is only used in unix builds [[GH-255](https://github.com/hashicorp/vault-plugin-auth-jwt/pull/255)]

## 0.17.1

IMPROVEMENTS:
* Close HTTP listener if stop or kill signal is received [[GH-251](https://github.com/hashicorp/vault-plugin-auth-jwt/pull/251)]

## 0.17.0

IMPROVEMENTS:
* Support ADC for Google Workspace [[GH-240](https://github.com/hashicorp/vault-plugin-auth-jwt/pull/240)]
* Updated dependencies:
   * `github.com/hashicorp/cap` v0.3.1 -> v0.3.4
   * `github.com/hashicorp/vault/sdk` v0.9.1 -> v0.9.2
   * `golang.org/x/oauth2 v0.9.0` -> v0.10.0
   * `google.golang.org/api v0.129.0` -> v0.134.0

## 0.16.0

IMPROVEMENTS:
* Updated dependencies:
   * `github.com/hashicorp/cap` v0.2.1-0.20230221194157-7894fed1633d -> v0.3.0
   * `github.com/hashicorp/vault/api` v1.9.0 -> v1.9.1
   * `github.com/hashicorp/vault/sdk` v0.8.1 -> v0.9.0
   * `github.com/stretchr/testify` v1.8.2 -> v1.8.3
   * `golang.org/x/oauth2` v0.6.0 -> v0.8.0
   * `golang.org/x/sync` v0.1.0 -> v0.2.0
   * `google.golang.org/api` v0.114.0 -> v0.124.0

## 0.15.2

IMPROVEMENTS:
* Make error response less verbose [[GH-233](https://github.com/hashicorp/vault-plugin-auth-jwt/pull/233)]

## 0.15.1

IMPROVEMENTS:

* enable plugin multiplexing [GH-225](https://github.com/hashicorp/vault-plugin-auth-jwt/pull/225)
* update dependencies
   * `github.com/hashicorp/vault/api` v1.9.0
   * `github.com/hashicorp/vault/sdk` v0.8.1
   * `github.com/go-test/deep` v1.0.8 -> v1.1.0
   * `github.com/hashicorp/cap` v0.2.1-0.20220727210936-60cd1534e220 -> v0.2.1-0.20230221194157-7894fed1633d
   * `github.com/hashicorp/go-hclog` v1.0.0 -> v1.5.0
   * `github.com/mitchellh/pointerstructure` v1.2.0 -> v1.2.1
   * `github.com/stretchr/testify` v1.7.0 -> v1.8.2
   * `golang.org/x/oauth2` v0.0.0-20220524215830-622c5d57e401 -> v0.6.0
   * `golang.org/x/sync` v0.0.0-20220722155255-886fb9371eb4 -> v0.1.0
   * `google.golang.org/api` v0.83.0 -> v0.114.0

## 0.15.0

IMPROVEMENTS:

* Adds `abort_on_error` parameter to CLI login command to help in non-interactive contexts [[GH-214]](https://github.com/hashicorp/vault-plugin-auth-jwt/pull/214)
* Adds ability to set Google Workspace domain for groups search [[GH-220]](https://github.com/hashicorp/vault-plugin-auth-jwt/pull/220)

## 0.14.0

* Updates dependency `google.golang.org/api@v0.83.0` [[GH-205](https://github.com/hashicorp/vault-plugin-auth-jwt/pull/205)]
* Add Custom Provider for SecureAuth IdP [[GH-196](https://github.com/hashicorp/vault-plugin-auth-jwt/pull/196)]
* Improves detection of Windows Subsystem for Linux (WSL) in CLI [[GH-209](https://github.com/hashicorp/vault-plugin-auth-jwt/pull/209)]
* Adds support for Microsoft US Gov L4 to the Azure provider for groups fetching [[GH-211](https://github.com/hashicorp/vault-plugin-auth-jwt/pull/211)]

## 0.13.0

* Adds ability to use JSON pointer syntax for the `user_claim` value [[GH-204](https://github.com/hashicorp/vault-plugin-auth-jwt/pull/204)]

## 0.12.0

* Uses Proof Key for Code Exchange (PKCE) in OIDC flow [[GH-188](https://github.com/hashicorp/vault-plugin-auth-jwt/pull/188)]

## 0.11.4

* Fixes OIDC auth from the Vault UI when using the implicit flow and `form_post` response mode [[GH-192](https://github.com/hashicorp/vault-plugin-auth-jwt/pull/192)]

## 0.11.3

* Uses Proof Key for Code Exchange (PKCE) in OIDC flow [[GH-191](https://github.com/hashicorp/vault-plugin-auth-jwt/pull/191)]

## 0.11.2

* Add a skip_browser argument to make auto-launching of the default browser optional [[GH-182](https://github.com/hashicorp/vault-plugin-auth-jwt/pull/182)]

## 0.10.2

* Fixes OIDC auth from the Vault UI when using the implicit flow and `form_post` response mode [[GH-192](https://github.com/hashicorp/vault-plugin-auth-jwt/pull/192)]

## 0.9.6

* Fixes OIDC auth from the Vault UI when using the implicit flow and `form_post` response mode [[GH-192](https://github.com/hashicorp/vault-plugin-auth-jwt/pull/192)]

## 0.8.1

BUG FIXES:

* Fixes `bound_claims` validation for provider-specific group and user info fetching [[GH-149](https://github.com/hashicorp/vault-plugin-auth-jwt/pull/149)]
