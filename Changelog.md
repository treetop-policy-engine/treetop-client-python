# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Breaking changes

- Successful authorization items must omit `error`, even when null. A failed
  item must omit `result`. Direct construction of contradictory result objects
  now raises `ValueError`.
- Reject blank policy and schema hashes, brief Allow policy IDs, and detailed
  permit Cedar IDs. Supply nonblank metadata in servers and test fixtures.
- Both clients reject empty, `.` and `..` user IDs before policy lookups.
  Use a user ID that identifies a single URL segment. Use `get_policies`
  or `aget_policies` to download all policies.
- An explicit empty upload token raises `ValueError`. Pass the exact server
  token or omit the argument to send no upload header.

### Changed

- Reject impossible batch counts before constructing individual decisions
  or detailed permit policies. Valid batches still verify every outcome.

## [0.2.0] - 2026-12-16

### Security

- **Breaking change.** Sync and async uploads require HTTPS for tokens outside
  localhost and loopback IPs. For isolated HTTP tests only, pass
  `danger_allow_insecure_uploads=True`. Use a plain HTTP(S) base URL without
  credentials, query or fragment and a printable ASCII token without outer whitespace.
  Rotate credentials previously sent over untrusted HTTP.

## [0.1.3] - 2026-12-16

### Changed

- Support HTTPX 0.29 and run the live integration suite with it. Keep
  HTTPX 0.28.1 for mock tests because pytest-httpx 0.36.2 requires 0.28.
- Refresh idna, pytest-codspeed, the Python fixture image and pinned setup-uv
  and CodSpeed actions. Target the REST 0.4.0 release image by digest.

## [0.1.2] - 2026-11-25

### Changed

- Verify the SDK against the immutable REST 0.3.0 release image.
- Refresh the locked CA certificate bundle to certifi 2026.11.20.

## [0.1.1] - 2026-10-03

### Changed

- Verify the current JSON contract against REST 0.2.0 with Core/Bundle 0.3.0.
  No Python API or response-shape migration is required.

- Refresh Python dependencies and the uv lockfile, including basedpyright 1.40.1,
  pyright 1.1.414, hatchling 1.32.4, and current transitive releases.
- Update setup-uv and CodSpeed to their current immutable release commits.

## [0.1.0] - 2026-09-06

### Breaking changes

- Require one response per submitted request with the same ID. Reject inconsistent Allow/Deny policy IDs or arrays, missing permit Cedar IDs, and missing metadata content instead of filling legacy defaults.

- Schema revisions use `SchemaVersion` with required `hash` and `loaded_at`, separately from policy/label generations. REST and Core version strings are package versions without a `v` prefix.

- Target the coordinated REST 0.1.0 contract. Require complete policy versions,
  schema metadata, request limits, and context capabilities; remove old defaults.
- Remove `check`, `check_detailed`, `acheck`, `acheck_detailed`, `health`, and
  `ahealth`. Use the batch authorization API and `livez`/`alivez`.
- Reject the `desicion` typo, tagged legacy decisions, and scalar detailed-policy
  responses. Require canonical decision strings and policy arrays.
- Validate batch counts, ordered indices, result status, and complete version
  coherence. Empty batches and batches with failed items never satisfy `all_allowed`.
- Migrate label fixtures to declared resource-type/attribute targets and bundle
  format 2. Rebuild and re-sign archives; see [MIGRATION.md](MIGRATION.md).

### Verification

- Require a healthy pinned HTTP fixture before REST starts; wait for both policy
  and label loading, fail setup errors, and always clean up integration containers.

### Performance

- Reuse immutable policy versions in a bounded 256-entry cache keyed by all four
  required fields and their runtime types. Invalid values cannot enter the cache;
  boolean generations cannot alias integers. Subclasses remain uncached and must
  accept all four current fields.

## [0.0.12] - 2026-08-14

### Changed

- Move the canonical source repository, performance project, and integration server image to the
  `treetop-policy-engine` organization. The PyPI project name and Python API are unchanged.
- Lazily initialize the synchronous and asynchronous HTTPX clients, avoiding the cost
  of constructing an unused transport.
- Reduce authorization serialization, response parsing, result aggregation, and
  policy-filter query overhead.
- Update all Python dependencies and pinned GitHub Actions to their latest stable
  releases, and validate integration behavior against Treetop REST v0.0.12.

## [0.0.11] - 2026-08-13

### Added

- Support for Treetop REST v0.0.11 operational and discovery surfaces:
  - `livez()` / `alivez()`
  - `readyz()` / `areadyz()`
  - `openapi()` / `aopenapi()` for the canonical generated OpenAPI 3.1 document
  - `metrics()` / `ametrics()`
  - `list_policies()` / `alist_policies()`, including groups, namespaces, and raw output
- Typed user-policy match results and match reasons.
- The v0.0.8+ authorization `max_batch_size` status field.
- CodSpeed simulated-CPU benchmarks for 128-request serialization and brief-response parsing.
- Dependabot coverage for uv and GitHub Actions.

### Changed

- Preserve `policy_id` and policy-version metadata from brief authorization results.
- Align resources with the generated OpenAPI contract by allowing omitted attributes and namespaced kinds.
- Update all Python dependencies, the lockfile, GitHub Actions, and the integration server image.

## [0.0.7] - 2026-07-05

### Added

- Support for Treetop REST v0.0.7:
  - Request-scoped authorization `context` on `Request`
  - `health()` / `ahealth()`
  - `version()` / `aversion()`
  - `status()` / `astatus()`
  - `get_policies()` / `aget_policies()`
  - `upload_policies()` / `aupload_policies()`
  - `get_schema()` / `aget_schema()`
  - `upload_schema()` / `aupload_schema()`
- Typed models for server version, policy metadata, status, request limits, and request context status.

## [0.0.6] - 2026-01-30

### Added

- **New unified batch authorization endpoint** (`POST /api/v1/authorize`):
  - `authorize()` method for synchronous batch processing with brief response details
  - `authorize_detailed()` method for synchronous batch processing with policy information
  - `aauthorize()` method for asynchronous batch processing (brief)
  - `aauthorize_detailed()` method for asynchronous batch processing (detailed)
  - Optional `id` field on `Request` for client-provided request correlation identifiers
  - `AuthorizeResponseBrief` and `AuthorizeResponseDetailed` for typed batch responses
  - `AuthorizeResultBrief` and `AuthorizeResultDetailed` for individual result handling
  - Response iteration, indexing, and `get_by_id()` method for convenient result access
  - Result helper methods: `is_success()`, `is_failed()`, `is_allowed()`, `is_denied()`, `get_decision()`
  - Batch response helper methods: `denied_count()`, `allowed_count()`, `all_allowed()`

### Changed

- **BREAKING**: Legacy single-request endpoints (`/api/v1/check` and `/api/v1/check_detailed`) are no longer used directly
- `check()`, `check_detailed()`, `acheck()`, and `acheck_detailed()` methods now wrap the new batch API for backward compatibility
- Query parameter `detail=full` (instead of separate endpoint) now controls response detail level
- Renamed `CheckResponseBrief` to `AuthorizedResponseBrief` (backward compatibility alias provided)
- Renamed `CheckResponse` to `AuthorizedResponseDetailed` (backward compatibility alias provided)
- Migrated from Poetry to uv for dependency management and build system
- Build backend changed from `poetry-core` to `hatchling`

### Deprecated

- Direct use of `check()` and `check_detailed()` for new code; use `authorize()` and `authorize_detailed()` for batch operations
- Old class names `CheckResponseBrief` and `CheckResponse` (use `AuthorizedResponseBrief` and `AuthorizedResponseDetailed` instead)

## [0.0.5] - 2025-12-19

### Added

- Policy version tracking support (compatible with Treetop REST API ≥ 0.0.12):
  - `PolicyVersion` dataclass with `hash` (SHA-256 of policy text) and `loaded_at` (timezone-aware datetime)
  - `CheckResponse.version` field (optional, `None` for older API versions)
  - `version_hash()` and `version_loaded_at()` helper methods for safe access to version data
- `Decision` enum (`ALLOW`, `DENY`) for type-safe decision handling
- Backward compatibility with Treetop REST API < 0.0.12 (versions without policy tracking)

### Changed

- **BREAKING**: `CheckResponse.decision` and `CheckResponseBrief.decision` now use `Decision` enum instead of string literals
- `PolicyVersion.loaded_at` is now a `datetime` object instead of a string (automatically parses ISO 8601 timestamps)
- Updated README examples to demonstrate `Decision` enum usage and version tracking

## [0.0.4] - 2025-12-04

### Added

- `__str__` methods to `QualifiedId`, `Group`, `Action`, and `User` classes for better string representation.
- Automatic type conversion for `ResourceAttribute`: BOOLEAN values are converted to actual booleans and NUMBER values to floats in API calls.

### Changed

- Updated `Resource.new()` method signature to use `dict[str, ResourceAttribute]` for attributes instead of `dict[str, Any]`.
- Updated README examples to demonstrate the new `ResourceAttribute` API with `ResourceAttributeType`.

## [0.0.3] - 2025-09-01

### Fixed

- Removed debug print statements.
- Updated to the new flatter API format from Treetop Core 0.0.11 onwards. Backwards compatibility is *not* retained.

## [0.0.2] - 2025-07-28

### Added

- This Changelog.
- Support for Correlation IDs in requests.

## [0.0.1] - 2025-07-11

### Added

- Initial release.
