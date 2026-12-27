# Migration guide

## REST 0.7.0 metric limits

Remove `client_ip` selectors and groupings from `http_requests_total`. To combine old and new counters
during rollout, use the following query for the request rate by the remaining dimensions.

```promql
sum without (client_ip) (rate(http_requests_total[5m]))
```

For per-client investigation use access-controlled logs. The request start event omits the path and the
completion event records the route template or `unmatched`. Join events by request ID.

Include `method="OTHER"` for extension methods and `action="__other__"` for overflow in dashboards and alerts.
Each process names the first 256 distinct actions whose full Cedar UIDs fit in 256 UTF-8 bytes. There is no
eviction before restart. Individual names cannot be recovered from the overflow series. Keep the vocabulary
small and stable if you require per-action latency or decision counts.

Rust callers must drop the IP argument and call
`HttpMetrics::observe(method, route_template, status_code, duration_secs)` with a registered template or
`unmatched`. Authorization responses and client-IP admission checks are unchanged.

## REST 0.6.0 authorization and upload checks

Route traffic only after `/readyz` returns HTTP 200. Both authorization
detail levels now return HTTP 503 with code `sources_not_ready` before
every configured source has been validated and applied. Refuse access on
503 and retry once ready. Update exhaustive Rust matches for
`ServiceError::SourcesNotReady`. Instances without remote sources keep
their existing behavior. Later failed refreshes retain the last good state.

Send a single `X-Upload-Token` header on policy, schema and bundle uploads.
If a proxy supplies it, replace any incoming value before forwarding.
Duplicate headers now return HTTP 403. Bearer admission is unchanged.

Bundle servers must return HTTP 200 with a complete archive unless a
request includes a matching cache validator. An unsolicited 304 now counts
as a fetch failure and leaves readiness and the active bundle unchanged.

Keep compatible REST 0.5.0 archives. Bundle CLI 0.6.0, Core 0.5.0 and
Cedar 4.15.0 remain the required generator versions. For earlier archives,
follow the rebuild and signing steps below.

## REST 0.5.0 with Bundle 0.6.0 and Core 0.5.0

Rebuild format 2 archives using Bundle CLI 0.6.0 with Cedar 4.15.0. Re-sign
the resulting archives before upgrading. Keep old archives for rollback.
The server checks exact generator versions.

Both brief and full responses now report a failed item if Cedar would allow
despite a policy evaluation error. Require a successful item and an Allow
decision. Supply required data and explicitly guard optional reads with
`has` according to your policy's intended behavior.

For example, when hosts can be authorized by either a name label or an IP
range, guard each optional attribute before reading it. An absent label then
makes that permit inapplicable and the IP permit can still be evaluated.

```cedar
permit(principal, action == Action::"create_host", resource is Host)
when { resource has nameLabels && resource.nameLabels.contains("in_domain") };
```

For a required approval, deny on absence. Do not make a mandatory restriction
optional just to avoid an evaluation error.

## Remote refresh requirements

Provide complete HTTP 200 responses within 60 seconds. Return HTTP 304 only
for unchanged conditional requests. Check each UTF-8 policy, label and schema
file against `TREETOP_MAX_REQUEST_SIZE` before upgrading. A larger cap also
permits larger incoming requests. Remote bundles have separate archive limits.
Read original URLs from configuration. Source metadata no longer includes URL
credentials, query or fragment. Rotate any previously exposed credentials.

## REST 0.4.0 with Bundle 0.5.0 and Core 0.4.1

Build archives again with Bundle CLI 0.5.0 or Bundle Action v5, then sign the
new output before deploying REST 0.4.0. The verifier rejects earlier generator
versions even with format 2 manifests. Keep the same source manifests, label
targets and Cedar 4.15.0 policies. The HTTP request and decision shapes are
unchanged.

## REST 0.3.0 with Core and Bundle 0.4.0

Rebuild and re-sign policy archives with Bundle CLI 0.4.0 before deploying
REST 0.3.0. The server requires the exact Bundle 0.4.0, Core 0.4.0, and Cedar
4.15.0 generator versions. Reuse the existing format 2 source manifests.

Rust callers that construct metadata must supply a `jiff::Timestamp` for
`Metadata.timestamp` and `BundleMetadata.loaded_at`. HTTP clients can
continue reading and writing RFC 3339 timestamps.

## REST 0.2.0 with Core and Bundle 0.3.0

Deploy the REST `v0.2.0` container or native server release. It requires the
published Core and Bundle 0.3.0 crates and Cedar 4.13.0. Before deployment, rebuild
and re-sign policy archives with Bundle CLI 0.3.0 (or Bundle Action v3). Archives
from older generator versions are rejected, including existing format 2 archives.
Do not edit signed archive metadata.

Keep source manifests at format 2 and retain exact declared label targets.
Authorization HTTP JSON is unchanged. Rust integrations using schema composition
must use Utoipa 6; permit JSON migration details appear below.

## Breaking 0.1.0 migration

Upgrade Core, Bundle, REST, SDKs, CLI, and frontend together. Early releases
prioritize correctness and a strict current contract over compatibility.

### Declared label targets

Every rule owns one exact `(fully qualified Cedar resource type, attribute)`:

```json
[
  {
    "target": {"resource_type": "App::Host", "attribute": "labels"},
    "field": "name",
    "patterns": [{"name": "prod", "regex": "^prod"}]
  }
]
```

Replace rule-level `kind` and `output` with `target.resource_type` and
`target.attribute`. Wildcards, missing or unknown fields, invalid Cedar types,
reserved `id`, and duplicate tuples fail validation. Different exact types may
own the same attribute name. Core enforces scope and clears all outputs owned
on the actual type before any labeler derives a value. Other types remain
unchanged. Policies must constrain resource types before trusting derived labels.

Set bundle and module manifests to `format_version = 2`, rebuild archives, and
re-sign them. Format 1 is rejected. REST uses Bundle's parser and Core's ownership
rules; a failed reload leaves the active policies, schema, labels, and version
intact. Existing sessions retain their complete original generation.

### HTTP and clients

- Replace `/api/v1/health` with `/livez` for liveness and `/readyz` for readiness.
- Replace `/api-docs/openapi.json` with `/openapi.json`.
- Require `hash`, `loaded_at`, `label_set`, and `generation` in every policy version.
  `label_set` can be null; `generation` is an unsigned 64-bit integer.
- Require status `request_limits` and `request_context`; `max_batch_size` is present.
- Regenerate client types from the checked-in OpenAPI and upgrade all SDKs.

### Published dependencies

REST 0.2.0 requires published Core 0.3.0 and Bundle 0.3.0 from crates.io.
Both the application and
fuzz lockfiles use registry sources without candidate Git patches. Release Core,
then Bundle, then REST before upgrading SDKs and their consumers.

The version endpoint reports REST and Core package versions without a `v` prefix
or Git description suffix. Policy versions require all four state fields; the
optional schema revision is a distinct object with only `hash` and `loaded_at`.

### Core and Bundle 0.3 upgrade

Rebuild and re-sign archives with Bundle CLI 0.3.0 before deploying the server.
The exact generator tuple is Bundle 0.3.0, Core 0.3.0, and Cedar 4.13.0. Keep
manifest and signature format version 2 and the existing label target syntax.
When upgrading from Core 0.1, Cedar policy JSON consumers must also handle
array-valued `attr` for nested `has` expressions.

Rust integrations composing OpenAPI schemas must upgrade to Utoipa 6. Core's
`PermitPolicy.json` uses `Arc<PolicyJson>`; use `to_value()` to inspect or edit a
JSON tree and `Arc::new(value.into())` when constructing permit metadata.
The HTTP authorization JSON contract is unchanged. Existing strict-contract
SDKs and CLI clients require no model changes. Regenerate OpenAPI-derived
artifacts to reflect nullable-reference ordering in the new generator.

Both the application and fuzz lockfiles use the published Core and Bundle
0.3.0 crates with registry checksums. Use Bundle CLI 0.3.0 when building archives
for this server.
