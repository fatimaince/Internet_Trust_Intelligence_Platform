# Behavior API and shared dashboard integration

## Endpoint

`POST /api/behavior/analyze`

The endpoint is registered in the existing FastAPI application and uses the same `require_api_key` dependency as Infrastructure. The existing Vite `/api` proxy adds `X-API-Key` from `frontend/.env.local` (`ITI_API_KEY`); the browser does not receive the secret.

Example request:

```json
{
  "target": "https://example.com/"
}
```

A caller that already belongs to a shared assessment may pass its UUID:

```json
{
  "target": "https://example.com/",
  "assessment_id": "9f8b7a8c-4a54-460c-b30c-0f2f1f20ad16"
}
```

When omitted, the application service creates an assessment UUID. The Behavior collector receives the ID explicitly and creates its own `collection_id`, as required by the common `CollectionEnvelope` contract.

## Pipeline

1. Secure Behavior collector (public HTTP(S) targets only).
2. `CollectionEnvelope` validation.
3. Behavior normalization.
4. Behavior feature engineering.
5. Behavior analysis and finding generation.
6. `carry_behavior_analysis` checks that analysis target/time belong to the same Behavior envelope.
7. A module-native API response returns both IDs, collection state, normalized observations, features and findings.

The common `CollectionEnvelope` is not modified. `normalized_data` and `analysis_result` stay `null` inside it.

## Integration boundary

This first vertical slice is inside the existing FastAPI + React application. It does not create a second HTML application and it does not alter Infrastructure endpoints, Supabase tables, migrations, Domain or Reputation modules.

The endpoint is synchronous and does not yet persist Behavior-specific rows to Supabase. Infrastructure's existing repositories and stores are typed around Infrastructure models; reusing those tables/stores directly for Behavior would mix module responsibilities. A shared assessment repository/persistence contract is still required before cross-module persistence is implemented.

`backend/app/services/behavior_result.py` adapts `BehaviorAnalysis` to the current `ModuleResult` draft, but requires an explicit `evidence_source`. No HTTP source identifier is invented or registered by this integration. Until the team chooses the canonical HTTP evidence-source code, the API returns the Behavior-native analysis and does not claim to have written a shared Evidence record or final Trust Engine score.

Behavior intentionally does not fabricate module `risk_score` or `confidence_score` values. HTTP status 404/500, missing HSTS, or missing CSP are not independently treated as proof that a site is malicious.

## UI

The Behavior workspace is a view inside the existing `App.tsx` shell and uses the same API client. The Infrastructure history rail is hidden while Behavior is selected because that rail currently queries Infrastructure analyses only. Existing Domain/Infrastructure screens remain unchanged.

## Validation

From the repository root:

```powershell
python -m pytest -q tests -k behavior
```

Frontend (from `frontend/`):

```powershell
npm test
npm run build
```
