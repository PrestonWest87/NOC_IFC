# Article Scoring and CIS Output Contract

## Article list and detail responses

Existing article responses retain the `score` field as the effective 0–100 score, including any explicit operator boost. The authoritative explanation is the new `score_assessment` object; `keywords_found` and legacy keyword totals are diagnostic only and do not define the new score.

```json
{
  "score": 82,
  "is_bubbled": true,
  "score_assessment": {
    "automated_score": 67,
    "manual_score_boost": 15,
    "priority_band": "critical",
    "status": "scored",
    "confidence": "medium",
    "source_quality": "high",
    "method_version": 2,
    "assessed_at": "2026-12-10T18:45:00Z",
    "factors": [
      {
        "name": "local_impact",
        "value": 82,
        "effect": "increases",
        "reason": "The report identifies a technology present in monitored infrastructure.",
        "evidence": ["Example product and version are named in the RSS summary."]
      },
      {
        "name": "severity",
        "value": 90,
        "effect": "increases",
        "reason": "Known exploited vulnerability is reported.",
        "evidence": ["CVE-2099-1234 is identified as actively exploited."]
      }
    ]
  }
}
```

### Field rules

- `score` remains numeric 0–100 for scored articles and nullable when no effective score is available.
- `score_assessment.automated_score` is the contextual score before operator boost; range 0–100 or `null` when unscored.
- `score_assessment.manual_score_boost` is an integer 0–100. `score` equals the capped sum of `automated_score` and this value when the automated score exists.
- `priority_band` derives from `score`: `low` 0–39, `watch` 40–49, `high` 50–79, `critical` 80–100. It is `null` if there is no new-method score.
- `status` is `legacy`, `scored`, `uncertain`, or `unscored`. Legacy scores are never represented as new-method results.
- `confidence` is `high`, `medium`, `low`, or `unknown`; it is not a probability.
- `uncertain` articles stay available for triage but cannot independently raise a CIS level or be presented as high-confidence evidence without corroboration or a separate exact advisory/asset match.
- `source_quality` is `unknown`, `low`, `medium`, or `high`. The value used at assessment time is a snapshot.
- `method_version` is a positive integer or `null` for legacy/unscored records. `assessed_at` is UTC or `null` when no new assessment exists.
- `factors` are bounded to 10 entries; each `reason` and evidence string is at most 256 characters. `value` is a factor value from 0–100 or `null` when not applicable; it is not a probability or a direct point contribution. Allowed factor names are `relevance`, `severity`, `local_impact`, `evidence_strength`, `source_quality`, `freshness`, and `manual_boost`. `effect` is `increases`, `decreases`, `neutral`, or `unknown`.
- `is_bubbled` remains for compatibility and is `true` for the `high` or `critical` effective score bands.
- `legacy_score`, when present on article detail, is the exact prior effective score preserved at first rescore. It does not imply a known manual-boost amount.

The article-detail response keeps existing keyword and IOC fields. A displayed keyword subtotal is explicitly labeled as a keyword signal, not as the total score.

## Unscored article availability

The existing article query adds `category=unscored`. It returns records with `score_status` `legacy` or `unscored`, including rows whose numeric score is null. The existing low-score filter continues to mean a scored value below 50. The RSS page provides an Unscored view; unscored items remain searchable and do not enter high-confidence CIS evidence.

## RSS feed settings CSV

The existing administrator-only feed CSV becomes:

```csv
url,name,reliability_tier
https://example.invalid/advisories.xml,Example Advisories,high
```

- Allowed tiers: `unknown`, `low`, `medium`, `high`.
- Legacy `url,name` CSV remains valid.
- Omitted `reliability_tier` preserves an existing URL's tier and sets a newly added URL to `unknown`.
- An explicit `unknown` sets the feed tier to neutral/unknown.
- Feed read responses include `reliability_tier`; existing administrator checks remain unchanged.

## CIS fields in saved briefs

Each brief contains a deterministic CIS block before generated narrative. This is part of the existing saved Markdown brief; no new generation route or model-produced score is introduced.

### Global brief

Shows Global Cyber, Global Physical, and Global Overall numeric scores/levels. Each domain line includes its applied `C`, `L`, `S`, and `N` values, evidence summary, source status, and assessment time. The existing count-derived `Threat Level` label is replaced by the Global CIS Overall value to avoid competing labels.

### Internal brief

Shows the stored Internal score/level, applied automatic/effective `C` and `L`, `S`/`N` countermeasures, hybrid offset or manual mode, asset-match evidence, source completeness, and snapshot time. Generated prose may explain the result but cannot create or change the numeric assessment.

### Unified brief

Shows Global Cyber/Physical/Overall, Internal, and Unified scores/levels, preserving the component values and their `C`/`L`/`S`/`N` breakdowns. Unified is the higher numeric Global Overall or Internal score, mapped through the shared −8..+8 bands. If any required component is missing/stale, available values remain visible and the aggregate status is `partial`; no missing component is shown as zero risk.

Each line uses the same labeled form, with status and as-of metadata when available:

```text
Global Cyber: score 4 | ORANGE | C=5 L=5 S=3 N=3
Global Physical: score -1 | YELLOW | C=3 L=2 S=3 N=3
Global Overall: score 4 | ORANGE
Internal: score 1 | YELLOW | C=3 L=4 S=3 N=3
Unified: score 4 | ORANGE | status=complete
```

The CIS level mapping is fixed:

| Level | Score |
|---|---:|
| `GREEN` | −8..−5 |
| `BLUE` | −4..−2 |
| `YELLOW` | −1..2 |
| `ORANGE` | 3..5 |
| `RED` | 6..8 |

## Maintenance command

Historical scoring is a one-shot Migrator operation, not a public HTTP route. Run only after a verified backup and after stopping API, Worker, and Webhook writers:

```bash
docker compose run --rm migrate rescore-articles --dry-run
docker compose run --rm migrate rescore-articles --apply --maintenance-confirmed
```

The dry run reports candidate, legacy-score, and status counts without writes. Apply processes bounded batches, keeps the prior effective score, and can be safely repeated after interruption. It does not delete articles or rewrite article content, publication dates, sources, categories, or pin state.
