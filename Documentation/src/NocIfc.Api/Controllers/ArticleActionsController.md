# `NocIfc.Api/Controllers/ArticleActionsController.cs`

**Source:** [`src/NocIfc.Api/Controllers/ArticleActionsController.cs`](../../../../src/NocIfc.Api/Controllers/ArticleActionsController.cs)

## Routes

Base route `/api/v1/dashboard` (the original paths, kept for compatibility). The class requires `page.dashboards` or `page.threat-telemetry`, and `tab.dashboards.operational` or `tab.threat-telemetry.rss`, so the Dashboard Operational tab and the Threat Telemetry RSS tab can both use the actions. The page and tab are checked separately; the role editor offers tabs only under their page.

- `POST articles/toggle-pin?article_id=` needs `threat.articles.pin`.
- `POST articles/boost-score?article_id=&amount=15` needs `threat.articles.boost`; an out-of-range amount returns 422.
- `POST articles/generate-bluf?article_id=` needs `ai.functions.trigger`; returns `{status:"ok", bluf}` or HTTP 200 `{status:"error", message}`.

Pin and boost call [`ThreatArticleQueries`](../../NocIfc.Application/Features/Threat/ThreatArticleQueries.md); BLUF calls [`GenerateArticleBlufCommands`](../../NocIfc.Application/Features/Threat/GenerateArticleBlufCommands.md). See [Permissions](../../../administration/PERMISSIONS.md).
