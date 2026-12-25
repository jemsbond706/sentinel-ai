# Endpointlar va ruxsatlar

`permissions.py` dan olingan. Ro‘yxatda yo‘q endpoint 403 qaytaradi. Rollar: `ROLE_MATRIX.md`.

| Modul | Amal | Endpointlar | Rollar soni |
|---|---|---|---|
| ai | configure | 2: `POST /dashboard/brief`, `PUT /ai/settings` | 2/24 |
| ai | execute | 4: `POST /insight/ask`, `POST /insight/dashboard`, `POST /insight/explain`, `POST /knowledge/ask` | 21/24 |
| ai | view | 2: `GET /ai/status`, `GET /ai/usage` | 21/24 |
| ai_defense | configure | 6: `DELETE /ai-defense/assets/{asset_id}`, `POST /ai-defense/assets`, `POST /ai-defense/inspect`, `PUT /ai-defense/assets/{asset_id}`, `PUT /ai-defense/demo`, `PUT /ai-defense/policy` | 2/24 |
| ai_defense | resolve | 2: `POST /ai-defense/events/{event_id}/incident`, `POST /ai-defense/events/{event_id}/status` | 3/24 |
| ai_defense | view | 4: `GET /ai-defense/assets`, `GET /ai-defense/events`, `GET /ai-defense/overview`, `GET /ai-defense/policy` | 9/24 |
| approvals | approve | 2: `POST /approvals/{approval_id}/decision`, `POST /healing/requests/{run_id}/decision` | 5/24 |
| approvals | configure | 2: `PUT /approvals/policy`, `PUT /healing/policy` | 2/24 |
| approvals | view | 1: `GET /approvals` | 6/24 |
| assets | create | 2: `POST /assets`, `POST /systems` | 3/24 |
| assets | delete | 2: `DELETE /assets/{asset_id}`, `DELETE /systems/{system_id}` | 2/24 |
| assets | edit | 5: `POST /calendar`, `POST /calendar/{item_id}/done`, `POST /passport/identity/decisions`, `PUT /assets/{asset_id}`, `PUT /passport/{asset_id}` | 3/24 |
| assets | execute | 1: `POST /discovery` | 3/24 |
| assets | export | 1: `GET /passport/{asset_id}/export` | 13/24 |
| assets | view | 8: `GET /assets`, `GET /assets/{asset_id}`, `GET /assets/{asset_id}/history`, `GET /passport`, `GET /passport/identity/candidates`, `GET /passport/{asset_id}` … | 21/24 |
| audit | delete | 1: `DELETE /activity` | 1/24 |
| audit | view | 8: `GET /activity/resets`, `GET /ai/audit`, `GET /collector/audit`, `GET /collectors/events`, `GET /discovery/audit`, `GET /iam/audit` … | 4/24 |
| automation | approve | 2: `POST /agent/proposals/{proposal_id}/applied`, `POST /agent/proposals/{proposal_id}/decision` | 5/24 |
| automation | configure | 6: `DELETE /automation/rules/{rule_id}`, `DELETE /detections/{rule_id}`, `POST /automation/rules`, `POST /automation/rules/{rule_id}/enabled`, `POST /detections`, `PUT /detections/{rule_id}` | 4/24 |
| automation | view | 3: `GET /agent`, `GET /automation`, `POST /automation/preview` | 10/24 |
| collectors | configure | 8: `GET /collector-agent/tasks`, `POST /collector-agent/enroll`, `POST /collector-agent/results`, `POST /collectors`, `POST /collectors/{collector_id}/revoke`, `POST /collectors/{collector_id}/token` … | 3/24 |
| collectors | view | 2: `GET /collector`, `GET /collectors` | 5/24 |
| dashboards | configure | 2: `PUT /coverage/scores/weights`, `PUT /dashboards/priority/weights` | 1/24 |
| dashboards | create | 3: `POST /custom-dashboards`, `POST /dashboards`, `POST /dashboards/{board_id}/copy` | 10/24 |
| dashboards | delete | 2: `DELETE /custom-dashboards/{dashboard_id}`, `DELETE /dashboards/{board_id}` | 10/24 |
| dashboards | edit | 4: `POST /dashboards/{board_id}/versions/{version}/restore`, `PUT /custom-dashboards/{dashboard_id}`, `PUT /dashboards/{board_id}`, `PUT /dashboards/{board_id}/state` | 10/24 |
| dashboards | import | 1: `POST /dashboards/import` | 10/24 |
| dashboards | view | 17: `GET /custom-dashboards`, `GET /custom-dashboards/catalog`, `GET /custom-dashboards/metrics`, `GET /custom-dashboards/{dashboard_id}`, `GET /dashboards`, `GET /dashboards/attention` … | 24/24 |
| datasources | configure | 13: `POST /datasources`, `POST /datasources/test`, `POST /datasources/{source_id}/check`, `POST /engine/connectors`, `POST /engine/connectors/{connector_id}/file`, `POST /engine/connectors/{connector_id}/sync` … | 2/24 |
| datasources | delete | 2: `DELETE /datasources/{source_id}`, `DELETE /engine/connectors/{connector_id}` | 2/24 |
| datasources | execute | 1: `POST /datasources/{source_id}/query` | 2/24 |
| datasources | view | 4: `GET /datasources`, `GET /datasources/{source_id}/schema`, `GET /engine`, `GET /engine/connectors/{connector_id}/log` | 7/24 |
| discover | export | 1: `POST /discover/export` | 14/24 |
| discover | search | 7: `DELETE /discover/saved/{search_id}`, `POST /discover/aggregate`, `POST /discover/field`, `POST /discover/record`, `POST /discover/saved`, `POST /discover/search` … | 23/24 |
| discover | view | 3: `GET /discover/datasets`, `GET /discover/saved`, `GET /discover/universal` | 23/24 |
| iam | manage | 11: `DELETE /iam/roles/{role_id}`, `DELETE /iam/units/{unit_id}`, `POST /iam/roles`, `POST /iam/units`, `POST /iam/users`, `POST /iam/users/{account_id}/end-sessions` … | 1/24 |
| iam | view | 3: `GET /iam/roles`, `GET /iam/units`, `GET /iam/users` | 2/24 |
| incidents | create | 1: `POST /incidents` | 11/24 |
| incidents | edit | 12: `PATCH /incidents/{incident_id}`, `POST /evidence`, `POST /evidence/{item_id}/verify`, `POST /handovers`, `POST /handovers/{item_id}/accept`, `POST /incidents/{incident_id}/notes` … | 12/24 |
| incidents | export | 1: `GET /evidence/{item_id}/file` | 14/24 |
| incidents | resolve | 1: `POST /incidents/{incident_id}/status` | 7/24 |
| incidents | view | 12: `GET /evidence`, `GET /evidence/{item_id}`, `GET /handovers`, `GET /incidents`, `GET /incidents/catalog`, `GET /incidents/{incident_id}` … | 19/24 |
| knowledge | manage | 4: `DELETE /knowledge/documents/{document_id}`, `POST /kb/standards/{slug}/import`, `POST /knowledge/documents`, `POST /knowledge/reindex` | 2/24 |
| knowledge | search | 1: `POST /knowledge/search` | 20/24 |
| knowledge | view | 8: `GET /kb/cve/{cve}`, `GET /kb/cwe/{weakness}`, `GET /kb/search`, `GET /kb/sigma/{rule_id}`, `GET /kb/standards`, `GET /kb/techniques/{technique}` … | 20/24 |
| logs | configure | 3: `DELETE /syslog/sources/{source_id}`, `PATCH /syslog/sources/{source_id}`, `POST /syslog/sources` | 3/24 |
| logs | search | 1: `GET /siem/search` | 17/24 |
| logs | view | 3: `GET /activity`, `GET /syslog/messages`, `GET /syslog/sources` | 17/24 |
| monitoring | acknowledge | 2: `POST /insight/advice/hide`, `POST /monitoring/alerts/{alert_id}/acknowledge` | 11/24 |
| monitoring | configure | 3: `POST /healing/requests`, `POST /healing/stop`, `PUT /monitoring/schedule` | 3/24 |
| monitoring | view | 13: `GET /coverage`, `GET /coverage/scores`, `GET /healing`, `GET /insight/baseline`, `GET /insight/changes`, `GET /insight/device/{asset_id}` … | 17/24 |
| overview | view | 4: `GET /calendar`, `GET /dashboard/brief`, `GET /dashboard/security`, `GET /insight/advice` | 24/24 |
| redteam | approve | 2: `POST /scope/authorizations/{authorization_id}/approve`, `POST /scope/authorizations/{authorization_id}/revoke` | 2/24 |
| redteam | delete | 2: `DELETE /assessment/mobile/{device_id}`, `DELETE /scope/authorizations/{authorization_id}` | 2/24 |
| redteam | edit | 10: `POST /assessment/mobile`, `POST /pentest/engagements`, `POST /pentest/engagements/{engagement_id}/findings`, `POST /pentest/engagements/{engagement_id}/state`, `POST /pentest/findings/{finding_id}/promote`, `POST /pentest/findings/{finding_id}/status` … | 2/24 |
| redteam | execute | 4: `POST /assessment/run`, `POST /control-audit/analyze`, `POST /redteam-ai`, `POST /webscans` | 2/24 |
| redteam | import | 1: `POST /pentest/engagements/{engagement_id}/import` | 2/24 |
| redteam | view | 13: `GET /assessment`, `GET /assessment/subjects/{kind}/{key}`, `GET /control-audit`, `GET /control-audit/{audit_id}`, `GET /pentest`, `GET /pentest/engagements/{engagement_id}` … | 6/24 |
| reports | approve | 1: `POST /briefings/{item_id}/decision` | 1/24 |
| reports | create | 1: `POST /briefings` | 2/24 |
| reports | export | 1: `GET /briefings/{item_id}/file` | 8/24 |
| reports | view | 2: `GET /briefings`, `GET /briefings/{item_id}` | 10/24 |
| settings | configure | 1: `PUT /features/{feature}` | 1/24 |
| siem | execute | 3: `POST /detections/validate`, `POST /detections/{rule_id}/test`, `POST /malware/analyze` | 7/24 |
| siem | search | 1: `POST /intel/lookup` | 15/24 |
| siem | view | 15: `GET /defense/chains`, `GET /defense/coverage`, `GET /detections`, `GET /detections/{rule_id}`, `GET /detections/{rule_id}/hunt`, `GET /detections/{rule_id}/query` … | 15/24 |
| topology | edit | 10: `DELETE /topology/layout`, `DELETE /twin/links/{link_id}`, `DELETE /twin/nodes/{node_id}`, `POST /topology/links`, `POST /topology/links/remove`, `POST /topology/links/restore` … | 2/24 |
| topology | search | 1: `POST /twin/simulate` | 16/24 |
| topology | view | 2: `GET /topology`, `GET /twin` | 16/24 |
| vulnerabilities | assign | 1: `PUT /vulnerabilities/{vulnerability_id}/assignee` | 2/24 |
| vulnerabilities | create | 1: `POST /vulnerabilities` | 3/24 |
| vulnerabilities | resolve | 1: `POST /vulnerabilities/{vulnerability_id}/status` | 3/24 |
| vulnerabilities | view | 3: `GET /purple/red`, `GET /vulnerabilities`, `GET /vulnerabilities/{vulnerability_id}` | 16/24 |
