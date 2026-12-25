# Endpointlar va ruxsatlar

`permissions.py` dan olingan. Ro‘yxatda yo‘q endpoint 403 qaytaradi. Rollar: `ROLE_MATRIX.md`.

| Modul | Amal | Endpointlar | Rollar soni |
|---|---|---|---|
| ai | configure | 2: `POST /dashboard/brief`, `PUT /ai/settings` | 2/25 |
| ai | execute | 5: `POST /insight/ask`, `POST /insight/dashboard`, `POST /insight/explain`, `POST /investigations/{case_id}/look`, `POST /knowledge/ask` | 22/25 |
| ai | view | 2: `GET /ai/status`, `GET /ai/usage` | 22/25 |
| ai_defense | configure | 6: `DELETE /ai-defense/assets/{asset_id}`, `POST /ai-defense/assets`, `POST /ai-defense/inspect`, `PUT /ai-defense/assets/{asset_id}`, `PUT /ai-defense/demo`, `PUT /ai-defense/policy` | 2/25 |
| ai_defense | resolve | 2: `POST /ai-defense/events/{event_id}/incident`, `POST /ai-defense/events/{event_id}/status` | 3/25 |
| ai_defense | view | 4: `GET /ai-defense/assets`, `GET /ai-defense/events`, `GET /ai-defense/overview`, `GET /ai-defense/policy` | 9/25 |
| alerts | acknowledge | 2: `POST /alert-groups/{group_id}/acknowledge`, `POST /alert-groups/{group_id}/reopen` | 12/25 |
| alerts | assign | 1: `PUT /alert-groups/{group_id}/owner` | 8/25 |
| alerts | configure | 2: `DELETE /maintenance/{item_id}`, `POST /maintenance` | 4/25 |
| alerts | resolve | 1: `POST /alert-groups/{group_id}/close` | 8/25 |
| alerts | view | 4: `GET /alert-groups/{group_id}/originals`, `GET /alert-groups/{group_id}`, `GET /alert-groups`, `GET /maintenance` | 21/25 |
| approvals | approve | 2: `POST /approvals/{approval_id}/decision`, `POST /healing/requests/{run_id}/decision` | 5/25 |
| approvals | configure | 2: `PUT /approvals/policy`, `PUT /healing/policy` | 2/25 |
| approvals | view | 1: `GET /approvals` | 6/25 |
| assets | create | 2: `POST /assets`, `POST /systems` | 4/25 |
| assets | delete | 2: `DELETE /assets/{asset_id}`, `DELETE /systems/{system_id}` | 2/25 |
| assets | edit | 5: `POST /calendar/{item_id}/done`, `POST /calendar`, `POST /passport/identity/decisions`, `PUT /assets/{asset_id}`, `PUT /passport/{asset_id}` | 4/25 |
| assets | execute | 1: `POST /discovery` | 3/25 |
| assets | export | 1: `GET /passport/{asset_id}/export` | 14/25 |
| assets | view | 8: `GET /assets/{asset_id}/history`, `GET /assets/{asset_id}`, `GET /assets`, `GET /passport/identity/candidates`, `GET /passport/{asset_id}`, `GET /passport`, `GET /systems`, `GET /twin/graph` | 22/25 |
| audit | delete | 1: `DELETE /activity` | 1/25 |
| audit | view | 8: `GET /activity/resets`, `GET /ai/audit`, `GET /collector/audit`, `GET /collectors/events`, `GET /discovery/audit`, `GET /iam/audit`, `GET /inventory/audit`, `GET /scope/events` | 4/25 |
| automation | approve | 2: `POST /agent/proposals/{proposal_id}/applied`, `POST /agent/proposals/{proposal_id}/decision` | 5/25 |
| automation | configure | 7: `DELETE /automation/rules/{rule_id}`, `DELETE /detections/{rule_id}`, `POST /automation/rules/{rule_id}/enabled`, `POST /automation/rules`, `POST /detections`, `POST /exercises/scenarios/{key}/rule`, `PUT /detections/{rule_id}` | 4/25 |
| automation | view | 3: `GET /agent`, `GET /automation`, `POST /automation/preview` | 10/25 |
| collectors | configure | 8: `GET /collector-agent/tasks`, `POST /collector-agent/enroll`, `POST /collector-agent/results`, `POST /collectors/{collector_id}/revoke`, `POST /collectors/{collector_id}/token`, `POST /collectors`, `PUT /collector`, `PUT /collectors/{collector_id}/targets` | 3/25 |
| collectors | view | 2: `GET /collector`, `GET /collectors` | 6/25 |
| dashboards | configure | 2: `PUT /coverage/scores/weights`, `PUT /dashboards/priority/weights` | 1/25 |
| dashboards | create | 3: `POST /custom-dashboards`, `POST /dashboards/{board_id}/copy`, `POST /dashboards` | 11/25 |
| dashboards | delete | 2: `DELETE /custom-dashboards/{dashboard_id}`, `DELETE /dashboards/{board_id}` | 11/25 |
| dashboards | edit | 4: `POST /dashboards/{board_id}/versions/{version}/restore`, `PUT /custom-dashboards/{dashboard_id}`, `PUT /dashboards/{board_id}/state`, `PUT /dashboards/{board_id}` | 11/25 |
| dashboards | import | 1: `POST /dashboards/import` | 11/25 |
| dashboards | view | 18: `GET /custom-dashboards/catalog`, `GET /custom-dashboards/metrics`, `GET /custom-dashboards/{dashboard_id}`, `GET /custom-dashboards`, `GET /dashboards/attention`, `GET /dashboards/catalog`, `GET /dashboards/priority/weights`, `GET /dashboards/pulse`, `GET /dashboards/{board_id}/export`, `GET /dashboards/{board_id}/versions`, `GET /dashboards/{board_id}`, `GET /dashboards`, `POST /dashboards/panels/query`, `POST /dashboards/{board_id}/favorite`, `POST /dashboards/{board_id}/feedback`, `POST /dashboards/{board_id}/panels/data`, `POST /dashboards/{board_id}/snooze`, `POST /dashboards/{board_id}/view` | 25/25 |
| datacenter | acknowledge | 1: `POST /datacenter/alarms/{alarm_id}/acknowledge` | 2/25 |
| datacenter | configure | 4: `POST /datacenter/sources/{source_id}/test`, `POST /datacenter/sources`, `PUT /datacenter/equipment/{equipment_id}/points`, `PUT /datacenter/sources/{source_id}` | 2/25 |
| datacenter | delete | 1: `DELETE /datacenter/{what}/{item_id}` | 2/25 |
| datacenter | edit | 8: `DELETE /datacenter/racks/{rack_id}/items/{asset_id}`, `POST /datacenter/equipment`, `POST /datacenter/racks`, `POST /datacenter/rooms`, `PUT /datacenter/equipment/{item_id}`, `PUT /datacenter/racks/{item_id}`, `PUT /datacenter/racks/{rack_id}/items`, `PUT /datacenter/rooms/{item_id}` | 2/25 |
| datacenter | view | 5: `GET /datacenter/catalog`, `GET /datacenter/equipment/{equipment_id}`, `GET /datacenter/sources/{source_id}`, `GET /datacenter`, `GET /forecasts` | 16/25 |
| datasources | configure | 13: `POST /datasources/test`, `POST /datasources/{source_id}/check`, `POST /datasources`, `POST /engine/connectors/{connector_id}/file`, `POST /engine/connectors/{connector_id}/sync`, `POST /engine/connectors/{connector_id}/test`, `POST /engine/connectors/{connector_id}/token`, `POST /engine/connectors`, `POST /engine/plugins/{plugin_id}/action`, `POST /engine/plugins`, `PUT /datasources/{source_id}/enabled`, `PUT /datasources/{source_id}`, `PUT /engine/connectors/{connector_id}/enabled` | 2/25 |
| datasources | delete | 2: `DELETE /datasources/{source_id}`, `DELETE /engine/connectors/{connector_id}` | 2/25 |
| datasources | execute | 1: `POST /datasources/{source_id}/query` | 2/25 |
| datasources | view | 4: `GET /datasources/{source_id}/schema`, `GET /datasources`, `GET /engine/connectors/{connector_id}/log`, `GET /engine` | 7/25 |
| discover | export | 1: `POST /discover/export` | 15/25 |
| discover | search | 7: `DELETE /discover/saved/{search_id}`, `POST /discover/aggregate`, `POST /discover/field`, `POST /discover/record`, `POST /discover/saved`, `POST /discover/search`, `POST /discover/validate` | 24/25 |
| discover | view | 3: `GET /discover/datasets`, `GET /discover/saved`, `GET /discover/universal` | 24/25 |
| iam | manage | 11: `DELETE /iam/roles/{role_id}`, `DELETE /iam/units/{unit_id}`, `POST /iam/roles`, `POST /iam/units`, `POST /iam/users/{account_id}/end-sessions`, `POST /iam/users/{account_id}/reset-password`, `POST /iam/users`, `PUT /iam/placement`, `PUT /iam/roles/{role_id}`, `PUT /iam/units/{unit_id}`, `PUT /iam/users/{account_id}` | 1/25 |
| iam | view | 3: `GET /iam/roles`, `GET /iam/units`, `GET /iam/users` | 2/25 |
| incidents | create | 1: `POST /incidents` | 12/25 |
| incidents | edit | 16: `PATCH /incidents/{incident_id}`, `POST /evidence/{item_id}/verify`, `POST /evidence`, `POST /handovers/{item_id}/accept`, `POST /handovers`, `POST /incidents/{incident_id}/notes`, `POST /incidents/{incident_id}/playbooks/{playbook}/steps`, `POST /incidents/{incident_id}/playbooks/{playbook}`, `POST /investigations/{case_id}/close`, `POST /investigations/{case_id}/notes`, `POST /investigations/{case_id}/pause`, `POST /investigations/{case_id}/reopen`, `POST /investigations/{case_id}/resume`, `POST /investigations`, `PUT /investigations/{case_id}/plan`, `PUT /lessons/{incident_id}` | 13/25 |
| incidents | export | 3: `GET /evidence/{item_id}/file`, `GET /investigations/{case_id}/exchange`, `GET /investigations/{case_id}/report` | 14/25 |
| incidents | resolve | 2: `POST /exercises/runs/{run_id}/approve`, `POST /incidents/{incident_id}/status` | 7/25 |
| incidents | view | 12: `GET /evidence/{item_id}`, `GET /evidence`, `GET /handovers`, `GET /incidents/catalog`, `GET /incidents/{incident_id}`, `GET /incidents`, `GET /investigations/lookup`, `GET /investigations/{case_id}`, `GET /investigations`, `GET /lessons`, `GET /mitre`, `GET /playbooks` | 20/25 |
| knowledge | manage | 4: `DELETE /knowledge/documents/{document_id}`, `POST /kb/standards/{slug}/import`, `POST /knowledge/documents`, `POST /knowledge/reindex` | 2/25 |
| knowledge | search | 1: `POST /knowledge/search` | 21/25 |
| knowledge | view | 8: `GET /kb/cve/{cve}`, `GET /kb/cwe/{weakness}`, `GET /kb/search`, `GET /kb/sigma/{rule_id}`, `GET /kb/standards`, `GET /kb/techniques/{technique}`, `GET /knowledge/documents/{document_id}`, `GET /knowledge/documents` | 21/25 |
| logs | configure | 3: `DELETE /syslog/sources/{source_id}`, `PATCH /syslog/sources/{source_id}`, `POST /syslog/sources` | 3/25 |
| logs | search | 1: `GET /siem/search` | 18/25 |
| logs | view | 3: `GET /activity`, `GET /syslog/messages`, `GET /syslog/sources` | 18/25 |
| monitoring | acknowledge | 2: `POST /insight/advice/hide`, `POST /monitoring/alerts/{alert_id}/acknowledge` | 12/25 |
| monitoring | configure | 3: `POST /healing/requests`, `POST /healing/stop`, `PUT /monitoring/schedule` | 3/25 |
| monitoring | view | 13: `GET /coverage/scores`, `GET /coverage`, `GET /healing`, `GET /insight/baseline`, `GET /insight/changes`, `GET /insight/device/{asset_id}`, `GET /live/coverage`, `GET /live/red`, `GET /live/system`, `GET /metrics/servers`, `GET /monitoring/alerts/{alert_id}/events`, `GET /monitoring/alerts`, `GET /monitoring` | 18/25 |
| overview | view | 4: `GET /calendar`, `GET /dashboard/brief`, `GET /dashboard/security`, `GET /insight/advice` | 25/25 |
| redteam | approve | 3: `POST /assurance/records/{record_id}/approve`, `POST /scope/authorizations/{authorization_id}/approve`, `POST /scope/authorizations/{authorization_id}/revoke` | 2/25 |
| redteam | delete | 2: `DELETE /assessment/mobile/{device_id}`, `DELETE /scope/authorizations/{authorization_id}` | 2/25 |
| redteam | edit | 13: `POST /assessment/mobile`, `POST /assurance/records/{record_id}/retest`, `POST /assurance/records`, `POST /pentest/engagements/{engagement_id}/findings`, `POST /pentest/engagements/{engagement_id}/state`, `POST /pentest/engagements`, `POST /pentest/findings/{finding_id}/promote`, `POST /pentest/findings/{finding_id}/status`, `POST /scope/authorizations`, `PUT /assessment/mobile/{device_id}`, `PUT /assessment/profiles/{asset_id}`, `PUT /assurance/records/{record_id}`, `PUT /pentest/engagements/{engagement_id}/assets` | 2/25 |
| redteam | execute | 4: `POST /assessment/run`, `POST /control-audit/analyze`, `POST /redteam-ai`, `POST /webscans` | 2/25 |
| redteam | import | 1: `POST /pentest/engagements/{engagement_id}/import` | 2/25 |
| redteam | view | 17: `GET /assessment/subjects/{kind}/{key}`, `GET /assessment`, `GET /assurance/practice`, `GET /assurance/records/{record_id}/history`, `GET /assurance/standards/{key}`, `GET /assurance`, `GET /control-audit/{audit_id}`, `GET /control-audit`, `GET /pentest/engagements/{engagement_id}/report`, `GET /pentest/engagements/{engagement_id}`, `GET /pentest`, `GET /redteam-ai/{plan_id}`, `GET /redteam-ai`, `GET /scope/authorizations`, `GET /webscans/{scan_id}`, `GET /webscans`, `POST /scope/check` | 6/25 |
| reports | approve | 1: `POST /briefings/{item_id}/decision` | 1/25 |
| reports | create | 1: `POST /briefings` | 2/25 |
| reports | export | 1: `GET /briefings/{item_id}/file` | 9/25 |
| reports | view | 2: `GET /briefings/{item_id}`, `GET /briefings` | 11/25 |
| self | view | 7: `DELETE /telegram/link`, `GET /features`, `GET /iam/me`, `GET /inventory/access`, `GET /telegram/link`, `PATCH /telegram/link`, `POST /telegram/link-code` | — |
| settings | configure | 4: `POST /schedule/{key}/cancel`, `POST /schedule/{key}/run`, `PUT /features/{feature}`, `PUT /schedule/{key}` | 1/25 |
| settings | view | 2: `GET /schedule/{key}/runs`, `GET /schedule` | 1/25 |
| siem | execute | 4: `POST /detections/validate`, `POST /detections/{rule_id}/test`, `POST /exercises/scenarios/{key}/run`, `POST /malware/analyze` | 7/25 |
| siem | export | 1: `GET /exercises/navigator` | 10/25 |
| siem | search | 1: `POST /intel/lookup` | 15/25 |
| siem | view | 18: `GET /defense/chains`, `GET /defense/coverage`, `GET /detections/{rule_id}/hunt`, `GET /detections/{rule_id}/query`, `GET /detections/{rule_id}`, `GET /detections`, `GET /exercises/attack`, `GET /exercises/scenarios/{key}`, `GET /exercises`, `GET /intel/ip/{ip}`, `GET /intel/status`, `GET /malware/{analysis_id}`, `GET /malware`, `GET /purple/blue`, `GET /replay`, `GET /siem/events`, `GET /siem/geo`, `GET /siem/summary` | 15/25 |
| topology | edit | 10: `DELETE /topology/layout`, `DELETE /twin/links/{link_id}`, `DELETE /twin/nodes/{node_id}`, `POST /topology/links/remove`, `POST /topology/links/restore`, `POST /topology/links`, `POST /twin/links`, `POST /twin/nodes`, `PUT /topology/layout`, `PUT /twin/nodes/{node_id}` | 3/25 |
| topology | search | 1: `POST /twin/simulate` | 17/25 |
| topology | view | 2: `GET /topology`, `GET /twin` | 17/25 |
| vulnerabilities | assign | 1: `PUT /vulnerabilities/{vulnerability_id}/assignee` | 2/25 |
| vulnerabilities | create | 1: `POST /vulnerabilities` | 3/25 |
| vulnerabilities | resolve | 1: `POST /vulnerabilities/{vulnerability_id}/status` | 3/25 |
| vulnerabilities | view | 3: `GET /purple/red`, `GET /vulnerabilities/{vulnerability_id}`, `GET /vulnerabilities` | 16/25 |
