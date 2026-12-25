# Feature toggles

A dedicated panel (`/features`, under **Settings**) where an administrator turns optional modules on or off in
one place. A disabled module is hidden from the left navigation across the app.

## Model

- **Opt-out.** A module absent from the `org_features` table is enabled, so an organization starts with every
  module on and only stores the modules it has switched off.
- **Per organization.** Each organization has its own set of toggles.
- **Core modules are not toggleable.** Overview, status, alerts, device inventory, incidents and SIEM are never
  listed and cannot be disabled — they are the floor of the product.
- **Admin writes, everyone reads.** Any member can open the panel and see the state; only an administrator sees
  the enable/disable buttons and can change them.

## Toggleable modules

Keys are navigation ids, so the shell can hide a disabled module directly. The catalog lives in two places that
must stay in step: `apps/api/sentinel_api/features.py` (`CATALOG`) and `apps/web/app/features-catalog.ts`.

| Zone | Modules |
|------|---------|
| System | topology |
| Blue Team | threat map, hunting, malware, defence coverage, MITRE ATT&CK, learning, integrations |
| Red Team | AI red-team, web scan, pentest, lab |
| AI | knowledge base, AI models, AI Firewall |

## API

- `GET /features` (member) — `{ features: { key: bool }, disabled: [key], catalog: [{key, zone}] }`.
- `PUT /features/{key}` (admin) — body `{ enabled: bool }`; validates the key against the catalog (404 if
  unknown), upserts one `org_features` row, and records a `feature.toggle` activity event.

Table `org_features(org_id, feature, enabled, updated_at)`, primary key `(org_id, feature)`, migration 036.

## Web

The application shell (`AppShell`) loads `GET /features` alongside its other startup data and hides any disabled
module from the navigation. The panel (`app/[locale]/features/page.tsx`) groups the modules by zone; each row is
a small server-action form that flips one module and revalidates the layout so the sidebar updates at once.
