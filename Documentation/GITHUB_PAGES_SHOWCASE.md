# GitHub Pages showcase

The default project Pages URL is <https://prestonwest87.github.io/NOC_IFC/> after Pages is enabled and the `main` deployment succeeds. The static showcase is a public guide to IFC workflows and workspaces with selected interface screenshots. It is not a hosted IFC application and does not provide an API, sign-in, or operational data.

## Publishing

GitHub Actions publishes only the `site/` directory. The workflow at `.github/workflows/pages.yml` runs for changes to `site/**` on `main`, or by manual dispatch from `main`. The deploy job rejects other branches. The repository's Pages source must be set to **GitHub Actions**. The workflow uploads the static files as a Pages artifact and deploys that artifact.

The showcase uses relative asset paths so it works at the repository's default project Pages URL. The IFC application remains self-hosted and continues to use its separately configured API.

## Screenshots and data safety

Screenshots in `site/assets/screenshots/` are illustrative captures from an isolated, disposable local database initialized with `DEMO_SEED_DATA=true`. Add only clearly synthetic fixtures. Keep the Worker and live-feed collection stopped, use loopback-only local services, and capture with a temporary Chromium profile rather than a shared or operational browser. Do not connect the demo UI to a production API, database, mail relay, fiber source, or live alert feed.

Review every full-size capture before publishing. Check visible text, names, identifiers, contact details, map locations and overlays, alert messages, and anything revealed by scrolling or opening a panel. Synthetic weather-shaped examples are not official alerts and must be labeled as such. Add useful alt text, keep the gallery references and `.github/workflows/pages.yml` file checks in sync, and run `git diff --check`.

The current gallery covers Global Dashboards, Threat Telemetry, Regional Grid weather, AIOps RCA, Fiber Incident Console, Resource Allocation, Shift Logbook, and Internal Asset inventory. The Pages artifact contains only the static guide, its stylesheet and script, the brand mark, and reviewed screenshots. Do not copy `.env` files, database files, API responses, logs, session tokens, or other runtime data into `site/`.
