# GitHub Pages showcase

The default project Pages URL is <https://prestonwest87.github.io/NOC_IFC/> after Pages is enabled and the `main` deployment succeeds. The static showcase presents the project and selected interface screenshots; it is not a hosted IFC application and does not provide an API, sign-in, or operational data.

## Publishing

GitHub Actions publishes only the `site/` directory. The workflow at `.github/workflows/pages.yml` runs for changes to `site/**` on `main`, or by manual dispatch from `main`. The deploy job rejects other branches. The repository's Pages source must be set to **GitHub Actions**. The workflow uploads the static files as a Pages artifact and deploys that artifact.

The showcase uses relative asset paths so it works at the repository's default project Pages URL. The IFC application remains self-hosted and continues to use its separately configured API.

## Screenshots and data safety

Screenshots in `site/assets/screenshots/` are illustrative captures from a disposable local database initialized with `DEMO_SEED_DATA=true`. Before replacing them, confirm that every visible name, identifier, address, location, and message is synthetic; do not capture production systems or include secrets, browser credentials, or live operational records.

The Pages artifact contains only the static showcase, its stylesheet and script, the brand mark, and the reviewed screenshots. Do not copy `.env` files, database files, API responses, logs, or other runtime data into `site/`.
