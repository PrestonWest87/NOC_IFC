# web/Dockerfile — Frontend Build (Multi-Stage)

**Path:** `web/Dockerfile`

## Purpose

Multi-stage Docker build for the React frontend. Stage 1 compiles the TypeScript application with Vite. Stage 2 serves the compiled static assets via Nginx on port 5173.

## Stages

### Stage 1: Builder (`node:22-alpine`)

| Directive | Value | Description |
|-----------|-------|-------------|
| `FROM` | `node:22-alpine AS builder` | Lightweight Node.js 22 Alpine image, satisfying Vite and MapLibre toolchain engine requirements. |
| `WORKDIR` | `/app` | Working directory for the build stage. |
| `COPY` | `package.json package-lock.json ./` | Copies manifest and lockfile first to leverage Docker layer caching — `npm ci` re-runs only when dependencies change. |
| `RUN` | `npm ci` with a BuildKit npm-cache mount | Clean install from lockfile with cached package downloads. Fails if `package-lock.json` is out of sync with `package.json`. |
| `COPY` | `. .` | Copies all frontend source (`src/`, `public/`, `index.html`, `vite.config.ts`, `tsconfig.json`, etc.). |
| `RUN` | `npm run build` | Runs `prebuild` to compile local US boundary GeoJSON, then executes `tsc -b && vite build`. Outputs the application and map boundary assets to `/app/dist`. |

### Stage 2: Production (`nginx:alpine`)

| Directive | Value | Description |
|-----------|-------|-------------|
| `FROM` | `nginx:alpine` | Minimal Nginx Alpine image for static file serving. |
| `COPY --from=builder` | `/app/dist /usr/share/nginx/html` | Copies compiled JS/CSS/HTML and versioned `/maps/` GeoJSON into Nginx's default web root. |
| `COPY` | `nginx.conf /etc/nginx/templates/default.conf.template` | Installs the project's Nginx config (proxy pass to API, WebSocket support) as a template; the image's entrypoint writes `conf.d/default.conf` from it at startup. |
| `ENV` | `NOC_API_PORT=8101`, `NGINX_ENVSUBST_FILTER=^NOC_` | Image fallback API host port for the template, and limits substitution to `NOC_*` variables so Nginx variables such as `$host` stay intact. Main Compose passes `NOC_MAIN_API_PORT=8101`; the `dev` branch uses `NOC_API_PORT=8102`. |
| `EXPOSE` | `5173` | Documents the port the container listens on. Does not publish the port — main Compose maps production web to host port `8501` and optional Vite HMR to `5173`; the `dev` branch uses `8503` and `5174`. |
| `CMD` | `["nginx", "-g", "daemon off;"]` | Runs Nginx in the foreground so the container stays alive. |

## Dependencies

- **`package.json` / `package-lock.json`** — Node dependency manifest.
- **`vite.config.ts`** — Vite build configuration with React plugin and dev proxy.
- **`tsconfig.json`** — TypeScript compiler options used during `tsc -b` (build mode).
- **`nginx.conf`** — Nginx server block copied into the production image.
- **`src/`** — Application source code compiled during the build stage.

## Usage

Referenced by the `web` service in the included Compose file:

```yaml
web:
    build:
      context: ./web
      dockerfile: Dockerfile
```

Build and run (production):

```bash
./compose-main.sh up --build -d web
```

Because the production `web` container has no source volume mount, any frontend changes require a full rebuild:

```bash
./compose-main.sh up --build -d --force-recreate web
```
