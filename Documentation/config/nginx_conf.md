# Configuration: `web/nginx.conf`

This is the production Nginx server block. `web/Dockerfile` installs it as the nginx image's template `/etc/nginx/templates/default.conf.template`; at startup the image substitutes `NOC_*` environment variables only (`NGINX_ENVSUBST_FILTER=^NOC_`) and writes `conf.d/default.conf`, so Nginx's own variables such as `$host` are untouched. Main Compose adds the `noc-ifc-api` host-gateway alias and passes `NOC_API_PORT=8101` (the main API host port; see [Compose](docker_compose.md)). The `dev` branch passes port 8102.

Nginx access logs retain only timestamp, method, status, response size, and duration; client addresses, forwarded-IP headers, referrers, user-agent strings, paths, and query values are omitted. Nginx error output is disabled because its built-in format can include unredacted peer addresses and request URLs; detailed application failures are recorded by the sanitized API/Worker loggers.

## Server and static assets

The server listens on container port 5173, serves the Vite production build from `/usr/share/nginx/html`, enables gzip, and serves `/health` locally. Content-hashed Vite files under `/assets/` and versioned `/maps/` GeoJSON get a one-year immutable cache header. `index.html`, including the SPA-route fallback, and the fixed-name MapLibre worker files (`/assets/*.mjs`) are sent with `Cache-Control: no-cache`, so a deploy is picked up on the next page load. Missing `.mjs` files return 404 instead of the SPA shell.

The root SPA location has an `allow 10.0.0.0/8` directive but no matching `deny all`; it is not an allowlist. Enforce network restrictions at a firewall or trusted reverse proxy.

## API, backup, and WebSocket proxying

`/api/`, the exact Shift Log summary and hazard-brief routes, the more-specific backup upload/download route, and `/ws` proxy to `http://noc-ifc-api:${NOC_API_PORT}`. Both LLM routes have six-minute read/send timeouts; the hazard brief backend allows up to five minutes for its bounded request. The backup route disables request and response buffering and sets one-hour timeouts for large encrypted package transfers. `/ws` enables HTTP/1.1 upgrade headers.

The Vite development service uses its own proxy from `vite.config.ts`; the Python runtime proxy and duplicate Nginx configuration have been removed.

```bash
./compose-main.sh exec web nginx -t
```
