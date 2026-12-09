# Configuration: `web/nginx.conf`

This is the active `dev` production Nginx server block, copied into the web image by `web/Dockerfile`. Compose adds the `noc-ifc-dev-api` host-gateway alias so Nginx can proxy to the C# API on host port 8102.

## Server and static assets

The server listens on container port 5173, serves the Vite production build from `/usr/share/nginx/html`, enables gzip, and serves `/health` locally. Content-hashed Vite files under `/assets/` and versioned `/maps/` GeoJSON get a one-year immutable cache header. `index.html`, including the SPA-route fallback, and the fixed-name MapLibre worker files (`/assets/*.mjs`) are sent with `Cache-Control: no-cache`, so a deploy is picked up on the next page load. Missing `.mjs` files return 404 instead of the SPA shell.

The root SPA location has an `allow 10.0.0.0/8` directive but no matching `deny all`; it is not an allowlist. Enforce network restrictions at a firewall or trusted reverse proxy.

## Access log

The file defines `log_format redacted` (`$time_iso8601 $request_method $uri $status $body_bytes_sent ${request_time}s`) and the server logs with it. Client IPs, query strings (the `/ws` session token travels in one), referrers, and user agents are left out. `/health` is not logged. The nginx error log format cannot be changed and still includes the client address.

## API, backup, and WebSocket proxying

`/api/`, the more-specific backup upload/download route, and `/ws` proxy to `http://noc-ifc-dev-api:8102`. The backup route disables request and response buffering and sets one-hour timeouts for large encrypted package transfers. `/ws` enables HTTP/1.1 upgrade headers.

The Vite development service uses its own proxy from `vite.config.ts`; the Python runtime proxy and duplicate Nginx configuration have been removed.

```bash
docker compose exec web nginx -t
```
