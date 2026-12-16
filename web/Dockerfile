# syntax=docker/dockerfile:1.7
FROM node:22-alpine AS builder

WORKDIR /app

COPY package.json package-lock.json ./
RUN --mount=type=cache,target=/root/.npm npm ci

COPY . .
RUN npm run build

# Production serves only the built static bundle; Vite is not present at runtime.
FROM nginx:alpine

COPY --from=builder /app/dist /usr/share/nginx/html

# The nginx image fills in the template at startup (writing conf.d/default.conf). Only NOC_* variables are
# substituted, so nginx's own $host-style variables are left alone.
COPY nginx.conf /etc/nginx/templates/default.conf.template
ENV NOC_API_PORT=8101 \
    NGINX_ENVSUBST_FILTER=^NOC_

EXPOSE 5173

CMD ["nginx", "-g", "daemon off;"]
