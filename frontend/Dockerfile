FROM node:20-alpine AS build

WORKDIR /app
COPY package.json package-lock.json ./
RUN npm ci
COPY . .
RUN npm run build

FROM nginx:1.27-alpine

COPY nginx.conf.template /etc/nginx/templates/default.conf.template
COPY docker-entrypoint.sh /usr/local/bin/iti-nginx-entrypoint
COPY --from=build /app/dist /usr/share/nginx/html
RUN command -v envsubst >/dev/null 2>&1 \
    && chmod 0755 /usr/local/bin/iti-nginx-entrypoint

EXPOSE 80
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
  CMD wget -q -O /dev/null http://127.0.0.1/health || exit 1

ENTRYPOINT ["/usr/local/bin/iti-nginx-entrypoint"]
