#!/bin/sh
set -eu

secret_file="${API_KEY_FILE:-/run/secrets/api_key}"
if [ ! -r "$secret_file" ]; then
  echo "API key secret file is missing or unreadable" >&2
  exit 1
fi

NGINX_API_KEY="$(cat "$secret_file")"
if [ -z "$NGINX_API_KEY" ]; then
  echo "API key secret is empty" >&2
  exit 1
fi
export NGINX_API_KEY

envsubst '${NGINX_API_KEY}' \
  < /etc/nginx/templates/default.conf.template \
  > /etc/nginx/conf.d/default.conf

exec nginx -g 'daemon off;'
