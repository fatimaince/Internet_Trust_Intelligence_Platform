#!/bin/sh
set -eu

if [ -r "${API_KEY_FILE:-/run/secrets/api_key}" ]; then
  API_KEY="$(cat "${API_KEY_FILE:-/run/secrets/api_key}")"
  if [ -z "$API_KEY" ]; then
    echo "API key secret is empty" >&2
    exit 1
  fi
  export API_KEY
fi

exec uvicorn app.main:app --host 0.0.0.0 --port 8000 --workers 1
