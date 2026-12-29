#!/usr/bin/env bash
# Use a disposable checkout: the official Lite build removes server-only files.
set -euo pipefail
cd "$(dirname "$0")/.."
NEXT_PUBLIC_HOSTEI_VISUAL=1 \
NEXT_PUBLIC_HBOXAI_BRANDING=1 \
NEXT_PUBLIC_APP_NAME='HBox AI' \
NEXT_PUBLIC_DEFAULT_LOCALE=pt \
LITE_LOCALES='en,pt' \
LITE_APP_NAME='HBox AI' \
LITE_DEMO_MODE=true \
LITE_ALLOW_CUSTOM_ENDPOINT=false \
LITE_REMEMBER_ME=false \
LITE_JMAP_SERVER_URL='' \
LITE_NO_THIRD_PARTY_TRAFFIC=true \
GIT_COMMIT="$(git rev-parse HEAD)" \
npm run build:lite -- --in-place
