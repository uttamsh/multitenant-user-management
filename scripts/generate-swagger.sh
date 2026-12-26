#!/usr/bin/env sh
# Pinned generator; generated Go embeds the spec so runtime needs no source files.
set -eu
cd "$(dirname "$0")/.."
go tool swag init \
  --generalInfo main.go \
  --dir cmd/api,internal/auth,internal/tenant,internal/user,internal/rbac,internal/server,internal/httpapi,internal/middleware \
  --parseInternal \
  --output docs/swagger --packageName swagger --outputTypes go,json,yaml

# Separate source-backed extension keeps default documentation/route contracts at
# 30 operations. Runtime merges this extension only for the enabled private bundle.
go tool swag init \
  --generalInfo platform_docs.go \
  --dir cmd/api,internal/platform/auth,internal/platform/tenant,internal/platform/audit/readapi,internal/invitation,internal/provisioning,internal/httpapi,internal/middleware \
  --parseInternal --instanceName platform \
  --output docs/platformswagger --packageName platformswagger --outputTypes go,json,yaml
