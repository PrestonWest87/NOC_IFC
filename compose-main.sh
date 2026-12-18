#!/bin/sh
set -eu

project_dir=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)

# -p takes precedence over COMPOSE_PROJECT_NAME in a branch-switched .env file.
exec docker compose \
  --project-directory "$project_dir" \
  --project-name noc_ifc \
  --file "$project_dir/compose.yaml" \
  "$@"
