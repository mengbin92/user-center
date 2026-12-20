#!/usr/bin/env bash
# Enforce the repository's direct import boundaries on production packages.
set -euo pipefail
cd "$(dirname "$0")/.."
module=$(go list -m)
go list -f '{{range .Imports}}{{println $.ImportPath .}}{{end}}' ./... |
  awk -v prefix="$module/" '
    {
      from = substr($1, length(prefix) + 1)
      dep = $2
      if (index(dep, prefix) == 1) dep = substr(dep, length(prefix) + 1)
      if (dep ~ /(^|\/)micro-one-api(\/|$)/ ||
          (from ~ /^internal\/service(\/|$)/ && dep ~ /^(internal\/data|gorm\.io)(\/|$)/) ||
          (from ~ /^internal\/biz(\/|$)/ && dep ~ /^(internal\/(data|service)|api|gorm\.io)(\/|$)/) ||
          (from ~ /^internal\/data(\/|$)/ && dep ~ /^(internal\/service|api)(\/|$)/) ||
          (from ~ /^domain\/authorization(\/|$)/ && dep ~ /^(internal|api|gorm\.io)(\/|$)/)) {
        print "forbidden dependency:", from, "->", dep
        failed = 1
      }
    }
    END {exit failed}
  '
