#!/usr/bin/env bash
# Render-check the Helm chart in deploy/helm/exav-chart.
#
# WHY: `helm lint` reports a template `fail` as INFO and exits 0, so the render
# guards the chart depends on (no signature source, forbidden env vars) only
# show up under `helm template`. The hardening settings are asserted on the
# rendered output so that a values change cannot drop them in silence.
#
# USAGE: scripts/test-helm.sh
# REQUIREMENTS: helm on PATH. No cluster is needed.
set -euo pipefail

REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$REPO"
chart=deploy/helm/exav-chart

if ! command -v helm >/dev/null 2>&1; then
  echo "error: helm not found. Install helm to check the chart." >&2
  exit 1
fi

if helm template exav "$chart" > /dev/null 2>&1; then
  echo "helm template succeeded with no signature source; it must fail by default" >&2
  exit 1
fi

guard=$(helm template exav "$chart" -f "$chart/ci/allow-no-db-values.yaml" \
  --set 'extraEnv[0].name=EXAV_ALLOW_SHUTDOWN' --set 'extraEnv[0].value=1' 2>&1 || true)
if ! grep -q 'extraEnv must not set' <<< "$guard"; then
  echo "helm template must fail with the extraEnv guard when EXAV_ALLOW_SHUTDOWN is set" >&2
  exit 1
fi

guard=$(helm template exav "$chart" -f "$chart/ci/allow-no-db-values.yaml" \
  --set 'probes.healthListen=clamd://127.0.0.1:3310' 2>&1 || true)
if ! grep -q 'probes.healthListen must not use' <<< "$guard"; then
  echo "helm template must fail when probes.healthListen takes the clamd port" >&2
  exit 1
fi

# The probes run `/exav --ping` beside a health listener: all three probes, and
# the variable that --ping reads, which an empty value turns off.
rendered=$(helm template exav "$chart" -f "$chart/ci/allow-no-db-values.yaml")
if [ "$(grep -c -- 'command: \["/exav", "--ping"\]' <<< "$rendered")" != 3 ]; then
  echo "rendered manifest must run /exav --ping in the startup, liveness and readiness probes" >&2
  exit 1
fi
if ! grep -A1 -- 'name: EXAV_LISTEN_HEALTH$' <<< "$rendered" | grep -q 'value: "clamd://127.0.0.1:3311"'; then
  echo "rendered manifest must set EXAV_LISTEN_HEALTH to the loopback health listener" >&2
  exit 1
fi
rendered=$(helm template exav "$chart" -f "$chart/ci/allow-no-db-values.yaml" \
  --set probes.healthListen=)
if ! grep -A1 -- 'name: EXAV_LISTEN_HEALTH$' <<< "$rendered" | grep -q 'value: ""'; then
  echo "probes.healthListen set to an empty string must render an empty EXAV_LISTEN_HEALTH" >&2
  exit 1
fi

for f in "$chart"/ci/*-values.yaml; do
  echo "== $f"
  helm lint --strict "$chart" -f "$f"
  rendered=$(helm template exav "$chart" -f "$f")

  for want in 'readOnlyRootFilesystem: true' 'runAsNonRoot: true' \
    'runAsUser: 65532' 'runAsGroup: 65532' 'fsGroup: 65532' \
    'allowPrivilegeEscalation: false' 'automountServiceAccountToken: false' \
    'seccompProfile' 'mountPath: /var/lib/exav' 'mountPath: /tmp'; do
    if ! grep -q -- "$want" <<< "$rendered"; then
      echo "rendered manifest is missing expected setting: $want" >&2
      exit 1
    fi
  done
  if ! grep -A1 -- 'drop:$' <<< "$rendered" | grep -q -- '- ALL$'; then
    echo "rendered manifest must drop ALL capabilities" >&2
    exit 1
  fi

  # Off, and fixed: an explicit env entry wins over envFrom, which can carry
  # either name from a ConfigMap or Secret the chart cannot see.
  for forced in EXAV_ALLOW_SHUTDOWN EXAV_ALLOW_HTTP_SCAN; do
    if ! grep -A1 -- "name: $forced\$" <<< "$rendered" | grep -q 'value: "false"'; then
      echo "rendered manifest must set $forced to \"false\"" >&2
      exit 1
    fi
  done
done

dist=$(mktemp -d)
trap 'rm -rf "$dist"' EXIT
helm package "$chart" --version 0.0.0-ci --app-version 0.0.0-ci -d "$dist" > /dev/null
# Not `grep -q`: under `pipefail`, tar cut off by it would hide the match.
if tar tzf "$dist/exav-chart-0.0.0-ci.tgz" | grep '/ci/' > "$dist/ci-files"; then
  echo "the packaged chart must not contain ci/ values files" >&2
  exit 1
fi

echo "helm chart checks passed"
