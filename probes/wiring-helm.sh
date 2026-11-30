#!/usr/bin/env sh
# helm template of the chart in a disposable container (helm is not installed on this host; image alpine/helm). The chart is mounted
# read-only. Arguments after the output name are passed to "helm template" (for example --set openvpn.poolRange=...).
# usage: wiring-helm.sh OUTFILE [helm template args...]
set -u
HERE=$(cd "$(dirname "$0")" && pwd)
REPO=$(dirname "$HERE")
IMG=${HELM_IMAGE:-alpine/helm:latest}
NAME=wiring-helm-$$
OUT=$1
shift
docker run --name "$NAME" -v "$REPO/charts/openvpn-admin:/chart:ro" "$IMG" template wiring /chart "$@" >"$OUT" 2>"$OUT.err"
rc=$?
docker rm -f "$NAME" >/dev/null 2>&1
echo "helm template exit=$rc (stderr: $(wc -c <"$OUT.err") bytes)"
exit $rc
