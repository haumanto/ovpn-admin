#!/usr/bin/env sh
# Card t_aba998a6. Renders the chart (helm in a container, throwaway credentials), prints the rendered openvpn.conf, counts
# client-to-client (must be 0) and duplicate-cn (must be 1), runs helm lint, and leaves the rendered conf in $OUTDIR for the other probes.
# usage: sh probes/c2c-render.sh
set -u
HERE=$(cd "$(dirname "$0")" && pwd)
REPO=$(dirname "$HERE")
OUTDIR=${TMPDIR:-/tmp}/c2c
mkdir -p "$OUTDIR"
rc=0
sh "$HERE/wiring-helm.sh" "$OUTDIR/r.yaml" --set ingress.basicAuth.user=tu --set ingress.basicAuth.password=tp123456 || { cat "$OUTDIR/r.yaml.err"; exit 2; }
python3 "$HERE/wiring-extract.py" "$OUTDIR/r.yaml" "$OUTDIR/rendered"
echo "--- rendered openvpn.conf (the ConfigMap block, as the container gets it)"
cat "$OUTDIR/rendered/openvpn.conf"
echo "--- grep -c client-to-client (must be 0), rendered openvpn.conf:"
grep -c client-to-client "$OUTDIR/rendered/openvpn.conf"
echo "--- grep -c client-to-client (whole rendered manifest, comments included):"
grep -c client-to-client "$OUTDIR/r.yaml"
echo "--- grep -c duplicate-cn (must be 1), rendered openvpn.conf:"
grep -c duplicate-cn "$OUTDIR/rendered/openvpn.conf"
echo "--- helm lint (alpine/helm in a container)"
docker run --rm -v "$REPO/charts/openvpn-admin:/chart:ro" "${HELM_IMAGE:-alpine/helm:latest}" lint /chart --set ingress.basicAuth.user=tu --set ingress.basicAuth.password=tp123456
echo "helm lint exit=$?"
exit $rc
