#!/usr/bin/env bash
# Download fdtn-ai/antares-1b from Hugging Face and copy it to S3 (uncompressed,
# so SageMaker can mount it directly). Needs HF_TOKEN (model is gated; accept the
# terms on the model page first). Idempotent: re-running syncs only differences.
set -euo pipefail
cd "$(dirname "$0")"; source config.env
: "${HF_TOKEN:?set HF_TOKEN (read token from an account that accepted the Antares terms)}"

DEST="${WEIGHTS_DIR:-$(mktemp -d)/antares-1b}"
mkdir -p "$DEST"
echo "== downloading $HF_REPO -> $DEST"
HF_HUB_DISABLE_XET=1 python3 - "$HF_REPO" "$DEST" <<'PY'
import sys
from huggingface_hub import snapshot_download
snapshot_download(sys.argv[1], local_dir=sys.argv[2],
                  ignore_patterns=["assets/*", ".cache/*"])   # keep the CLI zip out of the model dir
PY
# The Antares CLI zip is shipped in the repo's assets/; keep a copy for the localize step.
HF_HUB_DISABLE_XET=1 python3 - "$HF_REPO" <<'PY'
import sys, shutil, os
from huggingface_hub import hf_hub_download
p = hf_hub_download(sys.argv[1], "assets/antares-cli.zip")
os.makedirs("../.antares", exist_ok=True); shutil.copy(p, "../.antares/antares-cli.zip")
PY

echo "== uploading to s3://$BUCKET/$WEIGHTS_PREFIX/"
aws s3 sync "$DEST" "s3://$BUCKET/$WEIGHTS_PREFIX/" --exclude ".cache/*" --only-show-errors
aws s3 ls "s3://$BUCKET/$WEIGHTS_PREFIX/" --human-readable
