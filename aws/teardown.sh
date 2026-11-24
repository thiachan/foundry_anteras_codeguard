#!/usr/bin/env bash
# Delete EVERYTHING the foundry-demo build created (prefix foundry-demo-*, tag project=foundry-demo).
#   aws/teardown.sh          # shows what will be deleted, asks to confirm
#   aws/teardown.sh --yes    # no prompt
#   KEEP_BUCKET=1 aws/teardown.sh --yes   # keep the S3 bucket (weights + rules)
# Safe to re-run; missing resources are skipped. Does not touch anything outside the prefix.
set -uo pipefail
cd "$(dirname "$0")"; source config.env
NAME="${PREFIX}-demo-host"; SG_NAME="${PREFIX}-demo-sg"; ROLE="${PREFIX}-demo-host-role"
q() { "$@" 2>/dev/null; }

IIDS="$(q aws ec2 describe-instances --filters Name=tag:Name,Values="$NAME" Name=instance-state-name,Values=pending,running,stopping,stopped --query 'Reservations[].Instances[].InstanceId' --output text)"
ALLOCS="$(q aws ec2 describe-addresses --filters Name=tag:Name,Values="$NAME" --query 'Addresses[].AllocationId' --output text)"
SGID="$(q aws ec2 describe-security-groups --filters Name=group-name,Values="$SG_NAME" --query 'SecurityGroups[0].GroupId' --output text)"
cat <<EOF
Region $AWS_DEFAULT_REGION, account $ACCOUNT_ID. Will delete (if present):
  SageMaker endpoint / config / model : $SM_ENDPOINT / $SM_ENDPOINT_CONFIG / $SM_MODEL_NAME
  EC2 instance(s)                     : ${IIDS:-none}
  Elastic IP(s)                       : ${ALLOCS:-none}
  Security group                      : ${SGID/None/none}
  IAM roles + instance profile        : $SM_ROLE_NAME, $ROLE
  S3 bucket (all versions)            : $( [ -n "${KEEP_BUCKET:-}" ] && echo "KEPT" || echo "s3://$BUCKET" )
EOF
if [ "${1:-}" != "--yes" ]; then read -r -p "Type 'delete' to continue: " a; [ "$a" = "delete" ] || { echo aborted; exit 1; }; fi

echo "-- SageMaker (every endpoint/config/model named ${SM_ENDPOINT}*)"
for e in $(q aws sagemaker list-endpoints --name-contains "$SM_ENDPOINT" --query 'Endpoints[].EndpointName' --output text); do
  q aws sagemaker delete-endpoint --endpoint-name "$e" && echo "  endpoint $e deleting"; done
for c in $(q aws sagemaker list-endpoint-configs --name-contains "$SM_ENDPOINT_CONFIG" --query 'EndpointConfigs[].EndpointConfigName' --output text); do
  q aws sagemaker delete-endpoint-config --endpoint-config-name "$c"; done
for m in $(q aws sagemaker list-models --name-contains "$SM_MODEL_NAME" --query 'Models[].ModelName' --output text); do
  q aws sagemaker delete-model --model-name "$m"; done

echo "-- EC2"
if [ -n "$IIDS" ]; then aws ec2 terminate-instances --instance-ids $IIDS >/dev/null && aws ec2 wait instance-terminated --instance-ids $IIDS; fi
for a in $ALLOCS; do q aws ec2 release-address --allocation-id "$a" && echo "  released $a"; done
if [ -n "$SGID" ] && [ "$SGID" != "None" ]; then
  for i in 1 2 3 4 5 6; do q aws ec2 delete-security-group --group-id "$SGID" && break || sleep 10; done
fi

echo "-- IAM"
q aws iam remove-role-from-instance-profile --instance-profile-name "$ROLE" --role-name "$ROLE"
q aws iam delete-instance-profile --instance-profile-name "$ROLE"
for r in "$ROLE" "$SM_ROLE_NAME"; do
  for p in $(q aws iam list-role-policies --role-name "$r" --query 'PolicyNames[]' --output text); do q aws iam delete-role-policy --role-name "$r" --policy-name "$p"; done
  q aws iam delete-role --role-name "$r" && echo "  deleted role $r"
done

if [ -z "${KEEP_BUCKET:-}" ]; then
  echo "-- S3"
  python3 - "$BUCKET" <<'PY'
import sys, boto3
from botocore.exceptions import ClientError
b = sys.argv[1]; s3 = boto3.client("s3")
try:
    for page in s3.get_paginator("list_object_versions").paginate(Bucket=b):
        objs = [{"Key": o["Key"], "VersionId": o["VersionId"]} for o in page.get("Versions", []) + page.get("DeleteMarkers", [])]
        if objs: s3.delete_objects(Bucket=b, Delete={"Objects": objs, "Quiet": True})
    s3.delete_bucket(Bucket=b); print("  deleted bucket", b)
except ClientError as e:
    print("  skipped:", e.response["Error"]["Code"])
PY
fi

echo "-- verify"
aws sagemaker list-endpoints --name-contains "$PREFIX" --query 'Endpoints[].[EndpointName,EndpointStatus]' --output text
echo "done. (Bedrock has no resources to delete; it is pay-per-call.)"
