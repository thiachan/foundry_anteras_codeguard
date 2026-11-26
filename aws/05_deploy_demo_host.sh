#!/usr/bin/env bash
# Deploy the demo host: EC2 + Elastic IP running the demo web app, with Caddy
# providing HTTPS (Let's Encrypt) and basic auth for $DEMO_DOMAIN.
#
# After it finishes, create ONE DNS record in Cloudflare (DNS only / grey cloud):
#     A   demo   <Elastic IP printed at the end>
# Caddy obtains the certificate automatically once the record resolves.
#
# Re-running replaces the instance (the Elastic IP and password are kept).
# Required: DEMO_ALLOWED_CIDRS=<your.ip>/32   (443 is never opened to 0.0.0.0/0)
set -euo pipefail
cd "$(dirname "$0")"; source config.env
ROOT="$(cd .. && pwd)"
DEMO_DOMAIN="${DEMO_DOMAIN:-demo.ciscolivelab.com}"
NAME="${PREFIX}-demo-host"; SG_NAME="${PREFIX}-demo-sg"; ROLE="${PREFIX}-demo-host-role"
INSTANCE_TYPE="${DEMO_INSTANCE_TYPE:-t3.large}"
TAGS="Key=$TAG_KEY,Value=$TAG_VALUE"

echo "== app bundle -> s3://$BUCKET/app/"
TMP="$(mktemp -d)"
( cd "$ROOT" && { git ls-files -co --exclude-standard; find .antares/cli -type f -not -path '*/__pycache__/*' -not -path '*/tests/*'; find vendor/codeguard -type f; } \
    | grep -Ev '^(out|out-[a-z-]+|targets|\.venv)/' | sort -u | tar -czf "$TMP/app.tgz" -T - )
aws s3 cp "$TMP/app.tgz" "s3://$BUCKET/app/foundry-demo-app.tgz" --only-show-errors

echo "== instance role"
if ! aws iam get-role --role-name "$ROLE" >/dev/null 2>&1; then
  aws iam create-role --role-name "$ROLE" --tags "$TAGS" --assume-role-policy-document \
   '{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"Service":"ec2.amazonaws.com"},"Action":"sts:AssumeRole"}]}' >/dev/null
fi
aws iam put-role-policy --role-name "$ROLE" --policy-name "${PREFIX}-demo-host" --policy-document "{\"Version\":\"2012-10-17\",\"Statement\":[
 {\"Effect\":\"Allow\",\"Action\":[\"bedrock:InvokeModel\",\"bedrock:InvokeModelWithResponseStream\"],\"Resource\":[\"arn:aws:bedrock:*::foundation-model/anthropic.*\",\"arn:aws:bedrock:*:$ACCOUNT_ID:inference-profile/*\"]},
 {\"Effect\":\"Allow\",\"Action\":[\"sagemaker:InvokeEndpoint\",\"sagemaker:DescribeEndpoint\"],\"Resource\":\"arn:aws:sagemaker:$AWS_DEFAULT_REGION:$ACCOUNT_ID:endpoint/$ANTARES_ENDPOINT\"},
 {\"Effect\":\"Allow\",\"Action\":[\"s3:GetObject\",\"s3:PutObject\",\"s3:DeleteObject\",\"s3:ListBucket\"],\"Resource\":[\"arn:aws:s3:::$BUCKET\",\"arn:aws:s3:::$BUCKET/*\"]}]}"
if ! aws iam get-instance-profile --instance-profile-name "$ROLE" >/dev/null 2>&1; then
  aws iam create-instance-profile --instance-profile-name "$ROLE" >/dev/null   # tagging not permitted for this IAM user; found by name prefix
  aws iam add-role-to-instance-profile --instance-profile-name "$ROLE" --role-name "$ROLE"
  sleep 12   # IAM propagation
fi

echo "== security group (443 restricted to $DEMO_ALLOWED_CIDRS; port 80 ${DEMO_OPEN_PORT80:+open}${DEMO_OPEN_PORT80:-closed}; no SSH)"
VPC="$(aws ec2 describe-vpcs --filters Name=isDefault,Values=true --query 'Vpcs[0].VpcId' --output text)"
SG="$(aws ec2 describe-security-groups --filters Name=group-name,Values="$SG_NAME" Name=vpc-id,Values="$VPC" --query 'SecurityGroups[0].GroupId' --output text)"
if [ "$SG" = "None" ]; then
  SG="$(aws ec2 create-security-group --group-name "$SG_NAME" --description "foundry-demo web" --vpc-id "$VPC" \
        --tag-specifications "ResourceType=security-group,Tags=[{Key=$TAG_KEY,Value=$TAG_VALUE},{Key=Name,Value=$SG_NAME}]" --query GroupId --output text)"
fi
# 443: only the viewer IP(s) in DEMO_ALLOWED_CIDRS (comma-separated /32s); never 0.0.0.0/0 (security scanners flag it).
# 80: closed by default. Only the FIRST certificate issuance (and renewals, every ~60 days) needs Let's Encrypt
#     HTTP-01 to reach Caddy; certificates are restored from S3 on redeploy. Set DEMO_OPEN_PORT80=1 for first issuance/renewal.
: "${DEMO_ALLOWED_CIDRS:?set DEMO_ALLOWED_CIDRS, e.g. 203.0.113.7/32 (who may open https://$DEMO_DOMAIN)}"
if [ "${DEMO_OPEN_PORT80:-0}" = "1" ]; then
  aws ec2 authorize-security-group-ingress --group-id "$SG" --protocol tcp --port 80 --cidr 0.0.0.0/0 >/dev/null 2>&1 || true
else
  aws ec2 revoke-security-group-ingress --group-id "$SG" --protocol tcp --port 80 --cidr 0.0.0.0/0 >/dev/null 2>&1 || true
fi
for c in ${DEMO_ALLOWED_CIDRS//,/ }; do
  aws ec2 authorize-security-group-ingress --group-id "$SG" --protocol tcp --port 443 --cidr "$c" >/dev/null 2>&1 || true
done
aws ec2 revoke-security-group-ingress --group-id "$SG" --protocol tcp --port 443 --cidr 0.0.0.0/0 >/dev/null 2>&1 || true

echo "== elastic ip"
ALLOC="$(aws ec2 describe-addresses --filters Name=tag:Name,Values="$NAME" --query 'Addresses[0].AllocationId' --output text)"
if [ "$ALLOC" = "None" ]; then
  ALLOC="$(aws ec2 allocate-address --domain vpc --tag-specifications "ResourceType=elastic-ip,Tags=[{Key=$TAG_KEY,Value=$TAG_VALUE},{Key=Name,Value=$NAME}]" --query AllocationId --output text)"
fi
EIP="$(aws ec2 describe-addresses --allocation-ids "$ALLOC" --query 'Addresses[0].PublicIp' --output text)"

echo "== replace any existing instance"
OLD="$(aws ec2 describe-instances --filters Name=tag:Name,Values="$NAME" Name=instance-state-name,Values=pending,running,stopped --query 'Reservations[].Instances[].InstanceId' --output text)"
[ -n "$OLD" ] && { aws ec2 terminate-instances --instance-ids $OLD >/dev/null; aws ec2 wait instance-terminated --instance-ids $OLD; }

cat > "$TMP/userdata.sh" <<UD
#!/bin/bash
exec > >(tee /var/log/foundry-demo-boot.log) 2>&1
set -eux
dnf install -y python3.11 python3.11-pip git tar gzip
useradd -m demo || true
install -d -o demo -g demo /opt/foundry
aws s3 cp s3://$BUCKET/app/foundry-demo-app.tgz /tmp/app.tgz --region $AWS_DEFAULT_REGION
tar -xzf /tmp/app.tgz -C /opt/foundry && chown -R demo:demo /opt/foundry
sudo -u demo bash -lc 'cd /opt/foundry && python3.11 -m venv .venv && . .venv/bin/activate && pip install -q -r requirements.txt fastapi "uvicorn[standard]" python-multipart huggingface_hub && pip install -q -e .antares/cli'
cat > /etc/systemd/system/foundry-demo.service <<SVC
[Unit]
Description=Foundry+Antares+CodeGuard demo app
After=network-online.target
[Service]
User=demo
WorkingDirectory=/opt/foundry
Environment=AWS_DEFAULT_REGION=$AWS_DEFAULT_REGION
Environment=BUCKET=$BUCKET
Environment=SM_ENDPOINT=$ANTARES_ENDPOINT
Environment=RULES_PREFIX=$RULES_PREFIX
Environment=DEMO_DATA=/opt/foundry/data
Environment=FOUNDRY_LLM=bedrock
Environment=FOUNDRY_BEDROCK_MODEL=$BEDROCK_MODEL_ID
ExecStart=/opt/foundry/.venv/bin/uvicorn demo_app.app:app --host 127.0.0.1 --port 8000
Restart=always
[Install]
WantedBy=multi-user.target
SVC
curl -fsSL https://github.com/caddyserver/caddy/releases/download/v2.8.4/caddy_2.8.4_linux_amd64.tar.gz | tar -xz -C /usr/local/bin caddy
useradd --system --home /var/lib/caddy --create-home caddy || true
install -d /etc/caddy
cat > /etc/caddy/Caddyfile <<'CF'
$DEMO_DOMAIN {
  request_body {
    max_size 70MB
  }
  reverse_proxy 127.0.0.1:8000 {
    flush_interval -1
  }
}
CF
cat > /etc/systemd/system/caddy.service <<SVC
[Unit]
Description=Caddy
After=network-online.target
[Service]
User=caddy
ExecStart=/usr/local/bin/caddy run --config /etc/caddy/Caddyfile
AmbientCapabilities=CAP_NET_BIND_SERVICE
Restart=always
[Install]
WantedBy=multi-user.target
SVC
# Persist Caddy's certificates in S3 so replacing the host does not re-issue (Let's Encrypt rate limits)
install -d -o caddy -g caddy /var/lib/caddy/.local/share/caddy
aws s3 sync s3://$BUCKET/caddy/ /var/lib/caddy/.local/share/caddy/ --region $AWS_DEFAULT_REGION || true
chown -R caddy:caddy /var/lib/caddy
cat > /etc/systemd/system/caddy-backup.service <<SVC
[Unit]
Description=Back up Caddy certificates to S3
[Service]
ExecStart=/bin/bash -c 'while true; do sleep 120; aws s3 sync /var/lib/caddy/.local/share/caddy/ s3://$BUCKET/caddy/ --region $AWS_DEFAULT_REGION --only-show-errors; done'
Restart=always
[Install]
WantedBy=multi-user.target
SVC
systemctl daemon-reload
systemctl enable --now foundry-demo caddy caddy-backup
UD

echo "== launch $INSTANCE_TYPE"
IID="$(aws ec2 run-instances --image-id resolve:ssm:/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64 \
  --instance-type "$INSTANCE_TYPE" --security-group-ids "$SG" --iam-instance-profile Name="$ROLE" \
  --metadata-options HttpTokens=required,HttpPutResponseHopLimit=2 \
  --block-device-mappings 'DeviceName=/dev/xvda,Ebs={VolumeSize=30,VolumeType=gp3,Encrypted=true}' \
  --user-data "file://$TMP/userdata.sh" \
  --tag-specifications "ResourceType=instance,Tags=[{Key=$TAG_KEY,Value=$TAG_VALUE},{Key=Name,Value=$NAME}]" "ResourceType=volume,Tags=[{Key=$TAG_KEY,Value=$TAG_VALUE}]" \
  --query 'Instances[0].InstanceId' --output text)"
aws ec2 wait instance-running --instance-ids "$IID"
aws ec2 associate-address --instance-id "$IID" --allocation-id "$ALLOC" >/dev/null
rm -rf "$TMP"

cat <<EOF

 Instance:  $IID   (boot log: aws ec2 get-console-output --instance-id $IID --latest --output text)
 Elastic IP: $EIP
 URL:        https://$DEMO_DOMAIN
 Login:      per-tenant accounts created by scripts/seed_demo_tenants.py (passwords in .antares/demo-users.txt)

 ==> In Cloudflare DNS add:  Type A | Name demo | Content $EIP | Proxy status: DNS only (grey cloud)
     (Leave it grey until the certificate is issued; then orange is fine if SSL mode is Full.)
EOF
