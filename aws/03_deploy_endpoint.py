#!/usr/bin/env python3
"""Create (or update) the SageMaker real-time endpoint serving Antares-1B with vLLM
(AWS LMI container). Idempotent; waits until InService. Uses plain boto3.

  python aws/03_deploy_endpoint.py            # deploy
  python aws/03_deploy_endpoint.py --smoke    # also send a test completion
"""
import argparse, json, os, sys, time
import boto3
from botocore.exceptions import ClientError

E = os.environ
sm = boto3.client("sagemaker")
TAGS = [{"Key": E.get("TAG_KEY", "project"), "Value": E.get("TAG_VALUE", "foundry-demo")}]


def exists(fn, **kw):
    try:
        fn(**kw)
        return True
    except ClientError as e:
        if "Could not find" in str(e) or e.response["Error"]["Code"] == "ValidationException":
            return False
        raise


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--smoke", action="store_true")
    ap.add_argument("--instance-type", default=E["SM_INSTANCE_TYPE"])
    ap.add_argument("--suffix", default="", help="appended to model/config/endpoint names (e.g. -g6) to run side-by-side")
    ap.add_argument("--max-model-len", default=E.get("MAX_MODEL_LEN", "65536"))
    args = ap.parse_args()

    bucket, prefix = E["BUCKET"], E["WEIGHTS_PREFIX"]
    role = boto3.client("iam").get_role(RoleName=E["SM_ROLE_NAME"])["Role"]["Arn"]
    name, cfg, ep = (E["SM_MODEL_NAME"] + args.suffix, E["SM_ENDPOINT_CONFIG"] + args.suffix,
                     E["SM_ENDPOINT"] + args.suffix)
    # A Failed endpoint cannot be reused: clear it so a re-run starts fresh.
    try:
        if sm.describe_endpoint(EndpointName=ep)["EndpointStatus"] == "Failed":
            sm.delete_endpoint(EndpointName=ep); time.sleep(5)
    except ClientError:
        pass

    if not exists(sm.describe_model, ModelName=name):
        print(f"creating model {name}")
        sm.create_model(
            ModelName=name, ExecutionRoleArn=role, Tags=TAGS,
            PrimaryContainer={
                "Image": E["LMI_IMAGE"],
                "ModelDataSource": {"S3DataSource": {
                    "S3Uri": f"s3://{bucket}/{prefix}/", "S3DataType": "S3Prefix",
                    "CompressionType": "None"}},
                "Environment": {
                    "HF_MODEL_ID": "/opt/ml/model",
                    "OPTION_DTYPE": "fp16" if args.instance_type.startswith("ml.g4dn") else "bf16",  # T4 has no bf16
                    "OPTION_MAX_MODEL_LEN": str(args.max_model_len),
                    "OPTION_TENSOR_PARALLEL_DEGREE": "1",
                    "OPTION_ROLLING_BATCH": "vllm",
                    "OPTION_ENABLE_PREFIX_CACHING": "true",
                    "SERVING_FAIL_FAST": "true",
                }})
    if not exists(sm.describe_endpoint_config, EndpointConfigName=cfg):
        print(f"creating endpoint config {cfg}")
        sm.create_endpoint_config(
            EndpointConfigName=cfg, Tags=TAGS,
            ProductionVariants=[{
                "VariantName": "AllTraffic", "ModelName": name,
                "InstanceType": args.instance_type, "InitialInstanceCount": 1,
                "ContainerStartupHealthCheckTimeoutInSeconds": 1200,
                "ModelDataDownloadTimeoutInSeconds": 1200}])
    if not exists(sm.describe_endpoint, EndpointName=ep):
        print(f"creating endpoint {ep} (takes ~8-15 min)")
        sm.create_endpoint(EndpointName=ep, EndpointConfigName=cfg, Tags=TAGS)

    t0 = time.time()
    while True:
        d = sm.describe_endpoint(EndpointName=ep)
        st = d["EndpointStatus"]
        print(f"  [{int(time.time()-t0):4d}s] {st}")
        if st == "InService":
            break
        if st in ("Failed", "OutOfService"):
            print("FAILED:", d.get("FailureReason"))
            print(f"logs: aws logs tail /aws/sagemaker/Endpoints/{ep} --region {E['AWS_DEFAULT_REGION']}")
            sys.exit(1)
        time.sleep(30)

    if args.smoke:
        rt = boto3.client("sagemaker-runtime")
        r = rt.invoke_endpoint(EndpointName=ep, ContentType="application/json",
                               Body=json.dumps({"prompt": "def add(a, b):", "max_tokens": 16, "temperature": 0}))
        print(r["Body"].read().decode())


if __name__ == "__main__":
    main()
