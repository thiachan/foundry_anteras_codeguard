"""Tiny S3-backed JSON document store. Every key is scoped by the caller (tenants/<id>/...)."""
from __future__ import annotations

import json
import os
from typing import Any

import boto3
from botocore.exceptions import ClientError

BUCKET = os.environ["BUCKET"]
_s3 = boto3.client("s3")


def get(key: str, default: Any = None) -> Any:
    try:
        return json.loads(_s3.get_object(Bucket=BUCKET, Key=key)["Body"].read())
    except ClientError as e:
        if e.response["Error"]["Code"] in ("NoSuchKey", "404"):
            return default
        raise


def put(key: str, obj: Any) -> None:
    _s3.put_object(Bucket=BUCKET, Key=key, Body=json.dumps(obj, indent=1).encode(), ContentType="application/json")


def delete_prefix(prefix: str) -> None:
    for page in _s3.get_paginator("list_objects_v2").paginate(Bucket=BUCKET, Prefix=prefix):
        objs = [{"Key": o["Key"]} for o in page.get("Contents", [])]
        if objs:
            _s3.delete_objects(Bucket=BUCKET, Delete={"Objects": objs})


def list_keys(prefix: str) -> list[dict]:
    out = []
    for page in _s3.get_paginator("list_objects_v2").paginate(Bucket=BUCKET, Prefix=prefix):
        out += page.get("Contents", [])
    return out


def upload_file(path: str, key: str) -> None:
    _s3.upload_file(path, BUCKET, key)


def download_file(key: str, path: str) -> None:
    _s3.download_file(BUCKET, key, path)


def presign(key: str, seconds: int = 3600) -> str:
    return _s3.generate_presigned_url("get_object", Params={"Bucket": BUCKET, "Key": key}, ExpiresIn=seconds)
