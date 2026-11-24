"""OpenAI-style localhost proxy in front of a SageMaker real-time endpoint.

The Antares CLI (and `foundry localize`) speak OpenAI `/v1/completions` to
http://127.0.0.1:8080, which is what `mlx_lm.server` exposes on a Mac. This proxy
exposes the same surface but forwards each request to a SageMaker endpoint with
SigV4 (boto3 `invoke_endpoint`), so nothing else in the stack has to change.

  python -m foundry_poc.sagemaker_proxy --endpoint foundry-demo-antares-1b

`foundry localize --sagemaker-endpoint NAME` starts it automatically in-process.
Binds to 127.0.0.1 only; AWS credentials come from the normal boto3 chain.
"""
from __future__ import annotations

import argparse
import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

DEFAULT_PORT = 8080
SERVED_MODEL = "antares-1b"


def make_handler(endpoint: str, region: str | None, served_model: str):
    import boto3
    from botocore.config import Config as BotoConfig

    rt = boto3.client(
        "sagemaker-runtime", region_name=region,
        config=BotoConfig(read_timeout=300, retries={"max_attempts": 4, "mode": "adaptive"}),
    )

    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, *a):  # quiet
            pass

        def _send(self, code: int, body: bytes, ctype: str = "application/json"):
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self):
            if self.path.rstrip("/") in ("/v1/models", "/models"):
                self._send(200, json.dumps({"object": "list", "data": [
                    {"id": served_model, "object": "model", "owned_by": f"sagemaker:{endpoint}"}]}).encode())
            else:
                self._send(404, b'{"error":"not found"}')

        def do_POST(self):
            if not self.path.rstrip("/").endswith(("/completions", "/chat/completions")):
                return self._send(404, b'{"error":"not found"}')
            payload = json.loads(self.rfile.read(int(self.headers.get("Content-Length", 0))) or b"{}")
            payload.pop("stream", None)  # the CLI does not stream; SageMaker invoke is non-streaming here
            try:
                r = rt.invoke_endpoint(EndpointName=endpoint, ContentType="application/json",
                                       Accept="application/json", Body=json.dumps(payload))
                self._send(200, r["Body"].read())
            except Exception as e:  # noqa: BLE001
                self._send(502, json.dumps({"error": f"{type(e).__name__}: {e}"}).encode())

    return Handler


def serve(endpoint: str, *, port: int = DEFAULT_PORT, region: str | None = None,
          served_model: str = SERVED_MODEL, background: bool = False) -> ThreadingHTTPServer:
    srv = ThreadingHTTPServer(("127.0.0.1", port), make_handler(endpoint, region, served_model))
    if background:
        threading.Thread(target=srv.serve_forever, daemon=True).start()
    else:
        srv.serve_forever()
    return srv


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--endpoint", required=True, help="SageMaker endpoint name")
    ap.add_argument("--port", type=int, default=DEFAULT_PORT)
    ap.add_argument("--region", default=None)
    a = ap.parse_args()
    print(f"proxy 127.0.0.1:{a.port} -> SageMaker endpoint {a.endpoint}")
    serve(a.endpoint, port=a.port, region=a.region)
