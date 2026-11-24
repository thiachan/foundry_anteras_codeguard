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
import os
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

DEFAULT_PORT = 8080
SERVED_MODEL = "antares-1b"


# Max prompt tokens the endpoint was deployed with (OPTION_MAX_MODEL_LEN).
MAX_MODEL_LEN = int(os.environ.get("MAX_MODEL_LEN", "65536"))
_PARAM_MAP = {"max_tokens": "max_new_tokens", "temperature": "temperature", "top_p": "top_p",
              "repetition_penalty": "repetition_penalty", "frequency_penalty": "frequency_penalty",
              "presence_penalty": "presence_penalty", "stop": "stop", "seed": "seed"}


def to_lmi(payload: dict) -> dict:
    """OpenAI /v1/completions body -> LMI (vLLM) native {"inputs", "parameters"} body."""
    params = {dst: payload[src] for src, dst in _PARAM_MAP.items() if payload.get(src) is not None}
    params["return_full_text"] = False
    return {"inputs": payload["prompt"], "parameters": params}


def from_lmi(model: str, raw: bytes, prompt: str) -> dict:
    """LMI response -> OpenAI completion object."""
    text = json.loads(raw).get("generated_text", "")
    return {"id": "cmpl-sagemaker", "object": "text_completion", "created": int(time.time()), "model": model,
            "choices": [{"index": 0, "text": text, "finish_reason": "stop"}],
            "usage": {"prompt_tokens": len(prompt) // 3, "completion_tokens": len(text) // 3}}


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
            if not self.path.rstrip("/").endswith("/completions") or self.path.rstrip("/").endswith("/chat/completions"):
                return self._send(404, b'{"error":"only /v1/completions is proxied"}')
            payload = json.loads(self.rfile.read(int(self.headers.get("Content-Length", 0))) or b"{}")
            prompt = payload.get("prompt", "")
            if isinstance(prompt, list):
                prompt = prompt[0] if prompt else ""
            payload["prompt"] = prompt
            try:
                r = rt.invoke_endpoint(EndpointName=endpoint, ContentType="application/json",
                                       Accept="application/json", Body=json.dumps(to_lmi(payload)))
                completion = from_lmi(served_model, r["Body"].read(), prompt)
            except Exception as e:  # noqa: BLE001
                msg = str(e)
                if "424" in msg and len(prompt) // 2 > MAX_MODEL_LEN:   # LMI hides the cause behind a 424
                    return self._send(400, json.dumps({"error": {"message":
                        f"maximum context length is {MAX_MODEL_LEN} tokens; prompt is too long"}}).encode())
                return self._send(502, json.dumps({"error": f"{type(e).__name__}: {msg}"}).encode())
            if payload.get("stream"):   # the Antares CLI always asks for SSE; send the whole text as one event
                body = (f"data: {json.dumps(completion)}\n\ndata: [DONE]\n\n").encode()
                return self._send(200, body, "text/event-stream")
            self._send(200, json.dumps(completion).encode())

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
