#!/usr/bin/env python3
"""Serve a tiny exact-block JSON-RPC witness endpoint for local E10 runs."""

from __future__ import annotations

import argparse
import json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer


def quantity(value: int) -> str:
    return hex(value)


class Handler(BaseHTTPRequestHandler):
    state: dict

    def log_message(self, fmt: str, *args: object) -> None:
        return

    def do_POST(self) -> None:
        try:
            length = int(self.headers.get("content-length", "0"))
            request = json.loads(self.rfile.read(length))
            response = self.dispatch(request)
        except Exception as exc:  # pragma: no cover - operator diagnostic path
            response = {
                "jsonrpc": "2.0",
                "id": None,
                "error": {"code": -32000, "message": str(exc)},
            }
        body = json.dumps(response).encode()
        self.send_response(200)
        self.send_header("content-type", "application/json")
        self.send_header("content-length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def dispatch(self, request: dict) -> dict:
        method = request.get("method")
        request_id = request.get("id")
        if method == "eth_chainId":
            result = quantity(int(self.state["chain_id"]))
        elif method == "eth_blockNumber":
            result = quantity(int(self.state["latest_block_number"]))
        elif method == "eth_getProof":
            params = request.get("params") or []
            address = str(params[0]).lower() if params else self.state["sender"].lower()
            if address == self.state["sender"].lower():
                result = {
                    "address": self.state["sender"],
                    "accountProof": self.state["account_proof"],
                    "balance": self.state["balance"],
                    "codeHash": self.state["code_hash"],
                    "nonce": self.state["nonce"],
                    "storageHash": self.state["storage_hash"],
                    "storageProof": [],
                }
            else:
                result = {
                    "address": params[0],
                    "accountProof": [],
                    "balance": "0x0",
                    "codeHash": self.state["code_hash"],
                    "nonce": "0x0",
                    "storageHash": self.state["storage_hash"],
                    "storageProof": [],
                }
        else:
            return {
                "jsonrpc": "2.0",
                "id": request_id,
                "error": {"code": -32601, "message": f"unsupported method: {method}"},
            }
        return {"jsonrpc": "2.0", "id": request_id, "result": result}


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--state", required=True)
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=18545)
    args = parser.parse_args()

    with open(args.state, "r", encoding="utf-8") as handle:
        Handler.state = json.load(handle)
    server = ThreadingHTTPServer((args.host, args.port), Handler)
    print(f"witness RPC listening on http://{args.host}:{server.server_port}", flush=True)
    server.serve_forever()


if __name__ == "__main__":
    main()
