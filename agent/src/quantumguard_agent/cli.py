"""qg-agent: investigate a repository, review, approve or reject, verify the audit trail."""
from __future__ import annotations

import argparse
import os
import json
import sys
from pathlib import Path

from .audit import verify
from .investigate import Agent, ApprovalError, Store


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="qg-agent")
    p.add_argument("--data", type=Path, default=Path("agent-data"), help="investigations and outbox directory")
    sub = p.add_subparsers(dest="cmd", required=True)
    i = sub.add_parser("investigate")
    i.add_argument("repo", type=Path)
    i.add_argument("--by", required=True, help="who requested it (recorded in the audit log)")
    for name in ("approve", "reject"):
        a = sub.add_parser(name)
        a.add_argument("id")
        a.add_argument("--by", required=True)
        a.add_argument("--comment", default="")
    s = sub.add_parser("show")
    s.add_argument("id")
    v = sub.add_parser("verify-audit")
    v.add_argument("id")
    sub.add_parser("list")
    args = p.parse_args(argv)
    store = Store(args.data)
    agent = Agent(store)
    if args.cmd == "investigate":
        inv = agent.investigate(args.repo, args.by)
        print(f"{inv.id}: {inv.status.value}  report: {store.dir(inv.id) / 'report.md'}")
        return 0 if inv.status.value != "FAILED" else 1
    if args.cmd in ("approve", "reject"):
        try:
            inv = agent.decide(args.id, args.by, args.cmd == "approve", args.comment)
        except ApprovalError as e:
            print(f"refused: {e}", file=sys.stderr)
            return 2
        print(f"{inv.id}: {inv.status.value}" + (f"  patch: {store.outbox / (inv.id + '.patch')}" if inv.patch_sha256 else ""))
        return 0
    if args.cmd == "show":
        print(json.dumps(store.load(args.id).to_dict(), indent=1))
        return 0
    if args.cmd == "verify-audit":
        ok, n, problem = verify(store.dir(args.id))
        print(f"{'intact' if ok else 'BROKEN'}: {n} events" + (f"; {problem}" if problem else ""))
        return 0 if ok else 1
    for inv in store.list():
        print(f"{inv.id}  {inv.status.value:18} {inv.source}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())


def serve() -> None:
    import uvicorn
    uvicorn.run("quantumguard_agent.service:app_from_env", factory=True,
                host=os.environ.get("QG_AGENT_HOST", "127.0.0.1"), port=int(os.environ.get("QG_AGENT_PORT", "8092")),
                log_level="info", access_log=True)
