"""Command line: qdaycheck scan | cbom | serve."""

from __future__ import annotations

import argparse
import json
import sys

from . import __version__

EPILOG = """\
examples:
  qdaycheck scan                         scan this machine, print a summary
  sudo qdaycheck scan -o web01.json      scan as root (exact sshd settings) and save JSON
  qdaycheck scan --root /mnt/rootfs      scan an unpacked filesystem without running anything
  qdaycheck scan --image debian@sha256:… scan a container image (needs podman or docker)
  qdaycheck cbom web01.json -o web01.cbom.json
  qdaycheck scan --probe-tls             also handshake with local TLS services
  qdaycheck scan --redact -o share.json  drop host name, key comments, cert names
  qdaycheck probe example.com:443        does this TLS server accept ML-KEM?
  qdaycheck serve scans/                 open the dashboard for every scan in scans/

score: 100 - 30 per high - 10 per medium - 3 per low finding (floor 0).
90+ is Ready, 60-89 Partial, below 60 Exposed. Info findings cost nothing.
"""


def _write_json(data: dict, path: str | None) -> None:
    text = json.dumps(data, indent=2, sort_keys=False) + "\n"
    if not path or path == "-":
        sys.stdout.write(text)
    else:
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(text)


def cmd_scan(args: argparse.Namespace) -> int:
    from . import scanner, terminal
    from .host import Host

    if args.image:
        from .image import ImageError, unpacked

        try:
            with unpacked(args.image, args.platform) as (root, info):
                report = scanner.scan(
                    Host(root=root, live=False), name_hint=args.name or args.image, image=info
                )
        except ImageError as exc:
            print(f"qdaycheck: {exc}", file=sys.stderr)
            return 2
    else:
        live = args.root in (None, "/") and not args.no_exec
        host = Host(root=args.root or "/", live=live)
        report = scanner.scan(host, name_hint=args.name, probe_tls=args.probe_tls)
    if args.redact:
        from .redact import redact

        report = redact(report)

    if args.json:
        _write_json(report, args.output or "-")
    else:
        if args.output:
            _write_json(report, args.output)
        print(
            terminal.render(
                report, color=None if not args.no_color else False, verbose=args.verbose
            )
        )
        if args.output:
            print(f"Saved {args.output}")
    if args.fail_under is not None and report["score"]["value"] < args.fail_under:
        return 1
    return 0


def cmd_probe(args: argparse.Namespace) -> int:
    from . import sshprobe
    from .tlsprobe import probe

    results = []
    for target in args.targets:
        if target.startswith("ssh://"):
            h, _, port = target[6:].rpartition(":")
            if not h or not port.isdigit():
                h, port = target[6:], "22"
            results.append(
                {
                    "protocol": "ssh",
                    **sshprobe.probe(h.strip("[]"), int(port), args.timeout).to_dict(),
                }
            )
            continue
        host, _, port = target.rpartition(":")
        if not host or not port.isdigit():
            host, port = target, "443"
        host = host.strip("[]")
        results.append(probe(host, int(port), server_name=args.sni, timeout=args.timeout).to_dict())
    if args.json:
        _write_json(results, "-")  # type: ignore[arg-type]
        return 0
    for r in results:
        where = f"{r['host']}:{r['port']}"
        if r.get("protocol") == "ssh":
            if not r["ssh"]:
                print(f"{where:<32} not SSH ({r['detail']})")
            else:
                pq = ", ".join(r["pq_offered"]) or "NO"
                first = " (preferred)" if r["pq_first"] else ""
                print(f"{where:<32} {r['banner']}  post-quantum: {pq}{first}")
            continue
        if not r["tls"]:
            print(f"{where:<32} not TLS ({r['detail']})")
        elif r["pq_supported"]:
            print(
                f"{where:<32} TLS {r['version']}  post-quantum: yes ({r['pq_group']})"
                f"  classical pick: {r['classical_group']}"
            )
        elif r["pq_supported"] is False:
            print(
                f"{where:<32} TLS {r['version'] or '?'}  post-quantum: NO"
                f"  classical pick: {r['classical_group']}"
            )
        else:
            print(f"{where:<32} TLS {r['version'] or '?'}  post-quantum: impossible (no TLS 1.3)")
    return 0


def cmd_cbom(args: argparse.Namespace) -> int:
    from .export.cbom import to_cbom

    with open(args.scan, encoding="utf-8") as fh:
        report = json.load(fh)
    _write_json(to_cbom(report), args.output)
    return 0


def cmd_serve(args: argparse.Namespace) -> int:
    from .server import serve

    serve(args.paths or ["."], host=args.host, port=args.port)
    return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="qdaycheck",
        description="Post-quantum crypto readiness for Linux and macOS hosts. Read-only.",
        epilog=EPILOG,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    p.add_argument("--version", action="version", version=f"qdaycheck {__version__}")
    sub = p.add_subparsers(dest="command", required=True)

    s = sub.add_parser(
        "scan",
        help="scan this machine, a filesystem, or a container image",
        epilog=EPILOG,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    s.add_argument("-o", "--output", help="write the JSON report to this file")
    s.add_argument("--json", action="store_true", help="print JSON instead of the summary")
    s.add_argument("--root", help="scan an unpacked filesystem at this path (no commands run)")
    s.add_argument("--image", help="scan a container image, ideally pinned as name@sha256:digest")
    s.add_argument("--platform", help="image platform, e.g. linux/amd64 (with --image)")
    s.add_argument("--name", help="host name to record in the report")
    s.add_argument(
        "--no-exec",
        action="store_true",
        help="never run commands (ssh -V, sshd -T, ...); read files only",
    )
    s.add_argument(
        "--probe-tls",
        action="store_true",
        help="handshake with TLS services listening on this machine to see if they accept ML-KEM",
    )
    s.add_argument(
        "--redact",
        action="store_true",
        help="replace the host name and drop key comments, home folder names and certificate "
        "names, for sharing scans",
    )
    s.add_argument(
        "--fail-under",
        type=int,
        metavar="SCORE",
        help="exit 1 if the score is below SCORE (for CI)",
    )
    s.add_argument(
        "-v", "--verbose", action="store_true", help="show info findings and full evidence"
    )
    s.add_argument("--no-color", action="store_true", help="plain output (NO_COLOR also works)")
    s.set_defaults(func=cmd_scan)

    pr = sub.add_parser(
        "probe", help="check whether TLS or SSH servers accept post-quantum key exchange"
    )
    pr.add_argument(
        "targets", nargs="+", help="host:port (TLS, port defaults to 443) or ssh://host[:port]"
    )
    pr.add_argument("--sni", help="server name to send (default: the host name)")
    pr.add_argument("--timeout", type=float, default=5.0)
    pr.add_argument("--json", action="store_true", help="print JSON")
    pr.set_defaults(func=cmd_probe)

    c = sub.add_parser("cbom", help="convert a scan report into a CycloneDX 1.6 CBOM")
    c.add_argument("scan", help="scan report JSON from `qdaycheck scan -o`")
    c.add_argument("-o", "--output", help="output file (default: stdout)")
    c.set_defaults(func=cmd_cbom)

    v = sub.add_parser("serve", help="open the local dashboard for one or more scan files")
    v.add_argument("paths", nargs="*", help="scan JSON files or folders of them (default: .)")
    v.add_argument("--port", type=int, default=8765)
    v.add_argument("--host", default="127.0.0.1", help="bind address (default 127.0.0.1)")
    v.set_defaults(func=cmd_serve)
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
