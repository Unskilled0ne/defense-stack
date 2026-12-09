#!/usr/bin/env python3
"""End-to-end proof: triage a compromised image (every planted technique must be found)
and pristine images (nothing at high or critical may be reported).

Images are exported to plain directories and examined offline, exactly as cinder would
examine a mounted disk image. Nothing inside them is executed.
"""

from __future__ import annotations

import json
import pathlib
import subprocess
import sys
import tempfile

import yaml

HERE = pathlib.Path(__file__).resolve().parent
TAG = "cinder-e2e-compromised:latest"
ORDER = ("critical", "high", "medium", "low", "info")


def sh(*cmd, **kw):
    return subprocess.run(cmd, check=True, **kw)


def export(image: str, dest: pathlib.Path) -> None:
    cid = sh("docker", "create", image, "/bin/true", capture_output=True, text=True).stdout.strip()
    try:
        exported = subprocess.Popen(["docker", "export", cid], stdout=subprocess.PIPE)
        sh("tar", "-xpf", "-", "--no-same-owner", "--exclude=dev/*", "-C", str(dest), stdin=exported.stdout)
        if exported.wait() != 0:
            sys.exit(f"docker export failed for {image}")
    finally:
        subprocess.run(["docker", "rm", "-f", cid], capture_output=True, check=False)


def triage(root: pathlib.Path, out: pathlib.Path) -> dict:
    sh(
        sys.executable,
        "-m",
        "cinder",
        "triage",
        "--root",
        str(root),
        "-o",
        str(out),
        "--case",
        "e2e",
        stdout=subprocess.DEVNULL,
    )
    sh(sys.executable, "-m", "cinder", "verify", str(out / "evidence.tar.gz"), stdout=subprocess.DEVNULL)
    return json.loads((out / "findings.json").read_text())


def main() -> int:
    spec = yaml.safe_load((HERE / "expected.yaml").read_text())
    failures = 0
    with tempfile.TemporaryDirectory(prefix="cinder-e2e-") as tmp:
        tmp = pathlib.Path(tmp)
        sh(
            "docker",
            "build",
            "-q",
            "-t",
            TAG,
            "-f",
            str(HERE / "compromised.Dockerfile"),
            str(HERE),
            stdout=subprocess.DEVNULL,
        )
        (tmp / "compromised").mkdir()
        export(TAG, tmp / "compromised")
        report = triage(tmp / "compromised", tmp / "out-compromised")
        found = report["findings"]
        for want in spec["compromised"]:
            hits = [
                f
                for f in found
                if f["rule"] == want["rule"]
                and f.get("path") == want["path"]
                and f["severity"] == want["severity"]
                and ("technique" not in want or want["technique"] in f["techniques"])
            ]
            ok = bool(hits)
            failures += not ok
            print(f"{'PASS' if ok else 'FAIL'}  {want['rule']:9} {want['severity']:8} {want['path']}")
        timeline = (tmp / "out-compromised" / "timeline.csv").read_text()
        ok = "2026-11-28T03:04:12Z" in timeline or "ssh-accepted" in timeline
        failures += not ok
        print(f"{'PASS' if ok else 'FAIL'}  timeline carries the intrusion (successful login event present)")
        bundle = tmp / "out-compromised" / "evidence.tar.gz"
        ok = (
            b"$y$"
            not in subprocess.run(["tar", "-xzOf", str(bundle), "artifacts/etc/shadow"], capture_output=True).stdout
        )
        failures += not ok
        print(f"{'PASS' if ok else 'FAIL'}  password hashes redacted in the evidence bundle")

        limit = ORDER.index(spec["clean_max_severity"])
        for image in spec["clean_images"]:
            name = image.split("@")[0].replace(":", "-").replace("/", "-")
            (tmp / name).mkdir()
            sh("docker", "pull", "-q", image, stdout=subprocess.DEVNULL)
            export(image, tmp / name)
            bad = [f for f in triage(tmp / name, tmp / f"out-{name}")["findings"] if ORDER.index(f["severity"]) < limit]
            failures += bool(bad)
            print(
                f"{'PASS' if not bad else 'FAIL'}  clean {image.split('@')[0]}: {len(bad)} findings above {spec['clean_max_severity']}"
            )
            for f in bad:
                print(f"        {f['severity']} {f['rule']} {f.get('path')} {f.get('evidence', '')}")
    total = len(spec["compromised"]) + 2 + len(spec["clean_images"])
    print(f"\n{total - failures}/{total} checks passed")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
