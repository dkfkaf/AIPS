"""One fixed, offline-only Rust invocation. No user-provided command or network mode."""
from hashlib import file_digest
import os
from pathlib import Path
import subprocess
from tempfile import TemporaryFile

from .events import read_run

ROOT = Path(__file__).resolve().parent.parent
RULES = ROOT / "rules/d1-review.json"


def analyze(path, rules=RULES):
    binary = next((p for p in (ROOT / "build-rust-work/target/release/miniips",
                               ROOT / "rust/target/release/miniips") if p.is_file()), None)
    if not binary:
        raise ValueError("Rust 릴리스 파일이 없습니다. JSONL 파일은 바로 열 수 있습니다.")
    prefix, source = [], str(path)
    if os.name == "nt":
        source = "/mnt/" + path.drive[0].lower() + path.as_posix()[2:]
        prefix = ["wsl.exe", "-d", "Ubuntu-24.04", "--cd", str(ROOT), "--exec"]
    args = [*prefix, "./" + binary.relative_to(ROOT).as_posix(), "--mode", "pcap",
            "--input", source, "--rules", rules.relative_to(ROOT).as_posix(), "--log", "-"]
    with TemporaryFile() as output:
        status = subprocess.run(args, cwd=ROOT, stdout=output, stderr=subprocess.PIPE,
                                creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0), timeout=900)
        if status.returncode:
            raise ValueError("오프라인 분석 실패. PCAP 형식과 WSL Ubuntu-24.04 실행 환경을 확인하세요.")
        output.seek(0)
        run = read_run(output)
    with rules.open("rb") as stream:
        run["rules_sha256"] = file_digest(stream, "sha256").hexdigest()
    return run
