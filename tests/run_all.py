"""
전체 테스트: 벡터 재생성 → CLI 테스트 → JS 엔진 테스트 → HTML 빌드
실행: python tests/run_all.py   (Node.js 18+ 필요)
"""
import os
import sys

if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8")
import subprocess

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
env = dict(os.environ, PYTHONIOENCODING="utf-8")
steps = [
    ["node", "tests/gen_vectors_node.mjs"],
    [sys.executable, "tests/gen_vectors_py.py"],
    [sys.executable, "tests/gen_auto_cases.py"],
    [sys.executable, "tests/gen_extra_cases.py"],
    [sys.executable, "tests/test_cli.py"],
    ["node", "tests/test_web.mjs"],
    [sys.executable, "tests/test_extra_cli.py"],
    ["node", "tests/test_extra_web.mjs"],
    [sys.executable, "web/build.py"],
]
for cmd in steps:
    print(">", " ".join(os.path.basename(c) if i == 0 else c for i, c in enumerate(cmd)), flush=True)
    r = subprocess.run(cmd, cwd=ROOT, env=env)
    if r.returncode:
        sys.exit(r.returncode)
print("모든 테스트 통과")
