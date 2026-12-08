"""
template.html + decrypt-core.js → decrypt.html (오프라인 단일 파일)
실행: python web/build.py
"""
import os
import sys

if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8")

HERE = os.path.dirname(os.path.abspath(__file__))
tpl = open(os.path.join(HERE, "template.html"), encoding="utf-8").read()
core = open(os.path.join(HERE, "decrypt-core.js"), encoding="utf-8").read()
if "</script" in core.lower():
    raise SystemExit("decrypt-core.js 안에 '</script'가 있어 인라인할 수 없습니다.")
out = tpl.replace("/*__CORE__*/", core)
with open(os.path.join(HERE, "decrypt.html"), "w", encoding="utf-8", newline="\n") as f:
    f.write(out)
print(f"decrypt.html built ({len(out.encode()) // 1024} KB)")
