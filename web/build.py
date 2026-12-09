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
import base64

# 오프라인 단일 파일이라 글꼴(SIL OFL)을 data URI로 넣는다. Latin은 부분집합이고, Do Hyeon은 화면 문구에 쓰인
# 한글만 담은 부분집합(제목·탭·버튼·라벨용)이다. 본문과 결과의 한글은 시스템 글꼴을 쓴다.
FONTS = [("Sofia Sans Condensed", "sofia-sans-condensed-latin.woff2", "100 1000"),
         ("Martian Mono", "martian-mono-latin.woff2", "100 800"),
         ("Do Hyeon", "do-hyeon-ui-subset.woff2", "400")]
faces = []
for family, fname, weight in FONTS:
    b64 = base64.b64encode(open(os.path.join(HERE, "fonts", fname), "rb").read()).decode()
    faces.append('@font-face { font-family: "%s"; font-style: normal; font-weight: %s; font-display: swap; '
                 'src: url(data:font/woff2;base64,%s) format("woff2"); '
                 '%s }'
                 % (family, weight, b64, "" if family == "Do Hyeon" else
                    "unicode-range: U+0000-00FF, U+0131, U+0152-0153, U+02BB-02BC, U+02C6, U+02DA, U+02DC, U+2000-206F, U+20AC, U+2122, U+2212;"))
tpl = tpl.replace("/*__FONTS__*/", "\n  ".join(faces))
import re
version = re.search(r'^version = "([^"]+)"', open(os.path.join(HERE, "..", "pyproject.toml"), encoding="utf-8").read(), re.M).group(1)
out = tpl.replace("/*__CORE__*/", core).replace("__VERSION__", version)
with open(os.path.join(HERE, "decrypt.html"), "w", encoding="utf-8", newline="\n") as f:
    f.write(out)
print(f"decrypt.html built ({len(out.encode()) // 1024} KB)")
