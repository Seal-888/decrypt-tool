---
name: Decrypt Tool
description: 오프라인 단일 파일 복호화 도구. 제트기 시대 항공권 쿠폰북을 입힌 작업 화면.
colors:
  carrier-navy: "#0D1B3D"
  navy-hover: "#1B2C55"
  navy-rule: "#33446E"
  jet-red: "#D7262D"
  jet-red-deep: "#B71D24"
  carbon-purple: "#4B2E83"
  carbon-stock: "#E6DEF5"
  carbon-ink: "#2B1C52"
  carbon-line: "#C9BBE6"
  stock-white: "#F2F2F0"
  coupon-white: "#FFFFFF"
  ink: "#1A1F2B"
  muted: "#4A5368"
  rule: "#C3C8D4"
  field-line: "#9AA3B8"
  header-sub: "#C9D0E0"
  tab-idle: "#DDE2EE"
  validated-green: "#1C6B3A"
  ok-bg: "#E6F2EA"
  err-bg: "#FBEAEA"
typography:
  wordmark:
    fontFamily: "Sofia Sans Condensed, Arial Narrow, Malgun Gothic, sans-serif"
    fontSize: "28px"
    fontWeight: 800
    lineHeight: 1
    letterSpacing: "0.06em"
  stamp:
    fontFamily: "Sofia Sans Condensed, Arial Narrow, Malgun Gothic, sans-serif"
    fontSize: "20px"
    fontWeight: 800
    lineHeight: 1.1
    letterSpacing: "0.16em"
  readout-label:
    fontFamily: "Sofia Sans Condensed, Arial Narrow, Malgun Gothic, sans-serif"
    fontSize: "14px"
    fontWeight: 800
    lineHeight: 1
    letterSpacing: "0.1em"
  wordmark-compact:
    fontFamily: "Sofia Sans Condensed, Arial Narrow, Malgun Gothic, sans-serif"
    fontSize: "24px"
    fontWeight: 800
    lineHeight: 1
    letterSpacing: "0.06em"
  action:
    fontFamily: "Do Hyeon, Malgun Gothic, Apple SD Gothic Neo, sans-serif"
    fontSize: "21px"
    fontWeight: 400
    lineHeight: 1.3
    letterSpacing: "0.04em"
  headline:
    fontFamily: "Do Hyeon, Malgun Gothic, Apple SD Gothic Neo, sans-serif"
    fontSize: "20px"
    fontWeight: 400
    lineHeight: 1.3
  title:
    fontFamily: "Do Hyeon, Malgun Gothic, Apple SD Gothic Neo, sans-serif"
    fontSize: "16px"
    fontWeight: 400
    lineHeight: 1.3
  label:
    fontFamily: "Do Hyeon, Malgun Gothic, Apple SD Gothic Neo, sans-serif"
    fontSize: "15px"
    fontWeight: 400
    lineHeight: 1.35
  body:
    fontFamily: "Malgun Gothic, Apple SD Gothic Neo, Noto Sans KR, system-ui, sans-serif"
    fontSize: "14px"
    fontWeight: 400
    lineHeight: 1.55
  numeral:
    fontFamily: "Martian Mono, ui-monospace, Consolas, D2Coding, monospace"
    fontSize: "38px"
    fontWeight: 400
    lineHeight: 1
    letterSpacing: "0.08em"
    fontFeature: "tnum"
  data:
    fontFamily: "Martian Mono, ui-monospace, Consolas, D2Coding, monospace"
    fontSize: "12.5px"
    fontWeight: 400
    lineHeight: 1.6
    letterSpacing: "-0.01em"
  hexdump:
    fontFamily: "ui-monospace, Consolas, D2Coding, monospace"
    fontSize: "11px"
    fontWeight: 400
    lineHeight: 1.6
    letterSpacing: "0em"
rounded:
  r: "3px"
  surface: "4px"
spacing:
  s1: "4px"
  s2: "8px"
  s3: "12px"
  s4: "16px"
  s5: "24px"
  s6: "32px"
components:
  button-primary:
    backgroundColor: "{colors.jet-red}"
    textColor: "{colors.coupon-white}"
    typography: "{typography.action}"
    rounded: "{rounded.r}"
    padding: "10px 28px"
  button-primary-hover:
    backgroundColor: "{colors.jet-red-deep}"
  button-secondary:
    backgroundColor: "{colors.coupon-white}"
    textColor: "{colors.carrier-navy}"
    typography: "{typography.label}"
    rounded: "{rounded.r}"
    padding: "8px 14px"
  button-secondary-hover:
    backgroundColor: "{colors.carrier-navy}"
    textColor: "{colors.coupon-white}"
  tab-plate:
    backgroundColor: "{colors.carrier-navy}"
    textColor: "{colors.tab-idle}"
    typography: "{typography.title}"
    padding: "9px 18px 8px"
  tab-plate-active:
    backgroundColor: "{colors.coupon-white}"
    textColor: "{colors.carrier-navy}"
  input-field:
    backgroundColor: "{colors.coupon-white}"
    textColor: "{colors.ink}"
    rounded: "{rounded.r}"
    padding: "8px 10px"
  coupon:
    backgroundColor: "{colors.coupon-white}"
    rounded: "{rounded.surface}"
    padding: "0 24px"
  coupon-head:
    backgroundColor: "{colors.carrier-navy}"
    textColor: "{colors.coupon-white}"
    typography: "{typography.headline}"
    padding: "10px 24px"
  carbon-output:
    backgroundColor: "{colors.carbon-stock}"
    textColor: "{colors.carbon-ink}"
    typography: "{typography.data}"
    rounded: "{rounded.r}"
  progress-bar:
    backgroundColor: "{colors.carbon-stock}"
    textColor: "{colors.carbon-purple}"
    height: "4px"
  table-head:
    backgroundColor: "{colors.carrier-navy}"
    textColor: "{colors.coupon-white}"
    typography: "{typography.label}"
    padding: "7px 10px"
---

# 디자인 시스템: Decrypt Tool

## 개요

**방향: "제트기 시대 항공권 쿠폰북"**

복호화 한 번이 항공권 한 장입니다. 왼쪽의 설정 칸은 여정 쿠폰이고, 오른쪽 결과 칸은 실제로 일어난 일을 도장으로 찍은 먹지 사본입니다. 남색이 틀을 잡고, 빨강은 실행 버튼과 실패에만 쓰며, 도구가 알려주는 숫자와 바이트는 모두 먹지 보라로 찍습니다. 종이는 평평하게 인쇄된 느낌입니다. 남색 가는 선과 반원 홈이 뚫린 점선 절취선을 쓰고, 그림자는 쓰지 않습니다.

밀도는 홍보 페이지가 아니라 업무용 양식 수준입니다. 입력값마다 길이·형식·실패 이유를 바로 옆에 보여주고, 결과 칸은 화면에 고정해 도장이 늘 보이게 합니다.

**핵심 특징**
- 남색 머리글과 4px 빨간 띠, 위쪽 모서리를 깎은 탭.
- 바탕(스톡 화이트) 위 흰 쿠폰, 1.5px 남색 테두리, 첫 묶음 제목은 남색 머리띠.
- 묶음 사이와 결과 위에 16px 반원 홈이 있는 점선 절취선.
- 바이트 수(먹지 숫자) 옆 상태 도장: VALIDATED / DECRYPTED / ESTIMATED / UNVERIFIED / VOID.
- 결과는 라벤더 먹지 위에 찍음.

## 색

남색 틀, 흰 종이, 빨강 하나, 먹지 보라 하나. 나머지는 중립 잉크와 선입니다.

### 주색
- **캐리어 남색**(carrier-navy): 머리글, 쿠폰 테두리와 머리띠, 표 머리, 절취선, 라벨·소제목, 눌린 세그먼트, 보조 버튼 hover 배경.

### 보조색
- **제트 레드**(jet-red): 복호화 버튼, 머리글 띠, "///" 표시, VOID 도장, 탭 포커스 테두리, 자동 탐색 중 "탐색 중단" 버튼의 글자. hover는 jet-red-deep이고, 이 색은 오류 글자색으로도 씁니다.

### 3차색
- **먹지 보라**(carbon-purple): 숫자와 데이터. 바이트 수, 후보 점수, 인코딩 선택, 커서, 입력 포커스 테두리, ESTIMATED 도장, 진행 막대.
- **먹지 바탕·잉크·선**(carbon-stock, carbon-ink, carbon-line): 결과 칸과 유도된 값 칸, 텍스트 선택 색.

### 중립색
- **스톡 화이트**(stock-white): 페이지 바탕, 홈 안쪽, 안내 상자, 비활성 입력, 일반 후보 머리.
- **쿠폰 화이트**(coupon-white): 쿠폰·결과 칸 바탕, 입력 칸, 활성 탭.
- **잉크**(ink): 본문 글자. **뮤트**(muted): 힌트, 안내, 바닥글, 후보의 CLI 줄.
- **룰**(rule): 표 칸과 안쪽 구분선. **필드 라인**(field-line): 입력 칸 테두리.
- **헤더 보조·탭 기본**(header-sub, tab-idle): 남색 위의 밝은 글자 두 단계.
- **검증 초록**(validated-green): VALIDATED 도장과 정상 힌트에만.

### 규칙
**빨강 하나 규칙.** 빨강은 주 실행 버튼, 머리글 띠, "///" 표시, 탭 포커스, VOID, "탐색 중단"에만 씁니다. 빨간 버튼이 두 개 보이면 결함입니다.

**먹지 규칙.** 도구가 알려주는 숫자·바이트는 먹지 보라(라벤더 위에서는 먹지 잉크)로 찍습니다. 문장에는 쓰지 않습니다.

## 글꼴

- **디스플레이:** Sofia Sans Condensed(대체 Arial Narrow), 라틴 문자 전용. 워드마크, 도장, 단위 라벨, 바닥글 이름.
- **제목:** Do Hyeon, 화면 문구에 쓰인 한글만 담은 부분집합(대체 맑은 고딕). 탭, 버튼, 라벨, 소제목, 표 머리, 접기 제목.
- **본문:** 시스템 한글 글꼴(맑은 고딕 / Apple SD Gothic Neo / Noto Sans KR).
- **고정폭:** Martian Mono(라틴 부분집합)는 입력값·데이터·숫자에, 시스템 고정폭은 Hexdump에.

**성격:** 좁은 대문자 라틴은 항공사 도장 글씨처럼 보입니다. Do Hyeon은 한글 UI에 표지판 같은 무게를 주고, Martian Mono는 먹지에 눌린 숫자 역할을 합니다.

### 단계
- **워드마크**(800, 28px, 0.06em, 대문자 / 720px 이하 24px): "DECRYPT TOOL"에만.
- **실행 버튼**(Do Hyeon 400, 21px, 0.04em): 복호화·자동 탐색·탐색 중단.
- **소제목**(Do Hyeon 400, 20px, 1.3): 묶음·결과 제목. 앞에 빨간 "///".
- **탭**(Do Hyeon 400, 16px), 도움말 접기 제목 17px.
- **라벨**(Do Hyeon 400, 15px, 1.35): 입력 라벨, 일반 버튼, 세그먼트, 표 머리.
- **본문**(400, 14px, 1.55): 메시지와 안내. 힌트 13px.
- **숫자**(Martian Mono 400, 38px, 0.08em, 고정폭 숫자): 바이트 수.
- **데이터**(Martian Mono 400, 12.5px, -0.01em): 입력값과 결과. 후보 안에서는 11.5px.
- **Hexdump**(시스템 고정폭 11px/1.6, 자간 없음): Hexdump 보기에서 줄바꿈을 끕니다.

### 규칙
**부분집합 규칙.** Do Hyeon에는 화면 문구에 쓰인 한글만 들어 있습니다. 고정된 UI 문구에만 쓰고, 사용자가 입력하거나 결과에서 나온 한글은 시스템 글꼴로 씁니다. 그러지 않으면 글자 중간에 대체 글꼴이 섞입니다. 화면 문구에 새 글자가 생기면 부분집합을 다시 만들어야 합니다.

**Hexdump 규칙.** Hexdump는 Martian Mono의 넓은 폭과 자간 대신 시스템 고정폭 11px을 쓰고, 줄바꿈 없이 가로로 스크롤합니다. 16바이트 줄이 흐트러지지 않게 하기 위해서입니다.

## 배치

가운데 정렬 틀(최대 1240px, 좌우 24px / 720px 이하 16px)입니다. 1080px 미만은 한 열(쿠폰 → 결과 칸 → 도움말)입니다. 1080px 이상은 두 열로, 쿠폰 `1fr`과 결과 칸 `380~440px`입니다. 결과 칸은 위에서 16px 지점에 고정되고 두 행에 걸치며, 화면 높이 안에서 스스로 스크롤합니다. 간격은 4/8/12/16/24/32 단계이고, 묶음 안쪽 여백은 24px, 결과 칸은 16px입니다. 입력 격자는 3열이고 720px 이하에서 1열이 됩니다. 탭은 데스크톱에서 가로 스크롤, 720px 이하에서 두 줄로 접힙니다.

## 깊이

없습니다. 평평한 종이입니다. 남색 가는 선, 남색 머리띠, 바탕 위의 흰 쿠폰, 바탕이 비쳐 보이는 반원 홈으로만 층을 나눕니다. box-shadow는 어디에도 쓰지 않습니다.

### 규칙
**인쇄된 종이 규칙.** 면은 선·절취선·종이 색으로 나누고, 그림자·흐림·그라데이션으로 나누지 않습니다.

## 모양

모서리는 거의 직각입니다(컨트롤 3px, 면 4px). 탭은 위쪽 두 모서리를 8px 깎고(clip-path), 720px 이하에서는 깎지 않는 대신 아래 테두리를 답니다. 절취선은 1.5px 남색 점선이고, 양 끝에 스톡 화이트 바탕에 1.5px 남색 테두리를 두른 16px 원이 걸립니다. 도장은 글자색 3px 테두리, 4px 모서리, -5도 기울임입니다. 면·버튼·세그먼트 테두리는 1.5px 남색, 입력 칸과 작은 버튼은 1px입니다.

## 구성 요소

### 버튼
- **모양:** 거의 직각(3px).
- **주 버튼:** 빨강 바탕, 흰 Do Hyeon 21px, 0.04em, 10px 28px. 실행 줄을 채웁니다. hover는 jet-red-deep.
- **탐색 중단:** 자동 탐색 중에는 주 버튼이 흰 바탕·빨간 글자의 "탐색 중단"으로 바뀝니다. 누르거나 Esc를 누르면 멈춥니다.
- **보조 버튼:** 흰 바탕, 1.5px 남색 테두리, 남색 Do Hyeon 15px, 8px 14px. hover는 남색 바탕·흰 글자로 반전. 작은 버튼은 3px 10px, 14px, 1px 테두리.
- **포커스:** 2px 먹지 보라 테두리, 2px 띄움. 비활성은 투명도 55%와 대기 커서.

### 세그먼트
- 1.5px 남색 틀, 룰 색 구분선. 눌린 칸은 남색 바탕·흰 글자. 결과 형식과 키 종류 선택에 씁니다.

### 입력 칸
- 흰 바탕, 1px 필드 라인 테두리, 3px 모서리, 8px 10px. 값은 Martian Mono 12.5px. hover 테두리는 navy-rule.
- **포커스:** 2px 먹지 보라 테두리, 테두리도 보라, 보라 커서.
- **인코딩 선택:** 폭 92px, Martian Mono 12px 보라.
- **힌트:** 13px 뮤트. 잘못된 값은 빨강, 맞는 값은 초록. 안내 상자는 스톡 화이트 바탕에 1px 룰 테두리.

### 탭
- 투명 바탕, navy-rule 테두리, 위 모서리를 깎은 판, tab-idle 글자. hover는 navy-hover 바탕·흰 글자. 활성 탭은 쿠폰 화이트 바탕·남색 글자로 쿠폰의 윗부분처럼 보입니다. 포커스는 안쪽 2px 빨간 테두리.

### 쿠폰(입력 칸 묶음)
- 흰 바탕, 1.5px 남색, 4px 모서리, 좌우 24px. 처음 보이는 묶음의 제목은 꽉 찬 남색 머리띠(흰 글자)가 되고, 이후 묶음은 절취선으로 나눕니다.
- RSA 키 칸은 토큰 탭에서 JWT의 RS·PS 서명을 확인할 때 제목과 라벨이 "RSA 공개키"로, ES 서명이면 "EC 공개키"로 바뀝니다.
- 결과 도구 아래에 "같은 설정의 CLI 명령" 칸(읽기 전용 mono 텍스트 영역, 오른쪽 위 "명령 복사" 작은 버튼)을 둡니다. 토큰·자동 탐색 탭에서는 숨깁니다.
- 1080px 미만 한 단 배치에서는 실행 뒤 상태 줄이 화면 위쪽 절반 밖에 있으면 그 위치로 스크롤합니다(동작 줄이기 설정이면 즉시 이동).
- IV만 틀린 것으로 보이는 CBC 결과는 상태 줄을 오류 색으로 쓰고 ESTIMATED 도장을 찍습니다.
- 파일을 끌어 올리는 동안 놓일 칸(암호문 또는 키)에 보라색 2px 점선 윤곽(offset 2px)을 표시합니다. 놓고 나면 상태 줄에 파일 이름과 크기를 알립니다.

### 결과 칸
- 쿠폰과 같은 면입니다. 위에서부터 실행 줄, 인쇄된 상태 줄(위아래 남색 가는 선, 바탕 없음, 오류는 빨간 글자), 진행 막대(자동 탐색 중에만), 절취선, 결과 영역 순서입니다.

### 진행 막대
- 상태 줄 바로 아래 4px 높이, 먹지 바탕 위 먹지 보라 막대. 자동 탐색 중에만 보이고, 시도한 조합 수를 상태 줄에 "조합 N / 전체"로 함께 적습니다.

### 바이트 수와 도장(대표 요소)
- 먹지 숫자 바이트 수, Sofia Sans 단위 라벨(BYTES)과 뮤트 형식 줄, 오른쪽에 도장이 있습니다. 도장 종류는 다음과 같습니다.
  - **VALIDATED**(초록): 무결성 확인을 통과한 결과. 인증 태그, HMAC, Key Wrap, 토큰, JWT 서명 확인, 자동 탐색 점수 100.
  - **DECRYPTED**(남색): 복호화는 됐지만 이 방식에 무결성 확인이 없음.
  - **ESTIMATED**(보라 점선): 자동 탐색이 점수로 고른 추정.
  - **UNVERIFIED**(남색 점선): JWT 내용을 키 없이 보여줌(서명 미확인, alg none 포함).
  - **VOID**(빨강): 실제로 복호화·서명 확인을 시도해 실패했을 때만. 일괄 처리 실패 줄은 "VOID ×N". 입력 누락 같은 사전 오류에는 찍지 않습니다.
- 도장은 0.22초 동안 눌려 찍히고, 움직임 줄이기 설정에서는 애니메이션이 없습니다.

### 먹지 결과 칸
- 라벤더 바탕, carbon-line 테두리, carbon-ink 글자, 최소 높이 260px. 안내 문구는 더 진한 라벤더 잉크입니다. Hexdump 보기는 Hexdump 규칙을 따르고, JWT는 클레임을 들여쓴 JSON으로 보여줍니다.

### 후보 쿠폰
- 작은 흰 쿠폰, 1.5px 남색, 스톡 화이트 머리에 보라 Martian Mono 점수. 1순위 후보의 머리는 남색 바탕·흰 점수입니다.

## 해야 할 것과 하지 말 것

### 할 것
- 빨강은 주 실행 버튼, 머리글 띠, "///", 탭 포커스, VOID, 탐색 중단에만 씁니다.
- 알려주는 숫자는 모두 Martian Mono 먹지 보라, 고정폭 숫자로 찍습니다.
- 묶음은 간격이나 카드가 아니라 점선 절취선과 홈으로 나눕니다.
- 입력과 버튼 포커스는 보라를, 남색 위의 탭만 빨강을 씁니다.
- 모든 것을 파일 안에 넣습니다. 글꼴은 CSP `default-src 'none'` 아래 data URI로 넣고, 네트워크와 래스터 이미지는 쓰지 않습니다.

### 하지 말 것
- 그림자, 그라데이션, 흐림을 넣지 않습니다. 인쇄된 종이입니다.
- 실제 시도 전에 VOID를, 확인하지 않은 결과에 VALIDATED를 찍지 않습니다. 추정은 ESTIMATED, 서명 미확인은 UNVERIFIED입니다.
- 결과나 사용자 입력에서 나온 한글을 Do Hyeon으로 쓰지 않습니다. 부분집합에 글자가 없습니다.
- 한글에 Sofia Sans Condensed를 쓰지 않습니다. 라틴 도장 글씨 전용입니다.
