---
name: Decrypt Tool
description: Offline single-file decryption workbench, dressed as a jet-age airline ticket wallet.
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
    typography: "{typography.headline}"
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
  table-head:
    backgroundColor: "{colors.carrier-navy}"
    textColor: "{colors.coupon-white}"
    typography: "{typography.label}"
    padding: "7px 10px"
---

# Design System: Decrypt Tool

## Overview

**Creative North Star: "The Jet-Age Ticket Wallet"**

A decryption run is one ticket. The settings are the itinerary coupon on the left; the result is the carbon-copy stub on the right, stamped with what actually happened. Carrier navy frames the shell, jet red is spent on the one action and on failure, and carbon purple carries every number and byte the tool reports. Paper is flat and printed: hairline navy rules, dashed perforations with punched half-circle notches, no shadows.

Density is that of a working form, not a landing page. Every value shows its length, format, and failure reason beside it; the stub stays pinned so the stamp is always in view.

**Key Characteristics:**
- Navy header with a 4px jet-red livery stripe and clipped-corner tab plates.
- White coupon on stock-white ground, 1.5px navy border, navy head band on the first group.
- Dashed perforations with 16px half-circle notches between groups and above the result.
- State stamp (VALIDATED / DECRYPTED / ESTIMATED / VOID) beside a carbon-numeral byte count.
- Result printed on lavender carbon stock.

## Colors

Navy shell, white paper, one red, one carbon purple; everything else is neutral ink and rule.

### Primary
- **Carrier Navy** (carrier-navy): header, coupon border and head band, table heads, perforation lines, labels and section heads, active segment fill, secondary-button hover fill.

### Secondary
- **Jet Red** (jet-red): the decrypt button, the header livery stripe, the "///" section mark, the VOID stamp, and the tab focus outline. Deepens to jet-red-deep on hover; jet-red-deep is also the error-text color.

### Tertiary
- **Carbon Purple** (carbon-purple): numerals and data: the byte-count readout, candidate scores, encoding selects, caret, form focus outline, ESTIMATED stamp.
- **Carbon Stock / Ink / Line** (carbon-stock, carbon-ink, carbon-line): the output textarea and recovered-key field, plus text selection.

### Neutral
- **Stock White** (stock-white): page ground, notch fill, notes, disabled inputs, idle candidate heads.
- **Coupon White** (coupon-white): coupon and stub surfaces, inputs, active tab plate.
- **Ink** (ink): body text. **Muted** (muted): hints, notes, footer, candidate command lines.
- **Rule** (rule) for table cells and inner dividers; **Field Line** (field-line) for input borders.
- **Header Sub / Tab Idle** (header-sub, tab-idle): the two light text tones on navy.
- **Validated Green** (validated-green): the VALIDATED stamp and good hints only.

### Named Rules
**The One Red Rule.** Jet red marks the primary action, the livery stripe, the "///" mark, focus on tabs, and VOID. Nothing else is red; a second red button is a defect.

**The Carbon Rule.** Any number or byte the tool reports is printed in carbon purple (or carbon ink on lavender). Prose never is.

## Typography

**Display Font:** Sofia Sans Condensed (Arial Narrow fallback), Latin only: wordmark, stamps, readout unit labels, footer name.
**Headline Font:** Do Hyeon, Hangul UI-string subset (Malgun Gothic fallback): tabs, buttons, labels, section heads, table heads, summary.
**Body Font:** system Korean sans (Malgun Gothic / Apple SD Gothic Neo / Noto Sans KR).
**Mono Font:** Martian Mono (Latin subset) for inputs, data and numerals; system monospace for hexdump.

**Character:** Condensed uppercase Latin reads as printed carrier livery; Do Hyeon gives the Hangul UI a stamped, signage weight; Martian Mono is the carbon impact of the numbers.

### Hierarchy
- **Wordmark** (800, 28px, 0.06em, uppercase; 24px at <=720px): "DECRYPT TOOL" only.
- **Headline** (Do Hyeon 400, 20px, 1.3): group and result section heads, preceded by the red "///".
- **Title** (Do Hyeon 400, 16px): tab plates; 17px for the help summary.
- **Label** (Do Hyeon 400, 15px, 1.35): field labels, buttons (21px, 0.04em on the primary), segment buttons, table heads.
- **Body** (400, 14px, 1.55): messages and notes; hints 13px.
- **Numeral** (Martian Mono 400, 38px, 0.08em, tabular): readout byte count.
- **Data** (Martian Mono 400, 12.5px, -0.01em): input values and output; 11.5px in candidates.
- **Hexdump** (system monospace 11px/1.6, no tracking): output when the Hexdump view sets wrap=off.

### Named Rules
**The Subset Rule.** Do Hyeon ships only the Hangul glyphs the UI strings use. It is for fixed UI copy; any user- or result-derived Korean text is set in the system sans, or it renders in fallback mid-word.

**The Hexdump Rule.** Hexdump drops Martian Mono's width and tracking for a system monospace at 11px with wrap off and horizontal scroll, so 16-byte rows stay aligned.

## Layout

Centered wrap (max 1240px, 24px side padding; 16px at <=720px). Below 1080px the page is one column: coupon, stub, help. At >=1080px it becomes two columns, coupon `1fr` and stub `380-440px`; the stub is sticky (16px from top), spans both rows, and scrolls internally within the viewport. Spacing runs on a 4/8/12/16/24/32 scale; group padding is 24px, stub padding 16px. Form grids are three equal columns, collapsing to one at <=720px. Tabs scroll horizontally on desktop and wrap at <=720px.

## Elevation & Depth

None. The system is flat paper: depth comes from navy hairlines, the navy head band, white coupon on stock-white ground, and punched notches that show the ground through. No box-shadow anywhere.

### Named Rules
**The Printed Paper Rule.** Surfaces are separated by rules, perforations and stock color, never by shadow, blur or gradient.

## Shapes

Small, near-square corners (3px controls, 4px surfaces). Tab plates are clipped by an 8px chamfer on both top corners (clip-path), dropped at <=720px where tabs wrap and gain a bottom border. Perforations are 1.5px dashed navy lines with 16px circles of stock-white and a navy 1.5px ring centered on each edge. The stamp is a 3px currentColor border at 4px radius, rotated -5deg. Borders are 1.5px navy on surfaces, buttons and segments; 1px on inputs and small buttons.

## Components

### Buttons
- **Shape:** near-square (3px).
- **Primary:** jet red, white Do Hyeon 21px, 0.04em, 10px 28px; fills the run bar. Hover deepens to jet-red-deep.
- **Secondary:** white with a 1.5px navy border, navy Do Hyeon 15px, 8px 14px; hover inverts to navy fill and white text. Small variant 3px 10px, 14px, 1px border.
- **Focus:** 2px carbon-purple outline, 2px offset. Disabled at 55% opacity with a wait cursor.

### Segmented Control
- Navy 1.5px frame, rule-colored dividers; pressed segment is navy with white text. Used for output format and secret kind.

### Inputs / Fields
- **Style:** white, 1px field-line border, 3px radius, 8px 10px; values in Martian Mono 12.5px. Hover border navy-rule.
- **Focus:** 2px carbon-purple outline, border turns purple, purple caret.
- **Encoding select:** 92px, Martian Mono 12px in purple.
- **Hints:** 13px muted, red for bad, green for good. Notes sit on stock-white with a 1px rule border.

### Navigation (tab plates)
- Transparent plates with a navy-rule border, chamfered top corners, tab-idle text; hover navy-hover with white text. Active plate is coupon white with navy text, reading as the top of the coupon. Focus is a 2px red inset outline.

### Coupon (input surface)
- White, 1.5px navy, 4px radius, 24px side padding. The first visible group's head becomes a full-bleed navy band with white text; later groups are separated by perforations.

### Result Stub
- Same surface. Run bar on top, then the printed status line (navy hairlines above and below, no fill; red text for errors), then a perforation, then the result section.

### Readout and Stamp (signature)
- Carbon numeral byte count, a Sofia Sans unit label (BYTES) with a muted kind line, and the stamp pushed right. Stamps: VALIDATED green (integrity checked: auth tag, HMAC, token, or an auto-search score of 100), DECRYPTED navy (succeeded, not verified), ESTIMATED purple dashed (auto-search best guess without verification), VOID red (only after an actual decrypt attempt fails, including "VOID xN" for failed batch lines). The stamp presses in over 0.22s; reduced motion removes it.

### Carbon Output
- Lavender stock, carbon-line border, carbon-ink text, min-height 260px; placeholder in a darker lavender ink. Hexdump view follows the Hexdump Rule.

### Candidate Coupons
- Small white coupons, 1.5px navy, with a stock-white head strip carrying the score in purple Martian Mono. The best candidate's head is navy with white score.

## Do's and Don'ts

### Do:
- **Do** keep red to the primary action, livery stripe, "///" mark, tab focus and VOID.
- **Do** print every reported number in Martian Mono carbon purple, tabular.
- **Do** separate groups with the dashed perforation and notches, not with gaps or cards.
- **Do** use purple focus outlines on forms and buttons, red only on tabs over navy.
- **Do** keep everything inline: fonts as data URIs under CSP `default-src 'none'`, no network, no raster assets.

### Don't:
- **Don't** add shadows, gradients or blur; this is printed paper.
- **Don't** stamp VOID before a real decrypt attempt, or VALIDATED on an unverified result; ESTIMATED is the guess state.
- **Don't** set result-derived or user-typed Korean in Do Hyeon; the subset will not have the glyphs.
- **Don't** use Sofia Sans Condensed for Hangul; it is the Latin livery face only.
