from pathlib import Path
import re
import unittest

ROOT = Path(__file__).resolve().parents[1]
STYLE_CSS = ROOT / "components/admin/web/style.css"

WCAG_AA_MIN_CONTRAST = 4.5
WCAG_NON_TEXT_MIN_CONTRAST = 3.0

ADMIN_FOCUS_BACKGROUNDS = ("#f6f7f4", "#ffffff")

TOKEN_SURFACE_PAIRS = {
    "--muted": ("#ffffff", "#fcfdfb", "#fafbf8", "#f6f7f4"),
    "--text-muted": ("#ffffff", "#f3f5f0", "#eef3e7", "#fafbf8", "#f6f7f4"),
    "--text-muted-strong": ("#ffffff", "#f6f7f4", "#f3f5f0"),
    "--badge-neutral-text": ("#f0f4eb", "#eef3e7"),
    "--badge-blue-text": ("#edf4fa",),
    "--badge-purple-text": ("#f2eff8",),
    "--pill-success-text": ("#edf4ed",),
    "--pill-muted-text": ("#f5f6f2",),
    "--preview-muted-text": ("#fffaf0",),
}

EXPLICIT_SURFACE_SELECTORS = (
    ":root",
    "dialog",
    "dialog.drawer",
    ".badge",
    ".badge.blue",
    ".badge.purple",
    ".pill",
    ".pill.muted",
    ".preview",
    '.platforms button[aria-pressed="true"]',
)

HEX_COLOR_RE = re.compile(r"#([0-9a-fA-F]{3}|[0-9a-fA-F]{6})\b")
VAR_RE = re.compile(r"var\(\s*(--[a-zA-Z0-9-]+)\s*\)")
FOCUS_SELECTOR_RE = re.compile(r":focus(?:-visible)?(?![a-zA-Z0-9_-])")


def strip_comments(css: str) -> str:
    return re.sub(r"/\*.*?\*/", "", css, flags=re.DOTALL)


def hex_to_rgb(hex_color: str):
    value = hex_color.lstrip("#")
    if len(value) == 3:
        value = "".join(ch * 2 for ch in value)
    if len(value) != 6:
        raise ValueError(f"Unsupported hex color: {hex_color}")
    return tuple(int(value[i : i + 2], 16) for i in (0, 2, 4))


def relative_luminance(rgb) -> float:
    channels = []
    for channel in rgb:
        srgb = channel / 255.0
        if srgb <= 0.04045:
            channels.append(srgb / 12.92)
        else:
            channels.append(((srgb + 0.055) / 1.055) ** 2.4)
    return 0.2126 * channels[0] + 0.7152 * channels[1] + 0.0722 * channels[2]


def contrast_ratio(foreground: str, background: str) -> float:
    l1 = relative_luminance(hex_to_rgb(foreground))
    l2 = relative_luminance(hex_to_rgb(background))
    lighter, darker = max(l1, l2), min(l1, l2)
    return (lighter + 0.05) / (darker + 0.05)


def parse_declarations(body: str):
    declarations = {}
    for item in body.split(";"):
        if ":" not in item:
            continue
        prop, val = item.split(":", 1)
        prop = prop.strip().lower()
        val = val.strip()
        if prop:
            declarations[prop] = val
    return declarations


def parse_rules(css: str):
    cleaned = strip_comments(css)
    rules = []
    index = 0
    length = len(cleaned)

    while index < length:
        brace = cleaned.find("{", index)
        if brace == -1:
            break
        prelude = " ".join(cleaned[index:brace].split())
        depth = 1
        pos = brace + 1
        while pos < length and depth > 0:
            if cleaned[pos] == "{":
                depth += 1
            elif cleaned[pos] == "}":
                depth -= 1
            pos += 1
        block = cleaned[brace + 1 : pos - 1]
        if prelude.startswith("@"):
            rules.extend(parse_rules(block))
        else:
            rules.append((prelude, parse_declarations(block)))
        index = pos
    return rules


def extract_root_tokens(rules):
    tokens = {}
    for selector, declarations in rules:
        if selector == ":root":
            for prop, val in declarations.items():
                if prop.startswith("--"):
                    tokens[prop] = val
    return tokens


def resolve_hex_color(value: str, tokens):
    if not value:
        return None
    var_match = VAR_RE.search(value)
    if var_match:
        token_name = var_match.group(1)
        if token_name not in tokens:
            raise ValueError(f"Unknown CSS custom property: {token_name}")
        value = tokens[token_name]
    hex_match = HEX_COLOR_RE.search(value)
    if not hex_match:
        return None
    return "#" + hex_match.group(1).lower()


def find_contrast_violations(css: str, min_ratio: float = WCAG_AA_MIN_CONTRAST):
    rules = parse_rules(css)
    tokens = extract_root_tokens(rules)
    violations = []

    for selector, declarations in rules:
        if "color" not in declarations:
            continue
        fg_raw = declarations["color"]
        if fg_raw.lower() in {"inherit", "currentcolor", "transparent"}:
            continue
        fg_hex = resolve_hex_color(fg_raw, tokens)
        if fg_hex is None:
            continue

        bg_raw = declarations.get("background-color") or declarations.get("background")
        bg_hex = resolve_hex_color(bg_raw, tokens) if bg_raw else None
        effective_bg = bg_hex or "#ffffff"

        ratio = contrast_ratio(fg_hex, effective_bg)
        if ratio < min_ratio:
            violations.append((selector, fg_raw, fg_hex, effective_bg, ratio))

        # Raw text hex colors without an explicit dark surface background must
        # also meet contrast on #ffffff to prevent accidental low-contrast literals.
        if (
            VAR_RE.search(fg_raw) is None
            and bg_hex is None
            and contrast_ratio(fg_hex, "#ffffff") < min_ratio
        ):
            violations.append((selector, fg_raw, fg_hex, "#ffffff", ratio))

    return violations


def find_focus_outline_contrast_violations(
    css: str,
    backgrounds,
    min_ratio: float = WCAG_NON_TEXT_MIN_CONTRAST,
):
    rules = parse_rules(css)
    tokens = extract_root_tokens(rules)
    violations = []

    for selector, declarations in rules:
        if not FOCUS_SELECTOR_RE.search(selector):
            continue
        outline_raw = declarations.get("outline-color") or declarations.get("outline")
        if not outline_raw:
            continue
        if outline_raw.lower() in {"none", "0", "inherit", "currentcolor", "transparent"}:
            continue
        outline_hex = resolve_hex_color(outline_raw, tokens)
        if outline_hex is None:
            continue

        for bg in backgrounds:
            bg_hex = resolve_hex_color(bg, tokens) or bg
            ratio = contrast_ratio(outline_hex, bg_hex)
            if ratio < min_ratio:
                violations.append((selector, outline_raw, outline_hex, bg_hex, ratio))

    return violations


class AdminContrastTest(unittest.TestCase):
    def setUp(self):
        self.css = STYLE_CSS.read_text(encoding="utf-8")
        self.rules = parse_rules(self.css)
        self.tokens = extract_root_tokens(self.rules)

    def test_root_semantic_text_tokens_meet_wcag_aa_on_documented_surfaces(self):
        for token, backgrounds in TOKEN_SURFACE_PAIRS.items():
            self.assertIn(token, self.tokens, f"Missing :root token {token}")
            fg = resolve_hex_color(self.tokens[token], self.tokens)
            self.assertIsNotNone(fg, f"Token {token} must resolve to a hex color")
            for bg in backgrounds:
                with self.subTest(token=token, fg=fg, bg=bg):
                    ratio = contrast_ratio(fg, bg)
                    self.assertGreaterEqual(
                        ratio,
                        WCAG_AA_MIN_CONTRAST,
                        f"{token} ({fg}) on {bg} has contrast {ratio:.2f}:1 (< {WCAG_AA_MIN_CONTRAST}:1)",
                    )

    def test_surface_selectors_declare_explicit_backgrounds(self):
        rules_by_selector = {}
        for selector, declarations in self.rules:
            rules_by_selector.setdefault(selector, {}).update(declarations)

        for selector in EXPLICIT_SURFACE_SELECTORS:
            with self.subTest(selector=selector):
                declarations = rules_by_selector.get(selector, {})
                bg_raw = declarations.get("background-color") or declarations.get("background")
                bg_hex = resolve_hex_color(bg_raw, self.tokens) if bg_raw else None
                self.assertIsNotNone(
                    bg_hex,
                    f"Selector '{selector}' must declare an explicit surface background to prevent WCAG F24",
                )

    def test_stylesheet_has_no_low_contrast_text_declarations(self):
        violations = find_contrast_violations(self.css)
        self.assertEqual(
            violations,
            [],
            "Found text color declarations below 4.5:1 contrast:\n"
            + "\n".join(
                f"  {sel}: color {raw} ({fg}) on {bg} = {ratio:.2f}:1"
                for sel, raw, fg, bg, ratio in violations
            ),
        )

    def test_pressed_platform_toggle_meets_non_text_and_text_contrast(self):
        rules_by_selector = {}
        for selector, declarations in self.rules:
            rules_by_selector.setdefault(selector, {}).update(declarations)

        dialog_decls = rules_by_selector.get("dialog", {})
        dialog_bg_raw = dialog_decls.get("background-color") or dialog_decls.get("background")
        dialog_bg = resolve_hex_color(dialog_bg_raw, self.tokens)
        self.assertIsNotNone(dialog_bg, "dialog must declare an explicit background color")

        pressed_selector = '.platforms button[aria-pressed="true"]'
        pressed_decls = rules_by_selector.get(pressed_selector, {})
        fill_raw = pressed_decls.get("background-color") or pressed_decls.get("background")
        border_raw = pressed_decls.get("border-color")
        text_raw = pressed_decls.get("color")

        fill_hex = resolve_hex_color(fill_raw, self.tokens)
        border_hex = resolve_hex_color(border_raw, self.tokens)
        text_hex = resolve_hex_color(text_raw, self.tokens)

        self.assertEqual(resolve_hex_color("var(--accent)", self.tokens), "#2d654d")
        self.assertIsNotNone(fill_hex, f"{pressed_selector} must resolve background to hex")
        self.assertIsNotNone(border_hex, f"{pressed_selector} must resolve border-color to hex")
        self.assertIsNotNone(text_hex, f"{pressed_selector} must resolve color to hex")

        fill_ratio = contrast_ratio(fill_hex, dialog_bg)
        border_ratio = contrast_ratio(border_hex, dialog_bg)
        text_ratio = contrast_ratio(text_hex, fill_hex)

        self.assertGreaterEqual(
            fill_ratio,
            WCAG_NON_TEXT_MIN_CONTRAST,
            f"{pressed_selector} fill ({fill_hex}) on dialog ({dialog_bg}) = {fill_ratio:.2f}:1 (< {WCAG_NON_TEXT_MIN_CONTRAST}:1)",
        )
        self.assertGreaterEqual(
            border_ratio,
            WCAG_NON_TEXT_MIN_CONTRAST,
            f"{pressed_selector} border ({border_hex}) on dialog ({dialog_bg}) = {border_ratio:.2f}:1 (< {WCAG_NON_TEXT_MIN_CONTRAST}:1)",
        )
        self.assertGreaterEqual(
            text_ratio,
            WCAG_AA_MIN_CONTRAST,
            f"{pressed_selector} text ({text_hex}) on fill ({fill_hex}) = {text_ratio:.2f}:1 (< {WCAG_AA_MIN_CONTRAST}:1)",
        )

        hover_selector = '.platforms button[aria-pressed="true"]:hover'
        hover_decls = rules_by_selector.get(hover_selector, {})
        hover_fill_raw = hover_decls.get("background-color") or hover_decls.get("background")
        hover_fill_hex = resolve_hex_color(hover_fill_raw, self.tokens) if hover_fill_raw else fill_hex
        self.assertGreaterEqual(
            contrast_ratio(hover_fill_hex, dialog_bg),
            WCAG_NON_TEXT_MIN_CONTRAST,
            f"{hover_selector} fill ({hover_fill_hex}) on dialog ({dialog_bg}) drops below {WCAG_NON_TEXT_MIN_CONTRAST}:1",
        )
        self.assertGreaterEqual(
            contrast_ratio(text_hex, hover_fill_hex),
            WCAG_AA_MIN_CONTRAST,
            f"{hover_selector} text ({text_hex}) on hover fill ({hover_fill_hex}) drops below {WCAG_AA_MIN_CONTRAST}:1",
        )

    def test_validator_rejects_deliberately_light_hex_color(self):
        bad_css = self.css + "\n.regression-sample { color: #969d8c; }\n"
        violations = find_contrast_violations(bad_css)
        self.assertTrue(
            any(sel == ".regression-sample" for sel, *_ in violations),
            "Expected validator to fail on deliberately light hex color #969d8c",
        )

    def test_focus_outlines_meet_wcag_non_text_contrast(self):
        self.assertIn("--focus-ring", self.tokens, "Missing :root token --focus-ring")
        self.assertNotIn("#76a9dd", self.css.lower())
        violations = find_focus_outline_contrast_violations(
            self.css, ADMIN_FOCUS_BACKGROUNDS
        )
        self.assertEqual(
            violations,
            [],
            "Found focus outline declarations below 3:1 contrast:\n"
            + "\n".join(
                f"  {sel}: outline {raw} ({fg}) on {bg} = {ratio:.2f}:1"
                for sel, raw, fg, bg, ratio in violations
            ),
        )
        skip_rules = [
            declarations
            for selector, declarations in self.rules
            if ".skip-link:focus" in selector
        ]
        self.assertTrue(skip_rules, "Expected .skip-link focus rule in admin style.css")
        for declarations in skip_rules:
            self.assertEqual(declarations.get("outline"), "3px solid var(--focus-ring)")
            self.assertEqual(declarations.get("outline-offset"), "3px")

    def test_focus_outline_validator_rejects_low_contrast_hex(self):
        bad_css = (
            self.css
            + "\n.skip-link:focus, .skip-link:focus-visible { outline: 3px solid #76a9dd; }\n"
        )
        violations = find_focus_outline_contrast_violations(
            bad_css, ADMIN_FOCUS_BACKGROUNDS
        )
        self.assertTrue(
            any(fg == "#76a9dd" for _, _, fg, _, _ in violations),
            "Expected focus outline validator to reject low-contrast #76a9dd",
        )

    def test_drawer_footer_scroll_padding_and_background(self):
        rules_by_selector = {}
        for selector, declarations in self.rules:
            rules_by_selector.setdefault(selector, {}).update(declarations)

        drawer_decls = rules_by_selector.get("dialog.drawer", {})
        drawer_bg_raw = drawer_decls.get("background-color") or drawer_decls.get("background")
        self.assertEqual(
            resolve_hex_color(drawer_bg_raw, self.tokens),
            "#fff",
            "dialog.drawer must keep an explicit #fff background",
        )

        has_footer_decls = rules_by_selector.get("dialog.drawer.has-footer", {})
        scroll_padding = has_footer_decls.get("scroll-padding-bottom", "")
        self.assertIn(
            "--drawer-footer-height",
            scroll_padding,
            "dialog.drawer.has-footer must declare scroll-padding-bottom referencing --drawer-footer-height",
        )
        self.assertIn(
            "calc(",
            scroll_padding,
            "dialog.drawer.has-footer scroll-padding-bottom must include a focus ring buffer via calc()",
        )

        footer_decls = rules_by_selector.get(".drawer-footer", {})
        self.assertEqual(
            footer_decls.get("flex-wrap"),
            "wrap",
            ".drawer-footer must declare flex-wrap: wrap so buttons wrap cleanly at narrow viewports",
        )


if __name__ == "__main__":
    unittest.main()
