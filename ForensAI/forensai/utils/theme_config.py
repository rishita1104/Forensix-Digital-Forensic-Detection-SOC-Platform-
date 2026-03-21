def get_theme(mode: str = "dark") -> dict:
    """
    Returns a complete color dictionary for the given mode.
    mode: "dark" or "light"
    Usage in any page:
        from utils.theme_config import get_theme
        T = get_theme(st.session_state.get("theme","dark"))
    Then use T["bg"], T["card"], T["text"], T["accent"] etc.
    """
    if mode == "light":
        return {
            "mode":       "light",
            "bg":         "#f0f4f8",
            "card":       "#ffffff",
            "card2":      "#f8fafc",
            "border":     "#e2e8f0",
            "border2":    "#cbd5e1",
            "text":       "#0f172a",
            "text2":      "#334155",
            "text_mut":   "#64748b",
            "accent":     "#0891b2",
            "accent2":    "#06b6d4",
            "sidebar_bg": "#1e293b",
            "sidebar_txt":"#e2e8f0",
            # severity
            "critical":   "#dc2626",
            "high":       "#ea580c",
            "medium":     "#ca8a04",
            "low":        "#16a34a",
            "info":       "#2563eb",
            # severity backgrounds
            "critical_bg":"rgba(220,38,38,0.1)",
            "high_bg":    "rgba(234,88,12,0.1)",
            "medium_bg":  "rgba(202,138,4,0.1)",
            "low_bg":     "rgba(22,163,74,0.1)",
            "info_bg":    "rgba(37,99,235,0.1)",
            # gauge colors (same for both themes)
            "gauge_track":"#e2e8f0",
        }
    else:  # dark (default)
        return {
            "mode":       "dark",
            "bg":         "#0d1117",
            "card":       "#1a2332",
            "card2":      "#161f2e",
            "border":     "#2d3f55",
            "border2":    "#1e3048",
            "text":       "#e2e8f0",
            "text2":      "#cbd5e1",
            "text_mut":   "#64748b",
            "accent":     "#00e5cc",
            "accent2":    "#00bfa5",
            "sidebar_bg": "#0a0f1a",
            "sidebar_txt":"#e2e8f0",
            # severity
            "critical":   "#ef4444",
            "high":       "#f97316",
            "medium":     "#eab308",
            "low":        "#22c55e",
            "info":       "#3b82f6",
            # severity backgrounds
            "critical_bg":"rgba(239,68,68,0.12)",
            "high_bg":    "rgba(249,115,22,0.10)",
            "medium_bg":  "rgba(234,179,8,0.08)",
            "low_bg":     "rgba(34,197,94,0.08)",
            "info_bg":    "rgba(59,130,246,0.10)",
            # gauge colors
            "gauge_track":"#2d3f55",
        }


def inject_global_css(T: dict) -> str:
    """
    Returns a <style> block that themes ALL
    native Streamlit elements — buttons, inputs,
    selects, checkboxes, code blocks, metrics.
    Call via: st.markdown(inject_global_css(T),
                          unsafe_allow_html=True)
    """
    return f"""
    <style>
      /* ── Page + sidebar background ── */
      .stApp {{
        background-color: {T['bg']} !important;
      }}
      [data-testid="stSidebar"] {{
        background-color: {T['sidebar_bg']} !important;
      }}
      [data-testid="stSidebar"] * {{
        color: {T['sidebar_txt']} !important;
      }}

      /* ── Hide auto page nav ── */
      [data-testid="stSidebarNav"] {{
        display: none !important;
      }}

      /* ── Sidebar radio glow ── */
      [data-testid="stSidebar"] [role="radiogroup"] label {{
        opacity: 0.5;
        transition: all 0.2s;
        border-radius: 6px;
        padding: 4px 8px;
      }}
      [data-testid="stSidebar"] [role="radiogroup"]
        label:has(input:checked) {{
        opacity: 1.0 !important;
        box-shadow: 0 0 0 1px {T['accent']},
                    0 0 10px {T['accent']}44;
        background: {T['accent']}11 !important;
      }}

      /* ── All text ── */
      h1, h2, h3, h4, p, span, div, label {{
        color: {T['text']};
      }}

      /* ── Streamlit metric cards ── */
      [data-testid="stMetric"] {{
        background: {T['card']} !important;
        border: 1px solid {T['border']} !important;
        border-radius: 10px !important;
        padding: 12px !important;
      }}
      [data-testid="stMetricValue"] {{
        color: {T['accent']} !important;
      }}
      [data-testid="stMetricLabel"] {{
        color: {T['text_mut']} !important;
      }}

      /* ── Text inputs ── */
      [data-testid="stTextInput"] input,
      [data-testid="stTextArea"] textarea,
      [data-testid="stSelectbox"] select {{
        background: {T['card']} !important;
        color: {T['text']} !important;
        border: 1px solid {T['border']} !important;
        border-radius: 6px !important;
      }}

      /* ── Buttons ── */
      .stButton button {{
        background: {T['card']} !important;
        color: {T['accent']} !important;
        border: 1px solid {T['accent']} !important;
        border-radius: 6px !important;
        transition: all 0.2s !important;
      }}
      .stButton button:hover {{
        background: {T['accent']}18 !important;
      }}
      .stButton button[kind="primary"] {{
        background: {T['accent']} !important;
        color: {T['bg']} !important;
        font-weight: 600 !important;
      }}
      .stButton button[kind="primary"]:hover {{
        opacity: 0.88 !important;
      }}

      /* ── Checkboxes ── */
      [data-testid="stCheckbox"] label span {{
        color: {T['text']} !important;
      }}

      /* ── Code blocks ── */
      [data-testid="stCode"] {{
        background: {T['card2']} !important;
        border: 1px solid {T['border']} !important;
        border-radius: 8px !important;
      }}
      [data-testid="stCode"] code {{
        color: {T['accent']} !important;
      }}

      /* ── Expanders ── */
      [data-testid="stExpander"] {{
        background: {T['card']} !important;
        border: 1px solid {T['border']} !important;
        border-radius: 8px !important;
      }}

      /* ── Progress bar ── */
      [data-testid="stProgress"] > div > div {{
        background: {T['accent']} !important;
      }}

      /* ── Info / success / warning / error ── */
      [data-testid="stAlert"] {{
        border-radius: 8px !important;
      }}

      /* ── Divider ── */
      hr {{
        border-color: {T['border']} !important;
      }}

      /* ── Download button ── */
      .stDownloadButton button {{
        background: {T['card']} !important;
        color: {T['accent']} !important;
        border: 1px solid {T['accent']} !important;
        border-radius: 6px !important;
      }}

      /* ── Selectbox ── */
      [data-testid="stSelectbox"] > div > div {{
        background: {T['card']} !important;
        border: 1px solid {T['border']} !important;
        color: {T['text']} !important;
      }}

      /* ── Scrollbar ── */
      ::-webkit-scrollbar {{ width: 6px; }}
      ::-webkit-scrollbar-track {{
        background: {T['bg']};
      }}
      ::-webkit-scrollbar-thumb {{
        background: {T['border2']};
        border-radius: 3px;
      }}
    </style>
    """


def severity_color(T: dict, level: str) -> str:
    """Returns the text color hex for a severity level."""
    return {
        "CRITICAL": T["critical"],
        "HIGH":     T["high"],
        "MEDIUM":   T["medium"],
        "LOW":      T["low"],
        "INFO":     T["info"],
    }.get(level, T["text_mut"])


def severity_bg(T: dict, level: str) -> str:
    """Returns the background rgba for a severity level."""
    return {
        "CRITICAL": T["critical_bg"],
        "HIGH":     T["high_bg"],
        "MEDIUM":   T["medium_bg"],
        "LOW":      T["low_bg"],
        "INFO":     T["info_bg"],
    }.get(level, "transparent")
