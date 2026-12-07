"""Native Hermes v0.23+ registration for Android Runtime tools and Skill."""

from pathlib import Path

from .schemas import TOOL_SCHEMAS
from .tools import HANDLERS


def register(ctx):
    """Register only fixed-purpose tools; no shell or arbitrary Frida entry point."""
    for name, schema in TOOL_SCHEMAS.items():
        ctx.register_tool(
            name=name,
            toolset="android_runtime",
            schema=schema,
            handler=HANDLERS[name],
            description=schema["description"],
        )
    skill_path = Path(__file__).resolve().parent / "skills" / "android-runtime-testing" / "SKILL.md"
    ctx.register_skill("android-runtime-testing", skill_path)
    webview_skill_path = Path(__file__).resolve().parent / "skills" / "android-webview-security-testing" / "SKILL.md"
    ctx.register_skill("android-webview-security-testing", webview_skill_path)
