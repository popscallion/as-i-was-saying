import re
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def test_wheel_ships_every_local_module():
    """Every top-level module the CLI imports must be in the wheel, or an installed copy fails on import."""
    listed = re.search(r'^packages\s*=\s*\[(.*?)\]', (ROOT / "pyproject.toml").read_text(), re.M | re.S)
    assert listed, "pyproject.toml has no [tool.hatch.build.targets.wheel] packages list"
    shipped = set(re.findall(r'"([^"]+\.py)"', listed.group(1)))
    local = {p.name for p in ROOT.glob("*.py")}
    imported = set()
    for name in shipped & local:
        for mod in re.findall(r'^\s*(?:from|import)\s+(\w+)', (ROOT / name).read_text(), re.M):
            if mod + ".py" in local:
                imported.add(mod + ".py")
    assert "as_i_was_saying.py" in shipped
    assert imported <= shipped, f"imported but not shipped: {sorted(imported - shipped)}"
