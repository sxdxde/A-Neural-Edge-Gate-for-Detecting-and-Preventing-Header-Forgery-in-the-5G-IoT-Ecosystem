import importlib
bad = []
for m in ("numpy", "pandas", "sklearn", "scipy", "torch", "xgboost", "einops"):
    try:
        importlib.import_module(m)
    except Exception as e:
        bad.append((m, str(e)[:80]))
print("all imports ok" if not bad else f"MISSING: {bad}")
import sys, pathlib
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / "bi"))
try:
    import x_ext  # noqa: F401
    print("repo modules ok")
except Exception as e:
    print("repo import failed:", repr(e)[:200])
