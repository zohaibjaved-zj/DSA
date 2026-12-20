"""
CI helper: make Buildozer 1.6.0 ignore pre-release Android build-tools
(e.g. 38.0.0rc2, which cannot be installed) and pick the newest STABLE one.
Usage: python tools/patch_buildozer.py [path/to/buildozer/targets/android.py]
"""
import importlib.util
import sys

path = sys.argv[1] if len(sys.argv) > 1 else importlib.util.find_spec("buildozer.targets.android").origin
src = open(path).read()
old = "latest_v_build_tools = sorted(available_v_build_tools)[-1]"
new = "latest_v_build_tools = sorted(v for v in available_v_build_tools if not v.is_prerelease)[-1]"
if new in src:
    print("already patched")
elif old in src:
    open(path, "w").write(src.replace(old, new))
    print("patched", path)
else:
    sys.exit("ERROR: expected line not found - buildozer version changed?")