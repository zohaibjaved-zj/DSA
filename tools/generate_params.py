"""Generate the bundled domain parameters: python tools/generate_params.py"""
import json, os, sys, time
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from dsa_core.params import generate_parameters, validate_parameters, verify_generation

t = time.time()
prm = generate_parameters(progress=print)
print("generated in %.1fs" % (time.time() - t))
assert validate_parameters(prm["p"], prm["q"], prm["g"], full=True)[0]
assert verify_generation(prm)
out = os.path.join(os.path.dirname(__file__), "..", "dsa_core", "default_params.json")
with open(out, "w") as f:
    json.dump({k: format(v, "x") for k, v in prm.items()}, f, indent=1)
print("saved", out)
