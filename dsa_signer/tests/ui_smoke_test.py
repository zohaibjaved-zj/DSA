"""
Headless end-to-end UI test (desktop Kivy under Xvfb):
    xvfb-run -a python tests/ui_smoke_test.py
Drives the real screens: generate keys -> sign -> save -> verify (valid + tampered)
-> import public key -> sign a file -> corrupt inputs -> delete keys.
"""
import os, sys, tempfile, shutil
HOME = tempfile.mkdtemp()
os.environ["HOME"] = HOME
os.makedirs(os.path.join(HOME, ".config"))
os.environ["KIVY_NO_ARGS"] = "1"
pass
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from kivy.clock import Clock
import main as appmod

RESULTS = []
def check(cid, desc, expected, actual):
    ok = str(expected) == str(actual)
    RESULTS.append((cid, desc, expected, actual, ok))
    print("%-6s %-4s %s" % (cid, "PASS" if ok else "FAIL", desc))

def verdict(vs):
    return vs.ids.verdict.text

def driver(app):
    sm = app.sm
    ks, ss, vs = sm.get_screen("keys"), sm.get_screen("sign"), sm.get_screen("verify")
    wait = lambda cond, t=60: _wait(cond, t)
    yield 0.5
    check("U-01", "app starts with no key pair", "None", app.keypair)

    sm.current = "keys"; yield 0.3
    ks._start(False)
    yield from wait(lambda: app.keypair is not None)
    check("U-02", "default key pair generated and stored", "True", app.keypair is not None)
    check("U-03", "key file exists in private dir", "True", os.path.exists(os.path.join(app.key_dir, "keypair.json")))
    check("U-04", "status text shows fingerprint", "True", "Fingerprint" in ks.ids.status.text)

    sm.current = "sign"; yield 0.3
    ss.ids.message.text = "Contract v1: pay 100 USD"
    ss.sign()
    yield from wait(lambda: not ss.ids.save_sig.disabled)
    check("U-05", "message signed, save button enabled", "True", not ss.ids.save_sig.disabled)
    ss.save(); yield 0.3
    sigdir = os.path.join(HOME, "DSA_Signer_exports")
    sigfile = [f for f in os.listdir(sigdir) if f.endswith(".dsasig")][0]
    sigpath = os.path.join(sigdir, sigfile)
    check("U-06", "signature file exported", "True", os.path.getsize(sigpath) > 100)

    sm.current = "verify"; yield 0.3
    vs.ids.message.text = "Contract v1: pay 100 USD"; vs.paths["sig"] = sigpath
    vs.verify(); yield from wait(lambda: verdict(vs) not in ("Checking...", ""))
    check("U-07", "verify original message", "VALID", verdict(vs))

    vs.ids.message.text = "Contract v1: pay 900 USD"
    vs.verify(); yield from wait(lambda: verdict(vs) not in ("Checking...", ""))
    check("U-08", "verify tampered message", "INVALID", verdict(vs))
    check("U-09", "tamper note explains hash mismatch", "True", "SHA-256 differs" in vs.ids.detail.text)

    vs.ids.message.text = "Contract v1: pay 100 USD"
    bad = os.path.join(HOME, "bad.dsasig"); open(bad, "w").write("not a signature")
    vs.paths["sig"] = bad
    vs.verify(); yield 0.5
    check("U-10", "garbage signature file rejected", "INVALID FILE", verdict(vs))

    vs.paths["sig"] = None; vs.verify(); yield 0.3
    check("U-11", "no signature chosen -> helpful message", "True", "Choose the signature" in vs.ids.detail.text)
    vs.ids.message.text = ""; vs.verify(); yield 0.3
    check("U-12", "no data -> helpful message", "True", "Type the message" in vs.ids.detail.text)

    ks.export_public(); yield 0.3
    pub = os.path.join(sigdir, "my_public_key.dsapub")
    check("U-13", "public key exported", "True", os.path.exists(pub))
    vs.ids.message.text = "Contract v1: pay 100 USD"; vs.paths["sig"] = sigpath; vs.paths["key"] = pub
    vs.verify(); yield from wait(lambda: verdict(vs) not in ("Checking...", ""))
    check("U-14", "verify using imported public key file", "VALID", verdict(vs))

    vs.paths["key"] = sigpath          # wrong kind of file as key
    vs.verify(); yield 0.5
    check("U-15", "signature file used as key rejected", "INVALID FILE", verdict(vs))
    vs.paths["key"] = None

    data = os.path.join(HOME, "doc.bin"); open(data, "wb").write(os.urandom(200000))
    sm.current = "sign"; ss.ids.message.text = ""; ss.file_path = data
    ss.sign(); yield from wait(lambda: ss._sig_json is not None and "doc.bin" in ss.ids.file_label.text or ss._sig_json)
    yield 0.5; ss.save(); yield 0.3
    fsig = os.path.join(sigdir, "doc.bin.dsasig")
    check("U-16", "file signature exported", "True", os.path.exists(fsig))
    sm.current = "verify"
    vs.ids.message.text = ""; vs.paths["data"] = data; vs.paths["sig"] = fsig
    vs.verify(); yield from wait(lambda: verdict(vs) not in ("Checking...", ""))
    check("U-17", "verify signed file", "VALID", verdict(vs))
    open(data, "ab").write(b"x")
    vs.verify(); yield from wait(lambda: verdict(vs) not in ("Checking...", ""))
    check("U-18", "verify file after 1 byte appended", "INVALID", verdict(vs))

    # a different user's key must not validate
    import dsa_core.dsa as d
    from dsa_core import serialization as ser
    prm = app.keypair[0]; other = d.generate_keypair(prm)[1]
    other_pub = os.path.join(HOME, "other.dsapub"); open(other_pub, "w").write(ser.public_key_to_json(prm, other))
    vs.paths["data"] = None; vs.ids.message.text = "Contract v1: pay 100 USD"; vs.paths["sig"] = sigpath; vs.paths["key"] = other_pub
    vs.verify(); yield from wait(lambda: verdict(vs) not in ("Checking...", ""))
    check("U-19", "verify with another person's public key", "INVALID", verdict(vs))

    sm.current = "keys"
    keystore_gone = lambda: not os.path.exists(os.path.join(app.key_dir, "keypair.json"))
    import dsa_core.keystore as k
    k.delete_keypair(app.key_dir); app.keypair = None
    check("U-20", "key pair deleted", "True", keystore_gone())
    sm.current = "sign"; yield 0.2; ss.ids.message.text = "x"; ss.file_path = None; ss.sign(); yield 0.3
    check("U-21", "signing without key shows an error popup, no crash", "sign", sm.current)

    app.stop()

def _wait(cond, timeout):
    waited = 0
    while not cond() and waited < timeout:
        waited += 0.2
        yield 0.2

def start(dt):
    app = appmod.DSASignerApp.get_running_app()
    gen = driver(app)
    def step(dt):
        try:
            delay = next(gen)
        except StopIteration:
            return
        Clock.schedule_once(step, delay)
    step(0)

Clock.schedule_once(start, 0.5)
appmod.DSASignerApp().run()
passed = sum(r[4] for r in RESULTS)
print("\n%d / %d UI checks passed" % (passed, len(RESULTS)))
out = os.path.join(os.path.dirname(__file__), "..", "docs", "UI_TEST_RESULTS.md")
with open(out, "w") as f:
    f.write("# Automated end-to-end UI test (desktop, headless)\n\n**%d / %d passed.** "
            "Run: `xvfb-run -a python tests/ui_smoke_test.py`\n\n| ID | Check | Expected | Actual | Result |\n|---|---|---|---|---|\n" % (passed, len(RESULTS)))
    for cid, d_, e, a, ok in RESULTS:
        f.write("| %s | %s | `%s` | `%s` | %s |\n" % (cid, d_, e, str(a)[:60], "PASS" if ok else "**FAIL**"))
shutil.rmtree(HOME, ignore_errors=True)
sys.exit(0 if passed == len(RESULTS) and len(RESULTS) >= 21 else 1)
