# DSA Signer - digital signatures on Android (Python + Kivy)

Sign files or messages and verify signatures with the **Digital Signature Algorithm (DSA, 2048/256, SHA-256)**,
implemented from the math up in pure Python (`dsa_core/`) and wrapped in a Kivy mobile app.
No server, no network: everything happens on the phone.

## Get the app on your phone (no Linux, no cable)
The APK is built for you in the cloud by GitHub Actions (free).

1. Create a free account at github.com and a **new repository** (private is fine).
2. Upload **everything in this folder** to it, including the hidden `.github` folder
   (GitHub website: *Add file > Upload files*, drag the whole folder contents in; or use GitHub Desktop).
   The file `.github/workflows/build-apk.yml` must end up in the repo.
3. Open the **Actions** tab. The *Build Android APK* workflow starts by itself
   (or press *Run workflow*). The first build takes roughly 20-40 minutes.
4. When it shows a green tick, open the run, scroll to **Artifacts**, download **DSA-Signer-APK**,
   unzip it, and copy the `.apk` to your phone (WhatsApp/Drive/USB).
5. On the phone open the APK and allow *Install unknown apps* when asked. Done.

If the build fails, open the failed step in the Actions log; copy the last ~30 lines and ask for help.

## Try it on a Windows/Mac/Linux computer first (optional)
```
pip install kivy cryptography
python main.py                 # the app in a desktop window
python tests/run_tests.py      # 68 algorithm tests -> docs/TEST_RESULTS.md
xvfb-run -a python tests/ui_smoke_test.py   # headless UI test (Linux)
```

## Using the app
1. **My keys > Generate key pair** (uses bundled, verifiable 2048/256 parameters; or generate brand-new ones, which is slow).
2. **Sign**: type a message or choose a file > *Sign* > *Save* or *Share signature* (`.dsasig`).
3. Send the `.dsasig` and your public key (**My keys > Share public key**, `.dsapub`) with the file.
4. **Verify**: choose the data, the `.dsasig`, and the `.dsapub` (or none to use your own key) > *Verify*.
   Result: green **VALID** or red **INVALID** with the reason.

## Project layout
| Path | Purpose |
|---|---|
| `dsa_core/mathutils.py` | square-and-multiply, extended Euclid, Miller-Rabin |
| `dsa_core/params.py` | FIPS 186-4 parameter generation/validation, bundled parameters |
| `dsa_core/dsa.py` | key generation, sign, verify, file hashing |
| `dsa_core/serialization.py`, `keystore.py` | key/signature formats, private key storage |
| `main.py`, `app_io.py` | Kivy UI and Android file access |
| `tests/` | `run_tests.py` (68 cases + library cross-validation), `ui_smoke_test.py` (21 UI checks) |
| `docs/` | `DESIGN.md`, `TEST_RESULTS.md`, `UI_TEST_RESULTS.md`, `MANUAL_TEST_CASES.md` (on-device sheet) |
| `buildozer.spec`, `.github/workflows/` | Android packaging and cloud build |
| `tools/generate_params.py` | regenerate the bundled parameters |

See `docs/DESIGN.md` for the algorithm, key handling and limitations.
