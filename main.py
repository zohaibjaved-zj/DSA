"""
DSA Signer - Kivy front end for the pure-Python DSA implementation in dsa_core/.

Screens: Home, My Keys, Sign, Verify.  All cryptography lives in dsa_core;
this file only collects input, calls the core in a background thread and
shows the result.
"""
import os
import threading
import time

from kivy.app import App
from kivy.clock import Clock
from kivy.core.window import Window
from kivy.lang import Builder
from kivy.metrics import dp
from kivy.uix.boxlayout import BoxLayout
from kivy.uix.button import Button
from kivy.uix.label import Label
from kivy.uix.popup import Popup
from kivy.uix.screenmanager import Screen, ScreenManager, SlideTransition
from kivy.utils import platform

import app_io
from dsa_core import dsa, keystore
from dsa_core import params as dparams
from dsa_core import serialization as ser

KV = """
#:import dp kivy.metrics.dp

<Btn@Button>:
    size_hint_y: None
    height: dp(52)
    font_size: '16sp'
    background_normal: ''
    background_color: (0.15, 0.4, 0.8, 1) if not self.disabled else (0.25, 0.28, 0.35, 1)

<DangerBtn@Button>:
    size_hint_y: None
    height: dp(48)
    font_size: '15sp'
    background_normal: ''
    background_color: 0.7, 0.2, 0.2, 1

<Info@Label>:
    size_hint_y: None
    height: self.texture_size[1] + dp(6)
    text_size: self.width, None
    halign: 'left'
    valign: 'top'
    markup: True
    font_size: '15sp'
    color: 0.9, 0.93, 0.98, 1

<Body@BoxLayout>:
    orientation: 'vertical'
    size_hint_y: None
    height: self.minimum_height
    padding: dp(14)
    spacing: dp(10)

<TopBar@BoxLayout>:
    title: ''
    size_hint_y: None
    height: dp(54)
    padding: dp(6)
    spacing: dp(8)
    canvas.before:
        Color:
            rgba: 0.08, 0.2, 0.45, 1
        Rectangle:
            pos: self.pos
            size: self.size
    Button:
        text: 'Back'
        size_hint_x: None
        width: dp(80)
        on_release: app.go('home')
    Label:
        text: root.title
        bold: True
        font_size: '19sp'

<HomeScreen>:
    BoxLayout:
        orientation: 'vertical'
        TopBar:
            title: 'DSA Signer'
            Widget:
                size_hint_x: None
                width: dp(80)
        ScrollView:
            Body:
                Info:
                    text: '[b][size=22sp]Digital signatures on your phone[/size][/b]'
                Info:
                    text: 'Sign files or messages and verify signatures using the Digital Signature Algorithm (DSA, 2048-bit p / 256-bit q, SHA-256).'
                Info:
                    id: status
                    text: ''
                Btn:
                    text: '1. My keys'
                    on_release: app.go('keys')
                Btn:
                    text: '2. Sign a file or message'
                    on_release: app.go('sign')
                Btn:
                    text: '3. Verify a signature'
                    on_release: app.go('verify')
                Btn:
                    text: 'About / how it works'
                    on_release: app.about()

<KeysScreen>:
    BoxLayout:
        orientation: 'vertical'
        TopBar:
            title: 'My keys'
        ScrollView:
            Body:
                Info:
                    id: status
                    text: ''
                Btn:
                    id: gen_default
                    text: 'Generate key pair (default parameters)'
                    on_release: root.on_generate(False)
                Btn:
                    id: gen_new
                    text: 'Generate NEW parameters + key pair (slow)'
                    on_release: root.on_generate(True)
                Btn:
                    id: cancel
                    text: 'Cancel generation'
                    disabled: True
                    on_release: root.cancel()
                Info:
                    id: progress
                    text: ''
                Btn:
                    id: export_pub
                    text: 'Save public key file (.dsapub)'
                    on_release: root.export_public()
                Btn:
                    id: share_pub
                    text: 'Share public key'
                    on_release: root.share_public()
                Btn:
                    text: 'Show key details'
                    on_release: root.toggle_details()
                Info:
                    id: details
                    text: ''
                DangerBtn:
                    text: 'Delete my key pair'
                    on_release: root.on_delete()

<SignScreen>:
    BoxLayout:
        orientation: 'vertical'
        TopBar:
            title: 'Sign'
        ScrollView:
            Body:
                Info:
                    text: '[b]Step 1[/b] - type a message, or choose a file:'
                TextInput:
                    id: message
                    hint_text: 'Message to sign'
                    multiline: True
                    size_hint_y: None
                    height: dp(110)
                Btn:
                    text: 'Choose a file instead'
                    on_release: root.pick()
                Info:
                    id: file_label
                    text: ''
                Info:
                    text: '[b]Step 2[/b] - sign with your private key:'
                Btn:
                    id: sign_btn
                    text: 'Sign'
                    on_release: root.sign()
                Info:
                    id: result
                    text: ''
                Btn:
                    id: save_sig
                    text: 'Save signature file (.dsasig)'
                    disabled: True
                    on_release: root.save()
                Btn:
                    id: share_sig
                    text: 'Share signature'
                    disabled: True
                    on_release: root.share()

<VerifyScreen>:
    BoxLayout:
        orientation: 'vertical'
        TopBar:
            title: 'Verify'
        ScrollView:
            Body:
                Info:
                    text: '[b]1. Data[/b] - type the exact message, or choose the file:'
                TextInput:
                    id: message
                    hint_text: 'Message (must match exactly)'
                    multiline: True
                    size_hint_y: None
                    height: dp(90)
                Btn:
                    text: 'Choose data file'
                    on_release: root.pick('data')
                Info:
                    id: data_label
                    text: ''
                Info:
                    text: '[b]2. Signature[/b] file (.dsasig):'
                Btn:
                    text: 'Choose signature file'
                    on_release: root.pick('sig')
                Info:
                    id: sig_label
                    text: ''
                Info:
                    text: '[b]3. Public key[/b] file (.dsapub) - leave empty to use your own key:'
                Btn:
                    text: 'Choose public key file'
                    on_release: root.pick('key')
                Info:
                    id: key_label
                    text: ''
                Btn:
                    id: verify_btn
                    text: 'Verify'
                    on_release: root.verify()
                Info:
                    id: verdict
                    text: ''
                    font_size: '26sp'
                    bold: True
                Info:
                    id: detail
                    text: ''
"""

OK_COLOR = (0.25, 0.85, 0.4, 1)
BAD_COLOR = (1.0, 0.35, 0.35, 1)
NEUTRAL = (0.9, 0.93, 0.98, 1)


def short_hex(n, head=14, tail=8):
    h = format(n, "x")
    return h if len(h) <= head + tail + 3 else "%s...%s" % (h[:head], h[-tail:])


def run_bg(work, done):
    """Run work() in a thread; call done(result, error) on the Kivy main thread."""
    def runner():
        try:
            res, err = work(), None
        except Exception as e:            # reported to the user, never crashes the UI
            res, err = None, e
        Clock.schedule_once(lambda dt: done(res, err))
    threading.Thread(target=runner, daemon=True).start()


def app():
    return App.get_running_app()


# ------------------------------------------------------------------ screens
class HomeScreen(Screen):
    def on_pre_enter(self, *a):
        kp = app().keypair
        if kp:
            fp = ser.fingerprint_pretty(ser.fingerprint(kp[0], kp[2]))
            self.ids.status.text = "[b]Your key:[/b] ready. Fingerprint: %s" % fp
        else:
            self.ids.status.text = "[b]No key pair yet.[/b] Start with [b]My keys[/b]."


class KeysScreen(Screen):
    _cancel_flag = False
    _details_open = False

    def on_pre_enter(self, *a):
        self.refresh()

    def refresh(self):
        kp = app().keypair
        has = kp is not None
        self.ids.export_pub.disabled = not has
        self.ids.share_pub.disabled = not has
        if has:
            params, _, y = kp
            src = ("bundled FIPS 186-4 parameters" if self._is_default(params)
                   else "custom generated parameters")
            self.ids.status.text = ("[b]Key pair ready.[/b]\nFingerprint: %s\nParameters: %s\n"
                                    "The private key stays inside this app."
                                    % (ser.fingerprint_pretty(ser.fingerprint(params, y)), src))
        else:
            self.ids.status.text = "[b]No key pair.[/b] Generate one below."
        if self._details_open:
            self._fill_details()

    @staticmethod
    def _is_default(params):
        d = dparams.load_default_parameters()
        return all(params[k] == d[k] for k in ("p", "q", "g"))

    def busy(self, flag):
        for i in ("gen_default", "gen_new"):
            self.ids[i].disabled = flag
        self.ids.cancel.disabled = not flag

    def on_generate(self, new_params):
        if app().keypair:
            app().confirm("Replace key pair?",
                          "Your current private key will be permanently deleted and you can no "
                          "longer sign with it. Old signatures still verify with the old "
                          "public key file.", lambda: self._start(new_params))
        else:
            self._start(new_params)

    def _start(self, new_params):
        self._cancel_flag = False
        self.busy(True)
        self.ids.progress.text = ("Generating new 2048/256 parameters. This can take a minute or more "
                                  "on a phone - keep the app open." if new_params else "Generating key pair...")

        def progress(msg):
            Clock.schedule_once(lambda dt: setattr(self.ids.progress, "text", msg))

        def work():
            prm = (dparams.generate_parameters(progress=progress, cancel=lambda: self._cancel_flag)
                   if new_params else dparams.load_default_parameters())
            prm = {k: prm[k] for k in ("p", "q", "g")}
            x, y = dsa.generate_keypair(prm)
            keystore.save_keypair(app().key_dir, prm, x, y)
            return prm, x, y

        run_bg(work, self._done)

    def _done(self, result, err):
        self.busy(False)
        if isinstance(err, dparams.Cancelled):
            self.ids.progress.text = "Cancelled. Your previous key pair (if any) is unchanged."
        elif err:
            self.ids.progress.text = ""
            app().info("Key generation failed", str(err))
        else:
            app().keypair = result
            self.ids.progress.text = "Done."
            self.refresh()

    def cancel(self):
        self._cancel_flag = True

    def export_public(self):
        params, _, y = app().keypair
        try:
            msg, _ = app_io.export_text("my_public_key.dsapub", ser.public_key_to_json(params, y), app().export_dir)
            app().info("Public key saved", msg)
        except Exception as e:
            app().info("Could not save", str(e))

    def share_public(self):
        params, _, y = app().keypair
        text = ser.public_key_to_json(params, y)
        try:
            _, handle = app_io.export_text("my_public_key.dsapub", text, app().export_dir)
            app().info("Share", app_io.share(handle, text))
        except Exception as e:
            app().info("Could not share", str(e))

    def toggle_details(self):
        self._details_open = not self._details_open
        if self._details_open:
            self._fill_details()
        else:
            self.ids.details.text = ""

    def _fill_details(self):
        kp = app().keypair
        if not kp:
            self.ids.details.text = "No key pair."
            return
        params, _, y = kp
        okq, _ = dsa.validate_public_key(params, y)
        self.ids.details.text = (
            "p (2048 bit): %s\nq (256 bit): %s\ng: %s\ny (public): %s\n"
            "x (private): hidden - never displayed or exported\nPublic key valid: %s"
            % (short_hex(params["p"]), short_hex(params["q"]), short_hex(params["g"]),
               short_hex(y), okq))

    def on_delete(self):
        if not app().keypair:
            app().info("Nothing to delete", "There is no key pair.")
            return

        def go():
            keystore.delete_keypair(app().key_dir)
            app().keypair = None
            self.refresh()
        app().confirm("Delete key pair?", "This permanently erases your private key.", go)


class SignScreen(Screen):
    file_path = None
    _sig_json = None
    _handle = None

    def on_pre_enter(self, *a):
        if not app().keypair:
            self.ids.result.text = "[color=ff6060]You need a key pair first (Home > My keys).[/color]"

    def pick(self):
        app_io.pick_file(self._picked)

    def _picked(self, path):
        if path:
            self.file_path = path
            self.ids.file_label.text = "Selected file: [b]%s[/b]" % os.path.basename(path)
        else:
            app().info("No file", "The file could not be opened.")

    def sign(self):
        kp = app().keypair
        if not kp:
            app().info("No key", "Generate a key pair first.")
            return
        params, x, y = kp
        text, path = self.ids.message.text, self.file_path
        if not path and not text:
            app().info("Nothing to sign", "Type a message or choose a file.")
            return
        self.ids.sign_btn.disabled = True
        self.ids.result.text = "Signing..."

        def work():
            digest = dsa.sha256_file(path) if path else dsa.sha256_bytes(text.encode("utf-8"))
            r, s = dsa.sign_digest(params, x, digest)
            return digest, r, s

        def done(res, err):
            self.ids.sign_btn.disabled = False
            if err:
                self.ids.result.text = ""
                app().info("Signing failed", str(err))
                return
            digest, r, s = res
            fp = ser.fingerprint(params, y)
            self._sig_json = ser.signature_to_json(r, s, digest, fp)
            self.ids.result.text = (
                "[b]Signed.[/b]\nSHA-256 of data: %s\nr: %s\ns: %s\nKey fingerprint: %s"
                % (digest.hex()[:32] + "...", short_hex(r), short_hex(s), ser.fingerprint_pretty(fp)))
            self.ids.save_sig.disabled = False
            self.ids.share_sig.disabled = False

        run_bg(work, done)

    def _name(self):
        base = os.path.basename(self.file_path) if self.file_path else "message_" + time.strftime("%Y%m%d_%H%M%S")
        return base + ".dsasig"

    def save(self):
        try:
            msg, self._handle = app_io.export_text(self._name(), self._sig_json, app().export_dir)
            app().info("Signature saved", msg)
        except Exception as e:
            app().info("Could not save", str(e))

    def share(self):
        try:
            _, handle = app_io.export_text(self._name(), self._sig_json, app().export_dir)
            app().info("Share", app_io.share(handle, self._sig_json))
        except Exception as e:
            app().info("Could not share", str(e))


class VerifyScreen(Screen):
    paths = {"data": None, "sig": None, "key": None}

    def pick(self, which):
        app_io.pick_file(lambda p: self._picked(which, p))

    def _picked(self, which, path):
        if not path:
            app().info("No file", "The file could not be opened.")
            return
        self.paths[which] = path
        label = {"data": "data_label", "sig": "sig_label", "key": "key_label"}[which]
        self.ids[label].text = "Selected: [b]%s[/b]" % os.path.basename(path)

    def _show(self, ok, headline, detail):
        self.ids.verify_btn.disabled = False
        self.ids.verdict.color = OK_COLOR if ok else BAD_COLOR
        self.ids.verdict.text = headline
        self.ids.detail.text = detail

    def verify(self):
        text, dpath = self.ids.message.text, self.paths["data"]
        if not dpath and not text:
            return self._show(False, "", "Type the message or choose the data file.")
        if not self.paths["sig"]:
            return self._show(False, "", "Choose the signature file (.dsasig).")
        try:
            sig = ser.signature_from_json(app_io.read_text(self.paths["sig"]))
            if self.paths["key"]:
                params, y = ser.public_key_from_json(app_io.read_text(self.paths["key"]))
            elif app().keypair:
                params, _, y = app().keypair
            else:
                return self._show(False, "", "No public key: choose a .dsapub file or generate your own keys.")
        except (ser.FormatError, ValueError, OSError, UnicodeDecodeError) as e:
            return self._show(False, "INVALID FILE", "Could not read the file: %s" % e)

        self.ids.verify_btn.disabled = True
        self.ids.verdict.color = NEUTRAL
        self.ids.verdict.text = "Checking..."
        self.ids.detail.text = ""
        default = dparams.load_default_parameters()
        custom = not all(params[k] == default[k] for k in ("p", "q", "g"))

        def work():
            if custom:       # untrusted parameters: run the full (slow) primality validation
                ok, why = dparams.validate_parameters(params["p"], params["q"], params["g"], full=True)
                if not ok:
                    return None, None, why
            digest = dsa.sha256_file(dpath) if dpath else dsa.sha256_bytes(text.encode("utf-8"))
            return dsa.verify_digest(params, y, digest, sig["r"], sig["s"]), digest, None

        def done(res, err):
            if err:
                return self._show(False, "ERROR", str(err))
            result, digest, bad_params = res
            if bad_params:
                return self._show(False, "INVALID", "The public key's domain parameters are not valid: " + bad_params)
            notes = []
            if sig["data_sha256"] and sig["data_sha256"] != digest.hex():
                notes.append("The data's SHA-256 differs from the hash stored in the signature file: the data was changed or is not the signed data.")
            fp = ser.fingerprint(params, y)
            if sig["key_fingerprint"] and sig["key_fingerprint"] != fp:
                notes.append("The signature file names a different key than the one used to check it.")
            detail = "%s\nKey fingerprint: %s" % (result.reason, ser.fingerprint_pretty(fp))
            if notes:
                detail += "\n\n" + "\n".join(notes)
            self._show(result.valid, "VALID" if result.valid else "INVALID", detail)

        run_bg(work, done)


# ---------------------------------------------------------------------- app
class DSASignerApp(App):
    title = "DSA Signer"

    def build(self):
        Window.clearcolor = (0.07, 0.09, 0.13, 1)
        Window.softinput_mode = "below_target"
        self.key_dir = os.path.join(self.user_data_dir, "keys")        # PRIVATE storage
        self.export_dir = os.path.join(self.user_data_dir, "exports")
        loaded = keystore.load_keypair(self.key_dir)
        self.keypair = loaded                                          # (params, x, y) or None
        Builder.load_string(KV)
        self.sm = ScreenManager(transition=SlideTransition(duration=0.15))
        for cls, name in ((HomeScreen, "home"), (KeysScreen, "keys"),
                          (SignScreen, "sign"), (VerifyScreen, "verify")):
            self.sm.add_widget(cls(name=name))
        Window.bind(on_keyboard=self._on_key)
        return self.sm

    def on_start(self):
        # Only Android 9 and older need a storage permission; newer versions use the
        # system document picker (no permission, no prompt).
        if platform == "android":
            try:
                from android import api_version
                if api_version < 29:
                    from android.permissions import Permission, request_permissions
                    request_permissions([Permission.READ_EXTERNAL_STORAGE,
                                         Permission.WRITE_EXTERNAL_STORAGE])
            except Exception:
                pass

    def go(self, name):
        self.sm.current = name

    def _on_key(self, window, key, *args):
        if key == 27:                       # Android back button / Esc
            if self.sm.current != "home":
                self.go("home")
                return True
            return False                    # on Home: let the OS close the app
        return False

    def on_pause(self):
        return True                         # keep running (Android) so work isn't lost

    # ---- popups
    def info(self, title, text):
        lbl = Label(text=text, text_size=(dp(280), None), halign="left", valign="top")
        box = BoxLayout(orientation="vertical", padding=dp(10), spacing=dp(10))
        box.add_widget(lbl)
        btn = Button(text="OK", size_hint_y=None, height=dp(46))
        box.add_widget(btn)
        pop = Popup(title=title, content=box, size_hint=(0.9, 0.5))
        btn.bind(on_release=pop.dismiss)
        pop.open()

    def confirm(self, title, text, on_yes):
        lbl = Label(text=text, text_size=(dp(280), None), halign="left", valign="top")
        box = BoxLayout(orientation="vertical", padding=dp(10), spacing=dp(10))
        box.add_widget(lbl)
        row = BoxLayout(size_hint_y=None, height=dp(46), spacing=dp(10))
        yes, no = Button(text="Yes"), Button(text="No")
        row.add_widget(yes)
        row.add_widget(no)
        box.add_widget(row)
        pop = Popup(title=title, content=box, size_hint=(0.9, 0.5))
        yes.bind(on_release=lambda *_: (pop.dismiss(), on_yes()))
        no.bind(on_release=pop.dismiss)
        pop.open()

    def about(self):
        self.info("How it works",
                  "DSA (FIPS 186-4) with 2048-bit p, 256-bit q and SHA-256.\n\n"
                  "Sign: the data is hashed, a fresh random nonce k is chosen and (r, s) is computed "
                  "with your private key.\nVerify: anyone with your public key recomputes a value "
                  "from (r, s) and checks it equals r.\n\n"
                  "The private key never leaves this app. DSA only signs; it does not encrypt. "
                  "Note: NIST's newer FIPS 186-5 no longer approves DSA for NEW signatures; "
                  "this app is for learning.")


if __name__ == "__main__":
    DSASignerApp().run()
