"""
app_io.py - platform-specific file access (the only module that knows about Android).

Android: files are picked/saved through the system document picker and shared
storage via `androidstorage4kivy`; no broad storage permission is needed and
picked files are COPIED into the app's private cache before use.
Desktop (for development/testing): a simple Kivy file chooser and ~/DSA_Signer_exports.
"""
import os

from kivy.clock import Clock
from kivy.core.clipboard import Clipboard
from kivy.metrics import dp
from kivy.uix.boxlayout import BoxLayout
from kivy.uix.button import Button
from kivy.uix.filechooser import FileChooserListView
from kivy.uix.popup import Popup
from kivy.utils import platform

_keep_alive = {}          # keep Java-backed helper objects referenced


def pick_file(callback):
    """Let the user choose a file. callback(path or None) runs on the main thread.
    (If the user cancels the Android picker the callback is simply not called.)"""
    if platform == "android":
        _pick_android(callback)
    else:
        _pick_desktop(callback)


def _pick_android(callback):
    try:
        from androidstorage4kivy import Chooser, SharedStorage
    except Exception:
        Clock.schedule_once(lambda dt: callback(None))
        return

    def got(shared_files):
        path = None
        try:
            if shared_files:
                path = SharedStorage().copy_from_shared(shared_files[0])
        except Exception:
            path = None
        Clock.schedule_once(lambda dt: callback(path))

    _keep_alive["chooser"] = Chooser(got)
    _keep_alive["chooser"].choose_content("*/*")


def _pick_desktop(callback):
    chooser = FileChooserListView(path=os.path.expanduser("~"))
    box = BoxLayout(orientation="vertical", spacing=dp(6))
    box.add_widget(chooser)
    row = BoxLayout(size_hint_y=None, height=dp(48), spacing=dp(6))
    ok, cancel = Button(text="Select"), Button(text="Cancel")
    row.add_widget(ok)
    row.add_widget(cancel)
    box.add_widget(row)
    pop = Popup(title="Choose a file", content=box, size_hint=(0.95, 0.9))

    def select(*_):
        pop.dismiss()
        callback(chooser.selection[0] if chooser.selection else None)

    ok.bind(on_release=select)
    cancel.bind(on_release=lambda *_: pop.dismiss())
    pop.open()


def read_text(path, limit=2_000_000):
    """Read a small text file (key / signature). Refuses huge files."""
    if os.path.getsize(path) > limit:
        raise ValueError("file is too large to be a key or signature")
    with open(path, "r", encoding="utf-8") as f:
        return f.read()


def export_text(name, text, export_dir):
    """Write `text` to a file called `name`. Returns (message, handle_for_share)."""
    os.makedirs(export_dir, exist_ok=True)
    path = os.path.join(export_dir, name)
    with open(path, "w", encoding="utf-8") as f:
        f.write(text)
    if platform == "android":
        from androidstorage4kivy import SharedStorage
        ss = SharedStorage()
        shared = ss.copy_to_shared(path)
        if shared is None:
            raise OSError("could not copy the file to shared storage")
        return "Saved as %s in your Documents/%s folder." % (name, ss.get_app_title()), shared
    desk = os.path.join(os.path.expanduser("~"), "DSA_Signer_exports")
    os.makedirs(desk, exist_ok=True)
    final = os.path.join(desk, name)
    with open(final, "w", encoding="utf-8") as f:
        f.write(text)
    return "Saved to " + final, final


def share(handle, text):
    """Open the Android share sheet for an exported file (desktop: copy text)."""
    if platform == "android" and handle is not None:
        from androidstorage4kivy import ShareSheet
        _keep_alive["sheet"] = ShareSheet()
        _keep_alive["sheet"].share_file(handle)
        return "Choose an app to send the file with."
    Clipboard.copy(text)
    return "Copied to the clipboard."
