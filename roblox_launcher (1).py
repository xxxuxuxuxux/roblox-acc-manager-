"""Roblox multi-account launcher (Windows, Python 3.8+, no extra packages).

Security model
- EVERYTHING in accounts.enc is encrypted: usernames, descriptions and cookies.
- Encryption = Windows DPAPI (tied to your Windows login) PLUS a master password.
  The password is stretched with PBKDF2 (600k rounds) and mixed into DPAPI as
  extra "entropy", so other programs running as your Windows user cannot read
  the file without also knowing the password.
- Cookies stay encrypted in memory and are only decrypted at the moment a game
  is launched. All network traffic to Roblox is HTTPS.
- Holds Roblox's singleton mutex so several clients can run at once.
  Keep this window open, and start it BEFORE any Roblox client is running.
"""
import ctypes
import hashlib
import json
import os
import random
import sys
import threading
import time
import tkinter as tk
import urllib.parse
from ctypes import wintypes
from tkinter import messagebox, simpledialog, ttk
from urllib.error import HTTPError
from urllib.request import Request, urlopen

_BASE = os.path.dirname(sys.executable) if getattr(sys, "frozen", False) else os.path.dirname(os.path.abspath(__file__))
FILE = os.path.join(_BASE, "accounts.enc")
LEGACY_FILE = os.path.join(_BASE, "accounts.json")  # old plaintext-names format
UA = "Mozilla/5.0"

MAGIC = b"RAM1"
SALT_LEN = 16
KDF_ITERS = 600_000
MIN_PW = 8

BG = "#252526"
PANEL = "#2d2d30"
FIELD = "#3c3c3c"
FG = "#e6e6e6"
MUTED = "#9a9a9a"
ACCENT = "#0e639c"
ACCENT_HI = "#1177bb"


# ---------- DPAPI encryption ----------
class BLOB(ctypes.Structure):
    _fields_ = [("cbData", wintypes.DWORD), ("pbData", ctypes.POINTER(ctypes.c_char))]


def _blob(data: bytes):
    buf = ctypes.create_string_buffer(data, len(data))
    return BLOB(len(data), ctypes.cast(buf, ctypes.POINTER(ctypes.c_char))), buf


def _dpapi(fn, data: bytes, entropy: bytes = b"") -> bytes:
    inb, _keep1 = _blob(data)
    if entropy:
        ent, _keep2 = _blob(entropy)
        ent_ptr = ctypes.byref(ent)
    else:
        ent_ptr = None
    out = BLOB()
    # flag 1 = CRYPTPROTECT_UI_FORBIDDEN
    if not fn(ctypes.byref(inb), None, ent_ptr, None, None, 1, ctypes.byref(out)):
        raise OSError("DPAPI failed")
    try:
        return ctypes.string_at(out.pbData, out.cbData)
    finally:
        ctypes.windll.kernel32.LocalFree(out.pbData)


def _protect(data: bytes, entropy: bytes = b"") -> bytes:
    return _dpapi(ctypes.windll.crypt32.CryptProtectData, data, entropy)


def _unprotect(data: bytes, entropy: bytes = b"") -> bytes:
    return _dpapi(ctypes.windll.crypt32.CryptUnprotectData, data, entropy)


def derive(password: str, salt: bytes) -> bytes:
    return hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, KDF_ITERS)


def encrypt(text: str, entropy: bytes) -> str:
    return _protect(text.encode("utf-8"), entropy).hex()


def decrypt(hexstr: str, entropy: bytes) -> str:
    return _unprotect(bytes.fromhex(hexstr), entropy).decode("utf-8")


# ---------- encrypted vault (accounts.enc) ----------
# File layout: MAGIC (4) + salt (16) + DPAPI blob of the JSON account list.
def new_secret(password: str):
    salt = os.urandom(SALT_LEN)
    return salt, derive(password, salt)


def save_vault(accts, salt: bytes, entropy: bytes):
    blob = _protect(json.dumps(accts).encode("utf-8"), entropy)
    tmp = FILE + ".tmp"
    with open(tmp, "wb") as f:
        f.write(MAGIC + salt + blob)
        f.flush()
        os.fsync(f.fileno())
    os.replace(tmp, FILE)  # atomic: never leaves a half-written file


def load_vault(password: str):
    with open(FILE, "rb") as f:
        raw = f.read()
    if raw[:4] != MAGIC or len(raw) <= 4 + SALT_LEN:
        raise ValueError("accounts.enc is damaged or not a valid file.")
    salt = raw[4 : 4 + SALT_LEN]
    entropy = derive(password, salt)
    try:
        data = _unprotect(raw[4 + SALT_LEN :], entropy)
    except OSError:
        raise ValueError("Wrong password, or this file was created under a different Windows account.")
    return json.loads(data.decode("utf-8")), salt, entropy


def _wipe(path: str):
    """Best-effort overwrite then delete (not guaranteed on SSDs)."""
    try:
        n = os.path.getsize(path)
        with open(path, "r+b") as f:
            f.write(b"\0" * n)
            f.flush()
            os.fsync(f.fileno())
    except OSError:
        pass
    os.remove(path)


def migrate_legacy(password: str):
    """Upgrade old accounts.json (plaintext names, DPAPI-only cookies) to the vault."""
    with open(LEGACY_FILE, encoding="utf-8") as f:
        raw = json.load(f)
    old = {k: (v if isinstance(v, dict) else {"cookie": v, "desc": ""}) for k, v in raw.items()}

    salt, entropy = new_secret(password)
    accts, plain = {}, {}
    for name, a in old.items():
        plain[name] = decrypt(a["cookie"], b"")  # old format had no password
        accts[name] = {"cookie": encrypt(plain[name], entropy), "desc": a.get("desc", "")}

    try:
        save_vault(accts, salt, entropy)
        # Verify the new file really decrypts to the same data BEFORE touching the old one.
        check, _, ent2 = load_vault(password)
        if check != accts or any(decrypt(check[n]["cookie"], ent2) != plain[n] for n in plain):
            raise RuntimeError("Verification failed.")
    except Exception:
        if os.path.exists(FILE):
            os.remove(FILE)
        raise
    _wipe(LEGACY_FILE)
    return accts, salt, entropy


# ---------- Roblox ----------
def api(url, cookie, method="GET", referer="https://www.roblox.com/"):
    token = ""
    for _ in range(2):
        req = Request(
            url,
            data=b"{}" if method == "POST" else None,
            method=method,
            headers={
                "Cookie": f".ROBLOSECURITY={cookie}",
                "Referer": referer,
                "Origin": "https://www.roblox.com",
                "Content-Type": "application/json",
                "User-Agent": UA,
                "X-CSRF-TOKEN": token,
            },
        )
        try:
            return urlopen(req, timeout=15)
        except HTTPError as e:
            if e.code == 403 and e.headers.get("x-csrf-token"):
                token = e.headers["x-csrf-token"]
                continue
            raise
    raise RuntimeError("CSRF handshake failed")


def get_username(cookie):
    r = api("https://users.roblox.com/v1/users/authenticated", cookie)
    return json.loads(r.read())["name"]


def launch(cookie, place_id, job_id=""):
    r = api(
        "https://auth.roblox.com/v1/authentication-ticket",
        cookie,
        "POST",
        f"https://www.roblox.com/games/{place_id}",
    )
    ticket = r.headers["rbx-authentication-ticket"]
    tracker = random.randint(10**10, 10**11 - 1)
    if job_id:
        place_url = (
            "https://assetgame.roblox.com/game/PlaceLauncher.ashx?request=RequestGameJob"
            f"&browserTrackerId={tracker}&placeId={place_id}&gameId={job_id}&isPlayTogetherGame=false"
        )
    else:
        place_url = (
            "https://assetgame.roblox.com/game/PlaceLauncher.ashx?request=RequestGame"
            f"&browserTrackerId={tracker}&placeId={place_id}&isPlayTogetherGame=false"
        )
    uri = (
        f"roblox-player:1+launchmode:play+gameinfo:{ticket}"
        f"+launchtime:{int(time.time() * 1000)}"
        f"+placelauncherurl:{urllib.parse.quote(place_url, safe='')}"
        f"+browsertrackerid:{tracker}+robloxLocale:en_us+gameLocale:en_us+channel:+LaunchExp:InApp"
    )
    os.startfile(uri)


def hold_mutex():
    h = ctypes.windll.kernel32.CreateMutexW(None, True, "ROBLOX_singletonMutex")
    already = ctypes.windll.kernel32.GetLastError() == 183  # ERROR_ALREADY_EXISTS
    return h, not already


# ---------- GUI ----------
class App(tk.Tk):
    def __init__(self):
        super().__init__()
        self.withdraw()  # hide the main window until the vault is unlocked
        self.title("Roblox Account Manager")
        self.geometry("640x460")
        self.minsize(560, 400)
        self.configure(bg=BG)
        self._mutex, ok = hold_mutex()
        self.accts, self._salt, self._entropy = self._unlock()
        self._style()

        # left: account list
        left = tk.Frame(self, bg=BG)
        left.pack(side="left", fill="both", expand=True, padx=(10, 5), pady=10)
        self.tree = ttk.Treeview(left, columns=("user", "desc"), show="headings", selectmode="extended")
        self.tree.heading("user", text="Username")
        self.tree.heading("desc", text="Description")
        self.tree.column("user", width=160)
        self.tree.column("desc", width=140)
        self.tree.pack(side="left", fill="both", expand=True)
        sb = ttk.Scrollbar(left, command=self.tree.yview)
        sb.pack(side="right", fill="y")
        self.tree.configure(yscrollcommand=sb.set)
        self.tree.bind("<Double-1>", lambda e: self.go())

        menu = tk.Menu(self, tearoff=0, bg=PANEL, fg=FG, activebackground=ACCENT, activeforeground="white")
        menu.add_command(label="Join Server", command=self.go)
        menu.add_command(label="Edit Description", command=self.edit_desc)
        menu.add_separator()
        menu.add_command(label="Remove", command=self.remove)
        self.tree.bind("<Button-3>", lambda e: (self._rclick(e), menu.tk_popup(e.x_root, e.y_root)))

        # right: controls
        right = tk.Frame(self, bg=PANEL, width=210)
        right.pack(side="right", fill="y", padx=(5, 10), pady=10)
        right.pack_propagate(False)

        tk.Label(right, text="Place ID", bg=PANEL, fg=MUTED, anchor="w").pack(fill="x", padx=12, pady=(12, 2))
        self.place = ttk.Entry(right)
        self.place.pack(fill="x", padx=12)
        tk.Label(right, text="Job ID (optional)", bg=PANEL, fg=MUTED, anchor="w").pack(fill="x", padx=12, pady=(10, 2))
        self.job = ttk.Entry(right)
        self.job.pack(fill="x", padx=12)

        ttk.Button(right, text="Join Server", style="Accent.TButton", command=self.go).pack(fill="x", padx=12, pady=(14, 6))
        ttk.Button(right, text="Add Account", command=self.add).pack(fill="x", padx=12, pady=3)
        ttk.Button(right, text="Edit Description", command=self.edit_desc).pack(fill="x", padx=12, pady=3)
        ttk.Button(right, text="Remove Account", command=self.remove).pack(fill="x", padx=12, pady=3)
        ttk.Button(right, text="Change Password", command=self.change_password).pack(fill="x", padx=12, pady=3)

        # status bar
        self.status = tk.StringVar(
            value="Multi Roblox: ON" if ok else "Roblox already running. Close it and restart this app."
        )
        tk.Label(right, textvariable=self.status, bg=PANEL, fg=MUTED, wraplength=186, justify="left", anchor="sw").pack(
            side="bottom", fill="x", padx=12, pady=10
        )
        self.refresh()
        self.deiconify()

    # ----- master password / vault -----
    def _new_password(self, msg):
        while True:
            p1 = simpledialog.askstring("Master password", msg, show="*", parent=self)
            if p1 is None:
                return None
            if len(p1) < MIN_PW:
                messagebox.showerror("Too short", f"Use at least {MIN_PW} characters.")
                continue
            p2 = simpledialog.askstring("Master password", "Type it again to confirm:", show="*", parent=self)
            if p2 is None:
                return None
            if p1 != p2:
                messagebox.showerror("Mismatch", "The two passwords don't match.")
                continue
            return p1

    def _unlock(self):
        warn = "\n\nThere is NO way to recover your accounts if you forget this password."
        if os.path.exists(FILE):
            while True:
                pw = simpledialog.askstring("Unlock", "Master password:", show="*", parent=self)
                if pw is None:
                    sys.exit(0)
                try:
                    return load_vault(pw)
                except ValueError as e:
                    messagebox.showerror("Unlock failed", str(e))
                except OSError as e:
                    messagebox.showerror("Unlock failed", str(e))
                    sys.exit(1)
        if os.path.exists(LEGACY_FILE):
            pw = self._new_password(
                "Your accounts will be upgraded to a fully encrypted file.\n"
                f"Choose a master password (at least {MIN_PW} characters)." + warn
            )
            if pw is None:
                sys.exit(0)
            try:
                return migrate_legacy(pw)
            except Exception as e:
                messagebox.showerror("Upgrade failed", f"Your old accounts.json was left untouched.\n\n{e}")
                sys.exit(1)
        pw = self._new_password(f"Choose a master password (at least {MIN_PW} characters)." + warn)
        if pw is None:
            sys.exit(0)
        salt, entropy = new_secret(pw)
        save_vault({}, salt, entropy)
        return {}, salt, entropy

    def _save(self):
        save_vault(self.accts, self._salt, self._entropy)

    def change_password(self):
        pw = self._new_password(f"Choose a NEW master password (at least {MIN_PW} characters).")
        if pw is None:
            return
        try:
            salt, entropy = new_secret(pw)
            new = {
                n: {"cookie": encrypt(decrypt(a["cookie"], self._entropy), entropy), "desc": a.get("desc", "")}
                for n, a in self.accts.items()
            }
            save_vault(new, salt, entropy)
        except Exception as e:
            messagebox.showerror("Change password", str(e))
            return
        self.accts, self._salt, self._entropy = new, salt, entropy
        self.status.set("Master password changed.")

    # ----- UI -----
    def _style(self):
        s = ttk.Style(self)
        s.theme_use("clam")
        s.configure("Treeview", background=PANEL, fieldbackground=PANEL, foreground=FG, rowheight=24, borderwidth=0)
        s.map("Treeview", background=[("selected", ACCENT)], foreground=[("selected", "white")])
        s.configure("Treeview.Heading", background=BG, foreground=FG, relief="flat", borderwidth=0)
        s.map("Treeview.Heading", background=[("active", FIELD)])
        s.configure("TEntry", fieldbackground=FIELD, foreground=FG, insertcolor=FG, bordercolor=FIELD, lightcolor=FIELD, darkcolor=FIELD)
        s.configure("TButton", background=FIELD, foreground=FG, bordercolor=FIELD, focuscolor=FIELD, padding=6)
        s.map("TButton", background=[("active", "#4a4a4d")])
        s.configure("Accent.TButton", background=ACCENT, foreground="white", bordercolor=ACCENT)
        s.map("Accent.TButton", background=[("active", ACCENT_HI)])
        s.configure("Vertical.TScrollbar", background=FIELD, troughcolor=PANEL, bordercolor=PANEL, arrowcolor=FG)

    def _rclick(self, e):
        row = self.tree.identify_row(e.y)
        if row and row not in self.tree.selection():
            self.tree.selection_set(row)

    def refresh(self):
        self.tree.delete(*self.tree.get_children())
        for name, a in self.accts.items():
            self.tree.insert("", "end", iid=name, values=(name, a.get("desc", "")))

    def add(self):
        cookie = simpledialog.askstring("Add Account", "Paste .ROBLOSECURITY cookie:", show="*", parent=self)
        if not cookie:
            return
        cookie = cookie.strip()
        try:
            name = get_username(cookie)
        except Exception as e:
            messagebox.showerror("Invalid cookie", str(e))
            return
        old = self.accts.get(name, {})
        self.accts[name] = {"cookie": encrypt(cookie, self._entropy), "desc": old.get("desc", "")}
        self._save()
        self.refresh()

    def edit_desc(self):
        sel = self.tree.selection()
        if not sel:
            return
        cur = self.accts[sel[0]].get("desc", "")
        d = simpledialog.askstring("Description", "Description:", initialvalue=cur, parent=self)
        if d is None:
            return
        for name in sel:
            self.accts[name]["desc"] = d
        self._save()
        self.refresh()

    def remove(self):
        for name in self.tree.selection():
            self.accts.pop(name, None)
        self._save()
        self.refresh()

    def go(self):
        place = self.place.get().strip()
        job = self.job.get().strip()
        sel = self.tree.selection()
        if not place.isdigit() or not sel:
            messagebox.showinfo("Join Server", "Enter a numeric Place ID and select account(s).")
            return
        threading.Thread(target=self._launch_all, args=(place, job, sel), daemon=True).start()

    def _launch_all(self, place, job, names):
        for name in names:
            try:
                self.status.set(f"Launching {name}...")
                launch(decrypt(self.accts[name]["cookie"], self._entropy), place, job)
                time.sleep(6)  # give each client time to start
            except Exception as e:
                self.status.set(f"{name} failed: {e}")
                return
        self.status.set("Done. Multi Roblox: ON")


if __name__ == "__main__":
    App().mainloop()
