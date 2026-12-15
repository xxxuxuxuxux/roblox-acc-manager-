"""Roblox multi-account launcher (Windows, Python 3.8+, no extra packages).

- Cookies are encrypted with Windows DPAPI (only your Windows user can decrypt).
- Holds Roblox's singleton mutex so several clients can run at once.
  Keep this window open, and start it BEFORE any Roblox client is running.
"""
import ctypes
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
FILE = os.path.join(_BASE, "accounts.json")
UA = "Mozilla/5.0"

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


def _run(fn, data: bytes) -> bytes:
    inb, _keep = _blob(data)
    out = BLOB()
    if not fn(ctypes.byref(inb), None, None, None, None, 0, ctypes.byref(out)):
        raise OSError("DPAPI failed")
    try:
        return ctypes.string_at(out.pbData, out.cbData)
    finally:
        ctypes.windll.kernel32.LocalFree(out.pbData)


def encrypt(text: str) -> str:
    return _run(ctypes.windll.crypt32.CryptProtectData, text.encode()).hex()


def decrypt(hexstr: str) -> str:
    return _run(ctypes.windll.crypt32.CryptUnprotectData, bytes.fromhex(hexstr)).decode()


# ---------- storage ----------
def load():
    try:
        with open(FILE, encoding="utf-8") as f:
            data = json.load(f)
    except (FileNotFoundError, json.JSONDecodeError):
        return {}
    # migrate old format: name -> hex string
    return {k: (v if isinstance(v, dict) else {"cookie": v, "desc": ""}) for k, v in data.items()}


def save(accts):
    with open(FILE, "w", encoding="utf-8") as f:
        json.dump(accts, f, indent=2)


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
        self.title("Roblox Account Manager")
        self.geometry("640x420")
        self.minsize(560, 360)
        self.configure(bg=BG)
        self.accts = load()
        self._mutex, ok = hold_mutex()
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

        # status bar
        self.status = tk.StringVar(
            value="Multi Roblox: ON" if ok else "Roblox already running. Close it and restart this app."
        )
        tk.Label(right, textvariable=self.status, bg=PANEL, fg=MUTED, wraplength=186, justify="left", anchor="sw").pack(
            side="bottom", fill="x", padx=12, pady=10
        )
        self.refresh()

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
        self.accts[name] = {"cookie": encrypt(cookie), "desc": old.get("desc", "")}
        save(self.accts)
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
        save(self.accts)
        self.refresh()

    def remove(self):
        for name in self.tree.selection():
            self.accts.pop(name, None)
        save(self.accts)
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
                launch(decrypt(self.accts[name]["cookie"]), place, job)
                time.sleep(6)  # give each client time to start
            except Exception as e:
                self.status.set(f"{name} failed: {e}")
                return
        self.status.set("Done. Multi Roblox: ON")


if __name__ == "__main__":
    App().mainloop()
