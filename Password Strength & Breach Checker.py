#Password Strength & Breach Checker makes use of HaveIBeenPwned's API.
#HaveIBeenPwned supports k-anonymity meaning that it doesnt send full passwords in one go and hashes them while you receive the parts of your passwords back unhashed.
#Your passwords are completely safe.

import hashlib
import math
import re
import string
import threading
import tkinter as tk
from tkinter import font as tkfont

import requests

HIBP_API_URL = "https://api.pwnedpasswords.com/range/"

COMMON_PASSWORDS = {
    "password", "123456", "12345678", "qwerty", "abc123", "letmein",
    "monkey", "111111", "iloveyou", "admin", "welcome", "password1",
}

# ---------------------------------------------------------------------------
# Theme
# ---------------------------------------------------------------------------
BLACK = "#0a0a0a"
PANEL = "#141414"
WHITE = "#f2f2f2"
GREY = "#8a8a8a"
RED = "#e11d2e"
RED_DIM = "#7a1119"
GREEN = "#3ddc72"
YELLOW = "#e0c341"


# ---------------------------------------------------------------------------
# Local strength scoring (no network required)
# ---------------------------------------------------------------------------

def calculate_entropy(password: str) -> float:
    pool_size = 0
    if re.search(r"[a-z]", password):
        pool_size += 26
    if re.search(r"[A-Z]", password):
        pool_size += 26
    if re.search(r"[0-9]", password):
        pool_size += 10
    if re.search(r"[%s]" % re.escape(string.punctuation), password):
        pool_size += len(string.punctuation)

    if pool_size == 0 or len(password) == 0:
        return 0.0

    return len(password) * math.log2(pool_size)


def strength_label(entropy: float) -> str:
    if entropy < 28:
        return "Very Weak"
    elif entropy < 36:
        return "Weak"
    elif entropy < 60:
        return "Reasonable"
    elif entropy < 128:
        return "Strong"
    else:
        return "Very Strong"


def strength_color(entropy: float) -> str:
    if entropy < 28:
        return RED
    elif entropy < 36:
        return "#e0673f"
    elif entropy < 60:
        return YELLOW
    elif entropy < 128:
        return GREEN
    else:
        return "#5be79c"


def check_local_weaknesses(password: str) -> list:
    warnings = []
    if password.lower() in COMMON_PASSWORDS:
        warnings.append("This is one of the most commonly used passwords in the world.")
    if len(password) < 8:
        warnings.append("Shorter than 8 characters -- easy to brute-force.")
    if re.fullmatch(r"[a-zA-Z]+", password):
        warnings.append("Letters only -- add numbers and symbols.")
    if re.fullmatch(r"[0-9]+", password):
        warnings.append("Digits only -- very easy to brute-force.")
    if re.search(r"(.)\1{2,}", password):
        warnings.append("Contains repeated characters (e.g. 'aaa').")
    if re.search(r"(0123|1234|2345|3456|4567|5678|6789|abcd|bcde|cdef)", password.lower()):
        warnings.append("Contains a sequential pattern (e.g. '1234', 'abcd').")
    return warnings


def check_breach(password: str) -> int:
    sha1_hash = hashlib.sha1(password.encode("utf-8")).hexdigest().upper()
    prefix, suffix = sha1_hash[:5], sha1_hash[5:]

    response = requests.get(
        f"{HIBP_API_URL}{prefix}",
        headers={"Add-Padding": "true"},
        timeout=10,
    )
    response.raise_for_status()

    for line in response.text.splitlines():
        hash_suffix, count = line.split(":")
        if hash_suffix == suffix:
            return int(count)
    return 0


# ---------------------------------------------------------------------------
# Graphical User Interface / GUI
# ---------------------------------------------------------------------------

class PasswordCheckerApp:
    def __init__(self, root):
        self.root = root
        root.title("Password Breach Checker")
        root.configure(bg=BLACK)
        root.geometry("560x620")
        root.minsize(480, 560)

        self.mono = tkfont.Font(family="Consolas", size=11)
        self.mono_bold = tkfont.Font(family="Consolas", size=11, weight="bold")
        self.title_font = tkfont.Font(family="Consolas", size=20, weight="bold")
        self.small = tkfont.Font(family="Consolas", size=9)

        self.show_password = tk.BooleanVar(value=False)
        self._build_layout()

    # Layout -------------------------------------------------------
    def _build_layout(self):
        # Header
        header = tk.Frame(self.root, bg=BLACK)
        header.pack(fill="x", padx=24, pady=(24, 8))

        bar = tk.Frame(header, bg=RED, width=4)
        bar.pack(side="left", fill="y")

        title = tk.Label(
            header, text="PASSWORD  CHECKER", bg=BLACK, fg=WHITE,
            font=self.title_font, anchor="w",
        )
        title.pack(side="left", padx=(12, 0))

        subtitle = tk.Label(
            self.root,
            text="Local strength scoring  +  HaveIBeenPwned breach lookup (k-anonymity)",
            bg=BLACK, fg=GREY, font=self.small, anchor="w",
        )
        subtitle.pack(fill="x", padx=28, pady=(0, 18))

        # Input panel
        input_panel = tk.Frame(self.root, bg=PANEL, highlightbackground=RED,
                                highlightthickness=1)
        input_panel.pack(fill="x", padx=24, pady=(0, 16))

        tk.Label(input_panel, text="PASSWORD", bg=PANEL, fg=RED,
                  font=self.small).pack(anchor="w", padx=16, pady=(14, 2))

        entry_row = tk.Frame(input_panel, bg=PANEL)
        entry_row.pack(fill="x", padx=16, pady=(0, 14))

        self.entry = tk.Entry(
            entry_row, show="*", bg=BLACK, fg=WHITE, insertbackground=RED,
            font=self.mono, relief="flat", highlightbackground=GREY,
            highlightcolor=RED, highlightthickness=1,
        )
        self.entry.pack(side="left", fill="x", expand=True, ipady=6, padx=(0, 8))
        self.entry.bind("<KeyRelease>", lambda e: self._on_type())
        self.entry.bind("<Return>", lambda e: self._run_breach_check())

        self.toggle_btn = self._make_button(entry_row, "SHOW", self._toggle_show, width=6)
        self.toggle_btn.pack(side="left")

        # Buttons row
        btn_row = tk.Frame(self.root, bg=BLACK)
        btn_row.pack(fill="x", padx=24, pady=(0, 16))

        self.check_btn = self._make_button(
            btn_row, "CHECK FOR BREACHES", self._run_breach_check, primary=True
        )
        self.check_btn.pack(side="left", fill="x", expand=True, ipady=6)

        # Strength section
        strength_panel = tk.Frame(self.root, bg=PANEL, highlightbackground="#333333",
                                   highlightthickness=1)
        strength_panel.pack(fill="x", padx=24, pady=(0, 16))

        row = tk.Frame(strength_panel, bg=PANEL)
        row.pack(fill="x", padx=16, pady=(14, 4))
        tk.Label(row, text="STRENGTH", bg=PANEL, fg=GREY, font=self.small).pack(side="left")
        self.strength_label = tk.Label(row, text="--", bg=PANEL, fg=WHITE,
                                        font=self.mono_bold)
        self.strength_label.pack(side="right")

        self.meter_bg = tk.Frame(strength_panel, bg="#2a2a2a", height=10)
        self.meter_bg.pack(fill="x", padx=16, pady=(0, 6))
        self.meter_fill = tk.Frame(self.meter_bg, bg=RED, height=10, width=0)
        self.meter_fill.place(x=0, y=0, relheight=1)

        self.entropy_label = tk.Label(strength_panel, text="Entropy: -- bits",
                                       bg=PANEL, fg=GREY, font=self.small, anchor="w")
        self.entropy_label.pack(fill="x", padx=16, pady=(0, 14))

        # Warnings
        tk.Label(self.root, text="WARNINGS", bg=BLACK, fg=RED,
                  font=self.small).pack(anchor="w", padx=28)
        self.warnings_frame = tk.Frame(self.root, bg=BLACK)
        self.warnings_frame.pack(fill="x", padx=24, pady=(4, 12))
        self.warnings_placeholder = tk.Label(
            self.warnings_frame, text="Start typing a password to see feedback.",
            bg=BLACK, fg=GREY, font=self.small, anchor="w", justify="left",
        )
        self.warnings_placeholder.pack(anchor="w")

        # Breach result
        result_panel = tk.Frame(self.root, bg=PANEL, highlightbackground="#333333",
                                 highlightthickness=1)
        result_panel.pack(fill="both", expand=True, padx=24, pady=(0, 24))

        tk.Label(result_panel, text="BREACH STATUS", bg=PANEL, fg=RED,
                  font=self.small).pack(anchor="w", padx=16, pady=(14, 4))
        self.result_label = tk.Label(
            result_panel, text="Not checked yet.", bg=PANEL, fg=GREY,
            font=self.mono, wraplength=480, justify="left", anchor="nw",
        )
        self.result_label.pack(anchor="w", padx=16, pady=(0, 14), fill="both")

    # Styled Button Helper ------------------------------------------
    def _make_button(self, parent, text, command, primary=False, width=None):
        bg = RED if primary else BLACK
        fg = WHITE if primary else WHITE
        active_bg = "#ff2f42" if primary else "#1e1e1e"
        btn = tk.Button(
            parent, text=text, command=command, bg=bg, fg=fg,
            activebackground=active_bg, activeforeground=WHITE,
            font=self.mono_bold, relief="flat", bd=0, cursor="hand2",
            highlightbackground=RED, highlightthickness=1 if not primary else 0,
        )
        if width:
            btn.configure(width=width)
        return btn

    # Behaviour -------------------------------------------------------
    def _toggle_show(self):
        self.show_password.set(not self.show_password.get())
        if self.show_password.get():
            self.entry.configure(show="")
            self.toggle_btn.configure(text="HIDE")
        else:
            self.entry.configure(show="*")
            self.toggle_btn.configure(text="SHOW")

    def _on_type(self):
        password = self.entry.get()

        entropy = calculate_entropy(password)
        label = strength_label(entropy) if password else "--"
        color = strength_color(entropy) if password else GREY

        self.strength_label.configure(text=label, fg=color)
        self.entropy_label.configure(text=f"Entropy: {entropy:.1f} bits")

        pct = min(entropy / 90.0, 1.0) if password else 0.0
        self.meter_bg.update_idletasks()
        total_width = self.meter_bg.winfo_width() or 1
        self.meter_fill.configure(bg=color, width=int(total_width * pct))

        for widget in self.warnings_frame.winfo_children():
            widget.destroy()

        if not password:
            self.warnings_placeholder = tk.Label(
                self.warnings_frame, text="Start typing a password to see feedback.",
                bg=BLACK, fg=GREY, font=self.small, anchor="w", justify="left",
            )
            self.warnings_placeholder.pack(anchor="w")
            return

        warnings = check_local_weaknesses(password)
        if not warnings:
            tk.Label(
                self.warnings_frame, text="✓  No obvious local weaknesses found.",
                bg=BLACK, fg=GREEN, font=self.small, anchor="w", justify="left",
            ).pack(anchor="w", pady=1)
        else:
            for w in warnings:
                tk.Label(
                    self.warnings_frame, text=f"⚠  {w}",
                    bg=BLACK, fg=RED, font=self.small, anchor="w",
                    justify="left", wraplength=500,
                ).pack(anchor="w", pady=1)

    def _run_breach_check(self):
        password = self.entry.get()
        if not password:
            self.result_label.configure(text="Enter a password first.", fg=GREY)
            return

        self.check_btn.configure(state="disabled", text="CHECKING...")
        self.result_label.configure(text="Contacting HaveIBeenPwned...", fg=GREY)

        thread = threading.Thread(target=self._breach_worker, args=(password,), daemon=True)
        thread.start()

    def _breach_worker(self, password):
        try:
            count = check_breach(password)
            self.root.after(0, self._show_breach_result, count, None)
        except requests.RequestException as e:
            self.root.after(0, self._show_breach_result, None, str(e))

    def _show_breach_result(self, count, error):
        self.check_btn.configure(state="normal", text="CHECK FOR BREACHES")
        if error is not None:
            self.result_label.configure(
                text=f"Could not reach HaveIBeenPwned API:\n{error}", fg=YELLOW
            )
            return
        if count > 0:
            self.result_label.configure(
                text=f"⚠  Found in {count:,} known breaches.\nDo NOT use this password.",
                fg=RED,
            )
        else:
            self.result_label.configure(
                text="✓  Not found in any known breach.", fg=GREEN
            )


def main():
    root = tk.Tk()
    app = PasswordCheckerApp(root)
    root.mainloop()


if __name__ == "__main__":
    main()
