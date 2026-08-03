"""
Random Password Generator - Advanced Tier
GUI application (tkinter) with:
  - Spinbox for length + checkboxes for character type selection
  - Cryptographically secure generation via the `secrets` module
  - Visual password strength indicator (Weak / Medium / Strong)
  - Guaranteed inclusion of at least one character from each selected type
  - "Copy to Clipboard" button (pyperclip), auto-copies on generation
  - Option to exclude ambiguous characters (0, O, l, 1, I, etc.)
  - In-session generation history (last 5 passwords, not persisted to file)

Run:  python password_generator_advanced.py

Note: requires `pyperclip` (pip install pyperclip). If pyperclip or a
clipboard backend is unavailable, the app still works — clipboard copy
will simply show an error message instead of crashing.
"""

import secrets
import string
import tkinter as tk
from tkinter import ttk, messagebox

try:
    import pyperclip
    PYPERCLIP_AVAILABLE = True
except ImportError:
    PYPERCLIP_AVAILABLE = False

MIN_LENGTH = 8
MAX_LENGTH = 64
HISTORY_LIMIT = 5

AMBIGUOUS_CHARS = "0O1lI|`'\""


class PasswordGeneratorApp(tk.Tk):
    def __init__(self):
        super().__init__()
        self.title("Secure Password Generator")
        self.geometry("460x620")
        self.resizable(False, False)
        self.configure(bg="#f4f6f7")

        self.history = []  # in-memory only, never written to disk

        self._build_widgets()

    # ---- UI construction -------------------------------------------------
    def _build_widgets(self):
        tk.Label(
            self, text="Secure Password Generator",
            font=("Segoe UI", 17, "bold"), bg="#f4f6f7", fg="#2c3e50"
        ).pack(pady=(15, 10))

        form = tk.Frame(self, bg="#f4f6f7")
        form.pack(pady=5)

        # Length control (Spinbox)
        tk.Label(form, text="Length:", bg="#f4f6f7", font=("Segoe UI", 11)).grid(
            row=0, column=0, sticky="e", padx=5, pady=6
        )
        self.length_var = tk.IntVar(value=12)
        self.length_spinbox = tk.Spinbox(
            form, from_=MIN_LENGTH, to=MAX_LENGTH, textvariable=self.length_var,
            width=8, justify="center"
        )
        self.length_spinbox.grid(row=0, column=1, sticky="w", padx=5, pady=6)

        # Character type checkboxes
        self.use_upper = tk.BooleanVar(value=True)
        self.use_lower = tk.BooleanVar(value=True)
        self.use_digits = tk.BooleanVar(value=True)
        self.use_symbols = tk.BooleanVar(value=False)
        self.exclude_ambiguous = tk.BooleanVar(value=False)

        checks = tk.Frame(self, bg="#f4f6f7")
        checks.pack(pady=5)

        tk.Checkbutton(
            checks, text="Uppercase (A-Z)", variable=self.use_upper,
            bg="#f4f6f7", font=("Segoe UI", 10)
        ).grid(row=0, column=0, sticky="w", padx=10, pady=2)
        tk.Checkbutton(
            checks, text="Lowercase (a-z)", variable=self.use_lower,
            bg="#f4f6f7", font=("Segoe UI", 10)
        ).grid(row=1, column=0, sticky="w", padx=10, pady=2)
        tk.Checkbutton(
            checks, text="Numbers (0-9)", variable=self.use_digits,
            bg="#f4f6f7", font=("Segoe UI", 10)
        ).grid(row=2, column=0, sticky="w", padx=10, pady=2)
        tk.Checkbutton(
            checks, text="Symbols (!@#$...)", variable=self.use_symbols,
            bg="#f4f6f7", font=("Segoe UI", 10)
        ).grid(row=3, column=0, sticky="w", padx=10, pady=2)
        tk.Checkbutton(
            checks, text="Exclude ambiguous characters (0, O, l, 1, I)",
            variable=self.exclude_ambiguous, bg="#f4f6f7", font=("Segoe UI", 10)
        ).grid(row=4, column=0, sticky="w", padx=10, pady=2)

        # Generate button
        tk.Button(
            self, text="Generate Password", command=self.on_generate,
            bg="#2980b9", fg="white", font=("Segoe UI", 11, "bold"),
            relief="flat", padx=12, pady=6
        ).pack(pady=12)

        # Result display
        result_frame = tk.Frame(self, bg="#ecf0f1")
        result_frame.pack(pady=5, fill="x", padx=20)

        self.password_var = tk.StringVar(value="")
        tk.Entry(
            result_frame, textvariable=self.password_var, font=("Consolas", 13),
            justify="center", state="readonly", readonlybackground="#ecf0f1"
        ).pack(fill="x", padx=10, pady=10)

        # Strength indicator
        self.strength_label = tk.Label(
            self, text="Strength: —", font=("Segoe UI", 11, "bold"),
            bg="#f4f6f7", fg="#7f8c8d"
        )
        self.strength_label.pack(pady=(0, 5))

        self.strength_bar = tk.Frame(self, bg="#dcdde1", height=14, width=380)
        self.strength_bar.pack(pady=(0, 10))
        self.strength_bar.pack_propagate(False)
        self.strength_fill = tk.Frame(self.strength_bar, bg="#dcdde1", height=14)
        self.strength_fill.place(x=0, y=0, relheight=1, width=0)

        # Copy to clipboard button
        tk.Button(
            self, text="Copy to Clipboard", command=self.on_copy,
            bg="#27ae60", fg="white", font=("Segoe UI", 10, "bold"),
            relief="flat", padx=10, pady=5
        ).pack(pady=(0, 10))

        # History
        tk.Label(
            self, text="Recent History (this session only):",
            bg="#f4f6f7", font=("Segoe UI", 10, "bold"), fg="#2c3e50"
        ).pack(pady=(5, 0))

        self.history_listbox = tk.Listbox(
            self, height=5, font=("Consolas", 10), justify="center"
        )
        self.history_listbox.pack(fill="x", padx=20, pady=8)

    # ---- Core generation logic --------------------------------------------
    def _build_pools(self):
        pools = []
        if self.use_upper.get():
            pools.append(string.ascii_uppercase)
        if self.use_lower.get():
            pools.append(string.ascii_lowercase)
        if self.use_digits.get():
            pools.append(string.digits)
        if self.use_symbols.get():
            pools.append(string.punctuation)

        if self.exclude_ambiguous.get():
            pools = [
                "".join(c for c in pool if c not in AMBIGUOUS_CHARS)
                for pool in pools
            ]
            pools = [p for p in pools if p]  # drop pools emptied entirely

        return pools

    def _generate_secure_password(self, length, pools):
        """
        Uses `secrets` (cryptographically secure) for all random choices.
        Guarantees at least one character from each selected pool, then
        fills the remainder randomly from the combined pool, and finally
        shuffles using a secure Fisher-Yates shuffle.
        """
        combined = "".join(pools)

        # Guarantee at least one char from each selected type
        password_chars = [secrets.choice(pool) for pool in pools]

        # Fill the rest
        remaining = length - len(password_chars)
        password_chars += [secrets.choice(combined) for _ in range(remaining)]

        # Secure shuffle (Fisher-Yates using secrets.randbelow)
        for i in range(len(password_chars) - 1, 0, -1):
            j = secrets.randbelow(i + 1)
            password_chars[i], password_chars[j] = password_chars[j], password_chars[i]

        return "".join(password_chars)

    def _score_strength(self, password, pools_used_count):
        """Simple strength heuristic based on length and character diversity."""
        length = len(password)
        score = 0

        if length >= 8:
            score += 1
        if length >= 12:
            score += 1
        if length >= 16:
            score += 1
        score += pools_used_count  # up to +4 for using all 4 types

        if score <= 2:
            return "Weak", "#e74c3c"
        elif score <= 4:
            return "Medium", "#f39c12"
        else:
            return "Strong", "#2ecc71"

    # ---- Event handlers -----------------------------------------------
    def on_generate(self):
        length = self.length_var.get()

        if length < MIN_LENGTH:
            messagebox.showerror(
                "Invalid length", f"Length must be at least {MIN_LENGTH}."
            )
            return
        if length > MAX_LENGTH:
            messagebox.showerror(
                "Invalid length", f"Length must be at most {MAX_LENGTH}."
            )
            return

        pools = self._build_pools()
        if len(pools) < 2:
            messagebox.showerror(
                "Selection error",
                "Please select at least 2 character types "
                "(and make sure excluding ambiguous characters "
                "hasn't emptied a selected type).",
            )
            return
        if length < len(pools):
            messagebox.showerror(
                "Invalid length",
                f"Length must be at least {len(pools)} to include "
                "one character from each selected type.",
            )
            return

        password = self._generate_secure_password(length, pools)
        self.password_var.set(password)

        # Strength indicator
        label, color = self._score_strength(password, len(pools))
        self.strength_label.configure(text=f"Strength: {label}", fg=color)
        max_width = 380
        fill_width = int(max_width * min(1.0, (len(pools) + (len(password) >= 16)) / 5))
        self.strength_fill.configure(bg=color)
        self.strength_fill.place(x=0, y=0, relheight=1, width=fill_width)

        # History (last 5, session-only)
        self.history.insert(0, password)
        self.history = self.history[:HISTORY_LIMIT]
        self._refresh_history_listbox()

        # Auto-copy to clipboard
        self._copy_to_clipboard(password, silent=True)

    def _refresh_history_listbox(self):
        self.history_listbox.delete(0, tk.END)
        for pw in self.history:
            self.history_listbox.insert(tk.END, pw)

    def _copy_to_clipboard(self, text, silent=False):
        if not PYPERCLIP_AVAILABLE:
            if not silent:
                messagebox.showerror(
                    "Clipboard unavailable",
                    "pyperclip is not installed. Run: pip install pyperclip",
                )
            return
        try:
            pyperclip.copy(text)
        except Exception as e:
            if not silent:
                messagebox.showerror(
                    "Clipboard error", f"Could not copy to clipboard: {e}"
                )

    def on_copy(self):
        password = self.password_var.get()
        if not password:
            messagebox.showwarning(
                "Nothing to copy", "Generate a password first."
            )
            return
        self._copy_to_clipboard(password, silent=False)
        messagebox.showinfo("Copied", "Password copied to clipboard!")


if __name__ == "__main__":
    app = PasswordGeneratorApp()
    app.mainloop()
