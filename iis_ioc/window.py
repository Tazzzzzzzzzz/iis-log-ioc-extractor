"""A small window: pick logs, press a button, get the Excel file."""

from __future__ import annotations

import os
import queue
import subprocess
import sys
import threading
import tkinter as tk
from datetime import datetime
from pathlib import Path
from tkinter import filedialog, messagebox, ttk

from .extract import analyse
from .parser import find_logs
from .report import write_report


def open_file(path: Path) -> None:
    if sys.platform == "win32":
        os.startfile(path)
    else:
        subprocess.Popen(["open" if sys.platform == "darwin" else "xdg-open", str(path)])


class Window:
    def __init__(self, root: tk.Tk) -> None:
        self.root = root
        self.files: list[Path] = []
        self.report: Path | None = None
        self.messages: queue.Queue = queue.Queue()
        self.hide = tk.BooleanVar(value=True)
        self.status = tk.StringVar(value="Choose one or more IIS logs to start.")

        root.title("IIS Log IOC Extractor")
        root.geometry("680x420")
        root.minsize(560, 360)
        frame = ttk.Frame(root, padding=16)
        frame.pack(fill="both", expand=True)

        buttons = ttk.Frame(frame)
        buttons.pack(fill="x")
        self.choose = ttk.Button(buttons, text="Choose logs...", command=self.choose_files)
        self.folder = ttk.Button(buttons, text="Choose folder...", command=self.choose_folder)
        self.clear = ttk.Button(buttons, text="Clear", command=self.clear_files)
        for button in (self.choose, self.folder, self.clear):
            button.pack(side="left", padx=(0, 8))

        self.list = tk.Listbox(frame, activestyle="none")
        self.list.pack(fill="both", expand=True, pady=12)
        self.secrets = ttk.Checkbutton(
            frame, variable=self.hide, text="Hide passwords, tokens and session ids")
        self.secrets.pack(anchor="w")
        self.bar = ttk.Progressbar(frame, maximum=100)
        self.bar.pack(fill="x", pady=(12, 4))
        ttk.Label(frame, textvariable=self.status, wraplength=640).pack(anchor="w")

        actions = ttk.Frame(frame)
        actions.pack(fill="x", pady=(12, 0))
        self.create = ttk.Button(actions, text="Create Excel report", command=self.start)
        self.create.pack(side="left", padx=(0, 8))
        self.open = ttk.Button(actions, text="Open report", state="disabled",
                               command=lambda: open_file(self.report))
        self.open.pack(side="left")

    def add(self, paths: list[Path]) -> None:
        for path in find_logs(paths):
            if path not in self.files:
                self.files.append(path)
                self.list.insert("end", str(path))
        self.status.set(f"{len(self.files)} log file(s) ready." if self.files
                        else "No .log, .txt or .gz files found there.")

    def choose_files(self) -> None:
        self.add([Path(p) for p in filedialog.askopenfilenames(
            title="Choose IIS logs",
            filetypes=[("IIS logs", "*.log *.txt *.gz"), ("All files", "*.*")])])

    def choose_folder(self) -> None:
        if folder := filedialog.askdirectory(title="Choose a folder of IIS logs"):
            self.add([Path(folder)])

    def clear_files(self) -> None:
        self.files.clear()
        self.list.delete(0, "end")
        self.status.set("Choose one or more IIS logs to start.")

    def start(self) -> None:
        if not self.files:
            messagebox.showinfo("No logs chosen", "Choose at least one IIS log first.")
            return
        output = filedialog.asksaveasfilename(
            title="Save the report as", defaultextension=".xlsx",
            initialfile=f"iis-ioc-report-{datetime.now():%Y%m%d-%H%M}.xlsx",
            filetypes=[("Excel workbook", "*.xlsx")])
        if output:
            self.begin(Path(output))

    def begin(self, output: Path) -> None:
        self._enable(False)
        self.open["state"] = "disabled"
        self.bar["value"] = 0
        self.status.set("Reading logs...")
        threading.Thread(
            target=self._work, args=(list(self.files), output, self.hide.get()), daemon=True
        ).start()
        self.root.after(100, self._poll)

    def _enable(self, on: bool) -> None:
        for widget in (self.choose, self.folder, self.clear, self.create, self.secrets):
            widget["state"] = "normal" if on else "disabled"

    def _work(self, files: list[Path], output: Path, hide: bool) -> None:
        # Runs off the main thread, so it only talks to the window by queue.
        try:
            total = sum(f.stat().st_size for f in files) or 1
            done = shown = 0

            def progress(size: int) -> None:
                nonlocal done, shown
                done += size
                percent = min(95, done * 95 // total)
                if percent > shown:
                    shown = percent
                    self.messages.put(("progress", percent))

            result = analyse(files, hide, progress)
            if result.records == 0:
                notes = "\n".join(result.warnings()) or "No requests found."
                self.messages.put(("error", f"No report was made.\n\n{notes}"))
                return
            self.messages.put(("status", "Writing the Excel file..."))
            write_report(result, output)
            self.messages.put(("done", (output, result)))
        except PermissionError:
            self.messages.put(("error", f"Could not write {output.name}. "
                                        "If it is open in Excel, close it and try again."))
        except Exception as error:  # show it, since there is no console to print to
            self.messages.put(("error", f"{type(error).__name__}: {error}"))

    def _poll(self) -> None:
        while not self.messages.empty():
            kind, value = self.messages.get()
            if kind == "progress":
                self.bar["value"] = value
            elif kind == "status":
                self.status.set(value)
            elif kind == "error":
                self.bar["value"] = 0
                self.status.set("Stopped.")
                self._enable(True)
                messagebox.showerror("Something went wrong", value)
                return
            else:
                self.report, result = value
                self.bar["value"] = 100
                counts = ", ".join(
                    f"{result.findings_total[s]:,} {s.lower()}" for s in result.findings)
                self.status.set(f"Done. {result.records:,} requests read. Flagged: {counts}.")
                self._enable(True)
                self.open["state"] = "normal"
                return
        self.root.after(100, self._poll)


def run() -> None:
    root = tk.Tk()
    Window(root)
    root.mainloop()
