import pandas as pd
import requests
import time
import tkinter as tk
from tkinter import ttk, messagebox, filedialog
import threading
import json
import os
from datetime import datetime

# === CONFIGURATION ===
API_KEY = 'YOUR_API_KEY_HERE'  # Get your free key at https://www.virustotal.com/gui/join-us
RATE_LIMIT = 4
HISTORY_FILE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "scan_history.json")

# === COLORS ===
BG = "#1a1a2e"
BG2 = "#16213e"
ACCENT = "#0f3460"
GREEN = "#00e676"
RED = "#ff1744"
YELLOW = "#ffea00"
ORANGE = "#ff9100"
WHITE = "#e0e0e0"
GRAY = "#888888"
CYAN = "#00e5ff"
PURPLE = "#bb86fc"

# === HISTORY ===
def load_history():
    if os.path.exists(HISTORY_FILE):
        try:
            with open(HISTORY_FILE, "r") as f:
                return json.load(f)
        except:
            return []
    return []

def save_history(history):
    with open(HISTORY_FILE, "w") as f:
        json.dump(history, f, indent=2)

# === VIRUSTOTAL QUERY ===
def query_virustotal(ip):
    url = f"https://www.virustotal.com/api/v3/ip_addresses/{ip}"
    headers = {"x-apikey": API_KEY}
    try:
        response = requests.get(url, headers=headers, timeout=10)
        if response.status_code == 200:
            data = response.json()
            stats = data.get("data", {}).get("attributes", {}).get("last_analysis_stats", {})
            return {
                "IP": ip,
                "Harmless": stats.get("harmless", 0),
                "Malicious": stats.get("malicious", 0),
                "Suspicious": stats.get("suspicious", 0),
                "Undetected": stats.get("undetected", 0),
                "Error": ""
            }
        else:
            return {"IP": ip, "Harmless": 0, "Malicious": 0, "Suspicious": 0, "Undetected": 0, "Error": f"HTTP {response.status_code}"}
    except Exception as e:
        return {"IP": ip, "Harmless": 0, "Malicious": 0, "Suspicious": 0, "Undetected": 0, "Error": str(e)}

# === MAIN APP ===
class BulkIPScanner:
    def __init__(self, root):
        self.root = root
        self.root.title("Bulk IP Scanner")
        self.root.geometry("860x720")
        self.root.configure(bg=BG)
        self.root.minsize(800, 650)
        self.results = []
        self.scanning = False
        self.dot_count = 0
        self.history = load_history()

        # Title bar
        title_frame = tk.Frame(root, bg=ACCENT, pady=12)
        title_frame.pack(fill=tk.X)
        tk.Label(title_frame, text="🛡️  Bulk IP Scanner", font=("Segoe UI", 18, "bold"), bg=ACCENT, fg=WHITE).pack(side=tk.LEFT, padx=20)
        

        # === TABS ===
        self.tab_frame = tk.Frame(root, bg=BG)
        self.tab_frame.pack(fill=tk.X, padx=20, pady=(10, 0))

        self.tab_scan_btn = tk.Button(self.tab_frame, text="⚡ Scanner", command=self.show_scan_tab,
                                       font=("Segoe UI", 11, "bold"), bg=GREEN, fg="#000",
                                       relief=tk.FLAT, padx=20, pady=5, cursor="hand2")
        self.tab_scan_btn.pack(side=tk.LEFT)

        self.tab_history_btn = tk.Button(self.tab_frame, text=f"📜 History ({len(self.history)})", command=self.show_history_tab,
                                          font=("Segoe UI", 11), bg="#333", fg=WHITE,
                                          relief=tk.FLAT, padx=20, pady=5, cursor="hand2")
        self.tab_history_btn.pack(side=tk.LEFT, padx=(5, 0))

        # === SCAN TAB ===
        self.scan_frame = tk.Frame(root, bg=BG)

        # Input area
        input_frame = tk.Frame(self.scan_frame, bg=BG, pady=8)
        input_frame.pack(fill=tk.X, padx=20)
        tk.Label(input_frame, text="Enter IPs (one per line or comma-separated):", font=("Segoe UI", 10), bg=BG, fg=WHITE).pack(anchor=tk.W)
        self.ip_entry = tk.Text(input_frame, height=3, font=("Consolas", 11), bg=BG2, fg=GREEN,
                                insertbackground=GREEN, relief=tk.FLAT, bd=0, padx=10, pady=8)
        self.ip_entry.pack(fill=tk.X, pady=(5, 0))

        # Buttons row
        btn_frame = tk.Frame(self.scan_frame, bg=BG, pady=8)
        btn_frame.pack(fill=tk.X, padx=20)

        self.scan_btn = tk.Button(btn_frame, text="⚡ SCAN", command=self.run_scan,
                                   font=("Segoe UI", 12, "bold"), bg=GREEN, fg="#000",
                                   activebackground="#00c853", activeforeground="#000",
                                   relief=tk.FLAT, padx=25, pady=6, cursor="hand2")
        self.scan_btn.pack(side=tk.LEFT)

        self.export_btn = tk.Button(btn_frame, text="📁 Export", command=self.export,
                                     font=("Segoe UI", 10), bg=ACCENT, fg=WHITE,
                                     activebackground="#1a4a8a", activeforeground=WHITE,
                                     relief=tk.FLAT, padx=15, pady=6, cursor="hand2", state=tk.DISABLED)
        self.export_btn.pack(side=tk.LEFT, padx=(15, 0))

        self.clear_btn = tk.Button(btn_frame, text="🗑️ Clear", command=self.clear_all,
                                    font=("Segoe UI", 10), bg="#333", fg=WHITE,
                                    activebackground="#555", activeforeground=WHITE,
                                    relief=tk.FLAT, padx=15, pady=6, cursor="hand2")
        self.clear_btn.pack(side=tk.LEFT, padx=(15, 0))

        self.status_label = tk.Label(btn_frame, text="Ready", font=("Segoe UI", 10), bg=BG, fg=GRAY)
        self.status_label.pack(side=tk.RIGHT)

        # Live activity log
        log_frame = tk.Frame(self.scan_frame, bg=BG)
        log_frame.pack(fill=tk.X, padx=20, pady=(0, 5))
        tk.Label(log_frame, text="Activity Log:", font=("Segoe UI", 9), bg=BG, fg=GRAY).pack(anchor=tk.W)
        self.log_box = tk.Text(log_frame, height=4, font=("Consolas", 9), bg="#0d0d1a", fg=CYAN,
                               relief=tk.FLAT, bd=0, padx=8, pady=5, state=tk.DISABLED, wrap=tk.WORD)
        self.log_box.pack(fill=tk.X)
        for tag, color in [("green", GREEN), ("red", RED), ("yellow", YELLOW), ("orange", ORANGE),
                           ("cyan", CYAN), ("white", WHITE), ("gray", GRAY), ("purple", PURPLE)]:
            self.log_box.tag_configure(tag, foreground=color)

        # Stats bar
        stats_frame = tk.Frame(self.scan_frame, bg=BG2, pady=6)
        stats_frame.pack(fill=tk.X, padx=20, pady=(0, 5))
        self.stat_clean = tk.Label(stats_frame, text="🟢 Clean: 0", font=("Segoe UI", 10, "bold"), bg=BG2, fg=GREEN)
        self.stat_clean.pack(side=tk.LEFT, padx=(15, 20))
        self.stat_mal = tk.Label(stats_frame, text="🔴 Malicious: 0", font=("Segoe UI", 10, "bold"), bg=BG2, fg=RED)
        self.stat_mal.pack(side=tk.LEFT, padx=(0, 20))
        self.stat_sus = tk.Label(stats_frame, text="🟡 Suspicious: 0", font=("Segoe UI", 10, "bold"), bg=BG2, fg=YELLOW)
        self.stat_sus.pack(side=tk.LEFT, padx=(0, 20))
        self.stat_err = tk.Label(stats_frame, text="⚠️ Errors: 0", font=("Segoe UI", 10, "bold"), bg=BG2, fg=ORANGE)
        self.stat_err.pack(side=tk.LEFT)
        self.stat_time = tk.Label(stats_frame, text="", font=("Segoe UI", 9), bg=BG2, fg=GRAY)
        self.stat_time.pack(side=tk.RIGHT, padx=15)

        # Results table
        table_frame = tk.Frame(self.scan_frame, bg=BG)
        table_frame.pack(fill=tk.BOTH, expand=True, padx=20, pady=(0, 15))

        style = ttk.Style()
        style.theme_use("clam")
        style.configure("Custom.Treeview", background=BG2, foreground=WHITE, fieldbackground=BG2,
                         font=("Consolas", 10), rowheight=28, borderwidth=0)
        style.configure("Custom.Treeview.Heading", background=ACCENT, foreground=WHITE,
                         font=("Segoe UI", 10, "bold"), borderwidth=0)
        style.map("Custom.Treeview", background=[("selected", "#0a4d8a")])

        cols = ("Status", "IP", "Harmless", "Malicious", "Suspicious", "Undetected", "Error")
        self.tree = ttk.Treeview(table_frame, columns=cols, show="headings", style="Custom.Treeview")
        widths = {"Status": 60, "IP": 140, "Harmless": 85, "Malicious": 85, "Suspicious": 85, "Undetected": 90, "Error": 120}
        for col in cols:
            self.tree.heading(col, text=col)
            self.tree.column(col, width=widths[col], anchor=tk.CENTER)
        self.tree.column("IP", anchor=tk.W)
        self.tree.column("Error", anchor=tk.W)
        self.tree.tag_configure("clean", foreground=GREEN)
        self.tree.tag_configure("malicious", foreground=RED)
        self.tree.tag_configure("suspicious", foreground=YELLOW)
        self.tree.tag_configure("error", foreground=ORANGE)

        scrollbar = ttk.Scrollbar(table_frame, orient=tk.VERTICAL, command=self.tree.yview)
        self.tree.configure(yscrollcommand=scrollbar.set)
        self.tree.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)
        scrollbar.pack(side=tk.RIGHT, fill=tk.Y)

        # === HISTORY TAB ===
        self.history_frame = tk.Frame(root, bg=BG)

        # History controls
        hist_ctrl = tk.Frame(self.history_frame, bg=BG, pady=10)
        hist_ctrl.pack(fill=tk.X, padx=20)

        # Search
        tk.Label(hist_ctrl, text="🔍", font=("Segoe UI", 12), bg=BG, fg=WHITE).pack(side=tk.LEFT)
        self.hist_search = tk.Entry(hist_ctrl, font=("Consolas", 11), bg=BG2, fg=CYAN,
                                     insertbackground=CYAN, relief=tk.FLAT, width=25)
        self.hist_search.pack(side=tk.LEFT, padx=(5, 15))
        self.hist_search.insert(0, "Search IPs...")
        self.hist_search.bind("<FocusIn>", lambda e: self.hist_search.delete(0, tk.END) if self.hist_search.get() == "Search IPs..." else None)
        self.hist_search.bind("<FocusOut>", lambda e: self.hist_search.insert(0, "Search IPs...") if not self.hist_search.get() else None)
        self.hist_search.bind("<KeyRelease>", lambda e: self.filter_history())

        self.rescan_btn = tk.Button(hist_ctrl, text="🔄 Re-scan Selected", command=self.rescan_selected,
                                     font=("Segoe UI", 10), bg=CYAN, fg="#000",
                                     relief=tk.FLAT, padx=12, pady=4, cursor="hand2")
        self.rescan_btn.pack(side=tk.LEFT, padx=(0, 10))

        self.clear_hist_btn = tk.Button(hist_ctrl, text="🗑️ Clear History", command=self.clear_history,
                                         font=("Segoe UI", 10), bg="#333", fg=WHITE,
                                         relief=tk.FLAT, padx=12, pady=4, cursor="hand2")
        self.clear_hist_btn.pack(side=tk.LEFT)

        self.hist_count_label = tk.Label(hist_ctrl, text="", font=("Segoe UI", 9), bg=BG, fg=GRAY)
        self.hist_count_label.pack(side=tk.RIGHT)

        # History table
        hist_table_frame = tk.Frame(self.history_frame, bg=BG)
        hist_table_frame.pack(fill=tk.BOTH, expand=True, padx=20, pady=(0, 15))

        hist_cols = ("Status", "IP", "Malicious", "Suspicious", "Harmless", "Last Scanned", "Scan Count")
        self.hist_tree = ttk.Treeview(hist_table_frame, columns=hist_cols, show="headings", style="Custom.Treeview")
        hist_widths = {"Status": 60, "IP": 150, "Malicious": 85, "Suspicious": 85, "Harmless": 85, "Last Scanned": 160, "Scan Count": 90}
        for col in hist_cols:
            self.hist_tree.heading(col, text=col)
            self.hist_tree.column(col, width=hist_widths[col], anchor=tk.CENTER)
        self.hist_tree.column("IP", anchor=tk.W)
        self.hist_tree.column("Last Scanned", anchor=tk.CENTER)
        self.hist_tree.tag_configure("clean", foreground=GREEN)
        self.hist_tree.tag_configure("malicious", foreground=RED)
        self.hist_tree.tag_configure("suspicious", foreground=YELLOW)
        self.hist_tree.tag_configure("error", foreground=ORANGE)

        hist_scroll = ttk.Scrollbar(hist_table_frame, orient=tk.VERTICAL, command=self.hist_tree.yview)
        self.hist_tree.configure(yscrollcommand=hist_scroll.set)
        self.hist_tree.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)
        hist_scroll.pack(side=tk.RIGHT, fill=tk.Y)

        # Duplicate warning label (shown on scan tab)
        self.dupe_label = tk.Label(self.scan_frame, text="", font=("Segoe UI", 9), bg=BG, fg=PURPLE)

        # Show scan tab by default
        self.show_scan_tab()

    def show_scan_tab(self):
        self.history_frame.pack_forget()
        self.scan_frame.pack(fill=tk.BOTH, expand=True)
        self.tab_scan_btn.config(bg=GREEN, fg="#000", font=("Segoe UI", 11, "bold"))
        self.tab_history_btn.config(bg="#333", fg=WHITE, font=("Segoe UI", 11))

    def show_history_tab(self):
        self.scan_frame.pack_forget()
        self.history_frame.pack(fill=tk.BOTH, expand=True)
        self.tab_history_btn.config(bg=PURPLE, fg="#000", font=("Segoe UI", 11, "bold"))
        self.tab_scan_btn.config(bg="#333", fg=WHITE, font=("Segoe UI", 11))
        self.populate_history()

    def populate_history(self, filter_text=""):
        for row in self.hist_tree.get_children():
            self.hist_tree.delete(row)
        filtered = self.history
        if filter_text and filter_text != "Search IPs...":
            filtered = [h for h in self.history if filter_text.lower() in h["IP"].lower()]
        # Sort: malicious first
        def sort_key(h):
            if int(h.get("Malicious", 0)) > 0: return (0, -int(h["Malicious"]))
            if int(h.get("Suspicious", 0)) > 0: return (1, -int(h["Suspicious"]))
            return (2, 0)
        filtered.sort(key=sort_key)
        for h in filtered:
            mal = int(h.get("Malicious", 0))
            sus = int(h.get("Suspicious", 0))
            if mal > 0:
                icon, tag = "🔴", "malicious"
            elif sus > 0:
                icon, tag = "🟡", "suspicious"
            else:
                icon, tag = "🟢", "clean"
            self.hist_tree.insert("", tk.END, values=(
                icon, h["IP"], h.get("Malicious", 0), h.get("Suspicious", 0),
                h.get("Harmless", 0), h.get("last_scanned", "?"), h.get("scan_count", 1)
            ), tags=(tag,))
        self.hist_count_label.config(text=f"{len(filtered)} unique IP(s) in history")
        self.tab_history_btn.config(text=f"📜 History ({len(self.history)})")

    def filter_history(self):
        self.populate_history(self.hist_search.get())

    def update_history(self, result):
        ip = result["IP"]
        if result["Error"]:
            return
        now = datetime.now().strftime("%Y-%m-%d %H:%M")
        for h in self.history:
            if h["IP"] == ip:
                h["Harmless"] = result["Harmless"]
                h["Malicious"] = result["Malicious"]
                h["Suspicious"] = result["Suspicious"]
                h["Undetected"] = result["Undetected"]
                h["last_scanned"] = now
                h["scan_count"] = h.get("scan_count", 1) + 1
                save_history(self.history)
                return
        self.history.append({
            "IP": ip,
            "Harmless": result["Harmless"],
            "Malicious": result["Malicious"],
            "Suspicious": result["Suspicious"],
            "Undetected": result["Undetected"],
            "last_scanned": now,
            "scan_count": 1
        })
        save_history(self.history)

    def check_duplicates(self, ips):
        """Check which IPs have been scanned before and warn."""
        dupes = []
        for ip in ips:
            for h in self.history:
                if h["IP"] == ip:
                    dupes.append((ip, h.get("last_scanned", "?"), h.get("Malicious", 0)))
                    break
        return dupes

    def rescan_selected(self):
        selected = self.hist_tree.selection()
        if not selected:
            messagebox.showwarning("Nothing selected", "Select one or more IPs from the history to re-scan.")
            return
        ips = []
        for item in selected:
            vals = self.hist_tree.item(item, "values")
            ips.append(vals[1])  # IP column
        self.show_scan_tab()
        self.ip_entry.delete("1.0", tk.END)
        self.ip_entry.insert("1.0", "\n".join(ips))
        self.run_scan()

    def clear_history(self):
        if messagebox.askyesno("Clear History", "Delete all scan history? This can't be undone."):
            self.history = []
            save_history(self.history)
            self.populate_history()
            self.tab_history_btn.config(text="📜 History (0)")

    def log(self, msg, tag="cyan"):
        self.log_box.config(state=tk.NORMAL)
        self.log_box.insert(tk.END, msg + "\n", tag)
        self.log_box.see(tk.END)
        self.log_box.config(state=tk.DISABLED)

    def animate_dots(self, ip, idx, total):
        if not self.scanning:
            return
        self.dot_count = (self.dot_count + 1) % 4
        dots = "." * self.dot_count + " " * (3 - self.dot_count)
        self.status_label.config(text=f"🔍 Scanning {ip} ({idx}/{total}){dots}", fg=CYAN)
        if self.scanning:
            self.root.after(400, self.animate_dots, ip, idx, total)

    def classify(self, result):
        if result["Error"]:
            return "⚠️", "error"
        if int(result["Malicious"]) > 0:
            return "🔴", "malicious"
        if int(result["Suspicious"]) > 0:
            return "🟡", "suspicious"
        return "🟢", "clean"

    def update_stats(self):
        clean = sum(1 for r in self.results if not r["Error"] and int(r["Malicious"]) == 0 and int(r["Suspicious"]) == 0)
        mal = sum(1 for r in self.results if not r["Error"] and int(r["Malicious"]) > 0)
        sus = sum(1 for r in self.results if not r["Error"] and int(r["Suspicious"]) > 0 and int(r["Malicious"]) == 0)
        err = sum(1 for r in self.results if r["Error"])
        self.stat_clean.config(text=f"🟢 Clean: {clean}")
        self.stat_mal.config(text=f"🔴 Malicious: {mal}")
        self.stat_sus.config(text=f"🟡 Suspicious: {sus}")
        self.stat_err.config(text=f"⚠️ Errors: {err}")

    def populate_table(self):
        for row in self.tree.get_children():
            self.tree.delete(row)
        def sort_key(r):
            if r["Error"]: return (3, 0)
            if int(r["Malicious"]) > 0: return (0, -int(r["Malicious"]))
            if int(r["Suspicious"]) > 0: return (1, -int(r["Suspicious"]))
            return (2, 0)
        sorted_results = sorted(self.results, key=sort_key)
        for r in sorted_results:
            icon, tag = self.classify(r)
            self.tree.insert("", tk.END, values=(
                icon, r["IP"], r["Harmless"], r["Malicious"],
                r["Suspicious"], r["Undetected"], r["Error"]
            ), tags=(tag,))

    def run_scan(self):
        raw = self.ip_entry.get("1.0", tk.END).strip()
        ips = [ip.strip() for ip in raw.replace("\n", ",").split(",") if ip.strip()]
        if not ips:
            messagebox.showwarning("No IPs", "Please enter at least one IP address.")
            return

        self.scan_btn.config(state=tk.DISABLED, text="⏳ Scanning...", bg=YELLOW, fg="#000")
        self.export_btn.config(state=tk.DISABLED)
        self.results = []
        self.scanning = True
        for row in self.tree.get_children():
            self.tree.delete(row)

        self.log_box.config(state=tk.NORMAL)
        self.log_box.delete("1.0", tk.END)
        self.log_box.config(state=tk.DISABLED)

        # Check for duplicates
        dupes = self.check_duplicates(ips)
        if dupes:
            self.log(f"📋 {len(dupes)} IP(s) found in history — re-scanning with fresh data:", "purple")
            for ip, when, mal in dupes:
                tag = "red" if int(mal) > 0 else "green"
                self.log(f"   {ip} — last scanned {when}, {mal} malicious", tag)
            self.log("", "gray")

        self.log(f"🚀 Starting scan of {len(ips)} IP(s)...", "white")
        self.log(f"   Rate limit: 1 request every {RATE_LIMIT}s", "gray")
        self.log("", "gray")

        def do_scan():
            start = time.time()
            for i, ip in enumerate(ips):
                self.log(f"🔎 [{i+1}/{len(ips)}] Querying {ip}...", "cyan")
                self.animate_dots(ip, i + 1, len(ips))

                t0 = time.time()
                result = query_virustotal(ip)
                query_time = round(time.time() - t0, 2)

                self.results.append(result)
                self.populate_table()
                self.update_stats()
                self.update_history(result)

                icon, tag = self.classify(result)
                if result["Error"]:
                    self.log(f"   ⚠️  Error: {result['Error']} ({query_time}s)", "orange")
                elif int(result["Malicious"]) > 0:
                    self.log(f"   🔴 MALICIOUS — {result['Malicious']} detections! ({query_time}s)", "red")
                elif int(result["Suspicious"]) > 0:
                    self.log(f"   🟡 Suspicious — {result['Suspicious']} flags ({query_time}s)", "yellow")
                else:
                    self.log(f"   🟢 Clean — no threats detected ({query_time}s)", "green")

                if i < len(ips) - 1:
                    self.log(f"   ⏳ Waiting {RATE_LIMIT}s for rate limit...", "gray")
                    time.sleep(RATE_LIMIT)
                    self.log(f"   ✓ Ready for next IP", "gray")

            elapsed = round(time.time() - start, 1)
            self.scanning = False
            self.log("", "gray")
            self.log(f"✅ All done! Scanned {len(ips)} IP(s) in {elapsed}s", "green")
            self.log(f"   📁 Hit Export to save  |  📜 Check History tab for past scans", "white")
            self.status_label.config(text=f"✅ Scan complete! ({elapsed}s)", fg=GREEN)
            self.stat_time.config(text=f"⏱️ {elapsed}s")
            self.scan_btn.config(state=tk.NORMAL, text="⚡ SCAN", bg=GREEN, fg="#000")
            self.export_btn.config(state=tk.NORMAL)
            self.tab_history_btn.config(text=f"📜 History ({len(self.history)})")

        threading.Thread(target=do_scan, daemon=True).start()

    def export(self):
        if not self.results:
            messagebox.showwarning("Nothing to export", "Run a scan first.")
            return
        path = filedialog.asksaveasfilename(defaultextension=".xlsx",
                                             filetypes=[("Excel files", "*.xlsx")],
                                             initialfile="vt_results.xlsx")
        if path:
            df = pd.DataFrame(self.results)
            df.to_excel(path, index=False)
            self.log(f"📁 Exported to: {path}", "green")
            messagebox.showinfo("Exported", f"Results saved to:\n{path}")

    def clear_all(self):
        self.ip_entry.delete("1.0", tk.END)
        for row in self.tree.get_children():
            self.tree.delete(row)
        self.results = []
        self.update_stats()
        self.stat_time.config(text="")
        self.status_label.config(text="Ready", fg=GRAY)
        self.export_btn.config(state=tk.DISABLED)
        self.log_box.config(state=tk.NORMAL)
        self.log_box.delete("1.0", tk.END)
        self.log_box.config(state=tk.DISABLED)
        self.log("🧹 Cleared! Ready for a new scan.", "white")

root = tk.Tk()
app = BulkIPScanner(root)
root.mainloop()
