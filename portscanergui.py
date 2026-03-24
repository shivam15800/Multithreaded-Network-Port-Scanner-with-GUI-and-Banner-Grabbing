import socket
import threading
import time
import queue
import sys
import tkinter as tk
from tkinter import ttk, messagebox, filedialog

# ---------------------------
# Service Map
# ---------------------------
COMMON_PORTS = {
    21: 'FTP', 22: 'SSH', 23: 'Telnet', 25: 'SMTP', 53: 'DNS',
    80: 'HTTP', 110: 'POP3', 143: 'IMAP', 443: 'HTTPS',
    3306: 'MySQL', 3389: 'RDP', 5900: 'VNC', 8080: 'HTTP-Alt'
}

# ---------------------------
# Scanner Worker
# ---------------------------
class PortScanner:
    def __init__(self, target, start_port, end_port, timeout=0.5, max_workers=200):
        self.target = target
        self.start_port = start_port
        self.end_port = end_port
        self.timeout = timeout
        self.max_workers = max_workers
        self._stop_event = threading.Event()

        self.total_ports = max(0, end_port - start_port + 1)
        self.scanned_count = 0
        self.open_ports = []  # (port, service, banner)
        self._lock = threading.Lock()
        self.result_queue = queue.Queue()

    def stop(self):
        self._stop_event.set()

    def resolve_target(self):
        return socket.gethostbyname(self.target)

    def _scan_port(self, port):
        if self._stop_event.is_set():
            return
        s = None
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.settimeout(self.timeout)

            result = s.connect_ex((self.target, port))
            if result == 0:
                service = COMMON_PORTS.get(port, 'Unknown')
                banner = ""

                # -------- Banner Grabbing --------
                try:
                    s.sendall(b"\r\n")
                    banner = s.recv(1024).decode(errors="ignore").strip()
                except Exception:
                    pass

                with self._lock:
                    self.open_ports.append((port, service, banner))

                self.result_queue.put(('open', port, service, banner))

        except Exception as e:
            self.result_queue.put(('error', port, str(e)))

        finally:
            if s:
                try:
                    s.close()
                except Exception:
                    pass
            with self._lock:
                self.scanned_count += 1
            self.result_queue.put(('progress', self.scanned_count, self.total_ports))

    def _worker_wrapper(self, sem, port):
        try:
            self._scan_port(port)
        finally:
            sem.release()

    def run(self):
        sem = threading.Semaphore(self.max_workers)
        threads = []

        for port in range(self.start_port, self.end_port + 1):
            if self._stop_event.is_set():
                break
            sem.acquire()
            t = threading.Thread(
                target=self._worker_wrapper,
                args=(sem, port),
                daemon=True
            )
            threads.append(t)
            t.start()

        for t in threads:
            t.join()

        self.result_queue.put(('done', None, None))


# ---------------------------
# Tkinter GUI
# ---------------------------
class ScannerGUI(tk.Tk):
    def __init__(self):
        super().__init__()
        self.title("Network Port Scanner")
        self.geometry("720x520")

        self.scanner_thread = None
        self.scanner = None
        self.start_time = None
        self.poll_after_ms = 40
        self.scan_done = False

        self._build_ui()

    def _build_ui(self):
        frm_top = ttk.LabelFrame(self, text="Scan Settings")
        frm_top.pack(fill="x", padx=10, pady=10)

        ttk.Label(frm_top, text="Target:").grid(row=0, column=0, padx=8, pady=8)
        self.ent_target = ttk.Entry(frm_top, width=36)
        self.ent_target.grid(row=0, column=1, padx=8)

        ttk.Label(frm_top, text="Start Port:").grid(row=0, column=2)
        self.ent_start = ttk.Entry(frm_top, width=10)
        self.ent_start.insert(0, "1")
        self.ent_start.grid(row=0, column=3)

        ttk.Label(frm_top, text="End Port:").grid(row=0, column=4)
        self.ent_end = ttk.Entry(frm_top, width=10)
        self.ent_end.insert(0, "1024")
        self.ent_end.grid(row=0, column=5)

        self.btn_start = ttk.Button(frm_top, text="Start Scan", command=self.start_scan)
        self.btn_start.grid(row=1, column=4, pady=8)

        self.btn_stop = ttk.Button(frm_top, text="Stop", command=self.stop_scan, state="disabled")
        self.btn_stop.grid(row=1, column=5)

        frm_status = ttk.LabelFrame(self, text="Status")
        frm_status.pack(fill="x", padx=10)

        self.var_status = tk.StringVar(value="Idle")
        ttk.Label(frm_status, textvariable=self.var_status).pack(side="left", padx=10)

        self.var_elapsed = tk.StringVar(value="Elapsed: 0.00s")
        ttk.Label(frm_status, textvariable=self.var_elapsed).pack(side="right", padx=10)

        self.progress = ttk.Progressbar(frm_status)
        self.progress.pack(fill="x", padx=10, pady=6)

        frm_results = ttk.LabelFrame(self, text="Results")
        frm_results.pack(fill="both", expand=True, padx=10, pady=10)

        self.txt_results = tk.Text(frm_results)
        self.txt_results.pack(fill="both", expand=True)

        frm_bottom = ttk.Frame(self)
        frm_bottom.pack(fill="x", padx=10)

        ttk.Button(frm_bottom, text="Clear", command=self.clear_results).pack(side="left")
        self.btn_save = ttk.Button(frm_bottom, text="Save", command=self.save_results, state="disabled")
        self.btn_save.pack(side="right")

    # ---------------------------
    # Scan Controls
    # ---------------------------
    def start_scan(self):
        if self.scanner_thread and self.scanner_thread.is_alive():
            return

        target = self.ent_target.get().strip()
        try:
            start_port = int(self.ent_start.get())
            end_port = int(self.ent_end.get())
        except ValueError:
            messagebox.showerror("Error", "Start and End ports must be integers")
            return

        if not target:
            messagebox.showerror("Error", "Please enter a target")
            return

        if start_port < 1 or end_port > 65535 or start_port > end_port:
            messagebox.showerror("Error", "Port range must be 1-65535 and start <= end")
            return

        self.clear_results()

        self.scanner = PortScanner(target, start_port, end_port)

        try:
            ip = self.scanner.resolve_target()
            self.append_text(f"Target: {target} ({ip})\n")
        except Exception as e:
            messagebox.showerror("Error", str(e))
            return

        self.start_time = time.time()
        self.scan_done = False
        self.var_status.set("Scanning...")
        self.btn_start.configure(state="disabled")
        self.btn_stop.configure(state="normal")
        self.btn_save.configure(state="disabled")

        self.scanner_thread = threading.Thread(target=self.scanner.run, daemon=True)
        self.scanner_thread.start()

        self.after(self.poll_after_ms, self.poll_results)

    def stop_scan(self):
        if self.scanner:
            self.scanner.stop()
            self.var_status.set("Stopping...")
            self.btn_stop.configure(state="disabled")

    # ---------------------------
    # Result Handling
    # ---------------------------
    def poll_results(self):
        try:
            while True:
                msg = self.scanner.result_queue.get_nowait()
                msg_type = msg[0]

                if msg_type == 'open':
                    _, port, service, banner = msg
                    if banner:
                        self.append_text(f"[+] {port} ({service}) OPEN | {banner}\n")
                    else:
                        self.append_text(f"[+] {port} ({service}) OPEN\n")

                elif msg_type == 'progress':
                    _, scanned, total = msg
                    self.progress.configure(maximum=total, value=scanned)
                    self.var_status.set(f"Scanning {scanned}/{total}")

                elif msg_type == 'done':
                    elapsed = time.time() - self.start_time
                    self.append_text(f"\nScan completed in {elapsed:.2f}s\n")
                    self.var_status.set("Completed")
                    self.btn_save.configure(state="normal")
                    self.btn_start.configure(state="normal")
                    self.btn_stop.configure(state="disabled")
                    self.scan_done = True

        except queue.Empty:
            pass

        if (self.scanner_thread and self.scanner_thread.is_alive()) or not self.scan_done:
            self.after(self.poll_after_ms, self.poll_results)

    # ---------------------------
    # Utilities
    # ---------------------------
    def append_text(self, text):
        self.txt_results.insert(tk.END, text)
        self.txt_results.see(tk.END)

    def clear_results(self):
        self.txt_results.delete("1.0", tk.END)

    def save_results(self):
        file = filedialog.asksaveasfilename(defaultextension=".txt")
        if not file:
            return

        with open(file, "w") as f:
            for port, service, banner in self.scanner.open_ports:
                if banner:
                    f.write(f"{port} ({service}) OPEN | {banner}\n")
                else:
                    f.write(f"{port} ({service}) OPEN\n")


# ---------------------------
# Entry
# ---------------------------
def main():
    app = ScannerGUI()
    app.mainloop()


if __name__ == "__main__":
    main()