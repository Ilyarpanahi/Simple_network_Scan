import tkinter as tk
from tkinter import ttk, messagebox
import threading
from scanner import SimpleScanner
from database import ThreadSafeDatabase

class SimpleGUI:
    def __init__(self, root):
        self.root = root
        self.root.title("Simple Network Scanner")
        self.root.geometry("800x600")
        
        self.scanner = SimpleScanner()
        self.db = ThreadSafeDatabase()
        
        self.create_widgets()
    
    def create_widgets(self):
        # ناحیه ورودی
        input_frame = ttk.LabelFrame(self.root, text="Scan Settings", padding=10)
        input_frame.pack(fill="x", padx=10, pady=5)
        
        ttk.Label(input_frame, text="IP Range (e.g., 192.168.1):").grid(row=0, column=0, sticky="w")
        self.ip_entry = ttk.Entry(input_frame, width=20)
        self.ip_entry.insert(0, "192.168.1")
        self.ip_entry.grid(row=0, column=1, padx=5)
        
        ttk.Label(input_frame, text="Ports:").grid(row=0, column=2, sticky="w")
        self.ports_entry = ttk.Entry(input_frame, width=15)
        self.ports_entry.insert(0, "1-100")
        self.ports_entry.grid(row=0, column=3, padx=5)
        
        self.scan_button = ttk.Button(input_frame, text="Start Scan", command=self.start_scan)
        self.scan_button.grid(row=0, column=4, padx=10)
        
        self.stop_button = ttk.Button(input_frame, text="Stop", state="disabled", command=self.stop_scan)
        self.stop_button.grid(row=0, column=5)
        
        # progress bar
        self.progress = ttk.Progressbar(input_frame, mode='indeterminate')
        self.progress.grid(row=1, column=0, columnspan=6, pady=10, sticky="ew")
        
        # نمایش نتایج
        results_frame = ttk.LabelFrame(self.root, text="Results", padding=10)
        results_frame.pack(fill="both", expand=True, padx=10, pady=5)
        
        columns = ("IP Address", "Status", "Open Ports", "Services")
        self.tree = ttk.Treeview(results_frame, columns=columns, show="headings", height=20)
        
        for col in columns:
            self.tree.heading(col, text=col)
            self.tree.column(col, width=150)
        
        scrollbar = ttk.Scrollbar(results_frame, orient="vertical", command=self.tree.yview)
        self.tree.configure(yscrollcommand=scrollbar.set)
        
        self.tree.pack(side="left", fill="both", expand=True)
        scrollbar.pack(side="right", fill="y")
        
        # دکمه‌های پایین
        button_frame = ttk.Frame(self.root)
        button_frame.pack(fill="x", padx=10, pady=5)
        
        ttk.Button(button_frame, text="Save Results", command=self.save_results).pack(side="left", padx=5)
        ttk.Button(button_frame, text="Clear Results", command=self.clear_results).pack(side="left", padx=5)
        ttk.Button(button_frame, text="Export CSV", command=self.export_csv).pack(side="left", padx=5)
        ttk.Button(button_frame, text="Show History", command=self.show_history).pack(side="right", padx=5)
    
    def start_scan(self):
        ip_range = self.ip_entry.get()
        ports = self.ports_entry.get()
        
        if not ip_range:
            messagebox.showwarning("Warning", "Please enter an IP range.")
            return
        
        self.scan_button.config(state="disabled")
        self.stop_button.config(state="normal")
        self.progress.start()
        
        # پاک کردن نتایج قبلی
        for item in self.tree.get_children():
            self.tree.delete(item)
        
        # اجرای اسکن در ترد جداگانه
        scan_thread = threading.Thread(target=self.perform_scan, args=(ip_range, ports))
        scan_thread.daemon = True
        scan_thread.start()
    
    def perform_scan(self, ip_range, ports):
        # کشف میزبان‌های فعال
        hosts = self.scanner.discover_hosts(ip_range)
        
        for host in hosts:
            # اسکن پورت‌ها
            result = self.scanner.scan_ports(host, ports)
            
            if result:
                status = result.get('status', {}).get('state', 'unknown')
                open_ports = []
                services = []
                
                # استخراج اطلاعات پورت‌ها
                for proto in result.get('tcp', {}):
                    open_ports.append(proto)
                    service = result['tcp'][proto].get('name', '')
                    services.append(service)
                
                # نمایش در جدول
                self.root.after(0, self.add_result, (
                    host,
                    status,
                    ', '.join(map(str, open_ports[:10])),  # فقط 10 پورت اول
                    ', '.join(services[:5])  # فقط 5 سرویس اول
                ))
                
                # ذخیره در دیتابیس
                self.db.save_scan(host, open_ports)
        
        self.root.after(0, self.scan_finished)
    
    def add_result(self, row):
        self.tree.insert("", "end", values=row)
    
    def scan_finished(self):
        self.progress.stop()
        self.scan_button.config(state="normal")
        self.stop_button.config(state="disabled")
        messagebox.showinfo("Scan Complete", "Network scan has finished.")
    
    def stop_scan(self):
        # توقف اسکن (ساده)
        self.scan_finished()
        messagebox.showinfo("Stopped", "Scan stopped by user.")
    
    def save_results(self):
        messagebox.showinfo("Info", "Results saved to database.")
    
    def clear_results(self):
        for item in self.tree.get_children():
            self.tree.delete(item)
    
    def export_csv(self):
        messagebox.showinfo("Info", "CSV export would be implemented here.")
    
    def show_history(self):
        # نمایش تاریخچه اسکن‌ها
        history_window = tk.Toplevel(self.root)
        history_window.title("Scan History")
        history_window.geometry("600x400")
        
        tree = ttk.Treeview(history_window, columns=("ID", "Target", "Ports", "Time"), show="headings")
        tree.heading("ID", text="ID")
        tree.heading("Target", text="Target")
        tree.heading("Ports", text="Ports")
        tree.heading("Time", text="Time")
        
        tree.pack(fill="both", expand=True, padx=10, pady=10)
        
        scans = self.db.get_all_scans()
        for scan in scans:
            tree.insert("", "end", values=scan)
            