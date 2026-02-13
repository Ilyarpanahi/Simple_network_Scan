# database_queue.py
import sqlite3
import threading
import queue
import json
from datetime import datetime

class ThreadSafeDatabase:
    def __init__(self, db_name='scans.db'):
        self.db_name = db_name
        self.queue = queue.Queue()
        self.results = {}
        self.request_id = 0
        self.lock = threading.Lock()
        
        # شروع worker thread برای دسترسی به دیتابیس
        self.worker_thread = threading.Thread(target=self._database_worker, daemon=True)
        self.worker_thread.start()
        
        # ایجاد جداول
        self._execute_sync("""
            CREATE TABLE IF NOT EXISTS scan_results (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                target TEXT NOT NULL,
                open_ports TEXT,
                services TEXT,
                scan_date TIMESTAMP
            )
        """)
    
    def _database_worker(self):
        """Worker thread برای دسترسی thread-safe به دیتابیس"""
        conn = sqlite3.connect(self.db_name, check_same_thread=False)
        
        while True:
            try:
                request_id, query, params, callback = self.queue.get()
                
                if query == "EXIT":
                    break
                
                try:
                    cursor = conn.cursor()
                    if params:
                        cursor.execute(query, params)
                    else:
                        cursor.execute(query)
                    
                    if query.strip().upper().startswith("SELECT"):
                        result = cursor.fetchall()
                    else:
                        conn.commit()
                        result = cursor.lastrowid
                    
                    if callback:
                        callback(request_id, result, None)
                        
                except Exception as e:
                    if callback:
                        callback(request_id, None, str(e))
                        
            except Exception as e:
                print(f"Database worker error: {e}")
        
        conn.close()
    
    def _execute_async(self, query, params=None):
        """اجرای دستور به صورت asynchronous"""
        with self.lock:
            self.request_id += 1
            request_id = self.request_id
        
        result_queue = queue.Queue()
        
        def callback(req_id, result, error):
            result_queue.put((req_id, result, error))
        
        self.queue.put((request_id, query, params, callback))
        
        # منتظر نتیجه
        req_id, result, error = result_queue.get()
        if error:
            raise Exception(f"Database error: {error}")
        
        return result
    
    def _execute_sync(self, query, params=None):
        """اجرای مستقیم (برای initialization)"""
        conn = sqlite3.connect(self.db_name, check_same_thread=False)
        cursor = conn.cursor()
        
        if params:
            cursor.execute(query, params)
        else:
            cursor.execute(query)
        
        if query.strip().upper().startswith("SELECT"):
            result = cursor.fetchall()
        else:
            conn.commit()
            result = cursor.lastrowid
        
        conn.close()
        return result
    
    def save_scan(self, host, open_ports, services=None):
        """ذخیره اسکن"""
        return self._execute_async("""
            INSERT INTO scan_results (target, open_ports, services, scan_date)
            VALUES (?, ?, ?, ?)
        """, (
            host,
            json.dumps(open_ports),
            json.dumps(services or []),
            datetime.now().strftime('%Y-%m-%d %H:%M:%S')
        ))
    
    def get_recent_scans(self, limit=50):
        """دریافت اسکن‌های اخیر"""
        rows = self._execute_async("""
            SELECT * FROM scan_results 
            ORDER BY scan_date DESC 
            LIMIT ?
        """, (limit,))
        
        formatted = []
        for row in rows:
            formatted.append({
                'id': row[0],
                'target': row[1],
                'open_ports': json.loads(row[2]) if row[2] else [],
                'services': json.loads(row[3]) if row[3] else [],
                'scan_date': row[4]
            })
        
        return formatted
    
    def close(self):
        """بستن connection"""
        self.queue.put((0, "EXIT", None, None))