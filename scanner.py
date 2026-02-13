import nmap 
import threading
from ping3 import ping

class SimpleScanner:
    def __init__(self):
        self.nm = nmap.PortScanner()
        self.active_hosts = []
        self.results = {}

    def discover_hosts(self, ip_range, timeout=1):
        """پینگ ساده برای کشف میزبان فعال"""
        self.active_hosts = []
        threads = []

        def check_ip(ip):
            try:
                if ping(ip, timeout=timeout):
                    self.active_hosts.append(ip)
            except:
                pass
        for i in range(1, 255): #VLANE
            ip = f"{ip_range}.{i}"
            t = threading.Thread(target = check_ip, args=(ip,))
            threads.append(t)
            t.start()
        for t in threads:
            t.join()
        
        return self.active_hosts
    
    def scan_ports(self, target, ports="1-100"):
        """اسکن پورت های یک هدف"""
        try :
            self.nm.scan(target, ports)
            if target in self.nm.all_hosts():
                return self.nm[target]
            else:
                return {}
        except:
            return {}
    def quick_scan(self, ip_range, ports="1-100"):
        """اسکن سریع: کشف میزبان و اسکن پورت های اصلی"""
        hosts = self.discover_hosts(ip_range)
        results = {}
        for host in hosts:
            results[host] = self.scan_ports(host, ports)
        return results
