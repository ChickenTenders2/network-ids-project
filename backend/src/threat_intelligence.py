import requests
import time
from threading import Lock

class ThreatIntelligence:
    """Integrate with threat intelligence feeds for IP reputation"""
    
    def __init__(self):
        self.ip_cache = {}  # Cache reputation checks
        self.cache_lock = Lock()
        self.cache_ttl = 3600  # Cache for 1 hour
        
        # AbuseIPDB API (free tier) - sign up at https://www.abuseipdb.com/
        self.abuseipdb_key = None  # Add your API key here
        
    def check_ip_reputation(self, ip_address):
        """Check if IP is known malicious (uses cache)"""
        
        # Check cache first
        with self.cache_lock:
            if ip_address in self.ip_cache:
                cached_data = self.ip_cache[ip_address]
                # Check if cache expired
                if time.time() - cached_data['timestamp'] < self.cache_ttl:
                    return cached_data['is_malicious']
        
        # Skip private/local IPs
        if self._is_private_ip(ip_address):
            return False
        
        # Check against threat intelligence (if API key configured)
        is_malicious = False
        if self.abuseipdb_key:
            is_malicious = self._check_abuseipdb(ip_address)
        
        # Cache result
        with self.cache_lock:
            self.ip_cache[ip_address] = {
                'is_malicious': is_malicious,
                'timestamp': time.time()
            }
        
        return is_malicious
    
    def _check_abuseipdb(self, ip_address):
        """Check IP against AbuseIPDB"""
        try:
            url = 'https://api.abuseipdb.com/api/v2/check'
            headers = {
                'Accept': 'application/json',
                'Key': self.abuseipdb_key
            }
            params = {
                'ipAddress': ip_address,
                'maxAgeInDays': 90
            }
            
            response = requests.get(url, headers=headers, params=params, timeout=3)
            
            if response.status_code == 200:
                data = response.json()
                # Consider IP malicious if abuse confidence > 50%
                return data.get('data', {}).get('abuseConfidenceScore', 0) > 50
                
        except Exception as e:
            print(f"[!] Error checking IP reputation: {e}")
        
        return False
    
    def _is_private_ip(self, ip):
        """Check if IP is private/local"""
        private_ranges = [
            '10.', '172.16.', '172.17.', '172.18.', '172.19.',
            '172.20.', '172.21.', '172.22.', '172.23.', '172.24.',
            '172.25.', '172.26.', '172.27.', '172.28.', '172.29.',
            '172.30.', '172.31.', '192.168.', '127.', '0.0.0.0'
        ]
        return any(ip.startswith(prefix) for prefix in private_ranges)
