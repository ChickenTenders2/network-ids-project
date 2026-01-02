from collections import defaultdict
from datetime import datetime, timedelta
import time

class ThreatDetector:
    def __init__(self, database):
        self.db = database
        
        # Track connection attempts for port scan detection
        # Structure: {source_ip: {dest_ip: set(ports_accessed)}}
        self.connection_attempts = defaultdict(lambda: defaultdict(set))
        
        # Track traffic volume per source IP
        self.traffic_volume = defaultdict(lambda: {'packets': 0, 'bytes': 0, 'start_time': time.time()})
        
        # Track SYN packets for flood detection
        self.syn_scan_tracker = defaultdict(list)
        
        # Commonly exploited ports that shouldn't be accessed
        self.suspicious_ports = {
            20, 21,    # FTP - unencrypted file transfer
            23,        # Telnet - unencrypted remote access
            135, 139, 445,  # SMB/Windows - ransomware target
            1433, 3306, 5432,  # SQL databases - data breach risk
            3389,      # RDP - remote desktop attacks
            5900,      # VNC - remote access
        }
        
        # Known malicious IPs (expand with threat intelligence feeds)
        self.blacklisted_ips = {
            '0.0.0.0',
            '127.0.0.1'  # Placeholder
        }
        
        # Detection thresholds - adjust based on your network
        self.PORT_SCAN_THRESHOLD = 10  # Number of ports before alert
        self.TIME_WINDOW = 60  # Time window in seconds
        
        self.failed_auth_attempts = defaultdict(lambda: {'count': 0, 'start_time': time.time()})
        self.dns_queries = defaultdict(list)  # Track DNS query patterns
        self.connection_states = defaultdict(lambda: {'syn': 0, 'ack': 0, 'fin': 0})
    
        # Brute force thresholds
        self.BRUTE_FORCE_THRESHOLD = 5  # Failed attempts
        self.BRUTE_FORCE_WINDOW = 300  # 5 minutes

    def _detect_brute_force(self, packet_data):
        """Detect brute force authentication attempts"""
        threats = []
        source_ip = packet_data.get('source_ip')
        dest_port = packet_data.get('dest_port')
    
        # Common authentication ports
        auth_ports = {22, 23, 21, 3389, 5900, 3306, 5432, 1433}
    
        if dest_port in auth_ports:
            current_time = time.time()
        
            # Increment attempt counter
            self.failed_auth_attempts[source_ip]['count'] += 1
        
            # Check if window expired
            elapsed = current_time - self.failed_auth_attempts[source_ip]['start_time']
        
            if elapsed > self.BRUTE_FORCE_WINDOW:
                # Reset counter if window expired
                self.failed_auth_attempts[source_ip] = {'count': 1, 'start_time': current_time}
            elif self.failed_auth_attempts[source_ip]['count'] >= self.BRUTE_FORCE_THRESHOLD:
                threats.append({
                    'type': 'Brute Force Attack',
                    'severity': 'Critical',
                    'source_ip': source_ip,
                    'dest_ip': packet_data.get('dest_ip'),
                    'source_port': packet_data.get('source_port'),
                    'dest_port': dest_port,
                    'protocol': self._get_protocol_name(packet_data.get('protocol')),
                    'description': f'Brute force attack detected: {self.failed_auth_attempts[source_ip]["count"]} attempts to port {dest_port}'
                })
            
                # Reset after alert
                self.failed_auth_attempts[source_ip] = {'count': 0, 'start_time': current_time}
    
        return threats
        
    def analyze_packet(self, packet_data):
        """Main analysis - run all detection algorithms on each packet"""
        threats = []
        
        # Run all detection methods
        threats.extend(self._detect_port_scan(packet_data))
        threats.extend(self._detect_suspicious_port(packet_data))
        threats.extend(self._detect_blacklisted_ip(packet_data))
        threats.extend(self._detect_traffic_spike(packet_data))
        threats.extend(self._detect_syn_flood(packet_data))
        threats.extend(self._detect_brute_force(packet_data))  # NEW
        threats.extend(self._detect_dns_tunneling(packet_data))  # NEW
        threats.extend(self._detect_suspicious_connection_state(packet_data))  # NEW
        
        # Log all detected threats to database
        for threat in threats:
            self.db.log_threat(threat)
        
        return threats
    
    def _detect_port_scan(self, packet_data):
        """Detect when single IP scans multiple ports (reconnaissance)"""
        threats = []
        source_ip = packet_data.get('source_ip')
        dest_ip = packet_data.get('dest_ip')
        dest_port = packet_data.get('dest_port')
        
        if not all([source_ip, dest_ip, dest_port]):
            return threats
        
        # Track which ports this source has accessed on this destination
        self.connection_attempts[source_ip][dest_ip].add(dest_port)
        
        # Clean old tracking data to prevent memory bloat
        self._clean_old_tracking_data()
        
        # Alert if threshold exceeded
        scanned_ports = len(self.connection_attempts[source_ip][dest_ip])
        
        if scanned_ports >= self.PORT_SCAN_THRESHOLD:
            threats.append({
                'type': 'Port Scan',
                'severity': 'High',
                'source_ip': source_ip,
                'dest_ip': dest_ip,
                'source_port': packet_data.get('source_port'),
                'dest_port': dest_port,
                'protocol': self._get_protocol_name(packet_data.get('protocol')),
                'description': f'Port scan detected: {scanned_ports} ports scanned from {source_ip}'
            })
            
            # Reset counter after alerting
            self.connection_attempts[source_ip][dest_ip].clear()
        
        return threats
    
    def _detect_suspicious_port(self, packet_data):
        """Alert on connections to commonly exploited ports"""
        threats = []
        dest_port = packet_data.get('dest_port')
        
        if dest_port in self.suspicious_ports:
            threats.append({
                'type': 'Suspicious Port Access',
                'severity': 'Medium',
                'source_ip': packet_data.get('source_ip'),
                'dest_ip': packet_data.get('dest_ip'),
                'source_port': packet_data.get('source_port'),
                'dest_port': dest_port,
                'protocol': self._get_protocol_name(packet_data.get('protocol')),
                'description': f'Connection attempt to suspicious port {dest_port}'
            })
        
        return threats
    
    def _detect_blacklisted_ip(self, packet_data):
        """Alert on communication with known malicious IPs"""
        threats = []
        source_ip = packet_data.get('source_ip')
        dest_ip = packet_data.get('dest_ip')
        
        if source_ip in self.blacklisted_ips or dest_ip in self.blacklisted_ips:
            threats.append({
                'type': 'Blacklisted IP',
                'severity': 'Critical',
                'source_ip': source_ip,
                'dest_ip': dest_ip,
                'source_port': packet_data.get('source_port'),
                'dest_port': packet_data.get('dest_port'),
                'protocol': self._get_protocol_name(packet_data.get('protocol')),
                'description': f'Connection with blacklisted IP detected'
            })
        
        return threats
    
    def _detect_traffic_spike(self, packet_data):
        """Detect unusual traffic volume (potential DDoS attack)"""
        threats = []
        source_ip = packet_data.get('source_ip')
        packet_length = packet_data.get('length', 0)
        
        # Increment packet and byte counters
        self.traffic_volume[source_ip]['packets'] += 1
        self.traffic_volume[source_ip]['bytes'] += packet_length
        
        # Check if 1 minute has passed
        elapsed_time = time.time() - self.traffic_volume[source_ip]['start_time']
        
        if elapsed_time >= 60:
            packets_per_min = self.traffic_volume[source_ip]['packets']
            
            # Alert if traffic exceeds threshold
            if packets_per_min > self.TRAFFIC_SPIKE_THRESHOLD:
                threats.append({
                    'type': 'Traffic Spike',
                    'severity': 'High',
                    'source_ip': source_ip,
                    'dest_ip': packet_data.get('dest_ip'),
                    'source_port': None,
                    'dest_port': None,
                    'protocol': self._get_protocol_name(packet_data.get('protocol')),
                    'description': f'Unusual traffic volume: {packets_per_min} packets/min from {source_ip}'
                })
            
            # Reset counters for next minute
            self.traffic_volume[source_ip] = {'packets': 0, 'bytes': 0, 'start_time': time.time()}
        
        return threats
    
    def _detect_syn_flood(self, packet_data):
        """Detect SYN flood attacks (many SYN packets without ACK)"""
        threats = []
        flags = packet_data.get('flags')
        source_ip = packet_data.get('source_ip')
        
        # Check for SYN flag without ACK (indicates connection initiation without completion)
        if flags and 'S' in str(flags) and 'A' not in str(flags):
            current_time = time.time()
            self.syn_scan_tracker[source_ip].append(current_time)
            
            # Remove SYN attempts older than time window
            self.syn_scan_tracker[source_ip] = [
                t for t in self.syn_scan_tracker[source_ip] 
                if current_time - t < self.TIME_WINDOW
            ]
            
            # Alert if too many SYN packets in time window
            if len(self.syn_scan_tracker[source_ip]) > 50:
                threats.append({
                    'type': 'SYN Flood',
                    'severity': 'Critical',
                    'source_ip': source_ip,
                    'dest_ip': packet_data.get('dest_ip'),
                    'source_port': packet_data.get('source_port'),
                    'dest_port': packet_data.get('dest_port'),
                    'protocol': 'TCP',
                    'description': f'Potential SYN flood attack from {source_ip}'
                })
                
                # Reset counter after alerting
                self.syn_scan_tracker[source_ip].clear()
        
        return threats
    
    def _clean_old_tracking_data(self):
        """Prevent memory bloat by removing old tracking data"""
        # Simple approach: if too many IPs tracked, remove oldest half
        if len(self.connection_attempts) > 1000:
            sources = list(self.connection_attempts.keys())
            for source in sources[:len(sources)//2]:
                del self.connection_attempts[source]
    
    def _get_protocol_name(self, protocol_num):
        """Convert protocol number to human-readable name"""
        protocol_map = {
            1: 'ICMP',
            6: 'TCP',
            17: 'UDP'
        }
        return protocol_map.get(protocol_num, f'Unknown ({protocol_num})')
    
    def get_statistics(self):
        """Return current detection statistics for monitoring"""
        return {
            'tracked_sources': len(self.connection_attempts),
            'active_connections': sum(
                len(dests) for dests in self.connection_attempts.values()
            ),
            'traffic_sources': len(self.traffic_volume)
        }

    def _detect_dns_tunneling(self, packet_data):
        """Detect potential DNS tunneling for data exfiltration"""
        threats = []
        source_ip = packet_data.get('source_ip')
        dest_port = packet_data.get('dest_port')
        packet_length = packet_data.get('length', 0)
    
        # DNS uses port 53
        if dest_port == 53:
            current_time = time.time()
            self.dns_queries[source_ip].append({
                'time': current_time,
                'length': packet_length
            })
        
            # Remove old queries (older than 60 seconds)
            self.dns_queries[source_ip] = [
                q for q in self.dns_queries[source_ip]
                if current_time - q['time'] < 60
            ]
        
            # Alert on suspicious DNS activity
            # 1. Too many queries in short time
            # 2. Unusually large DNS packets (possible data exfiltration)
            query_count = len(self.dns_queries[source_ip])
            avg_length = sum(q['length'] for q in self.dns_queries[source_ip]) / query_count if query_count > 0 else 0
        
            if query_count > 50:  # More than 50 DNS queries per minute
                threats.append({
                    'type': 'Suspicious DNS Activity',
                    'severity': 'High',
                    'source_ip': source_ip,
                    'dest_ip': packet_data.get('dest_ip'),
                    'source_port': packet_data.get('source_port'),
                    'dest_port': 53,
                    'protocol': 'UDP',
                    'description': f'Excessive DNS queries: {query_count} queries/min (possible DNS tunneling)'
                })
                self.dns_queries[source_ip].clear()
        
            elif avg_length > 512:  # DNS packets typically under 512 bytes
                threats.append({
                    'type': 'DNS Tunneling',
                    'severity': 'Critical',
                    'source_ip': source_ip,
                    'dest_ip': packet_data.get('dest_ip'),
                    'source_port': packet_data.get('source_port'),
                    'dest_port': 53,
                    'protocol': 'UDP',
                    'description': f'Potential DNS tunneling: avg packet size {avg_length:.0f} bytes (normal < 512)'
                })
                self.dns_queries[source_ip].clear()
    
        return threats
    
    def _detect_suspicious_connection_state(self, packet_data):
        """Detect suspicious TCP connection states (half-open connections, etc.)"""
        threats = []
        flags = packet_data.get('flags')
        source_ip = packet_data.get('source_ip')
    
        if not flags:
            return threats
    
        flags_str = str(flags)
    
        # Track TCP flags
        if 'S' in flags_str and 'A' not in flags_str:
            self.connection_states[source_ip]['syn'] += 1
        elif 'A' in flags_str:
            self.connection_states[source_ip]['ack'] += 1
        elif 'F' in flags_str:
            self.connection_states[source_ip]['fin'] += 1
    
        # Detect abnormal ratio of SYN to ACK (half-open connections)
        syn_count = self.connection_states[source_ip]['syn']
        ack_count = self.connection_states[source_ip]['ack']
    
        if syn_count > 100 and ack_count < syn_count * 0.3:
            # Many SYNs but few ACKs = suspicious
            threats.append({
                'type': 'Half-Open Connection Attack',
                'severity': 'High',
                'source_ip': source_ip,
                'dest_ip': packet_data.get('dest_ip'),
                'source_port': packet_data.get('source_port'),
                'dest_port': packet_data.get('dest_port'),
                'protocol': 'TCP',
                'description': f'Abnormal connection state: {syn_count} SYN vs {ack_count} ACK packets'
            })
            # Reset counters
            self.connection_states[source_ip] = {'syn': 0, 'ack': 0, 'fin': 0}
    
        return threats