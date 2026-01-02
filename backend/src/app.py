from packet_capture import PacketCapture
from threat_detector import ThreatDetector
from database import ThreatDatabase
import sys
from datetime import datetime

class NetworkIDS:
    def __init__(self):
        print("[+] Initializing Network IDS...")
        # Initialize database, detector, and packet capture
        self.db = ThreatDatabase()
        self.detector = ThreatDetector(self.db)
        self.packet_capture = PacketCapture(self.on_packet_captured)
        self.packet_count = 0
        
    def on_packet_captured(self, packet_data):
        """Callback executed for every captured packet"""
        self.packet_count += 1
        
        # Run threat detection algorithms on packet
        threats = self.detector.analyze_packet(packet_data)
        
        # Display any detected threats in console
        if threats:
            for threat in threats:
                self._display_threat(threat)
        
        # Show progress every 100 packets
        if self.packet_count % 100 == 0:
            print(f"[*] Packets analyzed: {self.packet_count}")
            stats = self.detector.get_statistics()
            print(f"[*] Statistics: {stats}")
    
    def _display_threat(self, threat):
        """Display threat with color-coded severity"""
        # ANSI color codes for terminal output
        severity_colors = {
            'Critical': '\033[91m',  # Red
            'High': '\033[93m',      # Yellow
            'Medium': '\033[94m',    # Blue
            'Low': '\033[92m'        # Green
        }
        
        color = severity_colors.get(threat['severity'], '\033[0m')
        reset = '\033[0m'  # Reset color
        
        timestamp = datetime.now().strftime('%H:%M:%S')
        print(f"\n{color}[!] THREAT DETECTED [{timestamp}]{reset}")
        print(f"    Type: {threat['type']}")
        print(f"    Severity: {threat['severity']}")
        print(f"    Source: {threat['source_ip']}:{threat.get('source_port', 'N/A')}")
        print(f"    Destination: {threat['dest_ip']}:{threat.get('dest_port', 'N/A')}")
        print(f"    Protocol: {threat.get('protocol', 'Unknown')}")
        print(f"    Description: {threat['description']}")
        print()
    
    def start(self, interface=None):
        """Start the IDS monitoring"""
        print(f"[+] Starting packet capture on interface: {interface or 'default'}")
        print("[+] Press Ctrl+C to stop\n")
        
        try:
            # Start packet capture in background thread
            self.packet_capture.start_capture(interface)
            
            # Keep main thread alive (infinite loop)
            while True:
                pass
                
        except KeyboardInterrupt:
            # Handle graceful shutdown on Ctrl+C
            print("\n[!] Stopping IDS...")
            self.packet_capture.stop_capture()
            print("[+] IDS stopped successfully")
            
            # Display final statistics
            recent_threats = self.db.get_recent_threats(limit=10)
            print(f"\n[+] Total threats detected: {len(recent_threats)}")
            print(f"[+] Total packets analyzed: {self.packet_count}")
            sys.exit(0)

if __name__ == "__main__":
    # Scapy requires root privileges for packet capture
    import os
    if os.geteuid() != 0:
        print("[!] Error: This script requires root privileges")
        print("[!] Run with: sudo python3 app.py")
        sys.exit(1)
    
    # Optional: specify network interface from command line
    # Example: sudo python3 app.py en0
    interface = sys.argv[1] if len(sys.argv) > 1 else None
    
    # Start the IDS
    ids = NetworkIDS()
    ids.start(interface)
