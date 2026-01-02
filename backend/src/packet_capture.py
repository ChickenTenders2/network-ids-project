from scapy.all import sniff, IP, TCP, UDP
from threading import Thread

class PacketCapture:
    def __init__(self, callback):
        self.callback = callback  # Function to call when packet is captured
        self.running = False
    
    def start_capture(self, interface=None):
        """Start packet capture in background thread"""
        self.running = True
        self.capture_thread = Thread(target=self._capture_packets, args=(interface,))
        self.capture_thread.daemon = True  # Thread stops when main program exits
        self.capture_thread.start()
    
    def stop_capture(self):
        """Stop packet capture"""
        self.running = False
    
    def _capture_packets(self, interface):
        """Main packet capture loop - runs in separate thread"""
        def process_packet(packet):
            # Only process packets with IP layer
            if self.running and packet.haslayer(IP):
                # Extract basic packet information
                packet_data = {
                    'timestamp': packet.time,
                    'protocol': packet[IP].proto,  # 6=TCP, 17=UDP, 1=ICMP
                    'source_ip': packet[IP].src,
                    'dest_ip': packet[IP].dst,
                    'length': len(packet)
                }
                
                # Extract TCP-specific data
                if packet.haslayer(TCP):
                    packet_data['source_port'] = packet[TCP].sport
                    packet_data['dest_port'] = packet[TCP].dport
                    packet_data['flags'] = packet[TCP].flags  # SYN, ACK, FIN, etc.
                
                # Extract UDP-specific data
                elif packet.haslayer(UDP):
                    packet_data['source_port'] = packet[UDP].sport
                    packet_data['dest_port'] = packet[UDP].dport
                
                # Send packet data to threat detector via callback
                self.callback(packet_data)
        
        # Start sniffing - this blocks until stopped
        sniff(prn=process_packet, store=False, iface=interface)
