import json
import os

class IDSConfig:
    """Manage IDS configuration settings"""
    
    def __init__(self, config_file='config.json'):
        self.config_file = config_file
        self.config = self.load_config()
    
    def load_config(self):
        """Load configuration from file or use defaults"""
        default_config = {
            'detection': {
                'port_scan_threshold': 10,
                'time_window': 60,
                'traffic_spike_threshold': 1000,
                'brute_force_threshold': 5,
                'brute_force_window': 300,
                'syn_flood_threshold': 50,
                'dns_query_threshold': 50,
                'dns_packet_size_threshold': 512
            },
            'network': {
                'interface': None,  # Auto-detect
                'capture_filter': None  # Capture all traffic
            },
            'database': {
                'path': 'data/threats.db',
                'retention_days': 30  # Keep threats for 30 days
            },
            'alerts': {
                'enable_sound': True,
                'enable_email': False,
                'email_recipients': []
            },
            'blacklist': {
                'ips': ['0.0.0.0', '127.0.0.1'],
                'ports': [20, 21, 23, 135, 139, 445, 1433, 3306, 5432, 3389, 5900]
            }
        }
        
        # Load from file if exists
        if os.path.exists(self.config_file):
            try:
                with open(self.config_file, 'r') as f:
                    loaded_config = json.load(f)
                    # Merge with defaults
                    default_config.update(loaded_config)
            except Exception as e:
                print(f"[!] Error loading config: {e}")
        
        return default_config
    
    def save_config(self):
        """Save current configuration to file"""
        try:
            with open(self.config_file, 'w') as f:
                json.dump(self.config, f, indent=2)
            return True
        except Exception as e:
            print(f"[!] Error saving config: {e}")
            return False
    
    def get(self, section, key, default=None):
        """Get configuration value"""
        return self.config.get(section, {}).get(key, default)
    
    def set(self, section, key, value):
        """Set configuration value"""
        if section not in self.config:
            self.config[section] = {}
        self.config[section][key] = value
        self.save_config()
    
    def get_all(self):
        """Get entire configuration"""
        return self.config
