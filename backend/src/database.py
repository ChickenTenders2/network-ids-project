import sqlite3
from datetime import datetime, timedelta
import os
import json
import csv

class ThreatDatabase:
    def __init__(self, db_path='data/threats.db'):
        self.db_path = db_path
        # Create data directory if it doesn't exist
        os.makedirs(os.path.dirname(self.db_path), exist_ok=True)
        self.init_database()
    
    def init_database(self):
        """Create threats table if it doesn't exist"""
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()
        
        # Table stores all detected threats with full details
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS threats (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT NOT NULL,
                threat_type TEXT NOT NULL,
                severity TEXT NOT NULL,
                source_ip TEXT,
                dest_ip TEXT,
                source_port INTEGER,
                dest_port INTEGER,
                protocol TEXT,
                description TEXT
            )
        ''')
        
        conn.commit()
        conn.close()
    
    def log_threat(self, threat_data):
        """Insert a new threat record into database"""
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()
        
        cursor.execute('''
            INSERT INTO threats 
            (timestamp, threat_type, severity, source_ip, dest_ip, 
             source_port, dest_port, protocol, description)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
        ''', (
            datetime.now().isoformat(),
            threat_data['type'],
            threat_data['severity'],
            threat_data.get('source_ip'),
            threat_data.get('dest_ip'),
            threat_data.get('source_port'),
            threat_data.get('dest_port'),
            threat_data.get('protocol'),
            threat_data.get('description')
        ))
        
        conn.commit()
        conn.close()
    
    def get_recent_threats(self, limit=100):
        """Retrieve most recent threats for display"""
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()
        
        cursor.execute('''
            SELECT * FROM threats 
            ORDER BY timestamp DESC 
            LIMIT ?
        ''', (limit,))
        
        threats = cursor.fetchall()
        conn.close()
        
        return threats
    
    def export_to_csv(self, filepath, days=7):
        """Export threats to CSV file"""
        try:
            # Get threats from last N days
            cutoff_date = (datetime.now() - timedelta(days=days)).isoformat()
            
            conn = sqlite3.connect(self.db_path)
            cursor = conn.cursor()
            
            cursor.execute('''
                SELECT * FROM threats 
                WHERE timestamp >= ?
                ORDER BY timestamp DESC
            ''', (cutoff_date,))
            
            threats = cursor.fetchall()
            conn.close()
            
            # Write to CSV
            with open(filepath, 'w', newline='') as f:
                writer = csv.writer(f)
                # Write header
                writer.writerow([
                    'ID', 'Timestamp', 'Threat Type', 'Severity',
                    'Source IP', 'Dest IP', 'Source Port', 'Dest Port',
                    'Protocol', 'Description'
                ])
                # Write data
                writer.writerows(threats)
            
            return True, len(threats)
        except Exception as e:
            return False, str(e)

    def export_to_json(self, filepath, days=7):
        """Export threats to JSON file"""
        try:
            cutoff_date = (datetime.now() - timedelta(days=days)).isoformat()
            
            conn = sqlite3.connect(self.db_path)
            cursor = conn.cursor()
            
            cursor.execute('''
                SELECT * FROM threats 
                WHERE timestamp >= ?
                ORDER BY timestamp DESC
            ''', (cutoff_date,))
            
            threats = cursor.fetchall()
            conn.close()
            
            # Convert to list of dicts
            threat_list = []
            for row in threats:
                threat_list.append({
                    'id': row[0],
                    'timestamp': row[1],
                    'type': row[2],
                    'severity': row[3],
                    'source_ip': row[4],
                    'dest_ip': row[5],
                    'source_port': row[6],
                    'dest_port': row[7],
                    'protocol': row[8],
                    'description': row[9]
                })
            
            # Write to JSON
            with open(filepath, 'w') as f:
                json.dump(threat_list, f, indent=2)
            
            return True, len(threats)
        except Exception as e:
            return False, str(e)

    def cleanup_old_threats(self, days=30):
        """Delete threats older than specified days"""
        try:
            cutoff_date = (datetime.now() - timedelta(days=days)).isoformat()
            
            conn = sqlite3.connect(self.db_path)
            cursor = conn.cursor()
            
            cursor.execute('DELETE FROM threats WHERE timestamp < ?', (cutoff_date,))
            deleted_count = cursor.rowcount
            
            conn.commit()
            conn.close()
            
            return deleted_count
        except Exception as e:
            print(f"[!] Error cleaning up threats: {e}")
            return 0

    def get_threat_summary(self, days=7):
        """Get summary statistics for specified period"""
        try:
            cutoff_date = (datetime.now() - timedelta(days=days)).isoformat()
            
            conn = sqlite3.connect(self.db_path)
            cursor = conn.cursor()
            
            # Total threats
            cursor.execute('SELECT COUNT(*) FROM threats WHERE timestamp >= ?', (cutoff_date,))
            total = cursor.fetchone()[0]
            
            # By severity
            cursor.execute('''
                SELECT severity, COUNT(*) FROM threats 
                WHERE timestamp >= ?
                GROUP BY severity
            ''', (cutoff_date,))
            by_severity = dict(cursor.fetchall())
            
            # By type
            cursor.execute('''
                SELECT threat_type, COUNT(*) FROM threats 
                WHERE timestamp >= ?
                GROUP BY threat_type
            ''', (cutoff_date,))
            by_type = dict(cursor.fetchall())
            
            # Top source IPs
            cursor.execute('''
                SELECT source_ip, COUNT(*) as count FROM threats 
                WHERE timestamp >= ?
                GROUP BY source_ip
                ORDER BY count DESC
                LIMIT 10
            ''', (cutoff_date,))
            top_sources = cursor.fetchall()
            
            conn.close()
            
            return {
                'total': total,
                'by_severity': by_severity,
                'by_type': by_type,
                'top_sources': top_sources,
                'period_days': days
            }
        except Exception as e:
            print(f"[!] Error getting summary: {e}")
            return None
