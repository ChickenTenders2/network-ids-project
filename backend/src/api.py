from flask import Flask, jsonify, request, send_file
from flask_cors import CORS
from flask_socketio import SocketIO, emit
from packet_capture import PacketCapture
from threat_detector import ThreatDetector
from database import ThreatDatabase
import threading
from datetime import datetime
import os
from config import IDSConfig
import json

# Initialize Flask app
app = Flask(__name__)
CORS(app)  # Allow React frontend to make requests
socketio = SocketIO(app, cors_allowed_origins="*")

# Initialize IDS components
db = ThreatDatabase()
detector = ThreatDetector(db)
packet_capture = None
ids_running = False
packet_count = 0
threat_count = 0

def on_packet_captured(packet_data):
    """Callback for each captured packet - sends real-time updates to frontend"""
    global packet_count, threat_count
    packet_count += 1
    
    # Analyze packet for threats
    threats = detector.analyze_packet(packet_data)
    
    # If threats detected, send to all connected clients via WebSocket
    if threats:
        threat_count += len(threats)
        for threat in threats:
            socketio.emit('new_threat', threat)
    
    # Send packet statistics every 50 packets
    if packet_count % 50 == 0:
        stats = {
            'packet_count': packet_count,
            'threat_count': threat_count,
            'detector_stats': detector.get_statistics()
        }
        socketio.emit('stats_update', stats)

# REST API Endpoints

@app.route('/api/status', methods=['GET'])
def get_status():
    """Get current IDS status"""
    return jsonify({
        'running': ids_running,
        'packet_count': packet_count,
        'threat_count': threat_count
    })

@app.route('/api/start', methods=['POST'])
def start_ids():
    """Start packet capture"""
    global packet_capture, ids_running
    
    if ids_running:
        return jsonify({'error': 'IDS already running'}), 400
    
    # Get optional interface from request
    data = request.get_json() or {}
    interface = data.get('interface', None)
    
    # Start packet capture
    packet_capture = PacketCapture(on_packet_captured)
    packet_capture.start_capture(interface)
    ids_running = True
    
    return jsonify({
        'message': 'IDS started successfully',
        'interface': interface or 'default'
    })

@app.route('/api/stop', methods=['POST'])
def stop_ids():
    """Stop packet capture"""
    global ids_running
    
    if not ids_running:
        return jsonify({'error': 'IDS not running'}), 400
    
    packet_capture.stop_capture()
    ids_running = False
    
    return jsonify({'message': 'IDS stopped successfully'})

@app.route('/api/threats', methods=['GET'])
def get_threats():
    """Get recent threats from database"""
    limit = request.args.get('limit', 100, type=int)
    threats_raw = db.get_recent_threats(limit)
    
    # Convert database rows to JSON format
    threats = []
    for row in threats_raw:
        threats.append({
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
    
    return jsonify(threats)

@app.route('/api/threats/stats', methods=['GET'])
def get_threat_stats():
    """Get threat statistics for dashboard"""
    threats = db.get_recent_threats(1000)
    
    # Count threats by type
    threat_types = {}
    severity_counts = {'Critical': 0, 'High': 0, 'Medium': 0, 'Low': 0}
    
    for row in threats:
        threat_type = row[2]
        severity = row[3]
        
        threat_types[threat_type] = threat_types.get(threat_type, 0) + 1
        if severity in severity_counts:
            severity_counts[severity] += 1
    
    return jsonify({
        'total_threats': len(threats),
        'by_type': threat_types,
        'by_severity': severity_counts
    })

@app.route('/api/network/stats', methods=['GET'])
def get_network_stats():
    """Get current network monitoring statistics"""
    return jsonify({
        'packet_count': packet_count,
        'threat_count': threat_count,
        'detector_stats': detector.get_statistics()
    })

@app.route('/api/export/csv', methods=['GET'])
def export_csv():
    """Export threats to CSV file"""
    days = request.args.get('days', 7, type=int)
    filepath = 'data/threat_export.csv'
    
    success, result = db.export_to_csv(filepath, days)
    
    if success:
        return send_file(
            filepath,
            mimetype='text/csv',
            as_attachment=True,
            download_name=f'threats_{datetime.now().strftime("%Y%m%d_%H%M%S")}.csv'
        )
    else:
        return jsonify({'error': str(result)}), 500

@app.route('/api/export/json', methods=['GET'])
def export_json():
    """Export threats to JSON file"""
    days = request.args.get('days', 7, type=int)
    filepath = 'data/threat_export.json'
    
    success, result = db.export_to_json(filepath, days)
    
    if success:
        return send_file(
            filepath,
            mimetype='application/json',
            as_attachment=True,
            download_name=f'threats_{datetime.now().strftime("%Y%m%d_%H%M%S")}.json'
        )
    else:
        return jsonify({'error': str(result)}), 500

@app.route('/api/threats/summary', methods=['GET'])
def get_threat_summary():
    """Get threat summary statistics"""
    days = request.args.get('days', 7, type=int)
    summary = db.get_threat_summary(days)
    
    if summary:
        return jsonify(summary)
    else:
        return jsonify({'error': 'Failed to generate summary'}), 500

@app.route('/api/config', methods=['GET'])
def get_config():
    """Get current configuration"""
    config = IDSConfig()
    return jsonify(config.get_all())

@app.route('/api/config', methods=['POST'])
def update_config():
    """Update configuration"""
    config = IDSConfig()
    new_settings = request.get_json()
    
    for section, values in new_settings.items():
        for key, value in values.items():
            config.set(section, key, value)
    
    return jsonify({'message': 'Configuration updated successfully'})

# WebSocket event handlers

@socketio.on('connect')
def handle_connect():
    """Handle client connection"""
    print('[+] Client connected to WebSocket')
    # Send current status to newly connected client
    emit('status_update', {
        'running': ids_running,
        'packet_count': packet_count,
        'threat_count': threat_count
    })

@socketio.on('disconnect')
def handle_disconnect():
    """Handle client disconnection"""
    print('[-] Client disconnected from WebSocket')

if __name__ == '__main__':
    import os
    
    # Check for root privileges (required for packet capture)
    if os.geteuid() != 0:
        print("[!] Warning: Root privileges required for packet capture")
        print("[!] Some features may not work without sudo")
    
    print("[+] Starting Flask API server...")
    print("[+] API available at: http://localhost:5001")
    print("[+] WebSocket available at: ws://localhost:5001")
    
    # Run Flask app with SocketIO
    socketio.run(app, host='0.0.0.0', port=5001, debug=False)