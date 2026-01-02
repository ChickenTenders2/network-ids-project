import io from 'socket.io-client';

// Connect to Flask backend
const SOCKET_URL = 'http://localhost:5001';

class SocketService {
  constructor() {
    this.socket = null;
  }

  // Initialize WebSocket connection
  connect() {
    this.socket = io(SOCKET_URL, {
      transports: ['websocket'],
      reconnection: true,
      reconnectionAttempts: 5,
      reconnectionDelay: 1000,
    });

    this.socket.on('connect', () => {
      console.log('✅ Connected to IDS WebSocket');
    });

    this.socket.on('disconnect', () => {
      console.log('❌ Disconnected from IDS WebSocket');
    });

    return this.socket;
  }

  // Listen for new threats
  onNewThreat(callback) {
    if (this.socket) {
      this.socket.on('new_threat', callback);
    }
  }

  // Listen for stats updates
  onStatsUpdate(callback) {
    if (this.socket) {
      this.socket.on('stats_update', callback);
    }
  }

  // Listen for status updates
  onStatusUpdate(callback) {
    if (this.socket) {
      this.socket.on('status_update', callback);
    }
  }

  // Disconnect socket
  disconnect() {
    if (this.socket) {
      this.socket.disconnect();
    }
  }
}

export default new SocketService();
