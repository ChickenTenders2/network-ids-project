import axios from 'axios';

const API_URL = 'http://localhost:5001/api';

// Create axios instance with base configuration
const api = axios.create({
  baseURL: API_URL,
  timeout: 5000,
  headers: {
    'Content-Type': 'application/json',
  },
});

// API methods for interacting with Flask backend
export const idsAPI = {
  // Get IDS status
  getStatus: async () => {
    const response = await api.get('/status');
    return response.data;
  },

  // Start IDS monitoring
  startIDS: async (networkInterface = null) => {
    const response = await api.post('/start', { interface: networkInterface });
    return response.data;
  },

  // Stop IDS monitoring
  stopIDS: async () => {
    const response = await api.post('/stop');
    return response.data;
  },

  // Get recent threats
  getThreats: async (limit = 100) => {
    const response = await api.get('/threats', { params: { limit } });
    return response.data;
  },

  // Get threat statistics
  getThreatStats: async () => {
    const response = await api.get('/threats/stats');
    return response.data;
  },

  // Get network statistics
  getNetworkStats: async () => {
    const response = await api.get('/network/stats');
    return response.data;
  },
};

export default api;
