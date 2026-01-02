import React, { useState, useEffect } from 'react';
import {
  Container,
  Paper,
  Typography,
  Box,
  TextField,
  Button,
  Grid,
  Divider,
  Alert,
  Snackbar,
} from '@mui/material';
import { Save, RestartAlt } from '@mui/icons-material';
import { idsAPI } from '../services/api';
import axios from 'axios';

const Settings = () => {
  const [config, setConfig] = useState(null);
  const [loading, setLoading] = useState(false);
  const [snackbar, setSnackbar] = useState({ open: false, message: '', severity: 'success' });

  useEffect(() => {
    loadConfig();
  }, []);

  const loadConfig = async () => {
    try {
      const response = await axios.get('http://localhost:5001/api/config');
      setConfig(response.data);
    } catch (error) {
      console.error('Error loading config:', error);
    }
  };

  const handleSave = async () => {
    setLoading(true);
    try {
      await axios.post('http://localhost:5001/api/config', config);
      setSnackbar({ open: true, message: 'Settings saved successfully!', severity: 'success' });
    } catch (error) {
      console.error('Error saving config:', error);
      setSnackbar({ open: true, message: 'Failed to save settings', severity: 'error' });
    }
    setLoading(false);
  };

  const handleReset = () => {
    loadConfig();
    setSnackbar({ open: true, message: 'Settings reset to current values', severity: 'info' });
  };

  const updateConfig = (section, key, value) => {
    setConfig({
      ...config,
      [section]: {
        ...config[section],
        [key]: parseInt(value) || value
      }
    });
  };

  if (!config) {
    return <Container sx={{ mt: 4 }}><Typography>Loading settings...</Typography></Container>;
  }

  return (
    <Container maxWidth="lg" sx={{ mt: 4, mb: 4 }}>
      <Typography variant="h4" gutterBottom>
        IDS Settings
      </Typography>

      {/* Detection Thresholds */}
      <Paper sx={{ p: 3, mb: 3 }}>
        <Typography variant="h6" gutterBottom>
          Detection Thresholds
        </Typography>
        <Divider sx={{ mb: 2 }} />
        
        <Grid container spacing={3}>
          <Grid item xs={12} md={6}>
            <TextField
              fullWidth
              label="Port Scan Threshold"
              type="number"
              value={config.detection.port_scan_threshold}
              onChange={(e) => updateConfig('detection', 'port_scan_threshold', e.target.value)}
              helperText="Number of ports scanned before alert"
            />
          </Grid>

          <Grid item xs={12} md={6}>
            <TextField
              fullWidth
              label="Time Window (seconds)"
              type="number"
              value={config.detection.time_window}
              onChange={(e) => updateConfig('detection', 'time_window', e.target.value)}
              helperText="Time window for detection algorithms"
            />
          </Grid>

          <Grid item xs={12} md={6}>
            <TextField
              fullWidth
              label="Traffic Spike Threshold"
              type="number"
              value={config.detection.traffic_spike_threshold}
              onChange={(e) => updateConfig('detection', 'traffic_spike_threshold', e.target.value)}
              helperText="Packets per minute to trigger alert"
            />
          </Grid>

          <Grid item xs={12} md={6}>
            <TextField
              fullWidth
              label="Brute Force Threshold"
              type="number"
              value={config.detection.brute_force_threshold}
              onChange={(e) => updateConfig('detection', 'brute_force_threshold', e.target.value)}
              helperText="Failed auth attempts before alert"
            />
          </Grid>

          <Grid item xs={12} md={6}>
            <TextField
              fullWidth
              label="SYN Flood Threshold"
              type="number"
              value={config.detection.syn_flood_threshold}
              onChange={(e) => updateConfig('detection', 'syn_flood_threshold', e.target.value)}
              helperText="SYN packets in time window"
            />
          </Grid>

          <Grid item xs={12} md={6}>
            <TextField
              fullWidth
              label="DNS Query Threshold"
              type="number"
              value={config.detection.dns_query_threshold}
              onChange={(e) => updateConfig('detection', 'dns_query_threshold', e.target.value)}
              helperText="DNS queries per minute"
            />
          </Grid>
        </Grid>
      </Paper>

      {/* Database Settings */}
      <Paper sx={{ p: 3, mb: 3 }}>
        <Typography variant="h6" gutterBottom>
          Database Settings
        </Typography>
        <Divider sx={{ mb: 2 }} />
        
        <Grid container spacing={3}>
          <Grid item xs={12} md={6}>
            <TextField
              fullWidth
              label="Database Path"
              value={config.database.path}
              onChange={(e) => updateConfig('database', 'path', e.target.value)}
              helperText="SQLite database file location"
            />
          </Grid>

          <Grid item xs={12} md={6}>
            <TextField
              fullWidth
              label="Retention Period (days)"
              type="number"
              value={config.database.retention_days}
              onChange={(e) => updateConfig('database', 'retention_days', e.target.value)}
              helperText="How long to keep threat records"
            />
          </Grid>
        </Grid>
      </Paper>

      {/* Blacklist Settings */}
      <Paper sx={{ p: 3, mb: 3 }}>
        <Typography variant="h6" gutterBottom>
          Blacklist Configuration
        </Typography>
        <Divider sx={{ mb: 2 }} />
        
        <Grid container spacing={3}>
          <Grid item xs={12}>
            <TextField
              fullWidth
              label="Blacklisted IPs"
              multiline
              rows={3}
              value={config.blacklist.ips.join(', ')}
              onChange={(e) => updateConfig('blacklist', 'ips', e.target.value.split(',').map(ip => ip.trim()))}
              helperText="Comma-separated list of blacklisted IP addresses"
            />
          </Grid>

          <Grid item xs={12}>
            <TextField
              fullWidth
              label="Suspicious Ports"
              multiline
              rows={2}
              value={config.blacklist.ports.join(', ')}
              onChange={(e) => updateConfig('blacklist', 'ports', e.target.value.split(',').map(p => parseInt(p.trim()) || 0).filter(p => p > 0))}
              helperText="Comma-separated list of ports to monitor"
            />
          </Grid>
        </Grid>
      </Paper>

      {/* Action Buttons */}
      <Box sx={{ display: 'flex', gap: 2, justifyContent: 'flex-end' }}>
        <Button
          variant="outlined"
          startIcon={<RestartAlt />}
          onClick={handleReset}
        >
          Reset
        </Button>
        <Button
          variant="contained"
          startIcon={<Save />}
          onClick={handleSave}
          disabled={loading}
        >
          Save Settings
        </Button>
      </Box>

      {/* Snackbar for notifications */}
      <Snackbar
        open={snackbar.open}
        autoHideDuration={3000}
        onClose={() => setSnackbar({ ...snackbar, open: false })}
      >
        <Alert severity={snackbar.severity} sx={{ width: '100%' }}>
          {snackbar.message}
        </Alert>
      </Snackbar>
    </Container>
  );
};

export default Settings;
