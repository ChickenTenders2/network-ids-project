import React, { useState, useEffect } from 'react';
import {
  Box,
  Container,
  Grid,
  Paper,
  Typography,
  Button,
  Card,
  CardContent,
  Alert,
  Chip,
} from '@mui/material';
import {
  PlayArrow,
  Stop,
  Security,
  Warning,
  NetworkCheck,
} from '@mui/icons-material';
import { idsAPI } from '../services/api';
import socketService from '../services/socket';

const Dashboard = () => {
  // State management
  const [idsRunning, setIdsRunning] = useState(false);
  const [packetCount, setPacketCount] = useState(0);
  const [threatCount, setThreatCount] = useState(0);
  const [recentThreats, setRecentThreats] = useState([]);
  const [loading, setLoading] = useState(false);

  // Initialize WebSocket connection on component mount
  useEffect(() => {
    socketService.connect();

    // Listen for new threats
    socketService.onNewThreat((threat) => {
      setRecentThreats((prev) => [threat, ...prev].slice(0, 10));
      setThreatCount((prev) => prev + 1);
    });

    // Listen for stats updates
    socketService.onStatsUpdate((stats) => {
      setPacketCount(stats.packet_count);
      setThreatCount(stats.threat_count);
    });

    // Listen for status updates
    socketService.onStatusUpdate((status) => {
      setIdsRunning(status.running);
      setPacketCount(status.packet_count);
      setThreatCount(status.threat_count);
    });

    // Load initial data
    loadInitialData();

    // Cleanup on unmount
    return () => {
      socketService.disconnect();
    };
  }, []);

  // Load initial data from API
  const loadInitialData = async () => {
    try {
      const [status, threats] = await Promise.all([
        idsAPI.getStatus(),
        idsAPI.getThreats(10),
      ]);

      setIdsRunning(status.running);
      setPacketCount(status.packet_count);
      setThreatCount(status.threat_count);
      setRecentThreats(threats);
    } catch (error) {
      console.error('Error loading initial data:', error);
    }
  };

  // Start IDS monitoring
  const handleStart = async () => {
    setLoading(true);
    try {
      await idsAPI.startIDS();
      setIdsRunning(true);
    } catch (error) {
      console.error('Error starting IDS:', error);
      alert('Failed to start IDS. Make sure the server is running with sudo.');
    }
    setLoading(false);
  };

  // Stop IDS monitoring
  const handleStop = async () => {
    setLoading(true);
    try {
      await idsAPI.stopIDS();
      setIdsRunning(false);
    } catch (error) {
      console.error('Error stopping IDS:', error);
    }
    setLoading(false);
  };

  // Get severity color
  const getSeverityColor = (severity) => {
    const colors = {
      Critical: 'error',
      High: 'warning',
      Medium: 'info',
      Low: 'success',
    };
    return colors[severity] || 'default';
  };

  return (
    <Container maxWidth="xl" sx={{ mt: 4, mb: 4 }}>
      {/* Header */}
      <Box sx={{ mb: 4 }}>
        <Typography variant="h3" gutterBottom>
          Network Intrusion Detection System
        </Typography>
        <Typography variant="subtitle1" color="text.secondary">
          Real-time network monitoring and threat detection
        </Typography>
      </Box>

      {/* Control Panel */}
      <Paper sx={{ p: 3, mb: 3 }}>
        <Box sx={{ display: 'flex', alignItems: 'center', gap: 2 }}>
          <Chip
            icon={<Security />}
            label={idsRunning ? 'Running' : 'Stopped'}
            color={idsRunning ? 'success' : 'default'}
            sx={{ fontSize: '1rem', py: 2.5, px: 1 }}
          />
          
          {idsRunning ? (
            <Button
              variant="contained"
              color="error"
              startIcon={<Stop />}
              onClick={handleStop}
              disabled={loading}
            >
              Stop Monitoring
            </Button>
          ) : (
            <Button
              variant="contained"
              color="success"
              startIcon={<PlayArrow />}
              onClick={handleStart}
              disabled={loading}
            >
              Start Monitoring
            </Button>
          )}
        </Box>
      </Paper>

      {/* Statistics Cards */}
      <Grid container spacing={3} sx={{ mb: 3 }}>
        <Grid item xs={12} md={4}>
          <Card>
            <CardContent>
              <Box sx={{ display: 'flex', alignItems: 'center', mb: 1 }}>
                <NetworkCheck color="primary" sx={{ mr: 1 }} />
                <Typography variant="h6">Packets Analyzed</Typography>
              </Box>
              <Typography variant="h3">{packetCount.toLocaleString()}</Typography>
            </CardContent>
          </Card>
        </Grid>

        <Grid item xs={12} md={4}>
          <Card>
            <CardContent>
              <Box sx={{ display: 'flex', alignItems: 'center', mb: 1 }}>
                <Warning color="warning" sx={{ mr: 1 }} />
                <Typography variant="h6">Threats Detected</Typography>
              </Box>
              <Typography variant="h3" color="warning.main">
                {threatCount.toLocaleString()}
              </Typography>
            </CardContent>
          </Card>
        </Grid>

        <Grid item xs={12} md={4}>
          <Card>
            <CardContent>
              <Box sx={{ display: 'flex', alignItems: 'center', mb: 1 }}>
                <Security color="success" sx={{ mr: 1 }} />
                <Typography variant="h6">Detection Rate</Typography>
              </Box>
              <Typography variant="h3" color="success.main">
                {packetCount > 0 ? ((threatCount / packetCount) * 100).toFixed(2) : 0}%
              </Typography>
            </CardContent>
          </Card>
        </Grid>
      </Grid>

      {/* Recent Threats */}
      <Paper sx={{ p: 3 }}>
        <Typography variant="h5" gutterBottom>
          Recent Threats
        </Typography>
        
        {recentThreats.length === 0 ? (
          <Alert severity="info">No threats detected yet</Alert>
        ) : (
          <Box sx={{ mt: 2 }}>
            {recentThreats.map((threat, index) => (
              <Paper
                key={index}
                sx={{
                  p: 2,
                  mb: 2,
                  borderLeft: 4,
                  borderColor: `${getSeverityColor(threat.severity)}.main`,
                }}
              >
                <Box sx={{ display: 'flex', justifyContent: 'space-between', mb: 1 }}>
                  <Typography variant="h6">{threat.type}</Typography>
                  <Chip
                    label={threat.severity}
                    color={getSeverityColor(threat.severity)}
                    size="small"
                  />
                </Box>
                <Typography variant="body2" color="text.secondary" gutterBottom>
                  {threat.description}
                </Typography>
                <Box sx={{ display: 'flex', gap: 2, mt: 1 }}>
                  <Typography variant="caption">
                    Source: {threat.source_ip}:{threat.source_port || 'N/A'}
                  </Typography>
                  <Typography variant="caption">
                    Destination: {threat.dest_ip}:{threat.dest_port || 'N/A'}
                  </Typography>
                  <Typography variant="caption">
                    Protocol: {threat.protocol}
                  </Typography>
                </Box>
              </Paper>
            ))}
          </Box>
        )}
      </Paper>
    </Container>
  );
};

export default Dashboard;
