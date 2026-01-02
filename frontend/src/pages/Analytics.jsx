import React, { useState, useEffect } from 'react';
import {
  Container,
  Grid,
  Paper,
  Typography,
  Box,
} from '@mui/material';
import {
  PieChart,
  Pie,
  Cell,
  BarChart,
  Bar,
  XAxis,
  YAxis,
  CartesianGrid,
  Tooltip,
  Legend,
  ResponsiveContainer,
} from 'recharts';
import { idsAPI } from '../services/api';

const Analytics = () => {
  const [threatStats, setThreatStats] = useState(null);

  useEffect(() => {
    loadStats();
    // Refresh stats every 10 seconds
    const interval = setInterval(loadStats, 10000);
    return () => clearInterval(interval);
  }, []);

  const loadStats = async () => {
    try {
      const stats = await idsAPI.getThreatStats();
      setThreatStats(stats);
    } catch (error) {
      console.error('Error loading stats:', error);
    }
  };

  if (!threatStats) {
    return <Container sx={{ mt: 4 }}><Typography>Loading...</Typography></Container>;
  }

  // Prepare data for severity pie chart
  const severityData = Object.entries(threatStats.by_severity).map(([name, value]) => ({
    name,
    value,
  }));

  // Prepare data for threat type bar chart
  const typeData = Object.entries(threatStats.by_type).map(([name, value]) => ({
    name,
    count: value,
  }));

  // Colors for pie chart
  const COLORS = ['#f44336', '#ff9800', '#2196f3', '#4caf50'];

  return (
    <Container maxWidth="xl" sx={{ mt: 4, mb: 4 }}>
      <Typography variant="h4" gutterBottom>
        Threat Analytics
      </Typography>

      {/* Summary Card */}
      <Paper sx={{ p: 3, mb: 3 }}>
        <Typography variant="h5" gutterBottom>
          Total Threats Detected: {threatStats.total_threats}
        </Typography>
      </Paper>

      <Grid container spacing={3}>
        {/* Severity Distribution Pie Chart */}
        <Grid item xs={12} md={6}>
          <Paper sx={{ p: 3 }}>
            <Typography variant="h6" gutterBottom>
              Threats by Severity
            </Typography>
            <ResponsiveContainer width="100%" height={300}>
              <PieChart>
                <Pie
                  data={severityData}
                  cx="50%"
                  cy="50%"
                  labelLine={false}
                  label={({ name, percent }) => `${name}: ${(percent * 100).toFixed(0)}%`}
                  outerRadius={80}
                  fill="#8884d8"
                  dataKey="value"
                >
                  {severityData.map((entry, index) => (
                    <Cell key={`cell-${index}`} fill={COLORS[index % COLORS.length]} />
                  ))}
                </Pie>
                <Tooltip />
              </PieChart>
            </ResponsiveContainer>
          </Paper>
        </Grid>

        {/* Threat Type Bar Chart */}
        <Grid item xs={12} md={6}>
          <Paper sx={{ p: 3 }}>
            <Typography variant="h6" gutterBottom>
              Threats by Type
            </Typography>
            <ResponsiveContainer width="100%" height={300}>
              <BarChart data={typeData}>
                <CartesianGrid strokeDasharray="3 3" />
                <XAxis dataKey="name" angle={-45} textAnchor="end" height={100} />
                <YAxis />
                <Tooltip />
                <Legend />
                <Bar dataKey="count" fill="#2196f3" />
              </BarChart>
            </ResponsiveContainer>
          </Paper>
        </Grid>

        {/* Severity Breakdown Table */}
        <Grid item xs={12}>
          <Paper sx={{ p: 3 }}>
            <Typography variant="h6" gutterBottom>
              Detailed Breakdown
            </Typography>
            <Grid container spacing={2}>
              {Object.entries(threatStats.by_severity).map(([severity, count]) => (
                <Grid item xs={6} md={3} key={severity}>
                  <Box sx={{ textAlign: 'center', p: 2, bgcolor: 'grey.100', borderRadius: 1 }}>
                    <Typography variant="h4">{count}</Typography>
                    <Typography variant="body1" color="text.secondary">
                      {severity} Threats
                    </Typography>
                  </Box>
                </Grid>
              ))}
            </Grid>
          </Paper>
        </Grid>
      </Grid>
    </Container>
  );
};

export default Analytics;
