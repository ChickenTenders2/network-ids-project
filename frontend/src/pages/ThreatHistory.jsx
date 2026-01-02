import React, { useState, useEffect } from 'react';
import {
  Container,
  Paper,
  Typography,
  Table,
  TableBody,
  TableCell,
  TableContainer,
  TableHead,
  TableRow,
  TablePagination,
  Chip,
  Box,
  TextField,
  MenuItem,
  Select,
  FormControl,
  InputLabel,
} from '@mui/material';
import { idsAPI } from '../services/api';
import { Download } from '@mui/icons-material';

const ThreatHistory = () => {
  const [threats, setThreats] = useState([]);
  const [page, setPage] = useState(0);
  const [rowsPerPage, setRowsPerPage] = useState(25);
  const [filterSeverity, setFilterSeverity] = useState('All');
  const [filterType, setFilterType] = useState('All');

  // Load threats on mount
  useEffect(() => {
    loadThreats();
  }, []);

  const loadThreats = async () => {
    try {
      const data = await idsAPI.getThreats(500);
      setThreats(data);
    } catch (error) {
      console.error('Error loading threats:', error);
    }
  };

  // Get unique threat types for filter
  const threatTypes = ['All', ...new Set(threats.map(t => t.type))];
  const severityLevels = ['All', 'Critical', 'High', 'Medium', 'Low'];

  // Filter threats based on selected filters
  const filteredThreats = threats.filter(threat => {
    const severityMatch = filterSeverity === 'All' || threat.severity === filterSeverity;
    const typeMatch = filterType === 'All' || threat.type === filterType;
    return severityMatch && typeMatch;
  });

  // Pagination handlers
  const handleChangePage = (event, newPage) => {
    setPage(newPage);
  };

  const handleChangeRowsPerPage = (event) => {
    setRowsPerPage(parseInt(event.target.value, 10));
    setPage(0);
  };

  // Get severity chip color
  const getSeverityColor = (severity) => {
    const colors = {
      Critical: 'error',
      High: 'warning',
      Medium: 'info',
      Low: 'success',
    };
    return colors[severity] || 'default';
  };

  // Format timestamp
  const formatTimestamp = (timestamp) => {
    return new Date(timestamp).toLocaleString();
  };

  return (
    <Container maxWidth="xl" sx={{ mt: 4, mb: 4 }}>
      <Typography variant="h4" gutterBottom>
        Threat History
      </Typography>

      {/* Filters */}
      <Paper sx={{ p: 2, mb: 3 }}>
        <Box sx={{ display: 'flex', gap: 2 }}>
          <FormControl sx={{ minWidth: 200 }}>
            <InputLabel>Severity</InputLabel>
            <Select
              value={filterSeverity}
              label="Severity"
              onChange={(e) => setFilterSeverity(e.target.value)}
            >
              {severityLevels.map(level => (
                <MenuItem key={level} value={level}>{level}</MenuItem>
              ))}
            </Select>
          </FormControl>

          <FormControl sx={{ minWidth: 200 }}>
            <InputLabel>Threat Type</InputLabel>
            <Select
              value={filterType}
              label="Threat Type"
              onChange={(e) => setFilterType(e.target.value)}
            >
              {threatTypes.map(type => (
                <MenuItem key={type} value={type}>{type}</MenuItem>
              ))}
            </Select>
          </FormControl>

          <Typography variant="body1" sx={{ display: 'flex', alignItems: 'center', ml: 'auto' }}>
            Total: {filteredThreats.length} threats
          </Typography>
        </Box>
      </Paper>

      <Paper sx={{ p: 2, mb: 2 }}>
        <Box sx={{ display: 'flex', gap: 2, alignItems: 'center' }}>
          <Typography variant="body1" sx={{ flexGrow: 1 }}>
            Export Data:
          </Typography>
          <Button
            variant="outlined"
            startIcon={<Download />}
            onClick={() => {
              window.open('http://localhost:5001/api/export/csv?days=7', '_blank');
            }}
          >
            Export CSV (7 days)
          </Button>
          <Button
            variant="outlined"
            startIcon={<Download />}
            onClick={() => {
              window.open('http://localhost:5001/api/export/json?days=7', '_blank');
            }}
          >
            Export JSON (7 days)
          </Button>
        </Box>
      </Paper>

      {/* Threats Table */}
      <TableContainer component={Paper}>
        <Table>
          <TableHead>
            <TableRow>
              <TableCell><strong>Timestamp</strong></TableCell>
              <TableCell><strong>Type</strong></TableCell>
              <TableCell><strong>Severity</strong></TableCell>
              <TableCell><strong>Source IP</strong></TableCell>
              <TableCell><strong>Dest IP</strong></TableCell>
              <TableCell><strong>Ports</strong></TableCell>
              <TableCell><strong>Protocol</strong></TableCell>
              <TableCell><strong>Description</strong></TableCell>
            </TableRow>
          </TableHead>
          <TableBody>
            {filteredThreats
              .slice(page * rowsPerPage, page * rowsPerPage + rowsPerPage)
              .map((threat) => (
                <TableRow key={threat.id} hover>
                  <TableCell>{formatTimestamp(threat.timestamp)}</TableCell>
                  <TableCell>{threat.type}</TableCell>
                  <TableCell>
                    <Chip
                      label={threat.severity}
                      color={getSeverityColor(threat.severity)}
                      size="small"
                    />
                  </TableCell>
                  <TableCell>{threat.source_ip}</TableCell>
                  <TableCell>{threat.dest_ip}</TableCell>
                  <TableCell>
                    {threat.source_port || 'N/A'} → {threat.dest_port || 'N/A'}
                  </TableCell>
                  <TableCell>{threat.protocol}</TableCell>
                  <TableCell sx={{ maxWidth: 300 }}>{threat.description}</TableCell>
                </TableRow>
              ))}
          </TableBody>
        </Table>
        <TablePagination
          component="div"
          count={filteredThreats.length}
          page={page}
          onPageChange={handleChangePage}
          rowsPerPage={rowsPerPage}
          onRowsPerPageChange={handleChangeRowsPerPage}
          rowsPerPageOptions={[10, 25, 50, 100]}
        />
      </TableContainer>
    </Container>
  );
};

export default ThreatHistory;
