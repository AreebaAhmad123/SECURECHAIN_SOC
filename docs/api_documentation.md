# API Documentation (Demo Backend)

## Base URL
http://localhost:5000/

## Endpoints

### GET /alerts
Returns latest alerts stored in EdgeChain.

Response:
{
  "alerts": [
    {
      "device_id": "...",
      "timestamp": ...,
      "event_type": "...",
      "event_data": {...},
      "region": "R1",
      "hash": "..."
    }
  ]
}

### POST /generate-test-alert
Creates a simulated alert for testing the dashboard.

Body:
{
  "device_id": "cam-01",
  "event_type": "motion"
}

### GET /chains
Returns summary of EdgeChain, AuditChain & ArchiveChain.

