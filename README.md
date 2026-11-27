# KeySentry – Real-Time API Key & Service Account Threat Detection System

KeySentry is a cybersecurity monitoring project built using Python and FastAPI. It detects suspicious API key activity, monitors API key lifecycle events, calculates risk scores, and generates security alerts through a web dashboard.

The project simulates security monitoring workflows that help security teams identify potentially compromised API keys and investigate suspicious activity.

## Project Objectives

- Detect suspicious API key usage.
- Identify unusual IP addresses and abnormal request patterns.
- Monitor repeated authentication failures.
- Calculate risk scores and classify alert severity.
- Track API key expiry and rotation metadata.
- Provide real-time security notifications using WebSockets.
- Support alert investigation and resolution through a dashboard.

## Features

### 1. API Event Monitoring
- Collect API activity through REST API endpoints.
- Record source IP, endpoint, HTTP method, status code, and timestamp.
- Store events in an SQLite database.

### 2. Threat Detection
KeySentry implements the following detection rules:

| Detection Rule | Description |
|---|---|
| Unusual IP Address | Detects API activity from an unfamiliar IP address. |
| Request Spike | Identifies unusually high request activity within a short period. |
| Repeated Failures | Detects repeated failed API requests. |
| Dormant Key Activity | Identifies activity involving previously inactive API keys. |
| Multiple IP Addresses | Detects a key being accessed from multiple IP addresses within a short period. |

### 3. Risk Scoring
- Assigns risk scores to suspicious API activity.
- Classifies alerts into severity levels such as LOW, MEDIUM, HIGH, and CRITICAL.

### 4. API Key Lifecycle Monitoring
- Detects expired API keys.
- Identifies keys approaching their expiry date.
- Detects API keys with outdated rotation metadata.
- Runs lifecycle checks automatically at a configurable interval.

### 5. Alert Management
- View generated security alerts.
- Update alert status: NEW, INVESTIGATING, or RESOLVED.
- Add investigation notes.

### 6. Real-Time Notifications
- Uses WebSockets to broadcast security alerts.
- Displays notifications on the dashboard when new alerts are generated.

### 7. Security Dashboard
- Displays API event and alert information.
- Shows API key inventory and lifecycle details.
- Provides controls for managing alert statuses and API key metadata.

## Technology Stack

| Technology | Purpose |
|---|---|
| Python 3.12 | Backend programming language |
| FastAPI | REST API development |
| SQLAlchemy | Database ORM |
| SQLite | Data storage |
| Pydantic | Data validation |
| WebSockets | Real-time alert notifications |
| HTML | Dashboard structure |
| CSS | Dashboard styling |
| JavaScript | Dashboard functionality |
| Uvicorn | ASGI server |
| python-dotenv | Environment variable configuration |
| Git & GitHub | Version control and project hosting |

## Project Architecture

```text
                 API Activity
                      |
                      v
                FastAPI Backend
                      |
                      v
                Event Collection
                      |
                      v
               Threat Detection
                      |
             +--------+--------+
             |                 |
             v                 v
        Risk Scoring       SQLite Database
             |                 |
             v                 |
       Security Alerts         |
             |                 |
             +--------+--------+
                      |
                      v
              WebSocket Manager
                      |
                      v
              Security Dashboard
```

The lifecycle monitoring process independently checks API key expiry and rotation metadata at configurable intervals.

## Installation and Setup

### Prerequisites

- Python 3.12
- Git
- Visual Studio Code (recommended)

### 1. Clone the Repository

```bash
git clone https://github.com/PampariNandini/KeySentry.git
cd KeySentry
```

### 2. Create a Virtual Environment

```powershell
python -m venv venv
```

### 3. Activate the Virtual Environment

```powershell
.\venv\Scripts\Activate.ps1
```

### 4. Install Dependencies

```powershell
python -m pip install -r requirements.txt
```

### 5. Configure Environment Variables

Create a `.env` file in the project root directory:

```env
KEYSENTRY_MONITOR_INTERVAL=60
```

This configures automatic API key lifecycle monitoring to run every 60 seconds.

### 6. Start the Application

```powershell
python -m uvicorn app.main:app --reload
```

### 7. Access KeySentry

Once the server starts, open these URLs in your browser:

| Component | URL |
|---|---|
| API Documentation (Swagger) | http://127.0.0.1:8000/docs |
| Security Dashboard | http://127.0.0.1:8000/dashboard |

The application uses SQLite to store API events, security alerts, and API key metadata.

## API Endpoints

KeySentry provides REST API endpoints for event collection, threat monitoring, risk assessment, and API key lifecycle management.

| Method | Endpoint | Purpose |
|---|---|---|
| POST | `/events` | Collect API activity events |
| GET | `/events` | Retrieve recorded API events |
| GET | `/api-keys` | Retrieve API key inventory |
| POST | `/api-keys` | Register an API key |
| GET | `/api-keys/{api_key_id}` | Retrieve API key details |
| PATCH | `/api-keys/{api_key_id}/status` | Update API key status |
| PATCH | `/api-keys/{api_key_id}/rotate` | Update rotation metadata |
| GET | `/api-keys/{api_key_id}/history` | Retrieve API key history |
| GET | `/risk/{api_key_id}` | Retrieve API key risk information |
| POST | `/api-keys/check-expiry` | Check for expired API keys |
| POST | `/api-keys/check-upcoming-expiry` | Check for keys approaching expiry |
| POST | `/api-keys/check-rotation` | Check for outdated rotation metadata |

For complete request and response details, open the interactive Swagger documentation at:

`http://127.0.0.1:8000/docs`

## Future Enhancements

- Integrate with real cloud API providers.
- Implement actual API credential rotation and revocation.
- Add email and messaging-based security notifications.
- Introduce machine-learning-based anomaly detection.
- Add advanced threat analytics and reporting.
- Implement role-based access control and authentication.
- Add automated security incident response workflows.

## Project Status

KeySentry currently provides API event monitoring, rule-based threat detection, risk scoring, API key lifecycle monitoring, alert management, and real-time dashboard notifications.

This is an educational cybersecurity project and is not yet integrated with real external API credential providers.

## Dashboard Screenshots

### KeySentry Security Dashboard

![KeySentry Dashboard](screenshots/dashboard-overview.png)