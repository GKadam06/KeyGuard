# KeyGuard – Keylogger Detection & Security Monitoring Tool

KeyGuard is a Python-based cybersecurity project designed to monitor system activities and identify potentially suspicious behaviour through process analysis, Windows startup monitoring and file integrity checking.

The application provides a centralized web dashboard to display security information, generate alerts and maintain a security event history.

## Features

- **Process Monitoring:** Displays running processes, process IDs, usernames and memory usage.
- **Suspicious Process Detection:** Uses heuristic indicators to assign risk scores and risk levels to running processes.
- **Windows Startup Monitoring:** Monitors selected Windows Registry Run keys and Startup folders for potentially suspicious startup entries.
- **File Integrity Monitoring:** Uses SHA-256 hashing to identify new, modified, unchanged and deleted files.
- **Security Event Logging:** Records security-related activities with timestamps and severity levels using SQLite.
- **Alert Deduplication:** Prevents identical security alerts from being repeatedly recorded within a 30-minute cooldown period.
- **Alert Search and Filtering:** Allows users to search security events and filter them by severity.
- **Interactive Dashboard:** Displays system monitoring information through a Flask-based web interface.

## Technology Stack

| Technology | Purpose |
|---|---|
| Python | Backend development |
| Flask | Web application framework |
| HTML | Dashboard structure |
| CSS | Dashboard styling |
| JavaScript | Search and filtering |
| SQLite | Security event and file tracking storage |
| psutil | System process monitoring |
| SHA-256 | File integrity verification |

## Project Structure

```text
KeyGuard/
│
├── app.py
├── requirements.txt
├── .gitignore
│
├── modules/
│   ├── process_monitor.py
│   ├── threat_detection.py
│   ├── startup_monitor.py
│   ├── file_monitor.py
│   ├── event_logger.py
│   └── security_analyzer.py
│
├── monitored_files/
│
├── templates/
│   └── index.html
│
└── static/
    └── css/
        └── style.css
```

## Installation and Setup

### Prerequisites

- Python 3.x
- Git
- Visual Studio Code (recommended)
- Windows operating system

### 1. Clone the repository

```bash
git clone https://github.com/Gkadam06/KeyGuard.git
cd KeyGuard
```

### 2. Create a virtual environment

```bash
python -m venv venv
```

### 3. Activate the virtual environment

For Windows PowerShell:

```powershell
venv\Scripts\Activate.ps1
```

### 4. Install dependencies

```bash
pip install -r requirements.txt
```

### 5. Run the application

```bash
python app.py
```

### 6. Open the dashboard

Visit:

```text
http://127.0.0.1:5000
```

## How It Works

1. KeyGuard collects information about currently running processes.
2. It evaluates selected process and startup-entry characteristics using heuristic rules.
3. It calculates SHA-256 hashes of files inside the monitored directory.
4. It compares current file hashes against the stored baseline.
5. It records relevant security events in an SQLite database.
6. It displays monitoring information and security alerts on the dashboard.

## Testing

The application successfully completed seven system testing stages:

1. Process Monitoring
2. Windows Startup Monitoring
3. File Integrity Monitoring
4. Security Event Logging
5. Alert Deduplication
6. Search and Filtering
7. Complete Application Testing

## Limitations

- KeyGuard uses heuristic indicators and cannot guarantee detection of every keylogger or malicious program.
- Risk scores are indicators, not proof of malicious activity.
- Startup monitoring covers selected Windows Registry locations and Startup folders, not every persistence mechanism.
- File integrity monitoring is limited to the configured `monitored_files` directory.
- The application does not record keystrokes or collect user credentials.

## Future Scope

- Real-time file monitoring.
- Advanced behavioural analysis.
- Integration with threat intelligence sources.
- Improved malware detection techniques.
- PDF security report generation.
- Additional Windows startup and persistence checks.

## Author

Developed as a cybersecurity project.

**Project Name:** KeyGuard – Keylogger Detection & Security Monitoring Tool