# SentinelAI 🛡️
### AI-Powered Cybersecurity Threat Detection, Investigation and SOC Monitoring Platform

SentinelAI is a Python-based cybersecurity project designed to analyse security events, identify suspicious activity, detect anomalous behaviour using machine learning, and support security incident investigation through artificial intelligence.

The platform combines traditional security event analysis, machine-learning-based anomaly detection, AI-assisted investigation, persistent incident management and SOC performance monitoring in an interactive Streamlit dashboard.

SentinelAI demonstrates how Python, machine learning and generative AI can be integrated to support security monitoring and incident response workflows.

---

## 🚀 Project Objectives

- Collect and analyse security events.
- Detect repeated failed login attempts and potential brute-force activity.
- Identify unusual authentication patterns using machine learning.
- Generate AI-assisted security incident investigation reports.
- Store security alerts and incidents in a persistent database.
- Support incident tracking, investigation and analyst documentation.
- Monitor incident response performance using configurable SLA targets.
- Visualise security incidents and SOC performance through an interactive dashboard.

## ⚙️ Technologies and Tools

| Technology | Purpose |
|---|---|
| Python | Core development language |
| Streamlit | Interactive SOC dashboard |
| Pandas | Security data processing and analysis |
| NumPy | Numerical operations |
| Scikit-learn | Machine learning |
| Isolation Forest | Unsupervised anomaly detection |
| SQLite | Persistent security incident storage |
| Groq API | Generative AI-powered incident investigation |
| Pytest | Automated testing |
| Git and GitHub | Version control and project hosting |

## 🧠 Core Features

### 1. Security Event Monitoring
- Collection and processing of Windows Security Event Log data.
- Monitoring of failed login events, including Event ID 4625.
- Processing of security events for threat detection.

### 2. Brute-Force Attack Detection
- Identifies repeated failed login attempts from the same IP address.
- Uses configurable thresholds and time windows.
- Generates high-severity security alerts when detection conditions are met.
- Supports controlled brute-force attack simulation using synthetic events.

### 3. Machine Learning Anomaly Detection
- Uses the Isolation Forest algorithm for unsupervised anomaly detection.
- Analyses login behaviour to identify unusual activity.
- Distinguishes normal activity from potentially anomalous behaviour.
- Provides explanations and severity classifications for detected incidents.

### 4. AI-Powered Incident Investigation
- Integrates the Groq API for generative AI-assisted security analysis.
- Generates structured investigation reports from detected incidents.
- Provides incident summaries, observed evidence, potential explanations and recommended defensive actions.
- Includes a rule-based fallback when the AI service is unavailable.

### 5. Persistent Incident Management
- Stores security incidents using SQLite.
- Supports incident status management:
  - Open
  - In Progress
  - Resolved
- Records analyst investigation notes.
- Maintains incident status history.
- Tracks the initial analyst response timestamp.

### 6. SOC Incident Priority Queue
- Organises incidents according to severity.
- Prioritises HIGH, MEDIUM and LOW severity incidents.
- Displays incident age and time spent in the current workflow status.

### 7. SLA Monitoring and Performance Analytics
- Uses configurable incident response targets.
- Identifies incidents within target, approaching deadlines and overdue.
- Calculates SLA breach duration.
- Displays SLA compliance and breach rates.
- Provides SLA performance metrics and visualisations.

### 8. Incident Response Time Analytics
- Records the initial response time for incidents.
- Calculates average response time.
- Identifies the fastest and slowest recorded responses.
- Displays the number of incidents with recorded response times.

### 9. Security Analytics Dashboard
The Streamlit dashboard provides:
- Security alert history.
- AI anomaly detection results.
- Persistent incident history.
- Incident trend analysis.
- Incident severity analysis.
- AI investigation reports.
- SOC incident management.
- SLA performance visualisation.
- Response-time analytics.

## 📸 Visual Demonstration

The screenshots below showcase SentinelAI's AI-powered investigation capabilities, SOC incident management workflow, SLA monitoring, and automated testing.

### 1. AI-Powered Investigation

| Demonstration | Screenshot |
|---|---|
| Groq API Connection | [View Screenshot](SentinelAI%20Documentation/08_Final_Demonstration/01_groq_api_connection.png) |
| AI Investigation Report | [View Screenshot](SentinelAI%20Documentation/08_Final_Demonstration/02_groq_ai_investigation.png) |
| Dashboard AI Investigation | [View Screenshot](SentinelAI%20Documentation/08_Final_Demonstration/03_dashboard_groq_investigation.png) |
| Improved Investigation Report | [View Screenshot](SentinelAI%20Documentation/08_Final_Demonstration/04_improved_ai_investigation_report.png) |
| Final AI Integration Test | [View Screenshot](SentinelAI%20Documentation/08_Final_Demonstration/05_final_ai_integration_test.png) |

### 2. SOC Incident Management

| Demonstration | Screenshot |
|---|---|
| Incident Management Tests | [View Screenshot](SentinelAI%20Documentation/08_Final_Demonstration/06_incident_management_tests.png) |
| Complete SOC Incident Management | [View Screenshot](SentinelAI%20Documentation/08_Final_Demonstration/07_complete_soc_incident_management.png) |
| Incident Priority Queue | [View Screenshot](SentinelAI%20Documentation/08_Final_Demonstration/08_soc_incident_priority_queue.png) |
| Incident Ageing and Status Monitoring | [View Screenshot](SentinelAI%20Documentation/08_Final_Demonstration/09_incident_ageing_and_status_monitoring.png) |

### 3. SLA Monitoring and Performance Analytics

| Demonstration | Screenshot |
|---|---|
| SOC SLA Monitoring | [View Screenshot](SentinelAI%20Documentation/08_Final_Demonstration/10_soc_sla_monitoring.png) |
| SLA Threshold Tests | [View Screenshot](SentinelAI%20Documentation/08_Final_Demonstration/11_sla_threshold_tests.png) |
| SLA Performance Overview | [View Screenshot](SentinelAI%20Documentation/08_Final_Demonstration/12_sla_performance_overview.png) |
| SLA Performance Distribution | [View Screenshot](SentinelAI%20Documentation/08_Final_Demonstration/13_sla_performance_distribution_chart.png) |
| SLA Breach Analysis | [View Screenshot](SentinelAI%20Documentation/08_Final_Demonstration/14_sla_breach_analysis.png) |
| SLA Compliance and Breach Rates | [View Screenshot](SentinelAI%20Documentation/08_Final_Demonstration/15_sla_compliance_and_breach_rates.png) |

### 4. Incident Response Time Analytics

| Demonstration | Screenshot |
|---|---|
| Incident Response Time Tracking | [View Screenshot](SentinelAI%20Documentation/08_Final_Demonstration/16_incident_response_time_tracking.png) |
| Average Incident Response Time Analytics | [View Screenshot](SentinelAI%20Documentation/08_Final_Demonstration/17_average_incident_response_time_analytics.png) |

### 5. Testing and Validation

| Demonstration | Screenshot |
|---|---|
| Full Regression Test Results | [View Screenshot](SentinelAI%20Documentation/08_Final_Demonstration/18_full_regression_test_results.png) |
| Database and Incident Workflow Tests | [View Screenshot](SentinelAI%20Documentation/08_Final_Demonstration/19_database_and_incident_workflow_tests.png) |
| Final SLA Regression Tests | [View Screenshot](SentinelAI%20Documentation/08_Final_Demonstration/20_final_sla_regression_tests.png) |
| Response Time Analytics Test | [View Screenshot](SentinelAI%20Documentation/08_Final_Demonstration/21_response_time_analytics_test.png) |

## 🏗️ Project Architecture

SentinelAI follows a modular Python architecture.

```text
Security Events
      |
      v
Event Collection
      |
      v
Threat Detection
      |
      +----------------------+
      |                      |
      v                      v
Brute-Force Detection   ML Anomaly Detection
      |                      |
      +----------+-----------+
                 |
                 v
         Security Incidents
                 |
        +--------+--------+
        |                 |
        v                 v
   SQLite Storage    Groq AI Analysis
        |                 |
        +--------+--------+
                 |
                 v
       Streamlit SOC Dashboard
                 |
        +--------+---------+
        |                  |
        v                  v
 Incident Management   SOC Performance
                       and SLA Analytics
```

## 📁 Project Structure

```text
SentinelAI/
│
├── app.py
├── requirements.txt
├── README.md
├── .gitignore
│
├── src/
│   ├── __init__.py
│   ├── anomaly_detector.py
│   ├── ai_analyzer.py
│   ├── config.py
│   ├── database.py
│   ├── detector.py
│   └── event_collector.py
│
├── tests/
│   ├── test_anomaly_detector.py
│   ├── test_detector.py
│   └── test_event_collector.py
│
├── data/
├── logs/
├── models/
│
└── SentinelAI Documentation/
    └── 08_Final_Demonstration/
```

## 🛠️ Installation and Setup

### Prerequisites

- Python 3
- Git
- Windows operating system for Windows Security Event Log collection
- A Groq API key for live AI investigation features

### 1. Clone the repository

```bash
git clone https://github.com/alamujola097-glitch/SentinelAI.git
```

### 2. Navigate into the project directory

```bash
cd SentinelAI
```

### 3. Create a virtual environment

```bash
python -m venv venv
```

### 4. Activate the virtual environment on Windows

```bash
venv\Scripts\activate
```

### 5. Install dependencies

```bash
pip install -r requirements.txt
```

### 6. Configure the Groq API

Create a `.env` file in the project root directory and add:

```env
GROQ_API_KEY=your_groq_api_key
```

Replace the placeholder with your own API key.

**Security note:** Never upload your `.env` file or expose API keys in public repositories. The `.env` file should remain excluded through `.gitignore`.

### 7. Launch SentinelAI

```bash
streamlit run app.py
```

The application will open in your browser.

## 🧪 Testing and Verification

SentinelAI uses Pytest for automated testing.

Run the automated test suite:

```bash
python -m pytest -v
```

**Latest automated test result: 11 passed.**

Additional verification has been performed on:

- SQLite incident persistence.
- Incident status management.
- Analyst notes and status history.
- First-response timestamp tracking.
- Temporary database cleanup.
- SLA threshold calculations.
- Response-time analytics.
- Full Streamlit dashboard integration.

## 📊 Development Status

SentinelAI has progressed beyond its initial threat detection prototype into an integrated SOC monitoring and incident investigation application.

The current implementation includes:

- Security event collection.
- Brute-force detection.
- Machine learning anomaly detection.
- Generative AI investigation.
- Persistent incident management.
- Incident prioritisation.
- SLA monitoring.
- Incident response-time analytics.
- Interactive SOC dashboard.

Further improvements may include:

- Wazuh SIEM integration.
- Additional security event sources.
- Expanded threat detection capabilities.
- More comprehensive automated integration testing.
- Advanced incident correlation and reporting.

## 🔐 Security and Project Limitations

SentinelAI is an independent learning and engineering project.

It is a prototype and is not a replacement for a production Security Information and Event Management (SIEM) platform or a fully operational Security Operations Centre.

Detection results require human review. AI-generated investigation reports should be treated as analytical assistance rather than confirmed security findings.

Testing and simulations should only be performed on systems and data that the operator is authorised to access.

## 🎯 Project Vision

The long-term vision for SentinelAI is to develop an intelligent cybersecurity analysis platform that combines machine learning, generative AI and security event monitoring to support threat identification, incident investigation and security operations.

## 👨‍💻 Developer

**Jolaoluwa Alamu**

Mechanical Engineering Graduate | Python Developer | Aspiring AI & Cybersecurity Engineer

---

*SentinelAI is an independent cybersecurity learning and engineering project developed to explore the practical application of artificial intelligence and machine learning in security monitoring and incident response.*