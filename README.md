# SentinelAI 🛡️
### AI-Powered Cybersecurity Threat Detection and Analysis Platform

SentinelAI is an ongoing Python-based cybersecurity project designed to analyse security events, identify unusual activity, and support the detection of potential security threats using machine learning.

The platform combines traditional security event analysis with machine-learning-based anomaly detection to explore how artificial intelligence can improve security monitoring and threat identification.

## 🚀 Project Objectives

- Analyse security events and login activities.
- Identify unusual patterns in security data.
- Apply machine learning to detect anomalous behaviour.
- Store and manage security events using a structured database.
- Develop a foundation for intelligent security monitoring and threat analysis.

## ⚙️ Technologies and Tools

- **Python** – Core development language.
- **Pandas** – Security data processing and analysis.
- **NumPy** – Numerical operations.
- **Scikit-learn** – Machine learning and anomaly detection.
- **Isolation Forest** – Unsupervised anomaly detection.
- **SQLite** – Security event storage.
- **Pytest** – Automated testing.

## 🧠 Current Features

- Security event collection and processing.
- Login activity analysis.
- Machine-learning-based anomaly detection using Isolation Forest.
- Detection of unusual login behaviour.
- Database integration for storing security alerts.
- Automated tests for core detection components.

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
└── data/
```

## 🛠️ Installation and Setup

Clone the repository:

```bash
git clone https://github.com/alamujola097-glitch/SentinelAI.git
```

Navigate into the project directory:

```bash
cd SentinelAI
```

Create a virtual environment:

```bash
python -m venv venv
```

Activate the virtual environment on Windows:

```bash
venv\Scripts\activate
```

Install the project dependencies:

```bash
pip install -r requirements.txt
```

## 🧪 Running Tests

SentinelAI uses Pytest for automated testing.

Run the test suite using:

```bash
python -m pytest -v
```

The current test suite contains nine passing tests covering the core detection components.

## 🔬 Development Status

SentinelAI is actively under development.

Current development focuses on improving anomaly detection, strengthening security event analysis, expanding automated testing, and developing more advanced threat detection capabilities.

### Future Development Goals

- Improved anomaly detection accuracy.
- Advanced threat classification.
- Security analytics and visualisation.
- Incident reporting and alert management.
- Further integration of AI-assisted security analysis.

## 🎯 Project Vision

The long-term vision for SentinelAI is to develop an intelligent cybersecurity analysis platform capable of identifying suspicious behaviour, analysing security events, and providing useful insights to support security operations.

## 👨‍💻 Developer

**Jolaoluwa Alamu**

Mechanical Engineering Graduate | Python Developer | Aspiring AI & Cybersecurity Engineer

---

*SentinelAI is an independent learning and engineering project. It is currently under development and is not yet a production-ready security product.*
