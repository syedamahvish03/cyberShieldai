# CyberShield AI

**AI-assisted phishing detection and Gmail security monitoring.**

[![Python](https://img.shields.io/badge/Python-3.12%2B-blue)](https://www.python.org/)
[![Django](https://img.shields.io/badge/Django-6.x-green)](https://www.djangoproject.com/)
[![Machine Learning](https://img.shields.io/badge/ML-TF--IDF%20%2B%20Logistic%20Regression-orange)](https://scikit-learn.org/)
[![License](https://img.shields.io/badge/License-Apache%202.0-blue.svg)](LICENSE)

CyberShield AI is a Django application that analyzes email and SMS text for phishing indicators and can monitor a user's connected Gmail inbox. It combines machine-learning predictions with heuristic URL and social-engineering checks to help users review potentially suspicious messages.

> **Important:** Detection results are indicators, not proof that a message is safe or malicious. CyberShield AI does not replace Gmail's security features or other security controls.

## Features

- **Email and SMS analysis:** separate TF-IDF and Logistic Regression classifiers.
- **URL inspection:** flags characteristics such as IP-address hosts, URL shorteners, encoded domains, embedded credentials, deep subdomains, and unencrypted HTTP.
- **Social-engineering indicators:** identifies selected urgency, fear, impersonation, and reward-scam patterns.
- **User dashboard:** account access, analysis results, and threat history.
- **Gmail integration:** users can connect a mailbox through Google OAuth with read-only access.
- **Automated monitoring:** GitHub Actions invokes the monitoring endpoint approximately every 15 minutes.
- **Email notifications:** the application attempts to notify the CyberShield account owner when a monitored message is classified as phishing.

## How it works

### Message analysis

1. A user submits email or SMS text.
2. Django validates the input and selects the relevant trained model and vectorizer.
3. The classifier returns a prediction and probability scores.
4. URL and social-engineering checks provide additional indicators.
5. The dashboard displays the result.

### Gmail monitoring

1. A signed-in user authorizes access to a Gmail account through Google OAuth.
2. The application encrypts the user's refresh token before storing it.
3. A scheduled GitHub Actions workflow calls the authenticated monitoring endpoint.
4. The backend checks Gmail history after the saved checkpoint and analyzes eligible new inbox messages.
5. Results are saved to the dashboard. If a message is classified as phishing, an email alert is attempted.

**Monitoring scope and data handling**

- Monitoring starts from the connection/checkpoint; it does not scan the user's older inbox.
- Only messages carrying Gmail's `INBOX` label are analyzed. Spam and other non-inbox messages are skipped.
- Attachments are not analyzed.
- Message text is used for analysis but is not stored as the full email body. The application stores limited message metadata and detection results.
- Gmail monitoring history is automatically retained for up to 30 days.
- The monitored Gmail account and the application's outbound notification sender are separate accounts.
- The scheduled workflow is best-effort; GitHub may delay scheduled runs.

## Technology

| Area | Technology |
|---|---|
| Backend | Python, Django |
| Machine learning | scikit-learn, TF-IDF, Logistic Regression |
| Data processing | Pandas, NumPy |
| Model persistence | Joblib |
| Gmail integration | Gmail API, Google OAuth 2.0 |
| Token encryption | Cryptography (Fernet) |
| Database | SQLite by default; PostgreSQL via `DATABASE_URL` |
| Frontend | Django templates, HTML, CSS, JavaScript |
| Application server | Gunicorn |
| Automation | GitHub Actions |
| Hosting | Render |

## Repository structure

```text
.
├── .github/
│   ├── scripts/          # Temporary model artifacts for CI tests
│   └── workflows/        # Django tests and scheduled Gmail monitoring
├── assets/               # Model evaluation reports and charts
├── automation/           # Google Apps Script Gmail monitor
├── backend/
│   ├── analyzer/         # Analysis, authentication, and Gmail integration
│   ├── dashboard/        # Dashboard and threat-history data
│   └── cybershield_ai/   # Django project configuration
├── chrome_extension/     # Experimental browser-extension client
├── docs/                 # Deployment, security, and model documentation
├── ml_model/             # Model training scripts and local model artifacts
├── .env.example
├── requirements.txt
└── README.md
```

## Local setup

### Requirements

- Python 3.12
- Git
- The trained model artifacts listed below

### Install dependencies

```bash
git clone https://github.com/syedamahvish03/cyberShieldai.git
cd cyberShieldai

python -m venv .venv

# Windows PowerShell
.venv\\Scripts\\Activate.ps1

# macOS / Linux
source .venv/bin/activate

python -m pip install --upgrade pip
pip install -r requirements.txt
```

Create a local `.env` file from `.env.example` and configure the required development settings. Never use production credentials in a local or public environment.

### Model artifacts

The application expects four trained files in `ml_model/`:

- `email_model.pkl`
- `email_vectorizer.pkl`
- `sms_model.pkl`
- `sms_vectorizer.pkl`

These files and the source datasets are excluded from the repository. A fresh clone cannot run the full prediction application until the required artifacts are supplied or generated using permitted datasets. See [Models and datasets](docs/MODELS_AND_DATASETS.md).

### Start the Django application

After configuring the environment and placing the required model artifacts:

```bash
cd backend
python manage.py migrate
python manage.py runserver
```

Open [http://127.0.0.1:8000/](http://127.0.0.1:8000/).

## Automated workflows

The repository includes two GitHub Actions workflows:

- **Django regression tests** — installs dependencies, creates temporary model artifacts for the test environment, and runs Django tests.
- **Scheduled Gmail monitoring** — calls the protected monitoring endpoint at minutes 7, 22, 37, and 52 of each hour. It can also be triggered manually from the Actions tab.

The Gmail workflow requires the repository secrets `GMAIL_MONITOR_URL` and `GMAIL_MONITOR_SECRET`. A manual run performs an actual monitoring check; it is not a notification-only test.

## Deployment and configuration

The production application is configured for Render. The repository's startup script is `backend/start.sh`; it runs database migrations and starts Gunicorn.

Gmail monitoring and outbound notifications require separate Google OAuth configurations. The monitoring endpoint also requires a shared Bearer secret configured in the hosting environment and GitHub Actions.

Keep all credentials and private values outside source control. For the full environment-variable list and deployment steps, see [Deployment guide](docs/DEPLOYMENT.md).

## Security and limitations

- Gmail access is read-only; OAuth refresh tokens are encrypted before database storage.
- The monitoring endpoint is protected by a Bearer secret. Treat that secret as a credential.
- Never commit OAuth secrets, refresh tokens, encryption keys, Django secret keys, database credentials, or `.env` files.
- The classifiers may miss new, obfuscated, or context-dependent attacks. Probability scores are not guarantees.
- URL checks are heuristic and do not use a live threat-intelligence feed.
- Gmail monitoring skips Spam, non-inbox messages, and attachments.
- Monitoring depends on Google OAuth access, Gmail API availability, the hosting service, and GitHub Actions scheduling.
- Trained model artifacts and datasets are not included, so the deployed models cannot be reproduced from a clean clone alone.
- The Chrome extension is experimental and is not presented as a published browser-store extension.

See [Security notes](docs/SECURITY.md) for additional details.

## License

Distributed under the [Apache License 2.0](LICENSE).

---

Maintained by [Syeda Mahvish](https://github.com/syedamahvish03).
