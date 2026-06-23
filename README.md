Here is a more professional, human-sounding version you can use in your `README.md`:

```md
# AI Log Analysis Agent

AI Log Analysis Agent is a full-stack web application designed to help analyze log data more efficiently. The project focuses on identifying different types of logs and supporting the verification of alert results.

The system can classify logs into categories such as system logs, application logs, and security logs. It can also help determine whether an alert is a true positive, true negative, false positive, or false negative. This can be useful in situations where large amounts of log data need to be reviewed and security or system alerts must be checked carefully.

## Project Overview

Modern applications, servers, and security tools generate a large amount of log data. Reviewing these logs manually can take a lot of time, especially when alerts need to be verified. Some alerts may point to real issues, while others may be incorrect or harmless.

This project was created to make the log review process easier. It provides a simple web interface where users can upload log data, analyze individual log messages, train a model, and view previous results.

The goal of the project is not to replace human review, but to assist analysts by giving them a faster way to organize and understand log data.

## Main Features

- Upload log datasets
- Analyze individual log messages
- Classify logs as system, application, or security logs
- Predict whether an alert is a true positive, true negative, false positive, or false negative
- Train a machine learning model
- View model accuracy and performance
- Store analyzed results in a PostgreSQL database
- View previous analysis results through a simple dashboard

## Technologies Used

### Python

Python is used for the backend and machine learning logic. It handles the main application code, data processing, model training, and prediction.

### FastAPI

FastAPI is used to build the backend API. It provides the routes used by the frontend to upload logs, analyze log messages, train the model, and fetch stored results.

### PostgreSQL

PostgreSQL is used as the database for the project. It stores uploaded logs, predictions, confidence scores, and review results.

### SQLAlchemy

SQLAlchemy is used to connect the Python backend with the PostgreSQL database. It helps define database tables and makes it easier to read and write data from Python.

### Scikit-learn

Scikit-learn is used for the machine learning model. The model is trained using sample log data and reviewed examples so it can predict log types and alert verification results.

### HTML, CSS, and JavaScript

The frontend is built using plain HTML, CSS, and JavaScript. No frontend framework is used. This keeps the project simple, lightweight, and easier to understand.

### Uvicorn

Uvicorn is used to run the FastAPI application locally during development.

## Frontend Pages

The frontend is split into multiple pages to keep the dashboard simple and organized.

### Dashboard

The dashboard gives a basic overview of the project and provides navigation to the main sections of the application.

### Model Training

The model training page allows the user to train the machine learning model and view performance details such as accuracy, precision, recall, and F1 score.

### Upload Dataset

The upload page allows the user to upload a dataset of logs for analysis.

### Analyze Log

The analyze page allows the user to enter a single log message and receive a prediction. The result includes the log type, alert verification result, confidence score, and explanation.

### Results

The results page shows previously analyzed logs that have been saved in the database.

## Log Categories

The project currently supports the following log categories:

- System log
- Application log
- Security log

## Alert Verification Categories

The project can classify alert results into the following categories:

- True Positive
- True Negative
- False Positive
- False Negative

### True Positive

A true positive means the system correctly detected a real issue.

Example: A failed login attack is detected, and the attack actually happened.

### True Negative

A true negative means the system correctly identified that there was no issue.

Example: A normal login happens, and no alert is raised.

### False Positive

A false positive means the system reported an issue, but there was no real problem.

Example: Normal user activity is incorrectly marked as suspicious.

### False Negative

A false negative means the system missed a real issue.

Example: An actual attack happens, but the system does not detect it.

## How to Run the Project

### 1. Open the project folder

```bash
cd "/Users/rylanrodrigues/Documents/Autonomous AI Log Analysis Agent"
```

### 2. Start PostgreSQL

```bash
brew services start postgresql@16
```

### 3. Create the database

```bash
createdb log_analysis
```

If the database already exists, you do not need to create it again.

### 4. Create the environment file

```bash
cp .env.example .env
```

The `.env` file stores the database connection string.

Example:

```env
DATABASE_URL=postgresql+psycopg://your_username@localhost:5432/log_analysis
APP_NAME=AI Log Analysis Agent
```

Replace `your_username` with your local computer username if needed.

### 5. Activate the virtual environment

```bash
source .venv/bin/activate
```

### 6. Install the required packages

```bash
python -m pip install -r requirements.txt
```

### 7. Run the application

```bash
uvicorn app.main:app --reload
```

### 8. Open the application

Open the following URL in your browser:

```text
http://127.0.0.1:8000
```

## How to Use the Project

After starting the application, open the dashboard in your browser. The navigation bar at the top allows you to move between different pages.

Use the Upload Dataset page to upload log files.

Use the Analyze Log page to test a single log message.

Use the Model Training page to train the machine learning model and check its performance.

Use the Results page to view logs that have already been analyzed and saved.

## Project Structure

```text
Autonomous AI Log Analysis Agent/
│
├── app/
│   ├── static/
│   │   ├── index.html
│   │   ├── model.html
│   │   ├── upload.html
│   │   ├── analyze.html
│   │   ├── results.html
│   │   ├── styles.css
│   │   └── app.js
│   │
│   ├── analyzer.py
│   ├── config.py
│   ├── database.py
│   ├── main.py
│   ├── models.py
│   ├── parsers.py
│   └── schemas.py
│
├── tests/
│   └── test_analyzer.py
│
├── .env.example
├── .gitignore
├── README.md
└── requirements.txt
```

## Important Files

### `app/main.py`

This is the main backend file. It creates the FastAPI application and defines the API routes used by the frontend.

### `app/analyzer.py`

This file contains the machine learning logic. It trains the model and generates predictions for log type and alert verification.

### `app/database.py`

This file manages the database connection.

### `app/models.py`

This file defines the database tables used by the project.

### `app/schemas.py`

This file defines the data formats used by the API.

### `app/parsers.py`

This file contains helper logic for reading and processing uploaded log files.

### `app/static/`

This folder contains the frontend files, including the HTML pages, CSS styling, and JavaScript behavior.

### `requirements.txt`

This file lists all Python packages required to run the project.

### `.env.example`

This file provides an example environment configuration.

### `.gitignore`

This file tells Git which files should not be uploaded to GitHub, such as `.env`, `.venv`, and cache files.

## Notes

The `.env` file should not be uploaded to GitHub because it may contain private configuration details. Only `.env.example` should be included in the repository.

This project uses a basic machine learning model and sample training data. For production use, the model should be trained with a larger and more realistic dataset.

## Future Improvements

Possible future improvements include:

- User authentication
- Charts and visual reports
- Support for more log formats
- Larger training datasets
- Better model evaluation
- Search and filter options for results
- CSV export
- Role-based access for analysts and administrators

## Conclusion

AI Log Analysis Agent is a full-stack project that combines backend APIs, machine learning, database storage, and a simple web dashboard. It is designed to support log analysis by helping users classify logs and review alert results more efficiently.
```
