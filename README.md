# LogSentry – Authentication Log Parser

LogSentry is a beginner-friendly Python project developed for the SkillMe Cybersecurity Internship (Week 1).

It reads authentication log files line by line and extracts important information such as timestamps, usernames, IP addresses, and login status.

The project helps beginners understand how security analysts examine authentication logs to identify login activity and suspicious patterns.

## Features

- Reads authentication logs line by line.
- Extracts timestamps, usernames, IP addresses, and login status.
- Uses Python Regular Expressions (Regex) with named groups.
- Stores valid log entries as dictionaries in a list.
- Counts successful and failed login attempts.
- Identifies malformed log entries and skips them without crashing.
- Displays the line number and reason for invalid entries.
- Counts unique IP addresses and usernames.
- Identifies IP addresses with repeated login attempts.

## Project Structure

```text
LogSentry/
│
├── logsentry.py
├── sample_auth.log
└── README.md
```

## Requirements

- Kali Linux or another Linux distribution.
- Python 3.
- Git (only required if cloning the repository).

No external Python libraries are required. The project uses Python's built-in modules.

## 1. Check Python Installation

Open your terminal and run:

```bash
python3 --version
```

If Python is installed, you will see its version, for example:

```text
Python 3.x.x
```

You can then proceed to run the project.

### If Python Is Not Installed

On Kali Linux, install Python 3 using:

```bash
sudo apt update
sudo apt install python3 -y
```

Verify the installation:

```bash
python3 --version
```

## 2. Get the Project

You can get the project in either of the following ways.

### Method A: Clone the Repository (Recommended)

Install Git if it is not already installed:

```bash
sudo apt install git -y
```

Clone the repository:

```bash
git clone https://github.com/YOUR_USERNAME/LogSentry.git
```

Enter the project directory:

```bash
cd LogSentry
```

Replace `YOUR_USERNAME` with the actual GitHub username.

### Method B: Download the ZIP File

1. Open the LogSentry GitHub repository.
2. Click the green **Code** button.
3. Select **Download ZIP**.
4. Extract the downloaded ZIP file.
5. Open a terminal inside the extracted project folder.

## 3. Run the Project

Make sure these two files are in the same directory:

- `logsentry.py`
- `sample_auth.log`

Run the following command:

```bash
python3 logsentry.py
```

The script will read the log file line by line.

It displays:
- Each original log entry.
- Parsed information for valid entries.
- A skipped message for invalid entries.
- A final LogSentry report.

## 4. Sample Report

The final report includes:

- Total records.
- Valid records.
- Invalid records.
- Successful logins.
- Failed logins.
- Unique IP addresses.
- Unique usernames.
- Suspicious IP addresses.
- Details of invalid records and their line numbers.

## 5. Ethics and Legal Notice

**Important: Use this project responsibly.**

Scanning, accessing, or attacking systems that you do not own or do not have written permission to test is illegal.

This project uses only generated sample authentication logs with fictional usernames and sample login activity.

Do not use real users' authentication logs or private information without proper authorization.

Use this project only for educational purposes and authorized cybersecurity learning.

## Learning Objectives

Through this project, beginners can learn:

- Authentication logs and their importance in cybersecurity.
- Python file handling.
- Reading files line by line.
- String processing.
- Regular Expressions (Regex).
- Named regex groups.
- Python lists and dictionaries.
- Basic error handling.
- Identifying suspicious authentication activity.

## Internship

**SkillMe Cybersecurity Internship – Week 1**

Project: LogSentry – Authentication Log Parser
