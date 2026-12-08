# Python Virtual Environment Setup Guide

This guide explains how to create and activate an isolated Python 3.12 virtual environment for the TrustVault backend.

## Prerequisites

- **Python 3.12** installed and available on your system (`python --version` or `py -3.12 --version`).

## 1. Navigate to the Backend Directory

```bash
cd backend
```

## 2. Create the Virtual Environment

### Windows (PowerShell)

```powershell
python -m venv .venv
```

*(If multiple Python versions are installed via the Python Launcher, use `py -3.12 -m venv .venv`.)*

### macOS / Linux

```bash
python3.12 -m venv .venv
```

## 3. Activate the Virtual Environment

### Windows (PowerShell)

```powershell
.\.venv\Scripts\Activate.ps1
```

If PowerShell blocks script execution for your current user session, allow local scripts for that session only:

```powershell
Set-ExecutionPolicy -ExecutionPolicy RemoteSigned -Scope Process
.\.venv\Scripts\Activate.ps1
```

### Windows (Command Prompt)

```cmd
.venv\Scripts\activate.bat
```

### macOS / Linux

```bash
source .venv/bin/activate
```

## 4. Upgrade `pip` and Install Dependencies

```bash
python -m pip install --upgrade pip
pip install -r requirements.txt
```

## 5. Deactivate When Done

```bash
deactivate
```
