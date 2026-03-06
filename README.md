# Suspicious Process Detector

A Python CLI tool that scans running processes and flags potentially suspicious behavior.

## Features

- Lists running processes with:
  - Process name
  - PID
  - CPU usage
  - Memory usage
- Flags suspicious processes for:
  - Known hacking tool names (`mimikatz`, `netcat`, `nc`)
  - High CPU usage (default: `>50%`)
  - Random-looking process names

## Requirements

- Python 3.8+
- `psutil`

Install dependency:

```bash
pip install psutil
```

## Usage

```bash
python process_detector.py
```

Optional CPU threshold:

```bash
python process_detector.py --cpu-threshold 60
```
