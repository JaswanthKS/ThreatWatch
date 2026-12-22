# ThreatWatch

A Python detection pipeline for AWS CloudTrail. Replay fictional events without credentials.

```sh
python -m pip install -r requirements.txt
python src/report.py
PYTHONPATH=src python -m unittest discover -s tests
```

Open reports/incidents.html or reports/incidents.pdf. Use Python 3.11 or newer.
