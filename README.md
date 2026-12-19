# Halden Credit Complaint Triage

Mini Project 2 solution for IIT Roorkee, Cohort 4.

## Repository contents

- `halden_triage_all_in_one.py`: complete audit, classical MLflow, LLM, guardrail, security, drift, and export runner
- `halden_sample.csv`: 20,000-row frozen training sample
- `eval_pool.csv`: 480-row learner eval pool
- `drift_window.csv`: 2,000-row drift window
- `eval40.csv`: generated eval-40 for learner key `c4-017`
- `build_report.json`: data build counts
- `requirements.txt`: Python dependencies
- Supplied PDF briefs, rubric, playbook, announcement, and faculty notes
- `halden_data_pack (1).zip`: supplied data archive

## Setup

```powershell
py -3.12 -m venv .venv
.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
Copy-Item .env.example .env
```

Add provider credentials and optional environment values to `.env`. Never commit `.env`.

## Run

```powershell
python halden_triage_all_in_one.py --step all --key "c4-017"
```

Run individual stages:

```powershell
python halden_triage_all_in_one.py --step classical --key "c4-017"
python halden_triage_all_in_one.py --step c3 --key "c4-017"
python halden_triage_all_in_one.py --step b3
python halden_triage_all_in_one.py --step tier_a --key "c4-017"
```

After `--step c3`, edit `artifacts/c5_gate_prompt_v2.txt` with at least two specific fixes, then run:

```powershell
python halden_triage_all_in_one.py --step gate
```

## MLflow

```powershell
mlflow ui --backend-store-uri ./mlruns
```

Open `http://127.0.0.1:5000`.

## Privacy

`.env`, `.venv`, `mlruns`, and generated model joblib files remain local and must not be committed.
