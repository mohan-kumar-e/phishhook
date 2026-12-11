@echo off
cd /d "%~dp0"
if exist .venv\Scripts\activate.bat call .venv\Scripts\activate.bat
if not exist phishhook\model\phishhook_text_model.joblib python -m phishhook train
start "" http://127.0.0.1:5000
python -m phishhook serve
