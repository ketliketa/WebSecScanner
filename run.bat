@echo off
cd /d "%~dp0"
if not exist "venv\Scripts\python.exe" (
    echo Duke krijuar mjedisin virtual...
    python -m venv venv
    call venv\Scripts\activate
    pip install -r requirements.txt
) else (
    call venv\Scripts\activate
)
echo Duke nisur serverin ne http://127.0.0.1:5050
echo Hapeni kete adrese ne shfletues.
echo Mbyllni kete dritare per te ndalur serverin.
python app.py
pause
