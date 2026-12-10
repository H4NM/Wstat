
source .venv/bin/activate
pip install -r requirements.txt
python collect.py fetch
python app.py
