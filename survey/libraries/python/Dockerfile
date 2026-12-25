FROM python:3.13-slim-trixie
RUN pip install -q --root-user-action=ignore django "psycopg[binary]" psycopg2-binary sqlalchemy asyncpg greenlet flask flask-mail pymysql cryptography mysql-connector-python
COPY client.py /app/client.py
ENTRYPOINT ["python3", "/app/client.py"]
