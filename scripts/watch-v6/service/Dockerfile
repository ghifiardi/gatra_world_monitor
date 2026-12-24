FROM python:3.13-slim
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY main.py validate.py ./
USER 65534
CMD ["gunicorn","--bind","0.0.0.0:8080","--threads","4","main:app"]
