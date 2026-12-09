FROM python:3.14-slim@sha256:38252129834048ebaf378a26f982717f92dc6328708291e8638eb3d9c5940e58
WORKDIR /app

RUN apt-get update && apt-get upgrade -y && rm -rf /var/lib/apt/lists/*
RUN pip install --no-cache-dir --upgrade pip setuptools>=78.1.1
COPY requirements.txt  .
RUN pip install --no-cache-dir -r requirements.txt

RUN  addgroup --system appuser && adduser --system --ingroup appuser appuser \
      && chown -R appuser:appuser /app
USER appuser  

COPY --chown=appuser:appuser src/app.py ./src/app.py
COPY --chown=appuser:appuser models/model.pkl ./models/model.pkl

EXPOSE 8000

CMD [ "uvicorn", "src.app:app", "--host", "0.0.0.0", "--port", "8000" ]

