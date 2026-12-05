FROM python:3.14-slim@sha256:a2b82f3c48559aa0a8446d9af49826b6e2b2016f4cd2afabfe6013ec53729170
WORKDIR /app
COPY requirements.txt  .
RUN pip install --no-cache-dir -r requirements.txt

RUN  addgroup --system appuser && adduser --system --ingroup appuser appuser \
      && chown -R appuser:appuser /app
USER appuser  

COPY --chown=appuser:appuser src/app.py ./src/app.py
COPY --chown=appuser:appuser models/model.pkl ./models/model.pkl

EXPOSE 8000

CMD [ "uvicorn", "src.app:app", "--host", "0.0.0.0", "--port", "8000" ]

