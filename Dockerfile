FROM python:3.12-slim
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY app.py .
COPY templates ./templates
COPY static ./static
RUN mkdir -p /app/data/uploads && chown -R 10001:10001 /app/data && chmod 700 /app/data /app/data/uploads
USER 10001:10001
ENV DATA_DIR=/app/data
ENV PORT=3000
EXPOSE 3000
CMD ["sh", "-c", "exec uvicorn app:app --host 0.0.0.0 --port ${PORT}"]
