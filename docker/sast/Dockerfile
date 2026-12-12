FROM python:3.11-slim

WORKDIR /app

RUN pip install --no-cache-dir fastapi uvicorn mcp pydantic structlog

COPY main.py .

EXPOSE 8101

CMD ["python", "main.py"]