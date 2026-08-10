FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

WORKDIR /app
COPY pyproject.toml ./
COPY lab ./lab
COPY rules ./rules
COPY policies ./policies

RUN pip install --no-cache-dir .[postgres] && python -m compileall -q lab

EXPOSE 8080
CMD ["python", "-m", "lab.cli", "serve", "--host", "0.0.0.0", "--port", "8080"]
