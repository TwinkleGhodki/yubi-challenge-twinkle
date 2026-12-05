FROM python:3.12.8-slim-bookworm
WORKDIR /app
ENV PYTHONPATH=/app/src PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
COPY requirements-dev.txt ./
RUN pip install --no-cache-dir -r requirements-dev.txt
COPY pyproject.toml ./
COPY src ./src
COPY tests ./tests
RUN useradd --create-home auditor && mkdir out && chown auditor out
USER auditor
EXPOSE 8000
CMD ["sh", "-c", "python -m pytest -q -p no:cacheprovider && python -m voiceaudit demo"]
