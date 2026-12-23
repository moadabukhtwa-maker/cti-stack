FROM python:3.12-slim
RUN apt-get update && apt-get install -y --no-install-recommends libmagic1 && rm -rf /var/lib/apt/lists/*
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY cti ./cti
RUN useradd -u 10001 cti && mkdir /spool /state && chown cti /spool /state
USER cti
ENV PYTHONUNBUFFERED=1 MALLOC_ARENA_MAX=2
