FROM python:3.12-slim
WORKDIR /srv
COPY app ./app
ENV PYTHONUNBUFFERED=1 DATA_DIR=/data
RUN mkdir -p /data
CMD ["python", "-m", "app.server"]
