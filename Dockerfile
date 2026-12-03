FROM python:3.12-slim
WORKDIR /app
COPY agent.py server.py ./
ENV REPORT_DB=/data/reports.db
VOLUME ["/data"]
EXPOSE 8080
CMD ["python3", "server.py", "--host", "0.0.0.0", "--port", "8080"]
