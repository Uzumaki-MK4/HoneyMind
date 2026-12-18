FROM python:3.13-slim
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt && useradd --uid 10001 --create-home honeymind
COPY honeymind ./honeymind
COPY main.py .
RUN mkdir /data && chown 10001:10001 /data
ENV HONEYMIND_DATA_DIR=/data
USER 10001:10001
CMD ["python", "main.py", "--no-llm", "--host", "0.0.0.0", "--allow-non-loopback"]
