FROM python:3.12-slim
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY gateway.py policy.py identity.py ./
USER 65532:65532
ENV PYTHONDONTWRITEBYTECODE=1
CMD ["uvicorn", "gateway:from_env", "--factory", "--host", "0.0.0.0", "--port", "8080", "--no-access-log", "--no-proxy-headers"]
