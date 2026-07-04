FROM python:3.12-slim

WORKDIR /app

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY . .

EXPOSE 8080
ENV PORT=8080

# GOOGLE_API_KEY must be supplied at runtime, e.g.:
#   docker run -e GOOGLE_API_KEY=... -p 8080:8080 mcp-sentinel
CMD ["uvicorn", "api:app", "--host", "0.0.0.0", "--port", "8080"]
