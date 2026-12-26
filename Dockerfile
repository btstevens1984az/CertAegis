FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 CERTAEGIS_HOST=0.0.0.0 CERTAEGIS_PORT=8443

RUN groupadd --system aegis && useradd --system --gid aegis --create-home aegis
WORKDIR /app
COPY requirements.txt pyproject.toml README.md ./
COPY certaegis ./certaegis
RUN pip install --no-cache-dir -r requirements.txt && mkdir -p /app/data && chown -R aegis:aegis /app
USER aegis
EXPOSE 8443
CMD ["python", "-m", "certaegis", "serve", "--host", "0.0.0.0", "--port", "8443"]
