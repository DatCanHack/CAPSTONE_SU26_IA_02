# VulnGuard Sandbox -- Isolated PoC Execution Environment
FROM python:3.11-slim

RUN pip install --no-cache-dir requests==2.31.0 flask==3.0.0 aiohttp==3.9.0

# Create unprivileged user
RUN useradd -m -s /bin/bash sandbox
USER sandbox
WORKDIR /sandbox

CMD ["python", "/sandbox/poc.py"]
