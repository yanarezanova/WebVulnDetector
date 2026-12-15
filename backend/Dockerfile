FROM python:3.11-slim AS dependencies

WORKDIR /app

RUN apt-get update && apt-get install -y \
    gcc \
    fonts-dejavu-core \
    postgresql-client \
    curl \
    && rm -rf /var/lib/apt/lists/*

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

RUN python -m venv /opt/semgrep \
    && /opt/semgrep/bin/pip install --no-cache-dir semgrep==1.187.0
ENV SEMGREP_EXECUTABLE=/opt/semgrep/bin/semgrep

FROM dependencies AS scanner
RUN install -d -m 0750 -o 10001 -g 10001 /run/wvd-static
COPY security_sast.py security_semgrep.py /app/
COPY services/project_upload.py services/static_scanner.py /app/services/
COPY semgrep_rules/python-web.yml semgrep_rules/project-context.yml /app/semgrep_rules/
ENV HOME=/tmp
USER 10001:10001
CMD ["python", "-m", "services.static_scanner"]

FROM dependencies AS app
COPY . .

RUN mkdir -p reports uploads

EXPOSE 8000

CMD ["uvicorn", "main:app", "--host", "0.0.0.0", "--port", "8000"]
