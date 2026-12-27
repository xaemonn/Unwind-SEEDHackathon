FROM python:3.11-slim
WORKDIR /app
COPY pyproject.toml README.md ./
COPY agents ./agents
COPY config ./config
COPY network ./network
COPY scenarios ./scenarios
COPY store ./store
COPY unwind ./unwind
COPY verify ./verify
RUN pip install --no-cache-dir -e .
ENV PYTHONUNBUFFERED=1
# The host sets PORT. GROQ_API_KEY and GEMINI_API_KEY go in the host's secret settings, never in this image.
CMD ["python", "-m", "scenarios.judge"]
