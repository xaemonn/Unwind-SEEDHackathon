FROM python:3.11-slim
WORKDIR /app
COPY . .
RUN pip install --no-cache-dir -e .
ENV PYTHONUNBUFFERED=1
# The host sets PORT. GROQ_API_KEY and GEMINI_API_KEY go in the host's secret settings, never in this image.
CMD ["python", "-m", "scenarios.judge"]
