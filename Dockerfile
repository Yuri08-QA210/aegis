FROM python:3.11-slim

WORKDIR /app

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY . .

ENV FLAG="QA{r3d4ct3d}"
ENV MAX_EXCHANGES="100"
ENV PORT="10002"

EXPOSE 10002

CMD ["python", "run.py"]
