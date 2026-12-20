FROM python:3.12.11-slim-bookworm AS build
RUN apt-get update && apt-get install -y --no-install-recommends gcc libc6-dev make && rm -rf /var/lib/apt/lists/*
WORKDIR /app
COPY Makefile ./
COPY src/ src/
RUN make all

FROM python:3.12.11-slim-bookworm
RUN apt-get update && apt-get install -y --no-install-recommends curl ca-certificates && rm -rf /var/lib/apt/lists/*
WORKDIR /app
COPY requirements.txt ./
RUN pip install --no-cache-dir -r requirements.txt
COPY *.py *.json ./
COPY --from=build /app/libvq.so ./
ENV PYTHONUNBUFFERED=1 MPN_DATA=/data PORT=8080
VOLUME ["/data"]
EXPOSE 8080
ENTRYPOINT ["python","host.py"]
