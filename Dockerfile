FROM python:3.11-slim

ENV PYTHONUNBUFFERED=1 \
    PORT=8123 \
    DATA_DIR=/data

WORKDIR /app

# Self-contained map assets: Leaflet + world country outlines (no tile server required)
ADD https://unpkg.com/leaflet@1.9.4/dist/leaflet.js /app/static/vendor/leaflet.js
ADD https://unpkg.com/leaflet@1.9.4/dist/leaflet.css /app/static/vendor/leaflet.css
ADD https://raw.githubusercontent.com/johan/world.geo.json/master/countries.geo.json /app/static/world.geo.json

COPY app/ /app/

RUN mkdir -p /data && chmod +x /app/server.py

EXPOSE 8123
CMD ["python3", "/app/server.py"]
