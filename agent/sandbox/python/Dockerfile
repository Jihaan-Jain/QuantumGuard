# syntax=docker/dockerfile:1
# Sandbox for running a repository's pytest suite. Trusted inputs only; no network at run time.
FROM python:3.12-slim@sha256:d348349087e79cfc52b4a3eda389c62ff9cee8f71f01cafb9e0f4e3e7eb70c14
COPY requirements.txt /tmp/requirements.txt
RUN pip install --no-cache-dir --no-compile -r /tmp/requirements.txt && rm /tmp/requirements.txt
ENV HOME=/tmp PYTHONDONTWRITEBYTECODE=1 PIP_NO_INDEX=1
WORKDIR /work
