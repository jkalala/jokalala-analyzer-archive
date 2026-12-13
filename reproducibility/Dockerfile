FROM python:3.12-slim
WORKDIR /work
COPY . /work
RUN python -m pip install --no-cache-dir pytest
CMD ["python", "reproducibility/validation/run_offline.py", "--all"]
