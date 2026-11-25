FROM python:3.11-slim

LABEL maintainer="pcap-llm-pipeline"
LABEL description="PCAP → dpkt → DuckDB → LLM analyst assistant"

# System dependencies
RUN apt-get update && apt-get install -y --no-install-recommends \
    # pcap tools
    tcpdump \
    libpcap-dev \
    # compression
    gzip \
    wget \
    curl \
    # build tools (needed for some Python packages)
    gcc \
    g++ \
    make \
    # useful for inspecting data
    less \
    vim \
    && apt-get clean \
    && rm -rf /var/lib/apt/lists/*

# Working directory
WORKDIR /workspace

# Python dependencies — pinned for reproducibility
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# Expose Jupyter port
EXPOSE 8888

# Default: start Jupyter Lab
CMD ["jupyter", "lab", \
     "--ip=0.0.0.0", \
     "--port=8888", \
     "--no-browser", \
     "--allow-root", \
     "--NotebookApp.token=''", \
     "--NotebookApp.password=''"]
