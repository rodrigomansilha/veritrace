# Talking with PCAPs — Pipeline

Natural language Q&A over raw network traffic.  
No Zeek. dpkt → DuckDB → LLM.

## Quick start

```bash
# 1. Clone / copy this folder to your machine
cd pcap-llm

# 2. Copy env template and add your API keys
cp .env.example .env
# edit .env with your OPENAI_API_KEY or ANTHROPIC_API_KEY

# 3. Build and start
docker compose up --build

# 4. Open Jupyter Lab
open http://localhost:8888

# 5. Run notebooks in order
#    notebooks/01_data_pipeline.ipynb   ← Phase 1: parse PCAP, load DuckDB, Q1-Q8
#    notebooks/02_llm_pipeline.ipynb    ← Phase 2: LLM reasoning, Q9-Q10
```

## Stop / restart

```bash
docker compose down        # stop, keep data
docker compose up          # restart (no rebuild)
docker compose up --build  # rebuild image (after requirements change)
```

## Project structure

```
pcap-llm/
├── Dockerfile             # container definition
├── docker-compose.yml     # orchestration + volume mounts
├── requirements.txt       # Python dependencies
├── .env.example           # API key template
├── .gitignore
├── README.md
├── data/                  # PCAPs, labels, parquet — mounted live
├── db/                    # DuckDB database — persists across restarts
├── notebooks/             # Jupyter notebooks — mounted live
│   ├── 01_data_pipeline.ipynb
│   └── 02_llm_pipeline.ipynb  (Phase 2)
└── scripts/               # reusable Python modules — mounted live
```

## Hardware

- **MacBook M4 Pro 24GB** — development, full pipeline through Phase 2
- **Server RTX 5090** — larger open models, throughput benchmarking
- **DGX Spark** — scale testing, batch processing

## Dataset

MAWI samplepoint-F  
- 2024 traces + MAWILab labels → quantitative evaluation  
- 2026 traces → qualitative showcase, manual validation  
- URL: https://mawi.wide.ad.jp/mawi/samplepoint-F/

## Pipeline components

| # | Component | Technology |
|---|---|---|
| 0 | Input | MAWI PCAP file |
| 1 | Packet parser | dpkt |
| 1b | Flow aggregator | NFStream (Zeek fallback) |
| 2a | Packet index | DuckDB + Parquet |
| 2b | Flow index | DuckDB + Parquet |
| 2c | Vector store | LanceDB |
| 3 | Query router | Python |
| 4a | SQL engine | DuckDB |
| 4b | LLM | GPT-4o / Claude / open model |
| 5 | Answer | Natural language |
