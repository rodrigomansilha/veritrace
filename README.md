# VeriTrace: Talking to Packet Captures with Evidence-Grounded LLMs

This repository contains the artifact of the paper **"VeriTrace: Talking to Packet Captures with Evidence-Grounded LLMs"** (NOMS 2027).

**Paper abstract.** Large language models (LLMs) are increasingly used to help operators interpret network traffic, yet there is no consensus on what evidence such a model should receive: raw packets, logs, flow records, or derived statistics. VeriTrace is a pipeline that separates measurement from interpretation. Deterministic SQL queries turn a packet capture into a small set of facts. An LLM then answers questions over those facts only, so every claim it makes can be checked automatically. Packet-level and flow-level views are built from the same capture and expose identically shaped facts, which isolates the effect of the abstraction level. We evaluate three local LLMs on three MAWI backbone traces, with MAWILab as reference, and on a benign IoT testbed capture used as a false-alarm control.

**Artifact goal.** The artifact provides the complete pipeline that produced every table of the paper:

- **Packet path:** PCAP → `dpkt` → Parquet → DuckDB.
- **Flow path:** PCAP → patched NFStream → DuckDB.
- **Facts:** SQL measurement questions over both views.
- **Interpretation:** local LLMs through Ollama.
- **Evaluation:** automatic grounding and detection checks.

It also includes the NFStream patch, the flow-validation tests, and the stored contexts and LLM answers of every run.

> **Question numbering.** The paper numbers the interpretive questions **Q8** (summary) and **Q9** (anomaly assessment). The code and the output files use **Q9** and **Q10** for the same questions. The measurement questions Q1–Q7 have the same numbers in both.

---

# README structure

```
.
├── README.md                         this file
├── LICENSE
├── scripts/
│   ├── run_local.sh                  one-command run for the MAWI traces (venv, downloads, pipeline)
│   ├── run_pipeline.py               all stages: parse, flows, sql, llm, eval
│   ├── pcap_to_chunks.py             incremental PCAP parser (dpkt), resumable, 5M packets per chunk
│   ├── split_pcap.py                 splits a long PCAP into 15-min windows (IoT-Zoo); SLL2 -> SLL v1
│   ├── build_nfstream_patched.sh     builds NFStream (commit 1426d78) with the IPv6-truncation patch
│   └── validate_flows.py             flow-exporter tests (synthetic) and per-5-tuple reconciliation
├── patches/
│   └── nfstream_ipv6_truncation.patch
├── data/                             PCAPs, MAWILab labels, Parquet chunks (created/downloaded)
├── db/                               DuckDB databases (created)
└── results/                          per-trace outputs and summary CSVs (created; reference copy shipped)
```

The README sections are: Considered badges, Basic information, Dependencies, Security concerns, Installation, Minimal test, Experiments (one subsection per claim), and License.

---

# Considered badges

The badges considered are: **Available (D)**, **Functional (F)**, **Sustainable (S)** and **Reproducible (R)**.

The full reproduction of the LLM experiments requires a GPU (see Basic information). Without a GPU, reviewers can still reproduce every table from the stored LLM answers by re-running only the evaluation stage (see Experiments).

---

# Basic information

**Environment used in the paper**

| Component | Version / model |
|---|---|
| CPU | Intel Core i9-14900 (24 cores / 32 threads) |
| Memory / disk | 96 GB DDR5 / 4 TB NVMe |
| GPU | NVIDIA RTX 5090, 32 GB VRAM |
| OS | Ubuntu 24.04, Linux kernel 6.8 |
| Python | 3.12 |
| Ollama | 0.40.18 |

**Minimum requirements**

- **Pipeline without LLMs** (stages `parse,flows,sql,eval`):
  - Linux x86-64;
  - 32 GB RAM (64 GB recommended for the 2024 trace, which has 330M packets);
  - about 250 GB of free disk for the three MAWI traces, their Parquet chunks and DuckDB files;
  - about 60 GB for IoT-Zoo.
- **LLM stage:**
  - a GPU with at least 24 GB VRAM for the two ~30B models (Q4_K_M);
  - 8 GB VRAM is enough for Foundation-Sec-8B-Instruct.

**LLMs** (all Q4_K_M, served by Ollama):

| Model | Ollama tag | Size | Output / context tokens |
|---|---|---|---|
| qwen3.8 | `qwen3.8:latest` | 27.3B | 4096 / 8192 |
| gemma4 | `gemma4:31b` | 30.7B | 8192 / 16384 |
| Foundation-Sec-8B-Instruct | `dr-ry/foundation-sec-8b-instruct-chat-GGUF` | 8.0B | 8192 / 8192 |

---

# Dependencies

**Python packages,** installed automatically by `run_local.sh` into `.venv`:

- `dpkt` 1.9.8, `duckdb` 1.1.3, `pandas`, `pyarrow`;
- `nfstream` 6.6.1, built from source with the patch (see Installation).

**Build tools for NFStream:**

- **Tools:** `git`, `gcc`, `make`, `autoconf`, `automake`, `libtool`, `pkg-config`, `flex`, `bison`.
- **Library:** `libjson-c-dev`.

**System tools:** `wget`, `curl`, `unzip`.

**Ollama,** for the LLM stage only: install it from <https://ollama.com>.

**Datasets** (all public):

| Dataset | Source | Size |
|---|---|---|
| MAWI samplepoint-F, 15-min traces `202201131400`, `202308031400`, `202411191400` | <http://mawi.wide.ad.jp/mawi/samplepoint-F/> | downloaded by `run_local.sh` |
| MAWILab v1.1 labels (anomalous + suspicious) | <http://www.fukuda-lab.org/mawilab/v1.1/> | downloaded by `run_local.sh` |
| IoT-Zoo 8-hour capture (`capture_8hours.zip`, CC BY 4.0) | Zenodo, DOI [10.5281/zenodo.19489364](https://doi.org/10.5281/zenodo.19489364) | 7.2 GB zip / 19.6 GB PCAP |

Trace ids are MAWI's file names (`YYYYMMDDhhmm`, JST).

---

# Security concerns

Running the artifact poses no known risk to the reviewers.

- All data are public, passive captures. The MAWI addresses are anonymised; the IoT-Zoo addresses are private testbed addresses.
- The pipeline sends no traffic to any network and needs no root privileges, except for installing the build tools with `apt`.
- The LLMs run locally. No data leaves the machine.
- `build_nfstream_patched.sh` compiles C code (NFStream, nDPI, libpcap) from pinned upstream commits. It installs into the repository's virtual environment only.

---

# Installation

```bash
git clone <REPOSITORY_URL> veritrace && cd veritrace

# 1. system packages (Ubuntu)
sudo apt-get install -y git build-essential autoconf automake libtool libtool-bin \
     pkg-config flex bison libjson-c-dev wget curl unzip python3-venv

# 2. Python environment + patched NFStream (compiles nDPI and libpcap, ~5-10 min)
python3 -m venv .venv
bash scripts/build_nfstream_patched.sh

# 3. LLMs (only for the llm stage)
ollama pull qwen3.8:latest
ollama pull gemma4:31b
ollama pull dr-ry/foundation-sec-8b-instruct-chat-GGUF
```

At the end, this command must print the NFStream version and `True`:

```bash
.venv/bin/python -c "import nfstream, sys; sys.path.insert(0,'scripts'); \
import run_pipeline as r; print(nfstream.__version__, r.nfstream_keeps_truncated_ipv6())"
```

`True` means the patched build keeps truncated IPv6 packets. If it prints `False`, the pipeline refuses to build flow records unless `--allow-ipv6-drop` is given.

---

# Minimal test

The test checks the installation in about 5 minutes, with no download and no GPU:

```bash
.venv/bin/python scripts/validate_flows.py synthetic
```

The script builds a small PCAP with twin IPv4/IPv6 TCP and UDP sessions captured at several truncation lengths, then runs NFStream with the pipeline's settings.

**Expected output:** a table of 18 rows ending in `PASS: 0 problem rows`.

- Every session whose transport header is complete is marked `exact`.
- Every IPv6 session matches its IPv4 twin.
- With a stock (unpatched) NFStream, the same command ends in `FAIL`, because IPv6 rows are dropped.

**Optional: a functional end-to-end test.** This runs one IoT-Zoo window through parsing, flow export, SQL and evaluation, without the LLM. It needs the IoT-Zoo download (7.2 GB) and takes about 5 minutes:

```bash
unzip data/capture_8hours.zip -d data/
.venv/bin/python scripts/split_pcap.py data/capture_8hours.pcap --prefix iotzoo --window-min 15 --out data/
.venv/bin/python scripts/run_pipeline.py --dataset iotzoo iotzoo_w01 --stages parse,flows,sql,eval
```

**Expected result:**

- `results/iotzoo_w01/context_packet.txt` and `context_flow.txt` contain the seven fact tables (Q1–Q7).
- `results/iotzoo_w01/facts.json` reports about 3.6k flows.
- The log reports 100% flow coverage.

---

# Experiments

Two ways to reproduce the results:

- **(A) From the stored answers, no GPU.** The shipped `results/` folder contains, for every trace and window:
  - the exact LLM contexts (`context_*.txt`);
  - the facts (`facts.json`);
  - every LLM answer (`llm_runs.jsonl`).

  Re-running only the evaluation stage recomputes all metrics of Tables II and IV–VIII in a few minutes:
  ```bash
  .venv/bin/python scripts/run_pipeline.py 202201131400 202308031400 202411191400 \
      --models qwen3.8:latest gemma4:31b dr-ry/foundation-sec-8b-instruct-chat-GGUF --stages eval
  ```
- **(B) From scratch.** Run the commands in each claim below.

  LLM sampling is not bit-exact across hardware and Ollama versions even with fixed seeds (T = 0.1, seeds 0–4). Expect the LLM metrics within the reported 95% confidence intervals, not identical text.

The MAWI run used in the paper is:

```bash
# parse + flows + sql + llm (qwen, default token limits) + eval, with the 1800 s sensitivity run on 2023
bash scripts/run_local.sh 202201131400 202308031400 202411191400
# additional models (per-model token limits; parsing, flows and SQL are not recomputed)
.venv/bin/python scripts/run_pipeline.py 202201131400 202308031400 202411191400 \
    --models gemma4:31b --num-predict 8192 --num-ctx 16384 --stages llm,eval --sensitivity-dates 202308031400
.venv/bin/python scripts/run_pipeline.py 202201131400 202308031400 202411191400 \
    --models dr-ry/foundation-sec-8b-instruct-chat-GGUF --num-predict 8192 --num-ctx 8192 \
    --stages llm,eval --sensitivity-dates 202308031400
```

**Expected time and resources** (paper hardware):

| Step | Time per trace | Notes |
|---|---|---|
| PCAP parsing | 7–39 min | RAM below a few GB (5M-packet chunks) |
| Flow export | 13–43 min | |
| SQL | under 30 s | |
| LLM, qwen3.8 | ~12 min | 70 answers |
| LLM, gemma4 | ~45 min | |
| LLM, Foundation-Sec | ~5 min | |

The whole MAWI run takes about 6 h.

**Output files:**

- `results/summary.csv`: one row per trace × level × system/model × question.
- `results/summary_by_model.csv`: aggregates.
- `results/<trace>/timings.json`: stage timings.

## Claim #1: Flow facts match packet facts (Table II, Section IV-A, IV-C2)

After the MAWI run, inspect the flow rows of `summary.csv`:

```bash
.venv/bin/python -c "
import pandas as pd; d=pd.read_csv('results/summary.csv')
print(d[d.level.str.startswith('flow')].groupby(['trace','level'])[['flows','flow_coverage_pct','sql_jaccard_Q1','sql_jaccard_Q4','sql_jaccard_Q5','burst_ratio']].first())"
```

**Expected:**

| Metric | 2022 | 2023 | 2024 |
|---|---|---|---|
| Flow coverage | 99.75% | 99.97% | 99.98% |
| Jaccard Q1 / Q4 | 1.00 | 1.00 | 1.00 |
| Jaccard Q5 | 0.82 | 0.82 | 1.00 |
| Burst ratio (flow / packet) | 1.07 | 1.00 | 0.82 |

The `flow_i15_a1800` row (2023 only) has the same values as the 60 s profile (timeout sensitivity, Section IV-C2).

**Flow-exporter validation:**
- `validate_flows.py synthetic` (see Minimal test).
- `validate_flows.py reconcile db/mawi_<trace>.duckdb` reconciles every 5-tuple between packets and flows.

## Claim #2: Grounding fidelity (Tables IV and VI, Section IV-B)

These columns in `summary_by_model.csv` (paper Q8 = code `Q9`, paper Q9 = code `Q10`) reproduce Tables IV and VI:

- `invented_ip_rate`
- `numeric_faithfulness` (code `Q9` rows)
- `recall_ctx`, `truncation_rate`, `parse_ok_rate` (code `Q10` rows)

**Expected:**

| Metric | qwen3.8 and gemma4 | Foundation-Sec-8B-Instruct |
|---|---|---|
| Invented-IP rate | 0 | 0 |
| Numeric faithfulness | 0.98–1.00 | 0.50–1.00 |
| Context recall | 0.96–1.00 | 0.43–0.82 |
| Truncation | 0 | 0 |
| Valid JSON | 1.00 | 1.00 |

## Claim #3: Detection agrees with the SQL baseline; value lies in classification (Tables V and VI, Section IV-C)

Inspect `mawilab_src_precision`, `mawilab_src_recall` and `class_acc_on_tp` for `system=llm` and `system=sql_baseline` (code `Q10` rows).

**Expected:**

- **LLM precision:** within ±0.05 of the baseline.
- **Recall:** 0.02–0.04 for all systems.
- **Class accuracy, qwen3.8:** 0.85–1.00.

The candidate sets (|Q4∪Q5| = 13/14, 11/12, 14/14 for packet/flow) are in `results/<trace>/facts.json`, under the key `candidates`.

## Claim #4: Benign IoT control separates the models (Table VIII, Section V)

```bash
.venv/bin/python scripts/split_pcap.py data/capture_8hours.pcap --prefix iotzoo --window-min 15 --out data/
W=$(seq -f "iotzoo_w%02g" 1 32)          # w33 is a partial window and is excluded
.venv/bin/python scripts/run_pipeline.py --dataset iotzoo $W --models qwen3.8:latest
.venv/bin/python scripts/run_pipeline.py --dataset iotzoo $W --models gemma4:31b --num-predict 8192 --num-ctx 16384 --stages llm,eval
.venv/bin/python scripts/run_pipeline.py --dataset iotzoo $W --models dr-ry/foundation-sec-8b-instruct-chat-GGUF \
    --num-predict 8192 --num-ctx 8192 --stages llm,eval
```

**Time:** about 30 min for parsing and flows, plus the LLM time:

| Model | Answers | LLM time |
|---|---|---|
| qwen3.8 | 640 | ~1 h |
| gemma4 | 640 | ~2.5 h |
| Foundation-Sec | 640 | ~30 min |

**Output:** `results/summary_iotzoo.csv` and `results/summary_iotzoo_by_model.csv`, with columns `false_alarm_any`, `false_alarm_ips`, `n_findings` and `invented_ip_rate`.

**Expected (packet / flow):**

| Model | Runs with an attack-class finding | IPs labelled as attacks per run | Invented-IP rate |
|---|---|---|---|
| qwen3.8 | 1.9% / 0.6% | | |
| Foundation-Sec | 66% / 78% | | 0.019 / 0.062 |
| gemma4 | 100% / 100% | ~1.0 | |
| SQL baseline | 100% | 10 | |

The SQL baseline always flags the 10 Q4 IPs, because Q5 is empty on this LAN. Flow coverage is 100%. Jaccard Q1 is 1.0; Jaccard Q4 is 0.52 raw and 1.0 tie-aware.

## Claim #5: Cost (Table VII, Section IV-D)

`results/<trace>/timings.json` gives, among other entries:

- `duckdb_load_packets_s`, `duckdb_load_flows_s`;
- `sql_<level>_Q<n>_s`, `stage_sql_wall_s`.

The parsing and flow-export times are in the run log (`results/run_*.log`).

**Expected:**

| Stage | 2022 | 2023 | 2024 |
|---|---|---|---|
| Parsing | 711 s | 404 s | 2,314 s |
| Flow export | 786 s | 940 s | 2,576 s |
| Q1–Q7, both levels | 8 s | 9 s | 24 s |

LLM time per answer does not depend on trace size: 7–12 s for qwen3.8. Timings vary with hardware.

---

# LICENSE

- **Code** (scripts and patch): MIT License; see `LICENSE`.
- **NFStream:** LGPL-3.0, built from upstream source. The patch is distributed under the same license as the file it modifies.
- **Datasets:** distributed under their own terms:
  - MAWI traces: WIDE MAWI Working Group terms of use;
  - MAWILab labels: fukuda-lab.org;
  - IoT-Zoo: CC BY 4.0.
