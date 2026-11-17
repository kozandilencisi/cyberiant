# CYBERIANT learning & optional model fine-tuning

CYBERIANT gets smarter at security in three ways, from safest/fastest to heaviest:

1. **RAG (immediate, safe, always on).** New knowledge is embedded and indexed, and the
   security brain retrieves it right away. No training, no risk of baking in bad data.
2. **Experience.** Your corrections and confirmed findings are stored as knowledge and
   retrieved in future (`teach_cyberiant`, and confirmed findings via `learn now`).
3. **Fine-tuning (optional, deliberate, GPU/cloud).** LoRA/QLoRA bakes style and recall
   into the model's weights. This is **not autonomous** — you run it, you review the data,
   and a new model is adopted only if it passes evaluation.

For almost everything, RAG is enough and is what runs continuously. Fine-tuning is a bonus
for when you want the base model itself to "know" your verified material.

## Easiest: one local command (6 GB GPU, no cloud)

```
pip install "unsloth[cu121]" trl datasets      # once, on the Windows PC with the GPU
cyberiant learn train --dry-run                    # pre-flight: deps, CUDA, VRAM, dataset — no run
cyberiant learn train                              # the real thing
```

`--dry-run` checks everything and tells you the verdict (`ready` / `needs setup` / `not on
this GPU`) **before** you commit to a long run — which deps are missing, whether a CUDA GPU
is visible, how much VRAM you have vs. the ~4800 MB a 1.5B QLoRA needs, and how many verified
examples exist. It never starts training.

`cyberiant learn train` does the whole thing locally and **honestly**: it builds the verified
dataset, **unloads the chat model to free VRAM**, QLoRA-fine-tunes a small **1.5B** base
(`unsloth/Qwen2.5-1.5B-Instruct-bnb-4bit`, short sequence length — sized to fit ~6 GB),
exports a **GGUF**, imports it into Ollama as `cyberiant-sec:ft`, evaluates it against your
current model, and **adopts it only if it measurably improves** (with a backup to roll back).
A 1.5B QLoRA on a 6 GB GTX 1660 Ti is *tight* — close other GPU apps; if it runs out of
memory it fails cleanly and says so (it never pretends it trained). Set
`learning.train_base` to pick a different base. Everything below is the manual version.

## Why fine-tuning is gated, not automatic

- Training on auto-collected internet text and swapping the model unattended is a
  data-poisoning risk. So the dataset is built **only from verified knowledge** (corroborated
  by trusted sources), you review it, and a fine-tuned model is **only adopted if it beats the
  current one on a fixed evaluation** — otherwise the current model stays.
- A GTX 1660 Ti (6 GB) can only QLoRA small models, slowly. Continuous local training is
  impractical, so this is an occasional, explicit step (local small-model, or cloud GPU).

## The workflow

### 1. Build verified knowledge (on your PC)
```
"seed security knowledge"        # the bundled curated pack (verified; trains well)
"learn now"                      # pull + index threat intel and CVEs
"teach cyberiant: <a fact or correction>"
```
The **curated pack** that `seed security knowledge` loads is the main verified source for
training: it ships with CYBERIANT, is version-controlled and reviewed, and is marked `verified`,
so `prepare training data` has material even before you have corroborated CVEs. Threat-intel
and the repo skill references improve *retrieval* (RAG) but stay `trusted`/`community`, so they
do **not** enter the training set unless you explicitly opt out of `verified_only`.
`knowledge_dashboard` shows how much is indexed and verified.

### 2. Prepare and review the dataset (on your PC)
```
"prepare training data"
```
Writes `~/.cyberiant/training/security.jsonl` (verified knowledge only) and a manifest.
**Open the JSONL and remove anything you don't want in the model.**

### 3. Baseline the current model (on your PC)
```
"evaluate security knowledge"
```
Records how the current model scores, to compare against later.

### 4. Train (GPU — your PC only if it has a capable NVIDIA GPU, else a cloud GPU)
On the GPU box, install the training extra and run the script (CYBERIANT never runs this):
```
pip install "unsloth[cu121]" trl datasets
python -m cyberiant.security.training.train_lora \
    --dataset ~/.cyberiant/training/security.jsonl \
    --base unsloth/Qwen2.5-3B-Instruct-bnb-4bit \
    --out ~/.cyberiant/training/adapter --merge-16bit
```
- **GTX 1660 Ti (6 GB):** only ~1–3B 4-bit models, `--max-seq 1024 --batch 1`; slow but works.
- **Cloud GPU (T4/L4/A10, ~free–cheap):** same command; faster and allows larger models.
  Upload the reviewed `security.jsonl`, run, download the merged model.

### 5. Convert to GGUF (GPU box)
Use llama.cpp to convert the merged fp16 model to a GGUF Ollama can load:
```
python llama.cpp/convert_hf_to_gguf.py ~/.cyberiant/training/adapter-merged \
    --outfile ~/.cyberiant/training/cyberiant-sec.gguf --outtype q4_k_m
```

### 6. Import, test, adopt or roll back (on your PC)
```python
from cyberiant.security.training import integrate
integrate.import_gguf("cyberiant-sec", "~/.cyberiant/training/cyberiant-sec.gguf", cfg.home/"training")
result = integrate.adopt_if_better(cfg, llm, "cyberiant-sec")   # backs up, evaluates, swaps only if better
```
- A backup of the current model is always made first (`ollama cp`).
- The candidate is **only adopted if it does not regress** on the evaluation.
- Roll back anytime: `integrate.rollback("<your-model>", "<backup-tag>")`.

## What never happens automatically
- Nothing fine-tunes on its own.
- The model is never swapped without passing evaluation.
- Unverified / scraped content never enters the training set.
- CYBERIANT never downloads and runs model code from the internet as part of learning.
