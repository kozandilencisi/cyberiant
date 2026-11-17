"""Optional, human-gated model fine-tuning (LoRA/QLoRA).

This is NOT autonomous and NOT part of the always-on learning. RAG (knowledge.py) makes
new knowledge usable immediately and safely; fine-tuning only bakes in style/recall and is
run deliberately, by you, with a human review gate on the data and a test-before-replace
gate on the model.

* dataset.py  - build an instruction dataset from VERIFIED, approved knowledge only (local).
* evaluate.py - score a model's security answers; compare a candidate to the current model.
* integrate.py- back up the current Ollama model, import a fine-tuned GGUF, test it, and
                swap only if it beats the baseline (with rollback). Local.
* train_lora.py (template) - the Unsloth QLoRA training step. Runs on a CUDA GPU or a cloud
                GPU, NOT in CYBERIANT and NOT on the assistant's hot path. See docs/TRAINING.md.

On a GTX 1660 Ti (6 GB) QLoRA is only feasible for small (~1-3B) models and is slow; for
anything larger, use the documented cloud-GPU workflow.
"""
