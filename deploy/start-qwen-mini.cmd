@echo off
REM ============================================================================
REM  Qwen2.5-3B-Instruct (abliterated)  -  the "mini" model: smallest + fastest.
REM  3B Q4_K_M (~1.9 GB), fully GPU-resident on the 6 GB GTX 1660 Ti with lots of
REM  headroom -> ~40-60 tok/s. Non-refusal (abliterated). Best when speed matters
REM  most: quick Q&A, triage, drafts. Lighter reasoning than the 7B/26B models.
REM  Binds :8080, alias 'qwen-mini-3b-abliterated' -> CYBERIANT reaches it unchanged.
REM  Switch with:  cyberiant models use mini
REM ============================================================================
"A:\CyberAnalyst\llama.cpp\llama-server.exe" ^
  -m "A:\CYBERIANT\models\Qwen2.5-3B-Instruct-abliterated.Q4_K_M.gguf" ^
  --alias qwen-mini-3b-abliterated ^
  -ngl 99 -fa on ^
  -c 16384 ^
  --threads 6 --jinja ^
  --parallel 1 ^
  --temp 0.3 --top-p 0.9 ^
  --repeat-penalty 1.15 --repeat-last-n 320 --presence-penalty 0.3 ^
  --host 0.0.0.0 --port 8080
