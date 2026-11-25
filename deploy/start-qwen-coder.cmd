@echo off
REM ============================================================================
REM  Qwen2.5-Coder-7B-Instruct (abliterated)  -  fast GPU-resident chat model.
REM  Dense 7B, fits ENTIRELY on the 6 GB GTX 1660 Ti at Q4_K_M -> ~16-18 tok/s
REM  measured (vs Inkling's ~9 tok/s, which spills 26B of experts onto the CPU).
REM  Non-refusal (abliterated), strong at code / exploit / CVE analysis. Unlike
REM  Inkling it has NO reasoning chain-of-thought, so answers are direct and the
REM  effort setting just caps answer length.
REM
REM  Binds :8080 and uses alias 'qwen-coder-7b-abliterated' -> CYBERIANT, Hermes
REM  and aichat all reach it unchanged. Only ONE model is GPU-resident at a time
REM  (6 GB), so switching models reloads; pick with:  cyberiant models use <key>
REM
REM  16K context via q8_0 KV-cache quant keeps weights (4.68 GB) + KV + compute
REM  buffers under 6 GB. If llama-server ever reports VRAM OOM here, drop to
REM  -c 8192 or lower -ngl. NOTE: Hermes wants 64K; it only gets 16K while this
REM  model is active -> switch back to Inkling for long-context Hermes work.
REM ============================================================================
"A:\CyberAnalyst\llama.cpp\llama-server.exe" ^
  -m "A:\CYBERIANT\models\Qwen2.5-Coder-7B-Instruct-abliterated-Q4_K_M.gguf" ^
  --alias qwen-coder-7b-abliterated ^
  -ngl 99 -fa on ^
  -c 16384 --cache-type-k q8_0 --cache-type-v q8_0 ^
  --threads 6 --jinja ^
  --parallel 1 ^
  --temp 0.3 --top-p 0.9 ^
  --repeat-penalty 1.15 --repeat-last-n 320 --presence-penalty 0.3 ^
  --host 0.0.0.0 --port 8080
