@echo off
REM ============================================================================
REM  Inkling-2-Mini-Uncensored  -  local Cyber Security Analyst model
REM  Hardware: GTX 1660 Ti (6 GB, Turing) + 32 GB RAM, llama.cpp b12627
REM  Arch: inkling2_loop - 24 blocks, 128 experts (8 active); blocks 6-17 are
REM  LOOPED x3 (loop.start=6 loop.end=18 loop.count=3), which is what makes a
REM  3.4B-active model cost like ~26B.
REM
REM  CRITICAL: --no-op-offload is REQUIRED on this build. Without it, the looped
REM  MoE layers (blk 6-17) hit a broken GPU op-offload path (upstream bugs
REM  #32710 / #32755): passes 2-3 use un-uploaded experts -> NaN logits ->
REM  endless single-token gibberish ("?"). With --no-op-offload: coherent + stable.
REM  Re-check those issues after upgrading llama.cpp; the flag can be dropped once fixed.
REM
REM  SPEED TUNING (2026-11-23), all measured, coherent, no gibberish:
REM   * -ot pins the EXPERTS OF 3 LOOPED BLOCKS (6,7,8) onto the GPU; every other
REM     expert stays on CPU. Because those blocks run x3, GPU-resident experts pay
REM     off 3x. Result: gen ~8.2 -> ~10.4 tok/s (+25%), prompt eval ~11 -> ~29 tok/s
REM     (~2.6x) on a 1457-token prompt. Resident VRAM ~5.34/6 GB (~0.8 GB headroom).
REM     Each looped block costs ~0.57 GB VRAM; add block 9 (etc.) only if headroom
REM     allows >=0.35 GB margin -> edit the -ot list below. Keep --no-op-offload.
REM   * --parallel 1 : single user; the old default of 4 slots wasted ~0.8 GB VRAM
REM     (that freed VRAM is what pays for the expert offload above).
REM   * --no-reasoning-preserve : don't re-feed prior turns' chain-of-thought back
REM     into context -> shorter prompts on multi-turn chats (esp. Hermes) -> faster.
REM   NOTE: raw gen is CPU-bound on the remaining CPU experts; ~10 tok/s is near the
REM   ceiling for this 26B-class MoE on 6 GB VRAM. Bigger speedups need a smaller
REM   model (not wanted - must stay Inkling) or a smaller context (breaks Hermes 64K).
REM
REM  Binds to 0.0.0.0 (all interfaces) so the listener survives Tailscale
REM  cycling and starts even if Tailscale is down. A Tailscale-only firewall
REM  rule (allow TCP 8080 from 100.64.0.0/10) keeps it private to the tailnet
REM  -- LAN and public are blocked at the firewall, not by the bind address.
REM  API over the tailnet: http://100.114.161.22:8080 (alias inkling-2-mini-uncensored)
REM  Auto-start/restart is handled by inkling-supervisor.ps1 + the
REM  'Inkling-CyberAnalyst' scheduled task; run this .cmd directly for a manual start.
REM  64K context via q4_0 KV-cache quantization (--cache-type-k/-v q4_0), needed so
REM  Hermes (min 64K) can use Inkling. CYBERIANT also benefits from the 64K window.
REM  Drop back to `-c 8192` (no cache-type) only if you abandon Hermes and want more
REM  VRAM for expert offload. Previous config saved to start-inkling.cmd.bak-prespeed.
REM ============================================================================
"A:\CyberAnalyst\llama.cpp\llama-server.exe" ^
  -m "A:\CyberAnalyst\models\inkling2-mini-uncensored\Inkling-2-Mini-Uncensored-AD-Q4_K.gguf" ^
  --alias inkling-2-mini-uncensored ^
  -ngl 99 --no-op-offload -fa on ^
  -ot "blk\.6\..*exps\.weight=CUDA0" ^
  -ot "blk\.7\..*exps\.weight=CUDA0" ^
  -ot "blk\.8\..*exps\.weight=CUDA0" ^
  -ot "exps\.weight=CPU" ^
  -c 65536 --cache-type-k q4_0 --cache-type-v q4_0 --threads 6 --jinja ^
  --parallel 1 --no-reasoning-preserve ^
  --temp 1.0 --top-p 1.0 --min-p 0.0 ^
  --host 0.0.0.0 --port 8080
