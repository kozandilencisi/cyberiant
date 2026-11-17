"""The voice conversation loop.

idle --"hey cyberiant"--> listening --silence--> transcribing --> busy (agent thinks
+ speaks, wake word = barge-in) --> follow-up window (speak again without the
wake word) --> idle.
"""
from __future__ import annotations

import queue
import re
import threading
import time
from collections.abc import Callable
from concurrent.futures import Future

import numpy as np

from ..agent import SPOKEN_CHANNELS
from ..approvals import ApprovalBroker, parse_yes_no
from ..logs import log
from .audio import BLOCK, RATE, MicStream, Player, audio_features, chime
from .stt import SpeechToText, strip_wake_phrase
from .tts import Speaker, make_engine
from .vad import SileroVAD


class VoiceLoop:
    def __init__(self, jv, submit: Callable[[str, str], None], broker: ApprovalBroker,
                 log: Callable[[str], None] = print):
        self.jv = jv
        self.cfg = jv.cfg
        self.submit = submit            # hands text to the agent worker
        self.broker = broker
        self.log = log
        cfg = self.cfg
        self.mode = cfg.get("voice.wake_mode", "openwakeword")
        self.player = Player(cfg.get("voice.output_device"))
        self.player.on_level = lambda lv, bands: jv.bus.emit("audio", level=lv, bands=bands, source="tts")
        self._audio_tick = 0
        self.speaker = Speaker(make_engine(cfg, log), self.player,
                               on_state=lambda s: jv.bus.emit("speaking", active=s))
        self.vad = SileroVAD()
        log(f"[voice] loading Whisper {cfg.get('voice.stt_model')} …")
        self.stt = SpeechToText(cfg.get("voice.stt_model", "small.en"),
                                cfg.get("voice.stt_device", "auto"),
                                cfg.get("voice.stt_compute_type", "auto"),
                                cfg.models_dir, cfg.get("voice.language", "en"))
        log(f"[voice] Whisper on {self.stt.device} ({self.stt.compute_type})")
        self.wake = None
        if self.mode == "openwakeword":
            from .wakeword import WakeWord
            ww = str(cfg.get("voice.wake_word", "hey_jarvis"))
            if not ww.endswith(".onnx") and not re.search(r"_v\d", ww):
                ww += "_v0.1"
            self.wake = WakeWord(cfg.models_dir / "openwakeword", ww,
                                 float(cfg.get("voice.wake_threshold", 0.5)))
        self.mic = MicStream(cfg.get("voice.input_device"))
        self.busy = threading.Event()
        self._pending = 0                 # spoken turns submitted but not yet answered
        self._follow_up_ok = False
        self._pending_lock = threading.Lock()
        self.captures: queue.Queue[Future] = queue.Queue()
        self.follow_up_until = 0.0
        self.running = False
        self.ptt = threading.Event()
        broker.hooks.append(self._approval_hook)
        jv.bus.subscribe(self._on_event)

    # ---------------------------------------------------------------- events
    def begin_turn(self) -> None:
        """Mark a spoken turn as started (voice requests and commands typed in the 3D interface)."""
        with self._pending_lock:
            self._pending += 1
        self.follow_up_until = 0
        self.busy.set()

    def _on_event(self, kind: str, data: dict) -> None:
        spoken = data.get("channel") in SPOKEN_CHANNELS
        if kind == "token" and spoken:
            self.speaker.feed(data["text"])
        elif kind == "assistant" and spoken:
            self.speaker.flush()
            with self._pending_lock:
                self._pending = max(0, self._pending - 1)
                # Only a spoken request earns the no-wake-word follow-up window; after a
                # command typed in the interface the mic should not open by itself.
                self._follow_up_ok = data.get("channel") == "voice"
            threading.Thread(target=self._finish_turn, daemon=True).start()
        elif kind == "plan" and self.busy.is_set():
            self.speaker.say(f"Certainly. That's {len(data['steps'])} steps; I'll report back when done.")
        elif kind == "notice_stop":
            self._barge_in()
        elif kind == "notice":
            self.speaker.say(data["text"])
        elif kind == "reminder":
            self.speaker.say(f"Reminder: {data['text']}")

    def _finish_turn(self) -> None:
        self.speaker.wait(120)
        time.sleep(0.25)
        with self._pending_lock:
            if self._pending:      # a newer spoken turn is already running: leave it alone
                return
            self.busy.clear()
        self.mic.clear()
        if self._follow_up_ok:
            self.follow_up_until = time.time() + float(self.cfg.get("voice.follow_up_seconds", 5))
        self.jv.bus.emit("state", state="idle")

    def _approval_hook(self, item: dict) -> None:
        req = item["req"]
        if item.get("origin") == "public":   # no spoken approvals for requests from the internet
            self.speaker.say("A request from outside needs approval. Please approve it on the screen or over Tailscale.")
            return
        high = req.risk.name == "HIGH"
        self.speaker.say(f"I need your approval to {req.summary[0].lower() + req.summary[1:]}. "
                         + ("Say 'confirm' to go ahead." if high else "Shall I go ahead?"))
        self.speaker.wait(60)
        for _attempt in range(2):
            if item["event"].is_set():
                return
            fut: Future = Future()
            self.captures.put(fut)
            try:
                text = fut.result(timeout=20)
            except Exception:
                return
            verdict = parse_yes_no(text, strict=high)
            if verdict is not None:
                self.broker.answer(verdict, item["id"])
                self.speaker.say("Very good." if verdict else "Understood, I won't.")
                return
            if not item["event"].is_set():
                self.speaker.say("Please say 'confirm' or 'cancel'." if high else "Sorry, was that a yes or a no?")
                self.speaker.wait(30)

    def _emit_mic(self, chunk: np.ndarray, active: bool) -> None:
        """Feed the interface's voice visualiser (every block while listening, else ~4 Hz)."""
        self._audio_tick += 1
        if not active and self._audio_tick % 3:
            return
        if self.speaker.speaking:
            return  # the speaking animation follows CYBERIANT's own voice instead
        level, bands = audio_features(chunk)
        self.jv.bus.emit("audio", level=level, bands=bands, source="mic")

    # ------------------------------------------------------------- recording
    def record_utterance(self, no_speech_timeout: float, preroll: list[np.ndarray] | None = None
                         ) -> np.ndarray | None:
        silence_blocks = int(float(self.cfg.get("voice.silence_ms", 800)) / 80)
        max_blocks = int(float(self.cfg.get("voice.max_record_seconds", 20)) * RATE / BLOCK)
        wait_blocks = int(no_speech_timeout * RATE / BLOCK)
        self.vad.reset()
        frames = list(preroll or [])
        started = bool(preroll)
        quiet = 0
        waited = 0
        self.jv.bus.emit("state", state="listening")
        while len(frames) < max_blocks:
            chunk = self.mic.read(1.0)
            if chunk is None:
                continue
            self._emit_mic(chunk, True)
            speech = self.vad.is_speech(chunk, 0.5)
            if not started:
                waited += 1
                frames = ([*frames, chunk])[-4:]  # keep ~0.3 s pre-roll
                if speech:
                    started = True
                elif waited > wait_blocks:
                    return None
                continue
            frames.append(chunk)
            quiet = 0 if speech else quiet + 1
            if quiet >= silence_blocks:
                break
        return np.concatenate(frames) if started else None

    def _transcribe(self, audio: np.ndarray) -> str:
        self.jv.bus.emit("state", state="transcribing")
        t = time.perf_counter()
        text = self.stt.transcribe(audio)
        self.log(f"[voice] heard ({time.perf_counter() - t:.1f}s): {text!r}")
        return text

    # ------------------------------------------------------------------ main
    def _acknowledge(self) -> None:
        if self.cfg.get("voice.chime", True):
            self.player.play(chime(), 24000)

    def _handle_request(self, preroll: list[np.ndarray] | None = None, timeout: float | None = None) -> None:
        audio = self.record_utterance(timeout or float(self.cfg.get("voice.listen_timeout_seconds", 5)),
                                      preroll)
        if audio is None:
            self.jv.bus.emit("state", state="idle")
            return
        text = strip_wake_phrase(self._transcribe(audio))
        if not text:
            self.jv.bus.emit("state", state="idle")
            return
        self.begin_turn()
        self.submit(text, "voice")

    def _barge_in(self) -> None:
        self.speaker.stop()
        self.jv.agent.cancel.set()

    def run(self) -> None:
        """Run until stop(); errors are logged and the loop carries on."""
        self.mic.start()
        self.running = True
        self._greet()
        failures, last_failure = 0, 0.0
        while self.running:
            try:
                self._run_once()
            except Exception as exc:
                failures = failures + 1 if time.time() - last_failure < 60 else 1
                last_failure = time.time()
                log.exception("voice loop error")
                self.log(f"[voice] recovered from an error: {type(exc).__name__}: {exc}")
                self.jv.bus.emit("state", state="idle")
                time.sleep(min(10, 0.5 * 2 ** failures))
                if failures >= 3:
                    self._restart_mic()

    def _restart_mic(self) -> None:
        self.log("[voice] restarting the microphone")
        try:
            self.mic.stop()
        except Exception:
            pass
        try:
            self.mic.start()
        except Exception as exc:
            self.log(f"[voice] microphone unavailable: {exc}")

    def _greet(self) -> None:
        name = self.cfg.get("assistant.name", "CYBERIANT")
        honor = self.cfg.get("assistant.honorific", "")
        word = str(self.cfg.get("voice.wake_word", "hey_jarvis"))
        word = "your wake word" if word.endswith(".onnx") else f"'{word.removesuffix('_v0.1').replace('_', ' ').title()}'"
        hint = f"Say {word} when you need me." if self.wake else "Press Enter or Space to talk."
        self.speaker.say(f"{name} online{', ' + honor if honor else ''}. {hint}")
        self.speaker.wait(30)
        self.mic.clear()
        self._speech_run: list[np.ndarray] = []
        self._silent_reads = 0

    def _run_once(self) -> None:
        """Process roughly one 80 ms audio block (or one queued approval answer)."""
        while self.running:
            # approval answers requested by the broker hook
            try:
                fut = self.captures.get_nowait()
                self.mic.clear()
                self._acknowledge()
                audio = self.record_utterance(8)
                fut.set_result(strip_wake_phrase(self._transcribe(audio)) if audio is not None else "")
                continue
            except queue.Empty:
                pass
            chunk = self.mic.read(0.5)
            if chunk is None:
                self._silent_reads += 1
                if self._silent_reads >= 20:  # 10 s without any audio: the device went away
                    self._silent_reads = 0
                    self._restart_mic()
                continue
            self._silent_reads = 0
            self._emit_mic(chunk, time.time() < self.follow_up_until)
            if self.ptt.is_set():
                self.ptt.clear()
                if self.busy.is_set():
                    self._barge_in()
                self._acknowledge()
                self.mic.clear()
                self._handle_request(timeout=8)
                continue
            if self.wake is not None:
                if self.busy.is_set() or self.speaker.speaking:
                    if self.cfg.get("voice.barge_in", True):
                        self.wake.threshold = min(0.9, float(self.cfg.get("voice.wake_threshold", 0.5)) + 0.2)
                        if self.wake.detect(chunk):
                            self.log("[voice] barge-in")
                            self._barge_in()
                            self.wake.reset()
                            self._acknowledge()
                            self.mic.clear()
                            self._handle_request()
                    continue
                self.wake.threshold = float(self.cfg.get("voice.wake_threshold", 0.5))
                if self.wake.detect(chunk):
                    self.log("[voice] wake word")
                    self.wake.reset()
                    self.jv.bus.emit("wake")
                    self._acknowledge()
                    self.mic.clear()
                    self._handle_request()
                    continue
            if not self.busy.is_set() and time.time() < self.follow_up_until:
                if self.vad.is_speech(chunk, 0.6):
                    self._speech_run.append(chunk)
                    if len(self._speech_run) >= 3:  # 240 ms of speech: treat as a follow-up
                        self.follow_up_until = 0
                        run, self._speech_run = self._speech_run, []
                        self._handle_request(preroll=run)
                else:
                    self._speech_run = []

    def stop(self) -> None:
        self.running = False
        self.speaker.stop()
        self.mic.stop()
