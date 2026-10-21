# Manim extension and recording studio

This directory is an independently installable Python package. It contains
source/LaTeX styling, timed animation helpers, recording, camera composition,
caption generation and local publishing. A project's scenes, solutions, proofs
and narration plans stay outside the package.

Install with `python -m pip install ./manimext`, or install the copied directory
in another workspace. Native LaTeX/dvisvgm and FFmpeg still need to be available.
Set `MANIMEXT_FFMPEG` and `MANIMEXT_LATEX`, or use workspace-local
`config.local.json`. Manim is pinned separately from this extension code;
the host project can install its upstream checkout before this package.

A plan is a Python file defining `PLAN = VideoPlan(...)`. Specify a workspace,
scene source/class, cues with durations/narration, publication metadata and any
terminal commands. Terminal specs declare source files and expected stdout;
`execute` checks those before a scene displays the output. `artifact_stem`
chooses the MP4, SRT and source-thumbnail names. Presentation fields choose
branding and reference links.

```text
manimext execute path/to/MyVideo.py
manimext render path/to/MyVideo.py --quality low
manimext render path/to/MyVideo.py --quality high
manimext thumbnail path/to/MyVideo.py
manimext start
manimext start path/to/MyVideo.py
manimext stop
```

`ScriptedScene` subclasses provide a plan and either timed `pages(key)` or
`animate_<cue>(start)` methods. Source-card steps select named
`video:<region>:start/end` markers in the real source files. The base provides
frame-aligned animation timings, tilted entrances, paginated line reveals,
page transitions and verified terminal output. `CodePanel` and `math` can
also be used directly in ordinary Manim scenes.

The studio stays on port 8765. `start` opens a workspace plan picker and
automatically replaces the previous instance; `stop` shuts it down and is safe
to repeat. `studio` remains an alias for `start`. An optional initial plan or
`--workspace path` can select another project's workspace.

The picker discovers files declaring PLAN without importing them. Selecting a
plan imports it and opens its own URL on the same server; **Open file...** accepts
an explicit workspace plan path. The plan's scene declaration and existing
rendered preview determine what is displayed. Each plan retains independent
recording sessions, private camera media, transcript jobs and publishing jobs.
Switching plans does not restart the server or interrupt exports. Save active
recording before switching. After recording, Save WAV + session enables the publishing window
on that server, with export progress, a pose countdown and adjustable thumbnail
placement. Microphone/camera access is requested through the browser.

## Natural narration and visual timing

The default **Natural pace / browser speech** mode matches recognized words to
the script locally. Text color and the horizontal bar show spoken progress;
the active line stays centered with the next line visible. **Next sentence**
is the manual fallback. **Restart speech tracking** reconnects recognition
without stopping microphone or camera capture. Temporary disconnections retry;
a watchdog restarts stalled recognition during voiced input. Unfinished progress
survives engine reconnects, and long interim transcripts can span chapters.
The saved session contains bounded local lifecycle/error diagnostics.
Browser recognition availability and latency vary.
Chrome's recognition can send microphone audio to its speech service.

**Natural pace / Deepgram** streams the recorder's 48 kHz mono PCM to Nova-3
for interim recognition. It uses a project API key with Member permissions to
mint a temporary token on the local server. Only that temporary token reaches
the browser; the permanent key stays in the workspace. No matching LLM is used.

Natural recording follows an audio clock. Animation holds, chapter transitions,
buffering and the template ending cannot cut microphone or webcam capture.
Space pauses both capture streams and excludes paused time from the take.
Stop records one extra second before closing capture. Continue records from
the take preview's audio playhead and replaces subsequent material. After
stopping, Rerecord from chapter preserves preceding chapters and replaces the
rest. The **Timed guide** option retains the earlier fixed template clock.

Plans can provide `visuals["speech_beats"]`: a mapping from cue keys to
`(script_phrase, source_start, source_end[, word_offset])` rows. Source times are
relative to that cue in the rendered template. The studio plays the selected
reveal then holds its last frame until the next phrase. Duration fields still
define the animation template; they are not narration deadlines. Plans without
extra beats get a short entrance per chapter.

**Refine final timing with Whisper** is checked by default. After Save WAV +
session, Prepare YouTube package transcribes independently through OpenRouter,
then aligns the authored visual triggers to recognized word timestamps with
an 80 ms visual lead. The final render completes each reveal and holds between
them. If timestamps are missing or the transcript match is poor, it retains
live markers and records the reason. Your voice is never sped up or slowed down.
The WAV determines final duration; chapter links and script captions use its
chapter times. The independent recognized captions remain available for review.

## Hosted transcription and listening review

The studio reads `OPENROUTER_API_KEY` and `DEEPGRAM_API_KEY` from a
workspace-local, gitignored `.env` (see `.env.example`), or from process environment
variables. Environment values take precedence. The file is parsed literally:
no variable substitution or command evaluation.

Alternatively, in the publishing window expand **Connect your OpenRouter key**, enter the
key in the password field, and click **Connect key**. On Windows, remembering it
uses [DPAPI encryption tied to your Windows account](https://learn.microsoft.com/en-us/windows/win32/api/dpapi/nf-dpapi-cryptprotectdata);
the encrypted file lives in the ignored `.manimext-secrets/` directory. Leaving
Remember unchecked holds it in server memory until the studio stops. **Forget
key** removes the saved credential and disables environment fallback in the
current studio. Keys never appear in plans, returned configuration, transcripts,
browser storage or request logs.

Click **Transcribe & check narration** to start a separate job while exporting
or editing your thumbnail. It uses OpenRouter's dedicated
[audio transcription endpoint](https://openrouter.ai/docs/guides/overview/multimodal/stt)
with **Whisper Large V3 Turbo** (`openai/whisper-large-v3-turbo`). As checked on
2026-10-06, the [provider rates](https://openrouter.ai/openai/whisper-large-v3-turbo)
were approximately **$0.002–$0.0067 per ten minutes**; Whisper-1 was $0.06.
The page fetches a fresh provider range and reports returned usage cost. Routing
and prices can change; the estimate is not a guaranteed spending cap.

Final Whisper transcription sends lossless, 16 kHz mono audio in chapter chunks
of at most 90 seconds, with up to one second of context on either side so
boundaries do not truncate speech. The narration is never supplied to the recognizer as a prompt.
FFmpeg converts each small chunk on the CPU; no speech model, GPU or model
download is needed. Completed chunks are cached by audio/script/model identity.
Resume after a failure sends only unfinished chunks. Stop prevents the next
request; an already-submitted request can finish and be billed. Ambiguous
network failures are not retried automatically.

The review compares each chapter with its script and provides a player with
chapter seek buttons. Listen to flagged differences: technical vocabulary,
numbers and code can confuse recognition, and matching text does not certify
pronunciation. Download the actual TXT, review JSON, or recognized English SRT.
Provider timestamps are used when available; otherwise timing is estimated
within audio chunks or segments. Recognized captions stay separate from the
export's script captions until you review them. Transcription files live in
`outputs/<episode>/transcriptions/<take>/`, independently of published deliveries.

On any platform, an `OPENROUTER_API_KEY` environment variable also works.
Environment values, then the workspace .env, take precedence over a remembered key after restart.
For a command-line workflow:

```text
manimext transcribe path/to/MyVideo.py --take outputs/my-video/takes/<take>.wav
```

The repository launcher also supports `scripts/film.cmd transcribe 1.2`.
It defaults to the latest saved take. The local .env and optional encrypted credentials stay out of version control.


Retakes automatically collect superseded recording files for the selected plan.
Shared camera clips, open tabs, active jobs and finished MP4 packages retain their
dependencies. A fresh take starts cleanup after capture opens successfully; saving
commits the new WAV/session before collecting earlier saved versions. Animation
renders and other plans are unaffected.
