# Programming film production workflow

Episodes 1.1 (8:24) and 1.2 (15:52) have complete plans. Each script, visual direction, timings, narration
glossary, title, description, chapters, tags, links, thumbnail brief, credits,
cards and publication settings live in [Video1_1.py](../VideoPlan/Video1_1.py).
The animation template is 8:24. Cue durations define source animation ranges;
natural narration determines recording and final delivery duration. Source panels read the solution and proof files directly.

## Run this checkout

The reusable studio is a separately managed `manimext-studio` project.
Its source and the unrelated `humanizer/` project are ignored here.
Episode plans, scenes and metadata remain in `VideoPlan/`.
For a fresh checkout, supply the tool's source directory when setting up.

```text
python scripts/setup.py --manimext ../manimext
```

An existing ignored `./manimext` checkout is the default when the argument
is omitted. The setup command installs that project separately. This
repository's Python package does not include the studio or its CLI.

The repository-local environment and portable tools have been installed for this
checkout. From any terminal at the repository root:

    python scripts/film.py doctor
    python scripts/film.py plan
    python scripts/film.py render 1.1 --quality low
    python scripts/film.py start
    python scripts/film.py stop

Windows shortcuts are `scripts/film.cmd`, `scripts/setup.cmd` and
`scripts/check.cmd`; for example, `.\scripts\film.cmd studio 1.1`. No
PowerShell execution-policy change is needed. The Python entry points select
`.venv/Scripts/python.exe` on Windows or `.venv/bin/python` on Linux/macOS,
falling back to the invoking interpreter if no environment exists. They locate
the repository from the script path, so an absolute launcher path also works
from another directory. Film commands default to episode 1.1; running
`python scripts/film.py` opens the studio plan picker. Native tools still need to be
installed for the current platform. On systems that name Python `python3`,
use that command instead.

The studio always uses **http://127.0.0.1:8765**. Run **start** to launch it
and open the browser, or restart the current instance on that same port.
Run **stop** for an orderly shutdown; stopping an already stopped studio is safe.
Start with an optional plan, for example `python scripts/film.py start 1.2`,
or select it from the browser dropdown. The older `studio` command remains an alias.

The home page lists Python files declaring `PLAN` in the workspace. Discovery
reads their syntax without executing them; selecting a plan imports it.
**Open file...** accepts a workspace plan path. A plan declares its scene file and
scene class; it needs its rendered preview. The dropdown also appears at the top
of the recording screen. Each plan has its own URL on this one listener.
Switching videos preserves saved takes and does not cancel another publishing
window's export or transcription job. Stop and save active capture before
switching; unsaved recording retains the existing browser leave-page prompt.

An OS-managed launch lock serializes simultaneous start and stop commands.
Start stops the previous server cleanly, including its launcher wrappers; it
never tries another port. Microphone and camera permissions stay on the same
origin. Current saved takes and finished YouTube packages survive a restart. If another
application owns 8765, the launcher reports the conflict without stopping it.

Chrome or Edge are good choices. Choose **Record new take**, allow the
microphone and enabled webcam, and speak naturally. **Space** pauses/resumes capture. The teleprompter follows
the current chapter. Preview playback alone never requests microphone access.

The teleprompter sits at the top center of the whole window, close to a laptop
camera, with a wide reading area and roughly three visible lines. Its progress
bar and teal already-read text remain in that panel. Follow script keeps the
current passage visible. The full 16:9 video and webcam overlay fit the remaining
height below it. Take controls, the timeline, microphone meter and session
status sit in the right sidebar above the chapter list; chapters scroll
independently. Camera options, audio-only playback and help are in **Camera &
studio settings** at the bottom of that sidebar. Smaller windows use a compact
layout, and narrow mobile screens stack the preview and controls below the
teleprompter.

Follow script keeps three complete lines in view. The active line stays in the
middle, with the next line below; the first line starts at the top. There is no
late scrolling animation, and the final line has room to stay centered. The
previous and next chapters provide reading context across chapter boundaries.

**Record new take** starts fresh at the beginning. **Stop recording** prepares
the current take for playback. **Play take preview** joins the animation, saved
voice and saved webcam at the playhead; **Preview from start** plays all three
from the beginning. An unrecorded chapter has silent audio and no recorded face.

**Natural pace / browser speech** is the default. Matched words color the script
and trigger authored reveals; the animation holds while you explain. Choose
**Natural pace / Deepgram** to use Nova-3 streaming. Put its Member project key
in `DEEPGRAM_API_KEY` in the ignored root `.env`. **Next sentence** advances
manually if tracking loses its place; recording continues through ASR failures.
The speech status beside **Restart speech tracking** shows Listening, Tracking,
Reconnecting or Unavailable. Temporary service failures retry with backoff;
an engine producing no results during voiced microphone input is restarted.
Restart speech tracking preserves the recording and reconnects recognition only.

If tracking stalls in an older open tab, stop and save its WAV + session before
refreshing. Load those files, move the take's audio playhead to its end, and
Continue to append. The session records bounded speech lifecycle diagnostics
and preview errors locally, without recognized text or API keys.

**Continue at mm:ss** starts capture at the audio playhead, keeping preceding
material and replacing everything later. After stopping, select a chapter and
click **Rerecord from chapter** for the same behavior from that chapter's start.
**Stop recording** adds one second of grace. Animation holds, transitions and
the end of the template cannot stop natural microphone or webcam capture.
**Audio only** is a separate player for listening to the WAV. Timed guide retains
fixed pacing and isolated chapter retakes.

**Load saved take** accepts the matching WAV and JSON session files together
and checks their hash. Takes from a recognized earlier script revision import
only unchanged narration chapters into their new positions, with camera
offsets preserved. New or rewritten chapters remain empty. Save the imported take as a new session before exporting. Stop and
choose **Save WAV + session**; the new matching pair replaces superseded saved versions.

Retake cleanup is automatic and scoped to the selected video. Once microphone,
camera and audio capture start successfully, **Record new take** clears obsolete
WAVs, sessions, unused webcam segments, transcription caches and unfinished
publishing drafts. Device setup failure restores the previous take. A chapter
retake removes replaced webcam files, retaining any file still used by another
chapter; the old saved WAV/session is superseded because unchanged audio is held
in the current recording. In natural mode, retakes replace from that chapter
onward; timed guide retains isolated chapter replacement. Save again afterward.

**Save WAV + session** commits the new session atomically before removing older
saved versions. Finished MP4 packages, their source takes and webcam dependencies,
animation renders, other videos, and material used by another studio tab or
running export/transcription are protected. Deferred cleanup runs when jobs end.
A shared webcam file remains until all of its retained timeline portions are
replaced. Closing an unsaved tab releases its unused webcam uploads; save first.
On an existing server from before this change, save your take, run **start** once
to load the new backend, then refresh the studio.

Recording uses mono PCM at 48 kHz. Paused wall-clock time adds no audio. Active
audio defines the natural take clock. Timed-guide unrecorded portions are silence,
reflected in the coverage and gap measurements.
Use headphones and a quiet room. Record near the mic at a stable distance.
Avoid red peaks. Automatic browser gain, echo cancellation and noise suppression
are disabled to keep the voice suitable for finishing.

Natural takes store an audio-to-animation timeline and can outlast the template.
The saved session must still match its original script revision. Keep **Refine
final timing with Whisper** checked to align final reveals to independent word
timestamps when preparing the package. Put `OPENROUTER_API_KEY` in `.env`; the
publishing window shows transcription and export progress. Poor matching or
missing word timestamps retain live markers for review. Narration speed stays
unchanged; final chapter links and captions follow the recorded voice.

Fixed timed-guide recording needs rehearsal. Edit cue durations and render again
if its narration does not fit. Recognized earlier timed takes can import
unchanged chapters. Preview quality changes do not alter either take clock.

The recording preview is 1280 x 720 at 30 fps. The final master is 3840 x 2160
at 60 fps. Webcam and microphone capture are independent of preview resolution.
Render files live under outputs/1.1/renders/<plan hash> with unique filenames;
small JSON pointers choose the current preview and master. Re-rendering never
overwrites a video already open in a studio. Full renders use up to four
isolated chapter processes and join their matching video streams without
re-encoding. Each chapter fades out before the next chapter fades in.

This simple episode lasts 8:24. Five to seven minutes is the minimum range for
simple episodes, with no upper time limit. Advanced topics may take an hour.
Readability takes priority over fitting several languages on one screen: code
uses short, large pages with timed reveals and restrained tilted-card drops.
The Base64 reference shows all 64 indices, six-bit values and characters, then
larger close-ups for mobile viewing. Its official source is RFC 4648, section 4,
Table 1: https://www.rfc-editor.org/info/rfc4648/ .

## Transparent webcam with NVIDIA Broadcast

Use **NVIDIA Broadcast > Camera > Replace**, then select the supplied
[solid green 4K PNG](../manimext/studio/background-green.png). Enable Auto Frame
and set the highest real resolution your camera supports in Broadcast itself.
Broadcast's resolution setting determines its virtual camera's source quality;
a larger requested browser mode cannot recover additional sensor detail.
[NVIDIA's setup guide](https://www.nvidia.com/en-us/geforce/guides/broadcast-app-setup-guide/)
describes camera selection and resolution control.

In the studio select **Automatic: NVIDIA Broadcast** or its named camera,
then **Transparent / green replacement**. Click **Test camera** to inspect the
cutout over the film before recording. This requests only camera access; it
records neither camera video nor microphone audio. Close the test to release
the camera. **Refresh cameras** updates the list after starting Broadcast.
Named devices appear after browser camera permission is granted. Automatic
selection fails visibly if Broadcast is missing; it does not silently record
your unprocessed apartment view.

Use the [solid blue 4K PNG](../manimext/studio/background-blue.png) and the
matching blue option if you are wearing green. Both images are ordinary RGB
PNG files, exactly 3840 x 2160, with no alpha, gradients or compression
artifacts. The artificial replacement color is removed by the studio; no
physical green screen is required. Avoid wearing the selected key color.
Choose **Opaque webcam** only when you want the entire camera rectangle.

Broadcast **Remove** does not guarantee alpha survives an ordinary virtual
camera, browser capture and WebM recording chain. A black replacement contains
no reliable indication of which black pixels are background rather than dark
hair or clothing. This workflow therefore keys an explicit green or blue
replacement instead of guessing from black.

Live preview and recorded-take preview use an alpha canvas, with no opaque
background or rectangular border around the cutout. GPU keying processes only
the small displayed overlay; a reduced canvas fallback works without WebGL.
Capture stays at the negotiated source resolution. Saved WebMs retain the
replacement color and each camera segment stores its color, tolerance, edge
softness and spill reduction. FFmpeg creates the alpha matte from that original
footage before resizing and compositing over the 4K animation. The finished
YouTube video is opaque because the presenter and animation are already
composited together; it has no green or black webcam box.

The edge sliders adjust every keyed segment in the current take while retaining
each segment's original green or blue color. Stop recording before adjusting
them, inspect **Play take preview**, and save the WAV/session again. Retakes can
use different colors without changing older segments. Legacy segments without
matte metadata stay opaque. Old black-background footage cannot be cleanly
recovered by selecting green; rerecord those chapters with Replace.

OBS is optional for separate live mixing or a different recording workflow.
Its Windows virtual-camera output uses formats without an alpha channel
([upstream source](https://github.com/obsproject/obs-studio/blob/master/plugins/win-dshow/virtualcam-module/virtualcam-filter.cpp)).
Passing another isolated cutout through OBS Virtual Camera therefore does not
by itself fix transparency here. The studio already composes live preview and
the exporter composes the full-quality master.

Verification: node tests/camera-matte.test.mjs exercises preview pixels,
black-detail preservation, green/blue feathering, source selection and failure
handling. python scripts/verify_transparency.py makes synthetic 1080p camera
clips and runs the actual 4K delivery pipeline, checking transparent regions,
black/red foreground, missing-camera gaps, audio and captions.

## Manual transcription and pronunciation review

Recommended: **Azure Speech Pronunciation Assessment**, using its browser tool.
It evaluates pronunciation against your reference text, with accuracy and
fluency feedback and word/phoneme detail. This is more appropriate for your
enunciation goal than treating a transcription model's guesses as a guarantee.

- Portal: https://ai.azure.com (Pronunciation assessment)
- Manual portal guide:
  https://learn.microsoft.com/en-us/azure/ai-services/speech-service/pronunciation-assessment-tool
- Assessment details and limitations:
  https://learn.microsoft.com/en-us/azure/ai-services/speech-service/how-to-pronunciation-assessment

Use the Reading assessment in Microsoft Foundry with your own reference text
and recorded audio. Sign in and configure the Speech resource requested by the
portal; no service key belongs in this repository. No audio is uploaded by our
tool. Check current charges in your Azure account; prosody can carry an additional
charge. Technical terms and a speaker's accent need human judgment. Listen for
clear meaning and natural delivery.

Create service-friendly per-chapter PCM16, 16 kHz WAVs and reference text:

    python scripts/film.py review-pack 1.1 --take outputs/1.1/takes/YOUR_TAKE.wav

Upload a chapter WAV and paste its matching reference text into the portal's
reading assessment. Inspect low-scoring technical words and listen to the
audio. Rerecord any unclear delivery. The file and script pairs remain local
until you choose to upload them.

For a whole-film transcript, use [Subtitle Edit's local speech-to-text workflow](
https://subtitleedit.github.io/subtitleedit/features/speech-to-text.html).
The review pack includes review.mp4 with the animation and your actual narration.
Open it in Subtitle Edit, choose Video > Speech to text, choose a local Whisper
engine and English, then transcribe. Local engines need their model downloaded
on first use; they do not require an API key. Correct technical terms and timings
by listening and save as SRT. This provides timed captions without a Codex
integration. Pronunciation assessment remains the separate Azure step above.
Plain text can be reviewed but cannot serve as captions:

    python scripts/film.py review 1.1 --take outputs/1.1/takes/YOUR_TAKE.wav --transcript actual.srt

The comparison report flags insertions, omissions and changed words by chapter.
It is a listening aid. Different wording may be perfectly clear; matching words
do not prove clear pronunciation. The written plan is never used to manufacture
a purported transcript. Script-derived captions are labeled separately and use estimated timings.

Codex/ChatGPT OAuth is not a transcription credential: OpenAI's [documented ChatGPT token-sharing limitations](https://developers.openai.com/siwc/token-sharing-open-source/preview-limitations) explicitly exclude the transcription API. OpenAI API transcription requires a separate API key; this studio does not request one or upload audio. For manual verification without an API key, install Subtitle Edit and download its local Whisper model once. For pronunciation scoring against the script, configure the Azure Speech resource described above.

## After Save WAV + session

Click **Prepare YouTube package** after saving or loading a take. It opens the publishing window on the same studio server at port 8765. The studio remembers the latest saved take after a refresh. Loaded audio is matched to its saved server session by hash and camera settings; imported or edited takes must be saved before export.

The window starts the export and receives actual FFmpeg progress over SSE. Reopening it reconnects to the same job. One export runs at a time. Stop export terminates the owned encoding process; restarting the studio also cancels its jobs and child processes before replacing the server. Completed packages can be reused without encoding the entire video again.

While the MP4 is preparing, pose using the NVIDIA Broadcast camera. Capture immediately or after a three-second countdown. Capture uses a native-resolution still; the reduced preview does not limit its quality. Background removal happens in a browser worker. The unmirrored native PNG and placement are retained locally; Mirror controls the final thumbnail orientation.

Drag the camera body to move, and any of its four corners to resize while keeping 16:9. Arrow keys nudge; Shift increases the step; plus/minus resize. The plan's bottom-left and bottom-right presets maximize the portrait within the lower corner while protecting the title, byte cards and language footer. Capture and placement changes save automatically, independently of the video job. A saved pose survives reopening the window. Download the MP4, thumbnail and English SRT, then copy title, description, tags and pinned comment directly from the window.

The exporter uses the existing 3840 x 2160 master. If it is missing, render it once with `python scripts/film.py render 1.1 --quality high`. There is no need to rerender the animation for a new narration take.

A portable terminal alternative remains available:

    python scripts/film.py deliver 1.1
    .\scripts\film.cmd deliver 1.1
    python scripts/film.py deliver 1.1 --take outputs/1.1/takes/YOUR_TAKE.wav

The resulting folder is outputs/1.1/deliveries/YOUR_TAKE/. Open UPLOAD.html.
It links the finished MP4 and 4K thumbnail, provides copy buttons for the title,
description with chapters, tags and pinned comment, and lists the plan's upload
settings. Plain text files and upload-fields.json contain the same exact fields.
Different takes have separate folders.

The video uses high-quality H.264 variable bitrate, AAC 192 kb/s at 48 kHz,
and fast-start playback. Automatic encoding uses NVIDIA NVENC when a real probe
succeeds, with quality 18 and preset p7. Otherwise it uses libx264 CRF 18 and
preset slow. Use --encoder libx264 for the slower software alternative, or
--encoder h264_nvenc to require NVIDIA. Camera segments are processed sequentially;
only the animation and one webcam segment are decoded at once. Camera gaps and
retake source offsets survive, and the full master frame count is retained.
Your 1080p webcam is keyed at source resolution and downscaled into the corner
of the 4K animation. The recording preview's resolution does not limit export.

Audio uses measured two-pass loudness normalization targeting -16 LUFS and
-1.5 dBTP. The exporter verifies the plan, take and camera hashes, recording
coverage and durations before encoding. The delivery report records provenance,
measurements, encoder and output video hash.

The package generates English SRT from the teleprompter narration, with estimated word-paced timings within each chapter. The same captions are embedded as a soft subtitle track in the MP4. These are script captions, not speech recognition or a pronunciation assessment. Listen against the recording and correct wording or timing before public release.

A real, reviewed transcription can replace them in a separate delivery folder:

    python scripts/film.py deliver 1.1 --take outputs/1.1/takes/YOUR_TAKE.wav --captions actual.srt

The lower-level export command remains available with optional --captions.
It produces only the MP4 and delivery report in outputs/1.1 rather than a full
take-specific upload package.

Upload the MP4 through YouTube Studio and keep visibility Private while reviewing.
Use the thumbnail and paste-ready fields from UPLOAD.html. Wait for 2160p
processing, check phone-size text and camera edges, listen with headphones, and
check captions. Commit and push the new source paths before making their GitHub
links public. YouTube uploading and publishing remain manual.

Official YouTube guidance:
[upload fields](https://support.google.com/youtube/answer/57407?hl=en),
[encoding](https://support.google.com/youtube/answer/1722171?hl=en), and
[thumbnails](https://support.google.com/youtube/answer/72431?hl=en).
The current thumbnail recommendation is 3840 x 2160. Our PNG also stays below
the 2 MB mobile upload limit. File-size limits differ on desktop.

## Fresh machines and upgrades

Requirements: Python 3.11+, .NET 10 SDK, Git, Node (audio tests), Elan/Lean and a
LaTeX distribution with latex and dvisvgm. Run python scripts/setup.py to initialize the
pinned submodule and Python environment. It does not install global programs.
Install MiKTeX/TeX Live yourself, or use the portable instructions below.

Manim 0.21.0 is pinned as vendor/manim at upstream commit
861cd484 (release v0.21.0). Installation is editable; extensions live in
manimext, so no installed upstream files need patches. The previous fork-based
renderer remains in VideoPlan/legacy/manim_2019.py for reference.

For a Manim update: select the upstream release in the submodule, update the
version constraint in pyproject.toml, install it, run python scripts/check.py, render
the code/LaTeX smoke scene, and inspect chapter frames. Any compatibility repair
belongs in manimext. Commit the new submodule pointer with the wrapper changes.

Portable LaTeX for this checkout lives under .tools/tex/TinyTeX. The CLI finds
its bin/windows directory without changing global PATH. The official archive is
https://github.com/rstudio/tinytex-releases/releases/download/v2026.10/TinyTeX-v2026.10.zip .
Extract that archive under .tools/tex; if using a smaller TinyTeX distribution,
install standalone, preview, dvisvgm, amsmath, amsfonts and babel-english.
The upstream Windows installation guide is https://yihui.org/tinytex/ .

Run all reviewed checks with python scripts/check.py. The Lean proof checks the
mathematical model, including nibble reconstruction, sextet bounds, lossless
block reconstruction, one/two-byte tails and the official full conversion.
It does not claim verified extraction to Python or C#.

## Subsequent challenges

Extract one challenge at a time into Python/SetN/SolutionN_M.py,
CSharp/SetN/SolutionN_M.cs, lean/SolutionN_M.lean and VideoPlan/VideoN_M.py.
Keep existing sets in Legacy until reviewed. Use shared byte primitives where
they clarify the solution. For adversarial challenges, put Alice, Bob, the
channel/oracle and the attacker in separate classes with explicit state and
access limits. Challenge 1 has no participants to simulate.

For research-heavy attacks, keep primary-paper references and errata in the
episode's plan, reproduce the attack, distinguish the original algorithm from
later improvements, and prove the invariants used by the implementation.
Review mathematical claims, executable code, visual details, narration clarity,
captions and metadata before treating an episode as publishable.

## Pacing and webcam

The teleprompter has a horizontal progress bar for the current cue, elapsed cue
time, and estimated read coloring. Teal advances through the words in proportion
to the cue time; this is a pacing guide, not live recognition. Space pauses all
three together. Follow script scrolls to the estimated current word and can be
disabled for manual scrolling.

Webcam is on by default. Device permission is requested when you click Record,
not during preview. Turn Webcam off for audio-only recording and export. Choose
either lower corner; the film reserves that band so code and equations remain
clear. The live preview is mirrored for comfort; saved-take playback and the final
camera use the natural, unmirrored image.
Browser and device capture latency still needs a listening and lip-sync review
on the first real take.

The browser requests the largest native camera mode, then requests the maximum
width and height reported by the selected track. The actual negotiated resolution
and frame rate appear in the studio and saved session. A 1080p camera is suitable
for the small overlay on a 4K film. Capture uses a resolution-dependent bitrate;
preview display size does not reduce recording resolution.

Continuous footage is split into 20-second WebMs and uploaded locally in the
background, keeping camera memory bounded during long episodes. Saving the take
writes the clip filenames, SHA-256 hashes, timestamps and retake offsets into the
JSON session. Keep all camera WebMs beside the WAV and JSON, including when you
load a take to continue it. Rerecord this chapter trims old camera intervals as
well as clearing narration. Final export composites these intervals automatically
and adds a thin teal border. Turning Webcam off before saving disables the whole
camera overlay in that session.

## Tools on this machine

config.local.json selects Gregory's FFmpeg 9.0.2 installation. It is ignored by
Git. Other machines can configure their own executable using that file or the
MANIMEXT_FFMPEG environment variable. MANIMEXT_LATEX, or the latex entry in
config.local.json, selects latex.exe; PATH and usual MiKTeX installations are
checked before the local TinyTeX fallback. The fallback currently renders correctly;
MiKTeX has not yet been located on this runner.

Python and C# library solutions each occupy the main width. Runnable Python,
C# and Lean programs reveal in reading order; terminal results come from actual
executions with matching source hashes. All displayed source is extracted from the
real solution files, so the video and implementations stay in agreement.

Generate the matching thumbnail with `python -m manimext thumbnail 1.1`.
The output is `outputs/1.1/YouTube1_1-thumbnail.png`.
The exporter was exercised with synthetic color-changing camera footage, PCM audio,
and SRT captions; `python -m scripts.verify_delivery` repeats that check locally.


## A reusable renderer, independent video plans

`manimext` contains timing, styled source/LaTeX panels, recording, camera
composition and publishing. Challenge-specific scenes live beside their plans:
`VideoPlan/Scenes1_1.py` and `VideoPlan/Scenes1_2.py`. The original animation
is a project reference under `VideoPlan/legacy`. The reusable `ScriptedScene`
base provides frame-aligned timing, page transitions, tilted source-card entrances,
progressive reveals and source-hash-verified terminal output. It never imports
a Cryptopals solution or scene.

The CLI accepts either the project shorthand or any explicit plan Python file:

```text
python -m manimext execute 1.2
python -m manimext render 1.2 --quality low
python -m manimext render 1.2 --quality high
python -m manimext thumbnail 1.2
python -m manimext studio path/to/MyVideoPlan.py
```

An external plan defines `PLAN: VideoPlan`, its `workspace`, `source_file`,
scene class, cues, metadata and optional terminal `programs`. Program commands
support `{python}` and `{workspace}`. Their expected stdout and hashed source
files are declared by the plan. No C#, Python or Lean runner is hardcoded in
`manimext`. Each source-backed terminal render requires `execute` after source
changes. Project checks build Lean and capture all three languages for both
episodes automatically.

Set `artifact_stem` to choose delivery names. Publishing, private download
routes and both browser pages obtain MP4/SRT/source-thumbnail names from the
plan's `artifacts` configuration; no challenge-1 filename is embedded in them.
Studio branding and reference links also come from the plan. Machine tool
configuration uses `config.local.json` in the current workspace or
`MANIMEXT_FFMPEG` / `MANIMEXT_LATEX`. The previous environment-variable names
remain migration aliases. Launch ownership is identified as `manimext-studio`;
the previous identity is accepted only to stop an older instance cleanly.

The [challenge 2 notes](CHALLENGE1_2.md) map the original bitwise material to
its new chapters and document corrected formulas with tested counterexamples.

Episode 1.1 was archived around take `20261005T172615Z-ad755530`. Its final
delivery, original WAV/session, all 26 referenced webcam clips, and the
matching preview/master remain. `outputs/1.1/archive-inventory.json` records
the preserved paths and removed intermediates. The uploaded MP4 was hashed
before and after cleanup and was unchanged.

The extension also has its own `manimext/pyproject.toml` and package README.
It builds as `manimext-studio` without any solution or video-plan modules;
`python -m pip install ./manimext` installs that standalone package.
