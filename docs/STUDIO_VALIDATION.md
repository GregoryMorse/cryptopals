# Independent studio validation

The recording and publishing tools passed the checks below on 2026-12-22 at commit `df34bdd127fc90207700f0fdaf308738704296e7`. The [machine report](benchmarks/studio-validation.json) records the source hashes, test names, versions and package identity.

| Check | Result |
| --- | --- |
| Python studio tests | 91 passed, zero failures, errors or skips across ten files |
| JavaScript tests | 29 entries passed across nine files, zero failures, cancellations or skips |
| Ruff lint | Passed for the studio, four launch/verification scripts and ten Python test files |
| Ruff formatting | 41 files already formatted |
| Standalone wheel | Built successfully with 26 Python modules and 25 assets |
| Wheel integrity | Module and asset bytes matched the source snapshot. All declared RECORD hashes matched. |
| Separate workspace | Imported the built wheel and ran CLI help, generic program execution and metadata export with Python site initialization disabled |

The Python checks exercised real FFmpeg media processing, including synthetic 4K exports with and without webcam footage, preview playback, caption timing, audio review and thumbnail composition. They also checked local server authentication, switching plans, retake cleanup and replacing studio processes. Transcription tests used fake service responses.

The JavaScript checks covered speech progress, reconnecting recognition, continuing a take, keeping microphone capture open while the film pauses, camera composition, thumbnail placement and failure recovery. These checks use Node and browser stubs.

## Standalone package

The source snapshot came from the tracked `manimext/` files. The wheel contained every Python module and every declared studio asset. It contained no episode plans or challenge implementations.

The wheel was unpacked into a temporary directory. From a separate workspace, a Python process with `-S` imported that copy and executed a generic demo program. The resulting output, script and publication metadata matched the demo plan. CLI help included start, stop, execute, render and delivery commands.

The tested wheel was `manimext_studio-0.1.0-py3-none-any.whl`, with SHA-256 `63b4004f535b0a77a4291785532513b182fb99a7fce21f676ef593372d547ee9`. Its source hashes are retained in the report. Wheel ZIP timestamps can change that hash on a rebuild.

## Environment and limits

Python 3.14.5 used the installed project packages, including PyAV 19.0.1, Pillow 12.3.0 and pytest 9.1.1. FFmpeg reported version 9.0.2. The JavaScript checks used Node v26.13.0. Ruff was 0.16.10.

The first Python attempt stopped during collection because the default interpreter could not import project-local PyAV. The successful run supplied the existing project package directory on PYTHONPATH. No packages were downloaded or installed.

No physical webcam or microphone, live speech provider, YouTube upload, LaTeX renderer or Manim scene render was tested. The wheel check verifies packaging and the generic CLI path. The Python and JavaScript tests establish the behavior covered by their fixtures.

The broader release checks in F22–F28 remain open. This report supplies independent studio evidence for F27. It does not certify challenge results or complete the frozen-source native checks.

## Retained evidence

The report retains the checked source identities, all Python test names, JavaScript test paths and totals, dependency versions and wheel hash. The temporary source copies, synthetic media, unpacked wheel, demo workspace and raw test reports were removed after validation. The tests used their own temporary directories and disposable local server processes.
