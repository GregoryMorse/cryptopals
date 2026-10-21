"""Start/stop the studio and produce films from workspace video plans."""

import argparse
import importlib.metadata
import shutil
from pathlib import Path

from manimext.plan import ROOT, load_plan
from manimext.production import (
    current_video,
    export_plan,
    ffmpeg,
    finish,
    make_review_pack,
    output_dir,
    render,
    tool_environment,
)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("doctor")
    stop = commands.add_parser("stop", help="Stop this workspace's studio on port 8765")
    stop.add_argument("--workspace", type=Path, default=ROOT)
    for name in ("start", "studio"):
        start = commands.add_parser(
            name, help="Start or restart the studio and choose plans in the browser"
        )
        start.add_argument(
            "episode", nargs="?", help="Optional initial plan file or episode"
        )
        start.add_argument("--workspace", type=Path)
        start.add_argument("--video", type=Path)
        start.add_argument("--no-browser", action="store_true")
    for name in (
        "plan",
        "execute",
        "thumbnail",
        "render",
        "review-pack",
        "review",
        "export",
        "deliver",
        "transcribe",
    ):
        command = commands.add_parser(name)
        command.add_argument(
            "episode", help="Plan .py file or set.challenge, such as 1.2"
        )
        if name == "render":
            command.add_argument("--quality", choices=["low", "high"], default="low")
            command.add_argument("--cue")
        if name in ("review-pack", "review", "export"):
            command.add_argument("--take", type=Path, required=True)
        if name == "review":
            command.add_argument("--transcript", type=Path, required=True)
        if name in ("deliver", "transcribe"):
            command.add_argument(
                "--take",
                type=Path,
                help="Defaults to the latest saved take for this plan",
            )
        if name in ("export", "deliver"):
            command.add_argument("--video", type=Path)
            command.add_argument(
                "--captions", type=Path, help="Reviewed actual English SRT; optional"
            )
            command.add_argument(
                "--encoder", choices=["auto", "libx264", "h264_nvenc"], default="auto"
            )
            command.add_argument(
                "--allow-gaps",
                action="store_true",
                help="Allow deliberate unrecorded silence",
            )
    args = parser.parse_args()
    try:
        if args.command == "doctor":
            env = tool_environment()
            print("Repository:", ROOT)
            print("Manim:", importlib.metadata.version("manim"))
            print("FFmpeg:", ffmpeg())
            for tool in ("latex", "dvisvgm"):
                value = shutil.which(tool, path=env["PATH"])
                print(tool + ":", value or "MISSING")
                if not value:
                    raise ValueError("Install LaTeX and dvisvgm, then rerun doctor")
            return
        if args.command == "stop":
            from manimext.studio_process import launch_lock, stop_running_studio

            workspace = args.workspace.resolve()
            with launch_lock(workspace):
                stopped = stop_running_studio(workspace=workspace)
            print("Studio stopped." if stopped else "Studio is already stopped.")
            return
        if args.command in {"start", "studio"}:
            from manimext.library import serve_library

            workspace = args.workspace.resolve() if args.workspace else ROOT
            initial = args.episode
            if initial and Path(initial).suffix == ".py":
                initial = str(Path(initial).resolve())
                if not args.workspace:
                    workspace = load_plan(initial).root
            if args.video and not initial:
                raise ValueError("--video requires an initial video plan")
            serve_library(workspace, initial, args.video, not args.no_browser)
            return
        plan = load_plan(args.episode)
        folder = output_dir(plan)
        if args.command == "plan":
            print(export_plan(plan))
        elif args.command == "execute":
            from manimext.executions import capture_programs

            capture_programs(plan)
            print(f"{plan.episode}: all terminal programs verified")
        elif args.command == "thumbnail":
            from manimext.production import render_thumbnail

            print(render_thumbnail(plan))
        elif args.command == "render":
            print(render(plan, args.quality, args.cue))
        elif args.command == "review-pack":
            print(make_review_pack(plan, args.take.resolve()))
        elif args.command == "review":
            from manimext.transcript import review_transcript

            target = folder / "transcript-review.json"
            review_transcript(
                plan, args.transcript.resolve(), args.take.resolve(), target
            )
            print(target)
        elif args.command == "export":
            print(
                finish(
                    plan,
                    (args.video or current_video(plan, "film")).resolve(),
                    args.take.resolve(),
                    args.captions.resolve() if args.captions else None,
                    args.allow_gaps,
                    encoder=args.encoder,
                )
            )
        elif args.command == "transcribe":
            from manimext.publishing import DeliveryJobs

            manager = DeliveryJobs(plan, folder)
            name = args.take.stem if args.take else manager.latest()
            if not name:
                raise ValueError("Save WAV + session first, or specify --take")
            if (
                args.take
                and args.take.resolve()
                != (folder / "takes" / (name + ".wav")).resolve()
            ):
                raise ValueError(
                    "--take must be a saved WAV in this plan's takes directory"
                )
            try:
                quote = manager.transcription.quote()
                if quote["available"]:
                    print(
                        "Current estimate: $"
                        + format(quote["minimum_usd"], ".6f")
                        + " to $"
                        + format(quote["maximum_usd"], ".6f")
                        + " (not a price ceiling)"
                    )
                else:
                    print(quote["note"])
                state = manager.transcription.start(name)
                job = manager.transcription.job(name)
                while True:
                    print(f"{state['percent']:.1f}%: {state['message']}", flush=True)
                    if state["status"] in {"ready", "error", "cancelled"}:
                        break
                    state = job.snapshot(state["version"])
                if state["status"] != "ready":
                    raise ValueError(state["message"])
                print(
                    manager.transcription.destination(name) / "transcript-review.json"
                )
            except KeyboardInterrupt:
                manager.transcription.cancel(name)
                print("Stopped; a submitted request may still be billed.")
            finally:
                manager.close()
        elif args.command == "deliver":
            from manimext.delivery import deliver

            deliver(
                plan,
                args.take,
                args.captions,
                args.video,
                args.allow_gaps,
                args.encoder,
            )
    except (ValueError, FileNotFoundError) as error:
        parser.exit(2, f"{error}\n")
