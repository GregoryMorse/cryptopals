"""Run the reviewed Python, studio, C#, and Lean checks on any platform."""

import argparse

from _common import ROOT, entrypoint, python, run, tool_environment


def main():
    argparse.ArgumentParser(description=__doc__).parse_args()
    env = tool_environment()
    commands = [
        [python(), "-m", "pytest"],
        [python(), "-m", "Python", "--all"],
        [python(), "-m", "ruff", "check", "."],
        [python(), "-m", "ruff", "format", "--check", "."],
        ["node", "tests/timeline.test.mjs"],
        ["node", "tests/studio.test.mjs"],
        ["node", "tests/studio-recording.test.mjs"],
        ["node", "tests/camera-matte.test.mjs"],
        ["node", "tests/thumbnail-placement.test.mjs"],
        ["node", "tests/transcription.test.mjs"],
        ["node", "tests/speech.test.mjs"],
        ["node", "tests/routing.test.mjs"],
        ["node", "--test", "tests/retakes.test.mjs"],
        [
            "dotnet",
            "restore",
            "CSharp/Cryptopals.Education.csproj",
            "--configfile",
            "CSharp/NuGet.Config",
        ],
        ["dotnet", "run", "--project", "CSharp", "--no-restore", "--", "--test"],
    ]
    for command in commands:
        run(command, env=env)
    run([python(), "scripts/cache_rc4_empirical.py"], env=env)
    run([python(), "scripts/cache_rc4_qualified.py"], env=env)
    run([python(), "scripts/check_rc4_host_routes.py"], env=env)
    run([python(), "scripts/check_rc4_qualified_routes.py"], env=env)
    run([python(), "scripts/check_timing32_trace.py"], env=env)
    run([python(), "scripts/check_timing32_blocks.py"], env=env)
    run([python(), "scripts/check_timing32_shuffle.py"], env=env)
    run([python(), "scripts/check_schoof_retry_work.py"], env=env)
    run([python(), "scripts/check_schoof_integer_work.py"], env=env)
    run([python(), "scripts/check_schoof_two_work.py"], env=env)
    run([python(), "scripts/check_schoof_fresh_prime_work.py"], env=env)
    run([python(), "scripts/check_schoof_counter_boundary_work.py"], env=env)
    run([python(), "scripts/check_sea_series_arithmetic.py"], env=env)
    run([python(), "scripts/check_sea_series_loops.py"], env=env)
    run([python(), "scripts/check_sea_series_division.py"], env=env)
    run([python(), "scripts/check_sea_eta_seeds.py"], env=env)
    run([python(), "scripts/check_sea_eta_power_sums.py"], env=env)
    run([python(), "scripts/check_sea_eta_newton_kernels.py"], env=env)
    run([python(), "scripts/check_sea_eta_extraction.py"], env=env)
    run([python(), "scripts/check_sea_eta_newton_work.py"], env=env)
    run([python(), "scripts/check_sea_eta_newton_composition.py"], env=env)
    run([python(), "scripts/check_sea_eta_generator.py"], env=env)
    run([python(), "scripts/check_sea_elkies_partials.py"], env=env)
    run([python(), "scripts/check_sea_field_tangents.py"], env=env)
    run([python(), "scripts/check_sea_quotient_arithmetic.py"], env=env)
    run([python(), "scripts/check_sea_sparse_partials.py"], env=env)
    run([python(), "scripts/check_sea_target_programs.py"], env=env)
    run([python(), "scripts/check_sea_regular_targets.py"], env=env)
    run([python(), "scripts/check_sea_classic_scalars.py"], env=env)
    run([python(), "scripts/check_sea_modular_roots.py"], env=env)
    run([python(), "scripts/check_proofs.py"], env=env)
    run(
        ["lake", "env", "lean", "--run", "Runner.lean", "--all"],
        cwd=ROOT / "lean",
        env=env,
    )
    for episode in ("1.1", "1.2"):
        run([python(), "-m", "manimext", "execute", episode], env=env)


if __name__ == "__main__":
    entrypoint(main)
