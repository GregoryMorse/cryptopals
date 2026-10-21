"""Shared, shell-independent helpers for the repository's command scripts."""

import os
import subprocess
import sys
import xml.etree.ElementTree as ET
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def venv_python():
    executable = "Scripts/python.exe" if os.name == "nt" else "bin/python"
    return ROOT / ".venv" / executable


def python():
    local = venv_python()
    return local if local.is_file() else Path(sys.executable)


def tool_environment():
    env = os.environ.copy()
    env["DOTNET_CLI_HOME"] = str(ROOT / ".tools" / "dotnet")
    env["DOTNET_CLI_TELEMETRY_OPTOUT"] = "1"
    env["ELAN_HOME"] = str(ROOT / ".tools" / "elan")
    directories = [ROOT / ".tools" / "elan" / "bin", Path.home() / ".elan" / "bin"]
    env["PATH"] = os.pathsep.join(
        [str(path) for path in directories if path.is_dir()] + [env.get("PATH", "")]
    )
    return env


def run(command, *, cwd=ROOT, env=None):
    subprocess.run([str(part) for part in command], cwd=cwd, env=env, check=True)


def modern_csharp_sources():
    """All modern sources, with a separate harness supplying the entry point."""
    return sorted(
        path
        for path in (ROOT / "CSharp").rglob("*.cs")
        if not {"Legacy", "obj", "bin"}.intersection(
            path.relative_to(ROOT / "CSharp").parts
        )
        and path != ROOT / "CSharp/Program.cs"
    )


def build_csharp_harness(name, program):
    """Strict isolated build, preserving the main runner and live validations."""
    if not name.replace("-", "_").isidentifier():
        raise ValueError("invalid harness name")
    folder = ROOT / "outputs/research" / name
    folder.mkdir(parents=True, exist_ok=True)
    project = ET.Element("Project", Sdk="Microsoft.NET.Sdk")
    properties = ET.SubElement(project, "PropertyGroup")
    for key, value in {
        "OutputType": "Exe",
        "TargetFramework": "net10.0",
        "ImplicitUsings": "enable",
        "Nullable": "enable",
        "TreatWarningsAsErrors": "true",
        "EnableDefaultCompileItems": "false",
    }.items():
        ET.SubElement(properties, key).text = value
    items = ET.SubElement(project, "ItemGroup")
    ET.SubElement(items, "Compile", Include="Program.cs")
    for path in modern_csharp_sources():
        ET.SubElement(items, "Compile", Include=str(path))
    ET.SubElement(items, "FrameworkReference", Include="Microsoft.AspNetCore.App")
    project_path = folder / "Harness.csproj"
    ET.ElementTree(project).write(project_path, encoding="utf-8")
    (folder / "Program.cs").write_text(program, encoding="utf-8")
    environment = tool_environment()
    environment["APPDATA"] = str(folder / "appdata")
    Path(environment["APPDATA"]).mkdir(exist_ok=True)
    for command in (
        [
            "dotnet",
            "restore",
            str(project_path),
            "--configfile",
            str(ROOT / "CSharp/NuGet.Config"),
        ],
        ["dotnet", "build", "--no-restore", str(project_path)],
    ):
        result = subprocess.run(
            command, cwd=ROOT, env=environment, capture_output=True, text=True
        )
        if result.returncode:
            raise RuntimeError(result.stdout + result.stderr)
    return folder / "bin/Debug/net10.0/Harness.dll", environment


def entrypoint(main):
    try:
        main()
    except subprocess.CalledProcessError as error:
        code = error.returncode
        raise SystemExit(code if code >= 0 else 128 - code) from None
    except FileNotFoundError as error:
        print(f"Required program or file not found: {error.filename}", file=sys.stderr)
        raise SystemExit(1) from None
    except KeyboardInterrupt:
        raise SystemExit(130) from None
