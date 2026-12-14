"""Build a source-only Docker ZIP with an explicit file allowlist."""

import argparse
from pathlib import Path
from zipfile import ZIP_DEFLATED, ZipFile

ROOT = Path(__file__).resolve().parents[1]
TEMPLATE = "webdeob-standalone"
TEMPLATE_FILES = {
    "compose.yaml": "compose.yaml",
    "compose.pull.yaml": "compose.pull.yaml",
    ".env.example": ".env.example",
    "Dockerfile": "Dockerfile",
    "Dockerfile.mcp": "Dockerfile.mcp",
    "mcp_server.py": "mcp/server.py",
    "README.md": "README.md",
    "requirements.txt": "requirements.txt",
    "main.py": "app/main.py",
    "main.tsx": "web/src/main.tsx",
    "index.html": "web/index.html",
}
API_FILES = (
    "__init__.py", "config.py", "db.py", "web_browser_sources.py", "web_capture.py", "web_endpoints.py",
    "web_environment.py", "web_models.py", "routes/__init__.py", "routes/webdeob.py",
)
WEB_FILES = (
    "package.json", "tsconfig.json", "src/styles.css", "src/webRuntime.ts",
    "src/components/WebDeObPage.tsx",
)
RECORDER_FILES = ("manifest.json", "dashboard.js", "recorder.js", "network.js", "details.js", "sources.js")


def package(destination: Path):
    source_files = {f"{TEMPLATE}/{source}": name for source, name in TEMPLATE_FILES.items()}
    source_files.update({f"api/app/{name}": f"app/{name}" for name in API_FILES})
    source_files.update({f"web/{name}": f"web/{name}" for name in WEB_FILES})
    source_files.update({f"webdeob-recorder/{name}": f"webdeob-recorder/{name}" for name in RECORDER_FILES})
    source_files.update({
        "mcp-server/webdeob_tools.py": "mcp/webdeob_tools.py",
        "mcp-server/requirements.txt": "mcp/requirements.txt",
    })
    destination.parent.mkdir(parents=True, exist_ok=True)
    with ZipFile(destination, "w", compression=ZIP_DEFLATED) as archive:
        for source, target in source_files.items():
            archive.write(ROOT / source, f"WebDeOb/{target}")
    print(destination)


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("output", type=Path, help="Path for the generated ZIP")
    package(cli.parse_args().output.expanduser().resolve())
