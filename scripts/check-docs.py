"""Check repository links and README version labels using only the standard library."""
from pathlib import Path
import re
from urllib.parse import unquote, urlsplit

ROOT = Path(__file__).resolve().parents[1]
readme = (ROOT / "README.md").read_text()
problems = []
pages = [*ROOT.glob("*.md")]
for directory in ("docs", "formal", "spec", "tools", ".github"):
    pages.extend((ROOT / directory).rglob("*.md"))
for name in pages:
    content = name.read_text()
    links = re.findall(r"\]\(([^ )]+)", content)
    links += re.findall(r'(?:href|src)="([^"]+)"', content)
    for link in links:
        url = urlsplit(link)
        if url.scheme or not url.path:
            continue
        target = (name.parent / unquote(url.path)).resolve()
        if not target.is_relative_to(ROOT) or not target.exists():
            problems.append(f"{name.relative_to(ROOT)} links to missing file {link}")
zig = (ROOT / ".zig-version").read_text().strip()
header = (ROOT / "include/rural.h").read_text()
abi = ".".join(re.search(rf"#define RURAL_ABI_{key} (\d+)", header)[1]
               for key in ("MAJOR", "MINOR"))
version = (ROOT / "VERSION").read_text().strip()
for value, source, label in [
    (f"Zig {zig}", readme, "compiler"),
    (f"C ABI: {abi}", readme, "example output"),
    (f"C_ABI-{abi}-", readme, "C ABI badge"),
    (f"Zig-{zig}-", readme, "Zig badge"),
    (f"## {version} ", (ROOT / "CHANGELOG.md").read_text(), "changelog"),
    (f'.version = "{version}"', (ROOT / "build.zig.zon").read_text(), "package"),
]:
    if value not in source:
        problems.append(f"Check {label}, expected {value}")
if problems:
    raise SystemExit("\n".join(problems))
print(f"Checked {len(pages)} Markdown files, Rural {version}, Zig {zig} and C ABI {abi}.")
