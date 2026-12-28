#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Advisory weekly URL checks and monthly source-to-guide coverage."""
import argparse
from concurrent.futures import ThreadPoolExecutor
from html import escape
import re
import subprocess
import urllib.error
import urllib.parse
import urllib.request

from doc_inventory import ROOT, inventory
from doc_impact import impact

# New domains require review before a scheduled job contacts them.
HOSTS = set("""
cli.github.com developer.apple.com developers.google.com docs.rs ergft.github.io
git-scm.com github.com img.shields.io learn.microsoft.com rustsec.org rustup.rs
sh.rustup.rs shadowsocks.org sing-box.sagernet.org v2.hysteria.network
visualstudio.microsoft.com www.asd-ste100.org www.gnu.org www.rust-lang.org
www.wintun.net xtls.github.io
""".split())


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args):
        return None


def status(url):
    try:
        if urllib.parse.urlsplit(url).netloc not in HOSTS or not url.startswith("https://"):
            return "manual"
        req = urllib.request.Request(url, method="HEAD", headers={"User-Agent": "vpn-core-doc-audit"})
        with urllib.request.build_opener(NoRedirect).open(req, timeout=8) as response:
            return str(response.status)
    except urllib.error.HTTPError as error:
        return str(error.code)
    except (OSError, ValueError):
        return "unconfirmed"


def weekly():
    urls = {}
    for kind, primary, en in inventory():
        if kind != "current":
            continue
        for path in filter(None, [primary, en]):
            text = (ROOT / path).read_text(encoding="utf-8")
            text = re.sub(r"```.*?```|`[^`\n]*`", "", text, flags=re.S)
            for url in re.findall(r"\]\((https?://[^)\s]+)", text):
                urls.setdefault(url.split("#")[0], set()).add(path)
    print("## External links")
    print("HTTP HEAD only. Redirects, denied requests and timeouts need review.\n")
    with ThreadPoolExecutor(4) as pool:
        for url, result in zip(urls, pool.map(status, urls)):
            if not result.startswith("2"):
                print(f"- {result} · `{escape(url)}` · {', '.join(sorted(urls[url]))}")
    print(f"\n{len(urls)} distinct destinations considered.")


def git(*args):
    return subprocess.check_output(["git", *args], cwd=ROOT).decode().splitlines()


def monthly():
    files = git("ls-files", "*.rs", ":!vendor/")
    scope = impact(files)
    print("## Source review")
    for path in files:
        if "unmapped" in scope[path]:
            print(f"- Unmapped · `{path}`")
    touched = set(git("log", "--since=32 days ago", "--no-merges", "--name-only", "--format="))
    review = {}
    for path in sorted(touched.intersection(scope)):
        for guide in scope[path].get("guides", []):
            if guide not in touched:
                review.setdefault(guide, []).append(path)
    print("\nGuides unchanged during recent source edits. This is a review list, not proof of drift.\n")
    for path, sources in sorted(review.items()):
        print(f"- `{path}` · {len(sources)} files including `{sources[0]}`")
    print(f"\nChecked {len(files)} tracked Rust sources outside vendor.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--monthly", action="store_true")
    args = parser.parse_args()
    monthly() if args.monthly else weekly()
