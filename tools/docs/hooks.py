"""MkDocs hook: llms.txt, Markdown copies of every page and bundles by audience (work package DOC-7).

Registered under `hooks:` in mkdocs.yml. Python standard library only (mkdocs itself is the host).

What a build writes next to the HTML:

  /llms.txt              llmstxt.org layout: the product in a paragraph, a section per audience listing each page with
                         its summary, then links to contract/ and schemas/ on GitHub at the release tag.
  /<page>.md             a Markdown copy of every page at the same path with .md: front matter kept, any <figure>
                         replaced by its text (caption, alt text and description), so an assistant gets the words.
  /llms/<audience>.txt   a bundle per audience (evaluate, operate, author, audit): its pages in reading order (the
                         navigation order), depth 1 and 2 before depth 3, opening with the release it was built for.
                         A bundle stays under BUNDLE_TOKEN_LIMIT tokens (words x 1.35). One that would be over
                         carries depth 3 pages as summary plus link;
                         if it is still over, the build fails. There is no all-pages file.

These files come only from the GitHub Pages build: TechDocs (techdocs-cli) drops `hooks:` from mkdocs.yml, so a
TechDocs portal gets none of them.

A "Copy as Markdown" button (overrides/partials/content.html, javascripts/copy-markdown.js) copies the same text; the
page carries it in a hidden textarea, so the button needs no request.

The release tag the contract/ and schemas/ links point at: $CLEARANCE_RELEASE_TAG if set (docs.yaml sets it to the
latest GitHub release for a site it publishes; the site says which in /release.txt),
else "v" + the VERSION file at the repo root (the version the tree is cut as), else "main".
$CLEARANCE_BUNDLE_TOKEN_LIMIT overrides the 40,000 limit (the negative test in the PR uses it).

Release placeholders (DOC-9): a page may write {{ clearance_tag }} (the release tag above, such as v0.75.0: the image
tag), {{ clearance_version }} (the same without the v: the chart version), {{ clearance_registry }} (where images and
charts are published, REGISTRY or $CLEARANCE_REGISTRY) and {{ clearance_repo }} (owner/name on GitHub, from REPO_URL).
The hook fills them in the page body, its front matter, its Markdown copy and so the bundles, so a copy-paste prompt
is pinned to the release the docs were built for. The build fails on a placeholder it cannot fill: any {{ clearance... }}
left after filling (a typo or a spacing variant), or any at all when the tag is not vX.Y.Z ("main", a prerelease).
"""
import html
import logging
import os
import posixpath
import re
from pathlib import Path

AUDIENCES = ("evaluate", "operate", "author", "audit")
BUNDLE_TOKEN_LIMIT = 40000
TOKENS_PER_WORD = 1.35
REPO_URL = "https://github.com/jfillman/clearance"
SECTION_TITLES = {
    "evaluate": "Evaluate",
    "operate": "Operate",
    "author": "Author (write a gate or a provider)",
    "audit": "Audit",
}

try:
    from mkdocs.exceptions import Abort as BuildFailure  # prints the message and fails the build, no traceback
except ImportError:  # the unit test runs without mkdocs
    BuildFailure = RuntimeError

log = logging.getLogger("mkdocs.hooks.llms")  # mkdocs prints this on stderr, unbuffered

_state = {"pages": []}


def tokens(text):
    return int(len(text.split()) * TOKENS_PER_WORD + 0.5)


def limit():
    raw = os.environ.get("CLEARANCE_BUNDLE_TOKEN_LIMIT")
    return int(raw) if raw else BUNDLE_TOKEN_LIMIT


def release_tag(root):
    env = os.environ.get("CLEARANCE_RELEASE_TAG", "").strip()
    if env:
        return env
    try:
        version = (Path(root) / "VERSION").read_text().strip()
    except OSError:
        version = ""
    return "v" + version.lstrip("v") if version else "main"


NAMES_SINCE = (0, 79, 0)  # the first chart with the setting names the pages use (docs/deprecations.md)
REGISTRY = "ghcr.io/jfillman"  # where a release's images and charts are published; one place to change it
# A known name, a typo or a spacing variant ({{clearance_tag}}, {{ clearance tag }}, {{ clearance_ tag }}): any {{ }}
# whose first word starts with "clearance" and no letter follows it ({{ steps.hold.outputs.clearance }} is not ours).
_ANY_PLACEHOLDER = re.compile(r"\{\{\s*clearance(?![a-z])[^{}]*\}\}", re.I)


def release_values(tag):
    """The placeholder values for a release tag. Raises ValueError when the tag is not vX.Y.Z (a prerelease or
    "main" is not a published chart version: a release publishes only the exact version, docs/releasing.md)."""
    if not re.fullmatch(r"v\d+\.\d+\.\d+", tag):
        raise ValueError(f"the release tag is {tag!r}, not vX.Y.Z: set CLEARANCE_RELEASE_TAG or the VERSION file")
    return {
        "{{ clearance_tag }}": tag,
        "{{ clearance_version }}": tag[1:],
        "{{ clearance_registry }}": os.environ.get("CLEARANCE_REGISTRY", "").strip() or REGISTRY,
        "{{ clearance_repo }}": REPO_URL.removeprefix("https://github.com/"),
    }


def fill_release(text, tag, where="page"):
    """Fill the release placeholders, then refuse anything left that looks like one (a typo, `{{clearance_tag}}`
    without spaces, an unknown name). Raises ValueError; the build turns it into a failure."""
    if not _ANY_PLACEHOLDER.search(text):
        return text
    try:
        values = release_values(tag)
    except ValueError as exc:
        raise ValueError(f"{where} uses a release placeholder but {exc}") from None
    for key, value in values.items():
        text = text.replace(key, value)
    left = sorted(set(m.group(0) for m in _ANY_PLACEHOLDER.finditer(text)))
    if left:
        raise ValueError(f"{where} has unknown or misspelt placeholders {left}; known: {sorted(values)}")
    return text


def fill_meta(value, tag, where):
    """fill_release over front matter values (summary and brief feed llms.txt and the bundles)."""
    if isinstance(value, str):
        return fill_release(value, tag, where)
    if isinstance(value, list):
        return [fill_meta(v, tag, where) for v in value]
    if isinstance(value, dict):
        return {k: fill_meta(v, tag, where) for k, v in value.items()}
    return value


def split_front_matter(text):
    """Return (front matter block including fences or '', body)."""
    if text.startswith("---\n"):
        end = text.find("\n---", 4)
        if end != -1:
            nl = text.find("\n", end + 1)
            nl = len(text) if nl == -1 else nl + 1
            return text[:nl], text[nl:]
    return "", text


_FIGURE = re.compile(r"<figure\b.*?</figure>", re.S | re.I)
_DROP = re.compile(r"<(svg|script|style)\b.*?</\1>", re.S | re.I)
_ALT = re.compile(r"<img\b[^>]*?\balt\s*=\s*(\"([^\"]*)\"|'([^']*)')[^>]*>", re.S | re.I)
_TAG = re.compile(r"<[^>]+>")


def figure_text(match):
    """A <figure> as text: alt text of images, then every other text in it (the figcaption, the description)."""
    inner = _DROP.sub(" ", match.group(0))
    inner = _ALT.sub(lambda m: " " + (m.group(2) if m.group(2) is not None else m.group(3)) + " ", inner)
    text = html.unescape(_TAG.sub(" ", inner))
    text = " ".join(text.split())
    return "> Diagram: " + text if text else ""


# Fenced code blocks (``` or ~~~, indented too, as inside an admonition) and inline code spans: examples of markup
# that a reader needs as written, so the figure and drop rules below never touch them.
_CODE = re.compile(r"^([ \t]*)(`{3,}|~{3,})[^\n]*\n.*?^\1\2[ \t]*$|(`+)[^`\n].*?\3", re.S | re.M)


def _outside_code(body, fn):
    """Apply fn to the parts of body outside code blocks and inline code; code is kept as written."""
    out, last = [], 0
    for m in _CODE.finditer(body):
        out.append(fn(body[last:m.start()]))
        out.append(m.group(0))
        last = m.end()
    out.append(fn(body[last:]))
    return "".join(out)


def _convert(text):
    text = _FIGURE.sub(lambda m: "\n" + figure_text(m) + "\n", text)
    return _DROP.sub("", text)  # a standalone <svg>, <script> or <style> outside a figure goes too


def markdown_copy(source, here=None):
    """The page's Markdown copy. `here` is the "you are here" map's text equivalent for the page (DOC-13, "This page
    is about ..."): it opens the body, as the map opens the page."""
    front, body = split_front_matter(source)
    body = _outside_code(body, _convert)
    if here:
        body = here + "\n\n" + body.lstrip("\n")
    return front + body


def here_text(config, meta):
    """The map's text equivalent for a page, from tools/docs/hooks_map.py (config extra clr_map); None when the map
    is not built or the page is about the whole of Clearance (the map highlights nothing there)."""
    m = ((config or {}).get("extra") or {}).get("clr_map") or {}
    part = (m.get("by_id") or {}).get((meta or {}).get("component"))
    if not part or part["id"] == "overview":
        return None
    return part["text"]


def on_startup(command=None, dirty=None, **kwargs):
    _state["pages"] = []


def names_notice(tag):
    """The released chart version, while it does not know the setting names the pages use; else ''. The site is built
    from main, so it can be ahead of the latest release (docs-release.yaml builds it again after each release)."""
    m = re.fullmatch(r"v(\d+)\.(\d+)\.(\d+)", tag)
    return tag[1:] if m and tuple(map(int, m.groups())) < NAMES_SINCE else ""


def on_config(config, **kwargs):
    # overrides/main.html draws it at the top of every page.
    config["extra"]["clr_names_released"] = names_notice(release_tag(Path(config["config_file_path"]).parent))
    config["extra"]["clr_names_since"] = ".".join(map(str, NAMES_SINCE))
    return config


def on_pre_build(config=None, **kwargs):
    _state["pages"] = []


def on_nav(nav, config=None, files=None, **kwargs):
    _state["nav_order"] = [p.file.src_uri for p in nav.pages]
    return nav


def on_page_markdown(markdown, page, config, files, **kwargs):
    tag = release_tag(Path(config["config_file_path"]).parent)
    try:
        markdown = fill_release(markdown, tag, page.file.src_uri)
        for key in list(page.meta):
            page.meta[key] = fill_meta(page.meta[key], tag, f"{page.file.src_uri} front matter {key}")
        # content_string also serves generated pages (the /e/ error pages from hooks_errors.py have no file on disk).
        source = fill_release(page.file.content_string, tag, page.file.src_uri)
    except ValueError as exc:
        raise BuildFailure(str(exc))
    copy = markdown_copy(source, here_text(config, page.meta))
    page.meta["clr_markdown"] = copy
    _state["pages"].append({
        "src_uri": page.file.src_uri,
        "title": page.title or page.file.src_uri,
        "meta": dict(page.meta),
        "copy": copy,
        "body": split_front_matter(copy)[1].strip(),
    })
    return markdown


def _as_list(value):
    if value is None:
        return []
    return [str(v) for v in value] if isinstance(value, (list, tuple)) else [str(value)]


def ordered_pages(pages, nav_order):
    rank = {uri: i for i, uri in enumerate(nav_order)}
    return sorted(pages, key=lambda p: (rank.get(p["src_uri"], len(rank)), p["src_uri"]))


def page_url(site_url, page):
    return site_url + page["src_uri"]


def build_llms_txt(pages, site_url, description, tag):
    home = next((p for p in pages if p["src_uri"] == "index.md"), None)
    summary = (home or {}).get("meta", {}).get("summary") or description
    out = ["# Clearance", "", "> " + " ".join(str(summary).split()), ""]
    out += [
        "Clearance is change assurance in the path of every change: every agent call and every deployment is decided "
        "and recorded in a hash-chained evidence chain. It decides and records; it enforces nothing itself. "
        "Each page below has a Markdown copy at the linked address. Per-audience bundles are at "
        + ", ".join(f"{site_url}llms/{a}.txt" for a in AUDIENCES) + ".",
        "",
    ]
    for audience in AUDIENCES:
        mine = [p for p in pages if audience in _as_list(p["meta"].get("audience"))]
        if not mine:
            continue
        out += [f"## {SECTION_TITLES[audience]}", ""]
        for p in mine:
            summary = " ".join(str(p["meta"].get("summary", "")).split())
            out.append(f"- [{p['title']}]({page_url(site_url, p)}): {summary}")
        out.append("")
    out += [
        "## Contract and schemas",
        "",
        f"- [contract/]({REPO_URL}/tree/{tag}/contract): the machine-readable API contract, at release {tag}",
        f"- [schemas/]({REPO_URL}/tree/{tag}/schemas): the JSON schemas of every record, at release {tag}",
        "",
    ]
    return "\n".join(out)


_REL_LINK = re.compile(r"(\]\()(?!(?:[a-z][a-z0-9+.-]*:|/|#))([^)\s]+)(\))", re.I)


def absolute_links(body, site_url, src_uri):
    """Rewrite a page's relative links (`(packet.md#x)`, `(../e/DG-X.md)`) as absolute URLs on the site.

    A bundle is served from /llms/, so a link left relative would point under /llms/ instead of at the page.
    """
    base = posixpath.dirname(src_uri)

    def fix(m):
        target = m.group(2)
        path, frag = (target.split("#", 1) + [""])[:2]
        resolved = posixpath.normpath(posixpath.join(base, path)) if path else src_uri
        return m.group(1) + site_url + resolved + ("#" + frag if frag else "") + m.group(3)

    return _REL_LINK.sub(fix, body)


def _entry(site_url, p, full):
    meta = f"Source: {page_url(site_url, p)} (depth {p['meta'].get('depth')})"
    if full:  # the page's own first heading titles it
        return meta + "\n\n" + absolute_links(p["body"], site_url, p["src_uri"]) + "\n"
    summary = " ".join(str(p["meta"].get("summary", "")).split())
    return f"# {p['title']}\n\n{meta}\n\n{summary}\n\nFull page: {page_url(site_url, p)}\n"


def build_bundle(audience, pages, site_url, max_tokens, tag=None):
    """Return (text, mode, tokens). Raises ValueError when even the reduced bundle is over max_tokens."""
    mine = [p for p in pages if audience in _as_list(p["meta"].get("audience"))]
    mine.sort(key=lambda p: int(p["meta"].get("depth", 3)))  # stable: nav order within a depth
    title = f"# Clearance documentation for the {audience} audience\n\n"
    if tag:  # the docs prompt (docs/ai/docs-prompt.md) has the assistant name the version from this line
        title += f"Clearance version: {tag} (these docs were built for this release; \"main\" means unreleased)\n\n"
    for mode in ("full", "depth 3 as summary"):
        text = title + "\n---\n\n".join(_entry(site_url, p, mode == "full" or int(p["meta"].get("depth", 3)) < 3)
                                         for p in mine)
        if tokens(text) <= max_tokens:
            return text, mode, tokens(text)
    raise ValueError(f"bundle {audience} is {tokens(text)} tokens with depth 3 as summary plus link, "
                     f"over the limit of {max_tokens}")


def on_post_build(config=None, **kwargs):
    site_dir = Path(config["site_dir"])
    site_url = config.get("site_url") or ""
    if site_url and not site_url.endswith("/"):
        site_url += "/"
    pages = ordered_pages(_state["pages"], _state.get("nav_order", []))
    tag = release_tag(Path(config["config_file_path"]).parent)

    for p in pages:
        dest = site_dir / p["src_uri"]
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_text(p["copy"], encoding="utf-8")
    (site_dir / "llms.txt").write_text(
        build_llms_txt(pages, site_url, config.get("site_description") or "", tag), encoding="utf-8")
    (site_dir / "release.txt").write_text(tag + "\n", encoding="utf-8")  # docs-release.yaml compares it

    max_tokens = limit()
    (site_dir / "llms").mkdir(exist_ok=True)
    failures = []
    for audience in AUDIENCES:
        try:
            text, mode, size = build_bundle(audience, pages, site_url, max_tokens, tag)
        except ValueError as exc:
            failures.append(str(exc))
            log.error("llms bundle %s: OVER LIMIT: %s", audience, exc)
            continue
        (site_dir / "llms" / f"{audience}.txt").write_text(text, encoding="utf-8")
        log.info("llms bundle %s: %d of %d tokens (%d words x %s), %s", audience, size, max_tokens,
                 len(text.split()), TOKENS_PER_WORD, mode)
    if failures:
        raise BuildFailure("; ".join(failures))
    log.info("llms.txt and %d Markdown copies written; contract and schemas links at %s", len(pages), tag)
