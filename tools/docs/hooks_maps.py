"""MkDocs hook: the data of an interactive map, in its page (DOC-23).

A page with `map: <id>` in its front matter gets tools/docs/maps/<id>.yaml as JSON, in a script element that runs nothing, at its
end. docs/javascripts/maps.js draws the map from it. The links are made relative to the page, and the release is filled in as in the
page's text. The navigation and the table of contents are hidden there, because the map needs the width.

TechDocs runs no hooks: there the page is its numbered list, which is in the page itself (tools/docs/maps.py write).
"""
import json
import sys
from pathlib import Path

from mkdocs.exceptions import PluginError

sys.path.insert(0, str(Path(__file__).resolve().parent))
import hooks  # noqa: E402
import maps  # noqa: E402


def page_data(data, url):
    """The data with each link's page replaced by its address; `url` maps a page's path to it, or to None for no such page."""
    for where, link in maps.links(data):
        page, _, frag = link[0].partition("#")
        to = url(page)
        if to is None:
            raise PluginError("hooks_maps: %s links %s, which is not a page of the site" % (where, page))
        link[0] = to + ("#" + frag if frag else "")
    return data


def script(data, tag):
    text = hooks.fill_release(json.dumps(data, ensure_ascii=False), tag, "the map %s" % data["id"])
    return '<script type="application/json" class="clr-chart-data">%s</script>' % text.replace("<", "\\u003c")


def on_page_markdown(markdown, page, config, files, **kwargs):
    if (page.meta or {}).get("map"):
        page.meta["hide"] = ["navigation", "toc"]
    return markdown


def on_page_content(html, page, config, files, **kwargs):
    map_id = (page.meta or {}).get("map")
    if not map_id:
        return html

    def url(src):
        f = files.get_file_from_path(src)
        return f.url_relative_to(page.file) if f else None
    return html + script(page_data(maps.load(map_id), url), hooks.release_tag(Path(config["config_file_path"]).parent))
