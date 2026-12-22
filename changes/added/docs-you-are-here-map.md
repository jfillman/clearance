- Docs: the "you are here" map at the top of every page: the overview of Clearance, small, with the part the page is
  about highlighted and a one-line caption; each part links to its page, and on a phone it becomes a strip of part
  names. `check_pages.py` now reads `docs/visuals/components.yaml` as the list of parts: it fails on a page whose
  `component` is not a part, a part no page names, a map link to a page about another part, and a code directory
  placed in no part, and an overview map that breaks the parts' contract.
