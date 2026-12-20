# Release-style build helpers. A plain `go build ./cmd/clearance` needs none of this: it embeds the committed
# placeholder UI and no docs. Released images carry the real UI and the docs (Dockerfile, release workflow).

# The pinned clearance-ui bundle (web-ui.lock) into internal/web/static, sha256-verified. Leaves the tree dirty
# (index.html replaced, assets/ ignored); `make web-ui-clean` puts the placeholder back.
.PHONY: web-ui
web-ui:
	go run ./tools/webui

# Only check the pin: it resolves and the checksum matches.
.PHONY: web-ui-verify
web-ui-verify:
	go run ./tools/webui -verify

.PHONY: web-ui-clean
web-ui-clean:
	git checkout -- internal/web/static/index.html
	git clean -fdxq internal/web/static

# The docs `clearance docs mcp` serves (DOC-11, ADR 0014), copied into internal/docsmcp/corpus (ignored by git) for the
# next build to embed.
.PHONY: docs-corpus
docs-corpus:
	go run ./tools/docscorpus

# The release-style binary, and the tests that its embedded index.html is the UI's and not the placeholder and that
# it embeds the docs.
.PHONY: build-release
build-release: web-ui docs-corpus
	CLEARANCE_REQUIRE_UI_BUNDLE=1 go test -count=1 -run TestReleaseBundleIsTheUI ./internal/web
	CLEARANCE_REQUIRE_DOCS_CORPUS=1 go test -count=1 -run TestEmbeddedCorpus ./internal/docsmcp
	go build -trimpath -o clearance ./cmd/clearance

# The docs' diagrams (docs/visuals/STYLE.md). docs-diagrams re-renders the sources that changed (Mermaid through npx:
# Node at authoring time only); docs-check is what the docs CI job runs, standard-library Python only.
.PHONY: docs-diagrams
docs-diagrams:
	python3 tools/docs/diagrams.py render

.PHONY: docs-check
docs-check:
	python3 tools/docs/diagrams.py check
	python3 tools/docs/diagrams_test.py
	python3 tools/docs/check_pages_test.py
	python3 tools/docs/check_pages.py
