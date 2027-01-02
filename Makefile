# Release-style build helpers. A plain `go build ./cmd/clearance` needs none of this: it embeds the committed
# placeholder UI. Released images carry the real one (Dockerfile, release workflow).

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

# The release-style binary, and the test that its embedded index.html is the UI's and not the placeholder.
.PHONY: build-release
build-release: web-ui
	CLEARANCE_REQUIRE_UI_BUNDLE=1 go test -count=1 -run TestReleaseBundleIsTheUI ./internal/web
	go build -trimpath -o clearance ./cmd/clearance

# The docs' diagrams (docs/visuals/STYLE.md). docs-diagrams re-renders the diagram-design sources that changed;
# docs-check is what the docs CI job runs. Both are standard-library Python only.
.PHONY: docs-diagrams
docs-diagrams:
	python3 tools/docs/diagrams.py render

.PHONY: docs-check
docs-check:
	python3 tools/docs/diagrams.py check
	python3 tools/docs/diagrams_test.py
	python3 tools/docs/check_pages_test.py
	python3 tools/docs/check_pages.py
	python3 tools/docs/split_reference.py anchors --check   # the old-link map; reads old commits, so it needs a full clone
	python3 tools/docs/check_home_test.py
	python3 tools/docs/check_home.py
	python3 tools/docs/check_follow_test.py
	python3 tools/docs/check_follow.py
	python3 tools/docs/maps_test.py   # needs PyYAML
	python3 tools/docs/maps.py check
	python3 tools/chart-install-test/follow_along_test.py
	python3 tools/docs/settings_ref_test.py   # needs PyYAML: pip install -r tools/docs/requirements.txt
	python3 tools/docs/settings_ref.py check
	python3 tools/docs/settings_diff_test.py
	python3 tools/docs/settings_ahead_test.py
	python3 tools/docs/skill_refs_test.py
	python3 tools/docs/skill_refs.py check

# The operating skill's references (skills/clearance-operator/references/) are generated from the docs; run this after
# changing an operate page, a prompt under docs/ai/ or docs/errors.yaml, and commit the result (DOC-12).
.PHONY: docs-skill
docs-skill:
	python3 tools/docs/skill_refs.py write

# The docs `clearance-docs mcp` serves (DOC-11, ADR 0014), compressed into tools/clearance-docs/internal/docsmcp/corpus/corpus.tar.gz
# (ignored by git) for the next build of that separate module to embed.
.PHONY: docs-corpus
docs-corpus:
	cd tools/clearance-docs && go run ./gen

# The docs MCP server's release-style binary: its own Go module, built with the docs and tested for them.
.PHONY: build-docs-mcp
build-docs-mcp: docs-corpus
	cd tools/clearance-docs && CLEARANCE_REQUIRE_DOCS_CORPUS=1 go test -count=1 -run TestEmbeddedCorpus ./internal/docsmcp
	cd tools/clearance-docs && go build -trimpath -o clearance-docs .
