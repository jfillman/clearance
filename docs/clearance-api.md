---
summary: "Clearance's read API in pages: routes and roles, observations and coverage, the Python-era design and the record-reader role."
brief: >-
  The reference for clearance-api, the read-only HTTP API, in pages: the Go API's routes, roles and environment;
  observations, the coverage statement and the Map; the older design as built in Python; and the record-reader role.
  Old links into the long page keep working: this page moves them to the new page that holds the section.
audience: [operate, author]
depth: 3
component: api-cli-web
---

# clearance-api: Clearance's read API

`clearance api` is Clearance's read-only HTTP API, a subcommand of the one binary. The reference is split into the pages below.

## The pages

- [clearance-api: routes, roles and environment](clearance-api/reference.md): The Go clearance-api: its routes and roles, the grant feed and token, the person CLI reads, environment and indexes.
- [clearance-api: observations, coverage and the Map](clearance-api/observations-and-coverage.md): The API's observation reads, the coverage statement, the coverage Map and the target registry.
- [clearance-api: the design as built in Python](clearance-api/design.md): The older design of the read API as built in Python: endpoints, person controls, definition review and who sees what.
- [The record-reader role (beta)](clearance-api/record-reader.md): The record-reader role of clearance-api (beta): a service account that reads every evidence record from the stream, and nothing else.

## Links to the old page

This page used to hold the whole reference. A link into one of its old sections, such as `/clearance-api/#who-sees-what`,
moves you to the page that holds the section now. That move needs JavaScript; with it off, pick the page from the list above.
