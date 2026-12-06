// Package contract holds the core's published contract documents that are written by hand rather than generated from
// the route table (clearance-core.json and clearance-api.json are generated, by tools/contract).
//
// SyncV1 is the schema of the sync protocol (docs/sync.md): one document with a definition per request, response and
// error body of the sync routes. It is embedded so a receiver, a sender and a test read the exact bytes the repo
// publishes.
//
// Stability: Internal for this Go API (docs/consumers.md). The published surface is the JSON documents in this directory, which are release assets; do not import this package.
package contract

import _ "embed"

// SyncV1 is contract/sync.schema.json, clearance.sync/v1.
//
//go:embed sync.schema.json
var SyncV1 []byte
