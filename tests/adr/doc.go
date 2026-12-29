// Package adr holds one test file per architecture decision record in docs/adr/.
//
// Each NNNN-<slug>_test.go asserts the decisions of docs/adr/NNNN-<slug>.md against the real
// tree; coverage_test.go is the gate that every ADR has such a test and the index is complete.
// Run: go test ./tests/adr/ (also part of go test ./...). See docs/guardrails/adr.md.
package adr
