// Package config implements the xwall v2.0.0 JSON configuration model with strict
// validation and the xwall:// share-URI parser and generator.
//
// Responsibility: parse server.json and client.json into typed structs,
// reject malformed or missing fields eagerly at startup (never at runtime),
// and encode/decode xwall://<base64url_psk>@host:port?... share links.
//
// Concurrency guarantees: configuration is immutable after Load/Parse; the
// parsed structs are safe for concurrent reads without synchronization.
//
// Buffer ownership: all keys are decoded into fixed-size arrays copied into
// the config structs; no input slice is retained.
package config
