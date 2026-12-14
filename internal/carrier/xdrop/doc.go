// Package xdrop implements the XDrop asynchronous cloud object-storage carrier
// for xwall. It provides a pure-Go AWS Signature Version 4 (SigV4) S3 backend
// and a Google Drive API v3 backend over uTLS with optional domain fronting,
// 3-phase adaptive polling (Active, Wake, Sleep) with night-mode scaling and
// cryptographic jitter, zero-LIST data plane operation, and server-side batched
// object cleanup.
package xdrop
