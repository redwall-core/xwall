// Package proxy implements the traffic edge points of xwall v2.0.0: the local
// SOCKS5 and HTTP CONNECT inbound listener on the client side, the carrier Link
// dialer adapter for mux sessions, and the server-side TCP and FullCone UDP
// outbound dialers connecting to target destinations with strict SSRF checks.
//
// Responsibility: terminate local application connections, parse SOCKS5 and
// HTTP CONNECT handshakes, bridge them onto mux streams/flows, and on the
// server dial the requested target addresses for OPEN_STREAM and UDP_DATA.
//
// Concurrency guarantees: each proxied connection is owned by a pair of
// goroutines (uplink/downlink) started with a cancellable context; shutdown
// is graceful with bounded drain time.
//
// Buffer ownership: payload bytes move between net.Conn and mux streams
// through pooled buffers; this package copies at the boundary and never retains
// caller- or mux-owned slices across reads/writes.
package proxy
