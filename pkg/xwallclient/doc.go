// Package xwallclient provides the public, embeddable client-side API of the
// xwall transport for Go applications.
//
// The package owns a pooled multiplexing session, exposes logical TCP streams
// as net.Conn values, and exposes FullCone UDP flows as net.PacketConn-like
// values. It is safe for concurrent use by multiple goroutines. Call Close to
// stop the socket pool and release every stream and UDP flow owned by the
// client.
//
// # Buffer ownership
//
// Payload slices passed to Write or WriteTo are borrowed only for the duration
// of the call. Read and ReadFrom copy received data into caller-owned buffers,
// so callers retain full ownership of all application payload memory.
//
// # Carrier connection ownership
//
// Config.BaseDialer may supply custom carrier connections (for example to
// apply operating-system routing policy or chain xwall through another proxy).
// Once a dial succeeds, ownership of the returned connection moves to xwall
// and the client closes it with the owning session. Wire E2E post-quantum
// encryption, multiplexing, and migration run over HTTP/2 or XDrop carriers.
package xwallclient
