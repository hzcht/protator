package proxy

// CloseProtocolClients releases cached Hysteria2/TUIC QUIC clients. It is
// called from main's shutdown path, after in-flight tunnels have drained.
func CloseProtocolClients() {
	hy2Clients.closeAll()
	tuicClients.closeAll()
}
