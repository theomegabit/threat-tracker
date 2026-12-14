// Command tcpcheck is the egress proxy's health check: it opens one TCP
// connection to the address given as its only argument (HOST:PORT) and exits 0
// if that works. The proxy listens only on its egress-network address, so the
// check dials that, not 127.0.0.1.
package main

import (
	"net"
	"os"
	"time"
)

func main() {
	if len(os.Args) != 2 {
		os.Exit(2)
	}
	conn, err := net.DialTimeout("tcp", os.Args[1], 2*time.Second)
	if err != nil {
		os.Exit(1)
	}
	_ = conn.Close()
}
