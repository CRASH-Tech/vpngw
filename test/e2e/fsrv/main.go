// Command fsrv serves 10 MB of random data at /10M (e2e MTU checks: a bulk
// TCP transfer through the tunnels).
package main

import (
	"crypto/rand"
	"net/http"
	"os"
)

func main() {
	buf := make([]byte, 10_000_000)
	_, _ = rand.Read(buf)
	http.HandleFunc("/10M", func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write(buf) })
	_ = http.ListenAndServe(os.Args[1], nil)
}
