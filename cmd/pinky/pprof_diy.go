package main

import (
	"log/slog"
	"net"
	"net/http"
	"net/http/pprof"
	"os"
	"path/filepath"
)

// pprofSocket is the file, in the data folder, of the socket that serves
// the gateway's runtime profiles (diy): only this user may connect, as to
// pinky.sock. Read it with
// curl --unix-socket pprof.sock http://pinky/debug/pprof/heap -o heap.pb.gz.
const pprofSocket = "pprof.sock"

// servePprof serves net/http/pprof on the socket for as long as Pinky runs.
func servePprof(dataDir string, log *slog.Logger) {
	path := filepath.Join(dataDir, pprofSocket)
	os.Remove(path) // left over from a run that ended without closing it
	ln, err := net.Listen("unix", path)
	if err != nil {
		log.Warn("pprof: cannot listen", "path", path, "err", err)
		return
	}
	if err := os.Chmod(path, 0o600); err != nil {
		ln.Close()
		log.Warn("pprof: cannot restrict the socket", "path", path, "err", err)
		return
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/debug/pprof/", pprof.Index)
	mux.HandleFunc("/debug/pprof/cmdline", pprof.Cmdline)
	mux.HandleFunc("/debug/pprof/profile", pprof.Profile)
	mux.HandleFunc("/debug/pprof/symbol", pprof.Symbol)
	mux.HandleFunc("/debug/pprof/trace", pprof.Trace)
	log.Info("pprof: serving", "socket", path)
	go func() {
		if err := http.Serve(ln, mux); err != nil {
			log.Warn("pprof: stopped", "err", err)
		}
	}()
}
