package main

import (
	"flag"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"

	"rural.local/website/internal/site"
)

func main() {
	repo := flag.String("repo", "..", "repository root (default: parent of the website directory)")
	addr := flag.String("addr", "127.0.0.1:8088", "listen IP address")
	public := flag.Bool("public", false, "explicitly allow a non-loopback listen IP")
	canonical := flag.String("canonical-host", "", "optional canonical public host: www.rural.internet.technology")
	healthcheck := flag.Bool("healthcheck", false, "probe the local container health endpoint")
	verifySite := flag.Bool("verify-site", false, "verify the packaged website and exit")
	flag.Parse()
	if *healthcheck {
		client := &http.Client{Timeout: 3 * time.Second}
		response, err := client.Get("http://127.0.0.1:8088/healthz")
		if err != nil {
			os.Exit(1)
		}
		defer response.Body.Close()
		if response.StatusCode != http.StatusOK {
			os.Exit(1)
		}
		return
	}
	if *verifySite || *public {
		if err := site.Verify(*repo); err != nil {
			log.Fatalf("verify website: %v", err)
		}
		if *verifySite {
			log.Print("packaged website verified")
			return
		}
	}
	if err := validateAddress(*addr, *public); err != nil {
		log.Fatal(err)
	}
	if *canonical != "" && *canonical != canonicalHost {
		log.Fatal("unsupported canonical host")
	}
	handler, err := site.New(*repo)
	if err != nil {
		log.Fatalf("load website: %v", err)
	}
	server := &http.Server{
		Addr: *addr, Handler: canonicalHandler(handler, *canonical != ""),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      20 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    32 << 10,
	}
	listener, err := net.Listen("tcp", *addr)
	if err != nil {
		log.Fatal(err)
	}
	log.Printf("RURAL website: http://%s", listener.Addr())
	if err := server.Serve(listener); err != nil && err != http.ErrServerClosed {
		log.Fatal(err)
	}
}

const canonicalHost = "www.rural.internet.technology"
const bareHost = "rural.internet.technology"

func validateAddress(addr string, public bool) error {
	host, port, err := net.SplitHostPort(addr)
	ip := net.ParseIP(host)
	if err != nil || port == "" || ip == nil {
		return fmt.Errorf("--addr requires an explicit IP and port")
	}
	if !public && !ip.IsLoopback() {
		return fmt.Errorf("non-loopback --addr requires explicit --public")
	}
	if port == "0" {
		if !public {
			return nil
		}
		return fmt.Errorf("--addr port 0 requires loopback development mode")
	}
	number, err := strconv.Atoi(port)
	if err != nil || number < 1 || number > 65535 {
		return fmt.Errorf("--addr port must be 1–65535")
	}
	return nil
}

func canonicalHandler(next http.Handler, enabled bool) http.Handler {
	if !enabled {
		return next
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/healthz" {
			next.ServeHTTP(w, r)
			return
		}
		host := strings.ToLower(r.Host)
		if host == canonicalHost {
			next.ServeHTTP(w, r)
			return
		}
		if host != bareHost {
			http.Error(w, "unrecognized host", http.StatusMisdirectedRequest)
			return
		}
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		// Fixed authority; only path/query come from the request. Never trust forwarded hosts.
		target := "https://" + canonicalHost + r.URL.EscapedPath()
		if r.URL.RawQuery != "" || r.URL.ForceQuery {
			target += "?" + r.URL.RawQuery
		}
		http.Redirect(w, r, target, http.StatusPermanentRedirect)
	})
}
