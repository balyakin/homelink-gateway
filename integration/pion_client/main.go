// Command pion_client is the HomeLink/1 Pion interoperability and netns test peer.
package main

import (
	"bytes"
	"context"
	"errors"
	"flag"
	"fmt"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"os/signal"
	"strconv"
	"syscall"
	"time"
)

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "pion_client:", err)
		os.Exit(1)
	}
}

func run() error {
	signaling := flag.String("signaling", "", "WS/WSS HomeLink/1 URL")
	bundle := flag.String("bundle", "", "schema-2 pairing bundle")
	targetIP := flag.String("target-ip", "", "send one raw UDP request to this IPv4 address")
	targetPort := flag.Uint("target-port", 9000, "raw UDP destination port")
	expectNATSource := flag.String("expect-nat-source", "", "IPv4 source the WAN echo server must observe")
	payload := flag.String("payload", "homelink-netns", "raw UDP request payload")
	stay := flag.Duration("stay", 0, "keep the authenticated session active")
	repeatPacket := flag.Duration("repeat-packet", 0, "repeat the raw UDP exchange while active")
	negativeProbes := flag.Bool("negative-probes", false, "prove spoof/private/bad-frame/bad-tag/IPv6 drops")
	burst := flag.Uint("burst", 0, "send a packet burst to exercise per-session queue isolation")
	tagOutput := flag.String("tag-output", "", "exclusive mode-0600 path for the current integration session tag")
	oldTagFile := flag.String("old-tag-file", "", "previous integration session tag that must be rejected")
	tunName := flag.String("tun-name", "", "attach an existing integration TUN and bridge it over ip.v1")
	proxyListen := flag.String("ws-proxy", "", "listen address for the integration WebSocket reverse proxy")
	proxyTarget := flag.String("proxy-target", "http://127.0.0.1:8787", "reverse proxy upstream")
	echoListen := flag.String("udp-echo", "", "listen address for the integration UDP echo server")
	httpListen := flag.String("tcp-http", "", "listen address for the integration 128 KiB HTTP server")
	flag.Parse()
	if flag.NArg() != 0 {
		return errors.New("positional arguments are not supported")
	}
	ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer cancel()
	if *proxyListen != "" {
		return runProxy(ctx, *proxyListen, *proxyTarget)
	}
	if *echoListen != "" {
		return runUDPEcho(ctx, *echoListen)
	}
	if *httpListen != "" {
		return runHTTPPayload(ctx, *httpListen)
	}
	if *signaling == "" || *bundle == "" || *targetPort > 65535 || *burst > 100000 || *repeatPacket < 0 {
		return errors.New("--signaling, --bundle and a valid --target-port are required")
	}
	return runClient(ctx, clientOptions{
		signalingURL: *signaling,
		bundlePath:   *bundle,
		targetIP:     *targetIP,
		targetPort:   uint16(*targetPort),
		expectNAT:    *expectNATSource,
		payload:      []byte(*payload),
		stay:         *stay,
		repeatPacket: *repeatPacket,
		negative:     *negativeProbes,
		burst:        int(*burst),
		tagOutput:    *tagOutput,
		oldTagFile:   *oldTagFile,
		tunName:      *tunName,
	})
}

func runProxy(ctx context.Context, listen, target string) error {
	upstream, err := url.Parse(target)
	if err != nil || upstream.Scheme != "http" || upstream.Host == "" {
		return errors.New("invalid proxy target")
	}
	proxy := httputil.NewSingleHostReverseProxy(upstream)
	server := &http.Server{Addr: listen, Handler: proxy, ReadHeaderTimeout: 5 * time.Second, IdleTimeout: 60 * time.Second}
	done := make(chan error, 1)
	go func() { done <- server.ListenAndServe() }()
	select {
	case err := <-done:
		if errors.Is(err, http.ErrServerClosed) {
			return nil
		}
		return err
	case <-ctx.Done():
		shutdownCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 2*time.Second)
		defer cancel()
		return server.Shutdown(shutdownCtx)
	}
}

func runUDPEcho(ctx context.Context, listen string) (returnErr error) {
	address, err := net.ResolveUDPAddr("udp4", listen)
	if err != nil {
		return errors.New("invalid UDP echo address")
	}
	connection, err := net.ListenUDP("udp4", address)
	if err != nil {
		return errors.New("listen UDP echo")
	}
	defer func() { returnErr = errors.Join(returnErr, connection.Close()) }()
	if err := connection.SetReadDeadline(time.Now().Add(time.Second)); err != nil {
		return err
	}
	buffer := make([]byte, 1500)
	for {
		count, peer, readErr := connection.ReadFromUDP(buffer)
		if readErr != nil {
			var networkError net.Error
			if errors.As(readErr, &networkError) && networkError.Timeout() {
				if context.Cause(ctx) != nil {
					return nil
				}
				if err := connection.SetReadDeadline(time.Now().Add(time.Second)); err != nil {
					return err
				}
				continue
			}
			return errors.New("read UDP echo request")
		}
		response := append([]byte("peer="+peer.IP.String()+";"), buffer[:count]...)
		if _, err := connection.WriteToUDP(response, peer); err != nil {
			return errors.New("write UDP echo response")
		}
	}
}

func runHTTPPayload(ctx context.Context, listen string) error {
	listenConfig := net.ListenConfig{}
	listener, err := listenConfig.Listen(ctx, "tcp4", listen)
	if err != nil {
		return errors.New("listen integration HTTP server")
	}
	handler := http.HandlerFunc(func(response http.ResponseWriter, request *http.Request) {
		host, _, splitErr := net.SplitHostPort(request.RemoteAddr)
		if splitErr != nil {
			http.Error(response, "bad peer", http.StatusInternalServerError)
			return
		}
		response.Header().Set("X-Homelink-Peer", host)
		response.Header().Set("Content-Type", "application/octet-stream")
		payload := bytes.Repeat([]byte{'H'}, 128*1024)
		response.Header().Set("Content-Length", strconv.Itoa(len(payload)))
		response.WriteHeader(http.StatusOK)
		_, _ = response.Write(payload)
	})
	server := &http.Server{Handler: handler, ReadHeaderTimeout: 5 * time.Second, IdleTimeout: 30 * time.Second}
	done := make(chan error, 1)
	go func() { done <- server.Serve(listener) }()
	select {
	case err := <-done:
		if errors.Is(err, http.ErrServerClosed) {
			return nil
		}
		return err
	case <-ctx.Done():
		shutdownCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 2*time.Second)
		defer cancel()
		return server.Shutdown(shutdownCtx)
	}
}
