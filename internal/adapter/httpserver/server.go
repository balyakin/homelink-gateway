package httpserver

import (
	"context"
	"errors"
	"log"
	"net"
	"net/http"
	"time"
)

// ErrHTTPHandlerPanic is the payload-free recovered panic classification.
var ErrHTTPHandlerPanic = errors.New("HTTP handler panic")

// FatalSink escalates a recovered handler panic to the daemon owner.
type FatalSink interface{ Fail(error) }

// RuntimeLogger records only payload-free net/http classifications.
type RuntimeLogger interface {
	HTTPRuntimeError()
	HTTPHandlerPanic()
}

// NewServer constructs, but neither binds nor starts, one hardened server.
func NewServer(
	addr string,
	handler http.Handler,
	maxHeaderBytes int,
	serverCtx context.Context,
	fatal FatalSink,
	logger RuntimeLogger,
) (*http.Server, error) {
	if addr == "" || handler == nil || maxHeaderBytes != 16384 || serverCtx == nil || fatal == nil || logger == nil {
		return nil, errors.New("invalid HTTP server dependencies")
	}
	return &http.Server{
		Addr:              addr,
		Handler:           recoverHTTP(handler, fatal, logger),
		ErrorLog:          log.New(&safeHTTPErrorWriter{logger: logger}, "", 0),
		ReadHeaderTimeout: 5 * time.Second,
		IdleTimeout:       60 * time.Second,
		ReadTimeout:       0,
		WriteTimeout:      0,
		MaxHeaderBytes:    maxHeaderBytes,
		BaseContext:       func(net.Listener) context.Context { return serverCtx },
	}, nil
}

type safeHTTPErrorWriter struct{ logger RuntimeLogger }

func (writer *safeHTTPErrorWriter) Write(data []byte) (int, error) {
	writer.logger.HTTPRuntimeError()
	return len(data), nil
}

func recoverHTTP(next http.Handler, fatal FatalSink, logger RuntimeLogger) http.Handler {
	return http.HandlerFunc(func(response http.ResponseWriter, request *http.Request) {
		defer func() {
			if recover() != nil {
				logger.HTTPHandlerPanic()
				fatal.Fail(ErrHTTPHandlerPanic)
				response.Header().Set("Connection", "close")
			}
		}()
		next.ServeHTTP(response, request)
	})
}
