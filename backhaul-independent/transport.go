package main

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"sync"
	"time"

	"github.com/gorilla/websocket"
)

const tunnelPath = "/relay/v1"

type channel interface {
	io.ReadWriteCloser
	SetDeadline(time.Time) error
	SetReadDeadline(time.Time) error
	SetWriteDeadline(time.Time) error
}

type webChannel struct {
	conn   *websocket.Conn
	reader io.Reader
}

func wrapWeb(conn *websocket.Conn) channel {
	conn.SetReadLimit(128 << 10)
	return &webChannel{conn: conn}
}

func (w *webChannel) Read(p []byte) (int, error) {
	for {
		if w.reader == nil {
			kind, reader, err := w.conn.NextReader()
			if err != nil {
				return 0, err
			}
			if kind != websocket.BinaryMessage {
				return 0, errors.New("expected binary WebSocket message")
			}
			w.reader = reader
		}
		n, err := w.reader.Read(p)
		if err != io.EOF {
			return n, err
		}
		w.reader = nil
		if n != 0 {
			return n, nil
		}
	}
}

func (w *webChannel) Write(p []byte) (int, error) {
	if err := w.conn.WriteMessage(websocket.BinaryMessage, p); err != nil {
		return 0, err
	}
	return len(p), nil
}

func (w *webChannel) Close() error                  { return w.conn.Close() }
// SetDeadline sets the read and the write deadline. The WebSocket library keeps its own write
// deadline (SetWriteDeadline) and puts it on the socket before every frame, so clearing only
// the socket's deadline left an earlier SetWriteDeadline in force: a pooled connection got
// one for its route header and every flow on it broke 10 s later (Finland, wssmux, 12-05).
func (w *webChannel) SetDeadline(t time.Time) error {
	if err := w.conn.SetWriteDeadline(t); err != nil {
		return err
	}
	return w.conn.UnderlyingConn().SetDeadline(t)
}
func (w *webChannel) SetReadDeadline(t time.Time) error {
	return w.conn.UnderlyingConn().SetReadDeadline(t)
}
func (w *webChannel) SetWriteDeadline(t time.Time) error { return w.conn.SetWriteDeadline(t) }

func dialCarrier(ctx context.Context, c config, security *tls.Config) (channel, error) {
	d := &net.Dialer{Timeout: setupTimeout, Control: carrierControl(c)}
	if !c.web() {
		if security == nil {
			return d.DialContext(ctx, "tcp", c.Address)
		}
		return (&tls.Dialer{NetDialer: d, Config: security}).DialContext(ctx, "tcp", c.Address)
	}
	scheme := "ws"
	if security != nil {
		scheme = "wss"
	}
	endpoint := url.URL{Scheme: scheme, Host: c.Address, Path: tunnelPath}
	ws := websocket.Dialer{NetDialContext: d.DialContext, TLSClientConfig: security, HandshakeTimeout: setupTimeout}
	conn, response, err := ws.DialContext(ctx, endpoint.String(), nil)
	if err != nil {
		if response != nil && response.Body != nil {
			response.Body.Close()
		}
		return nil, err
	}
	return wrapWeb(conn), nil
}

// preAuth counts carriers that have not authenticated yet, in all and per source address,
// so a scanner or a flood from one address cannot keep the real peer from connecting.
type preAuth struct {
	mu    sync.Mutex
	total int
	by    map[string]int
}

// take reserves a slot for a carrier from remote; release (call it once) gives it back.
func (p *preAuth) take(remote string) (release func(), ok bool) {
	host, _, err := net.SplitHostPort(remote)
	if err != nil {
		host = remote
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.by == nil {
		p.by = map[string]int{}
	}
	if p.total >= maxPreAuth || p.by[host] >= maxPreAuthPerSource {
		return nil, false
	}
	p.total++
	p.by[host]++
	var once sync.Once
	return func() {
		once.Do(func() {
			p.mu.Lock()
			p.total--
			if p.by[host]--; p.by[host] <= 0 {
				delete(p.by, host)
			}
			p.mu.Unlock()
		})
	}, true
}

// serveCarriers accepts carriers and hands each to handle with a release func that handle
// calls once the carrier authenticated (or failed to): only the unauthenticated ones are
// bounded here; authenticated flows are bounded by maxFlows where they are opened.
func serveCarriers(ctx context.Context, listener net.Listener, c config, security *tls.Config, handle func(channel, func())) error {
	defer listener.Close()
	if security != nil {
		listener = tls.NewListener(listener, security)
	}
	stop := context.AfterFunc(ctx, func() { listener.Close() })
	defer stop()
	var pending preAuth
	if !c.web() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				if ne, ok := err.(net.Error); ok && ne.Timeout() {
					continue
				}
				return err
			}
			release, ok := pending.take(conn.RemoteAddr().String())
			if !ok {
				conn.Close()
				continue
			}
			go func() {
				defer release()
				handle(conn, release)
			}()
		}
	}
	upgrader := websocket.Upgrader{HandshakeTimeout: authTimeout, ReadBufferSize: 64 << 10, WriteBufferSize: 64 << 10}
	server := &http.Server{
		ReadHeaderTimeout: authTimeout, MaxHeaderBytes: 16 << 10,
		ErrorLog: log.New(io.Discard, "", 0), // scanners' TLS errors are not news
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != tunnelPath {
				http.NotFound(w, r)
				return
			}
			release, ok := pending.take(r.RemoteAddr)
			if !ok {
				http.Error(w, "busy", http.StatusServiceUnavailable)
				return
			}
			defer release()
			conn, err := upgrader.Upgrade(w, r, nil)
			if err == nil {
				handle(wrapWeb(conn), release)
			}
		}),
	}
	defer server.Close()
	return server.Serve(listener)
}
