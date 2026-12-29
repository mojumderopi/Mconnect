package peer

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"time"

	"github.com/pc-hub/pc-hub/internal/index"
)

// peerRoutes is the allowlist of routes this client may call, by method.
var peerRoutes = map[string]string{
	"/peer/status":    http.MethodGet,
	"/peer/manifest":  http.MethodGet,
	"/peer/thumb":     http.MethodGet,
	"/peer/file":      http.MethodGet,
	"/peer/processes": http.MethodGet,
	"/peer/trim":      http.MethodPost,
	"/peer/kill":      http.MethodPost,
	"/peer/wake":      http.MethodPost,
}

var ErrPeerUnavailable = errors.New("peer unavailable")

const maxPeerJSON = 16 << 20

type Client struct {
	HTTPClient *http.Client
	Port       string // empty means 8080
}

// Forward calls one allowlisted route. The caller closes the body, and ctx must
// stay valid until the body has been read.
func (c *Client) Forward(ctx context.Context, host, route string, query url.Values, header http.Header, body any) (*http.Response, error) {
	method, ok := peerRoutes[route]
	if !ok {
		return nil, errors.New("route not allowlisted")
	}
	var payload []byte
	if body != nil {
		var err error
		if payload, err = json.Marshal(body); err != nil {
			return nil, err
		}
		if len(payload) > 64*1024 {
			return nil, errors.New("request body too large")
		}
	}
	port := c.Port
	if port == "" {
		port = "8080"
	}
	target := url.URL{Scheme: "http", Host: net.JoinHostPort(host, port), Path: route, RawQuery: query.Encode()}

	attempts := 5 // a network change can break the first tries
	if method == http.MethodPost || route == "/peer/thumb" {
		attempts = 1 // the first try may have worked, or be keeping the other PC busy
	}
	var last error
	for attempt := range attempts {
		request, err := http.NewRequestWithContext(ctx, method, target.String(), bytes.NewReader(payload))
		if err != nil {
			return nil, err
		}
		for _, name := range []string{"Range", "If-Range"} {
			if value := header.Get(name); value != "" {
				request.Header.Set(name, value)
			}
		}
		if body != nil {
			request.Header.Set("Content-Type", "application/json")
		}
		response, err := c.HTTPClient.Do(request)
		if err == nil {
			return response, nil
		}
		last = err
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(time.Duration(attempt+1) * 200 * time.Millisecond):
		}
	}
	return nil, last
}

func (c *Client) callJSON(ctx context.Context, host, route string, query url.Values, body, out any) error {
	response, err := c.Forward(ctx, host, route, query, nil, body)
	if err != nil {
		return ErrPeerUnavailable
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return ErrPeerUnavailable
	}
	if out == nil {
		return nil
	}
	return json.NewDecoder(io.LimitReader(response.Body, maxPeerJSON)).Decode(out)
}

func (c *Client) Status(ctx context.Context, host string) (Status, error) {
	var status Status
	err := c.callJSON(ctx, host, "/peer/status", nil, nil, &status)
	return status, err
}

func (c *Client) Manifest(ctx context.Context, host string, since int64) (index.Manifest, error) {
	var page index.Manifest
	query := url.Values{"since": {strconv.FormatInt(since, 10)}}
	err := c.callJSON(ctx, host, "/peer/manifest", query, nil, &page)
	return page, err
}

func (c *Client) Wake(ctx context.Context, host, mac string) error {
	return c.callJSON(ctx, host, "/peer/wake", nil, map[string]string{"mac": mac}, nil)
}
