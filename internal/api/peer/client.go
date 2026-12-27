package peer

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"time"

	"github.com/pc-hub/pc-hub/internal/mesh"
)

var allowedPeerRoutes = map[string]bool{
	"/peer/status":    true,
	"/peer/manifest":  true,
	"/peer/thumb":     true,
	"/peer/file":      true,
	"/peer/processes": true,
	"/peer/trim":      true,
	"/peer/kill":      true,
}

var ErrPeerUnavailable = errors.New("peer unavailable")

type Client struct {
	HTTPClient *http.Client
	Network    *mesh.Network
	Timeout    time.Duration
}

func (c *Client) request(ctx context.Context, method, url string, body any) (*http.Response, error) {
	var reader io.Reader
	if body != nil {
		payload, err := json.Marshal(body)
		if err != nil {
			return nil, err
		}
		if len(payload) > 64*1024 {
			return nil, errors.New("request body too large")
		}
		reader = bytes.NewReader(payload)
	}
	request, err := http.NewRequestWithContext(ctx, method, url, reader)
	if err != nil {
		return nil, err
	}
	if body != nil {
		request.Header.Set("Content-Type", "application/json")
	}

	var last error
	for attempt := 0; attempt < 5; attempt++ {
		response, err := c.HTTPClient.Do(request.Clone(ctx))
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

func (c *Client) Status(ctx context.Context, host string) (map[string]any, error) {
	return c.getObject(ctx, "http://"+host+":8080/peer/status")
}

func (c *Client) Processes(ctx context.Context, host string) (map[string]any, error) {
	return c.getObject(ctx, "http://"+host+":8080/peer/processes")
}

func (c *Client) getObject(ctx context.Context, url string) (map[string]any, error) {
	contextWithTimeout, cancel := context.WithTimeout(ctx, c.timeout())
	defer cancel()
	response, err := c.request(contextWithTimeout, http.MethodGet, url, nil)
	if err != nil {
		return nil, ErrPeerUnavailable
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return nil, ErrPeerUnavailable
	}
	var result map[string]any
	if err := json.NewDecoder(io.LimitReader(response.Body, 16*1024*1024)).Decode(&result); err != nil {
		return nil, err
	}
	return result, nil
}

func (c *Client) Trim(ctx context.Context, host string, processID int32) error {
	return c.control(ctx, host, "/peer/trim", map[string]any{
		"process_id": processID,
		"confirmed":  true,
	})
}

func (c *Client) Kill(ctx context.Context, host string, processID int32, startTime int64) error {
	return c.control(ctx, host, "/peer/kill", map[string]any{
		"process_id":         processID,
		"start_time_unix_ms": startTime,
		"confirmed":          true,
	})
}

func (c *Client) control(ctx context.Context, host, route string, body map[string]any) error {
	contextWithTimeout, cancel := context.WithTimeout(ctx, c.timeout())
	defer cancel()
	response, err := c.request(contextWithTimeout, http.MethodPost, "http://"+host+":8080"+route, body)
	if err != nil {
		return ErrPeerUnavailable
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return errors.New("peer rejected control request")
	}
	return nil
}

func (c *Client) Forward(ctx context.Context, host, route, rawQuery string, body any) (*http.Response, error) {
	if !allowedPeerRoutes[route] {
		return nil, errors.New("route not allowlisted")
	}
	if len(rawQuery) > 16384 {
		return nil, errors.New("query too large")
	}
	url := "http://" + host + ":8080" + route
	if rawQuery != "" {
		url += "?" + rawQuery
	}
	method := http.MethodGet
	if route == "/peer/trim" || route == "/peer/kill" {
		method = http.MethodPost
	}
	ctxWithTimeout, cancel := context.WithTimeout(ctx, c.timeout())
	defer cancel()
	return c.request(ctxWithTimeout, method, url, body)
}

func (c *Client) timeout() time.Duration {
	if c.Timeout <= 0 {
		return 30 * time.Second
	}
	return c.Timeout
}

func (c *Client) DialRetry(ctx context.Context, network, address string) (net.Conn, error) {
	if c.Network == nil {
		return nil, ErrPeerUnavailable
	}
	return c.Network.DialRetry(ctx, network, address)
}
