package agent

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"truster/internal/model"
	"truster/internal/telemetry"
)

// Client communicates with the Truster server using optional TLS certificate pinning.
type Client struct {
	serverURL   string
	endpointID  string
	deviceToken string
	httpClient  *http.Client
}

// NewClient constructs a Truster API client. When tlsPin is non-empty, the client
// verifies the peer leaf certificate SHA-256 fingerprint against tlsPin in constant time,
// allowing safe communication with a self-signed Truster server before any CA is trusted.
func NewClient(serverURL, endpointID, deviceToken, tlsPin string) *Client {
	normalizedPin := strings.ToLower(strings.ReplaceAll(strings.TrimSpace(tlsPin), ":", ""))

	tlsCfg := &tls.Config{
		MinVersion: tls.VersionTLS12,
	}
	if normalizedPin != "" {
		tlsCfg.InsecureSkipVerify = true // verified strictly in VerifyPeerCertificate below
		tlsCfg.VerifyPeerCertificate = func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
			if len(rawCerts) == 0 {
				return errors.New("server presented no TLS certificate")
			}
			sum := sha256.Sum256(rawCerts[0])
			actual := hex.EncodeToString(sum[:])
			if subtle.ConstantTimeCompare([]byte(actual), []byte(normalizedPin)) != 1 {
				return fmt.Errorf("TLS certificate pin mismatch: got %s, expected %s", actual, normalizedPin)
			}
			return nil
		}
	}

	transport := &http.Transport{
		TLSClientConfig:       tlsCfg,
		ResponseHeaderTimeout: 15 * time.Second,
		IdleConnTimeout:       60 * time.Second,
	}

	return &Client{
		serverURL:   strings.TrimRight(strings.TrimSpace(serverURL), "/"),
		endpointID:  endpointID,
		deviceToken: deviceToken,
		httpClient: &http.Client{
			Transport: telemetry.WrapHTTPTransport(transport),
			Timeout:   30 * time.Second,
		},
	}
}

func (c *Client) Enroll(ctx context.Context, req model.EnrollRequest) (*model.EnrollResponse, error) {
	var resp model.EnrollResponse
	if err := c.doJSON(ctx, http.MethodPost, "/api/v1/agent/enroll", req, &resp, false); err != nil {
		return nil, err
	}
	return &resp, nil
}

func (c *Client) FetchManifest(ctx context.Context) (*model.SignedManifest, error) {
	var resp model.SignedManifest
	if err := c.doJSON(ctx, http.MethodGet, "/api/v1/agent/manifest", nil, &resp, true); err != nil {
		return nil, err
	}
	return &resp, nil
}

func (c *Client) SendReport(ctx context.Context, req model.AgentReportRequest) (int, error) {
	var resp struct {
		Status              string `json:"status"`
		PollIntervalSeconds int    `json:"poll_interval_seconds"`
	}
	if err := c.doJSON(ctx, http.MethodPost, "/api/v1/agent/report", req, &resp, true); err != nil {
		return 0, err
	}
	return resp.PollIntervalSeconds, nil
}

func (c *Client) doJSON(ctx context.Context, method, path string, body any, out any, auth bool) error {
	var reader io.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			return err
		}
		reader = bytes.NewReader(raw)
	}

	req, err := http.NewRequestWithContext(ctx, method, c.serverURL+path, reader)
	if err != nil {
		return err
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	req.Header.Set("Accept", "application/json")
	if auth {
		req.Header.Set("Authorization", "Bearer "+c.deviceToken)
		req.Header.Set("X-Truster-Endpoint-ID", c.endpointID)
	}

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	respBytes, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return err
	}
	if resp.StatusCode >= 400 {
		var errBody struct {
			Error string `json:"error"`
		}
		if json.Unmarshal(respBytes, &errBody) == nil && errBody.Error != "" {
			return fmt.Errorf("server HTTP %d: %s", resp.StatusCode, errBody.Error)
		}
		return fmt.Errorf("server HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(respBytes)))
	}
	if out != nil {
		if err := json.Unmarshal(respBytes, out); err != nil {
			return fmt.Errorf("decode server response: %w", err)
		}
	}
	return nil
}
