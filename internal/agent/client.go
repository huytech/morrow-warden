package agent

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/huytech/morrow-warden/internal/model"
)

type Client struct {
	BaseURL, Token string
	HTTP           *http.Client
}

func NewClient(baseURL, token string) *Client {
	return &Client{BaseURL: strings.TrimRight(baseURL, "/"), Token: token, HTTP: &http.Client{Timeout: 20 * time.Second}}
}

func (c *Client) request(method, path string, input, output any) (int, error) {
	var body io.Reader
	if input != nil {
		raw, err := json.Marshal(input)
		if err != nil {
			return 0, err
		}
		body = bytes.NewReader(raw)
	}
	req, err := http.NewRequest(method, c.BaseURL+path, body)
	if err != nil {
		return 0, err
	}
	if input != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if c.Token != "" {
		req.Header.Set("Authorization", "Bearer "+c.Token)
	}
	res, err := c.HTTP.Do(req)
	if err != nil {
		return 0, err
	}
	defer res.Body.Close()
	if res.StatusCode < 200 || res.StatusCode >= 300 {
		raw, _ := io.ReadAll(io.LimitReader(res.Body, 4096))
		return res.StatusCode, fmt.Errorf("server returned %s: %s", res.Status, strings.TrimSpace(string(raw)))
	}
	if output != nil && res.StatusCode != http.StatusNoContent {
		if err := json.NewDecoder(res.Body).Decode(output); err != nil {
			return res.StatusCode, err
		}
	}
	return res.StatusCode, nil
}

func (c *Client) Enroll(req model.EnrollRequest) (model.EnrollResponse, error) {
	var out model.EnrollResponse
	_, err := c.request(http.MethodPost, "/api/v1/enroll", req, &out)
	return out, err
}
func (c *Client) Heartbeat(value model.Heartbeat) error {
	_, err := c.request(http.MethodPost, "/api/v1/agent/heartbeat", value, nil)
	return err
}
func (c *Client) NextAction() (*model.Action, error) {
	var out model.Action
	status, err := c.request(http.MethodGet, "/api/v1/agent/actions", nil, &out)
	if err != nil {
		return nil, err
	}
	if status == http.StatusNoContent {
		return nil, nil
	}
	return &out, nil
}
func (c *Client) Complete(id string, result model.ActionResult) error {
	if id == "" {
		return errors.New("action id is required")
	}
	_, err := c.request(http.MethodPost, "/api/v1/agent/actions/"+id+"/result", result, nil)
	return err
}
