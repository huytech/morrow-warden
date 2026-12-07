package agent

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"time"
)

type Config struct {
	ServerURL       string        `json:"serverUrl"`
	EnrollmentToken string        `json:"enrollmentToken,omitempty"`
	AgentID         string        `json:"agentId,omitempty"`
	AgentToken      string        `json:"agentToken,omitempty"`
	Name            string        `json:"name,omitempty"`
	ApplyEnabled    bool          `json:"applyEnabled"`
	Interval        time.Duration `json:"-"`
	IntervalText    string        `json:"interval,omitempty"`
	ProtectedPorts  []int         `json:"protectedPorts,omitempty"`
	Path            string        `json:"-"`
}

func LoadConfig(path string) (Config, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return Config{}, err
	}
	var config Config
	if err := json.Unmarshal(raw, &config); err != nil {
		return Config{}, err
	}
	config.Path = path
	if config.ServerURL == "" {
		return Config{}, errors.New("serverUrl is required")
	}
	if config.IntervalText == "" {
		config.IntervalText = "15s"
	}
	config.Interval, err = time.ParseDuration(config.IntervalText)
	if err != nil || config.Interval < 5*time.Second {
		return Config{}, errors.New("interval must be at least 5s")
	}
	if len(config.ProtectedPorts) == 0 {
		config.ProtectedPorts = []int{22}
	}
	return config, nil
}

func (c Config) Save() error {
	if c.Path == "" {
		return errors.New("config path is empty")
	}
	raw, err := json.MarshalIndent(c, "", "  ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(c.Path), 0o750); err != nil {
		return err
	}
	tmp := c.Path + ".next"
	if err := os.WriteFile(tmp, raw, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, c.Path)
}
