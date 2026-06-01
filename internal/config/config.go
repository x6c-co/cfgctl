// Package config loads the agent's local YAML config (DESIGN.md §5/§8). Every
// field is overridable by flag/env in the CLI layer (precedence flag > env >
// file > default); this package owns the file shape and the built-in defaults.
package config

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"time"

	"gopkg.in/yaml.v3"
)

// Built-in defaults. metrics_addr defaults to localhost (secure); production
// templates it to <wg_mesh_v4>:9619 so docker1's Prometheus can scrape.
const (
	DefaultRqliteURL    = "http://127.0.0.1:4001"
	DefaultCaddyAdmin   = "http://localhost:2019"
	DefaultPollInterval = "15s"
	DefaultMetricsAddr  = "127.0.0.1:9619"
	DefaultStatePath    = "/var/lib/cfgctl/state.json"
	DefaultLogLevel     = "info"
	DefaultConfigPath   = "/etc/cfgctl/agent.yaml"
)

// Agent is the per-POP daemon config. PollInterval is kept as a string (e.g.
// "15s") for file/flag uniformity; use PollIntervalDuration to parse it.
type Agent struct {
	Region       string `yaml:"region"`
	RqliteURL    string `yaml:"rqlite_url"`
	CaddyAdmin   string `yaml:"caddy_admin"`
	PollInterval string `yaml:"poll_interval"`
	MetricsAddr  string `yaml:"metrics_addr"`
	StatePath    string `yaml:"state_path"`
	LogLevel     string `yaml:"log_level"`
}

// LoadAgentFile reads the YAML file at path. A missing file yields a zero Agent
// (so flags/env can fully supply config in dev); other read/parse errors fail.
func LoadAgentFile(path string) (Agent, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return Agent{}, nil
		}
		return Agent{}, fmt.Errorf("read config %s: %w", path, err)
	}
	var a Agent
	if err := yaml.Unmarshal(b, &a); err != nil {
		return Agent{}, fmt.Errorf("parse config %s: %w", path, err)
	}
	return a, nil
}

// ApplyDefaults fills empty fields with their built-in defaults (Region has no
// default — it is required).
func (a *Agent) ApplyDefaults() {
	if a.RqliteURL == "" {
		a.RqliteURL = DefaultRqliteURL
	}
	if a.CaddyAdmin == "" {
		a.CaddyAdmin = DefaultCaddyAdmin
	}
	if a.PollInterval == "" {
		a.PollInterval = DefaultPollInterval
	}
	if a.MetricsAddr == "" {
		a.MetricsAddr = DefaultMetricsAddr
	}
	if a.StatePath == "" {
		a.StatePath = DefaultStatePath
	}
	if a.LogLevel == "" {
		a.LogLevel = DefaultLogLevel
	}
}

// PollIntervalDuration parses PollInterval.
func (a Agent) PollIntervalDuration() (time.Duration, error) {
	d, err := time.ParseDuration(a.PollInterval)
	if err != nil {
		return 0, fmt.Errorf("poll_interval %q: %w", a.PollInterval, err)
	}
	return d, nil
}

// Validate checks the agent config is usable.
func (a Agent) Validate() error {
	if a.Region == "" {
		return errors.New("region is required (--region / CFGCTL_REGION / agent.yaml)")
	}
	if _, err := a.PollIntervalDuration(); err != nil {
		return err
	}
	return nil
}
