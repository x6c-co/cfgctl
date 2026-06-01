// Package metrics exposes cfgctl's Prometheus series on the agent's own port:
// the four spec-required series plus the quarantine gauge. Names are exact —
// existing Prometheus alerts key off them (DESIGN.md §7/§8). The agent must bind
// metrics_addr to the WG mesh in production so docker1's Prometheus can scrape.
package metrics

import (
	"context"
	"net/http"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promhttp"
)

// Metrics holds cfgctl's series and their registry.
type Metrics struct {
	reg            *prometheus.Registry
	appliedVersion prometheus.Gauge
	applySuccess   prometheus.Gauge
	lastApplyTS    prometheus.Gauge
	loadFailures   prometheus.Counter
	quarantined    prometheus.Gauge
}

// New builds and registers the series.
func New() *Metrics {
	m := &Metrics{
		reg: prometheus.NewRegistry(),
		appliedVersion: prometheus.NewGauge(prometheus.GaugeOpts{
			Name: "caddy_config_applied_version",
			Help: "Config version currently applied on this POP.",
		}),
		applySuccess: prometheus.NewGauge(prometheus.GaugeOpts{
			Name: "caddy_config_apply_success",
			Help: "Whether the last apply succeeded (1) or failed (0).",
		}),
		lastApplyTS: prometheus.NewGauge(prometheus.GaugeOpts{
			Name: "caddy_config_last_apply_timestamp",
			Help: "Unix time of the last successful apply.",
		}),
		loadFailures: prometheus.NewCounter(prometheus.CounterOpts{
			Name: "caddy_config_load_failures_total",
			Help: "Count of /load rejections/failures on this POP.",
		}),
		quarantined: prometheus.NewGauge(prometheus.GaugeOpts{
			Name: "caddy_config_quarantined_sites",
			Help: "Number of tenant sites currently excluded by quarantine on this POP.",
		}),
	}
	m.reg.MustRegister(m.appliedVersion, m.applySuccess, m.lastApplyTS, m.loadFailures, m.quarantined)
	return m
}

// SetAppliedVersion records the applied version.
func (m *Metrics) SetAppliedVersion(v int64) { m.appliedVersion.Set(float64(v)) }

// MarkApplySuccess sets apply_success and stamps last_apply_timestamp now.
func (m *Metrics) MarkApplySuccess(now time.Time) {
	m.applySuccess.Set(1)
	m.lastApplyTS.Set(float64(now.Unix()))
}

// MarkApplyFailure sets apply_success=0 and increments load_failures_total.
func (m *Metrics) MarkApplyFailure() {
	m.applySuccess.Set(0)
	m.loadFailures.Inc()
}

// SetQuarantined records how many sites are currently quarantined.
func (m *Metrics) SetQuarantined(n int) { m.quarantined.Set(float64(n)) }

// Handler returns the /metrics handler over cfgctl's registry only.
func (m *Metrics) Handler() http.Handler {
	return promhttp.HandlerFor(m.reg, promhttp.HandlerOpts{})
}

// Serve runs the metrics HTTP server on addr until ctx is cancelled, then shuts
// it down gracefully. Blocks; run in a goroutine.
func (m *Metrics) Serve(ctx context.Context, addr string) error {
	mux := http.NewServeMux()
	mux.Handle("/metrics", m.Handler())
	srv := &http.Server{Addr: addr, Handler: mux}
	go func() {
		<-ctx.Done()
		shutCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutCtx)
	}()
	if err := srv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
		return err
	}
	return nil
}
