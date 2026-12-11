package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/pprof"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/getlantern/geneva-server/internal/adapter"
	"github.com/getlantern/geneva-server/internal/bpfc"
	"github.com/getlantern/geneva-server/internal/bpfdp"
	"github.com/getlantern/geneva-server/internal/canary"
	"github.com/getlantern/geneva-server/internal/censor"
	"github.com/getlantern/geneva-server/internal/control"
	"github.com/getlantern/geneva-server/internal/steering"
	"github.com/getlantern/geneva-server/internal/telemetry"
)

// slogLogger adapts slog to the steering controller's printf-style logger.
type slogLogger struct{ l *slog.Logger }

func (s slogLogger) Infof(f string, a ...any)  { s.l.Info(fmt.Sprintf(f, a...)) }
func (s slogLogger) Errorf(f string, a ...any) { s.l.Error(fmt.Sprintf(f, a...)) }

const (
	// censorReadInterval bounds how often the censor counters are read; it
	// only has to be short enough that two /healthz calls differ.
	censorReadInterval = 2 * time.Second
	// sweepInterval is how often ended flows leave the flow table.
	sweepInterval = 30 * time.Second
)

func runServer(o *runCmd) (runResult error) {
	started := time.Now()
	log := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelInfo}))

	dp, err := bpfdp.Open(bpfdp.Config{
		Iface: o.Iface, Port: o.Port, BPFFS: o.BPFFSDir,
		FlowTableSize: o.FlowTableSize, Canary: o.Mode == "eval",
	})
	if err != nil {
		return fmt.Errorf("open datapath: %w", err)
	}
	log.Info("datapath loaded", "iface", o.Iface, "port", o.Port, "mode", o.Mode)

	// eval mode captures a per-market canary pool from tracked flows.
	var pool *canary.Pool
	if o.Mode == "eval" {
		pool = canary.NewPool(o.Market, o.CanaryCapacity)
		go func() {
			if err := dp.ReadCanary(pool.Observe); err != nil {
				log.Error("canary reader stopped", "err", err)
			}
		}()
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	fatalCause := make(chan error, 1)
	reportFatal := func(err error) {
		select {
		case fatalCause <- err:
		default:
		}
		stop()
	}

	ctrl := steering.New(steeringConfig(o, dp, func(err error) {
		log.Error("fatal adapter failure", "err", err)
		reportFatal(err)
	}), slogLogger{l: log})
	// Teardown detaches the datapath first, so traffic passes untouched, then
	// restores the NIC offloads and qdisc, and only then closes the datapath
	// and releases its bpffs lock: a successor that takes the lock earlier
	// would capture host settings this process is still restoring. The flow
	// table stays pinned: after a restart, open connections keep their
	// generation.
	defer func() {
		if err := dp.Detach(); err != nil {
			log.Error("datapath detach failed", "err", err)
			runResult = errors.Join(runResult, err)
		}
		closeCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if err := ctrl.Close(closeCtx); err != nil {
			log.Error("restore host settings failed", "err", err)
			runResult = errors.Join(runResult, err)
		}
		if err := dp.Close(false); err != nil {
			log.Error("datapath close failed", "err", err)
			runResult = errors.Join(runResult, err)
		}
	}()
	if err := ctrl.Start(ctx); err != nil {
		return err
	}

	go func() {
		t := time.NewTicker(sweepInterval)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				if _, err := ctrl.Sweep(ctx); err != nil {
					log.Error("flow table sweep failed", "err", err)
				}
			}
		}
	}()

	censorSrc := censor.NewKernelSource(func(context.Context) (map[string]uint64, error) {
		counts, err := dp.CensorCounts()
		if err != nil {
			return nil, err
		}
		out := make(map[string]uint64, len(counts))
		for e := censor.Event(0); int(e) < bpfc.NumCensorEvents; e++ {
			out[e.String()] = counts[e]
		}
		return out, nil
	}, censorReadInterval)

	verdicts := func() telemetry.Verdicts {
		c, err := dp.Total()
		if err != nil {
			log.Error("read datapath counters", "err", err)
		}
		return telemetry.Verdicts{
			Accepted: c.Unchanged, Dropped: c.Dropped, Modified: c.Tampered + c.Expanded,
			Reinjected: c.CloneOK, InjectFails: c.CloneFailed + c.EmitFailed,
		}
	}

	// Profiling is opt-in and separate from the control surface, which is
	// unauthenticated on a box that carries traffic.
	if o.PprofAddr != "" {
		pprofMux := http.NewServeMux()
		pprofMux.HandleFunc("/debug/pprof/", pprof.Index)
		pprofMux.HandleFunc("/debug/pprof/cmdline", pprof.Cmdline)
		pprofMux.HandleFunc("/debug/pprof/profile", pprof.Profile)
		pprofMux.HandleFunc("/debug/pprof/symbol", pprof.Symbol)
		pprofMux.HandleFunc("/debug/pprof/trace", pprof.Trace)
		pprofSrv := &http.Server{Addr: o.PprofAddr, Handler: pprofMux, ReadHeaderTimeout: 5 * time.Second}
		go func() {
			log.Warn("pprof enabled", "addr", o.PprofAddr)
			if err := pprofSrv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
				log.Error("pprof listener failed", "err", err)
			}
		}()
		defer func() {
			shCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel()
			_ = pprofSrv.Shutdown(shCtx)
		}()
	}

	// Metric export is opt-in: with no OTLP endpoint there is no collector.
	if telemetry.Enabled() {
		shutdown, err := telemetry.Init(ctx)
		if err != nil {
			return fmt.Errorf("init telemetry: %w", err)
		}
		defer shutdown()
		if err := telemetry.Register(telemetry.Providers{
			Mode: o.Mode, Market: o.Market, Engine: ctrl, Censor: censorSrc,
			Started: started, Verdicts: verdicts,
		}); err != nil {
			return fmt.Errorf("register metrics: %w", err)
		}
		log.Info("metric export enabled", "service", telemetry.ServiceName)
	} else {
		log.Info("metric export disabled: no OTEL_EXPORTER_OTLP_* endpoint configured")
	}

	api := control.New(control.Providers{
		Mode:    o.Mode,
		Version: version,
		Commit:  commit,
		Engine:  ctrl,
		Canary:  pool,
		Verdicts: func() any {
			d, err := dp.DispatchCounts()
			if err != nil {
				return map[string]string{"error": err.Error()}
			}
			return struct {
				telemetry.Verdicts
				bpfdp.DispatchCounts
			}{verdicts(), d}
		},
		InboundTCP: func() any { return censorSrc.Snapshot() },
		Steering:   func() any { return ctrl.State() },
		Health: func() error {
			state := ctrl.State()
			if state.Unsafe {
				return errors.New(state.IntegrityFailure)
			}
			return nil
		},
		Adapter: ctrl,
	})
	httpSrv := &http.Server{
		Addr:              o.ControlAddr,
		Handler:           api.Handler(),
		ReadHeaderTimeout: 5 * time.Second,
		// Bound the whole request read: artifact uploads call io.ReadAll.
		ReadTimeout: 30 * time.Second,
	}
	serveErr := make(chan error, 1)
	go func() {
		log.Info("control surface listening", "addr", o.ControlAddr)
		if err := httpSrv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Error("control surface failed", "err", err)
			serveErr <- err
			stop() // a dead control plane is fatal
		}
	}()
	defer func() {
		shCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = httpSrv.Shutdown(shCtx)
	}()

	<-ctx.Done()
	runResult = runtimeExitError(ctx.Err(), fatalCause, serveErr)
	if runResult == nil {
		log.Info("shutting down")
	}
	return runResult
}

// runtimeExitError preserves the difference systemd needs: operator shutdown
// is clean, while a durability failure or failed control listener exits
// nonzero.
func runtimeExitError(runErr error, fatalCause <-chan error, serveErr <-chan error) error {
	select {
	case fatalErr := <-fatalCause:
		return fmt.Errorf("fatal adapter failure: %w", fatalErr)
	default:
	}
	select {
	case serr := <-serveErr:
		return fmt.Errorf("control surface failed: %w", serr)
	default:
	}
	if errors.Is(runErr, context.Canceled) {
		return nil
	}
	return runErr
}

// steeringConfig maps the run flags onto the lifecycle controller. The
// adapter runtime version is the engine compatibility version, not the
// package build version: artifacts pin it exactly.
func steeringConfig(o *runCmd, dp steering.Datapath, fatal func(error)) steering.Config {
	return steering.Config{
		Iface:                     o.Iface,
		EthtoolPath:               o.EthtoolPath,
		StateFile:                 o.AdapterStateFile,
		Datapath:                  dp,
		DrainIdleTimeout:          o.DrainIdleTimeout,
		MaxGenerations:            o.MaxGenerations,
		MaxScopedGenerations:      o.MaxScopedGenerations,
		MaxEveryPacketGenerations: o.MaxEveryPacketGenerations,
		RuntimeVersion:            adapter.RuntimeVersionGeneva,
		Fatal:                     fatal,
	}
}
