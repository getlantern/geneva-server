// Command geneva-server applies Geneva strategies to a proxy's TCP traffic at
// the outer IPv4/TCP packet layer; only a strategy that matches or tampers
// load reads or rewrites payload bytes. Each strategy is compiled to eBPF and runs at tcx on the proxy's
// interface.
//
// It runs in one of two modes:
//
//   - prod: the assigned strategy on a fleet box.
//   - eval: a candidate strategy on a dedicated test box, with a per-market
//     canary that captures real header field values for the GA brain.
//
// Both modes support immutable, identity-based lifecycle updates.
package main

import (
	"errors"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/alexflint/go-arg"
	"github.com/getlantern/geneva-server/internal/adapter"
	"github.com/getlantern/geneva-server/internal/engine"
)

var (
	version = "dev"
	commit  = "none"
)

// runCmd holds the flags for the run subcommand.
type runCmd struct {
	Mode                      string        `arg:"--mode" default:"prod" help:"operating mode: prod or eval"`
	Port                      uint16        `arg:"--port,required" help:"proxy TCP port strategies apply to"`
	Iface                     string        `arg:"--iface,required" help:"interface the proxy's traffic uses; the datapath attaches here and owns its NIC offloads"`
	BPFFSDir                  string        `arg:"--bpffs-dir" default:"/sys/fs/bpf/geneva-server" help:"directory on a bpffs mount where the flow table is pinned, so connections keep their generation across restarts"`
	FlowTableSize             uint32        `arg:"--flow-table-size" default:"262144" help:"connections the flow table tracks; a connection evicted from a full table passes unprocessed"`
	ControlAddr               string        `arg:"--control-addr" default:"127.0.0.1:8092" help:"address for the control/health HTTP surface"`
	Market                    string        `arg:"--market" default:"unknown" help:"market label for the eval-mode canary pool"`
	CanaryCapacity            int           `arg:"--canary-capacity" default:"64" help:"distinct values captured per field in eval mode"`
	EthtoolPath               string        `arg:"--ethtool" default:"ethtool" help:"path to the ethtool binary"`
	PprofAddr                 string        `arg:"--pprof-addr" help:"debug only: serve net/http/pprof on this address; never enable on a box carrying client traffic"`
	AdapterStateFile          string        `arg:"--adapter-state-file" default:"/var/lib/geneva-server/adapter-state.json" help:"durable local state for reconstructing generations after restart"`
	MaxGenerations            int           `arg:"--max-generations" default:"3" help:"maximum prepared/live generations"`
	MaxScopedGenerations      int           `arg:"--max-scoped-generations" help:"maximum handshake-scoped generations within the total generation budget (default: min(3, total))"`
	MaxEveryPacketGenerations int           `arg:"--max-every-packet-generations" help:"maximum every-packet generations within the total generation budget (default: min(2, total))"`
	DrainIdleTimeout          time.Duration `arg:"--drain-idle-timeout" default:"5m" help:"a connection idle this long no longer holds its generation's drain open (0 disables); flows killed on the path without a FIN otherwise hold it for days"`
}

// validateCmd holds the flags for the validate subcommand.
type validateCmd struct {
	Strategy string `arg:"positional" help:"Geneva strategy DNA to validate"`
	File     string `arg:"--file" help:"read the strategy DNA from a file"`
}

type cli struct {
	Run      *runCmd      `arg:"subcommand:run" help:"attach the eBPF datapath and serve control/health"`
	Validate *validateCmd `arg:"subcommand:validate" help:"parse, validate and compile a Geneva strategy DNA"`
}

func (cli) Description() string {
	return "geneva-server — server-side Geneva strategies on an eBPF datapath"
}

func (cli) Version() string {
	return fmt.Sprintf("geneva-server %s (%s)", version, commit)
}

var args cli

func main() {
	p := arg.MustParse(&args)
	var err error
	switch {
	case args.Run != nil:
		err = runCommand(args.Run)
	case args.Validate != nil:
		err = validateCommand(args.Validate)
	default:
		p.WriteUsage(os.Stdout)
		return
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}

func runCommand(o *runCmd) error {
	if err := o.validate(); err != nil {
		return err
	}
	return runServer(o)
}

// validateCommand checks a strategy DNA and returns an error if it is invalid
// or the datapath cannot run it. The GA pre-screen and CI use it to gate
// proposals before deployment. It needs no privileges.
func validateCommand(v *validateCmd) error {
	var dna string
	switch {
	case v.File != "":
		b, err := os.ReadFile(v.File)
		if err != nil {
			return fmt.Errorf("read strategy file: %w", err)
		}
		dna = strings.TrimSpace(string(b))
	case v.Strategy != "":
		dna = strings.TrimSpace(v.Strategy)
	default:
		return fmt.Errorf("provide a strategy as an argument or via --file")
	}
	if _, err := engine.Validate(dna); err != nil {
		return err
	}
	fmt.Println("strategy is valid")
	return nil
}

func (o *runCmd) validate() error {
	if o.Mode != "prod" && o.Mode != "eval" {
		return fmt.Errorf("invalid --mode %q (want prod or eval)", o.Mode)
	}
	if strings.TrimSpace(o.Iface) == "" {
		return errors.New("--iface is required")
	}
	if strings.TrimSpace(o.BPFFSDir) == "" {
		return errors.New("--bpffs-dir is required")
	}
	if o.FlowTableSize == 0 {
		return errors.New("--flow-table-size must be positive")
	}
	if o.MaxGenerations == 0 {
		o.MaxGenerations = 3
	}
	if o.MaxGenerations < 1 || o.MaxGenerations > int(adapter.MaxLiveGenerationBudget) {
		return fmt.Errorf("--max-generations must be between 1 and %d", adapter.MaxLiveGenerationBudget)
	}
	if o.MaxScopedGenerations == 0 {
		o.MaxScopedGenerations = min(3, o.MaxGenerations)
	}
	if o.MaxScopedGenerations < 1 || o.MaxScopedGenerations > o.MaxGenerations {
		return fmt.Errorf("--max-scoped-generations must be between 1 and --max-generations")
	}
	if o.MaxEveryPacketGenerations == 0 {
		o.MaxEveryPacketGenerations = min(2, o.MaxGenerations)
	}
	if o.MaxEveryPacketGenerations < 1 || o.MaxEveryPacketGenerations > o.MaxGenerations {
		return fmt.Errorf("--max-every-packet-generations must be between 1 and --max-generations")
	}
	if o.DrainIdleTimeout < 0 {
		return errors.New("--drain-idle-timeout must not be negative")
	}
	if o.Mode == "prod" && strings.TrimSpace(o.AdapterStateFile) == "" {
		return errors.New("authoritative prod mode requires --adapter-state-file for durable generation reconstruction and rollback continuity")
	}
	return nil
}
