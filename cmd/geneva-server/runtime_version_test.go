package main

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"github.com/getlantern/geneva/strategy"

	"github.com/getlantern/geneva-server/internal/adapter"
	"github.com/getlantern/geneva-server/internal/bpfdp"
	"github.com/getlantern/geneva-server/internal/netdev"
	"github.com/getlantern/geneva-server/internal/steering"
)

const testDNA = `[TCP:flags:S]-drop-| \/`

// memDatapath keeps generations in memory and counts no flows.
type memDatapath struct {
	loaded map[uint32]bool
	active uint32
}

func (m *memDatapath) Load(id uint32, _ *strategy.Strategy) error {
	m.loaded[id] = true
	return nil
}
func (m *memDatapath) Remove(id uint32) error                         { delete(m.loaded, id); return nil }
func (m *memDatapath) SetActive(id uint32) error                      { m.active = id; return nil }
func (*memDatapath) Delays(uint32) bool                               { return false }
func (m *memDatapath) Unload(id uint32) error                         { delete(m.loaded, id); return nil }
func (*memDatapath) FlowCounts(time.Duration) (map[uint32]int, error) { return map[uint32]int{}, nil }
func (*memDatapath) Retained() (map[uint32]int, error)                { return map[uint32]int{}, nil }
func (*memDatapath) Counters(uint32) (bpfdp.Counters, bool, error) {
	return bpfdp.Counters{}, true, nil
}
func (*memDatapath) Total() (bpfdp.Counters, error) { return bpfdp.Counters{}, nil }
func (*memDatapath) Sweep() (int, error)            { return 0, nil }
func (*memDatapath) Attach() error                  { return nil }
func (*memDatapath) Attached() bool                 { return true }
func (*memDatapath) Port() uint16                   { return 443 }

// withBuildVersion runs the process as if it had been built as build.
func withBuildVersion(t *testing.T, build string) {
	t.Helper()
	prev := version
	version = build
	t.Cleanup(func() { version = prev })
}

func newTestController(t *testing.T, stateFile string) *steering.Controller {
	t.Helper()
	cfg := steeringConfig(&runCmd{Iface: "eth0"}, &memDatapath{loaded: map[uint32]bool{}}, func(err error) { t.Errorf("fatal: %v", err) })
	cfg.StateFile = stateFile
	cfg.CaptureOffloads = func(context.Context, string, string) (*netdev.Original, error) {
		return &netdev.Original{Interface: "eth0"}, nil
	}
	cfg.FQState = func(string) (bool, bool, error) { return false, false, nil }
	c := steering.New(cfg, nil)
	if err := c.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	return c
}

func engineArtifact(t *testing.T) adapter.Artifact {
	t.Helper()
	return engineArtifactForRuntime(t, adapter.RuntimeVersionGeneva)
}

func engineArtifactForRuntime(t *testing.T, runtime string) adapter.Artifact {
	t.Helper()
	payload := []byte(testDNA)
	a, err := adapter.NewArtifact(adapter.ArtifactMetadata{
		Technique: adapter.TechniqueGeneva, Revision: "r1", Digest: adapter.Digest(payload), Size: len(payload),
		AdapterProtocol: adapter.Version1, RequiredRuntimeName: adapter.RuntimeNameGeneva,
		RequiredRuntimeVersion: runtime, SchemaVersion: adapter.SchemaVersionV1,
	}, payload)
	if err != nil {
		t.Fatal(err)
	}
	return a
}

// TestRuntimeVersionPinned pins the runtime version the adapter advertises.
// The eBPF datapath interprets strategies differently from the NFQUEUE
// engine of 0.0.4 (inbound sleep is rejected, inbound multi-output is
// emitted), so artifacts built for 0.0.4 must not prepare here.
func TestRuntimeVersionPinned(t *testing.T) {
	if adapter.RuntimeVersionGeneva != "0.0.5" {
		t.Fatalf("runtime version %q, want 0.0.5", adapter.RuntimeVersionGeneva)
	}
	c := newTestController(t, filepath.Join(t.TempDir(), "adapter.json"))
	a := engineArtifactForRuntime(t, "0.0.4")
	if err := c.Prepare(context.Background(), a); err == nil {
		t.Fatal("artifact for runtime 0.0.4 prepared")
	}
}

func TestDescriptorRuntimeVersionIsEngineVersionRegardlessOfBuild(t *testing.T) {
	for _, build := range []string{"dev", "0.0.4", "0.0.5", "9.9.9-rc1"} {
		t.Run(build, func(t *testing.T) {
			withBuildVersion(t, build)
			c := newTestController(t, filepath.Join(t.TempDir(), "adapter.json"))
			if got := c.Descriptor().RuntimeVersion; got != adapter.RuntimeVersionGeneva {
				t.Fatalf("descriptor runtime_version = %q under build %q, want %q", got, build, adapter.RuntimeVersionGeneva)
			}
		})
	}
}

func TestEngineVersionArtifactPreparesUnderDifferentBuild(t *testing.T) {
	withBuildVersion(t, "0.0.5-different-build")
	ctx := context.Background()
	c := newTestController(t, filepath.Join(t.TempDir(), "adapter.json"))
	artifact := engineArtifact(t)
	if err := c.Prepare(ctx, artifact); err != nil {
		t.Fatalf("prepare artifact requiring %q: %v", adapter.RuntimeVersionGeneva, err)
	}
	if err := c.Verify(ctx, artifact); err != nil {
		t.Fatal(err)
	}
	if err := c.ActivateForNewConnections(ctx, artifact); err != nil {
		t.Fatal(err)
	}
}

func TestPersistedStateSurvivesBuildUpgradeWithSameEngineVersion(t *testing.T) {
	ctx := context.Background()
	state := filepath.Join(t.TempDir(), "adapter.json")
	artifact := engineArtifact(t)

	withBuildVersion(t, "0.0.4")
	before := newTestController(t, state)
	if err := before.Prepare(ctx, artifact); err != nil {
		t.Fatal(err)
	}
	if err := before.Verify(ctx, artifact); err != nil {
		t.Fatal(err)
	}
	if err := before.ActivateForNewConnections(ctx, artifact); err != nil {
		t.Fatal(err)
	}
	active := before.State().ActiveNew

	version = "0.0.5"
	after := newTestController(t, state)
	st := after.State()
	if st.Unsafe || st.IntegrityFailure != "" || st.ActiveNew != active {
		t.Fatalf("restored state after build upgrade = %+v, want active generation %d", st, active)
	}
	quarantined, err := filepath.Glob(state + ".quarantine-*")
	if err != nil || len(quarantined) != 0 {
		t.Fatalf("quarantined state = %v, %v", quarantined, err)
	}
}
