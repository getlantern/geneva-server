package steering

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/getlantern/geneva/strategy"

	"github.com/getlantern/geneva-server/internal/adapter"
	"github.com/getlantern/geneva-server/internal/bpfc"
	"github.com/getlantern/geneva-server/internal/bpfdp"
	"github.com/getlantern/geneva-server/internal/engine"
	"github.com/getlantern/geneva-server/internal/netdev"
)

type fakeDatapath struct {
	mu          sync.Mutex
	port        uint16
	attached    bool
	active      uint32
	loaded      map[uint32]*strategy.Strategy
	delays      map[uint32]bool
	live        map[uint32]int
	retained    map[uint32]int
	counters    map[uint32]bpfdp.Counters
	loadErr     error
	setActiveEr error
	removeErr   error
	sweepCalls  int
}

func newFakeDatapath() *fakeDatapath {
	return &fakeDatapath{
		port:     443,
		loaded:   map[uint32]*strategy.Strategy{},
		delays:   map[uint32]bool{},
		live:     map[uint32]int{},
		retained: map[uint32]int{},
		counters: map[uint32]bpfdp.Counters{},
	}
}

func (f *fakeDatapath) Load(id uint32, s *strategy.Strategy) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.loadErr != nil {
		return f.loadErr
	}
	f.loaded[id] = s
	f.delays[id] = strings.Contains(s.String(), "sleep{")
	return nil
}

func (f *fakeDatapath) Remove(id uint32) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.removeErr != nil {
		return f.removeErr
	}
	delete(f.loaded, id)
	delete(f.delays, id)
	delete(f.live, id)
	delete(f.retained, id)
	return nil
}

func (f *fakeDatapath) Unload(id uint32) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	delete(f.loaded, id)
	delete(f.delays, id)
	return nil
}

func (f *fakeDatapath) SetActive(id uint32) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.setActiveEr != nil {
		return f.setActiveEr
	}
	f.active = id
	return nil
}

func (f *fakeDatapath) Delays(id uint32) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.delays[id]
}

func (f *fakeDatapath) FlowStats(time.Duration) (map[uint32]int, map[uint32]int, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	l := make(map[uint32]int, len(f.live))
	r := make(map[uint32]int, len(f.retained))
	for k, v := range f.live {
		l[k] = v
		if r[k] < v {
			r[k] = v
		}
	}
	for k, v := range f.retained {
		if v > r[k] {
			r[k] = v
		}
	}
	return l, r, nil
}

func (f *fakeDatapath) Counters(id uint32) (bpfdp.Counters, bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	c, ok := f.counters[id]
	return c, ok, nil
}

func (f *fakeDatapath) Total() (bpfdp.Counters, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	var total bpfdp.Counters
	for _, c := range f.counters {
		total.Add(c)
	}
	return total, nil
}

func (f *fakeDatapath) Sweep() (int, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.sweepCalls++
	n := 0
	for id := range f.retained {
		if f.loaded[id] == nil && f.live[id] == 0 {
			delete(f.retained, id)
			n++
		}
	}
	return n, nil
}

func (f *fakeDatapath) Attach() error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.attached = true
	return nil
}

func (f *fakeDatapath) Attached() bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.attached
}

func (f *fakeDatapath) Port() uint16 { return f.port }

type fakeHost struct {
	offloadsOn  bool
	fqInstalled bool
	installErr  error
	now         time.Time
}

type harness struct {
	t         *testing.T
	c         *Controller
	dp        *fakeDatapath
	host      *fakeHost
	stateFile string
	fatalCh   chan error
}

func newHarness(t *testing.T, opts ...func(*Config)) *harness {
	t.Helper()
	dp := newFakeDatapath()
	host := &fakeHost{offloadsOn: true, now: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)}
	stateFile := filepath.Join(t.TempDir(), "adapter-state.json")
	fatalCh := make(chan error, 1)
	cfg := Config{
		Iface:          "eth0",
		StateFile:      stateFile,
		Datapath:       dp,
		MaxGenerations: 3,
		CaptureOffloads: func(context.Context, string, string) (*netdev.Original, error) {
			if !host.offloadsOn {
				return &netdev.Original{Interface: "eth0"}, nil
			}
			return &netdev.Original{Interface: "eth0", Features: []string{"gso", "tso"}}, nil
		},
		DisableOffloads: func(context.Context, string, *netdev.Original) error {
			host.offloadsOn = false
			return nil
		},
		RestoreOffloads: func(context.Context, string, *netdev.Original) error {
			host.offloadsOn = true
			return nil
		},
		InstallFQ: func(string) (bool, error) {
			if host.installErr != nil {
				return false, host.installErr
			}
			host.fqInstalled = true
			return true, nil
		},
		RestoreFQ: func(string) error {
			host.fqInstalled = false
			return nil
		},
		Now: func() time.Time { return host.now },
		Fatal: func(err error) {
			select {
			case fatalCh <- err:
			default:
			}
		},
	}
	for _, fn := range opts {
		fn(&cfg)
	}
	c := New(cfg, nil)
	return &harness{t: t, c: c, dp: dp, host: host, stateFile: stateFile, fatalCh: fatalCh}
}

func (h *harness) start() {
	h.t.Helper()
	if err := h.c.Start(context.Background()); err != nil {
		h.t.Fatalf("Start: %v", err)
	}
}

func makeArtifact(t *testing.T, rev, dna string) adapter.Artifact {
	t.Helper()
	payload := []byte(dna)
	a, err := adapter.NewArtifact(adapter.ArtifactMetadata{
		Technique: adapter.TechniqueGeneva, Revision: rev, Digest: adapter.Digest(payload), Size: len(payload),
		AdapterProtocol: adapter.Version1, RequiredRuntimeName: adapter.RuntimeNameGeneva,
		RequiredRuntimeVersion: adapter.RuntimeVersionGeneva, SchemaVersion: adapter.SchemaVersionV1,
	}, payload)
	if err != nil {
		t.Fatalf("NewArtifact: %v", err)
	}
	return a
}

func TestLifecycleIdentityFencedAndRetryStable(t *testing.T) {
	ctx := context.Background()
	h := newHarness(t)
	h.start()

	a1 := makeArtifact(t, "rev-1", `[TCP:flags:S]-drop-| \/`)
	a2 := makeArtifact(t, "rev-2", `[TCP:flags:PA]-duplicate-| \/`)

	if err := h.c.Prepare(ctx, a1); err != nil {
		t.Fatal(err)
	}
	if err := h.c.Prepare(ctx, a1); err != nil {
		t.Fatalf("retry Prepare: %v", err)
	}
	if err := h.c.Verify(ctx, a1); err != nil {
		t.Fatal(err)
	}
	if err := h.c.ActivateForNewConnections(ctx, a1); err != nil {
		t.Fatal(err)
	}
	if err := h.c.ActivateForNewConnections(ctx, a1); err != nil {
		t.Fatalf("retry Activate: %v", err)
	}
	if h.dp.active != 1 {
		t.Fatalf("active = %d, want 1", h.dp.active)
	}

	// Swap to a2; a1 moves to draining.
	if err := h.c.Prepare(ctx, a2); err != nil {
		t.Fatal(err)
	}
	if err := h.c.ActivateForNewConnections(ctx, a2); err != nil {
		t.Fatal(err)
	}
	if h.dp.active != 2 {
		t.Fatalf("active = %d, want 2", h.dp.active)
	}

	// Stale deactivate for a1 is a fenced no-op.
	if err := h.c.DeactivateForNewConnections(ctx, a1.Identity()); err != nil {
		t.Fatal(err)
	}
	if h.dp.active != 2 {
		t.Fatalf("stale deactivate changed active to %d", h.dp.active)
	}

	// Deactivate for a2 clears active.
	if err := h.c.DeactivateForNewConnections(ctx, a2.Identity()); err != nil {
		t.Fatal(err)
	}
	if h.dp.active != 0 {
		t.Fatalf("active = %d, want 0", h.dp.active)
	}
}

func TestDrainAndGarbageCollection(t *testing.T) {
	ctx := context.Background()
	h := newHarness(t)
	h.start()

	a1 := makeArtifact(t, "rev-1", `[TCP:flags:S]-drop-| \/`)
	a2 := makeArtifact(t, "rev-2", `[TCP:flags:PA]-duplicate-| \/`)

	_ = h.c.Prepare(ctx, a1)
	_ = h.c.ActivateForNewConnections(ctx, a1)
	h.dp.live[1] = 2
	h.dp.retained[1] = 2

	_ = h.c.Prepare(ctx, a2)
	_ = h.c.ActivateForNewConnections(ctx, a2)

	res, err := h.c.Drain(ctx, a1.Identity())
	if err != nil || res.Complete || res.RemainingConnections != 2 {
		t.Fatalf("drain with live flows = %+v, %v", res, err)
	}

	// Live flows still present: GC keeps draining gen 1.
	if err := h.c.GarbageCollect(ctx, nil); err != nil {
		t.Fatal(err)
	}
	if h.dp.loaded[1] == nil {
		t.Fatal("GC removed draining generation")
	}

	// Flows finish -> Drain completes -> GC removes gen 1.
	h.dp.live[1] = 0
	h.dp.retained[1] = 0
	res, err = h.c.Drain(ctx, a1.Identity())
	if err != nil || !res.Complete {
		t.Fatalf("drain after 0 flows = %+v, %v", res, err)
	}
	if err := h.c.GarbageCollect(ctx, nil); err != nil {
		t.Fatal(err)
	}
	if h.dp.loaded[1] != nil {
		t.Fatal("gen 1 still loaded after GC")
	}
}

func TestPrepareEnforcesBudgetAndRejectsUnsupported(t *testing.T) {
	ctx := context.Background()
	h := newHarness(t, func(c *Config) { c.MaxGenerations = 2 })
	h.start()

	// Inbound sleep is rejected by bpfc.Check.
	bad := makeArtifact(t, "bad", `\/ [TCP:flags:SA]-sleep{0.1}-|`)
	if err := h.c.Prepare(ctx, bad); !errors.Is(err, engine.ErrInvalidStrategy) {
		t.Fatalf("inbound sleep err = %v, want ErrInvalidStrategy", err)
	}

	// Verifier rejection maps to ErrInvalidStrategy.
	h.dp.loadErr = fmt.Errorf("%w: verifier failed", bpfdp.ErrRejected)
	a1 := makeArtifact(t, "rev-1", `[TCP:flags:S]-drop-| \/`)
	if err := h.c.Prepare(ctx, a1); !errors.Is(err, engine.ErrInvalidStrategy) {
		t.Fatalf("verifier reject err = %v, want ErrInvalidStrategy", err)
	}
	h.dp.loadErr = nil

	// Budget of 2: 3rd prepare fails with ErrLifecycleConflict.
	a2 := makeArtifact(t, "rev-2", `[TCP:flags:PA]-duplicate-| \/`)
	a3 := makeArtifact(t, "rev-3", `[TCP:flags:A]-drop-| \/`)
	if err := h.c.Prepare(ctx, a1); err != nil {
		t.Fatal(err)
	}
	if err := h.c.Prepare(ctx, a2); err != nil {
		t.Fatal(err)
	}
	if err := h.c.Prepare(ctx, a3); !errors.Is(err, adapter.ErrLifecycleConflict) {
		t.Fatalf("3rd prepare err = %v, want ErrLifecycleConflict", err)
	}
}

func TestActivationFailureRestoresState(t *testing.T) {
	ctx := context.Background()
	h := newHarness(t)
	h.start()

	a1 := makeArtifact(t, "rev-1", `[TCP:flags:S]-drop-| \/`)
	_ = h.c.Prepare(ctx, a1)
	h.dp.setActiveEr = errors.New("bpf map put failed")
	if err := h.c.ActivateForNewConnections(ctx, a1); err == nil {
		t.Fatal("expected activation error")
	}
	if h.c.State().ActiveNew != 0 {
		t.Fatalf("ActiveNew = %d, want 0 after rollback", h.c.State().ActiveNew)
	}
	if !h.host.offloadsOn {
		t.Fatal("offloads were not restored after failed activation")
	}
}

func TestRestartReloadsAndQuarantinesCorruptState(t *testing.T) {
	ctx := context.Background()
	h := newHarness(t)
	h.start()

	a1 := makeArtifact(t, "rev-1", `[TCP:flags:S]-drop-| \/`)
	_ = h.c.Prepare(ctx, a1)
	_ = h.c.ActivateForNewConnections(ctx, a1)

	// Restart on same state file reloads gen 1 and restores active.
	h2 := newHarness(t, func(c *Config) { c.StateFile = h.stateFile })
	h2.start()
	if h2.dp.active != 1 || h2.c.State().ActiveNew != 1 {
		t.Fatalf("restart active = dp:%d state:%d", h2.dp.active, h2.c.State().ActiveNew)
	}

	// Operational load failure leaves state file intact.
	h3 := newHarness(t, func(c *Config) { c.StateFile = h.stateFile })
	h3.dp.loadErr = errors.New("ENOMEM")
	if err := h3.c.Start(ctx); err == nil {
		t.Fatal("expected operational start failure")
	}
	if _, err := os.Stat(h.stateFile); err != nil {
		t.Fatalf("state file was removed on operational error: %v", err)
	}

	// Corrupt state file is quarantined and remediated by a fresh activation.
	if err := os.WriteFile(h.stateFile, []byte(`{"version":3} trailing`), 0o600); err != nil {
		t.Fatal(err)
	}
	h4 := newHarness(t, func(c *Config) { c.StateFile = h.stateFile })
	h4.start()
	if !h4.c.State().Unsafe {
		t.Fatal("expected Unsafe after quarantine")
	}
	_ = h4.c.Prepare(ctx, a1)
	if err := h4.c.ActivateForNewConnections(ctx, a1); err != nil {
		t.Fatal(err)
	}
	if h4.c.State().Unsafe {
		t.Fatal("expected Unsafe cleared after activation")
	}
}

func TestRollbackRestagesCollectedArtifact(t *testing.T) {
	ctx := context.Background()
	h := newHarness(t)
	h.start()

	a1 := makeArtifact(t, "rev-1", `[TCP:flags:S]-drop-| \/`)
	a2 := makeArtifact(t, "rev-2", `[TCP:flags:PA]-duplicate-| \/`)

	_ = h.c.Prepare(ctx, a1)
	_ = h.c.ActivateForNewConnections(ctx, a1)
	_ = h.c.Prepare(ctx, a2)
	_ = h.c.ActivateForNewConnections(ctx, a2)
	_, _ = h.c.Drain(ctx, a1.Identity())
	_ = h.c.GarbageCollect(ctx, nil)

	if err := h.c.Rollback(ctx, a1); err != nil {
		t.Fatalf("Rollback: %v", err)
	}
	if h.c.DNA() != `[TCP:flags:S]-drop-| \/` {
		t.Fatalf("DNA after rollback = %q", h.c.DNA())
	}
}

func TestDurabilityFailureLatchesFatal(t *testing.T) {
	ctx := context.Background()
	h := newHarness(t, func(c *Config) {
		c.SyncDirectory = func(string) error { return errors.New("EIO") }
	})
	if err := h.c.Start(ctx); err == nil {
		t.Fatal("expected start to fail on dir sync error")
	}
	select {
	case err := <-h.fatalCh:
		if err == nil {
			t.Fatal("nil fatal error")
		}
	case <-time.After(time.Second):
		t.Fatal("fatal callback not invoked")
	}
	if !h.c.State().Unsafe {
		t.Fatal("expected Unsafe after durability failure")
	}
}

func TestOffloadsAndFQHoldLifecycle(t *testing.T) {
	ctx := context.Background()
	h := newHarness(t)
	h.start()

	sleeper := makeArtifact(t, "sleep-1", `[TCP:flags:SA]-sleep{0.1}-| \/`)
	_ = h.c.Prepare(ctx, sleeper)
	if !h.host.offloadsOn || h.host.fqInstalled {
		t.Fatal("Prepare should not touch host offloads or fq")
	}

	if err := h.c.ActivateForNewConnections(ctx, sleeper); err != nil {
		t.Fatal(err)
	}
	if h.host.offloadsOn || !h.host.fqInstalled {
		t.Fatalf("after activate: offloadsOn=%v fqInstalled=%v", h.host.offloadsOn, h.host.fqInstalled)
	}

	// Deactivate + drain -> offloads restored, fq held for MaxDelay.
	_ = h.c.DeactivateForNewConnections(ctx, sleeper.Identity())
	_, _ = h.c.Drain(ctx, sleeper.Identity())
	if !h.host.offloadsOn {
		t.Fatal("offloads not restored after drain")
	}
	if !h.host.fqInstalled {
		t.Fatal("fq removed before MaxDelay hold elapsed")
	}

	// Advance past MaxDelay and sweep -> fq removed.
	h.host.now = h.host.now.Add(bpfc.MaxDelay + time.Second)
	if _, err := h.c.Sweep(ctx); err != nil {
		t.Fatal(err)
	}
	if h.host.fqInstalled {
		t.Fatal("fq not removed after MaxDelay hold")
	}
}

func TestCloseRestoresHostAndFencesMutations(t *testing.T) {
	ctx := context.Background()
	h := newHarness(t)
	h.start()

	sleeper := makeArtifact(t, "sleep-1", `[TCP:flags:SA]-sleep{0.1}-| \/`)
	_ = h.c.Prepare(ctx, sleeper)
	_ = h.c.ActivateForNewConnections(ctx, sleeper)

	if err := h.c.Close(ctx); err != nil {
		t.Fatal(err)
	}
	if !h.host.offloadsOn || h.host.fqInstalled {
		t.Fatalf("after Close: offloadsOn=%v fqInstalled=%v", h.host.offloadsOn, h.host.fqInstalled)
	}
	if err := h.c.Prepare(ctx, makeArtifact(t, "rev-2", `[TCP:flags:S]-drop-| \/`)); err == nil {
		t.Fatal("Prepare succeeded after Close")
	}
	if _, err := h.c.Drain(ctx, sleeper.Identity()); err == nil {
		t.Fatal("Drain succeeded after Close")
	}
}

func TestInterfaceMismatchIsOperationalError(t *testing.T) {
	st := persistedState{
		Version:  persistedStateVersion,
		Offloads: &netdev.Original{Interface: "eth1", Features: []string{"gso"}},
	}
	b, _ := json.Marshal(st)
	h := newHarness(t)
	if err := os.WriteFile(h.stateFile, b, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := h.c.Start(context.Background()); err == nil || !strings.Contains(err.Error(), "eth1") {
		t.Fatalf("expected interface mismatch error, got %v", err)
	}
	// State file must NOT be quarantined on operational interface mismatch.
	if _, err := os.Stat(h.stateFile); err != nil {
		t.Fatalf("state file was quarantined: %v", err)
	}
}

func TestStatusReportsActivityAndSteering(t *testing.T) {
	ctx := context.Background()
	h := newHarness(t)
	h.start()

	a1 := makeArtifact(t, "rev-1", `[TCP:flags:S]-drop-| \/`)
	_ = h.c.Prepare(ctx, a1)
	_ = h.c.ActivateForNewConnections(ctx, a1)
	h.dp.counters[1] = bpfdp.Counters{PacketsIn: 10, Dropped: 3, Errors: 1, EmitFailed: 2}

	st, err := h.c.Status(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if !st.Steering.Active || st.Active == nil || *st.Active != a1.Identity() {
		t.Fatalf("unexpected status: %+v", st)
	}
	if len(st.Activity) != 1 || st.Activity[0].PacketsIn != 10 || st.Activity[0].Errors != 3 {
		t.Fatalf("unexpected activity: %+v", st.Activity)
	}
}
