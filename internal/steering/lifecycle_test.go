package steering

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/getlantern/geneva/strategy"

	"github.com/getlantern/geneva-server/internal/adapter"
	"github.com/getlantern/geneva-server/internal/bpfc"
	"github.com/getlantern/geneva-server/internal/bpfdp"
	"github.com/getlantern/geneva-server/internal/engine"
	"github.com/getlantern/geneva-server/internal/netdev"
)

const (
	genOneDNA      = `[TCP:flags:S]-drop-| \/`
	genTwoDNA      = `[TCP:flags:S]-duplicate-| \/`
	everyPacketDNA = `[TCP:load:GET]-duplicate-| \/`
	sleepDNA       = `[TCP:flags:SA]-sleep{0.2}-| \/`
	idleDNA        = `\/`
)

func lifecycleArtifact(t *testing.T, revision, dna string) adapter.Artifact {
	return lifecycleArtifactForRuntime(t, revision, dna, adapter.RuntimeVersionGeneva)
}

func lifecycleArtifactForRuntime(t *testing.T, revision, dna, runtimeVersion string) adapter.Artifact {
	t.Helper()
	payload := []byte(dna)
	a, err := adapter.NewArtifact(adapter.ArtifactMetadata{
		Technique: adapter.TechniqueGeneva, Revision: revision, Digest: adapter.Digest(payload), Size: len(payload),
		AdapterProtocol: adapter.Version1, RequiredRuntimeName: adapter.RuntimeNameGeneva,
		RequiredRuntimeVersion: runtimeVersion, SchemaVersion: adapter.SchemaVersionV1,
	}, payload)
	if err != nil {
		t.Fatal(err)
	}
	return a
}

// fakeDatapath records what the controller asks of the kernel.
type fakeDatapath struct {
	loaded    map[uint32]*strategy.Strategy
	active    uint32
	flows     map[uint32]int
	idle      map[uint32]int // flows past any drain idle timeout
	closing   map[uint32]int // reset flows the sweep has not deleted yet
	counters  map[uint32]bpfdp.Counters
	attached  bool
	swept     int
	events    []string
	loadErr   error
	loadFail  map[uint32]error // per generation, after loadErr
	activeErr error
}

func newFakeDatapath() *fakeDatapath {
	return &fakeDatapath{
		loaded: map[uint32]*strategy.Strategy{}, flows: map[uint32]int{}, idle: map[uint32]int{},
		closing: map[uint32]int{}, counters: map[uint32]bpfdp.Counters{}, loadFail: map[uint32]error{},
	}
}

func (f *fakeDatapath) Load(id uint32, s *strategy.Strategy) error {
	if f.loadErr != nil {
		return f.loadErr
	}
	if err := f.loadFail[id]; err != nil {
		return err
	}
	if f.loaded[id] != nil {
		return fmt.Errorf("generation %d is already loaded", id)
	}
	f.loaded[id] = s
	f.events = append(f.events, fmt.Sprintf("load %d", id))
	return nil
}

func (f *fakeDatapath) Remove(id uint32) error {
	if f.loaded[id] == nil {
		return fmt.Errorf("generation %d is not loaded", id)
	}
	if f.active == id {
		return fmt.Errorf("generation %d is active", id)
	}
	delete(f.loaded, id)
	delete(f.flows, id)
	delete(f.idle, id)
	delete(f.closing, id)
	f.events = append(f.events, fmt.Sprintf("remove %d", id))
	return nil
}

func (f *fakeDatapath) Unload(id uint32) error {
	if f.loaded[id] == nil {
		return nil
	}
	delete(f.loaded, id)
	f.events = append(f.events, fmt.Sprintf("unload %d", id))
	return nil
}

func (f *fakeDatapath) Retained() (map[uint32]int, error) {
	out, _ := f.FlowCounts(0)
	for id, n := range f.closing {
		out[id] += n
	}
	return out, nil
}

func (f *fakeDatapath) SetActive(id uint32) error {
	if f.activeErr != nil {
		return f.activeErr
	}
	if id != 0 && f.loaded[id] == nil {
		return fmt.Errorf("generation %d is not loaded", id)
	}
	f.active = id
	f.events = append(f.events, fmt.Sprintf("active %d", id))
	return nil
}

func (f *fakeDatapath) Delays(id uint32) bool {
	s := f.loaded[id]
	return s != nil && strings.Contains(s.String(), "sleep")
}

func (f *fakeDatapath) FlowCounts(idleAfter time.Duration) (map[uint32]int, error) {
	out := map[uint32]int{}
	for id, n := range f.flows {
		out[id] = n
	}
	if idleAfter == 0 {
		for id, n := range f.idle {
			out[id] += n
		}
	}
	return out, nil
}

func (f *fakeDatapath) Counters(id uint32) (bpfdp.Counters, bool, error) {
	if f.loaded[id] == nil {
		return bpfdp.Counters{}, false, nil
	}
	return f.counters[id], true, nil
}

func (f *fakeDatapath) Total() (bpfdp.Counters, error) {
	var out bpfdp.Counters
	for _, c := range f.counters {
		out.Add(c)
	}
	return out, nil
}

func (f *fakeDatapath) Sweep() (int, error) {
	n := 0
	for id, c := range f.flows {
		if f.loaded[id] == nil {
			n += c
			delete(f.flows, id)
		}
	}
	// Every reset flow is past its grace period by the next sweep.
	for id, c := range f.closing {
		n += c
		delete(f.closing, id)
	}
	f.swept++
	return n, nil
}

func (f *fakeDatapath) Attach() error {
	f.attached = true
	f.events = append(f.events, "attach")
	return nil
}

func (f *fakeDatapath) Attached() bool { return f.attached }
func (f *fakeDatapath) Port() uint16   { return 443 }

// fakeHost stands in for ethtool and the qdisc.
type fakeHost struct {
	offloadsOff bool
	captured    int
	preDisabled bool
	gsoOnly     bool // only gso_max_segs needs lowering
	restoreErr  error
	fq          bool // the root is the fq InstallFQ installs
	honours     bool // the root is someone else's fq
	raced       bool // someone else's fq appears as InstallFQ runs
	ackLost     bool // InstallFQ installs fq but reports an error
	stateErr    error
	// failReadback fails FQState while our fq is installed.
	failReadback bool
	// createRaced: someone else's fq appears and InstallFQ's create fails.
	createRaced bool
	// onRead runs after each FQState read.
	onRead func()
}

func (h *fakeHost) configure(cfg *Config) {
	cfg.Iface = "eth0"
	cfg.CaptureOffloads = func(context.Context, string, string) (*netdev.Original, error) {
		h.captured++
		if h.preDisabled {
			return &netdev.Original{Interface: "eth0"}, nil
		}
		if h.gsoOnly {
			return &netdev.Original{Interface: "eth0", GSOMaxSegs: 64}, nil
		}
		return &netdev.Original{Interface: "eth0", Features: []string{"gro"}}, nil
	}
	cfg.DisableOffloads = func(context.Context, string, *netdev.Original) error { h.offloadsOff = true; return nil }
	cfg.RestoreOffloads = func(context.Context, string, *netdev.Original) error {
		if h.restoreErr != nil {
			return h.restoreErr
		}
		h.offloadsOff = false
		return nil
	}
	cfg.FQState = func(string) (bool, bool, error) {
		if h.onRead != nil {
			defer h.onRead()
		}
		if h.stateErr != nil {
			return false, false, h.stateErr
		}
		if h.failReadback && h.fq {
			return false, false, errors.New("list qdiscs: no buffer space available")
		}
		return h.honours || h.fq, h.fq, nil
	}
	cfg.InstallFQ = func(string) (bool, error) {
		if h.createRaced {
			h.honours = true
			return false, errors.New("install fq: file exists")
		}
		if h.ackLost {
			h.fq = true
			return false, errors.New("receive acknowledgment: no buffer space available")
		}
		if h.raced {
			h.honours = true
			return false, nil
		}
		h.fq = true
		return true, nil
	}
	cfg.RestoreFQ = func(string) error { h.fq = false; return nil }
}

type harness struct {
	t     *testing.T
	dp    *fakeDatapath
	host  *fakeHost
	state string
	cfg   Config
	c     *Controller
	fatal chan error
	clock time.Time
}

func newHarness(t *testing.T) *harness {
	t.Helper()
	h := &harness{t: t, dp: newFakeDatapath(), host: &fakeHost{}, state: filepath.Join(t.TempDir(), "state.json"), fatal: make(chan error, 4)}
	h.clock = time.Unix(1_800_000_000, 0)
	h.cfg = Config{StateFile: h.state, Datapath: h.dp, Fatal: func(err error) { h.fatal <- err }, Now: func() time.Time { return h.clock }}
	h.host.configure(&h.cfg)
	h.start()
	return h
}

// start builds a controller on the harness's datapath and state, as a
// restarted process would.
func (h *harness) start() {
	h.t.Helper()
	h.c = New(h.cfg, nil)
	if err := h.c.Start(context.Background()); err != nil {
		h.t.Fatal(err)
	}
}

// restart simulates a new process: a fresh datapath with only the pinned
// flows surviving.
func (h *harness) restart() {
	h.t.Helper()
	flows := h.dp.flows
	h.dp = newFakeDatapath()
	h.dp.flows = flows
	h.cfg.Datapath = h.dp
	h.start()
}

// settle lets the longest packet delay pass and runs a sweep, as the
// periodic one would: fq that is no longer needed goes then.
func (h *harness) settle() {
	h.t.Helper()
	h.clock = h.clock.Add(bpfc.MaxDelay)
	if _, err := h.c.Sweep(context.Background()); err != nil {
		h.t.Fatal(err)
	}
}

func (h *harness) prepare(a adapter.Artifact) {
	h.t.Helper()
	if err := h.c.Prepare(context.Background(), a); err != nil {
		h.t.Fatalf("prepare %s: %v", a.Identity().Revision, err)
	}
}

func (h *harness) activate(a adapter.Artifact) {
	h.t.Helper()
	if err := h.c.ActivateForNewConnections(context.Background(), a); err != nil {
		h.t.Fatalf("activate %s: %v", a.Identity().Revision, err)
	}
}

func (h *harness) id(a adapter.Artifact) uint32 {
	h.t.Helper()
	h.c.mu.Lock()
	defer h.c.mu.Unlock()
	id, gen, err := h.c.generationForIdentityLocked(a.Identity())
	if err != nil || gen == nil {
		h.t.Fatalf("%s is not prepared: %v", a.Identity().Revision, err)
	}
	return id
}

func TestResourceClassOnlyTreatsEstablishmentAsScoped(t *testing.T) {
	exact := func(value uint8) Selector {
		return Selector{Flags: []FlagMatch{{Mask: 0xff, Value: value}}}
	}
	cases := []struct {
		name  string
		scope Scope
		want  string
	}{
		{"SYN only", Scope{Outbound: exact(0x02)}, resourceHandshake},
		{"SYN ACK", Scope{Inbound: exact(0x12)}, resourceHandshake},
		{"ACK", Scope{Outbound: exact(0x10)}, resourceEvery},
		{"PSH ACK", Scope{Outbound: exact(0x18)}, resourceEvery},
		{"mixed", Scope{Outbound: Selector{Flags: []FlagMatch{{Mask: 0xff, Value: 0x02}, {Mask: 0xff, Value: 0x10}}}}, resourceEvery},
		{"absent flags constraint", Scope{Outbound: Selector{Any: true}}, resourceEvery},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := resourceClass(tc.scope); got != tc.want {
				t.Fatalf("resource class = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestLifecycleIsIdentityFencedAndRetryStable(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	if !h.dp.attached || h.dp.active != 0 {
		t.Fatalf("start: attached %v active %d", h.dp.attached, h.dp.active)
	}
	one := lifecycleArtifact(t, "one", genOneDNA)
	two := lifecycleArtifact(t, "two", genTwoDNA)

	if err := h.c.Verify(ctx, one); !errors.Is(err, adapter.ErrLifecycleConflict) {
		t.Fatalf("verify before prepare: %v", err)
	}
	if err := h.c.ActivateForNewConnections(ctx, one); !errors.Is(err, adapter.ErrLifecycleConflict) {
		t.Fatalf("activate before prepare: %v", err)
	}
	h.prepare(one)
	h.prepare(one) // idempotent
	if err := h.c.Verify(ctx, one); err != nil {
		t.Fatal(err)
	}
	if h.dp.active != 0 || len(h.dp.loaded) != 1 {
		t.Fatalf("prepare changed assignment: active %d loaded %d", h.dp.active, len(h.dp.loaded))
	}
	h.activate(one)
	h.activate(one)
	if h.dp.active != h.id(one) {
		t.Fatalf("datapath active %d", h.dp.active)
	}

	h.prepare(two)
	h.activate(two)
	st := h.c.State()
	if st.ActiveNew != h.id(two) || st.Previous != h.id(one) {
		t.Fatalf("state %+v", st)
	}
	if phase := st.Generations[0].Phase; phase != PhaseDraining {
		t.Fatalf("previous generation phase %q", phase)
	}

	// A stale deactivation for the previous artifact is a no-op.
	if err := h.c.DeactivateForNewConnections(ctx, one.Identity()); err != nil {
		t.Fatal(err)
	}
	if h.dp.active != h.id(two) {
		t.Fatal("stale deactivation changed the active generation")
	}
	if err := h.c.DeactivateForNewConnections(ctx, two.Identity()); err != nil {
		t.Fatal(err)
	}
	if h.dp.active != 0 || h.c.State().ActiveNew != 0 {
		t.Fatal("deactivation left a generation active")
	}
	if err := h.c.DeactivateForNewConnections(ctx, two.Identity()); err != nil {
		t.Fatal(err)
	}
}

func TestDrainAndGarbageCollection(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	one := lifecycleArtifact(t, "one", genOneDNA)
	two := lifecycleArtifact(t, "two", genTwoDNA)
	h.prepare(one)
	h.activate(one)
	idOne := h.id(one)
	h.dp.flows[idOne] = 2
	h.prepare(two)
	h.activate(two)

	if _, err := h.c.Drain(ctx, two.Identity()); !errors.Is(err, adapter.ErrLifecycleConflict) {
		t.Fatalf("drain of the active generation: %v", err)
	}
	res, err := h.c.Drain(ctx, one.Identity())
	if err != nil || res.Complete || res.RemainingConnections != 2 {
		t.Fatalf("drain: %+v %v", res, err)
	}
	status, err := h.c.Status(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(status.Draining) != 1 || status.Draining[0].RemainingConnections != 2 {
		t.Fatalf("status draining %+v", status.Draining)
	}
	// GC keeps draining generations.
	if err := h.c.GarbageCollect(ctx, nil); err != nil {
		t.Fatal(err)
	}
	if h.dp.loaded[idOne] == nil {
		t.Fatal("GC unloaded a draining generation")
	}

	h.dp.flows[idOne] = 0
	res, err = h.c.Drain(ctx, one.Identity())
	if err != nil || !res.Complete {
		t.Fatalf("drain at zero: %+v %v", res, err)
	}
	// Kept artifacts survive.
	if err := h.c.GarbageCollect(ctx, []adapter.ArtifactIdentity{one.Identity()}); err != nil {
		t.Fatal(err)
	}
	if h.dp.loaded[idOne] == nil {
		t.Fatal("GC unloaded a kept generation")
	}
	if err := h.c.GarbageCollect(ctx, nil); err != nil {
		t.Fatal(err)
	}
	if h.dp.loaded[idOne] != nil || h.c.State().Previous != 0 {
		t.Fatal("GC kept a drained generation")
	}
	if res, err := h.c.Drain(ctx, one.Identity()); err != nil || !res.Complete {
		t.Fatalf("drain of a collected artifact: %+v %v", res, err)
	}
	// Its ID is free again.
	three := lifecycleArtifact(t, "three", genOneDNA)
	h.prepare(three)
	if h.id(three) != idOne {
		t.Fatalf("collected ID %d not reused, got %d", idOne, h.id(three))
	}
}

func TestGarbageCollectRefusesLiveFlows(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	one := lifecycleArtifact(t, "one", genOneDNA)
	h.prepare(one)
	h.activate(one)
	if err := h.c.DeactivateForNewConnections(ctx, one.Identity()); err != nil {
		t.Fatal(err)
	}
	id := h.id(one)
	h.dp.flows[id] = 1
	h.c.mu.Lock()
	h.c.generations[id].Phase = PhaseDrained
	h.c.mu.Unlock()
	if err := h.c.GarbageCollect(ctx, nil); !errors.Is(err, adapter.ErrLifecycleConflict) {
		t.Fatalf("GC with a live flow: %v", err)
	}
}

func TestPrepareEnforcesBudgets(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	for i := range 3 {
		h.prepare(lifecycleArtifact(t, fmt.Sprintf("r%d", i), fmt.Sprintf(`[TCP:flags:S]-tamper{TCP:window:replace:%d}-| \/`, i+1)))
	}
	if err := h.c.Prepare(ctx, lifecycleArtifact(t, "r3", genTwoDNA)); !errors.Is(err, adapter.ErrLifecycleConflict) {
		t.Fatalf("fourth generation: %v", err)
	}

	h2 := newHarness(t)
	h2.prepare(lifecycleArtifact(t, "e1", everyPacketDNA))
	h2.prepare(lifecycleArtifact(t, "e2", `[TCP:flags:A]-duplicate-| \/`))
	err := h2.c.Prepare(ctx, lifecycleArtifact(t, "e3", `[TCP:flags:PA]-duplicate-| \/`))
	if !errors.Is(err, adapter.ErrLifecycleConflict) {
		t.Fatalf("third every-packet generation: %v", err)
	}
	if len(h2.dp.loaded) != 2 {
		t.Fatalf("rejected generation stayed loaded: %d", len(h2.dp.loaded))
	}
}

func TestPrepareRejectsWhatTheDatapathCannotRun(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	if err := h.c.Prepare(ctx, lifecycleArtifact(t, "sleepy", `\/ [TCP:flags:A]-sleep{0.1}-|`)); !errors.Is(err, engine.ErrInvalidStrategy) {
		t.Fatalf("inbound sleep: %v", err)
	}
	h.dp.loadErr = errors.New("verifier says no")
	if err := h.c.Prepare(ctx, lifecycleArtifact(t, "one", genOneDNA)); err == nil {
		t.Fatal("prepared a generation the kernel rejected")
	}
	if len(h.c.State().Generations) != 0 {
		t.Fatal("rejected generation recorded")
	}
	if err := h.c.ActivateForNewConnections(ctx, lifecycleArtifact(t, "idle", idleDNA)); !errors.Is(err, adapter.ErrLifecycleConflict) {
		t.Fatalf("activate unprepared idle: %v", err)
	}
	h.dp.loadErr = nil
	idle := lifecycleArtifact(t, "idle", idleDNA)
	h.prepare(idle)
	if err := h.c.ActivateForNewConnections(ctx, idle); !errors.Is(err, adapter.ErrLifecycleConflict) {
		t.Fatalf("activate idle strategy: %v", err)
	}
}

func TestActivationFailureRestoresState(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	one := lifecycleArtifact(t, "one", genOneDNA)
	two := lifecycleArtifact(t, "two", genTwoDNA)
	h.prepare(one)
	h.activate(one)
	h.prepare(two)
	h.dp.activeErr = errors.New("map update failed")
	if err := h.c.ActivateForNewConnections(ctx, two); err == nil {
		t.Fatal("activation succeeded")
	}
	st := h.c.State()
	if st.ActiveNew != h.id(one) || h.dp.active != h.id(one) {
		t.Fatalf("after failed activation: state %d datapath %d", st.ActiveNew, h.dp.active)
	}
	h.restart()
	if got := h.c.State().ActiveNew; got != h.id(one) {
		t.Fatalf("durable active after failed activation: %d", got)
	}
}

func TestRestartReloadsGenerationsAndRestoresActive(t *testing.T) {
	h := newHarness(t)
	one := lifecycleArtifact(t, "one", genOneDNA)
	two := lifecycleArtifact(t, "two", genTwoDNA)
	h.prepare(one)
	h.activate(one)
	h.prepare(two)
	h.activate(two)
	idOne, idTwo := h.id(one), h.id(two)
	h.dp.flows[idOne] = 3
	h.dp.flows[7] = 5 // a generation no state names

	h.restart()
	if h.dp.loaded[idOne] == nil || h.dp.loaded[idTwo] == nil {
		t.Fatalf("generations not reloaded: %v", h.dp.events)
	}
	if h.dp.active != idTwo || !h.dp.attached {
		t.Fatalf("active %d attached %v", h.dp.active, h.dp.attached)
	}
	if h.dp.flows[7] != 0 || h.dp.flows[idOne] != 3 {
		t.Fatalf("flows after restart: %v", h.dp.flows)
	}
	// Loading happens before assignment and attachment.
	if want := []string{fmt.Sprintf("load %d", idOne), fmt.Sprintf("load %d", idTwo), fmt.Sprintf("active %d", idTwo), "attach"}; strings.Join(h.dp.events, ",") != strings.Join(want, ",") {
		t.Fatalf("events %v, want %v", h.dp.events, want)
	}
	st := h.c.State()
	if st.Previous != idOne || st.Generations[0].Phase != PhaseDraining {
		t.Fatalf("state after restart %+v", st)
	}
	if err := h.c.Verify(context.Background(), two); err != nil {
		t.Fatal(err)
	}
}

// TestRestartOperationalLoadFailureKeepsState pins that a load failure
// that is not a rejection fails the start and leaves durable state and
// pinned flows alone, while a rejection quarantines the state.
func TestRestartOperationalLoadFailureKeepsState(t *testing.T) {
	h := newHarness(t)
	one := lifecycleArtifact(t, "one", genOneDNA)
	h.prepare(one)
	h.activate(one)
	id := h.id(one)
	h.dp.flows[id] = 2
	before, err := os.ReadFile(h.state)
	if err != nil {
		t.Fatal(err)
	}

	flows := h.dp.flows
	h.dp = newFakeDatapath()
	h.dp.flows = flows
	h.dp.loadErr = errors.New("cannot allocate memory")
	h.cfg.Datapath = h.dp
	h.c = New(h.cfg, nil)
	if err := h.c.Start(context.Background()); err == nil {
		t.Fatal("start succeeded with a generation that failed to load")
	}
	after, err := os.ReadFile(h.state)
	if err != nil {
		t.Fatal(err)
	}
	if string(after) != string(before) || h.dp.flows[id] != 2 {
		t.Fatalf("state or flows changed: flows %v", h.dp.flows)
	}

	h.dp.loadErr = nil
	h.start()
	if h.dp.active != id || h.c.State().Unsafe {
		t.Fatalf("recovery: active %d state %+v", h.dp.active, h.c.State())
	}

	flows = h.dp.flows
	h.dp = newFakeDatapath()
	h.dp.flows = flows
	h.dp.loadErr = fmt.Errorf("%w: verifier", bpfdp.ErrRejected)
	h.cfg.Datapath = h.dp
	h.start()
	if !h.c.State().Unsafe || h.dp.active != 0 {
		t.Fatalf("rejected generation not quarantined: %+v", h.c.State())
	}
}

func TestRestartRequiresExactRuntimeVersion(t *testing.T) {
	h := newHarness(t)
	h.prepare(lifecycleArtifact(t, "one", genOneDNA))
	h.cfg.RuntimeVersion = "9.9.9"
	h.restart()
	st := h.c.State()
	if !st.Unsafe || len(st.Generations) != 0 || !strings.Contains(st.IntegrityFailure, "quarantined") {
		t.Fatalf("incompatible state not quarantined: %+v", st)
	}
	matches, _ := filepath.Glob(h.state + ".quarantine-*")
	if len(matches) != 1 {
		t.Fatalf("quarantine files %v", matches)
	}
}

func TestCorruptStateIsQuarantinedAndRemediatedByActivation(t *testing.T) {
	h := newHarness(t)
	one := lifecycleArtifact(t, "one", genOneDNA)
	h.prepare(one)
	h.activate(one)
	h.dp.flows[h.id(one)] = 4
	if err := os.WriteFile(h.state, []byte("{not json"), 0o600); err != nil {
		t.Fatal(err)
	}
	h.restart()
	st := h.c.State()
	if !st.Unsafe || st.ActiveNew != 0 || h.dp.active != 0 {
		t.Fatalf("corrupt state: %+v", st)
	}
	if len(h.dp.flows) != 0 {
		t.Fatalf("flows of unknown generations kept: %v", h.dp.flows)
	}
	// Prepare and verify do not clear the fault; a successful activation does.
	two := lifecycleArtifact(t, "two", genTwoDNA)
	h.prepare(two)
	if err := h.c.Verify(context.Background(), two); err != nil {
		t.Fatal(err)
	}
	if !h.c.State().Unsafe {
		t.Fatal("prepare cleared the fault")
	}
	h.activate(two)
	if h.c.State().Unsafe {
		t.Fatal("activation did not clear the fault")
	}
	h.restart()
	if h.c.State().Unsafe || h.dp.active != h.id(two) {
		t.Fatal("remediation did not survive restart")
	}
}

func TestRollbackRestagesCollectedArtifact(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	one := lifecycleArtifact(t, "one", genOneDNA)
	two := lifecycleArtifact(t, "two", genTwoDNA)
	h.prepare(one)
	h.activate(one)
	h.prepare(two)
	h.activate(two)
	if _, err := h.c.Drain(ctx, one.Identity()); err != nil {
		t.Fatal(err)
	}
	if err := h.c.GarbageCollect(ctx, nil); err != nil {
		t.Fatal(err)
	}
	if err := h.c.Rollback(ctx, one); err != nil {
		t.Fatal(err)
	}
	if err := h.c.Rollback(ctx, one); err != nil {
		t.Fatal(err)
	}
	if h.dp.active != h.id(one) || h.c.State().Previous != h.id(two) {
		t.Fatalf("after rollback: active %d state %+v", h.dp.active, h.c.State())
	}
	// Rolling back to a retained artifact reactivates it.
	if err := h.c.Rollback(ctx, two); err != nil {
		t.Fatal(err)
	}
	if h.dp.active != h.id(two) {
		t.Fatal("rollback to a retained artifact")
	}
}

func TestDirectorySyncFailureIsFatalAndDoesNotActivate(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	one := lifecycleArtifact(t, "one", genOneDNA)
	h.prepare(one)
	h.cfg.SyncDirectory = func(string) error { return errors.New("disk gone") }
	h.c.cfg.SyncDirectory = h.cfg.SyncDirectory
	if err := h.c.ActivateForNewConnections(ctx, one); err == nil {
		t.Fatal("activated without durable intent")
	}
	if h.dp.active != 0 {
		t.Fatal("datapath activated without durable intent")
	}
	select {
	case err := <-h.fatal:
		if err == nil {
			t.Fatal("fatal callback carried no error")
		}
	case <-time.After(time.Second):
		t.Fatal("durability failure not fatal")
	}
	if err := h.c.Prepare(ctx, lifecycleArtifact(t, "two", genTwoDNA)); err == nil {
		t.Fatal("mutation accepted after a durability failure")
	}
	if !h.c.State().Unsafe {
		t.Fatal("durability failure not reported unhealthy")
	}
}

func TestFileSyncFailureDoesNotReplaceState(t *testing.T) {
	h := newHarness(t)
	one := lifecycleArtifact(t, "one", genOneDNA)
	h.prepare(one)
	before, err := os.ReadFile(h.state)
	if err != nil {
		t.Fatal(err)
	}
	h.c.cfg.SyncFile = func(*os.File) error { return errors.New("fsync failed") }
	if err := h.c.ActivateForNewConnections(context.Background(), one); err == nil {
		t.Fatal("activated without a synced state file")
	}
	after, err := os.ReadFile(h.state)
	if err != nil {
		t.Fatal(err)
	}
	if string(before) != string(after) || h.dp.active != 0 {
		t.Fatal("state replaced or datapath activated after a failed file sync")
	}
}

func TestPersistedStateRejectsTrailingData(t *testing.T) {
	h := newHarness(t)
	h.prepare(lifecycleArtifact(t, "one", genOneDNA))
	b, err := os.ReadFile(h.state)
	if err != nil {
		t.Fatal(err)
	}
	var probe map[string]any
	if err := json.Unmarshal(b, &probe); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(h.state, append(b, []byte("{}")...), 0o600); err != nil { //nolint:gosec // the harness's own temp-dir state file
		t.Fatal(err)
	}
	h.restart()
	if !h.c.State().Unsafe {
		t.Fatal("trailing state data accepted")
	}
}

func TestOffloadsFollowServingGenerations(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	one := lifecycleArtifact(t, "one", genOneDNA)
	h.prepare(one)
	if h.host.offloadsOff {
		t.Fatal("prepare disabled offloads")
	}
	h.activate(one)
	if !h.host.offloadsOff || !h.c.State().OffloadsDisabled {
		t.Fatal("activation left offloads on")
	}
	// Ownership survives a crash and is restored once nothing serves.
	h.restart()
	if !h.c.State().OffloadsDisabled {
		t.Fatal("offload ownership lost across restart")
	}
	if err := h.c.DeactivateForNewConnections(ctx, one.Identity()); err != nil {
		t.Fatal(err)
	}
	if _, err := h.c.Drain(ctx, one.Identity()); err != nil {
		t.Fatal(err)
	}
	if err := h.c.GarbageCollect(ctx, nil); err != nil {
		t.Fatal(err)
	}
	if h.host.offloadsOff || h.c.State().OffloadsDisabled {
		t.Fatal("offloads not restored after the last generation went")
	}

	pre := newHarness(t)
	pre.host.preDisabled = true
	a := lifecycleArtifact(t, "one", genOneDNA)
	pre.prepare(a)
	pre.activate(a)
	if pre.c.State().OffloadsDisabled {
		t.Fatal("claimed ownership of offloads already disabled")
	}

	// Features already off but GSO segments above one: ownership is
	// still claimed, for the segment limit.
	gso := newHarness(t)
	gso.host.gsoOnly = true
	g := lifecycleArtifact(t, "one", genOneDNA)
	gso.prepare(g)
	gso.activate(g)
	if !gso.host.offloadsOff || !gso.c.State().OffloadsDisabled {
		t.Fatal("GSO segment limit not claimed")
	}
}

func TestIdleFlowsKeepHostSettings(t *testing.T) {
	h := newHarness(t)
	h.cfg.DrainIdleTimeout = time.Minute
	h.start()
	ctx := context.Background()
	sleepy := lifecycleArtifact(t, "sleepy", sleepDNA)
	other := lifecycleArtifact(t, "other", genTwoDNA)
	h.prepare(sleepy)
	h.activate(sleepy)
	if err := h.c.DeactivateForNewConnections(ctx, sleepy.Identity()); err != nil {
		t.Fatal(err)
	}
	// An idle connection does not hold the drain open, but its packets
	// still run the generation if it wakes up.
	h.dp.idle[h.id(sleepy)] = 1
	if _, err := h.c.Drain(ctx, sleepy.Identity()); err != nil {
		t.Fatal(err)
	}
	// Collecting another generation reconciles the host while the drained
	// sleeper is kept.
	h.prepare(other)
	if err := h.c.GarbageCollect(ctx, []adapter.ArtifactIdentity{sleepy.Identity()}); err != nil {
		t.Fatal(err)
	}
	if !h.host.offloadsOff || !h.host.fq {
		t.Fatalf("host settings dropped under idle flows: offloads off %v fq %v", h.host.offloadsOff, h.host.fq)
	}
	st, err := h.c.Status(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if !st.Steering.Active || !h.c.State().Steering {
		t.Fatal("steering reported off while an idle connection can still run the strategy")
	}
	if err := h.c.GarbageCollect(ctx, nil); err != nil {
		t.Fatal(err)
	}
	h.settle()
	if h.host.offloadsOff || h.host.fq {
		t.Fatalf("host settings kept after GC: offloads off %v fq %v", h.host.offloadsOff, h.host.fq)
	}
}

func TestGarbageCollectRetryRestoresHost(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	one := lifecycleArtifact(t, "one", genOneDNA)
	h.prepare(one)
	h.activate(one)
	if err := h.c.DeactivateForNewConnections(ctx, one.Identity()); err != nil {
		t.Fatal(err)
	}
	h.host.restoreErr = errors.New("ethtool failed")
	// The drain that leaves no generation needing the host restores it.
	if _, err := h.c.Drain(ctx, one.Identity()); err == nil {
		t.Fatal("drain hid the failed restore")
	}
	if err := h.c.GarbageCollect(ctx, nil); err == nil {
		t.Fatal("GC hid the failed restore")
	}
	h.host.restoreErr = nil
	if err := h.c.GarbageCollect(ctx, nil); err != nil {
		t.Fatal(err)
	}
	if h.host.offloadsOff || h.c.State().OffloadsDisabled {
		t.Fatal("retried GC left the offloads disabled")
	}
}

func TestCloseFencesMutations(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	if err := h.c.Close(ctx); err != nil {
		t.Fatal(err)
	}
	one := lifecycleArtifact(t, "one", genOneDNA)
	if err := h.c.Prepare(ctx, one); err == nil {
		t.Fatal("prepared after Close")
	}
	if h.host.offloadsOff || h.host.fq || len(h.dp.loaded) != 0 {
		t.Fatal("host or datapath changed after Close")
	}
}

func TestSleepingGenerationOwnsFQ(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	sleepy := lifecycleArtifact(t, "sleepy", sleepDNA)
	plain := lifecycleArtifact(t, "plain", genOneDNA)
	h.prepare(sleepy)
	if h.host.fq {
		t.Fatal("prepare installed fq")
	}
	h.activate(sleepy)
	if !h.host.fq || !h.c.State().FQInstalled {
		t.Fatal("sleeping generation active without fq")
	}
	h.prepare(plain)
	h.activate(plain)
	if !h.host.fq {
		t.Fatal("fq removed while the sleeping generation drains")
	}
	if _, err := h.c.Drain(ctx, sleepy.Identity()); err != nil {
		t.Fatal(err)
	}
	if err := h.c.GarbageCollect(ctx, nil); err != nil {
		t.Fatal(err)
	}
	// Packets the generation delayed may still wait in fq.
	if !h.host.fq {
		t.Fatal("fq removed before its delayed packets could leave")
	}
	h.clock = h.clock.Add(bpfc.MaxDelay - time.Second)
	if _, err := h.c.Sweep(ctx); err != nil {
		t.Fatal(err)
	}
	if !h.host.fq {
		t.Fatal("fq removed within the longest delay")
	}
	h.settle()
	if h.host.fq || h.c.State().FQInstalled {
		t.Fatal("fq kept after the sleeping generation went")
	}

	// fq a reboot removed while a sleeping generation is active: the next
	// start installs it again.
	lost := newHarness(t)
	ls := lifecycleArtifact(t, "sleepy", sleepDNA)
	lost.prepare(ls)
	lost.activate(ls)
	lost.host.fq = false
	lost.restart()
	if !lost.host.fq || !lost.c.State().FQInstalled {
		t.Fatal("fq not reinstalled for the active sleeping generation")
	}

	// An fq the operator installed is never claimed.
	op := newHarness(t)
	op.host.honours = true
	s := lifecycleArtifact(t, "sleepy", sleepDNA)
	op.prepare(s)
	op.activate(s)
	if op.c.State().FQInstalled {
		t.Fatal("claimed an fq root the operator installed")
	}
}

func TestStatusReportsActivityAndSteering(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	one := lifecycleArtifact(t, "one", genOneDNA)
	two := lifecycleArtifact(t, "two", genTwoDNA)
	h.prepare(one)
	st, err := h.c.Status(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if st.Steering == nil || st.Steering.Port != 443 || st.Steering.Active || st.Active != nil {
		t.Fatalf("prepared-only status %+v", st)
	}
	h.activate(one)
	h.dp.counters[h.id(one)] = bpfdp.Counters{PacketsIn: 10, BytesIn: 600, Dropped: 4, Unchanged: 6, Errors: 1, EmitFailed: 1}
	h.prepare(two)
	h.activate(two)
	h.dp.flows[h.id(one)] = 1
	st, err = h.c.Status(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if st.Active == nil || *st.Active != two.Identity() || !st.Steering.Active {
		t.Fatalf("status %+v", st)
	}
	if len(st.Activity) != 2 || st.Activity[0].Identity != one.Identity() {
		t.Fatalf("activity %+v", st.Activity)
	}
	a := st.Activity[0]
	if a.PacketsIn != 10 || a.Dropped != 4 || a.Errors != 2 || a.Lineage == "" {
		t.Fatalf("activity of one %+v", a)
	}
	if st.Activity[1].Lineage == a.Lineage {
		t.Fatal("generations share a lineage")
	}
	snap := h.c.Snapshot()
	if snap.PacketsIn != 10 || snap.Swaps != 1 {
		t.Fatalf("snapshot %+v", snap)
	}
	if h.c.DNA() != genTwoDNA {
		t.Fatalf("DNA %q", h.c.DNA())
	}
	// A restart is a new lineage.
	h.restart()
	st2, err := h.c.Status(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, act := range st2.Activity {
		if act.Lineage == a.Lineage {
			t.Fatal("lineage survived a restart")
		}
	}
}

func TestCanceledContextChangesNothing(t *testing.T) {
	h := newHarness(t)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := h.c.Prepare(ctx, lifecycleArtifact(t, "one", genOneDNA)); !errors.Is(err, context.Canceled) {
		t.Fatalf("prepare: %v", err)
	}
	if _, err := h.c.Status(ctx); !errors.Is(err, context.Canceled) {
		t.Fatalf("status: %v", err)
	}
	if len(h.dp.loaded) != 0 {
		t.Fatal("canceled prepare loaded a generation")
	}
}

// TestRestartOperationalFailureChangesNothing pins that a start that fails
// for an operational reason, and the shutdown after it, leave the state
// file, every generation's pinned flows, the offloads and fq as they were,
// so a later start resumes them.
func TestRestartOperationalFailureChangesNothing(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	sleepy := lifecycleArtifact(t, "sleepy", sleepDNA)
	two := lifecycleArtifact(t, "two", genTwoDNA)
	h.prepare(sleepy)
	h.activate(sleepy)
	h.prepare(two)
	h.activate(two)
	idOne, idTwo := h.id(sleepy), h.id(two)
	h.dp.flows[idOne], h.dp.flows[idTwo] = 2, 3
	if !h.host.offloadsOff || !h.host.fq {
		t.Fatalf("host settings not applied: offloads off %v fq %v", h.host.offloadsOff, h.host.fq)
	}
	before, err := os.ReadFile(h.state)
	if err != nil {
		t.Fatal(err)
	}

	// The second generation fails to load after the first loaded.
	flows := h.dp.flows
	h.dp = newFakeDatapath()
	h.dp.flows = flows
	h.dp.loadFail[idTwo] = errors.New("cannot allocate memory")
	h.cfg.Datapath = h.dp
	h.c = New(h.cfg, nil)
	if err := h.c.Start(ctx); err == nil {
		t.Fatal("start succeeded with a generation that failed to load")
	}
	if err := h.c.Close(ctx); err != nil {
		t.Fatal(err)
	}
	after, err := os.ReadFile(h.state)
	if err != nil {
		t.Fatal(err)
	}
	if string(after) != string(before) {
		t.Fatalf("state changed:\n%s\nwant\n%s", after, before)
	}
	if h.dp.flows[idOne] != 2 || h.dp.flows[idTwo] != 3 {
		t.Fatalf("flows changed: %v", h.dp.flows)
	}
	if !h.host.offloadsOff || !h.host.fq {
		t.Fatalf("host settings restored for generations still recorded: offloads off %v fq %v", h.host.offloadsOff, h.host.fq)
	}
	for _, e := range h.dp.events {
		if strings.HasPrefix(e, "remove") || e == "attach" {
			t.Fatalf("failed start ran %q: %v", e, h.dp.events)
		}
	}
	if err := h.c.Prepare(ctx, lifecycleArtifact(t, "late", genOneDNA)); err == nil {
		t.Fatal("prepare accepted after a failed start")
	}

	delete(h.dp.loadFail, idTwo)
	h.start()
	if h.dp.active != idTwo || h.c.State().Unsafe || len(h.dp.loaded) != 2 {
		t.Fatalf("recovery: active %d loaded %d state %+v", h.dp.active, len(h.dp.loaded), h.c.State())
	}
}

func TestRejectedLoadIsInvalidArtifact(t *testing.T) {
	h := newHarness(t)
	h.dp.loadErr = fmt.Errorf("%w: verifier", bpfdp.ErrRejected)
	err := h.c.Prepare(context.Background(), lifecycleArtifact(t, "one", genOneDNA))
	if !errors.Is(err, engine.ErrInvalidStrategy) {
		t.Fatalf("prepare: %v, want an invalid strategy", err)
	}
	h.dp.loadErr = errors.New("cannot allocate memory")
	err = h.c.Prepare(context.Background(), lifecycleArtifact(t, "one", genOneDNA))
	if err == nil || errors.Is(err, engine.ErrInvalidStrategy) {
		t.Fatalf("prepare: %v, want an operational error", err)
	}
}

func TestCloseFencesDrain(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	one := lifecycleArtifact(t, "one", genOneDNA)
	two := lifecycleArtifact(t, "two", genTwoDNA)
	h.prepare(one)
	h.activate(one)
	h.prepare(two)
	h.activate(two)
	h.dp.flows[h.id(one)] = 0
	before, err := os.ReadFile(h.state)
	if err != nil {
		t.Fatal(err)
	}
	if err := h.c.Close(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := h.c.Drain(ctx, one.Identity()); err == nil {
		t.Fatal("drain accepted after close")
	}
	h.dp.closing[h.id(one)] = 1
	if n, err := h.c.Sweep(ctx); err != nil || n != 0 || h.dp.closing[h.id(one)] != 1 {
		t.Fatalf("sweep after close: %d, %v; flows %v", n, err, h.dp.closing)
	}
	after, err := os.ReadFile(h.state)
	if err != nil {
		t.Fatal(err)
	}
	// Close restored the host and persisted that; the drain changed no
	// phase.
	var b, a persistedState
	if err := json.Unmarshal(before, &b); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(after, &a); err != nil {
		t.Fatal(err)
	}
	for i := range a.Generations {
		if a.Generations[i].Phase != b.Generations[i].Phase {
			t.Fatalf("generation %d phase %s after close, was %s", a.Generations[i].ID, a.Generations[i].Phase, b.Generations[i].Phase)
		}
	}
}

// TestResetFlowsKeepHostSettings pins that a reset connection whose entry
// the sweep has not deleted yet keeps the host settings its generation
// needs, and that the sweep that deletes the last one restores them.
func TestResetFlowsKeepHostSettings(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	sleepy := lifecycleArtifact(t, "sleepy", sleepDNA)
	h.prepare(sleepy)
	h.activate(sleepy)
	if err := h.c.DeactivateForNewConnections(ctx, sleepy.Identity()); err != nil {
		t.Fatal(err)
	}
	h.dp.closing[h.id(sleepy)] = 1
	res, err := h.c.Drain(ctx, sleepy.Identity())
	if err != nil {
		t.Fatal(err)
	}
	if !res.Complete {
		t.Fatalf("drain %+v: a reset connection held it open", res)
	}
	if !h.host.offloadsOff || !h.host.fq || !h.c.State().Steering {
		t.Fatalf("host settings dropped under a reset flow: offloads off %v fq %v steering %v",
			h.host.offloadsOff, h.host.fq, h.c.State().Steering)
	}
	if n, err := h.c.Sweep(ctx); err != nil || n != 1 {
		t.Fatalf("sweep: %d, %v", n, err)
	}
	if h.host.offloadsOff || h.c.State().Steering {
		t.Fatalf("offloads kept after the last flow left: offloads off %v steering %v",
			h.host.offloadsOff, h.c.State().Steering)
	}
	h.settle()
	if h.host.fq {
		t.Fatal("fq kept after the longest delay")
	}
}

// TestRestartStateReadFailureKeepsState pins that state that cannot be
// read is an operational failure, not corrupt state: it is not quarantined.
func TestRestartStateReadFailureKeepsState(t *testing.T) {
	h := newHarness(t)
	h.cfg.StateFile = t.TempDir() // a directory: open succeeds, read fails
	h.dp = newFakeDatapath()
	h.cfg.Datapath = h.dp
	h.c = New(h.cfg, nil)
	if err := h.c.Start(context.Background()); err == nil {
		t.Fatal("start succeeded with unreadable state")
	}
	if matches, _ := filepath.Glob(h.cfg.StateFile + ".quarantine-*"); len(matches) != 0 {
		t.Fatalf("unreadable state quarantined: %v", matches)
	}
	if h.dp.attached {
		t.Fatal("datapath attached after a failed start")
	}
}

// TestPreviousProcessFQIsRemoved pins that fq is ours by its handle: an
// fq a previous process installed is removed once its delayed packets
// could have left, though nothing records it.
func TestPreviousProcessFQIsRemoved(t *testing.T) {
	h := newHarness(t)
	h.host.fq = true
	h.restart()
	if !h.c.State().FQInstalled {
		t.Fatal("a previous process's fq not recognised")
	}
	syncs := 0
	h.c.cfg.SyncFile = func(*os.File) error { syncs++; return nil }
	if _, err := h.c.Sweep(context.Background()); err != nil {
		t.Fatal(err)
	}
	if !h.host.fq {
		t.Fatal("fq removed before the longest delay passed")
	}
	h.settle()
	if h.host.fq || h.c.State().FQInstalled {
		t.Fatal("a previous process's fq kept with nothing sleeping")
	}
	if syncs != 0 {
		t.Fatalf("removing fq wrote the state %d times", syncs)
	}
}

// TestLostFQAcknowledgmentKeepsOwnership pins that an fq the kernel
// installed though its acknowledgment was lost serves the activation, and
// that one whose install cannot be confirmed is still removed once
// nothing sleeps.
func TestLostFQAcknowledgmentKeepsOwnership(t *testing.T) {
	ctx := context.Background()
	h := newHarness(t)
	h.host.ackLost = true
	sleepy := lifecycleArtifact(t, "sleepy", sleepDNA)
	h.prepare(sleepy)
	h.activate(sleepy)
	if !h.host.fq || !h.c.State().FQInstalled {
		t.Fatalf("confirmed fq not taken for ours: fq %v state %+v", h.host.fq, h.c.State())
	}
	if err := h.c.DeactivateForNewConnections(ctx, sleepy.Identity()); err != nil {
		t.Fatal(err)
	}
	if _, err := h.c.Drain(ctx, sleepy.Identity()); err != nil {
		t.Fatal(err)
	}
	h.settle()
	if h.host.fq {
		t.Fatal("fq kept after the sleeping generation went")
	}

	// Someone else's fq appeared between InstallFQ's look and its
	// create, which then failed: it serves, and is not ours.
	r := newHarness(t)
	r.host.createRaced = true
	rs := lifecycleArtifact(t, "sleepy", sleepDNA)
	r.prepare(rs)
	r.activate(rs)
	if !r.host.honours || r.c.State().FQInstalled {
		t.Fatalf("raced fq: honours %v state %+v", r.host.honours, r.c.State())
	}

	u := newHarness(t)
	u.host.ackLost, u.host.failReadback = true, true
	us := lifecycleArtifact(t, "sleepy", sleepDNA)
	u.prepare(us)
	if err := u.c.ActivateForNewConnections(ctx, us); err == nil {
		t.Fatal("activation succeeded though fq could not be confirmed")
	}
	if !u.c.State().FQInstalled {
		t.Fatal("unconfirmed fq not taken for ours")
	}
	u.host.failReadback = false
	u.settle()
	if u.host.fq {
		t.Fatal("unconfirmed fq kept after the activation that needed it failed")
	}
}

// TestStartRereadsTheRoot pins that Start's reconciliation reads the root
// again rather than trusting Start's first read, and that a failure of
// that second read leaves an fq a previous process installed: its delayed
// packets may still be waiting.
func TestStartRereadsTheRoot(t *testing.T) {
	ctx := context.Background()
	h := newHarness(t)
	sleepy := lifecycleArtifact(t, "sleepy", sleepDNA)
	h.prepare(sleepy)
	h.activate(sleepy)
	// The operator's fq at Start's first read, gone by the second.
	h.host.fq, h.host.honours = false, true
	h.host.onRead = func() { h.host.honours, h.host.onRead = false, nil }
	h.restart()
	if !h.host.fq {
		t.Fatal("start trusted a root that no longer honours delivery times")
	}

	// Our fq at the first read; the second fails. The NIC came back with
	// its offloads on, so the start applies them again first.
	h.host.offloadsOff = false
	h.host.onRead = func() {
		h.host.stateErr = errors.New("list qdiscs: no buffer space available")
		h.host.onRead = nil
	}
	flows := h.dp.flows
	h.dp = newFakeDatapath()
	h.dp.flows = flows
	h.cfg.Datapath = h.dp
	h.c = New(h.cfg, nil)
	if err := h.c.Start(ctx); err == nil {
		t.Fatal("start succeeded though the root could not be read")
	}
	h.host.stateErr = nil
	if !h.host.offloadsOff {
		t.Fatal("the failed start did not apply the recorded offloads")
	}
	if err := h.c.Close(ctx); err != nil {
		t.Fatal(err)
	}
	if !h.host.fq {
		t.Fatal("a failed start removed the previous process's fq")
	}
	if h.host.offloadsOff {
		t.Fatal("a failed start left the offloads it applied disabled")
	}
}

// TestCloseRemovesFQ pins that a stop after a completed start removes the
// fq the controller owns at once.
func TestCloseRemovesFQ(t *testing.T) {
	h := newHarness(t)
	sleepy := lifecycleArtifact(t, "sleepy", sleepDNA)
	h.prepare(sleepy)
	h.activate(sleepy)
	if err := h.c.Close(context.Background()); err != nil {
		t.Fatal(err)
	}
	if h.host.fq {
		t.Fatal("fq kept after a stop")
	}
}

// TestFQIsNeverPersisted pins that installing fq writes no state beyond
// the activation's own, and that the state never names it.
func TestFQIsNeverPersisted(t *testing.T) {
	syncs := func(dna string) (int, string) {
		t.Helper()
		h := newHarness(t)
		h.host.preDisabled = true // no offload ownership to record
		a := lifecycleArtifact(t, "a", dna)
		h.prepare(a)
		n := 0
		h.c.cfg.SyncFile = func(*os.File) error { n++; return nil }
		h.activate(a)
		b, err := os.ReadFile(h.state)
		if err != nil {
			t.Fatal(err)
		}
		return n, string(b)
	}
	plain, _ := syncs(genOneDNA)
	sleeping, state := syncs(sleepDNA)
	if sleeping != plain {
		t.Fatalf("activating a sleeping generation wrote the state %d times, a plain one %d", sleeping, plain)
	}
	if strings.Contains(state, "fq") {
		t.Fatalf("state names fq:\n%s", state)
	}
}

// TestFQReadFailureAtStartChangesNothing pins that a start whose first
// read of the root qdisc fails, and the shutdown after it, leave the state file,
// the pinned flows, the offloads and fq as they were.
func TestFQReadFailureAtStartChangesNothing(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	sleepy := lifecycleArtifact(t, "sleepy", sleepDNA)
	h.prepare(sleepy)
	h.activate(sleepy)
	id := h.id(sleepy)
	h.dp.flows[id] = 1
	before, err := os.ReadFile(h.state)
	if err != nil {
		t.Fatal(err)
	}
	h.host.stateErr = errors.New("list qdiscs: no buffer space available")
	flows := h.dp.flows
	h.dp = newFakeDatapath()
	h.dp.flows = flows
	h.cfg.Datapath = h.dp
	h.c = New(h.cfg, nil)
	if err := h.c.Start(ctx); err == nil {
		t.Fatal("start succeeded without reading the root qdisc")
	}
	if err := h.c.Close(ctx); err != nil {
		t.Fatal(err)
	}
	after, err := os.ReadFile(h.state)
	if err != nil {
		t.Fatal(err)
	}
	if string(after) != string(before) || h.dp.flows[id] != 1 || !h.host.offloadsOff || !h.host.fq || len(h.dp.events) != 0 {
		t.Fatalf("failed start changed something: state equal %v flows %v offloads off %v fq %v events %v",
			string(after) == string(before), h.dp.flows, h.host.offloadsOff, h.host.fq, h.dp.events)
	}
}

func TestSweepAfterCancellationKeepsFlows(t *testing.T) {
	h := newHarness(t)
	one := lifecycleArtifact(t, "one", genOneDNA)
	h.prepare(one)
	h.activate(one)
	h.dp.closing[h.id(one)] = 1
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if n, err := h.c.Sweep(ctx); err != nil || n != 0 || h.dp.closing[h.id(one)] != 1 {
		t.Fatalf("sweep after cancellation: %d, %v; flows %v", n, err, h.dp.closing)
	}
}

// TestFQHoldRestartsForANewSleeper pins that a generation that delays
// packets during fq's hold starts the hold again once it goes: its own
// delayed packets get the full horizon.
func TestFQHoldRestartsForANewSleeper(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	retire := func(a adapter.Artifact) {
		t.Helper()
		if err := h.c.DeactivateForNewConnections(ctx, a.Identity()); err != nil {
			t.Fatal(err)
		}
		if _, err := h.c.Drain(ctx, a.Identity()); err != nil {
			t.Fatal(err)
		}
		if err := h.c.GarbageCollect(ctx, nil); err != nil {
			t.Fatal(err)
		}
	}
	first := lifecycleArtifact(t, "first", sleepDNA)
	second := lifecycleArtifact(t, "second", `[TCP:flags:SA]-sleep{0.3}-| \/`)
	h.prepare(first)
	h.activate(first)
	retire(first) // the hold starts
	h.clock = h.clock.Add(bpfc.MaxDelay - time.Second)
	h.prepare(second)
	h.activate(second)
	retire(second) // a new hold starts
	h.clock = h.clock.Add(2 * time.Second)
	if _, err := h.c.Sweep(ctx); err != nil {
		t.Fatal(err)
	}
	if !h.host.fq {
		t.Fatal("fq removed on the first generation's deadline")
	}
	h.settle()
	if h.host.fq {
		t.Fatal("fq kept after the second hold")
	}
}

func TestOffloadOwnershipNamesInterface(t *testing.T) {
	h := newHarness(t)
	one := lifecycleArtifact(t, "one", genOneDNA)
	h.prepare(one)
	h.activate(one)
	if !h.host.offloadsOff {
		t.Fatal("offloads not disabled")
	}
	before, err := os.ReadFile(h.state)
	if err != nil {
		t.Fatal(err)
	}
	h.cfg.Iface = "eth1"
	h.dp = newFakeDatapath()
	h.cfg.Datapath = h.dp
	h.c = New(h.cfg, nil)
	if err := h.c.Start(context.Background()); err == nil {
		t.Fatal("start accepted eth0's offload ownership on eth1")
	}
	if err := h.c.Close(context.Background()); err != nil {
		t.Fatal(err)
	}
	after, err := os.ReadFile(h.state)
	if err != nil {
		t.Fatal(err)
	}
	if string(after) != string(before) || !h.host.offloadsOff {
		t.Fatalf("mismatched start changed something: state equal %v offloads off %v", string(after) == string(before), h.host.offloadsOff)
	}
}

// TestMalformedOwnershipIsQuarantined pins that ownership no interface
// could match is invalid state, not a configuration to retry.
func TestMalformedOwnershipIsQuarantined(t *testing.T) {
	for name, mutate := range map[string]func(*persistedState){
		"offloads without interface": func(s *persistedState) { s.Offloads = &netdev.Original{} },
		"impossible interface name":  func(s *persistedState) { s.Offloads = &netdev.Original{Interface: "eth/0"} },
		"interface name with NUL":    func(s *persistedState) { s.Offloads = &netdev.Original{Interface: "eth0\x00"} },
		"interface name with 0xa0":   func(s *persistedState) { s.Offloads = &netdev.Original{Interface: "eth0\u00a0"} },
	} {
		t.Run(name, func(t *testing.T) {
			h := newHarness(t)
			var s persistedState
			b, err := os.ReadFile(h.state)
			if err != nil {
				t.Fatal(err)
			}
			if err := json.Unmarshal(b, &s); err != nil {
				t.Fatal(err)
			}
			mutate(&s)
			if b, err = json.Marshal(s); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(h.state, b, 0o600); err != nil {
				t.Fatal(err)
			}
			h.restart()
			if !h.c.State().Unsafe {
				t.Fatalf("malformed ownership not quarantined: %+v", h.c.State())
			}
		})
	}
}

// TestRacedFQIsNotOwned pins that an fq root someone else installed just
// before ours is not taken for ours.
func TestRacedFQIsNotOwned(t *testing.T) {
	h := newHarness(t)
	h.host.raced = true
	sleepy := lifecycleArtifact(t, "sleepy", sleepDNA)
	h.prepare(sleepy)
	h.activate(sleepy)
	if h.c.State().FQInstalled {
		t.Fatal("someone else's fq taken for ours")
	}
}

// TestReplacedFQIsDisowned pins that an fq of ours someone replaced while
// the process was down is not taken for ours on restart.
func TestReplacedFQIsDisowned(t *testing.T) {
	h := newHarness(t)
	sleepy := lifecycleArtifact(t, "sleepy", sleepDNA)
	h.prepare(sleepy)
	h.activate(sleepy)
	h.host.fq, h.host.honours = false, true // the operator's fq now
	h.restart()
	if h.c.State().FQInstalled {
		t.Fatal("someone else's fq taken for ours on restart")
	}
}
