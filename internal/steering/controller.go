// Package steering owns the adapter v1 lifecycle: generations, their durable
// state, NIC offloads / fq qdisc reconciliation, and which generation new
// connections get on the eBPF datapath.
package steering

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/getlantern/geneva/strategy"

	"github.com/getlantern/geneva-server/internal/adapter"
	"github.com/getlantern/geneva-server/internal/bpfc"
	"github.com/getlantern/geneva-server/internal/bpfdp"
	"github.com/getlantern/geneva-server/internal/engine"
	"github.com/getlantern/geneva-server/internal/netdev"
)

type Logger interface {
	Infof(format string, args ...any)
	Errorf(format string, args ...any)
}

type nopLogger struct{}

func (nopLogger) Infof(string, ...any)  {}
func (nopLogger) Errorf(string, ...any) {}

// Datapath is the kernel side of the lifecycle: generations loaded as
// programs, the generation new connections get, and the flow table that
// pins each connection to the generation it started on.
type Datapath interface {
	// Load compiles and loads a strategy as generation id.
	Load(id uint32, s *strategy.Strategy) error
	// Remove unloads generation id and forgets its flows.
	Remove(id uint32) error
	// Unload unloads generation id and keeps its flows.
	Unload(id uint32) error
	// SetActive sets the generation new connections get; 0 for none.
	SetActive(id uint32) error
	// Delays reports whether generation id holds outbound packets back.
	Delays(id uint32) bool
	// FlowStats counts each generation's live flows and total retained entries
	// in a single scan of the flow table.
	FlowStats(idleAfter time.Duration) (live, retained map[uint32]int, err error)
	// Counters reads generation id's packet counters.
	Counters(id uint32) (bpfdp.Counters, bool, error)
	// Total sums the counters of every generation ever loaded.
	Total() (bpfdp.Counters, error)
	// Sweep forgets flows that ended and flows of unloaded generations.
	Sweep() (int, error)
	// Attach starts processing traffic.
	Attach() error
	// Attached reports whether traffic is being processed.
	Attached() bool
	// Port is the proxy port the datapath handles.
	Port() uint16
}

type Config struct {
	Iface       string
	EthtoolPath string
	StateFile   string
	Datapath    Datapath
	// DrainIdleTimeout stops a connection silent this long from holding
	// its generation's drain open; 0 disables it.
	DrainIdleTimeout time.Duration
	MaxGenerations   int
	// RuntimeVersion is the engine compatibility version the descriptor
	// advertises and artifacts must require. It defaults to
	// adapter.RuntimeVersionGeneva and is never the package build version.
	RuntimeVersion  string
	SyncDirectory   func(string) error
	SyncFile        func(*os.File) error
	CaptureOffloads func(context.Context, string, string) (*netdev.Original, error)
	DisableOffloads func(context.Context, string, *netdev.Original) error
	RestoreOffloads func(context.Context, string, *netdev.Original) error
	InstallFQ       func(iface string) (bool, error)
	RestoreFQ       func(iface string) error
	Now             func() time.Time
	// Fatal is called when durable state can no longer be written.
	Fatal func(error)
}

const (
	defaultMaxGenerations = 3
	maxGenerationArtifact = 256 << 10
)

type operationalError struct{ err error }

func (e *operationalError) Error() string { return e.err.Error() }
func (e *operationalError) Unwrap() error { return e.err }

type stateCompatibilityError struct{ cause error }

func (e *stateCompatibilityError) Error() string {
	return fmt.Sprintf("persisted artifact compatibility check failed: %v", e.cause)
}
func (e *stateCompatibilityError) Unwrap() error { return e.cause }

type Phase string

const (
	PhasePrepared Phase = "prepared"
	PhaseActive   Phase = "active"
	PhaseDraining Phase = "draining"
	PhaseDrained  Phase = "drained"
)

type generationState struct {
	ID       uint32                   `json:"id"`
	DNA      string                   `json:"dna"`
	Digest   string                   `json:"digest"`
	Phase    Phase                    `json:"phase"`
	Identity adapter.Identity         `json:"identity"`
	Metadata adapter.ArtifactMetadata `json:"artifact_metadata"`
	Idle     bool                     `json:"-"`
	// Lineage names this load of the generation; its counters start at
	// zero with each load.
	Lineage string `json:"-"`
}

type GenerationStatus struct {
	ID       uint32           `json:"generation"`
	Digest   string           `json:"digest"`
	Phase    Phase            `json:"phase"`
	Identity adapter.Identity `json:"identity"`
}

type State struct {
	Version          int                `json:"version"`
	Steering         bool               `json:"steering"`
	ActiveNew        uint32             `json:"active_new_generation,omitempty"`
	Previous         uint32             `json:"previous_generation,omitempty"`
	OffloadsDisabled bool               `json:"offloads_disabled"`
	Unsafe           bool               `json:"unsafe"`
	IntegrityFailure string             `json:"integrity_failure,omitempty"`
	Generations      []GenerationStatus `json:"generations"`
}

// Controller owns the generations, their durable state, the datapath's
// active generation, and the NIC offloads and qdisc the datapath needs.
type Controller struct {
	cfg   Config
	dp    Datapath
	log   Logger
	store stateStore
	host  hostSettings

	mu          sync.Mutex
	generations map[uint32]*generationState
	activeNew   uint32
	previous    uint32
	// unsafe is set when durable state had to be quarantined; the adapter
	// stays reachable and is healthy again after a successful activation.
	unsafe  bool
	failure string
	// closed fences lifecycle mutations once shutdown restored the host.
	closed bool
	// hostTouched is set once Start reaches host reconciliation so Close
	// rolls back any fq qdisc Start installed, while an early operational
	// Start failure leaves a previous process's fq untouched.
	hostTouched bool
	// lifecycleSeq increments on every lifecycle state transition so flow
	// scans performed outside c.mu can detect concurrent mutations.
	lifecycleSeq uint64
	lastTotal    bpfdp.Counters
	swaps        uint64
	epoch        string
	loads        uint64
	// persistFatal latches once durable state could not be written: no
	// further transition is authorized until the process restarts.
	persistFatal atomic.Bool
}

var _ adapter.Adapter = (*Controller)(nil)

func New(cfg Config, log Logger) *Controller {
	if log == nil {
		log = nopLogger{}
	}
	if cfg.MaxGenerations == 0 {
		cfg.MaxGenerations = defaultMaxGenerations
	}
	if cfg.MaxGenerations > int(adapter.MaxLiveGenerationBudget) {
		cfg.MaxGenerations = int(adapter.MaxLiveGenerationBudget)
	}
	if cfg.RuntimeVersion == "" {
		cfg.RuntimeVersion = adapter.RuntimeVersionGeneva
	}
	captureOffloads := cfg.CaptureOffloads
	if captureOffloads == nil {
		captureOffloads = netdev.Capture
	}
	disableOffloads := cfg.DisableOffloads
	if disableOffloads == nil {
		disableOffloads = func(ctx context.Context, path string, original *netdev.Original) error {
			return original.Disable(ctx, path)
		}
	}
	restoreOffloads := cfg.RestoreOffloads
	if restoreOffloads == nil {
		restoreOffloads = func(ctx context.Context, path string, original *netdev.Original) error {
			return original.Restore(ctx, path)
		}
	}
	installFQ := cfg.InstallFQ
	if installFQ == nil {
		installFQ = bpfdp.InstallFQ
	}
	restoreFQ := cfg.RestoreFQ
	if restoreFQ == nil {
		restoreFQ = bpfdp.RestoreFQ
	}
	now := cfg.Now
	if now == nil {
		now = time.Now
	}
	var raw [8]byte
	if _, err := rand.Read(raw[:]); err != nil {
		panic(fmt.Sprintf("steering: reading random epoch: %v", err))
	}
	return &Controller{
		cfg: cfg,
		dp:  cfg.Datapath,
		log: log,
		store: stateStore{
			path:     cfg.StateFile,
			maxGens:  cfg.MaxGenerations,
			syncFile: cfg.SyncFile,
			syncDir:  cfg.SyncDirectory,
		},
		host: hostSettings{
			iface:           cfg.Iface,
			ethtoolPath:     cfg.EthtoolPath,
			log:             log,
			now:             now,
			captureOffloads: captureOffloads,
			disableOffloads: disableOffloads,
			restoreOffloads: restoreOffloads,
			installFQ:       installFQ,
			restoreFQ:       restoreFQ,
		},
		generations: make(map[uint32]*generationState),
		epoch:       hex.EncodeToString(raw[:]),
	}
}

// Start reloads every generation from durable state, sweeps orphaned flows,
// reconciles host settings, restores the active generation, and attaches the
// datapath. Invalid or incompatible durable state is quarantined so the
// adapter stays reachable for remediation; operational failures (read/load
// errors or interface mismatch) leave state and host settings untouched.
func (c *Controller) Start(ctx context.Context) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if err := c.loadLocked(); err != nil {
		var oe *operationalError
		if errors.As(err, &oe) {
			c.host.offloads = nil
			c.closed = true
			return fmt.Errorf("load adapter state: %w", err)
		}
		quarantined, qErr := c.store.quarantine()
		if qErr != nil {
			return errors.Join(fmt.Errorf("load adapter state: %w", err), fmt.Errorf("quarantine adapter state: %w", qErr))
		}
		c.unsafe, c.activeNew, c.previous = true, 0, 0
		c.failure = fmt.Sprintf("adapter state quarantined at %s: %v", quarantined, err)
		c.log.Errorf("%s", c.failure)
	}
	if n, err := c.dp.Sweep(); err != nil {
		return fmt.Errorf("sweep flow table: %w", err)
	} else if n > 0 {
		c.log.Infof("forgot %d flows of generations not in durable state", n)
	}
	if err := c.persistLocked(); err != nil {
		return err
	}
	c.hostTouched = true
	_, retained, retErr := c.dp.FlowStats(0)
	if err := c.reconcileHostLocked(ctx, retained, retErr); err != nil {
		return err
	}
	if err := c.dp.SetActive(c.activeNew); err != nil {
		return fmt.Errorf("restore active generation %d: %w", c.activeNew, err)
	}
	if err := c.dp.Attach(); err != nil {
		return err
	}
	if c.activeNew != 0 {
		c.log.Infof("restored active generation %d", c.activeNew)
	}
	return nil
}

// Close restores owned NIC offloads, removes our fq qdisc if Start reached
// host reconciliation, and fences further lifecycle mutations.
func (c *Controller) Close(ctx context.Context) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.closed = true
	return c.host.close(ctx, c.hostTouched, c.persistLocked)
}

func (c *Controller) Descriptor() adapter.Descriptor {
	return adapter.Descriptor{
		AdapterProtocol: adapter.Version1, Technique: adapter.TechniqueGeneva,
		RuntimeName: adapter.RuntimeNameGeneva, RuntimeVersion: c.cfg.RuntimeVersion,
		SchemaVersions: []uint32{adapter.SchemaVersionV1}, MaxLiveGenerations: uint32(c.cfg.MaxGenerations),
	}
}

func validateIdentity(identity adapter.Identity, artifactDigest string) error {
	if identity.Technique != adapter.TechniqueGeneva {
		return fmt.Errorf("technique %q is not supported", identity.Technique)
	}
	if identity.Revision == "" {
		return errors.New("revision is required")
	}
	if len(identity.Revision) > 256 {
		return errors.New("revision exceeds 256 bytes")
	}
	decoded, err := hex.DecodeString(identity.Digest)
	if err != nil || len(decoded) != sha256.Size || identity.Digest != strings.ToLower(identity.Digest) {
		return errors.New("digest must be bare lowercase 64-character SHA-256 hex")
	}
	if identity.Digest != artifactDigest {
		return errors.New("artifact digest does not match immutable identity")
	}
	return nil
}

func isIdle(s *strategy.Strategy) bool {
	return s == nil || (len(s.Outbound) == 0 && len(s.Inbound) == 0)
}

func (c *Controller) checkArtifact(artifact adapter.Artifact) (*strategy.Strategy, error) {
	if err := artifact.ValidateFor(c.Descriptor()); err != nil {
		return nil, fmt.Errorf("%w: artifact compatibility: %v", engine.ErrInvalidStrategy, err)
	}
	dna := artifact.Payload()
	if len(dna) > maxGenerationArtifact {
		return nil, fmt.Errorf("%w: artifact exceeds 256 KiB", engine.ErrInvalidStrategy)
	}
	if err := validateIdentity(artifact.Identity(), adapter.Digest(dna)); err != nil {
		return nil, fmt.Errorf("%w: %v", engine.ErrInvalidStrategy, err)
	}
	return engine.Validate(string(dna))
}

func (c *Controller) loadGenerationLocked(id uint32, artifact adapter.Artifact, s *strategy.Strategy) error {
	if err := c.dp.Load(id, s); err != nil {
		if errors.Is(err, bpfdp.ErrRejected) {
			return fmt.Errorf("%w: load generation %d: %w", engine.ErrInvalidStrategy, id, err)
		}
		return fmt.Errorf("load generation %d: %w", id, err)
	}
	c.loads++
	dna := string(artifact.Payload())
	c.generations[id] = &generationState{
		ID: id, DNA: dna, Digest: adapter.Digest([]byte(dna)),
		Identity: artifact.Identity(), Metadata: artifact.Metadata(),
		Phase: PhasePrepared, Idle: isIdle(s),
		Lineage: fmt.Sprintf("%s-%d", c.epoch, c.loads),
	}
	return nil
}

func (c *Controller) unloadLocked(id uint32) {
	delete(c.generations, id)
	if err := c.dp.Unload(id); err != nil {
		c.log.Errorf("unload generation %d: %v", id, err)
	}
}

// Prepare loads an artifact as a new generation, verified by the kernel,
// without assigning it any connection.
func (c *Controller) Prepare(ctx context.Context, artifact adapter.Artifact) error {
	s, err := c.checkArtifact(artifact)
	if err != nil {
		return err
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if err := c.mutableLocked(ctx); err != nil {
		return err
	}
	_, err = c.prepareLocked(artifact, s)
	return err
}

func (c *Controller) prepareLocked(artifact adapter.Artifact, s *strategy.Strategy) (uint32, error) {
	if id, gen, err := c.generationForIdentityLocked(artifact.Identity()); err != nil {
		return 0, err
	} else if gen != nil {
		if gen.DNA != string(artifact.Payload()) || gen.Metadata != artifact.Metadata() {
			return 0, fmt.Errorf("%w: artifact identity is already mapped to generation %d with different immutable artifact metadata or content", adapter.ErrLifecycleConflict, id)
		}
		return id, nil
	}
	if len(c.generations) >= c.cfg.MaxGenerations {
		return 0, fmt.Errorf("%w: live generation budget is full (%d); drain and garbage-collect one before prepare", adapter.ErrLifecycleConflict, c.cfg.MaxGenerations)
	}
	id := c.nextGenerationLocked()
	if id == 0 {
		return 0, fmt.Errorf("%w: no private generation ID is available", adapter.ErrLifecycleConflict)
	}
	if err := c.loadGenerationLocked(id, artifact, s); err != nil {
		return 0, err
	}
	if err := c.persistLocked(); err != nil {
		c.unloadLocked(id)
		return 0, err
	}
	c.lifecycleSeq++
	return id, nil
}

func (c *Controller) Verify(ctx context.Context, artifact adapter.Artifact) error {
	if _, err := c.checkArtifact(artifact); err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	_, gen, err := c.generationForIdentityLocked(artifact.Identity())
	if err != nil {
		return err
	}
	if gen == nil || gen.DNA != string(artifact.Payload()) || gen.Metadata != artifact.Metadata() {
		return fmt.Errorf("%w: artifact has not been prepared", adapter.ErrLifecycleConflict)
	}
	return nil
}

func (c *Controller) ActivateForNewConnections(ctx context.Context, artifact adapter.Artifact) error {
	if err := artifact.ValidateFor(c.Descriptor()); err != nil {
		return fmt.Errorf("%w: %v", engine.ErrInvalidStrategy, err)
	}
	_, retained, retErr := c.dp.FlowStats(0)
	c.mu.Lock()
	defer c.mu.Unlock()
	if err := c.mutableLocked(ctx); err != nil {
		return err
	}
	id, gen, err := c.generationForIdentityLocked(artifact.Identity())
	if err != nil {
		return err
	}
	if gen == nil || gen.DNA != string(artifact.Payload()) || gen.Metadata != artifact.Metadata() {
		return fmt.Errorf("%w: artifact has not been prepared", adapter.ErrLifecycleConflict)
	}
	return c.activateLocked(ctx, id, retained, retErr)
}

func (c *Controller) DeactivateForNewConnections(ctx context.Context, identity adapter.ArtifactIdentity) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if err := c.mutableLocked(ctx); err != nil {
		return err
	}
	if c.activeNew == 0 {
		return nil
	}
	if active := c.generations[c.activeNew]; active == nil || active.Identity != identity {
		return nil // identity-fenced stale retry
	}
	return c.deactivateLocked(ctx)
}

// Rollback makes a previous-known-good artifact active again, preparing
// it anew when it was garbage-collected.
func (c *Controller) Rollback(ctx context.Context, artifact adapter.Artifact) error {
	s, err := c.checkArtifact(artifact)
	if err != nil {
		return err
	}
	_, retained, retErr := c.dp.FlowStats(0)
	c.mu.Lock()
	defer c.mu.Unlock()
	if err := c.mutableLocked(ctx); err != nil {
		return err
	}
	id, err := c.prepareLocked(artifact, s)
	if err != nil {
		return err
	}
	return c.activateLocked(ctx, id, retained, retErr)
}

func (c *Controller) mutableLocked(ctx context.Context) error {
	if c.persistFatal.Load() {
		return errors.New("adapter durability failure requires process restart")
	}
	if c.closed {
		return errors.New("adapter is shutting down")
	}
	return ctx.Err()
}

func (c *Controller) generationForIdentityLocked(identity adapter.ArtifactIdentity) (uint32, *generationState, error) {
	var foundID uint32
	var found *generationState
	for id, gen := range c.generations {
		if gen.Identity != identity {
			continue
		}
		if found != nil {
			return 0, nil, fmt.Errorf("artifact identity is ambiguously mapped to generations %d and %d", foundID, id)
		}
		foundID, found = id, gen
	}
	return foundID, found, nil
}

type savedLifecycle struct {
	active, previous uint32
	unsafe           bool
	failure          string
	phases           map[uint32]Phase
}

func (c *Controller) saveLocked() savedLifecycle {
	s := savedLifecycle{active: c.activeNew, previous: c.previous, unsafe: c.unsafe, failure: c.failure, phases: map[uint32]Phase{}}
	for id, g := range c.generations {
		s.phases[id] = g.Phase
	}
	return s
}

func (c *Controller) restoreLocked(s savedLifecycle) {
	c.activeNew, c.previous, c.unsafe, c.failure = s.active, s.previous, s.unsafe, s.failure
	for id, p := range s.phases {
		if g := c.generations[id]; g != nil {
			g.Phase = p
		}
	}
}

func (c *Controller) failLocked(ctx context.Context, saved savedLifecycle, retained map[uint32]int, retErr error, cause error) error {
	c.restoreLocked(saved)
	return errors.Join(cause, c.persistLocked(), c.reconcileHostLocked(ctx, retained, retErr))
}

func (c *Controller) activateLocked(ctx context.Context, id uint32, retained map[uint32]int, retErr error) error {
	target := c.generations[id]
	if target == nil {
		return fmt.Errorf("%w: generation %d is not prepared", adapter.ErrLifecycleConflict, id)
	}
	if target.Idle {
		return fmt.Errorf("%w: generation %d acts on no packet; use deactivate-for-new-connections", adapter.ErrLifecycleConflict, id)
	}
	if c.activeNew == id && !c.unsafe {
		return nil
	}
	saved := c.saveLocked()
	old := c.activeNew
	if old != 0 && old != id {
		c.generations[old].Phase, c.previous = PhaseDraining, old
	}
	target.Phase, c.activeNew = PhaseActive, id
	c.unsafe, c.failure = false, ""
	if err := c.persistLocked(); err != nil {
		c.restoreLocked(saved)
		return err
	}
	if err := c.reconcileHostLocked(ctx, retained, retErr); err != nil {
		return c.failLocked(ctx, saved, retained, retErr, err)
	}
	if err := c.dp.SetActive(id); err != nil {
		return c.failLocked(ctx, saved, retained, retErr, fmt.Errorf("activate generation %d: %w", id, err))
	}
	if old != 0 && old != id {
		c.swaps++
	}
	c.lifecycleSeq++
	c.log.Infof("new connections activated on generation %d", id)
	return nil
}

func (c *Controller) deactivateLocked(ctx context.Context) error {
	old := c.activeNew
	if old == 0 {
		return nil
	}
	saved := c.saveLocked()
	c.generations[old].Phase, c.previous, c.activeNew = PhaseDraining, old, 0
	if err := c.persistLocked(); err != nil {
		c.restoreLocked(saved)
		return err
	}
	if err := c.dp.SetActive(0); err != nil {
		c.restoreLocked(saved)
		return errors.Join(fmt.Errorf("deactivate generation %d: %w", old, err), c.persistLocked())
	}
	c.lifecycleSeq++
	c.log.Infof("new connections deactivated; generation %d draining", old)
	return nil
}

// Drain counts a generation's live connections; at zero it is drained.
// The flow scan runs outside c.mu, fenced by lifecycleSeq so a concurrent
// activation/deactivation cannot cause a stale zero count to complete drain.
func (c *Controller) Drain(ctx context.Context, identity adapter.ArtifactIdentity) (adapter.DrainResult, error) {
	for {
		c.mu.Lock()
		if err := c.mutableLocked(ctx); err != nil {
			c.mu.Unlock()
			return adapter.DrainResult{}, err
		}
		id, gen, err := c.generationForIdentityLocked(identity)
		if err != nil {
			c.mu.Unlock()
			return adapter.DrainResult{}, err
		}
		if gen == nil {
			c.mu.Unlock()
			return adapter.DrainResult{Complete: true}, nil
		}
		if c.activeNew == id {
			c.mu.Unlock()
			return adapter.DrainResult{}, fmt.Errorf("%w: generation %d still accepts new connections", adapter.ErrLifecycleConflict, id)
		}
		seq := c.lifecycleSeq
		c.mu.Unlock()

		live, retained, err := c.dp.FlowStats(c.cfg.DrainIdleTimeout)
		if err != nil {
			return adapter.DrainResult{}, fmt.Errorf("count flows: %w", err)
		}

		c.mu.Lock()
		if err := c.mutableLocked(ctx); err != nil {
			c.mu.Unlock()
			return adapter.DrainResult{}, err
		}
		if c.lifecycleSeq != seq {
			c.mu.Unlock()
			continue
		}
		gen = c.generations[id]
		if gen == nil {
			c.mu.Unlock()
			return adapter.DrainResult{Complete: true}, nil
		}
		n := live[id]
		phase := PhaseDraining
		if n == 0 {
			phase = PhaseDrained
		}
		if gen.Phase != phase && gen.Phase != PhasePrepared {
			before := gen.Phase
			gen.Phase = phase
			if err := c.persistLocked(); err != nil {
				gen.Phase = before
				c.mu.Unlock()
				return adapter.DrainResult{}, err
			}
			c.lifecycleSeq++
		}
		if err := c.reconcileHostLocked(ctx, retained, nil); err != nil {
			c.mu.Unlock()
			return adapter.DrainResult{}, err
		}
		c.mu.Unlock()
		return adapter.DrainResult{Complete: n == 0, RemainingConnections: uint64(n)}, nil
	}
}

// Sweep deletes ended and orphaned flow table entries without holding c.mu
// across the scan, then reconciles host settings if no lifecycle transition
// raced with the scan.
func (c *Controller) Sweep(ctx context.Context) (int, error) {
	c.mu.Lock()
	if c.closed || ctx.Err() != nil {
		c.mu.Unlock()
		return 0, nil
	}
	seq := c.lifecycleSeq
	c.mu.Unlock()

	n, err := c.dp.Sweep()
	if err != nil {
		return n, fmt.Errorf("sweep flow table: %w", err)
	}
	_, retained, retErr := c.dp.FlowStats(0)

	c.mu.Lock()
	defer c.mu.Unlock()
	if c.mutableLocked(ctx) != nil || c.lifecycleSeq != seq {
		return n, nil
	}
	return n, c.reconcileHostLocked(ctx, retained, retErr)
}

// GarbageCollect unloads every generation that is neither active,
// draining, nor kept.
func (c *Controller) GarbageCollect(ctx context.Context, keep []adapter.ArtifactIdentity) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	keepSet := make(map[adapter.ArtifactIdentity]bool, len(keep))
	for _, identity := range keep {
		keepSet[identity] = true
	}
	live, retained, err := c.dp.FlowStats(c.cfg.DrainIdleTimeout)
	if err != nil {
		return fmt.Errorf("count flows: %w", err)
	}

	c.mu.Lock()
	defer c.mu.Unlock()
	if err := c.mutableLocked(ctx); err != nil {
		return err
	}
	var ids []uint32
	for id, gen := range c.generations {
		if keepSet[gen.Identity] || id == c.activeNew || gen.Phase == PhaseDraining {
			continue
		}
		ids = append(ids, id)
	}
	if len(ids) == 0 {
		return c.reconcileHostLocked(ctx, retained, nil)
	}
	sort.Slice(ids, func(i, j int) bool { return ids[i] < ids[j] })
	for _, id := range ids {
		if n := live[id]; n != 0 {
			return fmt.Errorf("%w: generation %d still has %d connections", adapter.ErrLifecycleConflict, id, n)
		}
	}
	for _, id := range ids {
		if err := c.dp.Remove(id); err != nil {
			return fmt.Errorf("unload generation %d: %w", id, err)
		}
		delete(c.generations, id)
		delete(retained, id)
		if c.previous == id {
			c.previous = 0
		}
		if err := c.persistLocked(); err != nil {
			return err
		}
		c.lifecycleSeq++
	}
	return c.reconcileHostLocked(ctx, retained, nil)
}

// State is the lifecycle view without flow counts, cheap enough for health
// probes.
func (c *Controller) State() State {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := State{
		Version: persistedStateVersion, ActiveNew: c.activeNew, Previous: c.previous,
		OffloadsDisabled: c.host.offloads != nil,
		Unsafe:           c.unsafe || c.persistFatal.Load(), IntegrityFailure: c.failure,
		Generations: make([]GenerationStatus, 0, len(c.generations)),
		Steering:    c.dp.Attached() && (c.hasServingLocked() || c.host.steering),
	}
	for _, g := range c.generations {
		out.Generations = append(out.Generations, GenerationStatus{
			ID: g.ID, Digest: g.Digest, Identity: g.Identity, Phase: g.Phase,
		})
	}
	sort.Slice(out.Generations, func(i, j int) bool { return out.Generations[i].ID < out.Generations[j].ID })
	return out
}

// Status reports the lifecycle with the live connection count of every
// draining generation and the activity of every serving one.
func (c *Controller) Status(ctx context.Context) (adapter.Status, error) {
	if err := ctx.Err(); err != nil {
		return adapter.Status{}, err
	}
	live, retained, err := c.dp.FlowStats(c.cfg.DrainIdleTimeout)
	if err != nil {
		return adapter.Status{}, fmt.Errorf("count flows: %w", err)
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return adapter.Status{}, err
	}
	steering, _ := c.hostNeedsLocked(retained, nil)
	out := adapter.Status{
		Prepared: make([]adapter.ArtifactIdentity, 0, len(c.generations)),
		Steering: &adapter.SteeringStatus{Port: c.dp.Port(), Active: c.dp.Attached() && steering},
	}
	for id, gen := range c.generations {
		out.Prepared = append(out.Prepared, gen.Identity)
		if id == c.activeNew {
			identity := gen.Identity
			out.Active = &identity
		}
		if gen.Phase == PhaseDraining {
			out.Draining = append(out.Draining, adapter.DrainGeneration{
				Identity: gen.Identity, RemainingConnections: uint64(live[id]),
			})
		}
		if gen.Phase != PhaseActive && gen.Phase != PhaseDraining {
			continue
		}
		cnt, ok, err := c.dp.Counters(id)
		if err != nil {
			return adapter.Status{}, fmt.Errorf("read generation %d counters: %w", id, err)
		}
		if ok {
			out.Activity = append(out.Activity, adapter.GenerationActivity{
				Identity: gen.Identity, Lineage: gen.Lineage,
				PacketsIn: cnt.PacketsIn, BytesIn: cnt.BytesIn,
				Unchanged: cnt.Unchanged, Dropped: cnt.Dropped,
				Tampered: cnt.Tampered, Expanded: cnt.Expanded,
				Errors: cnt.Errors + cnt.EmitFailed,
			})
		}
	}
	sort.Slice(out.Activity, func(i, j int) bool {
		return out.Activity[i].Identity.Revision < out.Activity[j].Identity.Revision
	})
	sort.Slice(out.Prepared, func(i, j int) bool {
		a, b := out.Prepared[i], out.Prepared[j]
		if a.Technique != b.Technique {
			return a.Technique < b.Technique
		}
		if a.Revision != b.Revision {
			return a.Revision < b.Revision
		}
		return a.Digest < b.Digest
	})
	sort.Slice(out.Draining, func(i, j int) bool {
		return out.Draining[i].Identity.Revision < out.Draining[j].Identity.Revision
	})
	return out, nil
}

// DNA returns the active generation's strategy.
func (c *Controller) DNA() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	if g := c.generations[c.activeNew]; g != nil {
		return g.DNA
	}
	return ""
}

// Snapshot sums the counters of every generation this process loaded,
// retaining the last successful sample on a transient map read error.
func (c *Controller) Snapshot() engine.Snapshot {
	total, err := c.dp.Total()
	c.mu.Lock()
	swaps := c.swaps
	if err != nil {
		c.log.Errorf("read datapath counters: %v", err)
		total = c.lastTotal
	} else {
		c.lastTotal = total
	}
	c.mu.Unlock()
	return engine.SnapshotOf(total, swaps)
}

func (c *Controller) hasServingLocked() bool {
	for _, g := range c.generations {
		if (g.Phase == PhaseActive || g.Phase == PhaseDraining) && !g.Idle {
			return true
		}
	}
	return false
}

// hostNeedsLocked reports whether any generation that can still receive
// packets acts on them (needs offloads disabled) or delays them (needs fq).
func (c *Controller) hostNeedsLocked(retained map[uint32]int, retErr error) (steering, delays bool) {
	for id, g := range c.generations {
		if g.Phase != PhaseActive && g.Phase != PhaseDraining && retErr == nil && retained[id] == 0 {
			continue
		}
		if !g.Idle {
			steering = true
		}
		if c.dp.Delays(id) {
			delays = true
		}
	}
	return steering, delays
}

func (c *Controller) reconcileHostLocked(ctx context.Context, retained map[uint32]int, retErr error) error {
	steering, delays := c.hostNeedsLocked(retained, retErr)
	return c.host.reconcile(ctx, steering, delays, c.persistLocked)
}

func (c *Controller) persistLocked() error {
	if c.cfg.StateFile == "" {
		return nil
	}
	if c.persistFatal.Load() {
		return errors.New("adapter durability failure requires process restart")
	}
	st := persistedState{
		Version: persistedStateVersion, ActiveNew: c.activeNew, Previous: c.previous,
		Unsafe: c.unsafe, Failure: c.failure, Offloads: c.host.offloads,
		Generations: make([]generationState, 0, len(c.generations)),
	}
	for _, g := range c.generations {
		st.Generations = append(st.Generations, *g)
	}
	sort.Slice(st.Generations, func(i, j int) bool { return st.Generations[i].ID < st.Generations[j].ID })
	if err := c.store.save(st); err != nil {
		return c.persistenceFailureLocked(err)
	}
	return nil
}

func (c *Controller) persistenceFailureLocked(err error) error {
	cause := fmt.Errorf("adapter durability failure: %w", err)
	if c.persistFatal.CompareAndSwap(false, true) {
		c.failure = cause.Error()
		c.log.Errorf("%v", cause)
		if c.cfg.Fatal != nil {
			go c.cfg.Fatal(cause)
		}
	}
	return cause
}

func (c *Controller) loadLocked() (retErr error) {
	s, err := c.store.load()
	if err != nil || s == nil {
		return err
	}
	if s.Offloads != nil {
		if !validInterfaceName(s.Offloads.Interface) {
			return fmt.Errorf("persisted offload owner names no valid interface: %q", s.Offloads.Interface)
		}
		if s.Offloads.Interface != c.cfg.Iface {
			return &operationalError{err: fmt.Errorf("persisted offloads belong to interface %q, configured interface is %q", s.Offloads.Interface, c.cfg.Iface)}
		}
	}
	c.host.offloads = s.Offloads
	if len(s.Generations) > c.cfg.MaxGenerations {
		return fmt.Errorf("adapter state has %d generations, exceeding configured maximum %d", len(s.Generations), c.cfg.MaxGenerations)
	}

	type entry struct {
		saved    generationState
		artifact adapter.Artifact
		strategy *strategy.Strategy
	}
	entries := make([]entry, 0, len(s.Generations))
	seenID := map[uint32]bool{}
	seenIdentity := map[adapter.Identity]uint32{}
	for _, saved := range s.Generations {
		if saved.ID == 0 || saved.ID > bpfc.MaxGeneration {
			return fmt.Errorf("generation %d out of range", saved.ID)
		}
		if seenID[saved.ID] {
			return fmt.Errorf("adapter state contains duplicate generation %d", saved.ID)
		}
		if other, ok := seenIdentity[saved.Identity]; ok {
			return fmt.Errorf("adapter state maps artifact identity to both generations %d and %d", other, saved.ID)
		}
		switch saved.Phase {
		case PhasePrepared, PhaseActive, PhaseDraining, PhaseDrained:
		default:
			return fmt.Errorf("generation %d has invalid phase %q", saved.ID, saved.Phase)
		}
		artifact, err := adapter.NewArtifact(saved.Metadata, []byte(saved.DNA))
		if err != nil {
			return &stateCompatibilityError{cause: fmt.Errorf("generation %d metadata: %w", saved.ID, err)}
		}
		if artifact.Identity() != saved.Identity {
			return &stateCompatibilityError{cause: fmt.Errorf("generation %d metadata identity does not match retained identity", saved.ID)}
		}
		if saved.Digest != saved.Metadata.Digest {
			return fmt.Errorf("generation %d digest does not match persisted artifact metadata", saved.ID)
		}
		st, err := c.checkArtifact(artifact)
		if err != nil {
			return &stateCompatibilityError{cause: fmt.Errorf("generation %d: %w", saved.ID, err)}
		}
		seenID[saved.ID] = true
		seenIdentity[saved.Identity] = saved.ID
		entries = append(entries, entry{saved: saved, artifact: artifact, strategy: st})
	}
	if s.ActiveNew != 0 {
		var phase Phase
		for _, e := range entries {
			if e.saved.ID == s.ActiveNew {
				phase = e.saved.Phase
			}
		}
		if phase != PhaseActive {
			return fmt.Errorf("active generation %d is absent or has phase %q", s.ActiveNew, phase)
		}
	}
	defer func() {
		if retErr != nil {
			for id := range c.generations {
				c.unloadLocked(id)
			}
		}
	}()
	for _, e := range entries {
		if err := c.loadGenerationLocked(e.saved.ID, e.artifact, e.strategy); err != nil {
			err = fmt.Errorf("reconstruct generation %d: %w", e.saved.ID, err)
			if errors.Is(err, bpfdp.ErrRejected) {
				return err
			}
			return &operationalError{err: err}
		}
		c.generations[e.saved.ID].Phase = e.saved.Phase
	}
	c.activeNew, c.previous, c.unsafe, c.failure = s.ActiveNew, s.Previous, s.Unsafe, s.Failure
	return nil
}

func (c *Controller) nextGenerationLocked() uint32 {
	for id := uint32(1); id <= bpfc.MaxGeneration; id++ {
		if c.generations[id] == nil {
			return id
		}
	}
	return 0
}
