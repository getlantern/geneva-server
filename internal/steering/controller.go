package steering

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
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
	// FlowCounts counts each generation's live flows.
	FlowCounts(idleAfter time.Duration) (map[uint32]int, error)
	// Retained counts each generation's flow table entries, ended ones
	// included.
	Retained() (map[uint32]int, error)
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
	DrainIdleTimeout          time.Duration
	MaxGenerations            int
	MaxScopedGenerations      int
	MaxEveryPacketGenerations int
	// RuntimeVersion is the engine compatibility version the descriptor
	// advertises and artifacts must require. It defaults to
	// adapter.RuntimeVersionGeneva and is never the package build version.
	RuntimeVersion  string
	SyncDirectory   func(string) error
	SyncFile        func(*os.File) error
	CaptureOffloads func(context.Context, string, string) (*netdev.Original, error)
	DisableOffloads func(context.Context, string, *netdev.Original) error
	RestoreOffloads func(context.Context, string, *netdev.Original) error
	// FQState, InstallFQ and RestoreFQ manage the fq root qdisc a
	// generation that sleeps needs. FQState reports whether the root
	// honours delivery times and whether it is the fq InstallFQ installs.
	FQState func(iface string) (honours, ours bool, err error)
	// InstallFQ reports whether the root is then the fq it installs; false
	// when someone else's root that honours delivery times appeared in the
	// meantime.
	InstallFQ func(iface string) (bool, error)
	// RestoreFQ removes the root only when it is the fq InstallFQ
	// installs.
	RestoreFQ func(iface string) error
	// Now is the clock; it defaults to time.Now.
	Now func() time.Time
	// Fatal is called when durable state can no longer be written.
	Fatal func(error)
}

const (
	defaultMaxGenerations            = 3
	defaultMaxScopedGenerations      = 3
	defaultMaxEveryPacketGenerations = 2
	maxGenerationArtifact            = 256 << 10
	persistedStateVersion            = 3
)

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
	Scope    Scope                    `json:"-"`
	// Lineage names this load of the generation; its counters start at
	// zero with each load.
	Lineage string `json:"-"`
}

type GenerationStatus struct {
	ID            uint32           `json:"generation"`
	Digest        string           `json:"digest"`
	Phase         Phase            `json:"phase"`
	Connections   int              `json:"connections"`
	Outbound      string           `json:"outbound"`
	Inbound       string           `json:"inbound"`
	ResourceClass string           `json:"resource_class"`
	Identity      adapter.Identity `json:"identity"`
}

type State struct {
	Version          int                `json:"version"`
	Steering         bool               `json:"steering"`
	ActiveNew        uint32             `json:"active_new_generation,omitempty"`
	Previous         uint32             `json:"previous_generation,omitempty"`
	OffloadsDisabled bool               `json:"offloads_disabled"`
	FQInstalled      bool               `json:"fq_installed"`
	Unsafe           bool               `json:"unsafe"`
	IntegrityFailure string             `json:"integrity_failure,omitempty"`
	Generations      []GenerationStatus `json:"generations"`
}

type persistedState struct {
	Version     int               `json:"version"`
	ActiveNew   uint32            `json:"active_new_generation,omitempty"`
	Previous    uint32            `json:"previous_generation,omitempty"`
	Unsafe      bool              `json:"unsafe"`
	Failure     string            `json:"integrity_failure,omitempty"`
	Offloads    *netdev.Original  `json:"offload_original,omitempty"`
	Generations []generationState `json:"generations"`
}

// Controller owns the generations, their durable state, the datapath's
// active generation, and the NIC offloads and qdisc the datapath needs.
type Controller struct {
	cfg         Config
	dp          Datapath
	log         Logger
	mu          sync.Mutex
	generations map[uint32]*generationState
	activeNew   uint32
	previous    uint32
	// unsafe is set when durable state had to be quarantined; the adapter
	// stays reachable and is healthy again after a successful activation.
	unsafe   bool
	failure  string
	offloads *netdev.Original
	// fq is whether the root qdisc is the fq InstallFQ installs, by its
	// handle, whichever process installed it. Start and every
	// reconciliation that needs fq read it from the kernel.
	fq bool
	// hostSteering and hostDelays are whether, at the last host
	// reconciliation, a generation that acts on packets, or one that
	// delays them, could still receive them.
	hostSteering bool
	hostDelays   bool
	// fqUnneededSince is when reconciliation first found fq owned and no
	// generation that delays; zero while one does.
	fqUnneededSince time.Time
	// closed fences lifecycle mutations once shutdown restored the host.
	closed bool
	// started is set once Start completed.
	started bool
	swaps   uint64
	epoch   string
	loads   uint64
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
	if cfg.MaxScopedGenerations == 0 {
		cfg.MaxScopedGenerations = min(defaultMaxScopedGenerations, cfg.MaxGenerations)
	}
	if cfg.MaxEveryPacketGenerations == 0 {
		cfg.MaxEveryPacketGenerations = min(defaultMaxEveryPacketGenerations, cfg.MaxGenerations)
	}
	if cfg.RuntimeVersion == "" {
		cfg.RuntimeVersion = adapter.RuntimeVersionGeneva
	}
	if cfg.CaptureOffloads == nil {
		cfg.CaptureOffloads = netdev.Capture
	}
	if cfg.DisableOffloads == nil {
		cfg.DisableOffloads = func(ctx context.Context, path string, original *netdev.Original) error {
			return original.Disable(ctx, path)
		}
	}
	if cfg.RestoreOffloads == nil {
		cfg.RestoreOffloads = func(ctx context.Context, path string, original *netdev.Original) error {
			return original.Restore(ctx, path)
		}
	}
	if cfg.FQState == nil {
		cfg.FQState = bpfdp.FQState
	}
	if cfg.InstallFQ == nil {
		cfg.InstallFQ = bpfdp.InstallFQ
	}
	if cfg.RestoreFQ == nil {
		cfg.RestoreFQ = bpfdp.RestoreFQ
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	var raw [8]byte
	if _, err := rand.Read(raw[:]); err != nil {
		panic(fmt.Sprintf("steering: reading random epoch: %v", err))
	}
	return &Controller{
		cfg: cfg, dp: cfg.Datapath, log: log,
		generations: make(map[uint32]*generationState),
		epoch:       hex.EncodeToString(raw[:]),
	}
}

// Start reloads every generation from durable state, restores the active
// generation, and attaches the datapath. State that is invalid, or names a
// strategy the datapath rejects, is quarantined: the adapter starts with no
// generations, reachable but unhealthy until an activation succeeds. A
// failure of Start's first read of the root qdisc, an operational failure
// to read the state or load a generation it names (memory, permissions),
// or a configured interface other than the one its recorded offloads
// belong to, changes nothing: the state file, the pinned flows, the
// offloads and the fq root stay as they are for a later start, and Close
// leaves them too. A failure to apply the host settings later in Start is
// not one of these: Close restores the offloads, and leaves fq.
func (c *Controller) Start(ctx context.Context) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	// An fq a previous process installed is this one's to remove once
	// nothing sleeps. A failure to read it is operational: nothing has
	// changed yet, and Close changes nothing either.
	if c.cfg.Iface != "" {
		_, mine, err := c.cfg.FQState(c.cfg.Iface)
		if err != nil {
			c.closed = true
			return fmt.Errorf("read qdisc of %s: %w", c.cfg.Iface, err)
		}
		c.fq = mine
	}
	if err := c.loadLocked(); err != nil {
		var oe *operationalError
		if errors.As(err, &oe) {
			// The offloads the state records, and the fq root, belong
			// to the generations this process could not load.
			c.offloads, c.closed = nil, true
			return fmt.Errorf("load adapter state: %w", err)
		}
		quarantined, quarantineErr := c.quarantineStateLocked()
		if quarantineErr != nil {
			return errors.Join(fmt.Errorf("load adapter state: %w", err), fmt.Errorf("quarantine adapter state: %w", quarantineErr))
		}
		c.unsafe, c.activeNew, c.previous = true, 0, 0
		c.failure = fmt.Sprintf("adapter state quarantined at %s: %v", quarantined, err)
		c.log.Errorf("%s", c.failure)
	}
	// Flows pinned by a previous process for generations this one did not
	// reload would otherwise be claimed by a later generation reusing the
	// ID.
	if n, err := c.dp.Sweep(); err != nil {
		return fmt.Errorf("sweep flow table: %w", err)
	} else if n > 0 {
		c.log.Infof("forgot %d flows of generations not in durable state", n)
	}
	if err := c.persistLocked(); err != nil {
		return err
	}
	if err := c.reconcileHostLocked(ctx); err != nil {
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
	c.started = true
	return nil
}

// Close restores the NIC offloads the controller changed, removes the fq
// root it or a previous process installed, and refuses lifecycle changes
// from then on. The caller detaches the datapath first. After a Start
// whose first read of the root qdisc failed, or that failed for an
// operational reason loading the state, it does nothing. After any other
// failed Start it tries to restore the offloads and leaves fq: the packets
// in it may be a previous process's, and the next start removes it once
// nothing sleeps.
func (c *Controller) Close(ctx context.Context) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	// A request still queued on the lock must not change the host after
	// it is restored.
	c.closed = true
	var fqErr error
	if c.started {
		fqErr = c.restoreFQLocked()
	}
	return errors.Join(fqErr, c.restoreOffloads(ctx))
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
	decoded, err := hex.DecodeString(identity.Digest)
	if err != nil || len(decoded) != sha256.Size || identity.Digest != strings.ToLower(identity.Digest) {
		return errors.New("digest must be bare lowercase 64-character SHA-256 hex")
	}
	if identity.Digest != artifactDigest {
		return errors.New("artifact digest does not match immutable identity")
	}
	return nil
}

// checkArtifact validates an artifact against the descriptor and compiles
// its strategy.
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

// loadGenerationLocked loads an artifact into the datapath as generation
// id and records it as prepared.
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
		Phase: PhasePrepared, Scope: Of(s),
		Lineage: fmt.Sprintf("%s-%d", c.epoch, c.loads),
	}
	return nil
}

// unloadLocked undoes loadGenerationLocked. Flows pinned by a previous
// process for the generation stay, for a later start to resume.
func (c *Controller) unloadLocked(id uint32) {
	delete(c.generations, id)
	if err := c.dp.Unload(id); err != nil {
		c.log.Errorf("unload generation %d: %v", id, err)
	}
}

// Prepare loads an artifact as a new generation, verified by the kernel,
// without assigning it any connection. The numeric generation is a private
// durable mapping owned here.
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

// prepareLocked returns the generation an artifact is prepared as,
// preparing it when absent.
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
	if err := c.validateResourceBudgetsLocked(); err != nil {
		c.unloadLocked(id)
		return 0, fmt.Errorf("%w: %v", adapter.ErrLifecycleConflict, err)
	}
	if err := c.persistLocked(); err != nil {
		c.unloadLocked(id)
		return 0, err
	}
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
	return c.activateLocked(ctx, id)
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
// it anew when it was garbage-collected. It is stable on retry.
func (c *Controller) Rollback(ctx context.Context, artifact adapter.Artifact) error {
	s, err := c.checkArtifact(artifact)
	if err != nil {
		return err
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if err := c.mutableLocked(ctx); err != nil {
		return err
	}
	id, err := c.prepareLocked(artifact, s)
	if err != nil {
		return err
	}
	return c.activateLocked(ctx, id)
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

// failLocked undoes a lifecycle transition that did not reach the kernel.
func (c *Controller) failLocked(ctx context.Context, saved savedLifecycle, cause error) error {
	c.restoreLocked(saved)
	return errors.Join(cause, c.persistLocked(), c.reconcileHostLocked(ctx))
}

// activateLocked assigns new connections to generation id. Durable intent
// comes first, then the host settings the generation needs, then the
// single map update that switches new connections.
func (c *Controller) activateLocked(ctx context.Context, id uint32) error {
	target := c.generations[id]
	if target == nil {
		return fmt.Errorf("%w: generation %d is not prepared", adapter.ErrLifecycleConflict, id)
	}
	if target.Scope.Idle() {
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
	if err := c.reconcileHostLocked(ctx); err != nil {
		return c.failLocked(ctx, saved, err)
	}
	if err := c.dp.SetActive(id); err != nil {
		return c.failLocked(ctx, saved, fmt.Errorf("activate generation %d: %w", id, err))
	}
	if old != 0 && old != id {
		c.swaps++
	}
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
		return c.failLocked(ctx, saved, fmt.Errorf("deactivate generation %d: %w", old, err))
	}
	c.log.Infof("new connections deactivated; generation %d draining", old)
	return nil
}

// Drain counts a generation's live connections; at zero it is drained.
func (c *Controller) Drain(ctx context.Context, identity adapter.ArtifactIdentity) (adapter.DrainResult, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if err := c.mutableLocked(ctx); err != nil {
		return adapter.DrainResult{}, err
	}
	id, gen, err := c.generationForIdentityLocked(identity)
	if err != nil {
		return adapter.DrainResult{}, err
	}
	if gen == nil {
		return adapter.DrainResult{Complete: true}, nil
	}
	if c.activeNew == id {
		return adapter.DrainResult{}, fmt.Errorf("%w: generation %d still accepts new connections", adapter.ErrLifecycleConflict, id)
	}
	counts, err := c.dp.FlowCounts(c.cfg.DrainIdleTimeout)
	if err != nil {
		return adapter.DrainResult{}, fmt.Errorf("count flows: %w", err)
	}
	n := counts[id]
	phase := PhaseDraining
	if n == 0 {
		phase = PhaseDrained
	}
	if gen.Phase != phase && gen.Phase != PhasePrepared {
		before := gen.Phase
		gen.Phase = phase
		if err := c.persistLocked(); err != nil {
			gen.Phase = before
			return adapter.DrainResult{}, err
		}
	}
	// A generation that drained with no flow left no longer needs the host
	// settings.
	if err := c.refreshHostLocked(ctx); err != nil {
		return adapter.DrainResult{}, err
	}
	return adapter.DrainResult{Complete: n == 0, RemainingConnections: uint64(n)}, nil
}

// Sweep deletes the flow table entries of ended connections and of
// unloaded generations, and restores the host settings once no active or
// draining generation needs them and no drained one has a flow left (fq
// bpfc.MaxDelay after that).
func (c *Controller) Sweep(ctx context.Context) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	// After shutdown began the datapath may be closed.
	if c.closed || ctx.Err() != nil {
		return 0, nil
	}
	n, err := c.dp.Sweep()
	if err != nil {
		return n, fmt.Errorf("sweep flow table: %w", err)
	}
	if c.mutableLocked(ctx) != nil {
		return n, nil
	}
	return n, c.refreshHostLocked(ctx)
}

// GarbageCollect unloads every generation that is neither active,
// draining, nor kept. A generation is only unloaded with no live flows; an
// idle connection it still holds passes unprocessed afterwards.
func (c *Controller) GarbageCollect(ctx context.Context, keep []adapter.ArtifactIdentity) error {
	keepSet := make(map[adapter.ArtifactIdentity]bool, len(keep))
	for _, identity := range keep {
		keepSet[identity] = true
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
		// An earlier collection may have removed the last generation and
		// then failed to restore the host.
		return c.reconcileHostLocked(ctx)
	}
	sort.Slice(ids, func(i, j int) bool { return ids[i] < ids[j] })
	counts, err := c.dp.FlowCounts(c.cfg.DrainIdleTimeout)
	if err != nil {
		return fmt.Errorf("count flows: %w", err)
	}
	for _, id := range ids {
		if n := counts[id]; n != 0 {
			return fmt.Errorf("%w: generation %d still has %d connections", adapter.ErrLifecycleConflict, id, n)
		}
	}
	for _, id := range ids {
		if err := c.dp.Remove(id); err != nil {
			return fmt.Errorf("unload generation %d: %w", id, err)
		}
		delete(c.generations, id)
		if c.previous == id {
			c.previous = 0
		}
		if err := c.persistLocked(); err != nil {
			return err
		}
	}
	return c.reconcileHostLocked(ctx)
}

// State is the lifecycle view without flow counts, cheap enough for health
// probes.
func (c *Controller) State() State {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.stateLocked()
}

func (c *Controller) stateLocked() State {
	out := State{
		Version: persistedStateVersion, ActiveNew: c.activeNew, Previous: c.previous,
		OffloadsDisabled: c.offloads != nil, FQInstalled: c.fq,
		Unsafe: c.unsafe || c.persistFatal.Load(), IntegrityFailure: c.failure,
		Generations: make([]GenerationStatus, 0, len(c.generations)),
		Steering:    c.dp.Attached() && (c.hasSteeringLocked() || c.hostSteering),
	}
	for _, g := range c.generations {
		out.Generations = append(out.Generations, GenerationStatus{
			ID: g.ID, Digest: g.Digest, Identity: g.Identity, Phase: g.Phase,
			Outbound: describe(g.Scope.Outbound), Inbound: describe(g.Scope.Inbound),
			ResourceClass: resourceClass(g.Scope),
		})
	}
	sort.Slice(out.Generations, func(i, j int) bool { return out.Generations[i].ID < out.Generations[j].ID })
	return out
}

// Status reports the lifecycle with the live connection count of every
// draining generation and the activity of every serving one.
func (c *Controller) Status(ctx context.Context) (adapter.Status, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return adapter.Status{}, err
	}
	counts, err := c.dp.FlowCounts(c.cfg.DrainIdleTimeout)
	if err != nil {
		return adapter.Status{}, fmt.Errorf("count flows: %w", err)
	}
	out := adapter.Status{
		Prepared: make([]adapter.ArtifactIdentity, 0, len(c.generations)),
		Steering: &adapter.SteeringStatus{Port: c.dp.Port(),
			Active: c.dp.Attached() && actsOnPackets(c.hostGenerationsLocked())},
	}
	for id, gen := range c.generations {
		out.Prepared = append(out.Prepared, gen.Identity)
		if id == c.activeNew {
			identity := gen.Identity
			out.Active = &identity
		}
		if gen.Phase == PhaseDraining {
			out.Draining = append(out.Draining, adapter.DrainGeneration{
				Identity: gen.Identity, RemainingConnections: uint64(counts[id]),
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

// Snapshot sums the counters of every generation this process loaded.
func (c *Controller) Snapshot() engine.Snapshot {
	c.mu.Lock()
	swaps := c.swaps
	c.mu.Unlock()
	total, err := c.dp.Total()
	if err != nil {
		c.log.Errorf("read datapath counters: %v", err)
	}
	return engine.SnapshotOf(total, swaps)
}

func (c *Controller) liveLocked() []*generationState {
	live := make([]*generationState, 0, len(c.generations))
	for _, g := range c.generations {
		if g.Phase == PhaseActive || g.Phase == PhaseDraining {
			live = append(live, g)
		}
	}
	sort.Slice(live, func(i, j int) bool { return live[i].ID < live[j].ID })
	return live
}

// hasSteeringLocked reports whether a serving generation acts on any
// packet.
func (c *Controller) hasSteeringLocked() bool {
	return actsOnPackets(c.liveLocked())
}

func actsOnPackets(gens []*generationState) bool {
	for _, g := range gens {
		if !g.Scope.Idle() {
			return true
		}
	}
	return false
}

// hostGenerationsLocked is every generation that can still receive
// packets: the serving ones, and drained ones with any entry left in the
// flow table, an idle connection or one that ended and is not swept yet,
// whose packets would still run their programs. When the flow table cannot
// be read, every loaded generation counts.
func (c *Controller) hostGenerationsLocked() []*generationState {
	counts, err := c.dp.Retained()
	out := make([]*generationState, 0, len(c.generations))
	for id, g := range c.generations {
		if g.Phase == PhaseActive || g.Phase == PhaseDraining || err != nil || counts[id] > 0 {
			out = append(out, g)
		}
	}
	return out
}

// reconcileHostLocked makes the NIC offloads and root qdisc match the
// generations that can receive packets: offloads off while any acts on
// packets, fq while any sleeps; both restored once none does.
func (c *Controller) reconcileHostLocked(ctx context.Context) error {
	return c.applyHostLocked(ctx, c.hostGenerationsLocked())
}

// refreshHostLocked reconciles the host when the generations that can
// receive packets need other settings than at the last reconciliation,
// as when their last flow ended.
func (c *Controller) refreshHostLocked(ctx context.Context) error {
	gens := c.hostGenerationsLocked()
	steering, delays := actsOnPackets(gens), c.delaysLocked(gens)
	// A setting still owned but no longer needed is one an earlier
	// restore failed to give back.
	if steering == c.hostSteering && delays == c.hostDelays &&
		(steering || c.offloads == nil) && (delays || !c.fq) {
		return nil
	}
	return c.applyHostLocked(ctx, gens)
}

func (c *Controller) delaysLocked(gens []*generationState) bool {
	for _, g := range gens {
		if c.dp.Delays(g.ID) {
			return true
		}
	}
	return false
}

func (c *Controller) applyHostLocked(ctx context.Context, gens []*generationState) error {
	var errs []error
	c.hostSteering = actsOnPackets(gens)
	if c.hostSteering {
		errs = append(errs, c.ensureOffloadsDown(ctx))
	} else {
		errs = append(errs, c.restoreOffloads(ctx))
	}
	c.hostDelays = c.delaysLocked(gens)
	switch {
	case c.hostDelays:
		c.fqUnneededSince = time.Time{}
		errs = append(errs, c.ensureFQLocked())
	case !c.fq:
	case c.fqUnneededSince.IsZero():
		// fq frees the packets it still holds when it is removed, and a
		// generation's last flow entry can go (evicted, collected) while
		// its delayed packets wait: fq stays for the longest delay, and a
		// later sweep removes it.
		c.fqUnneededSince = c.cfg.Now()
	case c.cfg.Now().Sub(c.fqUnneededSince) >= bpfc.MaxDelay:
		errs = append(errs, c.restoreFQLocked())
	}
	return errors.Join(errs...)
}

// ensureFQLocked installs fq unless the root qdisc already honours
// delivery times.
func (c *Controller) ensureFQLocked() error {
	honours, mine, err := c.cfg.FQState(c.cfg.Iface)
	if err != nil {
		return fmt.Errorf("read qdisc of %s: %w", c.cfg.Iface, err)
	}
	c.fq = mine
	if honours {
		return nil
	}
	ours, err := c.cfg.InstallFQ(c.cfg.Iface)
	if err != nil {
		// The kernel applies a request before acknowledging it, and the
		// acknowledgment can be lost (ENOBUFS): look again. A root that
		// cannot be read is taken for ours, as RestoreFQ removes only
		// ours.
		honours, mine, perr := c.cfg.FQState(c.cfg.Iface)
		if perr != nil {
			c.fq = true
			return errors.Join(err, fmt.Errorf("read qdisc of %s: %w", c.cfg.Iface, perr))
		}
		c.fq = mine
		if !honours {
			return err
		}
		ours = mine
	}
	if ours {
		c.fq = true
		c.log.Infof("fq root qdisc on %s serves delayed packets", c.cfg.Iface)
	}
	return nil
}

func (c *Controller) restoreFQLocked() error {
	if !c.fq {
		return nil
	}
	if err := c.cfg.RestoreFQ(c.cfg.Iface); err != nil {
		return fmt.Errorf("restore qdisc of %s: %w", c.cfg.Iface, err)
	}
	c.fq = false
	c.log.Infof("removed fq root qdisc from %s", c.cfg.Iface)
	return nil
}

func (c *Controller) ensureOffloadsDown(ctx context.Context) error {
	if c.cfg.Iface == "" {
		return nil
	}
	if c.offloads != nil {
		if c.offloads.Interface != c.cfg.Iface {
			return fmt.Errorf("persisted offload owner names %q, configured interface is %q", c.offloads.Interface, c.cfg.Iface)
		}
		return c.cfg.DisableOffloads(ctx, c.cfg.EthtoolPath, c.offloads)
	}
	d, err := c.cfg.CaptureOffloads(ctx, c.cfg.EthtoolPath, c.cfg.Iface)
	if err != nil {
		return err
	}
	if len(d.Features) == 0 && d.GSOMaxSegs == 0 {
		c.log.Infof("NIC offloads already disabled on %s; controller claims no ownership", c.cfg.Iface)
		return nil
	}
	c.offloads = d
	// Ownership must be durable before the first feature is mutated.
	if err := c.persistLocked(); err != nil {
		c.offloads = nil
		return err
	}
	if err := c.cfg.DisableOffloads(ctx, c.cfg.EthtoolPath, d); err != nil {
		restoreErr := c.cfg.RestoreOffloads(ctx, c.cfg.EthtoolPath, d)
		if restoreErr == nil {
			c.offloads = nil
		}
		return errors.Join(err, restoreErr, c.persistLocked())
	}
	c.log.Infof("NIC offloads adjusted: iface=%s %s", c.cfg.Iface, d.Summary())
	return nil
}

func (c *Controller) restoreOffloads(ctx context.Context) error {
	if c.offloads == nil {
		return nil
	}
	if err := c.cfg.RestoreOffloads(ctx, c.cfg.EthtoolPath, c.offloads); err != nil {
		c.log.Errorf("restore NIC offloads: %v", err)
		return errors.Join(err, c.persistLocked())
	}
	c.log.Infof("NIC offloads restored on %s", c.cfg.Iface)
	c.offloads = nil
	return c.persistLocked()
}

func (c *Controller) persistLocked() (retErr error) {
	if c.cfg.StateFile == "" {
		return nil
	}
	if c.persistFatal.Load() {
		return errors.New("adapter durability failure requires process restart")
	}
	defer func() {
		if retErr != nil {
			retErr = c.persistenceFailureLocked(retErr)
		}
	}()
	s := persistedState{
		Version: persistedStateVersion, ActiveNew: c.activeNew, Previous: c.previous,
		Unsafe: c.unsafe, Failure: c.failure, Offloads: c.offloads,
		Generations: make([]generationState, 0, len(c.generations)),
	}
	for _, g := range c.generations {
		s.Generations = append(s.Generations, *g)
	}
	sort.Slice(s.Generations, func(i, j int) bool { return s.Generations[i].ID < s.Generations[j].ID })
	b, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return err
	}
	b = append(b, '\n')
	dir := filepath.Dir(c.cfg.StateFile)
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return fmt.Errorf("create adapter state directory: %w", err)
	}
	tmp, err := os.CreateTemp(dir, ".adapter-state-*")
	if err != nil {
		return err
	}
	name := tmp.Name()
	ok := false
	defer func() {
		_ = tmp.Close()
		if !ok {
			_ = os.Remove(name)
		}
	}()
	if err := tmp.Chmod(0o600); err != nil {
		return err
	}
	if _, err := tmp.Write(b); err != nil {
		return err
	}
	syncFile := c.cfg.SyncFile
	if syncFile == nil {
		syncFile = func(file *os.File) error { return file.Sync() }
	}
	if err := syncFile(tmp); err != nil {
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(name, c.cfg.StateFile); err != nil {
		return err
	}
	syncDirectory := c.cfg.SyncDirectory
	if syncDirectory == nil {
		syncDirectory = fsyncDirectory
	}
	if err := syncDirectory(dir); err != nil {
		// A rename without the directory sync is not crash durable; no
		// kernel transition may follow it.
		ok = true
		return fmt.Errorf("sync adapter state directory after rename: %w", err)
	}
	ok = true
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

// loadLocked reads durable state and loads every generation it names into
// the datapath. On error nothing stays loaded.
func (c *Controller) loadLocked() (retErr error) {
	if c.cfg.StateFile == "" {
		return nil
	}
	f, err := os.Open(c.cfg.StateFile)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return &operationalError{err: err}
	}
	defer func() { _ = f.Close() }()
	limit := int64(c.cfg.MaxGenerations)*(maxGenerationArtifact+4096) + 4096
	b, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return &operationalError{err: fmt.Errorf("read adapter state: %w", err)}
	}
	if int64(len(b)) > limit {
		return fmt.Errorf("adapter state exceeds %d-byte limit", limit)
	}
	var s persistedState
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&s); err != nil {
		return fmt.Errorf("decode adapter state: %w", err)
	}
	var trailing any
	if err := dec.Decode(&trailing); !errors.Is(err, io.EOF) {
		if err == nil {
			err = errors.New("trailing JSON value")
		}
		return fmt.Errorf("decode adapter state: %w", err)
	}
	if s.Version != persistedStateVersion {
		return fmt.Errorf("unsupported adapter state version %d", s.Version)
	}
	if s.Offloads != nil {
		if !validInterfaceName(s.Offloads.Interface) {
			return fmt.Errorf("persisted offload owner names no valid interface: %q", s.Offloads.Interface)
		}
		// A configured interface other than the recorded owner's is a
		// configuration error, not invalid state: nothing may change.
		if s.Offloads.Interface != c.cfg.Iface {
			return &operationalError{err: fmt.Errorf("persisted offloads belong to interface %q, configured interface is %q", s.Offloads.Interface, c.cfg.Iface)}
		}
	}
	// Offload ownership is kept even when the generations cannot be
	// loaded, so startup restores what a previous process changed.
	c.offloads = s.Offloads
	if len(s.Generations) > c.cfg.MaxGenerations {
		return fmt.Errorf("adapter state has %d generations, exceeding configured maximum %d", len(s.Generations), c.cfg.MaxGenerations)
	}
	// Every artifact is validated before any is loaded: a changed binary
	// must never partially load old intent.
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
	if err := c.validateResourceBudgetsLocked(); err != nil {
		return fmt.Errorf("adapter state resource budget: %w", err)
	}
	c.activeNew, c.previous, c.unsafe, c.failure = s.ActiveNew, s.Previous, s.Unsafe, s.Failure
	return nil
}

// validInterfaceName reports whether Linux accepts name for an interface
// (dev_valid_name).
func validInterfaceName(name string) bool {
	if name == "" || len(name) >= 16 || name == "." || name == ".." {
		return false
	}
	for i := 0; i < len(name); i++ {
		switch name[i] {
		case 0, '/', ':', ' ', '\t', '\n', '\v', '\f', '\r', 0xa0: // the kernel's isspace includes 0xa0
			return false
		}
	}
	return true
}

// operationalError is a failure to read durable state, to load a
// generation it names, or to match its offload ownership to the
// configuration, that says nothing about the state: the same state can
// load on a later start.
type operationalError struct{ err error }

func (e *operationalError) Error() string { return e.err.Error() }

func (e *operationalError) Unwrap() error { return e.err }

const (
	resourceHandshake = "handshake_scoped"
	resourceEvery     = "every_packet"
)

func resourceClass(scope Scope) string {
	if !establishmentOnly(scope.Outbound) || !establishmentOnly(scope.Inbound) {
		return resourceEvery
	}
	return resourceHandshake
}

func establishmentOnly(selector Selector) bool {
	if selector.Any {
		return false
	}
	for _, match := range selector.Flags {
		if match.Mask != 0xff || (match.Value != 0x02 && match.Value != 0x12) {
			return false
		}
	}
	return true
}

func (c *Controller) validateResourceBudgetsLocked() error {
	scoped, every := 0, 0
	for _, gen := range c.generations {
		if resourceClass(gen.Scope) == resourceEvery {
			every++
		} else {
			scoped++
		}
	}
	if scoped > c.cfg.MaxScopedGenerations {
		return fmt.Errorf("handshake-scoped generation budget is full (%d); drain and garbage-collect one before prepare", c.cfg.MaxScopedGenerations)
	}
	if every > c.cfg.MaxEveryPacketGenerations {
		return fmt.Errorf("every-packet generation budget is full (%d); drain and garbage-collect one before prepare", c.cfg.MaxEveryPacketGenerations)
	}
	return nil
}

// nextGenerationLocked returns the lowest unused generation ID, or 0.
func (c *Controller) nextGenerationLocked() uint32 {
	for id := uint32(1); id <= bpfc.MaxGeneration; id++ {
		if c.generations[id] == nil {
			return id
		}
	}
	return 0
}

func fsyncDirectory(path string) error {
	dir, err := os.Open(path)
	if err != nil {
		return err
	}
	defer func() { _ = dir.Close() }()
	return dir.Sync()
}

func (c *Controller) quarantineStateLocked() (string, error) {
	if c.cfg.StateFile == "" {
		return "", errors.New("adapter state path is empty")
	}
	dir := filepath.Dir(c.cfg.StateFile)
	var quarantine string
	for attempt := 0; attempt < 100; attempt++ {
		quarantine = fmt.Sprintf("%s.quarantine-%d-%d", c.cfg.StateFile, time.Now().UnixNano(), attempt)
		if _, err := os.Lstat(quarantine); errors.Is(err, os.ErrNotExist) {
			break
		} else if err != nil {
			return "", err
		}
		quarantine = ""
	}
	if quarantine == "" {
		return "", errors.New("could not allocate a unique quarantine path")
	}
	if err := os.Rename(c.cfg.StateFile, quarantine); err != nil {
		return "", err
	}
	syncDirectory := c.cfg.SyncDirectory
	if syncDirectory == nil {
		syncDirectory = fsyncDirectory
	}
	if err := syncDirectory(dir); err != nil {
		return "", fmt.Errorf("sync quarantine rename: %w", err)
	}
	return quarantine, nil
}

func describe(sel Selector) string {
	switch {
	case sel.Any:
		return "all"
	case sel.Empty():
		return "none"
	default:
		out := ""
		for i, f := range sel.Flags {
			if i > 0 {
				out += ","
			}
			out += fmt.Sprintf("flags&%#02x==%#02x", f.Mask, f.Value)
		}
		return out
	}
}
