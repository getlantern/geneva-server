// Package bpfdp runs compiled Geneva strategies on an interface: it loads
// the dispatchers and each generation's programs, owns the maps, and
// attaches at tcx ingress and egress.
package bpfdp

import (
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/ringbuf"
	"golang.org/x/sys/unix"

	"github.com/getlantern/geneva-server/internal/bpfc"
)

// Config selects the interface and port the datapath handles.
type Config struct {
	Iface string
	// Port is the proxy's TCP listening port.
	Port uint16
	// BPFFS is the directory under a bpffs mount where the flow table is
	// pinned, so connections keep their generation across a restart.
	BPFFS string
	// FlowTableSize is the flow table's capacity. A flow evicted from a
	// full table passes unprocessed for the rest of its life.
	FlowTableSize uint32
	// Canary samples tracked flows' headers for the canary pool.
	Canary bool
}

// DefaultFlowTableSize is the default flow table capacity.
const DefaultFlowTableSize = 262144

// Datapath is the loaded dispatchers and generation programs on one
// interface.
type Datapath struct {
	cfg     Config
	ifindex int
	targets [2]bpfc.Target // outbound, inbound

	// lock is the bpffs directory, held under an exclusive flock so a
	// second process cannot attach its own dispatchers over the same table.
	lock *os.File

	flows, config, scratch     *ebpf.Map
	progs                      [2]*ebpf.Map
	censor, dispatch, canaryRB *ebpf.Map
	dispatchers                [2]*ebpf.Program
	canary                     *ringbuf.Reader

	mu      sync.Mutex
	links   [2]link.Link
	gens    map[uint32]*generation
	retired Counters
	closed  bool
}

// Open checks the kernel and creates the maps and dispatchers. Nothing is
// attached until Attach.
func Open(cfg Config) (_ *Datapath, retErr error) {
	if err := CheckKernel(); err != nil {
		return nil, err
	}
	if cfg.FlowTableSize == 0 {
		cfg.FlowTableSize = DefaultFlowTableSize
	}
	ifc, err := net.InterfaceByName(cfg.Iface)
	if err != nil {
		return nil, fmt.Errorf("interface %q: %w", cfg.Iface, err)
	}
	l2, err := linkHeaderLen(cfg.Iface)
	if err != nil {
		return nil, err
	}
	kernel, err := bpfc.LoadKernel()
	if err != nil {
		return nil, err
	}
	layout, err := bpfc.NewLayout(ifc.MTU, bpfc.DefaultOutputs)
	if err != nil {
		return nil, err
	}
	d := &Datapath{cfg: cfg, ifindex: ifc.Index, gens: map[uint32]*generation{}}
	for i, in := range []bool{false, true} {
		d.targets[i] = bpfc.Target{Layout: layout, Kernel: kernel, L2: l2, Ingress: in}
	}
	defer func() {
		if retErr != nil {
			d.closeMaps()
		}
	}()

	if d.lock, err = lockDir(cfg.BPFFS); err != nil {
		return nil, err
	}
	if d.flows, err = openFlows(cfg); err != nil {
		return nil, err
	}
	scratch, err := bpfc.ScratchSpec(layout)
	if err != nil {
		return nil, err
	}
	for _, m := range []struct {
		dst  **ebpf.Map
		spec *ebpf.MapSpec
	}{
		{&d.config, bpfc.ConfigSpec()},
		{&d.scratch, scratch},
		{&d.progs[0], bpfc.ProgsSpec(false)},
		{&d.progs[1], bpfc.ProgsSpec(true)},
		{&d.censor, bpfc.CensorSpec()},
		{&d.dispatch, bpfc.DispatchSpec()},
		{&d.canaryRB, bpfc.CanarySpec()},
	} {
		if *m.dst, err = ebpf.NewMap(m.spec); err != nil {
			return nil, fmt.Errorf("create map %s: %w", m.spec.Name, err)
		}
	}
	for i, t := range d.targets {
		spec, err := bpfc.Dispatcher(bpfc.DispatcherConfig{Target: t, Port: cfg.Port, Canary: cfg.Canary})
		if err != nil {
			return nil, err
		}
		if d.dispatchers[i], err = d.loadProgram(spec, nil); err != nil {
			return nil, fmt.Errorf("load %s: %w", spec.Name, err)
		}
	}
	if cfg.Canary {
		if d.canary, err = ringbuf.NewReader(d.canaryRB); err != nil {
			return nil, fmt.Errorf("canary ring buffer: %w", err)
		}
	}
	return d, nil
}

// ErrInUse means another process holds the bpffs directory.
var ErrInUse = errors.New("bpffs directory is in use by another geneva-server")

// lockDir creates dir and takes an exclusive, non-blocking flock on it. The
// kernel drops the lock when the process exits, however it exits.
func lockDir(dir string) (*os.File, error) {
	if dir == "" {
		return nil, errors.New("a bpffs directory is required")
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("create bpffs directory: %w", err)
	}
	f, err := os.Open(dir)
	if err != nil {
		return nil, err
	}
	if err := unix.Flock(int(f.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
		_ = f.Close()
		if errors.Is(err, unix.EWOULDBLOCK) {
			return nil, fmt.Errorf("%s: %w", dir, ErrInUse)
		}
		return nil, fmt.Errorf("lock %s: %w", dir, err)
	}
	return f, nil
}

// openFlows opens the pinned flow table, creating it when absent. A table
// pinned with another shape is replaced, once its replacement exists: its
// flows pass unprocessed.
func openFlows(cfg Config) (*ebpf.Map, error) {
	spec := bpfc.FlowSpec(cfg.FlowTableSize)
	spec.Pinning = ebpf.PinByName
	// A replacement a killed process pinned and never renamed holds its
	// memory until removed.
	if err := os.Remove(replacementPin(cfg, spec)); err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("remove stale flow table replacement: %w", err)
	}
	opts := ebpf.MapOptions{PinPath: cfg.BPFFS}
	m, err := ebpf.NewMapWithOptions(spec, opts)
	if errors.Is(err, ebpf.ErrMapIncompatible) {
		m, err = replaceFlows(cfg, spec)
	}
	if err != nil {
		return nil, fmt.Errorf("flow table under %s: %w", cfg.BPFFS, err)
	}
	return m, nil
}

// newMap and renamePin create a map and move a pin; tests replace them to
// make a step fail.
var (
	newMap    = ebpf.NewMap
	renamePin = os.Rename
)

// replacementPin is where replaceFlows pins a new table before renaming it.
// bpffs refuses names with a dot.
func replacementPin(cfg Config, spec *ebpf.MapSpec) string {
	return filepath.Join(cfg.BPFFS, spec.Name+"_new")
}

// replaceFlows creates a flow table and pins it over the incompatible one:
// pinned under a temporary name, then renamed over it, so the old table
// stays pinned until the new one is, whatever fails or kills the process
// in between.
func replaceFlows(cfg Config, spec *ebpf.MapSpec) (*ebpf.Map, error) {
	fresh := spec.Copy()
	fresh.Pinning = ebpf.PinNone
	m, err := newMap(fresh)
	if err != nil {
		return nil, err
	}
	defer func() { _ = m.Close() }()
	path := filepath.Join(cfg.BPFFS, spec.Name)
	tmp := replacementPin(cfg, spec)
	if err := m.Pin(tmp); err != nil {
		return nil, fmt.Errorf("pin replacement: %w", err)
	}
	if err := renamePin(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return nil, fmt.Errorf("replace pin: %w", err)
	}
	// Opened again from the pin, so the map knows its pinned path.
	pinned, err := ebpf.LoadPinnedMap(path, nil)
	if err != nil {
		return nil, fmt.Errorf("open replacement: %w", err)
	}
	return pinned, nil
}

// linkHeaderLen is the length of the link-layer header in front of IPv4 at
// the TC hook, from the interface's hardware type in the caller's network
// namespace.
func linkHeaderLen(iface string) (int, error) {
	fd, err := unix.Socket(unix.AF_INET, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return 0, err
	}
	defer func() { _ = unix.Close(fd) }()
	ifr, err := unix.NewIfreq(iface)
	if err != nil {
		return 0, err
	}
	if err := unix.IoctlIfreq(fd, unix.SIOCGIFHWADDR, ifr); err != nil {
		return 0, fmt.Errorf("interface %q hardware type: %w", iface, err)
	}
	switch t := ifr.Uint16(); t {
	case unix.ARPHRD_ETHER, unix.ARPHRD_LOOPBACK:
		return 14, nil
	case unix.ARPHRD_NONE: // tun, wireguard
		return 0, nil
	default:
		return 0, fmt.Errorf("interface %q has unsupported hardware type %d", iface, t)
	}
}

// loadProgram loads a program against the datapath's shared maps and the
// given generation maps.
func (d *Datapath) loadProgram(spec *ebpf.ProgramSpec, own map[string]*ebpf.Map) (*ebpf.Program, error) {
	shared := map[string]*ebpf.Map{
		string(bpfc.FlowMap):     d.flows,
		string(bpfc.ConfigMap):   d.config,
		string(bpfc.ScratchMap):  d.scratch,
		string(bpfc.ProgsOutMap): d.progs[0],
		string(bpfc.ProgsInMap):  d.progs[1],
		string(bpfc.CensorMap):   d.censor,
		string(bpfc.DispatchMap): d.dispatch,
		string(bpfc.CanaryMap):   d.canaryRB,
	}
	spec = spec.Copy()
	for i := range spec.Instructions {
		ins := &spec.Instructions[i]
		name := ins.Reference()
		if !ins.IsLoadFromMap() || name == "" {
			continue
		}
		m := own[name]
		if m == nil {
			m = shared[name]
		}
		if m == nil {
			return nil, fmt.Errorf("program %s references unknown map %s", spec.Name, name)
		}
		if err := ins.AssociateMap(m); err != nil {
			return nil, err
		}
	}
	prog, err := ebpf.NewProgramWithOptions(spec, ebpf.ProgramOptions{LogSizeStart: 1 << 16})
	if err != nil {
		var ve *ebpf.VerifierError
		if errors.As(err, &ve) {
			lines := ve.Log
			if len(lines) > 20 {
				lines = lines[len(lines)-20:]
			}
			return nil, fmt.Errorf("verifier: %w\n%s", err, strings.Join(lines, "\n"))
		}
		return nil, err
	}
	return prog, nil
}

// Attach attaches the dispatchers at tcx ingress and egress. Links are not
// pinned: when the process exits, traffic passes untouched.
func (d *Datapath) Attach() error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.closed {
		return errors.New("datapath is closed")
	}
	for i, attach := range []ebpf.AttachType{ebpf.AttachTCXEgress, ebpf.AttachTCXIngress} {
		if d.links[i] != nil {
			continue
		}
		l, err := link.AttachTCX(link.TCXOptions{Interface: d.ifindex, Program: d.dispatchers[i], Attach: attach})
		if err != nil {
			return fmt.Errorf("attach tcx %s on %s: %w", attach, d.cfg.Iface, err)
		}
		d.links[i] = l
	}
	return nil
}

// Attached reports whether both dispatchers are attached.
func (d *Datapath) Attached() bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.links[0] != nil && d.links[1] != nil
}

// Port is the proxy port the dispatchers handle.
func (d *Datapath) Port() uint16 { return d.cfg.Port }

// SetActive makes gen the generation new connections get; 0 leaves new
// connections untouched.
func (d *Datapath) SetActive(gen uint32) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if gen != 0 && d.gens[gen] == nil {
		return fmt.Errorf("generation %d is not loaded", gen)
	}
	v := make([]byte, bpfc.ConfigValueSize)
	putU32(v, gen)
	return d.config.Put(uint32(0), v)
}

// Active reads the generation new connections get.
func (d *Datapath) Active() (uint32, error) {
	v := make([]byte, bpfc.ConfigValueSize)
	if err := d.config.Lookup(uint32(0), v); err != nil {
		return 0, err
	}
	return getU32(v), nil
}

// Close detaches the dispatchers and unloads everything. The pinned flow
// table survives unless unpin is set.
func (d *Datapath) Close(unpin bool) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.closed {
		return nil
	}
	d.closed = true
	errs := []error{d.detachLocked()}
	for id, g := range d.gens {
		g.close()
		delete(d.gens, id)
	}
	if unpin && d.flows != nil {
		errs = append(errs, d.flows.Unpin())
	}
	if d.canary != nil {
		errs = append(errs, d.canary.Close())
	}
	d.closeMaps()
	return errors.Join(errs...)
}

// Detach removes the dispatchers from the interface, so traffic passes
// untouched, and keeps everything else, the bpffs lock included, until
// Close.
func (d *Datapath) Detach() error {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.detachLocked()
}

func (d *Datapath) detachLocked() error {
	var errs []error
	for i, l := range d.links {
		if l != nil {
			errs = append(errs, l.Close())
			d.links[i] = nil
		}
	}
	return errors.Join(errs...)
}

func (d *Datapath) closeMaps() {
	for _, p := range d.dispatchers {
		if p != nil {
			_ = p.Close()
		}
	}
	for _, m := range []*ebpf.Map{d.flows, d.config, d.scratch, d.progs[0], d.progs[1], d.censor, d.dispatch, d.canaryRB} {
		if m != nil {
			_ = m.Close()
		}
	}
	if d.lock != nil {
		_ = d.lock.Close()
	}
}
