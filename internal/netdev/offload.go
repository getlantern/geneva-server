// Package netdev manages NIC offload features on the steered interface.
//
// The eBPF datapath sees packets at tcx, before segmentation on egress and
// after receive coalescing on ingress: with GSO/TSO or GRO/LRO on, a single
// "packet" there can be a super-segment far larger than the MTU, which the
// datapath passes unprocessed. A Geneva strategy acts on the segments that go
// on the wire, so these offloads are turned off while a strategy serves, and
// gso_max_segs is lowered to 1: TCP builds super-segments for software GSO
// even with every offload off. Enabled fixed segmentation or transmit
// features are a hard setup error.
// Receive checksum verification preserves packet bytes and stays on.
package netdev

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"slices"
	"strings"
)

// offloadFeatures are disabled on the steered interface. Segmentation offloads
// keep packets MTU-sized; TSO also needs scatter-gather and transmit
// checksumming, which go with it. RX checksum verification leaves the packet
// checksum intact; virtio NICs may permanently enable it.
var offloadFeatures = []string{"gso", "tso", "gro", "tx-gre-segmentation", "tx", "sg", "lro", "ufo"}

// restoreOrder re-enables features in dependency order. Segmentation offloads
// require scatter-gather and tx checksumming, so restoring in the disable order
// makes the kernel reject `tso on` and `gso on` as unsupported and silently
// leaves them off.
var restoreOrder = []string{"sg", "tx", "gso", "tso", "gro", "tx-gre-segmentation", "lro", "ufo"}

// ethtoolNames maps the short feature names used with `ethtool -K` to the long
// names `ethtool -k` reports state under. Only the features whose state we need
// to read are listed; anything absent is left untouched and reported as
// unchanged because the controller cannot safely claim ownership of it.
var ethtoolNames = map[string]string{
	"gso":                 "generic-segmentation-offload",
	"tso":                 "tcp-segmentation-offload",
	"gro":                 "generic-receive-offload",
	"tx-gre-segmentation": "tx-gre-segmentation",
	"lro":                 "large-receive-offload",
	"sg":                  "scatter-gather",
	"tx":                  "tx-checksumming",
	"ufo":                 "udp-fragmentation-offload",
}

type featureState struct {
	enabled bool
	fixed   bool
}

// readFeatures returns the offload feature states keyed by short name. A
// feature the driver reports as "[fixed]" retains its current value and fixed
// flag. Features whose state cannot be determined are absent from the map.
func readFeatures(ctx context.Context, ethtoolPath, iface string) (map[string]featureState, error) {
	out, err := exec.CommandContext(ctx, ethtoolPath, "-k", iface).Output()
	if err != nil {
		return nil, fmt.Errorf("read offloads on %s: %w", iface, err)
	}
	return parseFeatureOutput(out), nil
}

func parseFeatureOutput(out []byte) map[string]featureState {
	long := make(map[string]featureState, len(ethtoolNames))
	for line := range strings.SplitSeq(string(out), "\n") {
		name, value, found := strings.Cut(strings.TrimSpace(line), ":")
		if !found {
			continue
		}
		value = strings.TrimSpace(value)
		long[name] = featureState{
			enabled: strings.HasPrefix(value, "on"),
			fixed:   strings.Contains(value, "[fixed]"),
		}
	}
	state := make(map[string]featureState, len(ethtoolNames))
	for short, name := range ethtoolNames {
		if v, ok := long[name]; ok {
			state[short] = v
		}
	}
	return state
}

// Original is the durable set of features which were on before this
// controller touched the interface, and the gso_max_segs it lowered.
// Persisting it before mutation lets a restarted controller restore exactly
// its own changes without claiming features which an operator had already
// disabled.
type Original struct {
	Interface string   `json:"interface"`
	Features  []string `json:"features"`
	// GSOMaxSegs is the interface's gso_max_segs before it was set to 1; 0
	// when it already was 1.
	GSOMaxSegs uint32 `json:"gso_max_segs,omitempty"`
	skipped    []string
}

// Summary describes what changed, for logging.
func (o *Original) Summary() string {
	if o == nil {
		return "unchanged=[all]"
	}
	gso := "unchanged"
	if o.GSOMaxSegs > 1 {
		gso = fmt.Sprintf("%d->1", o.GSOMaxSegs)
	}
	return fmt.Sprintf("disabled=[%s] unchanged=[%s] gso_max_segs=%s",
		strings.Join(o.Features, " "), strings.Join(o.skipped, " "), gso)
}

// Restore re-enables the features owned by the controller. Failures are
// collected rather than returned on the first one. The ownership record is
// kept intact on partial failure so a subsequent Disable re-applies every
// owned setting and a retry can complete restoration.
func (o *Original) Restore(ctx context.Context, ethtoolPath string) error {
	if o == nil {
		return nil
	}
	var gsoErr error
	if o.GSOMaxSegs > 1 {
		gsoErr = SetGSOMaxSegs(o.Interface, o.GSOMaxSegs)
	}
	if len(o.Features) == 0 {
		if gsoErr == nil {
			o.GSOMaxSegs = 0
		}
		return gsoErr
	}
	if ethtoolPath == "" {
		ethtoolPath = "ethtool"
	}
	want := make(map[string]bool, len(o.Features))
	for _, f := range o.Features {
		want[f] = true
	}
	var failed []string
	for _, f := range restoreOrder {
		if !want[f] {
			continue
		}
		if err := exec.CommandContext(ctx, ethtoolPath, "-K", o.Interface, f, "on").Run(); err != nil {
			failed = append(failed, f)
		}
	}
	if len(failed) > 0 || gsoErr != nil {
		if len(failed) > 0 {
			return errors.Join(gsoErr, fmt.Errorf("could not re-enable offloads on %s: %s", o.Interface, strings.Join(failed, " ")))
		}
		return gsoErr
	}
	o.GSOMaxSegs = 0
	o.Features = o.Features[:0]
	return nil
}

// Capture records the exact known-on offloads before mutation.
//
// Disabled fixed features and unknown features are reported in the returned
// summary rather than claimed. Enabled fixed features are rejected because
// the datapath would keep seeing super-segments it cannot process.
func Capture(ctx context.Context, ethtoolPath, iface string) (*Original, error) {
	if ethtoolPath == "" {
		ethtoolPath = "ethtool"
	}
	if _, err := exec.LookPath(ethtoolPath); err != nil {
		return nil, fmt.Errorf("ethtool not found (needed to disable NIC offloads on %s): %w", iface, err)
	}
	// A missing interface is a hard error, not a "feature unchanged": otherwise a
	// typo in --iface would silently leave every offload on.
	if _, err := os.Stat("/sys/class/net/" + iface); err != nil {
		return nil, fmt.Errorf("interface %q not found: %w", iface, err)
	}

	// Read the current state first. A feature that is already off, or that the
	// driver reports as fixed, must not be recorded as something we turned off:
	// Restore would then try to switch it back on and fail. veth reports lro
	// exactly that way.
	state, err := readFeatures(ctx, ethtoolPath, iface)
	if err != nil {
		return nil, err
	}
	o, err := originalFromState(iface, state)
	if err != nil {
		return nil, err
	}
	segs, err := GSOMaxSegs(iface)
	if err != nil {
		return nil, err
	}
	if segs > 1 {
		o.GSOMaxSegs = segs
	}
	return o, nil
}

func originalFromState(iface string, state map[string]featureState) (*Original, error) {
	var on, skipped []string
	for _, f := range offloadFeatures {
		feature, known := state[f]
		if !known || !feature.enabled {
			skipped = append(skipped, f)
			continue
		}
		if feature.fixed {
			return nil, fmt.Errorf("required NIC offload %q is enabled and fixed on %s", f, iface)
		}
		on = append(on, f)
	}
	return &Original{Interface: iface, Features: on, skipped: skipped}, nil
}

// Disable applies a captured ownership record. It is idempotent, so startup
// can safely repeat it whether a crash happened before or after the original
// mutation.
func (o *Original) Disable(ctx context.Context, ethtoolPath string) error {
	if o == nil {
		return nil
	}
	for _, f := range o.Features {
		if !slices.Contains(offloadFeatures, f) {
			return fmt.Errorf("invalid persisted offload feature %q", f)
		}
	}
	if o.GSOMaxSegs > 1 {
		if err := SetGSOMaxSegs(o.Interface, 1); err != nil {
			return err
		}
	}
	if ethtoolPath == "" {
		ethtoolPath = "ethtool"
	}
	var failed []string
	for _, f := range o.Features {
		if err := exec.CommandContext(ctx, ethtoolPath, "-K", o.Interface, f, "off").Run(); err != nil {
			failed = append(failed, f)
		}
	}
	if len(failed) != 0 {
		return fmt.Errorf("could not disable offloads on %s: %s", o.Interface, strings.Join(failed, " "))
	}
	return nil
}
