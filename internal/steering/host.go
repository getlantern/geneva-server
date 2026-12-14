package steering

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/getlantern/geneva-server/internal/bpfc"
	"github.com/getlantern/geneva-server/internal/netdev"
)

// hostSettings manages the NIC offloads and root fq qdisc required by the
// loaded generations. fq ownership is stateless in the kernel (identified by
// bpfdp's handle); offloads are persisted before mutation so a restart can
// restore exactly what this sidecar disabled.
type hostSettings struct {
	iface       string
	ethtoolPath string
	log         Logger
	now         func() time.Time

	captureOffloads func(context.Context, string, string) (*netdev.Original, error)
	disableOffloads func(context.Context, string, *netdev.Original) error
	restoreOffloads func(context.Context, string, *netdev.Original) error
	installFQ       func(string) (bool, error)
	restoreFQ       func(string) error

	offloads        *netdev.Original
	steering        bool
	delays          bool
	fqUnneededSince time.Time
}

func (h *hostSettings) reconcile(ctx context.Context, needSteering, needDelay bool, persist func() error) error {
	var errs []error
	h.steering = needSteering
	if needSteering {
		errs = append(errs, h.ensureOffloadsDown(ctx, persist))
	} else {
		errs = append(errs, h.restoreOffloadsIfOwned(ctx, persist))
	}

	h.delays = needDelay
	if h.iface != "" {
		switch {
		case needDelay:
			h.fqUnneededSince = time.Time{}
			if ours, err := h.installFQ(h.iface); err != nil {
				errs = append(errs, err)
			} else if ours {
				h.log.Infof("fq root qdisc on %s serves delayed packets", h.iface)
			}
		case h.fqUnneededSince.IsZero():
			// Keep fq for MaxDelay after the last sleeping flow disappears so
			// packets already queued in fq are not dropped on qdisc removal.
			h.fqUnneededSince = h.now()
		case h.now().Sub(h.fqUnneededSince) >= bpfc.MaxDelay:
			if err := h.restoreFQ(h.iface); err != nil {
				errs = append(errs, fmt.Errorf("restore qdisc of %s: %w", h.iface, err))
			} else {
				h.fqUnneededSince = time.Time{}
			}
		}
	}
	return errors.Join(errs...)
}

func (h *hostSettings) close(ctx context.Context, removeFQ bool, persist func() error) error {
	var fqErr error
	if removeFQ && h.iface != "" {
		if err := h.restoreFQ(h.iface); err != nil {
			fqErr = fmt.Errorf("restore qdisc of %s: %w", h.iface, err)
		}
	}
	return errors.Join(fqErr, h.restoreOffloadsIfOwned(ctx, persist))
}

func (h *hostSettings) ensureOffloadsDown(ctx context.Context, persist func() error) error {
	if h.iface == "" {
		return nil
	}
	if h.offloads != nil {
		if h.offloads.Interface != h.iface {
			return fmt.Errorf("persisted offload owner names %q, configured interface is %q", h.offloads.Interface, h.iface)
		}
		return h.disableOffloads(ctx, h.ethtoolPath, h.offloads)
	}
	d, err := h.captureOffloads(ctx, h.ethtoolPath, h.iface)
	if err != nil {
		return err
	}
	if len(d.Features) == 0 && d.GSOMaxSegs == 0 {
		h.log.Infof("NIC offloads already disabled on %s; controller claims no ownership", h.iface)
		return nil
	}
	h.offloads = d
	// Persist ownership before mutating the NIC.
	if err := persist(); err != nil {
		h.offloads = nil
		return err
	}
	if err := h.disableOffloads(ctx, h.ethtoolPath, d); err != nil {
		restoreErr := h.restoreOffloads(ctx, h.ethtoolPath, d)
		if restoreErr == nil {
			h.offloads = nil
		}
		return errors.Join(err, restoreErr, persist())
	}
	h.log.Infof("NIC offloads adjusted: iface=%s %s", h.iface, d.Summary())
	return nil
}

func (h *hostSettings) restoreOffloadsIfOwned(ctx context.Context, persist func() error) error {
	if h.offloads == nil {
		return nil
	}
	if err := h.restoreOffloads(ctx, h.ethtoolPath, h.offloads); err != nil {
		h.log.Errorf("restore NIC offloads: %v", err)
		return errors.Join(err, persist())
	}
	h.log.Infof("NIC offloads restored on %s", h.iface)
	h.offloads = nil
	return persist()
}

// validInterfaceName reports whether Linux accepts name for an interface
// (dev_valid_name).
func validInterfaceName(name string) bool {
	if name == "" || len(name) >= 16 || name == "." || name == ".." {
		return false
	}
	for i := 0; i < len(name); i++ {
		switch name[i] {
		case 0, '/', ':', ' ', '\t', '\n', '\v', '\f', '\r', 0xa0:
			return false
		}
	}
	return true
}
