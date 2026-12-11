package bpfdp

import (
	"encoding/binary"
	"fmt"
	"net"

	"github.com/mdlayher/netlink"
	"golang.org/x/sys/unix"
)

// A strategy that sleeps hands packets to the qdisc with a delivery time;
// only fq honours it. HonoursDelay reports whether the interface's root
// qdisc does; InstallFQ replaces a kernel-default root with fq, and
// RestoreFQ undoes that.

const (
	tcHRoot   = 0xffffffff
	tcaKind   = 1
	tcmsgSize = 20
	// fqHandle is the handle InstallFQ gives its fq, 0x6e76: ("gv"), so
	// RestoreFQ removes only that one and never an fq someone else put in
	// its place.
	fqHandle = 0x6e76 << 16
)

type qdisc struct {
	kind           string
	handle, parent uint32
}

func rtnl() (*netlink.Conn, error) {
	c, err := netlink.Dial(unix.NETLINK_ROUTE, nil)
	if err != nil {
		return nil, fmt.Errorf("rtnetlink: %w", err)
	}
	return c, nil
}

// HonoursDelay reports whether packets leaving the interface go through fq.
func HonoursDelay(iface string) (bool, error) {
	ifc, err := net.InterfaceByName(iface)
	if err != nil {
		return false, err
	}
	c, err := rtnl()
	if err != nil {
		return false, err
	}
	defer func() { _ = c.Close() }()
	qs, err := listQdiscs(c, ifc.Index)
	if err != nil {
		return false, err
	}
	root, ok := rootOf(qs)
	return ok && honoursTstamp(root, qs), nil
}

// InstallFQ puts fq at the interface's root in place of the kernel's
// default, and reports whether it did. A root that already honours
// delivery times is left alone (false); any other root configured outside
// geneva-server is an error. The request only creates: a root installed
// after the check makes it fail rather than be replaced.
func InstallFQ(iface string) (bool, error) {
	ifc, err := net.InterfaceByName(iface)
	if err != nil {
		return false, err
	}
	c, err := rtnl()
	if err != nil {
		return false, err
	}
	defer func() { _ = c.Close() }()
	qs, err := listQdiscs(c, ifc.Index)
	if err != nil {
		return false, err
	}
	root, ok := rootOf(qs)
	if ok && honoursTstamp(root, qs) {
		// Installed by someone else since the caller looked: it serves.
		return false, nil
	}
	if ok && root.handle != 0 {
		return false, fmt.Errorf("root qdisc %s %x: on %s was configured outside geneva-server; a strategy that sleeps needs fq", root.kind, root.handle>>16, iface)
	}
	ae := netlink.NewAttributeEncoder()
	ae.String(tcaKind, "fq")
	attrs, err := ae.Encode()
	if err != nil {
		return false, err
	}
	_, err = c.Execute(netlink.Message{
		Header: netlink.Header{
			Type:  unix.RTM_NEWQDISC,
			Flags: netlink.Request | netlink.Acknowledge | netlink.Create | netlink.Excl,
		},
		Data: append(tcmsg(ifc.Index, fqHandle, tcHRoot), attrs...),
	})
	if err != nil {
		// The kernel applies a request before acknowledging it, and the
		// acknowledgment itself can fail (ENOBUFS): look.
		if qs, lerr := listQdiscs(c, ifc.Index); lerr == nil {
			if root, ok := rootOf(qs); ok && ours(root) {
				return true, nil
			}
		}
		return false, fmt.Errorf("install fq on %s: %w", iface, err)
	}
	return true, nil
}

// OwnsFQ reports whether the interface's root is the fq InstallFQ
// installed.
func OwnsFQ(iface string) (bool, error) {
	ifc, err := net.InterfaceByName(iface)
	if err != nil {
		return false, err
	}
	c, err := rtnl()
	if err != nil {
		return false, err
	}
	defer func() { _ = c.Close() }()
	qs, err := listQdiscs(c, ifc.Index)
	if err != nil {
		return false, err
	}
	root, ok := rootOf(qs)
	return ok && ours(root), nil
}

func ours(q qdisc) bool { return q.kind == "fq" && q.handle == fqHandle }

// RestoreFQ deletes the fq root InstallFQ installed, which brings back the
// kernel's default qdisc.
func RestoreFQ(iface string) error {
	ifc, err := net.InterfaceByName(iface)
	if err != nil {
		return err
	}
	c, err := rtnl()
	if err != nil {
		return err
	}
	defer func() { _ = c.Close() }()
	qs, err := listQdiscs(c, ifc.Index)
	if err != nil {
		return err
	}
	root, ok := rootOf(qs)
	if !ok || !ours(root) {
		// Someone replaced it since; it is not ours to remove.
		return nil
	}
	_, err = c.Execute(netlink.Message{
		Header: netlink.Header{Type: unix.RTM_DELQDISC, Flags: netlink.Request | netlink.Acknowledge},
		Data:   tcmsg(ifc.Index, root.handle, tcHRoot),
	})
	if err != nil {
		return fmt.Errorf("remove fq from %s: %w", iface, err)
	}
	return nil
}

func tcmsg(ifindex int, handle, parent uint32) []byte {
	b := make([]byte, tcmsgSize)
	b[0] = unix.AF_UNSPEC
	binary.NativeEndian.PutUint32(b[4:], uint32(int32(ifindex)))
	binary.NativeEndian.PutUint32(b[8:], handle)
	binary.NativeEndian.PutUint32(b[12:], parent)
	return b
}

func listQdiscs(c *netlink.Conn, ifindex int) ([]qdisc, error) {
	msgs, err := c.Execute(netlink.Message{
		Header: netlink.Header{Type: unix.RTM_GETQDISC, Flags: netlink.Request | netlink.Dump},
		Data:   tcmsg(ifindex, 0, 0),
	})
	if err != nil {
		return nil, fmt.Errorf("list qdiscs: %w", err)
	}
	var out []qdisc
	for _, m := range msgs {
		if len(m.Data) < tcmsgSize || int(int32(binary.NativeEndian.Uint32(m.Data[4:]))) != ifindex {
			continue
		}
		q := qdisc{
			handle: binary.NativeEndian.Uint32(m.Data[8:]),
			parent: binary.NativeEndian.Uint32(m.Data[12:]),
		}
		ad, err := netlink.NewAttributeDecoder(m.Data[tcmsgSize:])
		if err != nil {
			return nil, err
		}
		for ad.Next() {
			if ad.Type() == tcaKind {
				q.kind = ad.String()
			}
		}
		if err := ad.Err(); err != nil {
			return nil, err
		}
		out = append(out, q)
	}
	return out, nil
}

func rootOf(qs []qdisc) (qdisc, bool) {
	for _, q := range qs {
		if q.parent == tcHRoot {
			return q, true
		}
	}
	return qdisc{}, false
}

// honoursTstamp reports whether packets leave through fq: the root is fq,
// or a multiqueue root whose every child is.
func honoursTstamp(root qdisc, qs []qdisc) bool {
	if root.kind == "fq" {
		return true
	}
	if root.kind != "mq" {
		return false
	}
	children := 0
	for _, q := range qs {
		if q.parent == tcHRoot || q.parent>>16 != root.handle>>16 {
			continue
		}
		if q.kind != "fq" {
			return false
		}
		children++
	}
	return children > 0
}
