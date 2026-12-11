package netdev

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net"

	"github.com/mdlayher/netlink"
	"golang.org/x/sys/unix"
)

// TCP builds GSO super-segments whatever the device's offload features say,
// and software segmentation runs after tc egress. A socket sizes its
// super-segments by the device's gso_max_segs, read when the connection is
// set up; at 1, every skb the datapath sees on egress is one segment as it
// goes on the wire.

const ifinfomsgSize = 16

// GSOMaxSegs reads the interface's gso_max_segs.
func GSOMaxSegs(iface string) (uint32, error) {
	ifc, err := net.InterfaceByName(iface)
	if err != nil {
		return 0, err
	}
	c, err := netlink.Dial(unix.NETLINK_ROUTE, nil)
	if err != nil {
		return 0, fmt.Errorf("rtnetlink: %w", err)
	}
	defer func() { _ = c.Close() }()
	msgs, err := c.Execute(netlink.Message{
		Header: netlink.Header{Type: unix.RTM_GETLINK, Flags: netlink.Request},
		Data:   ifinfomsg(ifc.Index),
	})
	if err != nil {
		return 0, fmt.Errorf("get link %s: %w", iface, err)
	}
	for _, m := range msgs {
		if len(m.Data) < ifinfomsgSize {
			continue
		}
		ad, err := netlink.NewAttributeDecoder(m.Data[ifinfomsgSize:])
		if err != nil {
			return 0, err
		}
		for ad.Next() {
			if ad.Type() == unix.IFLA_GSO_MAX_SEGS {
				return ad.Uint32(), nil
			}
		}
		if err := ad.Err(); err != nil {
			return 0, err
		}
	}
	return 0, errors.New("kernel did not report gso_max_segs")
}

// SetGSOMaxSegs sets the interface's gso_max_segs.
func SetGSOMaxSegs(iface string, segs uint32) error {
	ifc, err := net.InterfaceByName(iface)
	if err != nil {
		return err
	}
	c, err := netlink.Dial(unix.NETLINK_ROUTE, nil)
	if err != nil {
		return fmt.Errorf("rtnetlink: %w", err)
	}
	defer func() { _ = c.Close() }()
	ae := netlink.NewAttributeEncoder()
	ae.Uint32(unix.IFLA_GSO_MAX_SEGS, segs)
	attrs, err := ae.Encode()
	if err != nil {
		return err
	}
	_, err = c.Execute(netlink.Message{
		Header: netlink.Header{Type: unix.RTM_NEWLINK, Flags: netlink.Request | netlink.Acknowledge},
		Data:   append(ifinfomsg(ifc.Index), attrs...),
	})
	if err != nil {
		return fmt.Errorf("set gso_max_segs %d on %s: %w", segs, iface, err)
	}
	return nil
}

func ifinfomsg(index int) []byte {
	b := make([]byte, ifinfomsgSize)
	b[0] = unix.AF_UNSPEC
	binary.NativeEndian.PutUint32(b[4:8], uint32(index))
	return b
}
