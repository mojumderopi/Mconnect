//go:build windows

package hub

import (
	"bytes"
	"errors"
	"net"
	"slices"
)

type lan struct {
	mac       string
	broadcast net.IP
}

// lans lists the connected local networks of this PC.
func lans() []lan {
	var found []lan
	interfaces, _ := net.Interfaces()
	for _, device := range interfaces {
		if device.Flags&net.FlagUp == 0 || device.Flags&net.FlagLoopback != 0 || len(device.HardwareAddr) != 6 {
			continue
		}
		addresses, _ := device.Addrs()
		for _, address := range addresses {
			network, ok := address.(*net.IPNet)
			if !ok || network.IP.To4() == nil || network.IP.IsLinkLocalUnicast() {
				continue
			}
			ip, mask := network.IP.To4(), net.IP(network.Mask).To4()
			broadcast := make(net.IP, 4)
			for i := range broadcast {
				broadcast[i] = ip[i] | ^mask[i]
			}
			found = append(found, lan{mac: device.HardwareAddr.String(), broadcast: broadcast})
		}
	}
	return found
}

func macAddresses() []string {
	var macs []string
	for _, network := range lans() {
		if !slices.Contains(macs, network.mac) {
			macs = append(macs, network.mac)
		}
	}
	return macs
}

func magicPacket(mac string) ([]byte, error) {
	address, err := net.ParseMAC(mac)
	if err != nil || len(address) != 6 {
		return nil, errors.New("invalid network address")
	}
	return append(bytes.Repeat([]byte{0xFF}, 6), bytes.Repeat(address, 16)...), nil
}

// sendWake broadcasts a Wake-on-LAN packet on every local network.
func sendWake(mac string) error {
	packet, err := magicPacket(mac)
	if err != nil {
		return err
	}
	result := errors.New("not connected to a local network")
	for _, network := range lans() {
		connection, err := net.DialUDP("udp4", nil, &net.UDPAddr{IP: network.broadcast, Port: 9})
		if err != nil {
			continue
		}
		if _, err := connection.Write(packet); err == nil {
			result = nil
		}
		connection.Close()
	}
	return result
}
