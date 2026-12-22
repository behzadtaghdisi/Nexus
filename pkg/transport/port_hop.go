package transport

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"os/exec"
	"strings"
	"time"

	"nexus-tunnel/pkg/core"
)

type PortHopper struct {
	key         []byte // HKDF-derived port-hop key
	startPort   int
	endPort     int
	intervalSec int64
	localPort   int
	nftTable    string
	excluded    []int
	bus         *core.EventBus
}

func NewPortHopper(hopKey []byte, startPort, endPort, localPort int, interval time.Duration, bus *core.EventBus) *PortHopper {
	sec := int64(interval.Seconds())
	if sec < 15 {
		sec = 30
	}
	return &PortHopper{
		key:         append([]byte(nil), hopKey...),
		startPort:   startPort,
		endPort:     endPort,
		intervalSec: sec,
		localPort:   localPort,
		nftTable:    "nexus_tunnel",
		bus:         bus,
	}
}

func (h *PortHopper) SetNFTTable(name string) {
	if name != "" {
		h.nftTable = name
	}
}

func (h *PortHopper) CurrentPort(now time.Time) int {
	slot := now.Unix() / h.intervalSec
	var buf [8]byte
	binary.BigEndian.PutUint64(buf[:], uint64(slot))
	mac := hmac.New(sha256.New, h.key)
	mac.Write([]byte("nexus-port-hop-v5:"))
	mac.Write(buf[:])
	sum := mac.Sum(nil)
	span := uint32(h.endPort - h.startPort + 1)
	offset := binary.BigEndian.Uint32(sum[:4]) % span
	return h.startPort + int(offset)
}

func (h *PortHopper) SetExcludedPorts(ports []int) { h.excluded = ports }

func (h *PortHopper) ApplyEdgeNFTables() error {
	script := buildNFTScript(h.nftTable, h.startPort, h.endPort, h.localPort, h.excluded)
	cmd := exec.Command("nft", "-f", "-")
	cmd.Stdin = strings.NewReader(script)
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("nftables apply failed: %w (%s)", err, string(out))
	}
	return nil
}

func (h *PortHopper) ComponentName() string { return "udp_port_hopper_nft_" + h.nftTable }

func (h *PortHopper) ResetToDefault() error {
	_ = exec.Command("nft", "delete", "table", "inet", h.nftTable).Run()
	return nil
}
