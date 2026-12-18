package transport

import (
	"fmt"
	"sort"
	"strings"
)

func buildNFTScript(table string, start, end, local int, excluded []int) string {
	uniq := map[int]bool{}
	var ex []int
	for _, p := range excluded {
		if p >= start && p <= end && p != local && !uniq[p] {
			uniq[p] = true
			ex = append(ex, p)
		}
	}
	sort.Ints(ex)
	match := fmt.Sprintf("udp dport %d-%d", start, end)
	if len(ex) > 0 {
		parts := make([]string, len(ex))
		for i, p := range ex {
			parts[i] = fmt.Sprint(p)
		}
		match += fmt.Sprintf(" udp dport != { %s }", strings.Join(parts, ", "))
	}
	return fmt.Sprintf(`
table inet %s
delete table inet %s
table inet %s {
    chain prerouting {
        type nat hook prerouting priority dstnat; policy accept;
        %s redirect to :%d
    }
}
`, table, table, table, match, local)
}

// BuildAsymL3NFTScript creates an isolated raw prerouting table that drops
// carrier packets BEFORE UFW/kernel TCP-UDP stacks see them (preventing kernel
// TCP RST / ICMP Unreachable leaks and UFW log spam) while AF_PACKET still
// captures every packet cleanly at link layer.
func BuildAsymL3NFTScript(table, rxCarrier string, rxPort int, filterSrcIP string) string {
	if table == "" {
		table = "nexus_asym_default"
	}
	srcPrefix := ""
	if filterSrcIP != "" {
		srcPrefix = fmt.Sprintf("ip saddr %s ", filterSrcIP)
	}

	var rule string
	switch rxCarrier {
	case "esp50":
		rule = srcPrefix + "ip protocol 50 notrack drop"
	case "sit41":
		rule = srcPrefix + "ip protocol 41 notrack drop"
	case "ah51":
		rule = srcPrefix + "ip protocol 51 notrack drop"
	case "sctp132":
		rule = srcPrefix + "ip protocol 132 notrack drop"
	case "udp53":
		rule = fmt.Sprintf("%sudp sport 53 udp dport %d notrack drop", srcPrefix, rxPort)
	case "udp123":
		rule = fmt.Sprintf("%sudp sport 123 udp dport %d notrack drop", srcPrefix, rxPort)
	case "tcpack":
		rule = fmt.Sprintf("%stcp dport %d tcp flags & (syn|ack|psh) == (ack|psh) notrack drop", srcPrefix, rxPort)
	default:
		return ""
	}

	return fmt.Sprintf(`
table inet %s
delete table inet %s
table inet %s {
    chain prerouting {
        type filter hook prerouting priority raw; policy accept;
        %s
    }
}
`, table, table, table, rule)
}
