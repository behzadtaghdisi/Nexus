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
