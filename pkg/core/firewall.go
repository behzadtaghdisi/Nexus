package core

import (
	"fmt"
	"log"
	"os/exec"
	"strings"
)

// FWPortSpec describes a TCP/UDP port or range (e.g. "443" or "50000-50005")
// to be opened automatically by the tunnel process when UFW or firewalld is active.
type FWPortSpec struct {
	Protocol string
	PortSpec string
}

func detectActiveFirewall() string {
	if out, err := exec.Command("ufw", "status").Output(); err == nil {
		if strings.Contains(strings.ToLower(string(out)), "status: active") {
			return "ufw"
		}
	}
	if exec.Command("systemctl", "is-active", "--quiet", "firewalld").Run() == nil {
		return "firewalld"
	}
	return ""
}

// SyncFirewallPorts idempotently opens all configured tunnel & forward ports
// in the active host firewall (UFW or firewalld), tagging them per instance
// so uninstall/delete removes them cleanly.
func SyncFirewallPorts(instance string, specs []FWPortSpec) {
	fw := detectActiveFirewall()
	if fw == "" || len(specs) == 0 {
		return
	}
	tag := fmt.Sprintf("nexus:%s:auto", instance)
	seen := make(map[string]bool, len(specs)*2)
	opened := 0

	for _, sp := range specs {
		ps := strings.TrimSpace(sp.PortSpec)
		if ps == "" {
			continue
		}
		protos := []string{strings.ToLower(strings.TrimSpace(sp.Protocol))}
		if protos[0] == "" || protos[0] == "both" || protos[0] == "tcp+udp" {
			protos = []string{"tcp", "udp"}
		}
		for _, pr := range protos {
			if pr != "tcp" && pr != "udp" {
				continue
			}
			key := pr + "/" + ps
			if seen[key] {
				continue
			}
			seen[key] = true

			switch fw {
			case "ufw":
				ufwSpec := strings.ReplaceAll(ps, "-", ":") + "/" + pr
				if err := exec.Command("ufw", "allow", ufwSpec, "comment", tag).Run(); err == nil {
					opened++
				}
			case "firewalld":
				fwdSpec := strings.ReplaceAll(ps, ":", "-") + "/" + pr
				_ = exec.Command("firewall-cmd", "--add-port="+fwdSpec).Run()
				if err := exec.Command("firewall-cmd", "--permanent", "--add-port="+fwdSpec).Run(); err == nil {
					opened++
				}
			}
		}
	}
	if fw == "firewalld" && opened > 0 {
		_ = exec.Command("firewall-cmd", "--reload").Run()
	}
	if opened > 0 {
		log.Printf("[auto-fw:%s] synced %d port rule(s) in %s (%s)", instance, opened, fw, tag)
	}
}
