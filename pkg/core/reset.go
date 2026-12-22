package core

import (
	"bufio"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"sync"
)

type Resettable interface {
	ComponentName() string
	ResetToDefault() error
}

type ResetManager struct {
	mu           sync.Mutex
	components   []Resettable
	bus          *EventBus
	sysctlFile   string
	sysctlBackup string
	qdiscBackup  string
	cacheDir     string
	nftTable     string
}

func NewResetManager(bus *EventBus, cacheDir string) *ResetManager {
	return &ResetManager{
		bus:          bus,
		sysctlFile:   "/etc/sysctl.d/99-nexus-tunnel.conf",
		sysctlBackup: "/etc/nexus-tunnel/sysctl.backup",
		qdiscBackup:  "/etc/nexus-tunnel/qdisc.backup",
		cacheDir:     cacheDir,
		nftTable:     "nexus_tunnel",
	}
}

func (r *ResetManager) SetNFTTable(name string) {
	if name == "" {
		return
	}
	r.mu.Lock()
	r.nftTable = name
	r.mu.Unlock()
}

func (r *ResetManager) Register(c Resettable) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.components = append(r.components, c)
}

func restoreSysctlBackup(backupPath string) {
	f, err := os.Open(backupPath)
	if err != nil {
		return
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if k, v, ok := strings.Cut(line, "="); ok {
			k = strings.TrimSpace(k)
			v = strings.TrimSpace(v)
			if k != "" && v != "" {
				_ = exec.Command("sysctl", "-w", k+"="+v).Run()
			}
		}
	}
}

func restoreQdiscBackup(backupPath string) {
	raw, err := os.ReadFile(backupPath)
	if err != nil {
		return
	}
	line := strings.TrimSpace(string(raw))
	if iface, prev, ok := strings.Cut(line, "="); ok && iface != "" && prev != "" {
		_ = exec.Command("tc", "qdisc", "replace", "dev", iface, "root", prev).Run()
	}
}

func (r *ResetManager) ExecuteFullReset(restoreOS bool) []error {
	r.mu.Lock()
	defer r.mu.Unlock()

	var errs []error
	for _, c := range r.components {
		if err := c.ResetToDefault(); err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", c.ComponentName(), err))
		}
	}

	if r.cacheDir != "" {
		if err := os.RemoveAll(r.cacheDir); err != nil {
			errs = append(errs, fmt.Errorf("cache_dir: %w", err))
		}
		_ = os.MkdirAll(r.cacheDir, 0700)
	}

	if restoreOS {
		_ = os.Remove(r.sysctlFile)
		restoreSysctlBackup(r.sysctlBackup)
		restoreQdiscBackup(r.qdiscBackup)
		_ = exec.Command("sysctl", "--system").Run()
		_ = exec.Command("nft", "delete", "table", "inet", r.nftTable).Run()
	}

	r.bus.ClearHistory()
	r.bus.Publish(Event{
		Type:     EventSystemReset,
		Severity: "warn",
		Message:  "Caches cleared and settings restored to default",
		Data:     map[string]any{"os_restored": restoreOS, "errors_count": len(errs)},
	})
	return errs
}
