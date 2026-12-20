// Package hostupdate records Kairos slot transitions across reboots.
// The caller holds the host lock and verifies deployment evidence before Begin.
package hostupdate

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"regexp"
)

type Release struct {
	Image               string
	Sequence            uint64
	Source, ApprovalRun string
}

type Attempt struct {
	Target   Release
	BootID   string
	SlotHash string
}

type Journal struct {
	Installed Release
	SlotHash  string
	Pending   *Attempt
}

type Boot struct {
	ID, SlotHash                              string
	Active, ServiceReady, NodeReady, APIReady bool
}

var (
	image   = regexp.MustCompile(`^ghcr\.io/sphr2k/platform/kairos-k3s(-rpi4)?@sha256:[a-f0-9]{64}$`)
	hash    = regexp.MustCompile(`^[a-f0-9]{64}$`)
	bootID  = regexp.MustCompile(`^[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}$`)
	blocked = errors.New("inconsistent or incomplete Kairos update state")
)

func (j Journal) valid() bool {
	if edgeImage.MatchString(j.Installed.Image) || legacyEdgeImage.MatchString(j.Installed.Image) {
		return j.validEdge()
	}
	if !image.MatchString(j.Installed.Image) || j.Installed.Sequence == 0 || !hash.MatchString(j.SlotHash) {
		return false
	}
	p := j.Pending
	if p == nil {
		return true
	}
	return image.MatchString(p.Target.Image) && image.FindStringSubmatch(p.Target.Image)[1] == image.FindStringSubmatch(j.Installed.Image)[1] &&
		p.Target.Image != j.Installed.Image && p.Target.Sequence > j.Installed.Sequence && bootID.MatchString(p.BootID) &&
		(p.SlotHash == "" || hash.MatchString(p.SlotHash) && p.SlotHash != j.SlotHash)
}

// Begin must be persisted before invoking kairos-agent.
func (j Journal) Begin(target Release, boot Boot) (Journal, error) {
	if !j.valid() || j.Pending != nil || !boot.Active || boot.SlotHash != j.SlotHash {
		return j, blocked
	}
	next := j
	next.Pending = &Attempt{Target: target, BootID: boot.ID}
	if !next.valid() {
		return j, blocked
	}
	return next, nil
}

// Prepared records the observed new active image before requesting a reboot.
func (j Journal) Prepared(id, slot string) (Journal, error) {
	if !j.valid() || j.Pending == nil || j.Pending.SlotHash != "" || id != j.Pending.BootID || !hash.MatchString(slot) || slot == j.SlotHash {
		return j, blocked
	}
	p := *j.Pending
	p.SlotHash = slot
	j.Pending = &p
	return j, nil
}

func (j Journal) Confirm(role string, boot Boot) (Journal, error) {
	p := j.Pending
	if !j.valid() || p == nil || p.SlotHash == "" || !bootID.MatchString(boot.ID) || boot.ID == p.BootID ||
		!boot.Active || boot.SlotHash != p.SlotHash || !boot.ServiceReady || !((role == "edge" && edgeImage.MatchString(p.Target.Image)) || (image.MatchString(p.Target.Image) && boot.NodeReady && (role == "agent" || role == "server" && boot.APIReady))) {
		return j, blocked
	}
	return Journal{Installed: p.Target, SlotHash: p.SlotHash}, nil
}

// Load never treats a missing or damaged file as an initialized host.
func Load(path string) (Journal, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return Journal{}, err
	}
	var j Journal
	d := json.NewDecoder(bytes.NewReader(b))
	d.DisallowUnknownFields()
	if d.Decode(&j) != nil || d.Decode(new(any)) != io.EOF || !j.valid() {
		return Journal{}, blocked
	}
	return j, nil
}

// Save requires a trusted persistent directory. Any error stops the operation,
// including a failed directory sync after rename.
func (j Journal) Save(path string) error {
	if !j.valid() {
		return blocked
	}
	dir := filepath.Dir(path)
	f, err := os.CreateTemp(dir, ".update-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	err = json.NewEncoder(f).Encode(j)
	if err == nil {
		err = f.Sync()
	}
	if closeErr := f.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return err
	}
	if err = os.Rename(f.Name(), path); err != nil {
		return err
	}
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}
