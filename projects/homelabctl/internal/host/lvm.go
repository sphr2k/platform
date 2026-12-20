package host

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
)

type VolumeGroup struct {
	Name     string `yaml:"volumeGroup"`
	PartUUID string `yaml:"partUUID"`
}

const lvmGPT = "e6d6d379-f507-44c2-a23c-238f2a3df928"

var vgName = regexp.MustCompile("^[a-zA-Z][a-zA-Z0-9_-]{0,62}$")
var partID = regexp.MustCompile("^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")

// LVM runs on the remote worker. Keep the existing Rig transport and never
// adopt an orphan PV, extend an existing group or force a signature wipe.
func (v VolumeGroup) ensure(run remote, create bool, w io.Writer) error {
	if !vgName.MatchString(v.Name) || !partID.MatchString(v.PartUUID) {
		return bad
	}
	path := "/dev/disk/by-partuuid/" + v.PartUUID
	exists, err := v.inspect(run, path)
	if err != nil {
		return err
	}
	if exists {
		fmt.Fprintln(w, "present volume group", v.Name, path)
		return nil
	}
	fmt.Fprintln(w, "missing volume group", v.Name, path)
	if !create {
		return nil
	}
	if _, err = run("vgcreate --zero n "+v.Name+" "+path, nil); err != nil {
		return err
	}
	exists, err = v.inspect(run, path)
	if err != nil {
		return err
	}
	if !exists {
		return errors.New("volume group missing after creation")
	}
	return nil
}

func (v VolumeGroup) inspect(run remote, path string) (bool, error) {
	var devices struct {
		Blockdevices []struct {
			Name, Type, PartUUID, PartType, FSType string
			Mountpoints                            []string
			Children                               []json.RawMessage
		}
	}
	out, err := run("lsblk -Jbp -o NAME,TYPE,PARTUUID,PARTTYPE,FSTYPE,MOUNTPOINTS "+path, nil)
	if err != nil {
		return false, err
	}
	if json.Unmarshal([]byte(out), &devices) != nil || len(devices.Blockdevices) != 1 {
		return false, errors.New("cannot identify LVM partition")
	}
	d := devices.Blockdevices[0]
	if d.Name == "" || d.Type != "part" || d.PartUUID != v.PartUUID || d.PartType != lvmGPT {
		return false, errors.New("unexpected LVM partition identity")
	}
	var pvs struct {
		Report []struct {
			PV *[]struct {
				Device string `json:"pv_name"`
				Group  string `json:"vg_name"`
				Count  string `json:"pv_count"`
			}
		}
	}
	out, err = run("pvs --reportformat json -o pv_name,vg_name,pv_count", nil)
	if err != nil {
		return false, err
	}
	if json.Unmarshal([]byte(out), &pvs) != nil || len(pvs.Report) != 1 || pvs.Report[0].PV == nil {
		return false, errors.New("invalid physical volume report")
	}
	found := false
	for _, pv := range *pvs.Report[0].PV {
		if pv.Device != d.Name && pv.Group != v.Name {
			continue
		}
		if found || pv.Device != d.Name || pv.Group != v.Name || pv.Count != "1" || d.FSType != "LVM2_member" {
			return false, errors.New("conflicting physical volume or volume group")
		}
		found = true
	}
	if found {
		return true, nil
	}
	if d.FSType != "" || len(d.Children) > 0 {
		return false, errors.New("LVM partition in use")
	}
	for _, m := range d.Mountpoints {
		if m != "" {
			return false, errors.New("LVM partition mounted")
		}
	}
	out, err = run("wipefs --no-act --noheadings --output TYPE "+path, nil)
	if err != nil {
		return false, err
	}
	if out != "" {
		return false, errors.New("unexpected partition signature")
	}
	return false, nil
}
