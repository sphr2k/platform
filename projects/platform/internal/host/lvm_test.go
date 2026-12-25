package host

import (
	"context"
	"fmt"
	"strings"
	"testing"
)

func TestWorkerVolumeGroup(t *testing.T) {
	v := VolumeGroup{"data", "11111111-2222-3333-4444-555555555555"}
	for _, tc := range []struct {
		name, fs, group, signature string
		apply, fail                bool
		writes                     int
	}{
		{"plan", "", "", "", false, false, 0},
		{"create", "", "", "", true, false, 1},
		{"existing", "LVM2_member", "data", "", true, false, 0},
		{"foreign", "LVM2_member", "other", "", true, true, 0},
		{"filesystem", "ext4", "", "", true, true, 0},
		{"signature", "", "", "raid", true, true, 0},
		{"orphan", "LVM2_member", "", "", true, true, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			writes := 0
			fs, group := tc.fs, tc.group
			run := func(_ context.Context, cmd string, _ []byte) (string, error) {
				switch {
				case strings.HasPrefix(cmd, "lsblk "):
					return fmt.Sprintf(`{"blockdevices":[{"name":"/dev/test","type":"part","partuuid":%q,"parttype":%q,"fstype":%q}]}`, v.PartUUID, lvmGPT, fs), nil
				case strings.HasPrefix(cmd, "pvs "):
					if group == "" {
						return `{"report":[{"pv":[]}]}`, nil
					}
					return fmt.Sprintf(`{"report":[{"pv":[{"pv_name":"/dev/test","vg_name":%q,"pv_count":"1"}]}]}`, group), nil
				case strings.HasPrefix(cmd, "wipefs --no-act "):
					return tc.signature, nil
				case cmd == "vgcreate --zero n data /dev/disk/by-partuuid/"+v.PartUUID:
					writes++
					fs, group = "LVM2_member", "data"
					return "", nil
				default:
					t.Fatalf("unexpected command %s", cmd)
					return "", nil
				}
			}
			present, err := v.present(t.Context(), run)
			if tc.apply && err == nil && !present {
				err = v.create(t.Context(), run)
			}
			if (err != nil) != tc.fail || writes != tc.writes {
				t.Fatalf("writes=%d err=%v", writes, err)
			}
		})
	}
}
