package host

import (
	"fmt"
	"strings"
	"time"

	"github.com/sphr2k/platform/projects/platform/internal/hostupdate"
	"github.com/sphr2k/platform/projects/platform/internal/resource"
)

func (s *Status) View() resource.View {
	view := resource.View{
		Name: s.Name, Status: resource.Text(s.State).As(s.tone), Problem: s.Problem,
		Meta: []string{s.Role, s.Address, s.Architecture},
	}
	window, kubelet, system, agent := resource.Value{}, "", "", ""
	if s.System != nil {
		system, agent = s.System.OS, s.System.Agent
		view.Meta = append(view.Meta, "up "+Age(time.Duration(s.System.UptimeSeconds)*time.Second))
		view.Sections = append(view.Sections, s.systemSection())
	}
	if u := s.Updates; u != nil {
		window = resource.Text(u.Window)
		if u.Window != u.WantedWindow {
			window = window.As(resource.Attention)
		}
		view.Sections = append(view.Sections, s.updatesSection())
	}
	if s.Node != nil {
		kubelet = s.Node.Kubelet
		view.Sections = append(view.Sections, s.nodeSection())
	}
	if s.ImageGuard != nil {
		view.Sections = append(view.Sections, s.imageGuardSection())
	}
	if i := s.Ingress; i != nil {
		section := resource.Section{Title: "Ingress"}
		section.Add("forwarding", check(i.Forwarding, "active", "inactive"))
		section.Add("network", check(i.Network, "active", "inactive"))
		section.Add("peer", resource.Text(i.Peer))
		view.Sections = append(view.Sections, section)
	}
	view.Summary = []resource.Value{resource.Text(s.Role), view.Status, resource.Text(system), resource.Text(kubelet), resource.Text(s.Address),
		window, resource.Text(agent), resource.Text(s.Architecture)}
	return view
}

func (s *Status) systemSection() resource.Section {
	y := s.System
	section := resource.Section{Title: "System"}
	section.Add("os", resource.Text(y.OS))
	section.Add("kernel", resource.Text(y.Kernel))
	section.Add("agent", resource.Text(y.Agent))
	slot := resource.Text(y.Slot)
	section.Add("snapshot", resource.Text(y.Snapshot))
	if y.Slot != "active" {
		slot = slot.As(resource.Attention)
	}
	section.Add("slot", slot)
	section.Add("load", resource.Text(y.Load))
	if y.MemoryBytes > 0 {
		section.Add("memory", usage(y.MemoryBytes-y.MemoryAvailable, y.MemoryBytes))
	}
	if y.DiskBytes > 0 {
		section.Add("disk", usage(y.DiskUsed, y.DiskBytes))
	}
	if len(y.FailedUnits) > 0 {
		section.Add("failed units", resource.Text(strings.Join(y.FailedUnits, ", ")).As(resource.Bad))
	} else {
		section.Add("failed units", resource.Text("none").As(resource.Quiet))
	}
	return section
}

func (s *Status) updatesSection() resource.Section {
	u := s.Updates
	section := resource.Section{Title: "Updates"}
	if s.Role != EdgeRole {
		section.Add("window", resource.Text(u.Window))
		section.Add("automatic", check(u.Enabled && u.Timer, "active", "timer inactive"))
		if u.Restart {
			section.Add("restart", resource.Text("required").As(resource.Attention))
		}
		return section
	}
	release := func(r *hostupdate.Release) resource.Value {
		_, digest, _ := strings.Cut(r.Image, "@sha256:")
		return resource.Textf("release %d · %.12s", r.Sequence, digest)
	}
	if u.Installed == nil {
		section.Add("installed", resource.Text("no update journal").As(resource.Attention))
	} else {
		section.Add("installed", release(u.Installed))
	}
	switch {
	case u.Approved != nil:
		approved := release(u.Approved)
		if u.Installed != nil && u.Installed.Sequence == u.Approved.Sequence {
			approved = approved.As(resource.Good)
		} else {
			approved = approved.As(resource.Attention)
		}
		section.Add("approved", approved)
	case u.ApprovedError != "":
		section.Add("approved", resource.Text("unknown: "+u.ApprovedError).As(resource.Attention))
	}
	if u.Pending != nil {
		section.Add("pending", release(u.Pending).As(resource.Attention))
	}
	section.Add("window", resource.Text(u.Window))
	switch {
	case !u.Enabled:
		section.Add("automatic", resource.Text("disabled").As(resource.Attention))
	default:
		section.Add("automatic", check(u.Timer, "active", "timer inactive"))
	}
	if u.Window != u.WantedWindow {
		section.Notes = append(section.Notes, resource.Textf("⚠ the inventory says %s, see `platformctl plan host %s`", u.WantedWindow, s.Name).As(resource.Attention))
	}
	return section
}

func (s *Status) nodeSection() resource.Section {
	n := s.Node
	section := resource.Section{Title: "Kubernetes"}
	section.Add("node", check(n.Ready, "ready", "not ready"))
	section.Add("scheduling", check(!n.Cordoned, "enabled", "cordoned"))
	section.Add("kubelet", resource.Text(n.Kubelet))
	section.Add("runtime", resource.Text(n.Runtime))
	pods := resource.Textf("%d", n.Pods)
	if n.Unhealthy > 0 {
		pods = resource.Textf("%d · %d not ready", n.Pods, n.Unhealthy).As(resource.Attention)
	}
	section.Add("pods", pods)
	if joined, err := time.Parse(time.RFC3339, n.Joined); err == nil {
		section.Add("joined", resource.Text(Age(time.Since(joined))+" ago"))
	}
	return section
}

func (s *Status) imageGuardSection() resource.Section {
	g := s.ImageGuard
	section := resource.Section{Title: "ImageGuard"}
	if g.Mode == "" {
		section.Add("mode", resource.Text("no observation").As(resource.Attention))
	} else {
		mode := resource.Text(g.Mode)
		if g.Mode != g.WantedMode {
			mode = resource.Textf("%s, wanted %s", g.Mode, g.WantedMode).As(resource.Attention)
		}
		section.Add("mode", mode)
		policy := resource.Textf("generation %d", g.Generation).As(resource.Good)
		if g.Generation != g.WantedGeneration {
			policy = resource.Textf("generation %d, wanted %d", g.Generation, g.WantedGeneration).As(resource.Attention)
		}
		section.Add("policy", policy)
		section.Add("containerd", check(g.Connected, "connected", "not connected"))
	}
	section.Add("images", resource.Textf("%d with a signer rule · %d exceptions", g.Images["signer"], g.Images["exception"]))
	if count := len(g.Uncovered); count > 0 {
		section.Add("no rule", resource.Textf("%d", count).As(resource.Attention))
		for _, id := range g.Uncovered {
			section.Notes = append(section.Notes, resource.Textf("⚠ no rule for %s", id).As(resource.Attention))
		}
	}
	if g.Problem != "" {
		section.Notes = append(section.Notes, resource.Text("⚠ "+g.Problem).As(resource.Attention))
	}
	if g.LastFailure != "" {
		section.Notes = append(section.Notes, resource.Value{Text: "last failure: " + g.LastFailure, Tone: resource.Quiet})
	}
	return section
}

func check(ok bool, yes, no string) resource.Value {
	if ok {
		return resource.Value{Text: "✓ " + yes, Tone: resource.Good}
	}
	return resource.Value{Text: "✕ " + no, Tone: resource.Bad}
}

func usage(used, total uint64) resource.Value {
	percent := used * 100 / total
	value := resource.Textf("%d%% · %.1f of %.1f GiB", percent, float64(used)/(1<<30), float64(total)/(1<<30))
	if percent >= 85 {
		return value.As(resource.Attention)
	}
	return value
}

// Age shortens a duration to its two largest units.
func Age(d time.Duration) string {
	days, hours, minutes := int(d.Hours())/24, int(d.Hours())%24, int(d.Minutes())%60
	switch {
	case days > 0:
		return fmt.Sprintf("%dd%dh", days, hours)
	case hours > 0:
		return fmt.Sprintf("%dh%dm", hours, minutes)
	default:
		return fmt.Sprintf("%dm", minutes)
	}
}
