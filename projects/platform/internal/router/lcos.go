package router

import (
	"fmt"
	"regexp"
	"strings"

	"github.com/sphr2k/platform/projects/platform/internal/inventory"
)

const (
	pools       = "/Setup/VPN/IKEv2/IKE-CFG/IPv4"
	rules       = "/Setup/VPN/Networks/IPv4-Rules"
	identities  = "/Setup/VPN/IKEv2/Auth/Parameter"
	peers       = "/Setup/VPN/IKEv2/Peers"
	operating   = "/Setup/VPN/Operating"
	connections = "/Status/VPN/Tunnel"

	// managed marks the peers of platformctl, so it can delete those that left the inventory.
	managed = "Managed by platformctl"
)

// tables are in the order in which entries refer to each other.
var tables = []string{pools, rules, identities, peers}

type cell struct {
	column, value string
	secret        bool
}

// row is one entry of a table with the columns that platformctl manages.
type row struct {
	table, name string
	cells       []cell
}

func (r row) path() string { return r.table + "/" + r.name }

// rows describes one access in the tables of the router.
func rows(router inventory.Router, name string, psk string) ([]row, error) {
	vpn := router.VPN[name]
	first, last, err := vpn.Pool()
	if err != nil {
		return nil, err
	}
	// The router stores names in upper case.
	name = strings.ToUpper(name)
	return []row{
		{pools, name, []cell{
			{column: "Start-Address-Pool", value: first.String()},
			{column: "End-Address-Pool", value: last.String()},
			{column: "Primary-DNS", value: router.Address},
		}},
		{rules, name, []cell{
			{column: "Local-Networks", value: strings.Join(vpn.Networks, ",")},
			// The address that the client gets from the pool.
			{column: "Remote-Networks", value: "0.0.0.0/32"},
		}},
		{identities, name, []cell{
			{column: "Local-Auth", value: "PSK"},
			{column: "Local-ID-Type", value: "Domain-Name"},
			{column: "Local-ID", value: vpn.Hostname},
			{column: "Local-Password", value: psk, secret: true},
			{column: "Remote-Auth", value: "PSK"},
			{column: "Remote-ID-Type", value: "Email-Address"},
			{column: "Remote-ID", value: vpn.ClientID},
			{column: "Remote-Password", value: psk, secret: true},
		}},
		{peers, name, []cell{
			{column: "Active", value: "Yes"},
			{column: "SH-Time", value: "0"},
			{column: "Encryption", value: "DEFAULT"},
			{column: "Authentication", value: name},
			{column: "General", value: "DEFAULT"},
			{column: "Lifetimes", value: "DEFAULT"},
			{column: "IKE-CFG", value: "Server"},
			{column: "IPv4-CFG-Pool", value: name},
			{column: "Rule-creation", value: "manually"},
			{column: "IPv4-Rules", value: name},
			{column: "Comment", value: managed},
		}},
	}, nil
}

// config is what the router reports: the columns of every entry by table and name.
type config struct {
	version string
	tables  map[string]map[string]map[string]string
	values  map[string]string
}

var release = regexp.MustCompile(`^# Script \(([0-9.]+)`)

// parse reads the script that `readscript` prints.
func parse(script string) (config, error) {
	result := config{tables: map[string]map[string]map[string]string{}, values: map[string]string{}}
	var table string
	var columns []string
	for _, line := range strings.Split(script, "\n") {
		if match := release.FindStringSubmatch(line); match != nil {
			result.version = match[1]
		}
		fields, err := split(line)
		if err != nil {
			return result, err
		}
		if len(fields) < 2 {
			continue
		}
		switch fields[0] {
		case "cd":
			table, columns = fields[1], nil
		case "tab":
			columns = fields[1:]
			result.tables[table] = map[string]map[string]string{}
		case "add":
			if len(fields)-1 != len(columns) {
				// The error must not repeat the line, which can contain a password.
				return result, fmt.Errorf("cannot read an entry of %s", table)
			}
			entry := map[string]string{}
			for i, column := range columns {
				entry[column] = fields[i+1]
			}
			result.tables[table][fields[1]] = entry
		case "set":
			if len(fields) == 3 {
				result.values[fields[1]] = fields[2]
			}
		}
	}
	if result.version == "" {
		return result, fmt.Errorf("the router did not answer with a script")
	}
	return result, nil
}

// split separates the words of a line. A quoted word can be empty or contain spaces.
func split(line string) ([]string, error) {
	var words []string
	for line = strings.TrimSpace(line); line != ""; line = strings.TrimLeft(line, " \t") {
		if line[0] != '"' {
			end := strings.IndexAny(line, " \t")
			if end < 0 {
				end = len(line)
			}
			words, line = append(words, line[:end]), line[end:]
			continue
		}
		end := strings.IndexByte(line[1:], '"')
		if end < 0 {
			return nil, fmt.Errorf("cannot read the script of the router")
		}
		words, line = append(words, line[1:end+1]), line[end+2:]
	}
	return words, nil
}

// write is the command that creates an entry or changes some of its columns.
// Schema and key check keep quotes out of the values.
func write(verb string, r row, cells []cell) string {
	command := verb + " " + r.path()
	for _, c := range cells {
		command += fmt.Sprintf(` {%s} "%s"`, c.column, c.value)
	}
	return command
}
