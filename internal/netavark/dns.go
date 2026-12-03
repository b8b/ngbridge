package netavark

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
)

const (
	// defaultAardvarkBinary is where the FreeBSD port installs aardvark-dns.
	// Podman finds it in its helper directories and passes its own path with
	// --aardvark-binary, so this is only used when the flag is absent.
	defaultAardvarkBinary = "/usr/local/bin/aardvark-dns"
	// dnsPortVariable is the variable podman passes the port aardvark-dns binds
	// to, which is set when it is not the default.
	dnsPortVariable = "NETAVARK_DNS_PORT"
	// defaultDNSPort is the port aardvark-dns binds when podman names none.
	defaultDNSPort = 53
	// dnsSearchDomain is the domain a container of a network with DNS gets, the
	// one podman has always put into the resolver configuration.
	dnsSearchDomain = "dns.podman"
	// internalNetworkSuffix marks the config file of an internal network, which
	// aardvark-dns serves but does not forward to a resolver for.
	internalNetworkSuffix = "%int"
	// aardvarkPIDFile is the name aardvark-dns writes its process id to.
	aardvarkPIDFile = "aardvark.pid"
	// dnsLockFile serialises the invocations that write the config files.
	dnsLockFile = "aardvark.lock"
)

// dnsEntry is what aardvark-dns records for one container on one network. An
// entry without addresses and names is a removal.
type dnsEntry struct {
	// network names the network and its config file.
	network string
	// internal marks a network that only its own containers reach.
	internal bool
	// bind are the addresses aardvark-dns binds for the network, which are the
	// gateways of its subnets.
	bind []string
	// networkServers are the resolvers the network forwards to, when it names
	// any instead of using the ones of the host.
	networkServers []string
	// container is the id of the container, the first column of its line.
	container string
	// addresses are its addresses in the network, the second column.
	addresses []string
	// names are the names it answers to, the fourth column.
	names []string
	// servers are the resolvers the container itself uses, the fifth column.
	servers []string
}

// fileName reports the name of the config file of the network.
func (e dnsEntry) fileName() string {
	if e.internal {
		return e.network + internalNetworkSuffix
	}
	return e.network
}

// header reports the first line of a config file, the addresses aardvark-dns
// binds and the resolvers the network forwards to.
func (e dnsEntry) header() string {
	header := strings.Join(e.bind, ",")
	if len(e.networkServers) > 0 {
		header += " " + strings.Join(e.networkServers, ",")
	}
	return header
}

// line reports the line aardvark-dns records a container as: its id, its
// addresses, the names it answers to and, when it names any, its resolvers. The
// column of the IPv6 addresses is kept empty, because the server reads them by
// position and IPv6 is not implemented.
func (e dnsEntry) line() string {
	line := e.container + " " + strings.Join(e.addresses, ",") + "  " + strings.Join(e.names, ",")
	if len(e.servers) > 0 {
		line += " " + strings.Join(e.servers, ",")
	}
	return line
}

// dnsEntriesOf reports what aardvark-dns has to know about one container, one
// entry per network that serves names.
func dnsEntriesOf(req *request, states []State) []dnsEntry {
	entries := []dnsEntry{}
	for _, state := range states {
		network, ok := req.NetworkInfo[state.Network]
		if !ok || !network.DNSEnabled || !carriable(state.Container) {
			continue
		}
		bind := gatewayAddresses(network.Subnets)
		names := dnsNames(req.ContainerName, req.Networks[state.Network].Aliases)
		if len(bind) == 0 || len(names) == 0 {
			continue
		}
		addresses := make([]string, 0, len(state.Addresses))
		for _, address := range state.Addresses {
			addresses = append(addresses, bareAddress(address.IPNet))
		}
		if len(addresses) == 0 {
			continue
		}
		entries = append(entries, dnsEntry{
			network:        state.Network,
			internal:       network.Internal,
			bind:           bind,
			networkServers: network.NetworkDNSServers,
			container:      state.Container,
			addresses:      addresses,
			names:          names,
			servers:        req.DNSServers,
		})
	}
	return entries
}

// dnsRemovalsOf reports what removing one container from aardvark-dns needs: the
// entries of the networks that serve names, without the addresses it no longer
// has.
func dnsRemovalsOf(req *request) []dnsEntry {
	entries := []dnsEntry{}
	for _, name := range slices.Sorted(maps.Keys(req.NetworkInfo)) {
		network := req.NetworkInfo[name]
		if !network.DNSEnabled {
			continue
		}
		entries = append(entries, dnsEntry{
			network:   name,
			internal:  network.Internal,
			container: req.ContainerID,
		})
	}
	return entries
}

// gatewayAddresses reports the IPv4 gateways of the subnets of a network, which
// are the addresses aardvark-dns binds and the ones a container resolves with.
func gatewayAddresses(subnets []subnet) []string {
	addresses := []string{}
	for _, subnet := range subnets {
		if subnet.Gateway == "" {
			continue
		}
		address := net.ParseIP(subnet.Gateway)
		if address == nil || address.To4() == nil {
			continue
		}
		addresses = append(addresses, address.To4().String())
	}
	return addresses
}

// dnsNames reports the names a container answers to in a network: the name of
// the container and the aliases the network gives it.
func dnsNames(containerName string, aliases []string) []string {
	names := []string{}
	seen := map[string]bool{}
	for _, name := range append([]string{containerName}, aliases...) {
		if !carriable(name) || seen[name] {
			continue
		}
		seen[name] = true
		names = append(names, name)
	}
	return names
}

// carriable reports whether aardvark-dns can carry a value, which cannot be
// empty and cannot contain the separators of its config files.
func carriable(value string) bool {
	return value != "" && !strings.ContainsAny(value, ", \n")
}

// checkNetworkName reports a network whose name cannot name a config file.
func checkNetworkName(name string) error {
	if !carriable(name) || strings.ContainsAny(name, "/") || name == "." || name == ".." {
		return fmt.Errorf("network %q cannot name an aardvark-dns config file", name)
	}
	return nil
}

// publishDNS writes the entries of one container into the config files of their
// networks and has aardvark-dns read them, starting it when it does not run
// yet. The entries are taken out again when the server cannot be started, so
// that a failed setup leaves nothing behind.
func (p *plugin) publishDNS(ctx context.Context, entries []dnsEntry) error {
	if len(entries) == 0 || !p.aardvarkAvailable() {
		return nil
	}
	if err := p.writeDNSEntries(entries); err != nil {
		if cleanup := p.removeDNSEntries(entries); cleanup != nil {
			return errors.Join(err, cleanup)
		}
		return err
	}
	if err := p.reloadDNS(ctx, true); err != nil {
		if cleanup := p.removeDNSEntries(entries); cleanup != nil {
			return errors.Join(err, cleanup)
		}
		return err
	}
	return nil
}

// withdrawDNS takes one container out of the config files of its networks and
// has aardvark-dns read them again.
func (p *plugin) withdrawDNS(ctx context.Context, entries []dnsEntry) error {
	if len(entries) == 0 || !p.aardvarkAvailable() {
		return nil
	}
	if err := p.removeDNSEntries(entries); err != nil {
		return err
	}
	return p.reloadDNS(ctx, false)
}

// updateDNS replaces the resolvers aardvark-dns forwards to for one network,
// which is what "podman network update" changes. A network without a config
// file serves no container, so there is nothing to do.
func (p *plugin) updateDNS(ctx context.Context, name string, servers []string) error {
	if !p.aardvarkAvailable() {
		return nil
	}
	if err := checkNetworkName(name); err != nil {
		return err
	}
	unlock, err := p.lockDNS()
	if err != nil {
		return err
	}
	changed, err := p.rewriteDNSServers(name, servers)
	if unlockErr := unlock(); err == nil {
		err = unlockErr
	}
	if err != nil || !changed {
		return err
	}
	return p.reloadDNS(ctx, false)
}

// writeDNSEntries writes the lines of one container into the config files of
// their networks, replacing the lines an earlier setup left there.
func (p *plugin) writeDNSEntries(entries []dnsEntry) error {
	unlock, err := p.lockDNS()
	if err != nil {
		return err
	}
	defer func() { _ = unlock() }()
	for _, entry := range entries {
		if err := checkNetworkName(entry.network); err != nil {
			return err
		}
		header, lines, err := p.readDNSFile(entry.fileName())
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("read the aardvark-dns config of network %q: %w", entry.network, err)
		}
		if header == "" {
			header = entry.header()
		}
		lines = withoutContainer(lines, entry.container)
		lines = append(lines, entry.line())
		if err := p.writeDNSFile(entry.fileName(), header, lines); err != nil {
			return fmt.Errorf("write the aardvark-dns config of network %q: %w", entry.network, err)
		}
	}
	return nil
}

// removeDNSEntries takes the lines of the containers out of the config files of
// their networks and removes a file that no container is left in. A file that
// is already gone is not an error.
func (p *plugin) removeDNSEntries(entries []dnsEntry) error {
	unlock, err := p.lockDNS()
	if err != nil {
		return err
	}
	defer func() { _ = unlock() }()
	for _, entry := range entries {
		if err := checkNetworkName(entry.network); err != nil {
			return err
		}
		name := entry.fileName()
		header, lines, err := p.readDNSFile(name)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return fmt.Errorf("read the aardvark-dns config of network %q: %w", entry.network, err)
		}
		lines = withoutContainer(lines, entry.container)
		if len(lines) == 0 {
			if err := os.Remove(p.dnsPath(name)); err != nil && !errors.Is(err, os.ErrNotExist) {
				return fmt.Errorf("remove the aardvark-dns config of network %q: %w", entry.network, err)
			}
			continue
		}
		if err := p.writeDNSFile(name, header, lines); err != nil {
			return fmt.Errorf("write the aardvark-dns config of network %q: %w", entry.network, err)
		}
	}
	return nil
}

// rewriteDNSServers replaces the resolvers in the first line of the config file
// of one network and reports whether the file changed. The file of an internal
// network, which carries the suffix, is taken when there is no other.
func (p *plugin) rewriteDNSServers(name string, servers []string) (bool, error) {
	for _, file := range []string{name, name + internalNetworkSuffix} {
		header, lines, err := p.readDNSFile(file)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return false, fmt.Errorf("read the aardvark-dns config of network %q: %w", name, err)
		}
		if header == "" {
			return false, fmt.Errorf("the aardvark-dns config of network %q has no addresses", name)
		}
		current, _, _ := strings.Cut(header, " ")
		wanted := current
		if len(servers) > 0 {
			wanted += " " + strings.Join(servers, ",")
		}
		if wanted == header {
			return false, nil
		}
		if err := p.writeDNSFile(file, wanted, lines); err != nil {
			return false, fmt.Errorf("write the aardvark-dns config of network %q: %w", name, err)
		}
		return true, nil
	}
	return false, nil
}

// reloadDNS tells a running aardvark-dns to read its configuration again, and
// starts it when it does not run and start is set. A pid file of a process that
// is gone is what a server that was killed leaves behind, and is replaced.
func (p *plugin) reloadDNS(ctx context.Context, start bool) error {
	pid, err := p.dnsPID()
	switch {
	case err == nil:
		if _, err := p.run(ctx, "kill", "-HUP", strconv.Itoa(pid)); err == nil {
			return nil
		} else if !noSuchProcess(err) {
			return fmt.Errorf("signal aardvark-dns %d: %w", pid, err)
		}
	case !errors.Is(err, os.ErrNotExist):
		return err
	}
	if !start {
		return nil
	}
	return p.startDNS(ctx)
}

// startDNS runs aardvark-dns, which takes the config directory, writes its pid
// into it and returns from the parent process once the server runs.
func (p *plugin) startDNS(ctx context.Context) error {
	port, err := p.dnsPortOf()
	if err != nil {
		return err
	}
	if _, err := p.run(ctx, p.aardvark, "--config", p.dnsConfigDir(), "-p", strconv.Itoa(port), "run"); err != nil {
		return fmt.Errorf("start aardvark-dns: %w", err)
	}
	return nil
}

// dnsPID reports the process id aardvark-dns recorded.
func (p *plugin) dnsPID() (int, error) {
	data, err := os.ReadFile(p.dnsPath(aardvarkPIDFile))
	if err != nil {
		return 0, err
	}
	pid, err := strconv.Atoi(strings.TrimSpace(string(data)))
	if err != nil {
		return 0, fmt.Errorf("%s: %q is not a process id", p.dnsPath(aardvarkPIDFile), data)
	}
	return pid, nil
}

// aardvarkAvailable reports whether an aardvark-dns binary is configured and
// there, which is what podman turns DNS off for when it did not find one.
func (p *plugin) aardvarkAvailable() bool {
	if p.aardvark == "" {
		return false
	}
	_, err := os.Stat(p.aardvark)
	return err == nil
}

// dnsPortOf reports the port aardvark-dns binds, which podman passes in the
// environment when it is not the default.
func (p *plugin) dnsPortOf() (int, error) {
	if p.dnsPort > 0 {
		return p.dnsPort, nil
	}
	return dnsPortOfEnv()
}

// dnsConfigDir is the directory of the config files, below the netavark run
// directory so that it goes away with it.
func (p *plugin) dnsConfigDir() string {
	return filepath.Join(p.configDir, "aardvark-dns")
}

// dnsPath reports the path of one file of the config directory.
func (p *plugin) dnsPath(name string) string {
	return filepath.Join(p.dnsConfigDir(), name)
}

// readDNSFile reads one config file: the addresses and resolvers aardvark-dns
// binds on the first line, one container per line after it.
func (p *plugin) readDNSFile(name string) (string, []string, error) {
	data, err := os.ReadFile(p.dnsPath(name))
	if err != nil {
		return "", nil, err
	}
	lines := strings.Split(strings.TrimSuffix(string(data), "\n"), "\n")
	if len(lines) == 0 || lines[0] == "" {
		return "", nil, nil
	}
	return lines[0], lines[1:], nil
}

// writeDNSFile writes one config file, replacing the one that is there. It is
// written next to its final directory and renamed, so that aardvark-dns reads
// either the old file or the new one and never half of one.
func (p *plugin) writeDNSFile(name, header string, lines []string) error {
	directory := p.dnsConfigDir()
	if err := os.MkdirAll(directory, 0o755); err != nil {
		return err
	}
	if err := os.MkdirAll(p.configDir, 0o755); err != nil {
		return err
	}
	content := strings.Join(append([]string{header}, lines...), "\n") + "\n"
	temporary, err := os.CreateTemp(p.configDir, "aardvark-dns.*")
	if err != nil {
		return err
	}
	defer os.Remove(temporary.Name())
	if _, err := temporary.WriteString(content); err != nil {
		temporary.Close()
		return err
	}
	if err := temporary.Close(); err != nil {
		return err
	}
	return os.Rename(temporary.Name(), filepath.Join(directory, name))
}

// lockDNS serialises the writes to the config files against other invocations
// and reports what releases them again.
func (p *plugin) lockDNS() (func() error, error) {
	if err := os.MkdirAll(p.configDir, 0o755); err != nil {
		return nil, err
	}
	file, err := os.OpenFile(filepath.Join(p.configDir, dnsLockFile), os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		return nil, err
	}
	if err := syscall.Flock(int(file.Fd()), syscall.LOCK_EX); err != nil {
		file.Close()
		return nil, err
	}
	return func() error {
		defer file.Close()
		return syscall.Flock(int(file.Fd()), syscall.LOCK_UN)
	}, nil
}

// withoutContainer drops the lines of one container from a config file.
func withoutContainer(lines []string, container string) []string {
	kept := make([]string, 0, len(lines))
	for _, line := range lines {
		if id, _, _ := strings.Cut(line, " "); id == container {
			continue
		}
		kept = append(kept, line)
	}
	return kept
}

// noSuchProcess recognises the error kill reports for a process that is gone.
func noSuchProcess(err error) bool {
	return err != nil && strings.Contains(strings.ToLower(err.Error()), "no such process")
}

// dnsPortOfEnv reports the port aardvark-dns binds, which podman passes in the
// environment when it is not the default.
func dnsPortOfEnv() (int, error) {
	value, set := os.LookupEnv(dnsPortVariable)
	if !set {
		return defaultDNSPort, nil
	}
	port, err := strconv.Atoi(value)
	if err != nil || port < 1 || port > 65535 {
		return 0, fmt.Errorf("%s is %q, not a port", dnsPortVariable, value)
	}
	return port, nil
}

// serversOf reports the resolvers of one or more flags, each a comma separated
// list, which is how podman passes them.
func serversOf(values []string) []string {
	servers := []string{}
	for _, value := range values {
		for _, part := range strings.Split(value, ",") {
			if part = strings.TrimSpace(part); part != "" {
				servers = append(servers, part)
			}
		}
	}
	return servers
}
