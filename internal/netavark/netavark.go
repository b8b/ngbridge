package netavark

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"net"
	"slices"
	"strconv"
	"strings"

	"github.com/b8b/libjail/ngbridge/internal/bridge"
	"github.com/b8b/libjail/ngbridge/internal/cbpf"
	"github.com/b8b/libjail/ngbridge/internal/guard"
	"github.com/b8b/libjail/ngbridge/internal/ngctl"
)

const (
	// bridgeDriver is the only network driver this command implements.
	bridgeDriver = "bridge"
	// natTableOption is the network option that names the pf table the addresses
	// of the containers are entered in, which is what a masquerading rule on the
	// host matches against. An empty value turns masquerading off.
	natTableOption = "nat_table"
	// defaultNatTable is the table a masqueraded network uses when it names
	// none, which is the one the CNI plugin fills as well.
	defaultNatTable = "cni-nat"
	// natAnchorOption is the network option that names the pf anchor point the
	// published ports are attached to, which `pf.conf` has to evaluate for
	// redirections and translations. An empty value publishes no ports.
	natAnchorOption = "nat_anchor"
	// defaultNatAnchor is the anchor point a network uses when it names none,
	// which is the one the portmap plugin of the CNI plugins writes to as well.
	defaultNatAnchor = "cni-rdr"
	// mtuOption is the network option that overrides the MTU of the container
	// interfaces.
	mtuOption = "mtu"
	// loopback is the name of the loopback interface inside a jail.
	loopback = "lo0"
	// defaultConfigDir is the netavark run directory podman uses on FreeBSD,
	// which the state is kept below when it does not name one with --config.
	defaultConfigDir = "/var/run/containers/networks"
)

// plugin connects jails to netgraph bridges, the way netavark's bridge driver
// connects network namespaces to bridges on Linux.
type plugin struct {
	// manager drives netgraph and ifconfig.
	manager *bridge.Manager
	// configDir is the netavark run directory.
	configDir string
	// aardvark is the path of the aardvark-dns binary podman named, which is
	// defaultAardvarkBinary when it named none and empty when it has no binary to
	// serve names with.
	aardvark string
	// dnsPort is the port aardvark-dns binds, defaultDNSPort when it is zero.
	dnsPort int
}

// newPlugin returns a plugin that drives manager and keeps its state in
// configDir. A nil manager runs ngctl and ifconfig as child processes, an empty
// configDir uses defaultConfigDir.
func newPlugin(manager *bridge.Manager, configDir string) *plugin {
	if manager == nil {
		manager = bridge.New(&ngctl.Ngctl{})
	}
	if configDir == "" {
		configDir = defaultConfigDir
	}
	return &plugin{manager: manager, configDir: configDir, aardvark: defaultAardvarkBinary}
}

// setup connects the container to every network of the request and reports the
// interfaces it got, one block per network. When a network fails, the networks
// that were set up before it are torn down again, so that a failed invocation
// does not leave ports behind.
func (p *plugin) setup(ctx context.Context, req *request, namespace string) (map[string]statusBlock, error) {
	if len(req.Networks) == 0 {
		return nil, errors.New("the request names no network to set up")
	}
	if err := p.setUpLoopback(ctx, namespace); err != nil {
		return nil, err
	}
	names := slices.Sorted(maps.Keys(req.Networks))
	status := make(map[string]statusBlock, len(names))
	done := make([]State, 0, len(names))
	for index, name := range names {
		block, state, err := p.setupNetwork(ctx, req, name, req.Networks[name], namespace, index)
		if err != nil {
			for _, previous := range done {
				_ = p.teardownState(ctx, previous)
			}
			return nil, err
		}
		done = append(done, state)
		status[name] = block
	}
	if err := p.publishDNS(ctx, dnsEntriesOf(req, done)); err != nil {
		for _, previous := range done {
			_ = p.teardownState(ctx, previous)
		}
		return nil, err
	}
	return status, nil
}

// teardown removes the port of every network of the request, which succeeds
// when there is nothing left to remove. The jail itself is not touched: podman
// tears it down after the network.
func (p *plugin) teardown(ctx context.Context, req *request, namespace string) error {
	names := slices.Sorted(maps.Keys(req.Networks))
	errs := []error{}
	// The names are taken out before the interfaces are, which is what
	// aardvark-dns serves them from.
	if err := p.withdrawDNS(ctx, dnsRemovalsOf(req)); err != nil {
		errs = append(errs, err)
	}
	for _, name := range names {
		state, exists, err := loadState(p.configDir, name, req.ContainerID)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		if !exists {
			continue
		}
		if err := p.teardownState(ctx, state); err != nil {
			errs = append(errs, fmt.Errorf("network %q: %w", name, err))
		}
	}
	return errors.Join(errs...)
}

// setUpLoopback gives the jail the loopback address it needs. A vnet jail brings
// lo0 with it, but without an address, and nothing else in this path configures
// it: netavark on Linux only has to bring the loopback up, because the kernel
// puts 127.0.0.1/8 on it, while FreeBSD needs the address as well. It has to
// carry the prefix, or the jail ends up with 127.0.0.1 only and nothing else in
// 127.0.0.0/8 is reachable.
func (p *plugin) setUpLoopback(ctx context.Context, namespace string) error {
	if _, err := p.manager.RunIfconfig(ctx, "-j", namespace, loopback, "inet", "127.0.0.1/8", "alias"); err != nil && !alreadyThere(err) {
		return fmt.Errorf("set the loopback address of jail %q: %w", namespace, err)
	}
	if _, err := p.manager.RunIfconfig(ctx, "-j", namespace, loopback, "up"); err != nil && !alreadyThere(err) {
		return fmt.Errorf("bring the loopback of jail %q up: %w", namespace, err)
	}
	return nil
}

// setupNetwork connects the container to one network.
func (p *plugin) setupNetwork(ctx context.Context, req *request, name string, options perNetworkOptions, namespace string, index int) (statusBlock, State, error) {
	network, ok := req.NetworkInfo[name]
	if !ok {
		return statusBlock{}, State{}, fmt.Errorf("no definition for network %q", name)
	}
	if network.Driver != "" && network.Driver != bridgeDriver {
		return statusBlock{}, State{}, fmt.Errorf("network %q uses the %q driver, this command implements %q",
			name, network.Driver, bridgeDriver)
	}
	if namespace == "" {
		return statusBlock{}, State{}, fmt.Errorf("network %q: no jail to set the network up in", name)
	}
	bridgeName := network.NetworkInterface
	if bridgeName == "" {
		return statusBlock{}, State{}, fmt.Errorf("network %q names no interface to bridge to", name)
	}
	ifName := options.InterfaceName
	if ifName == "" {
		ifName = "eth" + strconv.Itoa(index)
	}
	addresses, err := addressesOf(network.Subnets, options.StaticIPs)
	if err != nil {
		return statusBlock{}, State{}, fmt.Errorf("network %q: %w", name, err)
	}
	mac := options.StaticMAC
	if mac == "" {
		mac = derivedMAC(name, req.ContainerID)
	}
	// The ports are published on the first address, like netavark publishes them
	// on the one address a network gives a container. They are built before
	// anything is touched, so that a mapping this command refuses does not leave
	// a port and an address in the masquerading table behind.
	anchor := ""
	rules := []string{}
	if !network.Internal && len(req.PortMappings) > 0 {
		if root := natAnchorOf(network); root != "" {
			anchor = portAnchor(root, name, req.ContainerID)
			if err := checkAnchor(anchor); err != nil {
				return statusBlock{}, State{}, fmt.Errorf("network %q: %w", name, err)
			}
			if rules, err = portRules(req.PortMappings, addresses[0], bridgeName); err != nil {
				return statusBlock{}, State{}, fmt.Errorf("network %q: %w", name, err)
			}
		}
	}
	// A port left behind by an earlier invocation is removed first, which is
	// what a container that was started twice without a teardown in between
	// leaves.
	if stale, exists, err := loadState(p.configDir, name, req.ContainerID); err != nil {
		return statusBlock{}, State{}, err
	} else if exists {
		_ = p.teardownState(ctx, stale)
	}
	if err := p.ensureBridge(ctx, bridgeName, network.Subnets); err != nil {
		return statusBlock{}, State{}, err
	}
	port, err := p.manager.CreatePort(ctx, bridgeName, 0)
	if err != nil {
		return statusBlock{}, State{}, fmt.Errorf("create a port on bridge %q: %w", bridgeName, err)
	}
	state := State{
		Network:   name,
		Container: req.ContainerID,
		IfName:    ifName,
		Bridge:    bridgeName,
		Port:      port.Number(),
		Device:    port.Interface,
		MAC:       mac,
		Addresses: addresses,
		NatTable:  natTableOf(network),
	}
	if state.Device == "" {
		state.Device = port.Name
	}
	mtu, err := mtuOf(network)
	if err != nil {
		_ = p.manager.DestroyPort(ctx, bridgeName, state.Port)
		return statusBlock{}, State{}, fmt.Errorf("network %q: %w", name, err)
	}
	if mtu == 0 {
		mtu = p.manager.InterfaceMTU(ctx, bridgeName)
	}
	if err := p.configurePort(ctx, namespace, state, network.Routes, mtu); err != nil {
		_ = p.manager.DestroyPort(ctx, bridgeName, state.Port)
		return statusBlock{}, State{}, err
	}
	if len(rules) > 0 {
		state.PortAnchor = anchor
		comment := fmt.Sprintf("network %s, container %s", name, req.ContainerID)
		if err := p.publishPorts(ctx, state.PortAnchor, comment, rules); err != nil {
			_ = p.teardownState(ctx, state)
			return statusBlock{}, State{}, err
		}
	}
	if err := saveState(p.configDir, state); err != nil {
		_ = p.teardownState(ctx, state)
		return statusBlock{}, State{}, fmt.Errorf("save the state of %s: %w", ifName, err)
	}
	block := statusBlock{Interfaces: map[string]netInterface{ifName: {Subnets: addresses, MacAddress: mac}}}
	// A network that serves names resolves through aardvark-dns, which listens
	// on its gateways. Without the binary there is no resolver to name, and a
	// container that was given one would not resolve anything, so podman keeps
	// the resolvers of the host.
	if network.DNSEnabled && p.aardvarkAvailable() {
		if gateways := gatewayAddresses(network.Subnets); len(gateways) > 0 {
			block.DNSServerIPs = gateways
			block.DNSSearchDomains = []string{dnsSearchDomain}
		}
	} else if !network.DNSEnabled && len(req.DNSServers) > 0 {
		block.DNSServerIPs = req.DNSServers
	}
	return block, state, nil
}

// ensureBridge creates the bridge when it does not exist yet and puts the
// gateways of its subnets on it, because the containers cannot route without
// them.
func (p *plugin) ensureBridge(ctx context.Context, name string, subnets []subnet) error {
	exists, err := p.manager.Exists(ctx, name)
	if err != nil {
		return fmt.Errorf("look at bridge %q: %w", name, err)
	}
	if !exists {
		if _, err := p.manager.Create(ctx, name, "", true); err != nil && !errors.Is(err, bridge.ErrExists) {
			return fmt.Errorf("create bridge %q: %w", name, err)
		}
	}
	if _, err := p.manager.Get(ctx, name); err != nil {
		return err
	}
	for _, subnet := range subnets {
		if subnet.Gateway == "" {
			continue
		}
		_, network, err := net.ParseCIDR(subnet.Subnet)
		if err != nil {
			return fmt.Errorf("subnet %q: %w", subnet.Subnet, err)
		}
		ones, _ := network.Mask.Size()
		wanted := fmt.Sprintf("%s/%d", subnet.Gateway, ones)
		status, err := p.manager.RunIfconfig(ctx, name)
		if err == nil && hasAddress(status, subnet.Gateway) {
			continue
		}
		if _, err := p.manager.RunIfconfig(ctx, name, "inet", wanted); err != nil && !alreadyThere(err) {
			return fmt.Errorf("put the gateway %s on bridge %q: %w", wanted, name, err)
		}
	}
	return nil
}

// configurePort gives the port its address, moves it into the jail and sets the
// interface and the routes up there.
func (p *plugin) configurePort(ctx context.Context, namespace string, state State, routes []route, mtu int) error {
	if _, err := p.manager.RunIfconfig(ctx, state.Device, "ether", state.MAC); err != nil {
		return fmt.Errorf("set the address of %s: %w", state.Device, err)
	}
	if err := p.filterPort(ctx, state); err != nil {
		return err
	}
	if _, err := p.manager.RunIfconfig(ctx, state.Device, "vnet", namespace); err != nil {
		return fmt.Errorf("move %s into jail %q: %w", state.Device, namespace, err)
	}
	configure := []string{"-j", namespace, state.Device}
	if state.IfName != state.Device {
		configure = append(configure, "name", state.IfName)
	}
	if mtu > 0 {
		configure = append(configure, "mtu", strconv.Itoa(mtu))
	}
	configure = append(configure, "up")
	if _, err := p.manager.RunIfconfig(ctx, configure...); err != nil {
		return fmt.Errorf("configure %s in jail %q: %w", state.IfName, namespace, err)
	}
	for _, address := range state.Addresses {
		if _, err := p.manager.RunIfconfig(ctx, "-j", namespace, state.IfName, "inet", address.IPNet, "alias"); err != nil && !alreadyThere(err) {
			return fmt.Errorf("set the address %s of %s in jail %q: %w", address.IPNet, state.IfName, namespace, err)
		}
		// The address pools of the networks on this host are not coordinated, so
		// two bridges can carry the same subnet and the connected routes of both
		// would answer for the same addresses. A host route says which bridge a
		// container is behind, and being more specific it wins over them.
		if _, err := p.run(ctx, "route", "add", "-host", bareAddress(address.IPNet), "-interface", state.Bridge); err != nil && !alreadyThere(err) {
			return fmt.Errorf("route %s over bridge %q: %w", bareAddress(address.IPNet), state.Bridge, err)
		}
	}
	for _, wanted := range routesOf(state.Addresses, routes) {
		if err := p.addRoute(ctx, namespace, state.IfName, wanted.destination, wanted.gateway); err != nil {
			return err
		}
	}
	if state.NatTable == "" {
		return nil
	}
	for _, address := range state.Addresses {
		if _, err := p.run(ctx, "pfctl", "-t", state.NatTable, "-T", "add", bareAddress(address.IPNet)); err != nil {
			return fmt.Errorf("add %s to the pf table %q: %w", bareAddress(address.IPNet), state.NatTable, err)
		}
	}
	return nil
}

// filterPort stops the container from sending with a MAC or an address that is
// not its own, and everything but the traffic meant for it from reaching it.
func (p *plugin) filterPort(ctx context.Context, state State) error {
	rule := guard.Rule{
		JailMAC:   state.MAC,
		BridgeMAC: p.bridgeMAC(ctx, state.Bridge),
		Addresses: guardAddresses(state.Addresses),
	}
	in, err := cbpf.Parse(rule.In())
	if err != nil {
		return fmt.Errorf("incoming filter: %w", err)
	}
	out, err := cbpf.Parse(rule.Out())
	if err != nil {
		return fmt.Errorf("outgoing filter: %w", err)
	}
	if _, err := p.manager.SetFilter(ctx, state.Bridge, state.Port, in, out); err != nil {
		return fmt.Errorf("filter port %s of bridge %q: %w", state.Port, state.Bridge, err)
	}
	return nil
}

// bridgeMAC reports the address of the bridge interface, empty when it cannot be
// read, which leaves the filter unpinned at that end.
func (p *plugin) bridgeMAC(ctx context.Context, name string) string {
	status, err := p.manager.RunIfconfig(ctx, name)
	if err != nil {
		return ""
	}
	fields := strings.Fields(status)
	for i := 0; i+1 < len(fields); i++ {
		if fields[i] != "ether" {
			continue
		}
		if address, err := net.ParseMAC(fields[i+1]); err == nil {
			return address.String()
		}
	}
	return ""
}

// guardAddresses reports the addresses of a container the way the filters want
// them.
func guardAddresses(addresses []netAddress) []guard.Address {
	guarded := make([]guard.Address, 0, len(addresses))
	for _, address := range addresses {
		guarded = append(guarded, guard.Address{
			Address: bareAddress(address.IPNet),
			Gateway: address.Gateway,
		})
	}
	return guarded
}

// teardownState removes the port of one network of one container, takes its
// published ports out of pf and its addresses out of the masquerading table,
// and forgets the state.
func (p *plugin) teardownState(ctx context.Context, state State) error {
	errs := []error{}
	if state.PortAnchor != "" {
		if err := p.clearPortAnchor(ctx, state.PortAnchor); err != nil {
			errs = append(errs, err)
		}
	}
	for _, address := range state.Addresses {
		if _, err := p.run(ctx, "route", "delete", "-host", bareAddress(address.IPNet)); err != nil && !alreadyThere(err) {
			errs = append(errs, fmt.Errorf("remove the route to %s: %w", bareAddress(address.IPNet), err))
		}
	}
	if state.NatTable != "" {
		for _, address := range state.Addresses {
			if _, err := p.run(ctx, "pfctl", "-t", state.NatTable, "-T", "delete", bareAddress(address.IPNet)); err != nil && !alreadyThere(err) {
				errs = append(errs, fmt.Errorf("remove %s from the pf table %q: %w", bareAddress(address.IPNet), state.NatTable, err))
			}
		}
	}
	if err := p.manager.DestroyPort(ctx, state.Bridge, state.Port); err != nil && !errors.Is(err, bridge.ErrNotFound) {
		errs = append(errs, fmt.Errorf("remove the port %s of bridge %q: %w", state.Port, state.Bridge, err))
	}
	if err := removeState(p.configDir, state.Network, state.Container); err != nil {
		errs = append(errs, err)
	}
	return errors.Join(errs...)
}

// wantedRoute is one route a container gets.
type wantedRoute struct {
	destination string
	gateway     string
}

// routesOf collects the routes a container gets from the gateways of its
// addresses and from the routes of the network, dropping duplicates.
func routesOf(addresses []netAddress, routes []route) []wantedRoute {
	wanted := []wantedRoute{}
	seen := map[wantedRoute]bool{}
	add := func(destination, gateway string) {
		route := wantedRoute{destination: destination, gateway: gateway}
		if seen[route] {
			return
		}
		seen[route] = true
		wanted = append(wanted, route)
	}
	for _, address := range addresses {
		if address.Gateway != "" {
			add("0.0.0.0/0", address.Gateway)
		}
	}
	for _, route := range routes {
		add(route.Destination, route.Gateway)
	}
	return wanted
}

// addRoute makes one route of a container authoritative: a route that is
// already there is changed instead of added, since a container whose loopback
// carries a default route starts with one that this command has to replace.
func (p *plugin) addRoute(ctx context.Context, namespace, ifName, destination, gateway string) error {
	args := []string{"-j", namespace, "add", "-4"}
	if isDefaultRoute(destination) {
		args = append(args, "default")
	} else {
		args = append(args, "-net", destination)
	}
	if gateway != "" {
		args = append(args, gateway)
	} else {
		args = append(args, "-interface", ifName)
	}
	if _, err := p.run(ctx, "route", args...); err == nil {
		return nil
	} else if !alreadyThere(err) {
		return fmt.Errorf("add the route %q in jail %q: %w", strings.Join(args[3:], " "), namespace, err)
	}
	args[2] = "change"
	if _, err := p.run(ctx, "route", args...); err != nil && !alreadyThere(err) {
		return fmt.Errorf("change the route %q in jail %q: %w", strings.Join(args[3:], " "), namespace, err)
	}
	return nil
}

// isDefaultRoute reports whether destination names the route every other route
// falls back to.
func isDefaultRoute(destination string) bool {
	switch destination {
	case "", "default", "0.0.0.0/0", "0/0":
		return true
	}
	return false
}

// addressesOf matches the addresses podman allocated with the subnets of the
// network, which is what the container gets on its interface.
func addressesOf(subnets []subnet, ips []string) ([]netAddress, error) {
	parsed := make([]net.IP, 0, len(ips))
	for _, ip := range ips {
		address := net.ParseIP(ip)
		if address == nil {
			return nil, fmt.Errorf("%q is not an address", ip)
		}
		if address.To4() == nil {
			return nil, fmt.Errorf("address %q: IPv6 is not implemented", ip)
		}
		parsed = append(parsed, address)
	}
	addresses := []netAddress{}
	for _, subnet := range subnets {
		_, network, err := net.ParseCIDR(subnet.Subnet)
		if err != nil {
			return nil, fmt.Errorf("subnet %q: %w", subnet.Subnet, err)
		}
		if network.IP.To4() == nil {
			continue
		}
		ones, _ := network.Mask.Size()
		for _, address := range parsed {
			if !network.Contains(address) {
				continue
			}
			addresses = append(addresses, netAddress{
				IPNet:   fmt.Sprintf("%s/%d", address, ones),
				Gateway: subnet.Gateway,
			})
		}
	}
	if len(addresses) == 0 {
		return nil, errors.New("no IPv4 address of the container is in a subnet of the network")
	}
	return addresses, nil
}

// natTableOf reports the pf table the addresses of a network's containers are
// entered in, empty when they are not masqueraded. A network that names a table
// uses that one, an internal network and a network that names the empty table
// are not masqueraded, and everything else uses defaultNatTable.
func natTableOf(network network) string {
	if table, named := network.Options[natTableOption]; named {
		return table
	}
	if network.Internal {
		return ""
	}
	return defaultNatTable
}

// natAnchorOf reports the anchor point the published ports of a network are
// attached to, empty when it publishes none. A network that names an anchor
// point uses that one, a network that names the empty one publishes nothing, and
// everything else uses defaultNatAnchor.
func natAnchorOf(network network) string {
	if anchor, named := network.Options[natAnchorOption]; named {
		return anchor
	}
	return defaultNatAnchor
}

// mtuOf reports the MTU a network asks for, zero when it asks for none.
func mtuOf(network network) (int, error) {
	value := network.Options[mtuOption]
	if value == "" {
		return 0, nil
	}
	mtu, err := strconv.Atoi(value)
	if err != nil || mtu <= 0 {
		return 0, fmt.Errorf("option %q is %q, not an MTU", mtuOption, value)
	}
	return mtu, nil
}

// bareAddress reports an address without the prefix length it is written with.
func bareAddress(value string) string {
	address, _, _ := strings.Cut(value, "/")
	return address
}

// hasAddress reports whether ifconfig output names address.
func hasAddress(status, address string) bool {
	fields := strings.Fields(status)
	for i := 0; i+1 < len(fields); i++ {
		if fields[i] != "inet" {
			continue
		}
		if bareAddress(fields[i+1]) == address {
			return true
		}
	}
	return false
}

// alreadyThere recognises the errors ifconfig, route and pfctl report for
// something that is already in the state a command wanted to put it in.
func alreadyThere(err error) bool {
	message := strings.ToLower(err.Error())
	for _, marker := range []string{"exist", "already", "file exists"} {
		if strings.Contains(message, marker) {
			return true
		}
	}
	return false
}

// run executes a command through the same runner the netgraph commands go
// through.
func (p *plugin) run(ctx context.Context, name string, args ...string) (string, error) {
	out, err := p.runner().Run(ctx, name, args...)
	return string(out), err
}

// runInput executes a command through the same runner with text on its
// standard input, which is how pfctl reads a ruleset.
func (p *plugin) runInput(ctx context.Context, stdin, name string, args ...string) (string, error) {
	out, err := p.runner().RunInput(ctx, stdin, name, args...)
	return string(out), err
}

// runner reports what executes the commands.
func (p *plugin) runner() ngctl.Runner {
	if p.manager.Ng.Runner == nil {
		return ngctl.ExecRunner{}
	}
	return p.manager.Ng.Runner
}
