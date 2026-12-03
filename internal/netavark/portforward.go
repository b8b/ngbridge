package netavark

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net"
	"slices"
	"strings"
)

const (
	// anchorPrefix marks the anchors of this command below the anchor point of
	// the network, so that they can be told apart from the ones the portmap
	// plugin of the CNI plugins writes there.
	anchorPrefix = "ngb_"
	// publishedAddress is the destination a mapping without a host address is
	// published on: the addresses of the host, which pf expands when the anchor
	// is loaded. `any` would also take connections that merely cross the host.
	publishedAddress = "self"
	// anchorPathSize is what pfctl takes for an anchor path, since it keeps it in
	// a pf_anchor name of 64 bytes.
	anchorPathSize = 63
)

// portAnchor reports the pf anchor the published ports of one network of one
// container live in: below the anchor point of the network, marked with the
// prefix of this command. The rest is a hash of network and container, because
// pf keeps an anchor path in 64 bytes and the id of a container alone takes 64
// of them.
func portAnchor(root, network, container string) string {
	sum := sha256.Sum256([]byte(network + "/" + container))
	return root + "/" + anchorPrefix + hex.EncodeToString(sum[:16])
}

// checkAnchor reports an anchor pfctl would refuse.
func checkAnchor(anchor string) error {
	if anchor == "" || len(anchor) > anchorPathSize || strings.ContainsAny(anchor, " \t\n") ||
		strings.HasPrefix(anchor, "/") || strings.HasSuffix(anchor, "/") {
		return fmt.Errorf("%q is not an anchor pfctl takes, it has to be a path of at most %d bytes",
			anchor, anchorPathSize)
	}
	return nil
}

// portRules reports the rules that publish the port mappings of one container
// address on its bridge: an rdr rule per port and protocol, which sends the
// connection into the jail, and two nat rules per port and protocol, which are
// what makes the published port work for the connections that pf cannot answer
// on its own.
//
// Without the first nat rule a container that connects to the published port of
// another container of the same bridge would get the answer from the container
// itself, whose address it does not expect. pf has to see the answer, and it
// only does when the source is the bridge, so the redirected traffic is
// translated again on its way out: pf applies that rule to the packet after the
// redirection, which is what the documented pf reflection setup does. The
// containers of the bridge are the ones of its network, which the rule takes
// from the interface rather than from the prefix of the address, so that it
// follows the bridge when its addresses change.
//
// The second nat rule is for the host itself, when it connects to a published
// port on its own loopback: the jail would answer an address that is its own
// there, so the source is translated to the bridge as well. pf only sees those
// connections with net.pf.filter_local set.
//
// The redirection does not pass, so the filter rules of the host still see the
// translated connection and decide whether it gets through.
func portRules(mappings []portMapping, address netAddress, bridge string) ([]string, error) {
	containerIP := bareAddress(address.IPNet)
	rules := []string{}
	for _, mapping := range mappings {
		protocols, err := protocolsOf(mapping)
		if err != nil {
			return nil, err
		}
		ports, err := portsOf(mapping)
		if err != nil {
			return nil, err
		}
		host := publishedAddress
		if named := strings.TrimSpace(mapping.HostIP); named != "" && named != "0.0.0.0" {
			parsed := net.ParseIP(named)
			if parsed == nil {
				return nil, fmt.Errorf("the host address %q of the port mapping %d is not an address",
					mapping.HostIP, mapping.HostPort)
			}
			if parsed.To4() == nil {
				// netavark skips a mapping whose host address is of the other
				// address family, and IPv6 is not implemented here.
				continue
			}
			host = parsed.To4().String()
		}
		for _, port := range ports {
			for _, protocol := range protocols {
				rules = append(rules, fmt.Sprintf(
					"rdr inet proto %s from any to %s port %d -> %s port %d",
					protocol, host, port.host, containerIP, port.container))
				if address.Gateway == "" {
					continue
				}
				for _, source := range []string{bridge + ":network", loopback} {
					rules = append(rules, fmt.Sprintf(
						"nat on %s inet proto %s from (%s) to %s port %d -> (%s)",
						bridge, protocol, source, containerIP, port.container, bridge))
				}
			}
		}
	}
	return rules, nil
}

// publishedPort is one port of a mapping, the one on the host and the one in
// the jail.
type publishedPort struct {
	host      int
	container int
}

// portsOf expands the range of a mapping into the ports it publishes, one pair
// per port as netavark does, so that pf port ranges do not have to be used.
func portsOf(mapping portMapping) ([]publishedPort, error) {
	length := mapping.Range
	if length < 1 {
		length = 1
	}
	for _, port := range []int{mapping.HostPort, mapping.ContainerPort} {
		if port < 1 {
			return nil, fmt.Errorf("the port mapping %d, %d publishes a port that is not one",
				mapping.HostPort, mapping.ContainerPort)
		}
		if port+length-1 > 65535 {
			return nil, fmt.Errorf("the port mapping %d, %d with a range of %d runs past port 65535",
				mapping.HostPort, mapping.ContainerPort, mapping.Range)
		}
	}
	ports := make([]publishedPort, 0, length)
	for i := range length {
		ports = append(ports, publishedPort{
			host:      mapping.HostPort + i,
			container: mapping.ContainerPort + i,
		})
	}
	return ports, nil
}

// protocolsOf reports the protocols of a mapping, "tcp" when it names none. sctp
// is refused: pf does not translate sctp ports, which would break multihoming.
func protocolsOf(mapping portMapping) ([]string, error) {
	named := strings.TrimSpace(mapping.Protocol)
	if named == "" {
		return []string{"tcp"}, nil
	}
	protocols := []string{}
	for _, part := range strings.Split(named, ",") {
		switch protocol := strings.ToLower(strings.TrimSpace(part)); protocol {
		case "tcp", "udp":
			if !slices.Contains(protocols, protocol) {
				protocols = append(protocols, protocol)
			}
		case "sctp":
			return nil, fmt.Errorf("the port mapping %d is sctp, which pf does not translate",
				mapping.HostPort)
		case "":
			return nil, fmt.Errorf("the port mapping %d names an empty protocol", mapping.HostPort)
		default:
			return nil, fmt.Errorf("the port mapping %d names the protocol %q, this command publishes tcp and udp",
				mapping.HostPort, protocol)
		}
	}
	return protocols, nil
}

// publishPorts loads the rules the caller put together, a comment naming the
// network and the container first, into the anchor of one network of one
// container, replacing what an earlier setup left there.
func (p *plugin) publishPorts(ctx context.Context, anchor, comment string, rules []string) error {
	input := strings.Join(append([]string{"# " + comment}, rules...), "\n") + "\n"
	if _, err := p.runInput(ctx, input, "pfctl", "-a", anchor, "-f", "-"); err != nil {
		return fmt.Errorf("publish the ports in the pf anchor %q: %w", anchor, err)
	}
	return nil
}

// clearPortAnchor takes the published ports out of pf. The anchor holds
// translation rules only, so the nat ruleset is what goes: `-F all` would also
// flush the anchor's tables, which nothing puts there and which not every kernel
// serves, failing the clear after the rules are already gone. An anchor that is
// not there is not an error either: a `pf.conf` reload flushes the anchors, and a
// teardown after it has nothing left to do.
func (p *plugin) clearPortAnchor(ctx context.Context, anchor string) error {
	if _, err := p.run(ctx, "pfctl", "-a", anchor, "-F", "nat"); err != nil && !noSuchAnchor(err) {
		return fmt.Errorf("clear the pf anchor %q: %w", anchor, err)
	}
	return nil
}

// noSuchAnchor recognises the error pfctl reports for an anchor that is not
// attached.
func noSuchAnchor(err error) bool {
	return err != nil && strings.Contains(strings.ToLower(err.Error()), "no such anchor")
}
