package netavark

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"
)

// publishedRequest is what podman sends for a container that publishes a port
// on the default network.
func publishedRequest(mappings ...portMapping) *request {
	req := testRequest()
	req.PortMappings = mappings
	return req
}

func TestSetupPublishesPorts(t *testing.T) {
	ctx := context.Background()
	plugin, sim := newTestPlugin(t)
	req := publishedRequest(portMapping{HostPort: 8080, ContainerPort: 80, Protocol: "tcp"})

	if _, err := plugin.setup(ctx, req, "jail1"); err != nil {
		t.Fatalf("setup: %v", err)
	}

	anchor := portAnchor(defaultNatAnchor, "podman", "c0ffee")
	want := []string{
		"rdr inet proto tcp from any to self port 8080 -> 10.88.0.2 port 80",
		"nat on podman0 inet proto tcp from (podman0:network) to 10.88.0.2 port 80 -> (podman0)",
		"nat on podman0 inet proto tcp from (lo0) to 10.88.0.2 port 80 -> (podman0)",
	}
	if rules := sim.Anchor(anchor); !slices.Equal(rules, want) {
		t.Errorf("anchor rules %v, want %v", rules, want)
	}
	if attached := sim.AttachedAnchors(defaultNatAnchor); !slices.Equal(attached, []string{anchor}) {
		t.Errorf("the anchors attached below %q are %v, want %q",
			defaultNatAnchor, attached, anchor)
	}
	state, exists, err := loadState(plugin.configDir, "podman", "c0ffee")
	if err != nil || !exists {
		t.Fatalf("state %+v, %v", state, err)
	}
	if state.PortAnchor != anchor {
		t.Errorf("the state does not name the anchor: %+v", state)
	}

	if err := plugin.teardown(ctx, req, "jail1"); err != nil {
		t.Fatalf("teardown: %v", err)
	}
	if rules := sim.Anchor(anchor); len(rules) != 0 {
		t.Errorf("the teardown left the rules %v", rules)
	}
	cleared := false
	for _, call := range sim.Calls() {
		if strings.HasSuffix(call, "-F nat") {
			cleared = true
		}
	}
	if !cleared {
		t.Errorf("the teardown did not clear the translation rules: %v", sim.Calls())
	}
	if err := plugin.teardown(ctx, req, "jail1"); err != nil {
		t.Errorf("a repeated teardown failed: %v", err)
	}
}

func TestSetupPublishesTheRangeAndEveryProtocol(t *testing.T) {
	ctx := context.Background()
	plugin, sim := newTestPlugin(t)
	req := publishedRequest(portMapping{
		HostPort:      8080,
		ContainerPort: 80,
		Protocol:      "tcp,udp",
		Range:         2,
	})

	if _, err := plugin.setup(ctx, req, "jail1"); err != nil {
		t.Fatalf("setup: %v", err)
	}

	want := []string{}
	for _, ports := range [][2]int{{8080, 80}, {8081, 81}} {
		for _, protocol := range []string{"tcp", "udp"} {
			want = append(want,
				fmt.Sprintf("rdr inet proto %s from any to self port %d -> 10.88.0.2 port %d",
					protocol, ports[0], ports[1]),
				fmt.Sprintf("nat on podman0 inet proto %s from (podman0:network) to 10.88.0.2 port %d -> (podman0)",
					protocol, ports[1]),
				fmt.Sprintf("nat on podman0 inet proto %s from (lo0) to 10.88.0.2 port %d -> (podman0)",
					protocol, ports[1]))
		}
	}
	if rules := sim.Anchor(portAnchor(defaultNatAnchor, "podman", "c0ffee")); !slices.Equal(rules, want) {
		t.Errorf("anchor rules %v, want %v", rules, want)
	}
}

func TestSetupPublishesOnTheNamedHostAddress(t *testing.T) {
	ctx := context.Background()
	plugin, sim := newTestPlugin(t)
	req := publishedRequest(portMapping{
		HostIP:        "192.0.2.5",
		HostPort:      8080,
		ContainerPort: 80,
	})

	if _, err := plugin.setup(ctx, req, "jail1"); err != nil {
		t.Fatalf("setup: %v", err)
	}
	want := []string{
		"rdr inet proto tcp from any to 192.0.2.5 port 8080 -> 10.88.0.2 port 80",
		"nat on podman0 inet proto tcp from (podman0:network) to 10.88.0.2 port 80 -> (podman0)",
		"nat on podman0 inet proto tcp from (lo0) to 10.88.0.2 port 80 -> (podman0)",
	}
	if rules := sim.Anchor(portAnchor(defaultNatAnchor, "podman", "c0ffee")); !slices.Equal(rules, want) {
		t.Errorf("anchor rules %v, want %v", rules, want)
	}
}

func TestSetupPublishesNothing(t *testing.T) {
	for _, test := range []struct {
		name  string
		build func(*request)
	}{
		{
			name:  "no_mapping",
			build: func(req *request) { req.PortMappings = nil },
		},
		{
			name: "internal_network",
			build: func(req *request) {
				req.PortMappings = []portMapping{{HostPort: 8080, ContainerPort: 80}}
				withNetwork(req, func(n *network) { n.Internal = true })
			},
		},
		{
			name: "IPv6_host_address",
			build: func(req *request) {
				req.PortMappings = []portMapping{{
					HostIP:        "fd00::5",
					HostPort:      8080,
					ContainerPort: 80,
				}}
			},
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			ctx := context.Background()
			plugin, sim := newTestPlugin(t)
			req := testRequest()
			test.build(req)
			if _, err := plugin.setup(ctx, req, "jail1"); err != nil {
				t.Fatalf("setup: %v", err)
			}
			if attached := sim.AttachedAnchors(defaultNatAnchor); len(attached) != 0 {
				t.Errorf("the setup published ports in %v", attached)
			}
			state, _, err := loadState(plugin.configDir, "podman", "c0ffee")
			if err != nil {
				t.Fatalf("state: %v", err)
			}
			if state.PortAnchor != "" {
				t.Errorf("the state names the anchor %q", state.PortAnchor)
			}
		})
	}
}

func TestSetupRejectsPortMappings(t *testing.T) {
	for _, test := range []struct {
		name    string
		mapping portMapping
	}{
		{name: "sctp", mapping: portMapping{HostPort: 8080, ContainerPort: 80, Protocol: "sctp"}},
		{name: "unknown_protocol", mapping: portMapping{HostPort: 8080, ContainerPort: 80, Protocol: "gre"}},
		{name: "empty_protocol_in_a_list", mapping: portMapping{HostPort: 8080, ContainerPort: 80, Protocol: "tcp,"}},
		{name: "no_host_port", mapping: portMapping{ContainerPort: 80}},
		{name: "no_container_port", mapping: portMapping{HostPort: 8080}},
		{name: "range_past_the_last_port", mapping: portMapping{HostPort: 65535, ContainerPort: 80, Range: 2}},
		{name: "bad_host_address", mapping: portMapping{HostIP: "podman0", HostPort: 8080, ContainerPort: 80}},
	} {
		t.Run(test.name, func(t *testing.T) {
			ctx := context.Background()
			plugin, sim := newTestPlugin(t)
			req := publishedRequest(test.mapping)
			if _, err := plugin.setup(ctx, req, "jail1"); err == nil {
				t.Fatal("setup published a mapping it should have refused")
			}
			if attached := sim.AttachedAnchors(defaultNatAnchor); len(attached) != 0 {
				t.Errorf("the failed setup left the anchors %v", attached)
			}
			if _, exists, err := loadState(plugin.configDir, "podman", "c0ffee"); err != nil || exists {
				t.Errorf("the failed setup left state behind: %v", err)
			}
			if ports, err := plugin.manager.Ports(ctx, "podman0"); err == nil && len(ports) != 0 {
				t.Errorf("the failed setup left the ports %v", ports)
			}
			if table := sim.Table("cni-nat"); len(table) != 0 {
				t.Errorf("the failed setup left the addresses %v in the masquerading table", table)
			}
			if routes := sim.Routes(""); len(routes) != 0 {
				t.Errorf("the failed setup left the host routes %v", routes)
			}
		})
	}
}

func TestTeardownToleratesAnAnchorThatIsGone(t *testing.T) {
	ctx := context.Background()
	plugin, sim := newTestPlugin(t)
	req := publishedRequest(portMapping{HostPort: 8080, ContainerPort: 80})

	if _, err := plugin.setup(ctx, req, "jail1"); err != nil {
		t.Fatalf("setup: %v", err)
	}
	anchor := portAnchor(defaultNatAnchor, "podman", "c0ffee")
	if _, err := sim.Run(ctx, "pfctl", "-a", anchor, "-F", "nat"); err != nil {
		t.Fatalf("flush the anchor, which is what a pf.conf reload does: %v", err)
	}
	if err := plugin.teardown(ctx, req, "jail1"); err != nil {
		t.Errorf("teardown failed on an anchor that a pf.conf reload took away: %v", err)
	}
}

func TestSetupReplacesStalePortRules(t *testing.T) {
	ctx := context.Background()
	plugin, sim := newTestPlugin(t)

	if _, err := plugin.setup(ctx, publishedRequest(portMapping{HostPort: 8080, ContainerPort: 80}), "jail1"); err != nil {
		t.Fatalf("setup: %v", err)
	}
	req := publishedRequest(portMapping{HostPort: 9090, ContainerPort: 90})
	options := req.Networks["podman"]
	options.StaticIPs = []string{"10.88.0.7"}
	req.Networks["podman"] = options
	if _, err := plugin.setup(ctx, req, "jail1"); err != nil {
		t.Fatalf("second setup: %v", err)
	}
	want := []string{
		"rdr inet proto tcp from any to self port 9090 -> 10.88.0.7 port 90",
		"nat on podman0 inet proto tcp from (podman0:network) to 10.88.0.7 port 90 -> (podman0)",
		"nat on podman0 inet proto tcp from (lo0) to 10.88.0.7 port 90 -> (podman0)",
	}
	if rules := sim.Anchor(portAnchor(defaultNatAnchor, "podman", "c0ffee")); !slices.Equal(rules, want) {
		t.Errorf("anchor rules %v, want %v", rules, want)
	}
}

func TestRequestReadsPortMappings(t *testing.T) {
	req := &request{}
	body := `{"container_id":"c0ffee","port_mappings":[` +
		`{"host_ip":"192.0.2.5","host_port":8080,"container_port":80,"protocol":"tcp","range":2}]}`
	if err := json.Unmarshal([]byte(body), req); err != nil {
		t.Fatalf("decode the request: %v", err)
	}
	want := []portMapping{{
		HostIP:        "192.0.2.5",
		HostPort:      8080,
		ContainerPort: 80,
		Protocol:      "tcp",
		Range:         2,
	}}
	if !slices.Equal(req.PortMappings, want) {
		t.Errorf("port mappings %+v, want %+v", req.PortMappings, want)
	}
}

func TestSetupPublishesBelowTheAnchorOfTheNetwork(t *testing.T) {
	ctx := context.Background()
	plugin, sim := newTestPlugin(t)
	req := publishedRequest(portMapping{HostPort: 8080, ContainerPort: 80})
	withNetwork(req, func(n *network) { n.Options = map[string]string{natAnchorOption: "test-rdr"} })

	if _, err := plugin.setup(ctx, req, "jail1"); err != nil {
		t.Fatalf("setup: %v", err)
	}
	anchor := portAnchor("test-rdr", "podman", "c0ffee")
	if rules := sim.Anchor(anchor); len(rules) == 0 {
		t.Errorf("the network's anchor holds no rules: %v", sim.AttachedAnchors("test-rdr"))
	}
	if attached := sim.AttachedAnchors("test-rdr"); !slices.Equal(attached, []string{anchor}) {
		t.Errorf("the anchors below test-rdr are %v, want %q", attached, anchor)
	}
	if attached := sim.AttachedAnchors(defaultNatAnchor); len(attached) != 0 {
		t.Errorf("the default anchor point was used as well: %v", attached)
	}
}

func TestSetupPublishesNoPortsWithoutAnAnchor(t *testing.T) {
	ctx := context.Background()
	plugin, sim := newTestPlugin(t)
	req := publishedRequest(portMapping{HostPort: 8080, ContainerPort: 80})
	withNetwork(req, func(n *network) { n.Options = map[string]string{natAnchorOption: ""} })

	if _, err := plugin.setup(ctx, req, "jail1"); err != nil {
		t.Fatalf("setup: %v", err)
	}
	if attached := sim.AttachedAnchors(defaultNatAnchor); len(attached) != 0 {
		t.Errorf("the setup published ports in %v", attached)
	}
	state, _, err := loadState(plugin.configDir, "podman", "c0ffee")
	if err != nil {
		t.Fatalf("state: %v", err)
	}
	if state.PortAnchor != "" {
		t.Errorf("the state names the anchor %q", state.PortAnchor)
	}
}

func TestSetupRejectsAnAnchorPFctlWouldNotTake(t *testing.T) {
	ctx := context.Background()
	plugin, sim := newTestPlugin(t)
	req := publishedRequest(portMapping{HostPort: 8080, ContainerPort: 80})
	withNetwork(req, func(n *network) {
		n.Options = map[string]string{natAnchorOption: strings.Repeat("a", anchorPathSize)}
	})

	if _, err := plugin.setup(ctx, req, "jail1"); err == nil {
		t.Fatal("setup accepted an anchor pfctl cannot take")
	}
	if attached := sim.AttachedAnchors(defaultNatAnchor); len(attached) != 0 {
		t.Errorf("the failed setup left the anchors %v", attached)
	}
	if _, exists, err := loadState(plugin.configDir, "podman", "c0ffee"); err != nil || exists {
		t.Errorf("the failed setup left state behind: %v", err)
	}
	if ports, err := plugin.manager.Ports(ctx, "podman0"); err == nil && len(ports) != 0 {
		t.Errorf("the failed setup left the ports %v", ports)
	}
}
