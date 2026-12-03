package netavark

import (
	"context"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/b8b/libjail/ngbridge/internal/ngsim"
)

// dnsTestPlugin returns a plugin that serves names through the simulated
// aardvark-dns, standing in for its binary with a file that exists.
func dnsTestPlugin(t *testing.T) (*plugin, *ngsim.Netgraph) {
	t.Helper()
	plugin, sim := newTestPlugin(t)
	plugin.aardvark = filepath.Join(t.TempDir(), "aardvark-dns")
	if err := os.WriteFile(plugin.aardvark, nil, 0o755); err != nil {
		t.Fatalf("write the aardvark-dns binary: %v", err)
	}
	plugin.dnsPort = 53
	return plugin, sim
}

// dnsRequest is what podman sends for a container on a network that serves
// names, with the aliases the network gives it.
func dnsRequest() *request {
	req := testRequest()
	req.ContainerName = "web"
	options := req.Networks["podman"]
	options.Aliases = []string{"www", "www.example"}
	req.Networks["podman"] = options
	withNetwork(req, func(n *network) { n.DNSEnabled = true })
	return req
}

// dnsFile reports the content of one config file of the aardvark-dns directory.
func dnsFile(t *testing.T, plugin *plugin, name string) string {
	t.Helper()
	data, err := os.ReadFile(plugin.dnsPath(name))
	if err != nil {
		return ""
	}
	return string(data)
}

// callsOf reports the invocations of the simulation that name binary.
func callsOf(sim *ngsim.Netgraph, binary string) []string {
	calls := []string{}
	for _, call := range sim.Calls() {
		fields := strings.Fields(call)
		if len(fields) > 0 && filepath.Base(fields[0]) == binary {
			calls = append(calls, call)
		}
	}
	return calls
}

func TestSetupServesNames(t *testing.T) {
	ctx := context.Background()
	plugin, sim := dnsTestPlugin(t)
	req := dnsRequest()

	status, err := plugin.setup(ctx, req, "jail1")
	if err != nil {
		t.Fatalf("setup: %v", err)
	}

	block := status["podman"]
	if !slices.Equal(block.DNSServerIPs, []string{"10.88.0.1"}) {
		t.Errorf("dns servers %v, want the gateway of the network", block.DNSServerIPs)
	}
	if !slices.Equal(block.DNSSearchDomains, []string{"dns.podman"}) {
		t.Errorf("search domains %v, want dns.podman", block.DNSSearchDomains)
	}

	want := "10.88.0.1\nc0ffee 10.88.0.2  web,www,www.example\n"
	if content := dnsFile(t, plugin, "podman"); content != want {
		t.Errorf("config file %q, want %q", content, want)
	}
	if started := callsOf(sim, "aardvark-dns"); len(started) != 1 {
		t.Errorf("aardvark-dns was started %v, want once", started)
	}
	if pid, err := plugin.dnsPID(); err != nil || pid != sim.AardvarkPID() {
		t.Errorf("pid %d, %v, want the one the server wrote", pid, err)
	}

	if err := plugin.teardown(ctx, req, "jail1"); err != nil {
		t.Fatalf("teardown: %v", err)
	}
	if content := dnsFile(t, plugin, "podman"); content != "" {
		t.Errorf("the teardown left the config file %q", content)
	}
	if signals := callsOf(sim, "kill"); len(signals) != 1 {
		t.Errorf("the teardown sent %v, want one SIGHUP", signals)
	}
}

func TestSetupServesNamesOfManyContainers(t *testing.T) {
	ctx := context.Background()
	plugin, sim := dnsTestPlugin(t)

	if _, err := plugin.setup(ctx, dnsRequest(), "jail1"); err != nil {
		t.Fatalf("setup: %v", err)
	}
	second := dnsRequest()
	second.ContainerID = "beef"
	second.ContainerName = "api"
	options := second.Networks["podman"]
	options.StaticIPs = []string{"10.88.0.3"}
	options.Aliases = nil
	second.Networks["podman"] = options
	if _, err := plugin.setup(ctx, second, "jail2"); err != nil {
		t.Fatalf("second setup: %v", err)
	}

	want := "10.88.0.1\n" +
		"c0ffee 10.88.0.2  web,www,www.example\n" +
		"beef 10.88.0.3  api\n"
	if content := dnsFile(t, plugin, "podman"); content != want {
		t.Errorf("config file %q, want %q", content, want)
	}
	if started := callsOf(sim, "aardvark-dns"); len(started) != 1 {
		t.Errorf("aardvark-dns was started %v, want only for the first container", started)
	}
	if signals := callsOf(sim, "kill"); len(signals) != 1 {
		t.Errorf("the second setup sent %v, want one SIGHUP", signals)
	}
}

func TestSetupReplacesTheEntryOfAContainer(t *testing.T) {
	ctx := context.Background()
	plugin, _ := dnsTestPlugin(t)

	if _, err := plugin.setup(ctx, dnsRequest(), "jail1"); err != nil {
		t.Fatalf("setup: %v", err)
	}
	req := dnsRequest()
	req.ContainerName = "web2"
	if _, err := plugin.setup(ctx, req, "jail1"); err != nil {
		t.Fatalf("second setup: %v", err)
	}
	want := "10.88.0.1\nc0ffee 10.88.0.2  web2,www,www.example\n"
	if content := dnsFile(t, plugin, "podman"); content != want {
		t.Errorf("config file %q, want one line per container, %q", content, want)
	}
}

func TestSetupServesNamesOnlyForInternalNetworksWithASuffix(t *testing.T) {
	ctx := context.Background()
	plugin, _ := dnsTestPlugin(t)
	req := dnsRequest()
	withNetwork(req, func(n *network) { n.Internal = true })

	if _, err := plugin.setup(ctx, req, "jail1"); err != nil {
		t.Fatalf("setup: %v", err)
	}
	if content := dnsFile(t, plugin, "podman"); content != "" {
		t.Errorf("an internal network wrote the config file %q", content)
	}
	want := "10.88.0.1\nc0ffee 10.88.0.2  web,www,www.example\n"
	if content := dnsFile(t, plugin, "podman"+internalNetworkSuffix); content != want {
		t.Errorf("config file %q, want %q", content, want)
	}
}

func TestSetupServesNoNames(t *testing.T) {
	for _, test := range []struct {
		name  string
		build func(*plugin, *request)
	}{
		{
			name:  "no_binary",
			build: func(plugin *plugin, req *request) { plugin.aardvark = "" },
		},
		{
			name: "no_gateway",
			build: func(_ *plugin, req *request) {
				withNetwork(req, func(n *network) { n.Subnets[0].Gateway = "" })
			},
		},
		{
			name: "no_dns",
			build: func(_ *plugin, req *request) {
				withNetwork(req, func(n *network) { n.DNSEnabled = false })
			},
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			ctx := context.Background()
			plugin, sim := dnsTestPlugin(t)
			req := dnsRequest()
			test.build(plugin, req)
			status, err := plugin.setup(ctx, req, "jail1")
			if err != nil {
				t.Fatalf("setup: %v", err)
			}
			if resolved := status["podman"].DNSServerIPs; len(resolved) != 0 {
				t.Errorf("the status names the resolvers %v", resolved)
			}
			if content := dnsFile(t, plugin, "podman"); content != "" {
				t.Errorf("the setup wrote the config file %q", content)
			}
			if started := callsOf(sim, "aardvark-dns"); len(started) != 0 {
				t.Errorf("aardvark-dns was started %v", started)
			}
		})
	}
}

func TestSetupReportsTheResolversOfANetworkWithoutNames(t *testing.T) {
	ctx := context.Background()
	plugin, _ := dnsTestPlugin(t)
	req := testRequest()
	req.DNSServers = []string{"1.1.1.1", "8.8.8.8"}

	status, err := plugin.setup(ctx, req, "jail1")
	if err != nil {
		t.Fatalf("setup: %v", err)
	}
	if !slices.Equal(status["podman"].DNSServerIPs, req.DNSServers) {
		t.Errorf("dns servers %v, want the ones of the request", status["podman"].DNSServerIPs)
	}
	if content := dnsFile(t, plugin, "podman"); content != "" {
		t.Errorf("the setup wrote the config file %q", content)
	}
}

func TestSetupSkipsNamesAardvarkCannotCarry(t *testing.T) {
	ctx := context.Background()
	plugin, _ := dnsTestPlugin(t)
	req := dnsRequest()
	req.ContainerName = "web server"
	options := req.Networks["podman"]
	options.Aliases = []string{"www,example"}
	req.Networks["podman"] = options

	if _, err := plugin.setup(ctx, req, "jail1"); err != nil {
		t.Fatalf("setup: %v", err)
	}
	if content := dnsFile(t, plugin, "podman"); content != "" {
		t.Errorf("a container without a usable name wrote the config file %q", content)
	}

	options.Aliases = []string{"www"}
	req.Networks["podman"] = options
	if _, err := plugin.setup(ctx, req, "jail1"); err != nil {
		t.Fatalf("second setup: %v", err)
	}
	want := "10.88.0.1\nc0ffee 10.88.0.2  www\n"
	if content := dnsFile(t, plugin, "podman"); content != want {
		t.Errorf("config file %q, want %q", content, want)
	}
}

func TestSetupFailsWhenAardvarkCannotStart(t *testing.T) {
	ctx := context.Background()
	plugin, sim := dnsTestPlugin(t)
	plugin.aardvark = filepath.Join(t.TempDir(), "aardvark-dns-broken")
	if err := os.WriteFile(plugin.aardvark, nil, 0o755); err != nil {
		t.Fatalf("write the binary: %v", err)
	}

	if _, err := plugin.setup(ctx, dnsRequest(), "jail1"); err == nil {
		t.Fatal("setup succeeded with a server that cannot start")
	}
	if content := dnsFile(t, plugin, "podman"); content != "" {
		t.Errorf("the failed setup left the config file %q", content)
	}
	if _, exists, err := loadState(plugin.configDir, "podman", "c0ffee"); err != nil || exists {
		t.Errorf("the failed setup left state behind: %v", err)
	}
	if ports, err := plugin.manager.Ports(ctx, "podman0"); err == nil && len(ports) != 0 {
		t.Errorf("the failed setup left the ports %v", ports)
	}
	if started := callsOf(sim, "aardvark-dns-broken"); len(started) == 0 {
		t.Error("the setup did not try to start the server")
	}
}

func TestSetupStartsOverWhenThePIDIsStale(t *testing.T) {
	ctx := context.Background()
	plugin, sim := dnsTestPlugin(t)

	if _, err := plugin.setup(ctx, dnsRequest(), "jail1"); err != nil {
		t.Fatalf("setup: %v", err)
	}
	sim.StopProcess(sim.AardvarkPID())
	second := dnsRequest()
	second.ContainerID = "beef"
	if _, err := plugin.setup(ctx, second, "jail2"); err != nil {
		t.Fatalf("second setup: %v", err)
	}
	if started := callsOf(sim, "aardvark-dns"); len(started) != 2 {
		t.Errorf("aardvark-dns was started %v, want a new one after the stale pid", started)
	}
}

func TestTeardownToleratesAStalePID(t *testing.T) {
	ctx := context.Background()
	plugin, sim := dnsTestPlugin(t)
	req := dnsRequest()

	if _, err := plugin.setup(ctx, req, "jail1"); err != nil {
		t.Fatalf("setup: %v", err)
	}
	sim.StopProcess(sim.AardvarkPID())
	if err := plugin.teardown(ctx, req, "jail1"); err != nil {
		t.Errorf("teardown failed on the pid of a server that is gone: %v", err)
	}
	if started := callsOf(sim, "aardvark-dns"); len(started) != 1 {
		t.Errorf("the teardown started aardvark-dns again: %v", started)
	}
}

func TestUpdateChangesTheResolvers(t *testing.T) {
	ctx := context.Background()
	plugin, sim := dnsTestPlugin(t)

	if _, err := plugin.setup(ctx, dnsRequest(), "jail1"); err != nil {
		t.Fatalf("setup: %v", err)
	}
	args := []string{"podman", "--network-dns-servers", "1.1.1.1,8.8.8.8"}
	if err := plugin.update(ctx, args, io.Discard); err != nil {
		t.Fatalf("update: %v", err)
	}
	want := "10.88.0.1 1.1.1.1,8.8.8.8\nc0ffee 10.88.0.2  web,www,www.example\n"
	if content := dnsFile(t, plugin, "podman"); content != want {
		t.Errorf("config file %q, want %q", content, want)
	}
	if signals := callsOf(sim, "kill"); len(signals) != 1 {
		t.Errorf("the update sent %v, want one SIGHUP to reload the server", signals)
	}

	if err := plugin.update(ctx, []string{"podman", "--network-dns-servers", ""}, io.Discard); err != nil {
		t.Fatalf("second update: %v", err)
	}
	if content := dnsFile(t, plugin, "podman"); !strings.HasPrefix(content, "10.88.0.1\n") {
		t.Errorf("config file %q, want the resolvers gone", content)
	}
	if err := plugin.update(ctx, []string{"nosuchnetwork"}, io.Discard); err != nil {
		t.Errorf("an update of a network without containers failed: %v", err)
	}
	if err := plugin.update(ctx, nil, io.Discard); err == nil {
		t.Error("an update without a network succeeded")
	}
}

func TestSetupWritesTheResolversOfTheNetworkAndTheContainer(t *testing.T) {
	ctx := context.Background()
	plugin, _ := dnsTestPlugin(t)
	req := dnsRequest()
	req.DNSServers = []string{"9.9.9.9"}
	withNetwork(req, func(n *network) { n.NetworkDNSServers = []string{"1.1.1.1"} })

	if _, err := plugin.setup(ctx, req, "jail1"); err != nil {
		t.Fatalf("setup: %v", err)
	}
	want := "10.88.0.1 1.1.1.1\nc0ffee 10.88.0.2  web,www,www.example 9.9.9.9\n"
	if content := dnsFile(t, plugin, "podman"); content != want {
		t.Errorf("config file %q, want %q", content, want)
	}
}

func TestDNSPortOfEnv(t *testing.T) {
	if _, set := os.LookupEnv(dnsPortVariable); !set {
		if port, err := dnsPortOfEnv(); err != nil || port != defaultDNSPort {
			t.Errorf("port %d, %v, want the default", port, err)
		}
	}
	t.Setenv(dnsPortVariable, "5533")
	if port, err := dnsPortOfEnv(); err != nil || port != 5533 {
		t.Errorf("port %d, %v, want the one of the environment", port, err)
	}
	for _, value := range []string{"nope", "0", "65536", ""} {
		t.Setenv(dnsPortVariable, value)
		if _, err := dnsPortOfEnv(); err == nil {
			t.Errorf("%q was accepted as a port", value)
		}
	}
}

func TestServersOf(t *testing.T) {
	got := serversOf([]string{"1.1.1.1,8.8.8.8", "", " 9.9.9.9 "})
	want := []string{"1.1.1.1", "8.8.8.8", "9.9.9.9"}
	if !slices.Equal(got, want) {
		t.Errorf("servers %v, want %v", got, want)
	}
}
