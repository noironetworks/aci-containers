// Copyright 2017 Cisco Systems, Inc.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package hostagent

import (
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/vishvananda/netlink"
)

func doTestOpflex(t *testing.T, agent *testHostAgent) {
	tempdir, err := os.MkdirTemp("", "hostagent_test_")
	if err != nil {
		panic(err)
	}
	defer os.RemoveAll(tempdir)

	agent.config.OpFlexConfigPath = tempdir

	err = agent.writeOpflexConfig()
	assert.Nil(t, err, "config")
	_, err = os.Stat(filepath.Join(tempdir, "01-base.conf"))
	assert.Nil(t, err, "base")
	_, err = os.Stat(filepath.Join(tempdir, "10-renderer.conf"))
	assert.Nil(t, err, "renderer")
}

func TestOpflexConfigVxlan(t *testing.T) {
	agent := testAgent()
	agent.config = &HostAgentConfig{
		HostAgentNodeConfig: HostAgentNodeConfig{
			VxlanIface:  "eth1.4093",
			UplinkIface: "eth1",
		},
		EncapType:    "vxlan",
		AciInfraVlan: 4093,
		NodeName:     "node1",
	}
	doTestOpflex(t, agent)
}

func TestOpflexConfigVlan(t *testing.T) {
	agent := testAgent()
	agent.config = &HostAgentConfig{
		HostAgentNodeConfig: HostAgentNodeConfig{
			VxlanIface:  "eth1.4093",
			UplinkIface: "eth1",
		},
		EncapType:    "vlan",
		AciInfraVlan: 4093,
		NodeName:     "node1",
	}
	doTestOpflex(t, agent)
}

func TestDiscoverUpdateOverlayConfig(t *testing.T) {
	tempdir, err := os.MkdirTemp("", "hostagent_test_")
	if err != nil {
		panic(err)
	}
	defer os.RemoveAll(tempdir)

	agent := testAgent()
	agent.config.OpflexMode = "overlay"
	agent.config.OpFlexConfigPath = tempdir
	config, _, _ := agent.discoverHostConfig()
	assert.NotNil(t, config, "Host config is nil")
	agent.config.HostAgentNodeConfig.VxlanIface = "eth1.4093"
	agent.config.HostAgentNodeConfig.UplinkIface = "eth1"
	agent.config.EncapType = "vlan"
	agent.config.AciInfraVlan = 4093
	agent.config.NodeName = "node1"
	err = agent.writeOpflexConfig()
	if err != nil {
		panic(err)
	}
	agent.config.InterfaceMtu = 1600
	agent.config.OpFlexConfigPath = tempdir + "/opflex.conf"
	_ = agent.updateOpflexConfig(nil)
}

func TestDiscoverDpuConfig(t *testing.T) {
	tempdir, err := os.MkdirTemp("", "hostagent_test_")
	if err != nil {
		panic(err)
	}
	defer os.RemoveAll(tempdir)

	agent := testAgent()
	agent.config.OpflexMode = "dpu"
	agent.config.OpFlexConfigPath = tempdir + "/opflex.conf"
	config, _, _ := agent.discoverHostConfig()
	assert.NotNil(t, config, "Host config is nil")
	agent.config.InterfaceMtu = 9000
	_ = agent.updateOpflexConfig(nil)
}

func TestDiscoverHostConfigInvalidVlan(t *testing.T) {
	agent := testAgent()
	// assumes there won't be an interface with vlan 0
	agent.config.AciInfraVlan = 0
	config, _, _ := agent.discoverHostConfig()
	assert.Nil(t, config, "Host config is not nil")
}

func TestDiscoverHostConfigMTUMismtach(t *testing.T) {
	tempdir, err := os.MkdirTemp("", "faultdir_test_")
	if err != nil {
		panic(err)
	}
	defer os.RemoveAll(tempdir)
	agent := testAgent()
	//assigning user defined MTU to be greater than the uplink MTU
	agent.config.OpFlexFaultDir = tempdir
	agent.config.InterfaceMtu = 2000
	config, _, _ := agent.discoverHostConfig()
	assert.Nil(t, config, "Host config is not nil")
}

func TestDiscoverHostIPNotSetForLink(t *testing.T) {
	tempdir, err := os.MkdirTemp("", "faultdir_test_")
	if err != nil {
		panic(err)
	}
	defer os.RemoveAll(tempdir)
	agent := testAgent()
	agent.config.OpFlexFaultDir = tempdir
	agent.config.InterfaceMtu = 200
	config, _, _ := agent.discoverHostConfig()
	assert.Nil(t, config, "Host config is not nil")
}

func TestInterruptedDiscoveryRetriesFreshSnapshot(t *testing.T) {
	interfaces, err := net.Interfaces()
	if !assert.NoError(t, err) || !assert.NotEmpty(t, interfaces) {
		t.FailNow()
	}
	parent := interfaces[0]
	agent := testAgent()
	agent.config.OpFlexConfigPath = t.TempDir()
	agent.config.OpFlexFaultDir = t.TempDir()
	agent.config.EncapType = "vxlan"
	agent.config.AciInfraVlan = 4093
	agent.config.UplinkMacAdress = parent.HardwareAddr.String()

	unrelatedFault := filepath.Join(agent.config.OpFlexFaultDir, "unrelated.fs")
	if err := os.WriteFile(unrelatedFault, []byte("unrelated"), 0600); err != nil {
		t.Fatal(err)
	}
	parentLink := &netlink.Dummy{LinkAttrs: netlink.LinkAttrs{
		Index: parent.Index, Name: parent.Name, MTU: parent.MTU,
	}}
	vlan := &netlink.Vlan{
		LinkAttrs: netlink.LinkAttrs{Name: "test.4093", ParentIndex: parent.Index, MTU: parent.MTU},
		VlanId:    4093,
	}
	calls := 0
	discover := func() (*HostAgentNodeConfig, int, error) {
		return agent.discoverHostConfigWithNetlink(func() ([]netlink.Link, error) {
			calls++
			if calls == 1 {
				return []netlink.Link{parentLink}, fmt.Errorf("wrapped: %w", netlink.ErrDumpInterrupted)
			}
			return []netlink.Link{parentLink, vlan}, nil
		}, func(netlink.Link, int) ([]netlink.Addr, error) {
			return []netlink.Addr{{IPNet: &net.IPNet{IP: net.ParseIP("10.2.3.4"), Mask: net.CIDRMask(24, 32)}}}, nil
		})
	}

	assert.NoError(t, agent.updateOpflexConfigWithDiscovery(nil, discover))
	assert.Equal(t, 2, calls)
	assert.Equal(t, parent.Name, agent.config.UplinkIface)
	assert.Equal(t, "test.4093", agent.config.VxlanIface)
	assert.Equal(t, "10.2.3.30", agent.config.OpflexPeerIp)
	assert.FileExists(t, filepath.Join(agent.config.OpFlexConfigPath, "01-base.conf"))
	assert.FileExists(t, filepath.Join(agent.config.OpFlexConfigPath, "10-renderer.conf"))
	assert.NoFileExists(t, filepath.Join(agent.config.OpFlexFaultDir, "Could_not_enumerate_interfaces.fs"))
	assert.FileExists(t, unrelatedFault)
}

func TestInterruptedAddressDumpPreservesConfiguration(t *testing.T) {
	interfaces, err := net.Interfaces()
	if !assert.NoError(t, err) || !assert.NotEmpty(t, interfaces) {
		t.FailNow()
	}
	hostInterface := interfaces[0]
	agent := testAgent()
	agent.config.OpFlexConfigPath = t.TempDir()
	agent.config.OpFlexFaultDir = t.TempDir()
	agent.config.AciInfraVlan = 4093
	agent.config.EncapType = "vxlan"
	agent.config.HostAgentNodeConfig = HostAgentNodeConfig{UplinkIface: "previous", UplinkMacAdress: hostInterface.HardwareAddr.String()}
	agent.opflexConfigWritten = true
	base := filepath.Join(agent.config.OpFlexConfigPath, "01-base.conf")
	renderer := filepath.Join(agent.config.OpFlexConfigPath, "10-renderer.conf")
	if err := os.WriteFile(base, []byte("previous base"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(renderer, []byte("previous renderer"), 0600); err != nil {
		t.Fatal(err)
	}
	parent := &netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Index: hostInterface.Index, Name: hostInterface.Name, MTU: hostInterface.MTU}}
	vlan := &netlink.Vlan{LinkAttrs: netlink.LinkAttrs{Name: "uplink.4093", ParentIndex: hostInterface.Index, MTU: hostInterface.MTU}, VlanId: 4093}
	calls := 0
	interrupted := true
	discover := func() (*HostAgentNodeConfig, int, error) {
		return agent.discoverHostConfigWithNetlink(func() ([]netlink.Link, error) {
			calls++
			return []netlink.Link{parent, vlan}, nil
		}, func(netlink.Link, int) ([]netlink.Addr, error) {
			if interrupted {
				return []netlink.Addr{{IPNet: &net.IPNet{IP: net.ParseIP("10.9.9.4"), Mask: net.CIDRMask(24, 32)}}}, netlink.ErrDumpInterrupted
			}
			return []netlink.Addr{{IPNet: &net.IPNet{IP: net.ParseIP("10.2.3.4"), Mask: net.CIDRMask(24, 32)}}}, nil
		})
	}

	err = agent.updateOpflexConfigWithDiscovery(nil, discover)
	assert.ErrorIs(t, err, netlink.ErrDumpInterrupted)
	assert.Equal(t, 3, calls)
	assert.Equal(t, "previous", agent.config.UplinkIface)
	assert.Zero(t, agent.config.InterfaceMtu)
	assert.True(t, agent.opflexConfigWritten)
	data, err := os.ReadFile(base)
	if !assert.NoError(t, err) {
		t.FailNow()
	}
	assert.Equal(t, "previous base", string(data))
	data, err = os.ReadFile(renderer)
	if !assert.NoError(t, err) {
		t.FailNow()
	}
	assert.Equal(t, "previous renderer", string(data))
	assert.FileExists(t, filepath.Join(agent.config.OpFlexFaultDir, "Could_not_enumerate_link_addresses.fs"))

	interrupted = false
	assert.NoError(t, agent.updateOpflexConfigWithDiscovery(nil, discover))
	assert.Equal(t, 4, calls)
	assert.Equal(t, "10.2.3.30", agent.config.OpflexPeerIp)
	assert.NoFileExists(t, filepath.Join(agent.config.OpFlexFaultDir, "Could_not_enumerate_link_addresses.fs"))
}

func TestInterruptedDiscoveryCancellation(t *testing.T) {
	agent := testAgent()
	agent.config.OpFlexConfigPath = t.TempDir()
	stop := make(chan struct{})
	calls := 0
	err := agent.updateOpflexConfigWithDiscovery(stop, func() (*HostAgentNodeConfig, int, error) {
		calls++
		close(stop)
		return nil, 0, netlink.ErrDumpInterrupted
	})
	assert.NoError(t, err)
	assert.Equal(t, 1, calls)
	assert.NoFileExists(t, filepath.Join(agent.config.OpFlexConfigPath, "01-base.conf"))
}

func TestDiscoveryCancellationDoesNotPublishCandidate(t *testing.T) {
	agent := testAgent()
	agent.config.OpFlexConfigPath = t.TempDir()
	stop := make(chan struct{})
	err := agent.updateOpflexConfigWithDiscovery(stop, func() (*HostAgentNodeConfig, int, error) {
		close(stop)
		return &HostAgentNodeConfig{UplinkIface: "new"}, 1400, nil
	})
	assert.NoError(t, err)
	assert.Empty(t, agent.config.UplinkIface)
	assert.Zero(t, agent.config.InterfaceMtu)
	assert.NoFileExists(t, filepath.Join(agent.config.OpFlexConfigPath, "01-base.conf"))
}

func TestDiscoveryDoesNotRetryOtherErrors(t *testing.T) {
	agent := testAgent()
	agent.config.OpFlexConfigPath = t.TempDir()
	calls := 0
	assert.Panics(t, func() {
		_ = agent.updateOpflexConfigWithDiscovery(nil, func() (*HostAgentNodeConfig, int, error) {
			calls++
			return nil, 0, errors.New("invalid interface configuration")
		})
	})
	assert.Equal(t, 1, calls)
}

func TestInitialDiscoveryFailureStopsStartup(t *testing.T) {
	agent := testAgent()
	agent.config.OpFlexConfigPath = t.TempDir()
	env := &K8sEnvironment{agent: agent.HostAgent}
	calls := 0
	ready, err := env.prepareRun(nil, func(stopCh <-chan struct{}) error {
		return agent.updateOpflexConfigWithDiscovery(stopCh, func() (*HostAgentNodeConfig, int, error) {
			calls++
			return nil, 0, netlink.ErrDumpInterrupted
		})
	})
	assert.False(t, ready)
	assert.ErrorIs(t, err, netlink.ErrDumpInterrupted)
	assert.ErrorContains(t, err, "initial OpFlex configuration discovery failed")
	assert.Equal(t, 3, calls)
	assert.NoFileExists(t, filepath.Join(agent.config.OpFlexConfigPath, "01-base.conf"))
}

func TestInitialDiscoveryCancellationStopsStartup(t *testing.T) {
	agent := testAgent()
	env := &K8sEnvironment{agent: agent.HostAgent}
	stop := make(chan struct{})
	ready, err := env.prepareRun(stop, func(<-chan struct{}) error {
		close(stop)
		return nil
	})
	assert.False(t, ready)
	assert.NoError(t, err)
}

func TestDoDhcpRenew(t *testing.T) {
	agent := testAgent()
	agent.aciPodAnnotation = "aci-containers.cisco.com/pod"
	agent.doDhcpRenew("10.1.1.0/24")
}
