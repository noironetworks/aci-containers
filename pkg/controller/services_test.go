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

package controller

import (
	"fmt"
	"net"
	"sort"
	"testing"
	"time"

	"github.com/noironetworks/aci-containers/pkg/apicapi"
	"github.com/noironetworks/aci-containers/pkg/ipam"
	"github.com/noironetworks/aci-containers/pkg/metadata"
	tu "github.com/noironetworks/aci-containers/pkg/testutil"
	"github.com/stretchr/testify/assert"
	v1 "k8s.io/api/core/v1"
	discovery "k8s.io/api/discovery/v1"
	v1net "k8s.io/api/networking/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/util/intstr"
	"k8s.io/client-go/tools/cache"
)

func waitForSStatus(t *testing.T, cont *testAciController,
	ips []string, conditionReason string, desc string) {
	tu.WaitFor(t, desc, 500*time.Millisecond,
		func(last bool) (bool, error) {
			conditionStatus := metav1.ConditionFalse
			if conditionReason == "Success" {
				conditionStatus = metav1.ConditionTrue
			}
			if !tu.WaitCondition(t, last, func() bool {
				return len(cont.serviceUpdates) >= 1
			}, desc, "update") {
				return false, nil
			}
			ingress :=
				cont.serviceUpdates[len(cont.serviceUpdates)-1].
					Status.LoadBalancer.Ingress
			expected := make(map[string]bool)
			for _, i := range ips {
				expected[i] = true
			}
			seen := make(map[string]bool)
			for _, i := range ingress {
				seen[i.IP] = true
			}
			if !tu.WaitEqual(t, last, expected, seen, "lb ingress ips") {
				return false, nil
			}
			var expCondition, actualCondition metav1.Condition
			expCondition.Status = conditionStatus
			expCondition.Reason = conditionReason
			expCondition.Type = "LbIpamAllocation"
			conditions :=
				cont.serviceUpdates[len(cont.serviceUpdates)-1].
					Status.Conditions
			for _, condition := range conditions {
				actualCondition.Status = condition.Status
				actualCondition.Type = condition.Type
				actualCondition.Reason = condition.Reason
			}
			return tu.WaitEqual(t, last, expCondition, actualCondition, "lb service condition"), nil
		})
}

func TestServiceIpV6(t *testing.T) {
	cont := testController()
	cont.config.ServiceIpPool = []ipam.IpRange{
		{Start: net.ParseIP("2001::1"), End: net.ParseIP("2001::64")},
	}
	cont.config.StaticServiceIpPool = []ipam.IpRange{
		{Start: net.ParseIP("2002::1"), End: net.ParseIP("2002::64")},
	}
	cont.AciController.initIpam()
	cont.run()

	{
		cont.serviceUpdates = nil
		cont.fakeServiceSource.Add(v6service("testv6", "service1", ""))
		waitForSStatus(t, cont, []string{"2001::1"}, "Success", "testv6")
	}
	{
		cont.serviceUpdates = nil
		cont.fakeServiceSource.Add(v6service("testns", "service2", "2002::1"))
		waitForSStatus(t, cont, []string{"2002::1"}, "Success", "static")
	}
	{
		cont.serviceUpdates = nil
		cont.fakeServiceSource.Add(v6service("testns", "service4", ""))
		waitForSStatus(t, cont, []string{"2001::2"}, "Success", "next ip from pool")
	}
	{
		cont.serviceUpdates = nil
		s := v6service("testns", "service5", "")
		s.Status.LoadBalancer.Ingress =
			[]v1.LoadBalancerIngress{{IP: "2001::32"}}
		var condition metav1.Condition
		condition.Status = metav1.ConditionTrue
		condition.Type = "LbIpamAllocation"
		condition.Reason = "Success"
		s.Status.Conditions = append(s.Status.Conditions, condition)
		cont.handleServiceUpdate(s)
		assert.Nil(t, cont.serviceUpdates, "existing")
		assert.False(t, ipam.HasIp(cont.serviceIps.GetV6IpCache()[0], net.ParseIP("2001::32")),
			"existing pool check")
	}
	{
		cont.serviceUpdates = nil
		s := v6service("testns", "service6", "2002::3")
		s.Status.LoadBalancer.Ingress =
			[]v1.LoadBalancerIngress{{IP: "2002::3"}}
		var condition metav1.Condition
		condition.Status = metav1.ConditionTrue
		condition.Type = "LbIpamAllocation"
		condition.Reason = "Success"
		s.Status.Conditions = append(s.Status.Conditions, condition)
		cont.handleServiceUpdate(s)
		assert.Nil(t, cont.serviceUpdates, "static existing")
	}
	{
		cont.serviceUpdates = nil
		cont.serviceDeleted(v6service("testns", "service2", "2002::1"))
		cont.handleServiceDelete("testns/service2")
		assert.True(t, ipam.HasIp(cont.staticServiceIps.V6, net.ParseIP("2002::1")),
			"delete static return")
	}
	{
		cont.serviceUpdates = nil
		cont.serviceDeleted(v6service("testns", "service5", ""))
		cont.handleServiceDelete("testns/service5")
		assert.True(t, ipam.HasIp(cont.serviceIps.GetV6IpCache()[1], net.ParseIP("2001::32")),
			"delete pool return")
	}
	{
		cont.serviceUpdates = nil
		svc := v6service("testns", "service7", "")
		svc.ObjectMeta.Annotations[metadata.LbIpAnnotation] = "2002::4"
		cont.fakeServiceSource.Add(svc)
		waitForSStatus(t, cont, []string{"2002::4"}, "Success", "lb ip via annotation")
	}
	{
		cont.serviceUpdates = nil
		svc := v6service("testns", "service8", "")
		svc.ObjectMeta.Annotations[metadata.LbIpAnnotation] = "2002::4"
		cont.fakeServiceSource.Add(svc)
		waitForSStatus(t, cont, []string{}, "RequestedIpsNotAllocatable", "allocated lb ip via annotation")
	}
	{
		cont.serviceUpdates = nil
		svc := v6service("testns", "service9", "")
		svc.ObjectMeta.Annotations[metadata.LbIpAnnotation] = "2002::5,2002::6"
		cont.fakeServiceSource.Add(svc)
		waitForSStatus(t, cont, []string{}, "InvalidAnnotation", "invalid annotation")
	}

	cont.stop()
}

func TestServiceIp(t *testing.T) {
	cont := testController()
	cont.config.ServiceIpPool = []ipam.IpRange{
		{Start: net.ParseIP("10.4.1.1"), End: net.ParseIP("10.4.1.255")},
	}
	cont.config.StaticServiceIpPool = []ipam.IpRange{
		{Start: net.ParseIP("10.4.2.1"), End: net.ParseIP("10.4.2.255")},
	}
	cont.AciController.initIpam()
	cont.run()

	{
		cont.serviceUpdates = nil
		cont.fakeServiceSource.Add(service("testns", "service1", ""))
		waitForSStatus(t, cont, []string{"10.4.1.1"}, "Success", "pool failed")
	}
	{
		cont.serviceUpdates = nil
		cont.fakeServiceSource.Add(service("testns", "service2", "10.4.2.1"))
		waitForSStatus(t, cont, []string{"10.4.2.1"}, "Success", "static")
	}
	{
		cont.serviceUpdates = nil
		cont.fakeServiceSource.Add(service("testns", "service3", "10.4.3.1"))
		waitForSStatus(t, cont, []string{}, "RequestedIpsNotAllocatable", "static invalid failed")
	}
	{
		cont.serviceUpdates = nil
		cont.fakeServiceSource.Add(service("testns", "service1", "10.4.2.2"))
		waitForSStatus(t, cont, []string{"10.4.2.2"}, "Success", "add request")
	}
	{
		cont.serviceUpdates = nil
		service1 := service("testns", "service1", "10.4.2.5")
		service1.Status.Conditions = []metav1.Condition{
			{
				Status:  metav1.ConditionTrue,
				Type:    "LbIpamAllocation",
				Reason:  "Success",
				Message: "",
			},
		}
		cont.fakeServiceSource.Add(service1)
		waitForSStatus(t, cont, []string{"10.4.2.5"}, "Success", "Update request")
	}
	{
		cont.serviceUpdates = nil
		cont.fakeServiceSource.Add(service("testns", "service4", ""))
		waitForSStatus(t, cont, []string{"10.4.1.2"}, "Success", "next ip from pool")
	}
	{
		cont.serviceUpdates = nil
		s := service("testns", "service5", "")
		s.Status.LoadBalancer.Ingress =
			[]v1.LoadBalancerIngress{{IP: "10.4.1.32"}}
		var condition metav1.Condition
		condition.Status = metav1.ConditionTrue
		condition.Type = "LbIpamAllocation"
		condition.Reason = "Success"
		s.Status.Conditions = append(s.Status.Conditions, condition)
		cont.handleServiceUpdate(s)
		assert.Nil(t, cont.serviceUpdates, "existing")
		assert.False(t, ipam.HasIp(cont.serviceIps.GetV4IpCache()[0], net.ParseIP("10.4.1.32")),
			"existing pool check")
	}
	{
		cont.serviceUpdates = nil
		s := service("testns", "service6", "10.4.2.3")
		s.Status.LoadBalancer.Ingress =
			[]v1.LoadBalancerIngress{{IP: "10.4.2.3"}}
		var condition metav1.Condition
		condition.Status = metav1.ConditionTrue
		condition.Type = "LbIpamAllocation"
		condition.Reason = "Success"
		s.Status.Conditions = append(s.Status.Conditions, condition)
		cont.handleServiceUpdate(s)
		assert.Nil(t, cont.serviceUpdates, "static existing")
	}
	{
		cont.serviceUpdates = nil
		cont.serviceDeleted(service("testns", "service1", "10.4.2.2"))
		cont.handleServiceDelete("testns/service1")
		assert.True(t, ipam.HasIp(cont.staticServiceIps.V4, net.ParseIP("10.4.2.2")),
			"delete static return")
	}
	{
		cont.serviceUpdates = nil
		cont.serviceDeleted(service("testns", "service5", ""))
		cont.handleServiceDelete("testns/service5")
		assert.True(t, ipam.HasIp(cont.serviceIps.GetV4IpCache()[1], net.ParseIP("10.4.1.32")),
			"delete pool return")
	}
	{
		cont.serviceUpdates = nil
		svc := service("testns", "service7", "")
		svc.ObjectMeta.Annotations[metadata.LbIpAnnotation] = "10.4.2.4"
		cont.fakeServiceSource.Add(svc)
		waitForSStatus(t, cont, []string{"10.4.2.4"}, "Success", "lb ip via annotation")
	}
	{
		cont.serviceUpdates = nil
		svc := service("testns", "service8", "")
		svc.ObjectMeta.Annotations[metadata.LbIpAnnotation] = "10.4.2.4"
		cont.fakeServiceSource.Add(svc)
		waitForSStatus(t, cont, []string{}, "RequestedIpsNotAllocatable", "allocated lb ip via annotation")
	}
	{
		cont.serviceUpdates = nil
		svc := service("testns", "service9", "")
		svc.ObjectMeta.Annotations[metadata.LbIpAnnotation] = "10.4.2.5,10.4.2.6"
		cont.fakeServiceSource.Add(svc)
		waitForSStatus(t, cont, []string{}, "InvalidAnnotation", "Invalid annotation")
	}

	cont.stop()
}

type seMap map[string]*metadata.ServiceEndpoint

func sgCont() *testAciController {
	cont := testController()
	cont.config.NodeServiceIpPool = []ipam.IpRange{
		{Start: net.ParseIP("10.6.1.1"), End: net.ParseIP("10.6.1.2")},
	}
	cont.config.ServiceIpPool = []ipam.IpRange{
		{Start: net.ParseIP("10.4.1.1"), End: net.ParseIP("10.4.1.255")},
	}
	cont.config.StaticServiceIpPool = []ipam.IpRange{
		{Start: net.ParseIP("10.4.2.1"), End: net.ParseIP("10.4.2.255")},
	}
	cont.AciController.initIpam()
	cont.config.AciServicePhysDom = "service-physdom"
	cont.config.AciServiceEncap = "vlan-4001"
	cont.config.AciPolicyTenant = "test"
	cont.config.AciVrfTenant = "common"
	cont.config.AciL3Out = "l3out"
	cont.config.AciExtNetworks = []string{"ext1"}
	cont.config.NodeServiceSubnets = []string{"10.6.0.1/16"}
	cont.config.AciVmmDomain = "kube-domain"
	cont.config.AciVmmController = "kube-controller"
	cont.config.AciServiceMonitorInterval = 10
	return cont
}

func sgWait(t *testing.T, desc string, cont *testAciController, expected map[string]apicapi.ApicSlice) {
	tu.WaitFor(t, desc, 500*time.Millisecond,
		func(last bool) (bool, error) {
			cont.indexMutex.Lock()
			defer cont.indexMutex.Unlock()

			for key, slice := range expected {
				ds := cont.apicConn.GetDesiredState(key)
				if !tu.WaitEqual(t, last, slice, ds, desc, key) {
					for i := range slice {
						if last &&
							assert.Equal(t, len(slice[i]), len(ds[i])) {
							assert.Equal(t, slice[i], ds[i])
						} else {
							return false, nil
						}
					}
				}
			}
			return true, nil
		})
	cont.log.Info("Finished waiting for ", desc)
}

func TestServiceAnnotation(t *testing.T) {
	cont := sgCont()
	name := "kube_svc_testns_service1"
	nameS2 := "kube_svc_testns_service2"
	graphName := "kube_svc_global"
	cluster := func(nmap map[string]string) apicapi.ApicObject {
		var nodes []string
		for node := range nmap {
			nodes = append(nodes, node)
		}
		sort.Strings(nodes)
		dc, _ := apicDeviceCluster(graphName, "common", "service-physdom",
			"vlan-4001", nodes, nmap)
		return dc
	}
	twoNodeCluster := cluster(map[string]string{
		"node1": "topology/pod-1/paths-301/pathep-[eth1/33]",
		"node2": "topology/pod-1/paths-301/pathep-[eth1/34]",
	})
	graph := apicServiceGraph(graphName, "common", twoNodeCluster.GetDn())

	redirect := func(nmap seMap) apicapi.ApicObject {
		var nodes []string
		for node := range nmap {
			nodes = append(nodes, node)
		}
		sort.Strings(nodes)
		monPolDn := fmt.Sprintf("uni/tn-%s/ipslaMonitoringPol-%s",
			"common", "kube_monPol_kubernetes-service")
		dc, _ := cont.apicRedirectPol(name, "common", nodes,
			nmap, monPolDn, false)
		return dc
	}
	twoNodeRedirect := redirect(seMap{
		"node1": &metadata.ServiceEndpoint{
			HealthGroupDn: "uni/tn-common/svcCont/redirectHealthGroup-kube_svc_node1",
			Mac:           "8a:35:a1:a6:e4:60",
			Ipv4:          net.ParseIP("10.6.1.1"),
		},
		"node2": &metadata.ServiceEndpoint{
			HealthGroupDn: "uni/tn-common/svcCont/redirectHealthGroup-kube_svc_node2",
			Mac:           "a2:7e:45:57:a0:d4",
			Ipv4:          net.ParseIP("10.6.1.2"),
		},
	})
	oneNodeRedirect := redirect(seMap{
		"node1": &metadata.ServiceEndpoint{
			Mac:  "8a:35:a1:a6:e4:60",
			Ipv4: net.ParseIP("10.6.1.1"),
		},
	})
	extNet := apicExtNet(name, "common", "l3out", []string{"10.4.2.2"}, true, false)
	rsCons := apicExtNetCons(name, "common", "l3out", "ext1")
	filter := apicapi.NewVzFilter("common", name)
	filterDn := filter.GetDn()
	{
		fe := apicapi.NewVzEntry(filterDn, "0")
		fe.SetAttr("etherT", "ip")
		fe.SetAttr("prot", "tcp")
		fe.SetAttr("dFromPort", "80")
		fe.SetAttr("dToPort", "80")
		filter.AddChild(fe)
	}
	{
		fe := apicapi.NewVzEntry(filterDn, "1")
		fe.SetAttr("etherT", "ip")
		fe.SetAttr("prot", "udp")
		fe.SetAttr("dFromPort", "53")
		fe.SetAttr("dToPort", "53")
		filter.AddChild(fe)
	}
	s1Dcc := apicDevCtx(name, "common", graphName, graphName,
		"kube_bd_kubernetes-service", oneNodeRedirect.GetDn(), false)
	ready := true
	node1name := "node1"
	node2name := "node2"
	epSlice1 := endpointslice("testns", "service1-eps", []discovery.Endpoint{
		{Addresses: []string{"42.42.42.42"}, NodeName: &node1name,
			Conditions: discovery.EndpointConditions{Ready: &ready}},
		{Addresses: []string{"42.42.42.43"}, NodeName: &node2name,
			Conditions: discovery.EndpointConditions{Ready: &ready}},
	}, "service1")
	service1 := service("testns", "service1", "10.4.2.2")
	service1.Spec.Ports = []v1.ServicePort{
		{
			Name:     "tcp_80",
			Protocol: "TCP",
			Port:     80,
		},
		{
			Name:     "udp_53",
			Protocol: "UDP",
			Port:     53,
		},
	}

	service1.Spec.Type = v1.ServiceTypeLoadBalancer
	service2 := service("testns", "service2", "")
	service2.Spec.Type = ""

	node1 := node("node1")
	node1.ObjectMeta.Annotations[metadata.ServiceEpAnnotation] =
		"{\"mac\":\"8a:35:a1:a6:e4:60\",\"ipv4\":\"10.6.1.1\"}"
	node2 := node("node2")
	node2.ObjectMeta.Annotations[metadata.ServiceEpAnnotation] =
		"{\"mac\":\"a2:7e:45:57:a0:d4\",\"ipv4\":\"10.6.1.2\"}"

	opflexDevice0 := apicapi.EmptyApicObject("opflexODev", "dev0")
	opflexDevice0.SetAttr("hostName", "node1")
	opflexDevice0.SetAttr("fabricPathDn",
		"topology/pod-1/paths-301/pathep-[eth1/32]")
	opflexDevice0.SetAttr("devType", "k8s")
	opflexDevice0.SetAttr("domName", "kube")
	opflexDevice0.SetAttr("ctrlrName", "kube")
	opflexDevice0.SetAttr("state", "disconnected")

	opflexDevice1 := apicapi.EmptyApicObject("opflexODev", "dev1")
	opflexDevice1.SetAttr("hostName", "node1")
	opflexDevice1.SetAttr("fabricPathDn",
		"topology/pod-1/paths-301/pathep-[eth1/33]")
	opflexDevice1.SetAttr("devType", "k8s")
	opflexDevice1.SetAttr("domName", "kube")
	opflexDevice1.SetAttr("ctrlrName", "kube")
	opflexDevice1.SetAttr("state", "connected")

	opflexDevice2 := apicapi.EmptyApicObject("opflexODev", "dev2")
	opflexDevice2.SetAttr("hostName", "node2")
	opflexDevice2.SetAttr("fabricPathDn",
		"topology/pod-1/paths-301/pathep-[eth1/34]")
	opflexDevice2.SetAttr("devType", "k8s")
	opflexDevice2.SetAttr("domName", "kube")
	opflexDevice2.SetAttr("ctrlrName", "kube")
	opflexDevice2.SetAttr("state", "connected")

	cont.config.AciVmmDomain = "kube"
	cont.config.AciVmmController = "kube"
	cont.fakeNodeSource.Add(node1)
	cont.fakeNodeSource.Add(node2)
	cont.fakeServiceSource.Add(service2)
	cont.run()
	cont.opflexDeviceChanged(opflexDevice0)
	cont.opflexDeviceChanged(opflexDevice1)
	cont.opflexDeviceChanged(opflexDevice2)
	cont.fakeEndpointSliceSource.Add(epSlice1)

	//Function to check if an object is present in the apic connection at a specific key
	sgPresentObject := func(t *testing.T, desc string, cont *testAciController,
		key string, expected string, present bool) {
		tu.WaitFor(t, desc, 500*time.Millisecond,
			func(last bool) (bool, error) {
				cont.indexMutex.Lock()
				defer cont.indexMutex.Unlock()
				var ok bool
				ds := cont.apicConn.GetDesiredState(key)
				for _, v := range ds {
					if _, ok = v[expected]; ok {
						break
					}
				}
				if ok == present {
					return true, nil
				}
				return false, nil
			})
		cont.log.Info("Finished waiting for ", desc)
	}

	service1.ObjectMeta.Annotations[metadata.ServiceContractScopeAnnotation] = "tenn"
	time.Sleep(2 * time.Second)
	cont.fakeServiceSource.Add(service1)
	sgPresentObject(t, "object absent check", cont, name, "vzBrCP", false)

	service1.ObjectMeta.Annotations[metadata.ServiceContractScopeAnnotation] = "global"
	time.Sleep(2 * time.Second)
	cont.fakeServiceSource.Modify(service1)
	contract := apicContract(name, "common", graphName, "global", false, false)
	expected := map[string]apicapi.ApicSlice{
		graphName: apicapi.PrepareApicSlice(apicapi.ApicSlice{twoNodeCluster,
			graph}, "kube", graphName),
		name: apicapi.PrepareApicSlice(apicapi.ApicSlice{twoNodeRedirect, extNet, contract, rsCons, filter, s1Dcc},
			"kube", name),
		nameS2: nil,
	}
	sgPresentObject(t, "object present check", cont, name, "vzBrCP", true)
	sgWait(t, "valid scope check", cont, expected)
	cont.stop()
}

func TestServiceGraph(t *testing.T) {
	cont := sgCont()
	graphName := "kube_svc_global"
	cluster := func(nmap map[string]string) apicapi.ApicObject {
		var nodes []string
		for node := range nmap {
			nodes = append(nodes, node)
		}
		sort.Strings(nodes)
		dc, _ := apicDeviceCluster(graphName, "common", "service-physdom",
			"vlan-4001", nodes, nmap)
		return dc
	}
	twoNodeCluster := cluster(map[string]string{
		"node1": "topology/pod-1/paths-301/pathep-[eth1/33]",
		"node2": "topology/pod-1/paths-301/pathep-[eth1/34]",
	})
	oneNodeCluster := cluster(map[string]string{
		"node1": "topology/pod-1/paths-301/pathep-[eth1/100]",
	})

	graph := apicServiceGraph(graphName, "common", twoNodeCluster.GetDn())

	name := "kube_svc_testns_service1"
	conScope := "context"
	nameS2 := "kube_svc_testns_service2"
	redirect := func(nmap seMap) apicapi.ApicObject {
		var nodes []string
		for node := range nmap {
			nodes = append(nodes, node)
		}
		sort.Strings(nodes)
		monPolDn := fmt.Sprintf("uni/tn-%s/ipslaMonitoringPol-%s",
			"common", "kube_monPol_kubernetes-service")
		dc, _ := cont.apicRedirectPol(name, "common", nodes,
			nmap, monPolDn, false)
		return dc
	}
	twoNodeRedirect := redirect(seMap{
		"node1": &metadata.ServiceEndpoint{
			HealthGroupDn: "uni/tn-common/svcCont/redirectHealthGroup-kube_svc_node1",
			Mac:           "8a:35:a1:a6:e4:60",
			Ipv4:          net.ParseIP("10.6.1.1"),
		},
		"node2": &metadata.ServiceEndpoint{
			HealthGroupDn: "uni/tn-common/svcCont/redirectHealthGroup-kube_svc_node2",
			Mac:           "a2:7e:45:57:a0:d4",
			Ipv4:          net.ParseIP("10.6.1.2"),
		},
	})
	oneNodeRedirect := redirect(seMap{
		"node1": &metadata.ServiceEndpoint{
			HealthGroupDn: "uni/tn-common/svcCont/redirectHealthGroup-kube_svc_node1",
			Mac:           "8a:35:a1:a6:e4:60",
			Ipv4:          net.ParseIP("10.6.1.1"),
		},
	})

	extNet := apicExtNet(name, "common", "l3out", []string{"10.4.2.2"}, false, false)
	contract := apicContract(name, "common", graphName, conScope, false, false)
	rsCons := apicExtNetCons(name, "common", "l3out", "ext1")

	filter := apicapi.NewVzFilter("common", name)
	filterDn := filter.GetDn()
	{
		fe := apicapi.NewVzEntry(filterDn, "0")
		fe.SetAttr("etherT", "ip")
		fe.SetAttr("prot", "tcp")
		fe.SetAttr("dFromPort", "80")
		fe.SetAttr("dToPort", "80")
		filter.AddChild(fe)
	}
	{
		fe := apicapi.NewVzEntry(filterDn, "1")
		fe.SetAttr("etherT", "ip")
		fe.SetAttr("prot", "udp")
		fe.SetAttr("dFromPort", "53")
		fe.SetAttr("dToPort", "53")
		filter.AddChild(fe)
	}

	s1Dcc := apicDevCtx(name, "common", graphName, graphName,
		"kube_bd_kubernetes-service", oneNodeRedirect.GetDn(), false)

	ready := true
	node1name := "node1"
	node2name := "node2"
	epSlice1 := endpointslice("testns", "service1-eps", []discovery.Endpoint{
		{Addresses: []string{"42.42.42.42"}, NodeName: &node1name,
			Conditions: discovery.EndpointConditions{Ready: &ready}},
		{Addresses: []string{"42.42.42.43"}, NodeName: &node2name,
			Conditions: discovery.EndpointConditions{Ready: &ready}},
	}, "service1")
	service1 := service("testns", "service1", "10.4.2.2")
	service1.Spec.Ports = []v1.ServicePort{
		{
			Name:     "tcp_80",
			Protocol: "TCP",
			Port:     80,
		},
		{
			Name:     "udp_53",
			Protocol: "UDP",
			Port:     53,
		},
	}
	service2 := service("testns", "service2", "")
	service2.Spec.Type = ""

	node1 := node("node1")
	node1.ObjectMeta.Annotations[metadata.ServiceEpAnnotation] =
		"{\"mac\":\"8a:35:a1:a6:e4:60\",\"ipv4\":\"10.6.1.1\"}"
	node2 := node("node2")
	node2.ObjectMeta.Annotations[metadata.ServiceEpAnnotation] =
		"{\"mac\":\"a2:7e:45:57:a0:d4\",\"ipv4\":\"10.6.1.2\"}"

	opflexDevice1 := apicapi.EmptyApicObject("opflexODev", "dev1")
	opflexDevice1.SetAttr("hostName", "node1")
	opflexDevice1.SetAttr("fabricPathDn",
		"topology/pod-1/paths-301/pathep-[eth1/33]")
	opflexDevice1.SetAttr("devType", "k8s")
	opflexDevice1.SetAttr("domName", "kube")
	opflexDevice1.SetAttr("ctrlrName", "kube")
	opflexDevice1.SetAttr("state", "connected")

	opflexDevice2 := apicapi.EmptyApicObject("opflexODev", "dev2")
	opflexDevice2.SetAttr("hostName", "node2")
	opflexDevice2.SetAttr("fabricPathDn",
		"topology/pod-1/paths-301/pathep-[eth1/34]")
	opflexDevice2.SetAttr("devType", "k8s")
	opflexDevice2.SetAttr("domName", "kube")
	opflexDevice2.SetAttr("ctrlrName", "kube")
	opflexDevice2.SetAttr("state", "connected")

	opflexDevice3 := apicapi.EmptyApicObject("opflexODev", "dev1")
	opflexDevice3.SetAttr("hostName", "node3")
	opflexDevice3.SetAttr("fabricPathDn",
		"topology/pod-1/paths-301/pathep-[eth1/50]")
	opflexDevice3.SetAttr("devType", "k8s")
	opflexDevice3.SetAttr("domName", "kube")
	opflexDevice3.SetAttr("ctrlrName", "kube")
	opflexDevice3.SetAttr("state", "connected")

	opflexDevice4 := apicapi.EmptyApicObject("opflexODev", "dev2")
	opflexDevice4.SetAttr("hostName", "node4")
	opflexDevice4.SetAttr("fabricPathDn",
		"topology/pod-1/paths-301/pathep-[eth1/51]")
	opflexDevice4.SetAttr("devType", "k8s")
	opflexDevice4.SetAttr("domName", "kube")
	opflexDevice4.SetAttr("ctrlrName", "kube")
	opflexDevice4.SetAttr("state", "connected")

	opflexDevice1_alt := apicapi.EmptyApicObject("opflexODev", "dev1")
	opflexDevice1_alt.SetAttr("hostName", "node1")
	opflexDevice1_alt.SetAttr("fabricPathDn",
		"topology/pod-1/paths-301/pathep-[eth1/100]")
	opflexDevice1_alt.SetAttr("devType", "k8s")
	opflexDevice1_alt.SetAttr("domName", "kube")
	opflexDevice1_alt.SetAttr("ctrlrName", "kube")
	opflexDevice1_alt.SetAttr("state", "connected")

	expected := map[string]apicapi.ApicSlice{
		graphName: apicapi.PrepareApicSlice(apicapi.ApicSlice{twoNodeCluster,
			graph}, "kube", graphName),
		name: apicapi.PrepareApicSlice(apicapi.ApicSlice{
			twoNodeRedirect, extNet, contract, rsCons, filter, s1Dcc},
			"kube", name),
		nameS2: nil,
	}

	expectedOneNode := map[string]apicapi.ApicSlice{
		graphName: apicapi.PrepareApicSlice(apicapi.ApicSlice{oneNodeCluster,
			graph}, "kube", graphName),
		name: apicapi.PrepareApicSlice(apicapi.ApicSlice{
			oneNodeRedirect, extNet, contract, rsCons, filter, s1Dcc},
			"kube", name),
		nameS2: nil,
	}

	expectedNoService := map[string]apicapi.ApicSlice{
		graphName: apicapi.PrepareApicSlice(apicapi.ApicSlice{twoNodeCluster,
			graph}, "kube", graphName),
		name:   nil,
		nameS2: nil,
	}

	cont.config.AciVmmDomain = "kube"
	cont.config.AciVmmController = "kube"
	cont.fakeNodeSource.Add(node1)
	cont.fakeNodeSource.Add(node2)
	cont.fakeServiceSource.Add(service2)
	cont.run()
	cont.opflexDeviceChanged(opflexDevice1)
	cont.opflexDeviceChanged(opflexDevice2)

	sgWait(t, "non-lb", cont, expectedNoService)
	cont.serviceUpdates = nil
	cont.fakeEndpointSliceSource.Add(epSlice1)
	cont.fakeServiceSource.Add(service1)

	sgWait(t, "create", cont, expected)

	cont.opflexDeviceDeleted(opflexDevice1.GetDn())
	cont.opflexDeviceDeleted(opflexDevice2.GetDn())
	sgWait(t, "delete device", cont,
		map[string]apicapi.ApicSlice{name: nil})

	cont.opflexDeviceChanged(opflexDevice1)
	cont.opflexDeviceChanged(opflexDevice2)
	sgWait(t, "add device", cont, expected)

	cont.opflexDeviceChanged(opflexDevice1_alt)
	cont.opflexDeviceDeleted(opflexDevice2.GetDn())
	sgWait(t, "update device", cont, expectedOneNode)

	cont.opflexDeviceChanged(opflexDevice3)
	cont.opflexDeviceChanged(opflexDevice4)
	sgWait(t, "move device", cont,
		map[string]apicapi.ApicSlice{name: nil})

	cont.opflexDeviceChanged(opflexDevice1)
	cont.opflexDeviceChanged(opflexDevice2)
	sgWait(t, "restore device", cont, expected)

	cont.fakeEndpointSliceSource.Delete(epSlice1)
	sgWait(t, "delete eps", cont,
		map[string]apicapi.ApicSlice{name: nil})

	cont.fakeEndpointSliceSource.Add(epSlice1)
	sgWait(t, "add eps", cont, expected)

	cont.fakeNodeSource.Delete(node1)
	cont.fakeNodeSource.Delete(node2)
	sgWait(t, "delete node", cont, map[string]apicapi.ApicSlice{name: nil})
	//reset the node annotations with diffrent values before adding the node
	node1.ObjectMeta.Annotations[metadata.ServiceEpAnnotation] =
		"{\"mac\":\"8a:35:a1:a6:e4:60\",\"ipv4\":\"10.6.1.5\"}"
	node2.ObjectMeta.Annotations[metadata.ServiceEpAnnotation] =
		"{\"mac\":\"a2:7e:45:57:a0:d4\",\"ipv4\":\"10.6.1.6\"}"

	cont.fakeNodeSource.Add(node1)
	cont.fakeNodeSource.Add(node2)
	sgWait(t, "add node", cont, expected)

	service1.Spec.Type = ""
	cont.fakeServiceSource.Add(service1)
	sgWait(t, "convert to non-lb", cont,
		map[string]apicapi.ApicSlice{name: nil})

	cont.stop()
}

func TestEndpointsliceIpIndex(t *testing.T) {
	ready := true
	service1 := service("ns1", "service1", "")
	service1.Spec.Type = ""
	service2 := service("ns1", "service2", "")
	service2.Spec.Type = ""
	cont := testController()
	defer cont.stop()

	slice := func(name, serviceName string, addresses ...string) *discovery.EndpointSlice {
		endpoints := make([]discovery.Endpoint, 0, len(addresses))
		for _, address := range addresses {
			endpoints = append(endpoints, discovery.Endpoint{
				Addresses:  []string{address},
				Conditions: discovery.EndpointConditions{Ready: &ready},
			})
		}
		result := endpointslice("ns1", name, endpoints, serviceName)
		result.Ports = []discovery.EndpointPort{endpointSlicePort(v1.ProtocolTCP, 8080, "http")}
		if net.ParseIP(addresses[0]).To4() == nil {
			result.AddressType = discovery.AddressTypeIPv6
		}
		return result
	}
	indexed := func(ip, serviceKey string) bool {
		cont.indexMutex.Lock()
		defer cont.indexMutex.Unlock()
		entries, _ := cont.endpointsIpIndex.ContainingNetworks(net.ParseIP(ip))
		for _, entry := range entries {
			if entry.(*ipIndexEntry).keys[serviceKey] {
				return true
			}
		}
		return false
	}

	cont.fakeServiceSource.Add(service1)
	cont.fakeServiceSource.Add(service2)
	cont.fakeEndpointSliceSource.Add(slice("name1", "service1", "1.1.1.1", "1.1.1.4"))
	cont.fakeEndpointSliceSource.Add(slice("name2", "service1", "1.1.1.2"))
	cont.run()
	tu.WaitForComp(t, "representatives added", 500*time.Millisecond, func() bool {
		return indexed("1.1.1.1", "ns1/service1") && indexed("1.1.1.2", "ns1/service1")
	})
	assert.False(t, indexed("1.1.1.4", "ns1/service1"), "only the representative IP is indexed for subnet discovery")

	cont.fakeEndpointSliceSource.Modify(slice("name1", "service1", "1.1.1.3"))
	tu.WaitForComp(t, "representative replaced", 500*time.Millisecond, func() bool {
		return !indexed("1.1.1.1", "ns1/service1") && indexed("1.1.1.2", "ns1/service1") && indexed("1.1.1.3", "ns1/service1")
	})

	cont.fakeEndpointSliceSource.Modify(slice("name2", "service2", "1.1.1.3", "1.1.1.1"))
	tu.WaitForComp(t, "representative relocated", 500*time.Millisecond, func() bool {
		return !indexed("1.1.1.2", "ns1/service1") && indexed("1.1.1.3", "ns1/service1") && indexed("1.1.1.3", "ns1/service2")
	})

	cont.fakeEndpointSliceSource.Add(slice("name3", "service2", "2001::1"))
	tu.WaitForComp(t, "IPv6 representative added", 500*time.Millisecond, func() bool {
		return indexed("2001::1", "ns1/service2")
	})
}

func newServicePolicyTestController(t *testing.T, mode string) *testAciController {
	t.Helper()
	cont := newIngressLifecycleController(t, mode)
	t.Cleanup(cont.endpointSlicePolicyQueue.ShutDown)
	return cont
}

func addServicePolicyTestPod(t *testing.T, cont *testAciController, name, ip string, ports ...v1.ContainerPort) *v1.Pod {
	t.Helper()
	pod := ingressLifecyclePod("testns", name, "backend", 8080)
	pod.Status.PodIP = ip
	pod.Status.PodIPs = []v1.PodIP{{IP: ip}}
	pod.Spec.Containers[0].Ports = ports
	assert.NoError(ingressLifecycleFatalT{t}, cont.podIndexer.Add(pod))
	return pod
}

func addServicePolicyTestService(t *testing.T, cont *testAciController, service *v1.Service) {
	t.Helper()
	assert.NoError(ingressLifecycleFatalT{t}, cont.serviceIndexer.Add(service))
	cont.serviceAdded(service)
}

func publishServicePolicyTestSlice(t *testing.T, cont *testAciController, slice *discovery.EndpointSlice) {
	t.Helper()
	assert.NoError(ingressLifecycleFatalT{t}, cont.endpointSliceIndexer.Add(slice))
	cont.endpointSliceAdded(slice)
	assert.False(ingressLifecycleFatalT{t}, cont.reconcileEndpointSlicePolicy(slice.Namespace+"/"+slice.Name), "complete slice must publish without retry")
}

func reconcileQueuedServicePolicySlice(t *testing.T, cont *testAciController, sliceKey string) {
	t.Helper()
	assert.Equal(ingressLifecycleFatalT{t}, 1, cont.endpointSlicePolicyQueue.Len())
	key, shutdown := cont.endpointSlicePolicyQueue.Get()
	assert.False(ingressLifecycleFatalT{t}, shutdown)
	defer cont.endpointSlicePolicyQueue.Done(key)
	assert.Equal(ingressLifecycleFatalT{t}, sliceKey, key)
	assert.False(ingressLifecycleFatalT{t}, cont.reconcileEndpointSlicePolicy(sliceKey))
	cont.endpointSlicePolicyQueue.Forget(key)
}

func TestLoadBalancerStatusRetryPreservesCachedService(t *testing.T) {
	cont := newServicePolicyTestController(t, "legacy")
	cont.config.StaticServiceIpPool = []ipam.IpRange{{
		Start: net.ParseIP("192.0.2.10"), End: net.ParseIP("192.0.2.11"),
	}}
	cont.initIpam()
	cont.serviceSyncEnabled = true
	svc := npservice("testns", "web", "10.96.0.1", []v1.ServicePort{
		servicePort("http", v1.ProtocolTCP, 18080, 8080),
	})
	svc.Spec.LoadBalancerIP = "192.0.2.11"
	svc.Status.LoadBalancer.Ingress = []v1.LoadBalancerIngress{{IP: "192.0.2.10"}}
	svc.Status.Conditions = []metav1.Condition{{Type: "LbIpamAllocation", Status: metav1.ConditionFalse}}
	oldStatus := svc.Status.DeepCopy()
	addServicePolicyTestService(t, cont, svc)

	number := 8080
	policy := netpol("testns", "allow-web", &metav1.LabelSelector{}, nil,
		[]v1net.NetworkPolicyEgressRule{egressRule([]v1net.NetworkPolicyPort{port(&tcp, &number)}, nil)},
		[]v1net.PolicyType{v1net.PolicyTypeEgress})
	addIngressLifecyclePolicy(t, cont, policy)
	renderIngressLifecycleQueue(t, cont, "testns/allow-web")
	assert.Equal(t, []string{"tcp/18080/10.96.0.1", "tcp/18080/192.0.2.10"}, servicePolicyTestFrontendPorts(t, cont, policy))

	var persisted *v1.Service
	statusWrites := 0
	cont.updateServiceStatus = func(updated *v1.Service) (*v1.Service, error) {
		statusWrites++
		assert.NotSame(t, svc, updated)
		assert.Equal(t, []v1.LoadBalancerIngress{{IP: "192.0.2.11"}}, updated.Status.LoadBalancer.Ingress)
		assert.Len(ingressLifecycleFatalT{t}, updated.Status.Conditions, 1)
		assert.Equal(t, metav1.ConditionTrue, updated.Status.Conditions[0].Status)
		if statusWrites == 1 {
			return nil, fmt.Errorf("status write failed")
		}
		persisted = updated.DeepCopy()
		return persisted, nil
	}
	assert.True(t, cont.handleServiceUpdate(svc), "a failed status write must be retried")
	assert.Equal(t, *oldStatus, svc.Status)
	assert.False(t, cont.handleServiceUpdate(svc))
	assert.Equal(t, 2, statusWrites)
	assert.Equal(t, *oldStatus, svc.Status)

	// Deliver the newly persisted status as the subsequent watch notification.
	assert.NotNil(ingressLifecycleFatalT{t}, persisted)
	assert.NoError(ingressLifecycleFatalT{t}, cont.serviceIndexer.Update(persisted))
	cont.serviceUpdated(svc, persisted)
	renderIngressLifecycleQueue(t, cont, "testns/allow-web")
	assert.Equal(t, []string{"tcp/18080/10.96.0.1", "tcp/18080/192.0.2.11"}, servicePolicyTestFrontendPorts(t, cont, policy))
}

func servicePolicyTestSlice(name, serviceName, portName, podName, ip string, protocol v1.Protocol, number int32) *discovery.EndpointSlice {
	return makeEpSlice("testns", name, []discovery.Endpoint{{
		Addresses: []string{ip},
		TargetRef: &v1.ObjectReference{Kind: "Pod", Namespace: "testns", Name: podName},
	}}, []discovery.EndpointPort{endpointSlicePort(protocol, number, portName)}, serviceName)
}

func TestServiceNamedTargetPortBasic(t *testing.T) {
	cont := newServicePolicyTestController(t, "legacy")
	const svcKey = "testns/web-service"
	const sliceKey = "testns/web-service-abc"
	port := portNameProtocol{"http", v1.ProtocolTCP}
	addServicePolicyTestPod(t, cont, "pod1", "10.1.1.10",
		v1.ContainerPort{Name: "http-port", Protocol: v1.ProtocolTCP, ContainerPort: 8080})
	epSlice := servicePolicyTestSlice("web-service-abc", "web-service", "http", "pod1", "10.1.1.10", v1.ProtocolTCP, 8080)
	publishServicePolicyTestSlice(t, cont, epSlice)

	sliceKeys := map[string]bool{sliceKey: true}
	entry := cont.namedPortServiceIndex[svcKey].ports[port]
	assert.NotNil(ingressLifecycleFatalT{t}, entry)
	assert.Equal(t, map[string]int{sliceKey: 8080}, entry.resolvedPortBySlice)
	assert.Equal(t, map[int]map[string]bool{8080: sliceKeys}, entry.sliceKeysByPodPortName["http-port"])
	assert.Contains(t, cont.targetPortIndex, "TCP-num-8080", "slice facts are published before the Service arrives")
	assert.Equal(t, targetPortFromSlice, cont.targetPortIndex["TCP-name-http-port"][svcKey])

	service := npservice("testns", "web-service", "10.96.0.1", []v1.ServicePort{
		servicePortNamed("http", v1.ProtocolTCP, 80, "http-port"),
	})
	addServicePolicyTestService(t, cont, service)
	assert.True(t, cont.namedTargetServices[svcKey])
	assert.Equal(t, map[string]int{sliceKey: 8080}, cont.namedPortServiceIndex[svcKey].ports[port].resolvedPortBySlice)
}

func TestServiceNamedTargetPortMultiplePods(t *testing.T) {
	cont := newServicePolicyTestController(t, "legacy")
	const svcKey = "testns/web-service"
	service := npservice("testns", "web-service", "10.96.0.1", []v1.ServicePort{
		servicePortNamed("http", v1.ProtocolTCP, 80, "http-port"),
	})
	addServicePolicyTestService(t, cont, service)
	for i, number := range []int32{8080, 9090} {
		name, ip := fmt.Sprintf("pod%d", i+1), fmt.Sprintf("10.1.1.%d", 10+i)
		ports := []v1.ContainerPort{{Name: "http-port", Protocol: v1.ProtocolTCP, ContainerPort: number}}
		if i == 0 {
			ports = append(ports, v1.ContainerPort{Name: "one-only", Protocol: v1.ProtocolTCP, ContainerPort: number})
		}
		addServicePolicyTestPod(t, cont, name, ip, ports...)
		epSlice := servicePolicyTestSlice(fmt.Sprintf("web-service-abc%d", i+1), "web-service", "http", name, ip, v1.ProtocolTCP, number)
		publishServicePolicyTestSlice(t, cont, epSlice)
	}
	entry := cont.namedPortServiceIndex[svcKey].ports[portNameProtocol{"http", v1.ProtocolTCP}]
	assert.NotNil(ingressLifecycleFatalT{t}, entry)
	assert.Equal(t, map[string]int{"testns/web-service-abc1": 8080, "testns/web-service-abc2": 9090}, entry.resolvedPortBySlice)
	assert.Equal(t, map[int]map[string]bool{
		8080: {"testns/web-service-abc1": true},
		9090: {"testns/web-service-abc2": true},
	}, entry.sliceKeysByPodPortName["http-port"], "one Pod port name may resolve to different ports across slices")
	assert.NotContains(t, cont.targetPortIndex, "TCP-num-8080", "a single number cannot cover both slices")
	assert.NotContains(t, cont.targetPortIndex, "TCP-name-one-only", "a Pod port name must match every slice to nominate the Service")
	assert.Equal(t, targetPortFromSlice, cont.targetPortIndex["TCP-name-http-port"][svcKey])
}

func TestServiceNamedTargetPortUpdate(t *testing.T) {
	cont := newServicePolicyTestController(t, "legacy")
	const svcKey = "testns/web-service"
	const sliceKey = "testns/web-service-abc"
	service := npservice("testns", "web-service", "10.96.0.1", []v1.ServicePort{
		servicePortNamed("web", v1.ProtocolTCP, 80, "http-port"),
	})
	addServicePolicyTestService(t, cont, service)
	addServicePolicyTestPod(t, cont, "pod1", "10.1.1.10",
		v1.ContainerPort{Name: "http-port", Protocol: v1.ProtocolTCP, ContainerPort: 8080},
		v1.ContainerPort{Name: "https-port", Protocol: v1.ProtocolTCP, ContainerPort: 9090})
	slice := servicePolicyTestSlice("web-service-abc", "web-service", "web", "pod1", "10.1.1.10", v1.ProtocolTCP, 8080)
	publishServicePolicyTestSlice(t, cont, slice)
	assert.Equal(t, targetPortFromSlice, cont.targetPortIndex["TCP-name-http-port"][svcKey])

	updatedService := service.DeepCopy()
	updatedService.Spec.Ports[0] = servicePortNamed("web", v1.ProtocolTCP, 80, "https-port")
	assert.NoError(ingressLifecycleFatalT{t}, cont.serviceIndexer.Update(updatedService))
	cont.serviceUpdated(service, updatedService)
	assert.Contains(t, cont.targetPortIndex, "TCP-num-8080", "Service updates preserve slice contributions")
	assert.Equal(t, targetPortFromSlice, cont.targetPortIndex["TCP-name-http-port"][svcKey])
	assert.NotContains(t, cont.targetPortIndex, "TCP-name-https-port")

	updatedSlice := slice.DeepCopy()
	updatedSlice.Ports[0] = endpointSlicePort(v1.ProtocolTCP, 9090, "web")
	assert.NoError(ingressLifecycleFatalT{t}, cont.endpointSliceIndexer.Update(updatedSlice))
	cont.endpointSliceUpdated(slice, updatedSlice)
	assert.False(t, cont.reconcileEndpointSlicePolicy(sliceKey))
	assert.NotContains(t, cont.targetPortIndex, "TCP-num-8080")
	assert.NotContains(t, cont.targetPortIndex, "TCP-name-http-port")
	assert.Contains(t, cont.targetPortIndex, "TCP-num-9090")
	assert.Equal(t, targetPortFromSlice, cont.targetPortIndex["TCP-name-https-port"][svcKey])

	incompleteRef := updatedSlice.DeepCopy()
	incompleteRef.Endpoints[0].TargetRef.Namespace = ""
	assert.NoError(ingressLifecycleFatalT{t}, cont.endpointSliceIndexer.Update(incompleteRef))
	cont.endpointSliceUpdated(updatedSlice, incompleteRef)
	assert.False(t, cont.reconcileEndpointSlicePolicy(sliceKey))
	assert.Equal(t, targetPortFromSlice, cont.targetPortIndex["TCP-name-https-port"][svcKey])
	assert.Equal(t, targetPortFromSlice, cont.targetPortIndex["TCP-num-9090"][svcKey])
	assert.Equal(t, []string{"10.1.1.10"}, cont.namedPortServiceIndex[svcKey].representatives[sliceKey])
}

func TestServicePolicyEndpointSliceUpdateDelay(t *testing.T) {
	cont := newServicePolicyTestController(t, "legacy")
	cont.config.ServiceGraphEndpointAddDelay = serviceGraphEpAddDelay{
		Delay:    60,
		Services: []delayService{{Name: "web", Namespace: "testns"}},
	}
	const sliceKey = "testns/web-1"
	oldSlice := servicePolicyTestSlice("web-1", "web", "public", "backend", "10.1.0.10", v1.ProtocolTCP, 8080)
	updated := oldSlice.DeepCopy()
	updated.Ports[0] = endpointSlicePort(v1.ProtocolTCP, 9090, "public")
	cont.endpointSliceUpdated(oldSlice, updated)
	assert.Zero(t, cont.endpointSlicePolicyQueue.Len(), "policy update must wait for the graph delay")
	assert.Len(ingressLifecycleFatalT{t}, cont.delayedEpSlices, 1)

	cont.delayedEpSlices[0].DelayedTime = time.Now().Add(-time.Second)
	cont.processDelayedEpSlices()
	assert.Equal(ingressLifecycleFatalT{t}, 1, cont.endpointSlicePolicyQueue.Len())
	key, shutdown := cont.endpointSlicePolicyQueue.Get()
	assert.False(t, shutdown)
	assert.Equal(t, sliceKey, key)
	cont.endpointSlicePolicyQueue.Done(key)

	removed := updated.DeepCopy()
	removed.Endpoints = nil
	cont.endpointSliceUpdated(updated, removed)
	assert.Equal(t, 1, cont.endpointSlicePolicyQueue.Len(), "endpoint removal bypasses the delay")
}

func TestServicePolicyEndpointSliceEmptyServiceLabel(t *testing.T) {
	cont := newServicePolicyTestController(t, "legacy")
	cont.config.ServiceGraphEndpointAddDelay = serviceGraphEpAddDelay{
		Delay:    60,
		Services: []delayService{{Name: "web", Namespace: "testns"}},
	}
	const serviceKey, sliceKey = "testns/web", "testns/web-1"
	addServicePolicyTestPod(t, cont, "backend", "10.1.0.10")
	slice := servicePolicyTestSlice("web-1", "web", "public", "backend", "10.1.0.10", v1.ProtocolTCP, 8080)
	publishServicePolicyTestSlice(t, cont, slice)
	assert.Equal(t, serviceKey, cont.endpointSliceServiceKeys[sliceKey])
	assert.Equal(ingressLifecycleFatalT{t}, 1, cont.endpointSlicePolicyQueue.Len())
	key, _ := cont.endpointSlicePolicyQueue.Get()
	cont.endpointSlicePolicyQueue.Done(key)

	updated := slice.DeepCopy()
	updated.Labels[discovery.LabelServiceName] = ""
	assert.NoError(ingressLifecycleFatalT{t}, cont.endpointSliceIndexer.Update(updated))
	cont.endpointSliceUpdated(slice, updated)
	assert.Equal(t, 1, cont.serviceQueue.Len(), "an empty label must not enqueue another Service key")
	assert.Equal(ingressLifecycleFatalT{t}, 1, cont.endpointSlicePolicyQueue.Len())
	key, _ = cont.endpointSlicePolicyQueue.Get()
	defer cont.endpointSlicePolicyQueue.Done(key)
	assert.Equal(ingressLifecycleFatalT{t}, sliceKey, key)
	assert.False(t, cont.reconcileEndpointSlicePolicy(sliceKey))
	assert.NotContains(t, cont.endpointSliceServiceKeys, sliceKey)
	assert.NotContains(t, cont.namedPortServiceIndex, serviceKey)
}

func TestServicePolicyEndpointSliceQueueing(t *testing.T) {
	cont := newServicePolicyTestController(t, "legacy")
	const serviceKey, sliceKey = "testns/web", "testns/web-1"
	service := npservice("testns", "web", "10.96.0.1", []v1.ServicePort{
		servicePortNamed("public", v1.ProtocolTCP, 8081, "http"),
	})
	addServicePolicyTestService(t, cont, service)
	http := v1.ContainerPort{Name: "http", ContainerPort: 8080}
	allow := v1.ContainerPort{Name: "allow", ContainerPort: 8080}
	addServicePolicyTestPod(t, cont, "first", "10.1.0.10", http, allow)
	addServicePolicyTestPod(t, cont, "second", "10.1.0.20", http)
	addServicePolicyTestPod(t, cont, "replacement", "10.1.0.21", http)
	slice := servicePolicyTestSlice("web-1", "web", "public", "first", "10.1.0.10", v1.ProtocolTCP, 8080)
	second := servicePolicyTestSlice("web-2", "web", "public", "second", "10.1.0.20", v1.ProtocolTCP, 8080)
	slice.Endpoints = append(slice.Endpoints, second.Endpoints[0])
	publishServicePolicyTestSlice(t, cont, slice)

	protocolTCP, protocolUDP := v1.ProtocolTCP, v1.ProtocolUDP
	podPortName, number := intstr.FromString("allow"), intstr.FromInt(8080)
	egress := []v1net.PolicyType{v1net.PolicyTypeEgress}
	tcpPolicy := netpol("testns", "tcp-named-port", &metav1.LabelSelector{}, nil, []v1net.NetworkPolicyEgressRule{{
		Ports: []v1net.NetworkPolicyPort{{Protocol: &protocolTCP, Port: &podPortName}},
	}}, egress)
	udpPolicy := tcpPolicy.DeepCopy()
	udpPolicy.Name = "udp-named-port"
	udpPolicy.Spec.Egress[0].Ports[0].Protocol = &protocolUDP
	peerPolicy := netpol("testns", "peer", &metav1.LabelSelector{}, nil, []v1net.NetworkPolicyEgressRule{{
		Ports: []v1net.NetworkPolicyPort{{Protocol: &protocolTCP, Port: &number}},
		To:    []v1net.NetworkPolicyPeer{{IPBlock: &v1net.IPBlock{CIDR: "10.1.0.10/32"}}},
	}}, egress)
	for _, policy := range []*v1net.NetworkPolicy{tcpPolicy, udpPolicy, peerPolicy} {
		addIngressLifecyclePolicy(t, cont, policy)
	}
	renderIngressLifecycleQueue(t, cont, "testns/tcp-named-port", "testns/udp-named-port", "testns/peer")
	assert.Empty(t, cont.serviceAugmentConsumers(map[string]bool{serviceKey: true}))

	// The replacement changes an address and Pod reference while preserving
	// the slice's backend number and common Pod port names.
	updated := slice.DeepCopy()
	updated.Endpoints[1].Addresses = []string{"10.1.0.21"}
	updated.Endpoints[1].TargetRef.Name = "replacement"
	assert.NoError(ingressLifecycleFatalT{t}, cont.endpointSliceIndexer.Update(updated))
	cont.endpointSliceUpdated(slice, updated)
	assert.False(t, cont.reconcileEndpointSlicePolicy(sliceKey))
	renderIngressLifecycleQueue(t, cont, "testns/peer")

	// Removing the second endpoint makes the Pod port name common without changing
	// either the backend number or the representative used for discovery.
	covered := updated.DeepCopy()
	covered.Endpoints = covered.Endpoints[:1]
	assert.NoError(ingressLifecycleFatalT{t}, cont.endpointSliceIndexer.Update(covered))
	cont.endpointSliceUpdated(updated, covered)
	assert.False(t, cont.reconcileEndpointSlicePolicy(sliceKey))
	renderIngressLifecycleQueue(t, cont, "testns/tcp-named-port", "testns/udp-named-port", "testns/peer")
	assert.Equal(t, []string{"tcp/8081/10.96.0.1"}, servicePolicyTestFrontendPorts(t, cont, tcpPolicy))
	assert.Empty(t, servicePolicyTestFrontendPorts(t, cont, udpPolicy))

	assert.NoError(ingressLifecycleFatalT{t}, cont.endpointSliceIndexer.Delete(covered))
	cont.endpointSliceDeleted(covered)
	assert.False(t, cont.reconcileEndpointSlicePolicy(sliceKey))
	renderIngressLifecycleQueue(t, cont, "testns/tcp-named-port", "testns/udp-named-port", "testns/peer")
	assert.Empty(t, servicePolicyTestFrontendPorts(t, cont, tcpPolicy))
}

func TestServiceNamedTargetPortDeletion(t *testing.T) {
	cont := newServicePolicyTestController(t, "legacy")
	const svcKey = "testns/web-service"
	const sliceKey = "testns/web-service-abc"
	metrics := portNameProtocol{"metrics", v1.ProtocolTCP}
	service := npservice("testns", "web-service", "10.96.0.1", []v1.ServicePort{
		servicePortNamed("http", v1.ProtocolTCP, 80, "http-port"),
		servicePort("metrics", v1.ProtocolTCP, 81, 8080),
	})
	addServicePolicyTestService(t, cont, service)
	assert.True(t, cont.namedTargetServices[svcKey])
	assert.NotContains(t, cont.namedPortServiceIndex, svcKey, "Service declarations do not populate the slice index")
	assert.Equal(t, targetPortFromService, cont.targetPortIndex["TCP-num-8080"][svcKey])
	addServicePolicyTestPod(t, cont, "pod1", "10.1.1.10",
		v1.ContainerPort{Name: "http-port", Protocol: v1.ProtocolTCP, ContainerPort: 8080})
	slice := servicePolicyTestSlice("web-service-abc", "web-service", "http", "pod1", "10.1.1.10", v1.ProtocolTCP, 8080)
	slice.Ports = append(slice.Ports, endpointSlicePort(v1.ProtocolTCP, 8080, "metrics"))
	publishServicePolicyTestSlice(t, cont, slice)
	assert.Contains(t, cont.namedPortServiceIndex[svcKey].ports[metrics].resolvedPortBySlice, sliceKey)
	assert.Equal(t, targetPortFromService|targetPortFromSlice, cont.targetPortIndex["TCP-num-8080"][svcKey])

	remainingPort := slice.DeepCopy()
	remainingPort.Ports = remainingPort.Ports[1:]
	assert.NoError(ingressLifecycleFatalT{t}, cont.endpointSliceIndexer.Update(remainingPort))
	cont.endpointSliceUpdated(slice, remainingPort)
	assert.False(t, cont.reconcileEndpointSlicePolicy(sliceKey))
	assert.NotContains(t, cont.namedPortServiceIndex[svcKey].ports, portNameProtocol{"http", v1.ProtocolTCP})
	assert.Equal(t, targetPortFromService|targetPortFromSlice, cont.targetPortIndex["TCP-num-8080"][svcKey])
	assert.Equal(t, targetPortFromSlice, cont.targetPortIndex["TCP-name-http-port"][svcKey])

	// The informer can store the updated Service before its callback runs.
	updatedService := service.DeepCopy()
	updatedService.Spec.Ports[1] = servicePort("metrics", v1.ProtocolTCP, 81, 7070)
	assert.NoError(ingressLifecycleFatalT{t}, cont.serviceIndexer.Update(updatedService))
	assert.NoError(ingressLifecycleFatalT{t}, cont.endpointSliceIndexer.Delete(remainingPort))
	cont.endpointSliceDeleted(remainingPort)
	assert.False(t, cont.reconcileEndpointSlicePolicy(sliceKey))
	assert.NotContains(t, cont.namedPortServiceIndex, svcKey, "the last slice removes the slice index entry")
	assert.Equal(t, targetPortFromService, cont.targetPortIndex["TCP-num-8080"][svcKey],
		"the declared target still owns this membership")
	assert.NotContains(t, cont.targetPortIndex, "TCP-name-http-port")
	assert.NotContains(t, cont.targetPortIndex, "TCP-num-7070", "the slice worker cannot publish Service declarations")

	cont.serviceUpdated(service, updatedService)
	assert.NotContains(t, cont.namedPortServiceIndex, svcKey)
	assert.NotContains(t, cont.targetPortIndex, "TCP-num-8080")
	assert.Equal(t, targetPortFromService, cont.targetPortIndex["TCP-num-7070"][svcKey])

	assert.NoError(ingressLifecycleFatalT{t}, cont.serviceIndexer.Delete(updatedService))
	// A missed delete can carry an older Service than the one that owns the published target.
	cont.serviceDeleted(cache.DeletedFinalStateUnknown{Key: svcKey, Obj: service})
	assert.NotContains(t, cont.namedPortServiceIndex, svcKey)
	assert.NotContains(t, cont.namedTargetServices, svcKey)
	assert.NotContains(t, cont.targetPortIndex, "TCP-num-7070")
}

func TestServiceNamedTargetPortEndpointSliceDeletion(t *testing.T) {
	cont := newServicePolicyTestController(t, "legacy")
	const svcKey = "testns/web-service"
	const firstSliceKey = "testns/web-service-abc"
	const secondSliceKey = "testns/web-service-def"
	service := npservice("testns", "web-service", "10.96.0.1", []v1.ServicePort{
		servicePortNamed("http", v1.ProtocolTCP, 80, "http-port"),
	})
	addServicePolicyTestService(t, cont, service)
	addServicePolicyTestPod(t, cont, "pod1", "10.1.1.10",
		v1.ContainerPort{Name: "http-port", Protocol: v1.ProtocolTCP, ContainerPort: 8080})
	first := servicePolicyTestSlice("web-service-abc", "web-service", "http", "pod1", "10.1.1.10", v1.ProtocolTCP, 8080)
	second := first.DeepCopy()
	second.Name = "web-service-def"
	publishServicePolicyTestSlice(t, cont, first)
	publishServicePolicyTestSlice(t, cont, second)
	assert.Len(t, cont.namedPortServiceIndex[svcKey].representatives, 2)

	assert.NoError(ingressLifecycleFatalT{t}, cont.endpointSliceIndexer.Delete(first))
	cont.endpointSliceDeleted(first)
	assert.False(t, cont.reconcileEndpointSlicePolicy(firstSliceKey))
	assert.Len(t, cont.namedPortServiceIndex[svcKey].representatives, 1)
	assert.NotContains(t, cont.endpointSliceServiceKeys, firstSliceKey)
	hasIP, err := cont.endpointsIpIndex.Contains(net.ParseIP("10.1.1.10"))
	assert.NoError(t, err)
	assert.True(t, hasIP, "the remaining slice still supplies this representative IP")
	assert.Contains(t, cont.targetPortIndex, "TCP-num-8080")
	assert.Equal(t, targetPortFromSlice, cont.targetPortIndex["TCP-name-http-port"][svcKey])

	assert.NoError(ingressLifecycleFatalT{t}, cont.endpointSliceIndexer.Delete(second))
	cont.endpointSliceDeleted(second)
	assert.False(t, cont.reconcileEndpointSlicePolicy(secondSliceKey))
	hasIP, err = cont.endpointsIpIndex.Contains(net.ParseIP("10.1.1.10"))
	assert.NoError(t, err)
	assert.False(t, hasIP)
	assert.NotContains(t, cont.namedPortServiceIndex, svcKey)
	assert.True(t, cont.namedTargetServices[svcKey], "the Service still declares its named target")
	assert.NotContains(t, cont.endpointSliceServiceKeys, secondSliceKey)
	assert.NotContains(t, cont.targetPortIndex, "TCP-num-8080")
	assert.NotContains(t, cont.targetPortIndex, "TCP-name-http-port")
}

func TestServicePolicySlicePublishesBeforePodResolution(t *testing.T) {
	cont := newServicePolicyTestController(t, "legacy")
	const serviceKey, sliceKey = "testns/web", "testns/web-1"
	service := npservice("testns", "web", "10.96.0.1", []v1.ServicePort{
		servicePortNamed("public", v1.ProtocolTCP, 80, "http"),
	})
	addServicePolicyTestService(t, cont, service)
	backend := addServicePolicyTestPod(t, cont, "backend", "10.1.0.10",
		v1.ContainerPort{Name: "http", Protocol: v1.ProtocolTCP, ContainerPort: 8080})
	initial := servicePolicyTestSlice("web-1", "web", "public", "backend", "10.1.0.10", v1.ProtocolTCP, 8080)
	initial.Endpoints[0].TargetRef.UID = backend.UID
	assert.NoError(ingressLifecycleFatalT{t}, cont.endpointSliceIndexer.Add(initial))
	cont.endpointSliceAdded(initial)
	reconcileQueuedServicePolicySlice(t, cont, sliceKey)
	assert.Equal(t, targetPortFromSlice, cont.targetPortIndex["TCP-name-http"][serviceKey])

	next := ingressLifecyclePod("testns", "next", "backend", 9090)
	next.Status.PodIP = "10.1.0.11"
	next.Status.PodIPs = []v1.PodIP{{IP: next.Status.PodIP}}
	pending := servicePolicyTestSlice("web-1", "web", "public", "next", "10.1.0.11", v1.ProtocolTCP, 9090)
	pending.Endpoints[0].TargetRef.UID = next.UID
	assert.NoError(ingressLifecycleFatalT{t}, cont.endpointSliceIndexer.Update(pending))
	cont.endpointSliceUpdated(initial, pending)
	reconcileQueuedServicePolicySlice(t, cont, sliceKey)
	assert.Equal(t, []string{"10.1.0.11"}, cont.namedPortServiceIndex[serviceKey].representatives[sliceKey])
	assert.Equal(t, serviceKey, cont.endpointSliceServiceKeys[sliceKey])
	assert.NotContains(t, cont.targetPortIndex, "TCP-num-8080")
	assert.Equal(t, targetPortFromSlice, cont.targetPortIndex["TCP-num-9090"][serviceKey])
	assert.NotContains(t, cont.targetPortIndex, "TCP-name-http", "withdraw names from the old slice version")
	hasIP, err := cont.endpointsIpIndex.Contains(net.ParseIP("10.1.0.11"))
	assert.NoError(t, err)
	assert.True(t, hasIP, "publish the address even while the Pod is absent")

	stale := next.DeepCopy()
	stale.UID = "next-stale"
	addIngressLifecyclePod(t, cont, stale)
	reconcileQueuedServicePolicySlice(t, cont, sliceKey)
	assert.NotContains(t, cont.targetPortIndex, "TCP-name-http", "a cached Pod at the address must match the reference UID")

	updateIngressLifecyclePod(t, cont, stale, next)
	reconcileQueuedServicePolicySlice(t, cont, sliceKey)
	assert.Equal(t, targetPortFromSlice, cont.targetPortIndex["TCP-name-http"][serviceKey])
	entry := cont.namedPortServiceIndex[serviceKey].ports[portNameProtocol{"public", v1.ProtocolTCP}]
	assert.NotNil(ingressLifecycleFatalT{t}, entry)
	assert.Equal(t, map[int]map[string]bool{9090: {sliceKey: true}}, entry.sliceKeysByPodPortName["http"])
}

func TestServicePolicyEndpointSlicePodAddressChanges(t *testing.T) {
	cont := newServicePolicyTestController(t, "legacy")
	pod := ingressLifecyclePod("testns", "backend", "web", 8080)
	pod.Status.Phase = v1.PodRunning
	const ipv6 = "fd00::10"
	ipv4Slice := servicePolicyTestSlice("web-v4", "web", "public", pod.Name, pod.Status.PodIP, v1.ProtocolTCP, 8080)
	ipv6Slice := servicePolicyTestSlice("web-v6", "web", "public", pod.Name, ipv6, v1.ProtocolTCP, 8080)
	ipv6Slice.AddressType = discovery.AddressTypeIPv6
	assert.NoError(ingressLifecycleFatalT{t}, cont.endpointSliceIndexer.Add(ipv4Slice))
	assert.NoError(ingressLifecycleFatalT{t}, cont.endpointSliceIndexer.Add(ipv6Slice))

	dualStack := pod.DeepCopy()
	dualStack.Status.PodIPs = []v1.PodIP{{IP: pod.Status.PodIP}, {IP: ipv6}}
	replacement := dualStack.DeepCopy()
	replacement.UID = "backend-replacement"
	completed := dualStack.DeepCopy()
	completed.Status.Phase = v1.PodSucceeded
	for _, tc := range []struct {
		name           string
		oldPod, newPod *v1.Pod
		wantSliceKeys  []string
	}{
		{"add secondary IP", pod, dualStack, []string{"testns/web-v6"}},
		{"remove secondary IP", dualStack, pod, []string{"testns/web-v6"}},
		{"replace Pod at the same addresses", dualStack, replacement, []string{"testns/web-v4", "testns/web-v6"}},
		{"complete Pod with the same addresses", dualStack, completed, []string{"testns/web-v4", "testns/web-v6"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			updateIngressLifecyclePod(t, cont, tc.oldPod, tc.newPod)
			var queued []string
			for cont.endpointSlicePolicyQueue.Len() > 0 {
				key, shutdown := cont.endpointSlicePolicyQueue.Get()
				assert.False(ingressLifecycleFatalT{t}, shutdown)
				queued = append(queued, key.(string))
				cont.endpointSlicePolicyQueue.Done(key)
			}
			assert.ElementsMatch(t, tc.wantSliceKeys, queued)
		})
	}
}

func TestServicePolicyReconcilesRefLessNonRepresentativePod(t *testing.T) {
	cont := newServicePolicyTestController(t, "legacy")
	const serviceKey, sliceKey = "testns/web", "testns/web-1"
	first := ingressLifecyclePod("testns", "first", "backend", 8080)
	first.Status.PodIPs = []v1.PodIP{{IP: first.Status.PodIP}, {IP: "fd00::10"}}
	addIngressLifecyclePod(t, cont, first)
	second := ingressLifecyclePod("testns", "second", "backend", 8080)
	second.Status.PodIP = "10.1.0.11"
	addIngressLifecyclePod(t, cont, second)

	slice := servicePolicyTestSlice("web-1", "web", "public", "first", "fd00:0:0::10", v1.ProtocolTCP, 8080)
	slice.AddressType = discovery.AddressTypeIPv6
	slice.Endpoints[0].TargetRef = nil
	slice.Endpoints = append(slice.Endpoints, discovery.Endpoint{Addresses: []string{"fd00:0:0::11"}})
	assert.NoError(ingressLifecycleFatalT{t}, cont.endpointSliceIndexer.Add(slice))
	cont.endpointSliceAdded(slice)
	assert.Equal(ingressLifecycleFatalT{t}, 1, cont.endpointSlicePolicyQueue.Len())
	item, shutdown := cont.endpointSlicePolicyQueue.Get()
	assert.False(ingressLifecycleFatalT{t}, shutdown)
	assert.Equal(ingressLifecycleFatalT{t}, sliceKey, item)
	assert.False(ingressLifecycleFatalT{t}, cont.reconcileEndpointSlicePolicy(sliceKey))
	assert.NotContains(t, cont.targetPortIndex, "TCP-name-http")
	assert.Equal(t, targetPortFromSlice, cont.targetPortIndex["TCP-num-8080"][serviceKey])
	assert.Equal(t, []string{"fd00::10"}, cont.namedPortServiceIndex[serviceKey].representatives[sliceKey])

	withIPv6 := second.DeepCopy()
	withIPv6.Status.PodIPs = []v1.PodIP{{IP: second.Status.PodIP}, {IP: "fd00::11"}}
	updateIngressLifecyclePod(t, cont, second, withIPv6)
	assert.Zero(t, cont.endpointSlicePolicyQueue.Len(), "the address update dirties the in-flight key")
	cont.endpointSlicePolicyQueue.Forget(item)
	cont.endpointSlicePolicyQueue.Done(item)
	reconcileQueuedServicePolicySlice(t, cont, sliceKey)
	assert.Equal(t, targetPortFromSlice, cont.targetPortIndex["TCP-name-http"][serviceKey],
		"a secondary IP may supply the last missing Pod's names")

	reordered := withIPv6.DeepCopy()
	reordered.Status.PodIPs[0], reordered.Status.PodIPs[1] = reordered.Status.PodIPs[1], reordered.Status.PodIPs[0]
	reordered.Status.PodIP = reordered.Status.PodIPs[0].IP
	updateIngressLifecyclePod(t, cont, withIPv6, reordered)
	assert.Zero(t, cont.endpointSlicePolicyQueue.Len(), "the same address claims need no slice reconcile")

	terminal := reordered.DeepCopy()
	terminal.Status.Phase = v1.PodSucceeded
	updateIngressLifecyclePod(t, cont, reordered, terminal)
	reconcileQueuedServicePolicySlice(t, cont, sliceKey)
	assert.NotContains(t, cont.targetPortIndex, "TCP-name-http", "a terminal Pod must release its address claim")
	assert.Equal(t, targetPortFromSlice, cont.targetPortIndex["TCP-num-8080"][serviceKey])
}

func TestServicePolicyResolvesHostNetworkNamedPorts(t *testing.T) {
	cont := newServicePolicyTestController(t, "legacy")
	backend := ingressLifecyclePod("testns", "backend", "web", 8080)
	backend.Spec.HostNetwork = true
	backend.Spec.NodeName = "node1"
	assert.NoError(ingressLifecycleFatalT{t}, cont.podIndexer.Add(backend))

	portKey := portNameProtocol{"public", v1.ProtocolTCP}
	nodeIP := backend.Status.PodIP
	checkNames := func(name string, addresses []string, ref *v1.ObjectReference, wantNames map[string]bool) {
		t.Run(name, func(t *testing.T) {
			slice := servicePolicyTestSlice("web-1", "web", "public", backend.Name, nodeIP, v1.ProtocolTCP, 8080)
			slice.Endpoints[0].Addresses = addresses
			slice.Endpoints[0].TargetRef = ref
			ports, _ := cont.buildEndpointSlicePolicy(slice)
			assert.Equal(t, 8080, ports[portKey].resolvedPortNumber)
			assert.Equal(t, wantNames, ports[portKey].podPortNames)
		})
	}
	backendRef := &v1.ObjectReference{Kind: "Pod", Namespace: backend.Namespace, Name: backend.Name, UID: backend.UID}
	addresses := []string{nodeIP}
	http := map[string]bool{"http": true}
	noNames := map[string]bool{}
	checkNames("unique without reference", addresses, nil, http)
	checkNames("unique with reference", addresses, backendRef, http)
	t.Run("valid IP resolves port names alongside an invalid address", func(t *testing.T) {
		slice := servicePolicyTestSlice("web-1", "web", "public", backend.Name, nodeIP, v1.ProtocolTCP, 8080)
		slice.Endpoints[0].Addresses = []string{nodeIP, "backend.example"}
		ports, representativeIPs := cont.buildEndpointSlicePolicy(slice)
		assert.Equal(t, addresses, representativeIPs)
		assert.Equal(t, 8080, ports[portKey].resolvedPortNumber)
		assert.Equal(t, http, ports[portKey].podPortNames)
	})

	other := ingressLifecyclePod("testns", "other", "metrics", 8080)
	other.Spec.HostNetwork = true
	other.Spec.NodeName = backend.Spec.NodeName
	other.Spec.Containers[0].Ports[0].Name = "metrics"
	assert.NoError(ingressLifecycleFatalT{t}, cont.podIndexer.Add(other))
	otherRef := &v1.ObjectReference{Kind: "Pod", Namespace: other.Namespace, Name: other.Name, UID: other.UID}
	checkNames("shared IP without reference", addresses, nil, noNames)
	checkNames("shared IP with reference", addresses, otherRef, map[string]bool{"metrics": true})
	checkNames("shared IP with stale UID", addresses,
		&v1.ObjectReference{Kind: "Pod", Namespace: other.Namespace, Name: other.Name, UID: "stale"}, noNames)
	checkNames("shared IP with incomplete reference", addresses, &v1.ObjectReference{Kind: "Pod", Name: other.Name}, noNames)
	checkNames("reference must claim every address", []string{nodeIP, "10.1.0.11"}, otherRef, noNames)

	ordinary := ingressLifecyclePod("testns", "ordinary", "web", 8080)
	assert.NoError(ingressLifecycleFatalT{t}, cont.podIndexer.Add(ordinary))
	checkNames("shared IP with a regular Pod claimant", addresses, backendRef, noNames)
}

// Service annotation test with EndPointSlice
func TestServiceAnnotationWithEps(t *testing.T) {
	cont := sgCont()
	ready := true
	name := "kube_svc_testns_service1"
	nameS2 := "kube_svc_testns_service2"
	graphName := "kube_svc_global"
	cluster := func(nmap map[string]string) apicapi.ApicObject {
		var nodes []string
		for node := range nmap {
			nodes = append(nodes, node)
		}
		sort.Strings(nodes)
		dc, _ := apicDeviceCluster(graphName, "common", "service-physdom",
			"vlan-4001", nodes, nmap)
		return dc
	}
	twoNodeCluster := cluster(map[string]string{
		"node1": "topology/pod-1/paths-301/pathep-[eth1/33]",
		"node2": "topology/pod-1/paths-301/pathep-[eth1/34]",
	})
	graph := apicServiceGraph(graphName, "common", twoNodeCluster.GetDn())

	redirect := func(nmap seMap) apicapi.ApicObject {
		var nodes []string
		for node := range nmap {
			nodes = append(nodes, node)
		}
		sort.Strings(nodes)
		monPolDn := fmt.Sprintf("uni/tn-%s/ipslaMonitoringPol-%s",
			"common", "kube_monPol_kubernetes-service")
		dc, _ := cont.apicRedirectPol(name, "common", nodes,
			nmap, monPolDn, false)
		return dc
	}
	twoNodeRedirect := redirect(seMap{
		"node1": &metadata.ServiceEndpoint{
			HealthGroupDn: "uni/tn-common/svcCont/redirectHealthGroup-kube_svc_node1",
			Mac:           "8a:35:a1:a6:e4:60",
			Ipv4:          net.ParseIP("10.6.1.1"),
		},
		"node2": &metadata.ServiceEndpoint{
			HealthGroupDn: "uni/tn-common/svcCont/redirectHealthGroup-kube_svc_node2",
			Mac:           "a2:7e:45:57:a0:d4",
			Ipv4:          net.ParseIP("10.6.1.2"),
		},
	})
	oneNodeRedirect := redirect(seMap{
		"node1": &metadata.ServiceEndpoint{
			Mac:  "8a:35:a1:a6:e4:60",
			Ipv4: net.ParseIP("10.6.1.1"),
		},
	})
	extNet := apicExtNet(name, "common", "l3out", []string{"10.4.2.2"}, true, false)
	rsCons := apicExtNetCons(name, "common", "l3out", "ext1")
	filter := apicapi.NewVzFilter("common", name)
	filterDn := filter.GetDn()
	{
		fe := apicapi.NewVzEntry(filterDn, "0")
		fe.SetAttr("etherT", "ip")
		fe.SetAttr("prot", "tcp")
		fe.SetAttr("dFromPort", "80")
		fe.SetAttr("dToPort", "80")
		filter.AddChild(fe)
	}
	{
		fe := apicapi.NewVzEntry(filterDn, "1")
		fe.SetAttr("etherT", "ip")
		fe.SetAttr("prot", "udp")
		fe.SetAttr("dFromPort", "53")
		fe.SetAttr("dToPort", "53")
		filter.AddChild(fe)
	}
	s1Dcc := apicDevCtx(name, "common", graphName, graphName,
		"kube_bd_kubernetes-service", oneNodeRedirect.GetDn(), false)
	node_1 := "node1"
	node_2 := "node2"
	endpoints := []discovery.Endpoint{
		{
			Addresses: []string{
				"1.1.1.1",
			},
			Conditions: discovery.EndpointConditions{
				Ready: &ready,
			},
			NodeName: &node_1,
		},
		{
			Addresses: []string{
				"1.1.1.2",
			},
			Conditions: discovery.EndpointConditions{
				Ready: &ready,
			},
			NodeName: &node_2,
		},
	}
	endpoints1 := endpointslice("testns", "name", endpoints, "service1")
	service1 := service("testns", "service1", "10.4.2.2")
	service1.Spec.Ports = []v1.ServicePort{
		{
			Name:     "tcp_80",
			Protocol: "TCP",
			Port:     80,
		},
		{
			Name:     "udp_53",
			Protocol: "UDP",
			Port:     53,
		},
	}

	service1.Spec.Type = v1.ServiceTypeLoadBalancer
	service2 := service("testns", "service2", "")
	service2.Spec.Type = ""

	node1 := node("node1")
	node1.ObjectMeta.Annotations[metadata.ServiceEpAnnotation] =
		"{\"mac\":\"8a:35:a1:a6:e4:60\",\"ipv4\":\"10.6.1.1\"}"
	node2 := node("node2")
	node2.ObjectMeta.Annotations[metadata.ServiceEpAnnotation] =
		"{\"mac\":\"a2:7e:45:57:a0:d4\",\"ipv4\":\"10.6.1.2\"}"

	opflexDevice1 := apicapi.EmptyApicObject("opflexODev", "dev1")
	opflexDevice1.SetAttr("hostName", "node1")
	opflexDevice1.SetAttr("fabricPathDn",
		"topology/pod-1/paths-301/pathep-[eth1/33]")
	opflexDevice1.SetAttr("devType", "k8s")
	opflexDevice1.SetAttr("domName", "kube")
	opflexDevice1.SetAttr("ctrlrName", "kube")
	opflexDevice1.SetAttr("state", "connected")

	opflexDevice2 := apicapi.EmptyApicObject("opflexODev", "dev2")
	opflexDevice2.SetAttr("hostName", "node2")
	opflexDevice2.SetAttr("fabricPathDn",
		"topology/pod-1/paths-301/pathep-[eth1/34]")
	opflexDevice2.SetAttr("devType", "k8s")
	opflexDevice2.SetAttr("domName", "kube")
	opflexDevice2.SetAttr("ctrlrName", "kube")
	opflexDevice2.SetAttr("state", "connected")

	cont.serviceEndPoints = &serviceEndpointSlice{}
	cont.serviceEndPoints.(*serviceEndpointSlice).cont = &cont.AciController
	cont.config.AciVmmDomain = "kube"
	cont.config.AciVmmController = "kube"
	cont.fakeNodeSource.Add(node1)
	cont.fakeNodeSource.Add(node2)
	cont.fakeServiceSource.Add(service2)
	cont.run()
	cont.opflexDeviceChanged(opflexDevice1)
	cont.opflexDeviceChanged(opflexDevice2)
	cont.fakeEndpointSliceSource.Add(endpoints1)

	//Function to check if an object is present in the apic connection at a specific key
	sgPresentObject := func(t *testing.T, desc string, cont *testAciController,
		key string, expected string, present bool) {
		tu.WaitFor(t, desc, 500*time.Millisecond,
			func(last bool) (bool, error) {
				cont.indexMutex.Lock()
				defer cont.indexMutex.Unlock()
				var ok bool
				ds := cont.apicConn.GetDesiredState(key)
				for _, v := range ds {
					if _, ok = v[expected]; ok {
						break
					}
				}
				if ok == present {
					return true, nil
				}
				return false, nil
			})
		cont.log.Info("Finished waiting for ", desc)
	}

	service1.ObjectMeta.Annotations[metadata.ServiceContractScopeAnnotation] = "tenn"
	time.Sleep(2 * time.Second)
	cont.fakeServiceSource.Add(service1)
	sgPresentObject(t, "object absent check", cont, name, "vzBrCP", false)

	service1.ObjectMeta.Annotations[metadata.ServiceContractScopeAnnotation] = "global"
	time.Sleep(2 * time.Second)
	cont.fakeServiceSource.Modify(service1)
	contract := apicContract(name, "common", graphName, "global", false, false)
	expected := map[string]apicapi.ApicSlice{
		graphName: apicapi.PrepareApicSlice(apicapi.ApicSlice{twoNodeCluster,
			graph}, "kube", graphName),
		name: apicapi.PrepareApicSlice(apicapi.ApicSlice{twoNodeRedirect, extNet, contract, rsCons, filter, s1Dcc},
			"kube", name),
		nameS2: nil,
	}
	sgPresentObject(t, "object present check", cont, name, "vzBrCP", true)
	sgWait(t, "valid scope check", cont, expected)
	cont.stop()
}

// Service graph test with EndPoint slices
func TestServiceGraphiWithEps(t *testing.T) {
	cont := sgCont()
	ready := true
	graphName := "kube_svc_global"
	cluster := func(nmap map[string]string) apicapi.ApicObject {
		var nodes []string
		for node := range nmap {
			nodes = append(nodes, node)
		}
		sort.Strings(nodes)
		dc, _ := apicDeviceCluster(graphName, "common", "service-physdom",
			"vlan-4001", nodes, nmap)
		return dc
	}
	twoNodeCluster := cluster(map[string]string{
		"node1": "topology/pod-1/paths-301/pathep-[eth1/33]",
		"node2": "topology/pod-1/paths-301/pathep-[eth1/34]",
	})
	oneNodeCluster := cluster(map[string]string{
		"node1": "topology/pod-1/paths-301/pathep-[eth1/100]",
	})

	graph := apicServiceGraph(graphName, "common", twoNodeCluster.GetDn())

	name := "kube_svc_testns_service1"
	conScope := "context"
	nameS2 := "kube_svc_testns_service2"
	redirect := func(nmap seMap) apicapi.ApicObject {
		var nodes []string
		for node := range nmap {
			nodes = append(nodes, node)
		}
		sort.Strings(nodes)
		monPolDn := fmt.Sprintf("uni/tn-%s/ipslaMonitoringPol-%s",
			"common", "kube_monPol_kubernetes-service")
		dc, _ := cont.apicRedirectPol(name, "common", nodes,
			nmap, monPolDn, false)
		return dc
	}
	twoNodeRedirect := redirect(seMap{
		"node1": &metadata.ServiceEndpoint{
			HealthGroupDn: "uni/tn-common/svcCont/redirectHealthGroup-kube_svc_node1",
			Mac:           "8a:35:a1:a6:e4:60",
			Ipv4:          net.ParseIP("10.6.1.1"),
		},
		"node2": &metadata.ServiceEndpoint{
			HealthGroupDn: "uni/tn-common/svcCont/redirectHealthGroup-kube_svc_node2",
			Mac:           "a2:7e:45:57:a0:d4",
			Ipv4:          net.ParseIP("10.6.1.2"),
		},
	})
	oneNodeRedirect := redirect(seMap{
		"node1": &metadata.ServiceEndpoint{
			HealthGroupDn: "uni/tn-common/svcCont/redirectHealthGroup-kube_svc_node1",
			Mac:           "8a:35:a1:a6:e4:60",
			Ipv4:          net.ParseIP("10.6.1.1"),
		},
	})

	extNet := apicExtNet(name, "common", "l3out", []string{"10.4.2.2"}, false, false)
	contract := apicContract(name, "common", graphName, conScope, false, false)
	rsCons := apicExtNetCons(name, "common", "l3out", "ext1")

	filter := apicapi.NewVzFilter("common", name)
	filterDn := filter.GetDn()
	{
		fe := apicapi.NewVzEntry(filterDn, "0")
		fe.SetAttr("etherT", "ip")
		fe.SetAttr("prot", "tcp")
		fe.SetAttr("dFromPort", "80")
		fe.SetAttr("dToPort", "80")
		filter.AddChild(fe)
	}
	{
		fe := apicapi.NewVzEntry(filterDn, "1")
		fe.SetAttr("etherT", "ip")
		fe.SetAttr("prot", "udp")
		fe.SetAttr("dFromPort", "53")
		fe.SetAttr("dToPort", "53")
		filter.AddChild(fe)
	}

	s1Dcc := apicDevCtx(name, "common", graphName, graphName,
		"kube_bd_kubernetes-service", oneNodeRedirect.GetDn(), false)

	node_1 := "node1"
	node_2 := "node2"
	endpoints := []discovery.Endpoint{
		{
			Addresses: []string{
				"1.1.1.1",
			},
			Conditions: discovery.EndpointConditions{
				Ready: &ready,
			},
			NodeName: &node_1,
		},
		{
			Addresses: []string{
				"1.1.1.2",
			},
			Conditions: discovery.EndpointConditions{
				Ready: &ready,
			},
			NodeName: &node_2,
		},
	}
	endpointsobj1 := endpointslice("testns", "name", endpoints, "service1")
	endpoints = []discovery.Endpoint{
		{
			Addresses: []string{
				"1.1.1.2",
			},
			Conditions: discovery.EndpointConditions{
				Ready: &ready,
			},
			NodeName: &node_2,
		},
	}
	endpointsobj2 := endpointslice("testns", "name1", endpoints, "service1")
	service1 := service("testns", "service1", "10.4.2.2")
	service1.Spec.Ports = []v1.ServicePort{
		{
			Name:     "tcp_80",
			Protocol: "TCP",
			Port:     80,
		},
		{
			Name:     "udp_53",
			Protocol: "UDP",
			Port:     53,
		},
	}
	service2 := service("testns", "service2", "")
	service2.Spec.Type = ""

	node1 := node("node1")
	node1.ObjectMeta.Annotations[metadata.ServiceEpAnnotation] =
		"{\"mac\":\"8a:35:a1:a6:e4:60\",\"ipv4\":\"10.6.1.1\"}"
	node2 := node("node2")
	node2.ObjectMeta.Annotations[metadata.ServiceEpAnnotation] =
		"{\"mac\":\"a2:7e:45:57:a0:d4\",\"ipv4\":\"10.6.1.2\"}"

	opflexDevice1 := apicapi.EmptyApicObject("opflexODev", "dev1")
	opflexDevice1.SetAttr("hostName", "node1")
	opflexDevice1.SetAttr("fabricPathDn",
		"topology/pod-1/paths-301/pathep-[eth1/33]")
	opflexDevice1.SetAttr("devType", "k8s")
	opflexDevice1.SetAttr("domName", "kube")
	opflexDevice1.SetAttr("ctrlrName", "kube")
	opflexDevice1.SetAttr("state", "connected")

	opflexDevice2 := apicapi.EmptyApicObject("opflexODev", "dev2")
	opflexDevice2.SetAttr("hostName", "node2")
	opflexDevice2.SetAttr("fabricPathDn",
		"topology/pod-1/paths-301/pathep-[eth1/34]")
	opflexDevice2.SetAttr("devType", "k8s")
	opflexDevice2.SetAttr("domName", "kube")
	opflexDevice2.SetAttr("ctrlrName", "kube")
	opflexDevice2.SetAttr("state", "connected")

	opflexDevice3 := apicapi.EmptyApicObject("opflexODev", "dev1")
	opflexDevice3.SetAttr("hostName", "node3")
	opflexDevice3.SetAttr("fabricPathDn",
		"topology/pod-1/paths-301/pathep-[eth1/50]")
	opflexDevice3.SetAttr("devType", "k8s")
	opflexDevice3.SetAttr("domName", "kube")
	opflexDevice3.SetAttr("ctrlrName", "kube")
	opflexDevice3.SetAttr("state", "connected")

	opflexDevice4 := apicapi.EmptyApicObject("opflexODev", "dev2")
	opflexDevice4.SetAttr("hostName", "node4")
	opflexDevice4.SetAttr("fabricPathDn",
		"topology/pod-1/paths-301/pathep-[eth1/51]")
	opflexDevice4.SetAttr("devType", "k8s")
	opflexDevice4.SetAttr("domName", "kube")
	opflexDevice4.SetAttr("ctrlrName", "kube")
	opflexDevice4.SetAttr("state", "connected")

	opflexDevice1_alt := apicapi.EmptyApicObject("opflexODev", "dev1")
	opflexDevice1_alt.SetAttr("hostName", "node1")
	opflexDevice1_alt.SetAttr("fabricPathDn",
		"topology/pod-1/paths-301/pathep-[eth1/100]")
	opflexDevice1_alt.SetAttr("devType", "k8s")
	opflexDevice1_alt.SetAttr("domName", "kube")
	opflexDevice1_alt.SetAttr("ctrlrName", "kube")
	opflexDevice1_alt.SetAttr("state", "connected")

	expected := map[string]apicapi.ApicSlice{
		graphName: apicapi.PrepareApicSlice(apicapi.ApicSlice{twoNodeCluster,
			graph}, "kube", graphName),
		name: apicapi.PrepareApicSlice(apicapi.ApicSlice{
			twoNodeRedirect, extNet, contract, rsCons, filter, s1Dcc},
			"kube", name),
		nameS2: nil,
	}

	expectedOneNode := map[string]apicapi.ApicSlice{
		graphName: apicapi.PrepareApicSlice(apicapi.ApicSlice{oneNodeCluster,
			graph}, "kube", graphName),
		name: apicapi.PrepareApicSlice(apicapi.ApicSlice{
			oneNodeRedirect, extNet, contract, rsCons, filter, s1Dcc},
			"kube", name),
		nameS2: nil,
	}

	expectedNoService := map[string]apicapi.ApicSlice{
		graphName: apicapi.PrepareApicSlice(apicapi.ApicSlice{twoNodeCluster,
			graph}, "kube", graphName),
		name:   nil,
		nameS2: nil,
	}

	cont.config.AciVmmDomain = "kube"
	cont.config.AciVmmController = "kube"
	cont.serviceEndPoints = &serviceEndpointSlice{}
	cont.serviceEndPoints.(*serviceEndpointSlice).cont = &cont.AciController
	cont.fakeNodeSource.Add(node1)
	cont.fakeNodeSource.Add(node2)
	cont.fakeServiceSource.Add(service2)
	cont.run()
	cont.opflexDeviceChanged(opflexDevice1)
	cont.opflexDeviceChanged(opflexDevice2)

	sgWait(t, "non-lb", cont, expectedNoService)
	cont.serviceUpdates = nil
	cont.fakeEndpointSliceSource.Add(endpointsobj1)
	cont.fakeEndpointSliceSource.Add(endpointsobj2)
	cont.fakeServiceSource.Add(service1)

	sgWait(t, "create", cont, expected)

	cont.opflexDeviceDeleted(opflexDevice1.GetDn())
	cont.opflexDeviceDeleted(opflexDevice2.GetDn())
	sgWait(t, "delete device", cont,
		map[string]apicapi.ApicSlice{name: nil})

	cont.opflexDeviceChanged(opflexDevice1)
	cont.opflexDeviceChanged(opflexDevice2)
	sgWait(t, "add device", cont, expected)

	cont.opflexDeviceChanged(opflexDevice1_alt)
	cont.opflexDeviceDeleted(opflexDevice2.GetDn())
	sgWait(t, "update device", cont, expectedOneNode)

	cont.opflexDeviceChanged(opflexDevice3)
	cont.opflexDeviceChanged(opflexDevice4)
	sgWait(t, "move device", cont,
		map[string]apicapi.ApicSlice{name: nil})

	cont.opflexDeviceChanged(opflexDevice1)
	cont.opflexDeviceChanged(opflexDevice2)
	sgWait(t, "restore device", cont, expected)

	cont.fakeEndpointSliceSource.Delete(endpointsobj1)
	cont.fakeEndpointSliceSource.Delete(endpointsobj2)
	sgWait(t, "delete eps", cont,
		map[string]apicapi.ApicSlice{name: nil})

	cont.fakeEndpointSliceSource.Add(endpointsobj1)
	cont.fakeEndpointSliceSource.Add(endpointsobj2)
	sgWait(t, "add eps", cont, expected)

	cont.fakeNodeSource.Delete(node1)
	cont.fakeNodeSource.Delete(node2)
	sgWait(t, "delete node", cont, map[string]apicapi.ApicSlice{name: nil})
	//reset the node annotations with diffrent values before adding the node
	node1.ObjectMeta.Annotations[metadata.ServiceEpAnnotation] =
		"{\"mac\":\"8a:35:a1:a6:e4:60\",\"ipv4\":\"10.6.1.5\"}"
	node2.ObjectMeta.Annotations[metadata.ServiceEpAnnotation] =
		"{\"mac\":\"a2:7e:45:57:a0:d4\",\"ipv4\":\"10.6.1.6\"}"

	cont.fakeNodeSource.Add(node1)
	cont.fakeNodeSource.Add(node2)
	sgWait(t, "add node", cont, expected)

	service1.Spec.Type = ""
	cont.fakeServiceSource.Add(service1)
	sgWait(t, "convert to non-lb", cont,
		map[string]apicapi.ApicSlice{name: nil})

	cont.stop()
}
func TestGetStaleOpflexODevs(t *testing.T) {
	cont := testController()

	// Test case 1: Single device - should return empty slice
	device1 := apicapi.EmptyApicObject("opflexODev", "dev1")
	device1.SetAttr("dn", "uni/tn-common/opflexODev-dev1")
	device1.SetAttr("modTs", "2024-01-01T10:00:00+00:00")

	stale := cont.getStaleOpflexODevs(apicapi.ApicSlice{device1})
	assert.Equal(t, len(stale), 0, "Single device should not be considered stale")

	// Test case 2: Multiple devices with same DN prefix - keep newer, mark older as stale
	now := time.Now()
	olderTime := now.Add(-1 * time.Hour)
	newerTime := now

	device2 := apicapi.EmptyApicObject("opflexODev", "dev2")
	device2.SetAttr("dn", "uni/tn-common/opflexODev-node1/dev2")
	device2.SetAttr("modTs", olderTime.Format(time.RFC3339Nano))
	device2.SetAttr("hostName", "node1")

	device3 := apicapi.EmptyApicObject("opflexODev", "dev3")
	device3.SetAttr("dn", "uni/tn-common/opflexODev-node1/dev3")
	device3.SetAttr("modTs", newerTime.Format(time.RFC3339Nano))
	device3.SetAttr("hostName", "node1")

	stale = cont.getStaleOpflexODevs(apicapi.ApicSlice{device2, device3})
	assert.Equal(t, len(stale), 1, "Should identify one stale device")
	assert.Equal(t, stale[0].GetDn(), device2.GetDn(), "Older device should be marked stale")

	// Test case 3: Multiple devices with different DN prefixes - none should be stale
	device4 := apicapi.EmptyApicObject("opflexODev", "dev4")
	device4.SetAttr("dn", "uni/tn-common/opflexODev-node2/dev4")
	device4.SetAttr("modTs", newerTime.Format(time.RFC3339Nano))
	device4.SetAttr("hostName", "node2")

	device5 := apicapi.EmptyApicObject("opflexODev", "dev5")
	device5.SetAttr("dn", "uni/tn-common/opflexODev-node3/dev5")
	device5.SetAttr("modTs", newerTime.Format(time.RFC3339Nano))
	device5.SetAttr("hostName", "node3")

	stale = cont.getStaleOpflexODevs(apicapi.ApicSlice{device4, device5})
	assert.Equal(t, len(stale), 0, "Devices with different DN prefixes should not be stale")

	// Test case 4: Three devices with same prefix - keep newest, mark two as stale
	oldestTime := now.Add(-2 * time.Hour)
	middleTime := now.Add(-1 * time.Hour)

	device6 := apicapi.EmptyApicObject("opflexODev", "dev6")
	device6.SetAttr("dn", "uni/tn-common/opflexODev-node4/dev6")
	device6.SetAttr("modTs", oldestTime.Format(time.RFC3339Nano))
	device6.SetAttr("hostName", "node4")

	device7 := apicapi.EmptyApicObject("opflexODev", "dev7")
	device7.SetAttr("dn", "uni/tn-common/opflexODev-node4/dev7")
	device7.SetAttr("modTs", middleTime.Format(time.RFC3339Nano))
	device7.SetAttr("hostName", "node4")

	device8 := apicapi.EmptyApicObject("opflexODev", "dev8")
	device8.SetAttr("dn", "uni/tn-common/opflexODev-node4/dev8")
	device8.SetAttr("modTs", newerTime.Format(time.RFC3339Nano))
	device8.SetAttr("hostName", "node4")

	stale = cont.getStaleOpflexODevs(apicapi.ApicSlice{device6, device7, device8})
	assert.Equal(t, len(stale), 2, "Should identify two stale devices out of three")

	// Test case 5: Empty input slice
	stale = cont.getStaleOpflexODevs(apicapi.ApicSlice{})
	assert.Equal(t, len(stale), 0, "Empty slice should return empty stale devices")

	// Test case 6: Devices with invalid timestamp format - fallback to string comparison
	device9 := apicapi.EmptyApicObject("opflexODev", "dev9")
	device9.SetAttr("dn", "uni/tn-common/opflexODev-node5/dev9")
	device9.SetAttr("modTs", "invalid-timestamp")
	device9.SetAttr("hostName", "node5")

	device10 := apicapi.EmptyApicObject("opflexODev", "dev10")
	device10.SetAttr("dn", "uni/tn-common/opflexODev-node5/dev10")
	device10.SetAttr("modTs", "2024-12-31T23:59:59+00:00")
	device10.SetAttr("hostName", "node5")

	stale = cont.getStaleOpflexODevs(apicapi.ApicSlice{device9, device10})
	assert.Equal(t, len(stale), 1, "Should handle invalid timestamps and identify stale device")

	device11 := apicapi.EmptyApicObject("opflexODev", "dev2")
	device11.SetAttr("dn", "topology/pod-1/node-111/sys/br-[eth1/41]/odev-167821432")
	device11.SetAttr("modTs", "2025-11-18T10:03:41.890+00:00")
	device11.SetAttr("hostName", "rke-new-node-2")

	device12 := apicapi.EmptyApicObject("opflexODev", "dev3")
	device12.SetAttr("dn", "topology/pod-1/node-112/sys/br-[eth1/99/2]/odev-167821432")
	device12.SetAttr("modTs", "2025-11-18T10:03:41.890+00:00")
	device12.SetAttr("hostName", "rke-new-node-2")

	device13 := apicapi.EmptyApicObject("opflexODev", "dev4")
	device13.SetAttr("dn", "topology/pod-1/node-111/sys/br-[eth1/41]/odev-167821434")
	device13.SetAttr("modTs", "2025-11-18T08:31:55.512+00:00")
	device13.SetAttr("hostName", "rke-new-node-2")
	stale = cont.getStaleOpflexODevs(apicapi.ApicSlice{device11, device12, device13})
	assert.Equal(t, len(stale), 1, "Should identify stale device")
	assert.Equal(t, stale[0].GetDn(), "topology/pod-1/node-111/sys/br-[eth1/41]/odev-167821434")
}
