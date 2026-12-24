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
	"context"
	"fmt"
	"net"
	"os"
	"reflect"
	"sort"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	v1 "k8s.io/api/core/v1"
	v1net "k8s.io/api/networking/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/util/intstr"
	clienttesting "k8s.io/client-go/testing"
	"k8s.io/client-go/tools/cache"
	"k8s.io/client-go/util/workqueue"

	"github.com/noironetworks/aci-containers/pkg/apicapi"
	hppv1 "github.com/noironetworks/aci-containers/pkg/hpp/apis/aci.hpp/v1"
	"github.com/noironetworks/aci-containers/pkg/hpp/clientset/versioned/fake"
	"github.com/noironetworks/aci-containers/pkg/ipam"
	tu "github.com/noironetworks/aci-containers/pkg/testutil"
	"github.com/noironetworks/aci-containers/pkg/util"
	"github.com/sirupsen/logrus"
	"github.com/stretchr/testify/assert"
	discovery "k8s.io/api/discovery/v1"
)

var tcp = "TCP"
var udp = "UDP"
var sctp = "SCTP"
var port80 = 80
var eport90 = int32(90)
var port443 = 443

func port(proto *string, port *int) v1net.NetworkPolicyPort {
	var portv intstr.IntOrString
	var protov v1.Protocol
	if port != nil {
		portv = intstr.FromInt(*port)
	}
	if proto != nil {
		protov = v1.Protocol(*proto)
	}
	return v1net.NetworkPolicyPort{
		Protocol: &protov,
		Port:     &portv,
	}
}

func rangedPort(proto *string, port *int, endport *int32) v1net.NetworkPolicyPort {
	var portv intstr.IntOrString
	var porte *int32
	var protov v1.Protocol
	if port != nil {
		portv = intstr.FromInt(*port)
	}
	if endport != nil {
		porte = endport
	}
	if proto != nil {
		protov = v1.Protocol(*proto)
	}
	return v1net.NetworkPolicyPort{
		Protocol: &protov,
		Port:     &portv,
		EndPort:  porte,
	}
}

func servicePort(name string, proto v1.Protocol, port int32, targetPort int) v1.ServicePort {
	return v1.ServicePort{
		Name:       name,
		Protocol:   proto,
		Port:       port,
		TargetPort: intstr.FromInt(targetPort),
	}
}

func servicePortNamed(name string, proto v1.Protocol, port int32, targetPortName string) v1.ServicePort {
	return v1.ServicePort{
		Name:       name,
		Protocol:   proto,
		Port:       port,
		TargetPort: intstr.FromString(targetPortName),
	}
}

func endpointSlicePort(proto v1.Protocol, port int32, name string) discovery.EndpointPort {
	return discovery.EndpointPort{
		Name:     func() *string { a := name; return &a }(),
		Protocol: func() *v1.Protocol { a := proto; return &a }(),
		Port:     func() *int32 { a := port; return &a }(),
	}
}

func peer(podSelector *metav1.LabelSelector,
	nsSelector *metav1.LabelSelector) v1net.NetworkPolicyPeer {
	return v1net.NetworkPolicyPeer{
		PodSelector:       podSelector,
		NamespaceSelector: nsSelector,
	}
}

func peerIpBlock(peer v1net.NetworkPolicyPeer,
	cidr string, except []string) v1net.NetworkPolicyPeer {
	peer.IPBlock = &v1net.IPBlock{
		CIDR:   cidr,
		Except: except,
	}
	return peer
}

func ingressRule(ports []v1net.NetworkPolicyPort,
	from []v1net.NetworkPolicyPeer) v1net.NetworkPolicyIngressRule {
	return v1net.NetworkPolicyIngressRule{
		Ports: ports,
		From:  from,
	}
}

func egressRule(ports []v1net.NetworkPolicyPort,
	to []v1net.NetworkPolicyPeer) v1net.NetworkPolicyEgressRule {
	return v1net.NetworkPolicyEgressRule{
		Ports: ports,
		To:    to,
	}
}

var allPolicyTypes = []v1net.PolicyType{
	v1net.PolicyTypeIngress,
	v1net.PolicyTypeEgress,
}

func netpol(namespace string, name string, podSelector *metav1.LabelSelector,
	irules []v1net.NetworkPolicyIngressRule,
	erules []v1net.NetworkPolicyEgressRule,
	ptypes []v1net.PolicyType) *v1net.NetworkPolicy {
	return &v1net.NetworkPolicy{
		ObjectMeta: metav1.ObjectMeta{
			Name:      name,
			Namespace: namespace,
		},
		Spec: v1net.NetworkPolicySpec{
			PolicyTypes: ptypes,
			PodSelector: *podSelector,
			Ingress:     irules,
			Egress:      erules,
		},
	}
}

func npservice(namespace string, name string,
	clusterIP string, ports []v1.ServicePort) *v1.Service {
	service := service(namespace, name, "")
	service.Spec.ClusterIP = clusterIP
	service.Spec.Ports = ports
	return service
}

type npTestAugment struct {
	services       []*v1.Service
	endpointslices []*discovery.EndpointSlice
}

type npTest struct {
	netPol  *v1net.NetworkPolicy
	aciObj  apicapi.ApicObject
	augment *npTestAugment
	desc    string
}

func staticNetPolKey() string {
	return "kube_np_static"
}

func addPods(cont *testAciController, incIps bool, ips []string, ipv4 bool) {
	var pods []*v1.Pod
	if ipv4 {
		pods = []*v1.Pod{
			podLabel("testns", "pod1", map[string]string{"l1": "v1"}),
			podLabel("testns", "pod2", map[string]string{"l1": "v2"}),
		}
	} else {
		pods = []*v1.Pod{
			podLabel("testnsv6", "pod1", map[string]string{"l1": "v1"}),
			podLabel("testnsv6", "pod2", map[string]string{"l1": "v2"}),
		}
	}
	pods = append(pods, podLabel("ns1", "pod3", map[string]string{"l1": "v1"}),
		podLabel("ns1", "pod4", map[string]string{"l1": "v2"}),
		podLabel("ns2", "pod5", map[string]string{"l1": "v1"}),
		podLabel("ns2", "pod6", map[string]string{"l1": "v2"}))
	if incIps {
		for i := range pods {
			pods[i].Status.PodIP = ips[i]
		}
	}
	for _, pod := range pods {
		cont.fakePodSource.Add(pod)
	}
}

func addServices(cont *testAciController, augment *npTestAugment) {
	if augment == nil {
		return
	}
	for _, s := range augment.services {
		cont.fakeServiceSource.Add(s)
	}
	for _, e := range augment.endpointslices {
		cont.fakeEndpointSliceSource.Add(e)
	}
}

func makeNp(ingress apicapi.ApicSlice,
	egress apicapi.ApicSlice, name string) apicapi.ApicObject {
	np1 := apicapi.NewHostprotPol("test-tenant", name)
	np1SubjI :=
		apicapi.NewHostprotSubj(np1.GetDn(), "networkpolicy-ingress")
	np1.AddChild(np1SubjI)
	for _, r := range ingress {
		np1SubjI.AddChild(r)
	}
	np1SubjE :=
		apicapi.NewHostprotSubj(np1.GetDn(), "networkpolicy-egress")
	for _, r := range egress {
		np1SubjE.AddChild(r)
	}
	np1.AddChild(np1SubjE)
	return np1
}

func makeEpSlice(namespace string, name string, endpoints []discovery.Endpoint,
	ports []discovery.EndpointPort, servicename string) *discovery.EndpointSlice {
	return &discovery.EndpointSlice{
		AddressType: discovery.AddressTypeIPv4,
		ObjectMeta: metav1.ObjectMeta{
			Name:        name,
			Namespace:   namespace,
			Labels:      map[string]string{discovery.LabelServiceName: servicename},
			Annotations: map[string]string{},
		},
		Endpoints: endpoints,
		Ports:     ports,
	}
}

func checkNp(t *testing.T, nt *npTest, category string, cont *testAciController) {
	tu.WaitFor(t, category+"/"+nt.desc, 3500*time.Millisecond,
		func(last bool) (bool, error) {
			slice := apicapi.ApicSlice{nt.aciObj}
			var key string
			if cont.config.HppOptimization {
				hash, _ := util.CreateHashFromNetPol(nt.netPol)
				key = cont.aciNameForKey("np", hash)
			} else {
				key = cont.aciNameForKey("np",
					nt.netPol.Namespace+"/"+nt.netPol.Name)
			}
			apicapi.PrepareApicSlice(slice, "kube", key)
			if !tu.WaitEqual(t, last, slice,
				cont.apicConn.GetDesiredState(key), nt.desc, key) {
				return false, nil
			}
			return true, nil
		})
}

func checkDelete(t *testing.T, nt npTest, cont *testAciController) {
	tu.WaitFor(t, "delete", 500*time.Millisecond,
		func(last bool) (bool, error) {
			key := cont.aciNameForKey("np",
				nt.netPol.Namespace+"_"+nt.netPol.Name)
			if !tu.WaitEqual(t, last, 0,
				len(cont.apicConn.GetDesiredState(key)), "delete") {
				return false, nil
			}
			return true, nil
		})
}

func createRule(name string, ingress bool, attr map[string]string,
	rulename string) apicapi.ApicObject {
	var np1SDn string
	baseDn := makeNp(nil, nil, name).GetDn()
	if ingress {
		np1SDn = fmt.Sprintf("%s/subj-networkpolicy-ingress", baseDn)
	} else {
		np1SDn = fmt.Sprintf("%s/subj-networkpolicy-egress", baseDn)
	}
	rule := apicapi.NewHostprotRule(np1SDn, rulename)
	for k, v := range attr {
		rule.SetAttr(k, v)
	}
	return rule
}

func TestNetworkPolicy(t *testing.T) {
	name := "kube_np_testns_np1"
	baseDn := makeNp(nil, nil, name).GetDn()
	np1SDnI := fmt.Sprintf("%s/subj-networkpolicy-ingress", baseDn)
	np1SDnE := fmt.Sprintf("%s/subj-networkpolicy-egress", baseDn)

	rule_0_0 := apicapi.NewHostprotRule(np1SDnI, "0-ipv4__np1")
	rule_0_0.SetAttr("direction", "ingress")
	rule_0_0.SetAttr("ethertype", "ipv4")

	rule_1_0 := apicapi.NewHostprotRule(np1SDnI, "0_0-ipv4__np1")
	rule_1_0.SetAttr("direction", "ingress")
	rule_1_0.SetAttr("ethertype", "ipv4")
	rule_1_0.SetAttr("protocol", "tcp")
	rule_1_0.SetAttr("fromPort", "80")

	rule_1_0_1 := apicapi.NewHostprotRule(np1SDnI, "0_0-ipv4__np1")
	rule_1_0_1.SetAttr("direction", "ingress")
	rule_1_0_1.SetAttr("ethertype", "ipv4")
	rule_1_0_1.SetAttr("protocol", "tcp")
	rule_1_0_1.SetAttr("fromPort", "80")
	rule_1_0_1.SetAttr("toPort", "90")

	rule_2_0 := apicapi.NewHostprotRule(np1SDnI, "0_0-ipv4__np1")
	rule_2_0.SetAttr("direction", "ingress")
	rule_2_0.SetAttr("ethertype", "ipv4")
	rule_2_0.SetAttr("protocol", "tcp")
	rule_2_0.SetAttr("fromPort", "80")
	rule_2_0.AddChild(
		apicapi.NewHostprotRemoteIp(rule_2_0.GetDn(), "8.8.8.0/29"))
	rule_2_0.AddChild(
		apicapi.NewHostprotRemoteIp(rule_2_0.GetDn(), "8.8.8.10/31"))
	rule_2_0.AddChild(
		apicapi.NewHostprotRemoteIp(rule_2_0.GetDn(), "8.8.8.12/30"))
	rule_2_0.AddChild(
		apicapi.NewHostprotRemoteIp(rule_2_0.GetDn(), "8.8.8.128/25"))
	rule_2_0.AddChild(
		apicapi.NewHostprotRemoteIp(rule_2_0.GetDn(), "8.8.8.16/28"))
	rule_2_0.AddChild(
		apicapi.NewHostprotRemoteIp(rule_2_0.GetDn(), "8.8.8.32/27"))
	rule_2_0.AddChild(
		apicapi.NewHostprotRemoteIp(rule_2_0.GetDn(), "8.8.8.64/26"))

	rule_3_0 := apicapi.NewHostprotRule(np1SDnI, "0_0-ipv4__np1")
	rule_3_0.SetAttr("direction", "ingress")
	rule_3_0.SetAttr("ethertype", "ipv4")
	rule_3_0.SetAttr("protocol", "udp")
	rule_3_0.SetAttr("fromPort", "80")

	rule_3_1 := apicapi.NewHostprotRule(np1SDnI, "0_0-ipv4__np1")
	rule_3_1.SetAttr("direction", "ingress")
	rule_3_1.SetAttr("ethertype", "ipv4")
	rule_3_1.SetAttr("protocol", "udp")
	rule_3_1.SetAttr("toPort", "unspecified")

	rule_4_1 := apicapi.NewHostprotRule(np1SDnI, "0_1-ipv4__np1")
	rule_4_1.SetAttr("direction", "ingress")
	rule_4_1.SetAttr("ethertype", "ipv4")
	rule_4_1.SetAttr("protocol", "tcp")
	rule_4_1.SetAttr("fromPort", "443")

	rule_5_0 := apicapi.NewHostprotRule(np1SDnI, "0-ipv4__np1")
	rule_5_0.SetAttr("direction", "ingress")
	rule_5_0.SetAttr("ethertype", "ipv4")
	rule_5_0.AddChild(apicapi.NewHostprotRemoteIp(rule_5_0.GetDn(), "1.1.1.1"))
	rule_5_0.AddChild(apicapi.NewHostprotRemoteIp(rule_5_0.GetDn(), "1.1.1.2"))

	rule_6_0 := apicapi.NewHostprotRule(np1SDnI, "0-ipv4__np1")
	rule_6_0.SetAttr("direction", "ingress")
	rule_6_0.SetAttr("ethertype", "ipv4")
	rule_6_0.AddChild(apicapi.NewHostprotRemoteIp(rule_6_0.GetDn(), "1.1.1.3"))
	rule_6_0.AddChild(apicapi.NewHostprotRemoteIp(rule_6_0.GetDn(), "1.1.1.4"))
	rule_6_0.AddChild(apicapi.NewHostprotRemoteIp(rule_6_0.GetDn(), "1.1.1.5"))

	rule_7_0 := apicapi.NewHostprotRule(np1SDnI, "0-ipv4__np1")
	rule_7_0.SetAttr("direction", "ingress")
	rule_7_0.SetAttr("ethertype", "ipv4")
	rule_7_0.AddChild(apicapi.NewHostprotRemoteIp(rule_7_0.GetDn(), "1.1.1.1"))

	rule_8_0 := apicapi.NewHostprotRule(np1SDnI, "0_0-ipv4__np1")
	rule_8_0.SetAttr("direction", "ingress")
	rule_8_0.SetAttr("ethertype", "ipv4")
	rule_8_0.SetAttr("protocol", "tcp")
	rule_8_0.SetAttr("fromPort", "80")
	rule_8_0.AddChild(apicapi.NewHostprotRemoteIp(rule_8_0.GetDn(), "1.1.1.1"))
	rule_8_1 := apicapi.NewHostprotRule(np1SDnI, "1_0-ipv4__np1")
	rule_8_1.SetAttr("direction", "ingress")
	rule_8_1.SetAttr("ethertype", "ipv4")
	rule_8_1.SetAttr("protocol", "tcp")
	rule_8_1.SetAttr("fromPort", "443")
	rule_8_1.AddChild(apicapi.NewHostprotRemoteIp(rule_8_1.GetDn(), "1.1.1.2"))

	rule_9_0 := apicapi.NewHostprotRule(np1SDnI, "0-ipv4__np1")
	rule_9_0.SetAttr("direction", "ingress")
	rule_9_0.SetAttr("ethertype", "ipv4")
	rule_9_0.AddChild(apicapi.NewHostprotRemoteIp(rule_9_0.GetDn(), "1.1.1.3"))
	rule_9_0.AddChild(apicapi.NewHostprotRemoteIp(rule_9_0.GetDn(), "1.1.1.5"))

	rule_10_0 := apicapi.NewHostprotRule(np1SDnE, "0-ipv4__np1")
	rule_10_0.SetAttr("direction", "egress")
	rule_10_0.SetAttr("ethertype", "ipv4")
	rule_10_0.AddChild(apicapi.NewHostprotRemoteIp(rule_10_0.GetDn(), "1.1.1.3"))
	rule_10_0.AddChild(apicapi.NewHostprotRemoteIp(rule_10_0.GetDn(), "1.1.1.5"))

	rule_11_0 := apicapi.NewHostprotRule(np1SDnE, "0_0-ipv4__np1")
	rule_11_0.SetAttr("direction", "egress")
	rule_11_0.SetAttr("ethertype", "ipv4")
	rule_11_0.SetAttr("protocol", "tcp")
	rule_11_0.SetAttr("fromPort", "80")
	rule_11_0.AddChild(apicapi.NewHostprotRemoteIp(rule_11_0.GetDn(), "1.1.1.1"))

	rule_11_s := apicapi.NewHostprotRule(np1SDnE, "service_tcp_8080-ipv4")
	rule_11_s.SetAttr("direction", "egress")
	rule_11_s.SetAttr("ethertype", "ipv4")
	rule_11_s.SetAttr("protocol", "tcp")
	rule_11_s.SetAttr("fromPort", "8080")
	rule_11_s.AddChild(apicapi.NewHostprotRemoteIp(rule_11_s.GetDn(), "9.0.0.42"))

	rule_12_0 := apicapi.NewHostprotRule(np1SDnE, "0-ipv4__np1")
	rule_12_0.SetAttr("direction", "egress")
	rule_12_0.SetAttr("ethertype", "ipv4")
	rule_12_0.AddChild(apicapi.NewHostprotRemoteIp(rule_12_0.GetDn(),
		"1.1.1.0/24"))

	rule_12_s_0 := apicapi.NewHostprotRule(np1SDnE, "service_tcp_8080-ipv4")
	rule_12_s_0.SetAttr("direction", "egress")
	rule_12_s_0.SetAttr("ethertype", "ipv4")
	rule_12_s_0.SetAttr("protocol", "tcp")
	rule_12_s_0.SetAttr("fromPort", "8080")
	rule_12_s_0.AddChild(apicapi.NewHostprotRemoteIp(rule_12_s_0.GetDn(),
		"9.0.0.44"))

	rule_12_s_1 := apicapi.NewHostprotRule(np1SDnE, "service_tcp_8443-ipv4")
	rule_12_s_1.SetAttr("direction", "egress")
	rule_12_s_1.SetAttr("ethertype", "ipv4")
	rule_12_s_1.SetAttr("protocol", "tcp")
	rule_12_s_1.SetAttr("fromPort", "8443")
	rule_12_s_1.AddChild(apicapi.NewHostprotRemoteIp(rule_12_s_1.GetDn(),
		"9.0.0.44"))

	rule_13_0 := apicapi.NewHostprotRule(np1SDnE, "0-ipv4__np1")
	rule_13_0.SetAttr("direction", "egress")
	rule_13_0.SetAttr("ethertype", "ipv4")

	rule_14_0 := apicapi.NewHostprotRule(np1SDnE, "0_0-ipv4__np1")
	rule_14_0.SetAttr("direction", "egress")
	rule_14_0.SetAttr("ethertype", "ipv4")
	rule_14_0.SetAttr("protocol", "tcp")
	rule_14_0.SetAttr("fromPort", "80")

	rule_14_s := apicapi.NewHostprotRule(np1SDnE, "service_tcp_8080-ipv4")
	rule_14_s.SetAttr("direction", "egress")
	rule_14_s.SetAttr("ethertype", "ipv4")
	rule_14_s.SetAttr("protocol", "tcp")
	rule_14_s.SetAttr("fromPort", "8080")
	rule_14_s.AddChild(apicapi.NewHostprotRemoteIp(rule_14_s.GetDn(), "9.0.0.42"))

	rule_15_0 := apicapi.NewHostprotRule(np1SDnI, "0_0-ipv4__np1")
	rule_15_0.SetAttr("direction", "ingress")
	rule_15_0.SetAttr("ethertype", "ipv4")
	rule_15_0.SetAttr("protocol", "sctp")
	rule_15_0.SetAttr("fromPort", "80")

	rule_11_0_portrange := apicapi.NewHostprotRule(np1SDnE, "0_0-ipv4__np1")
	rule_11_0_portrange.SetAttr("direction", "egress")
	rule_11_0_portrange.SetAttr("ethertype", "ipv4")
	rule_11_0_portrange.SetAttr("protocol", "tcp")
	rule_11_0_portrange.SetAttr("fromPort", "80")
	rule_11_0_portrange.SetAttr("toPort", "90")
	rule_11_0_portrange.AddChild(apicapi.NewHostprotRemoteIp(rule_11_0_portrange.GetDn(), "1.1.1.1"))

	rule_11_s_portrange := apicapi.NewHostprotRule(np1SDnE, "service_tcp_8080-ipv4")
	rule_11_s_portrange.SetAttr("direction", "egress")
	rule_11_s_portrange.SetAttr("ethertype", "ipv4")
	rule_11_s_portrange.SetAttr("protocol", "tcp")
	rule_11_s_portrange.SetAttr("fromPort", "8080")
	rule_11_s_portrange.AddChild(apicapi.NewHostprotRemoteIp(rule_11_s_portrange.GetDn(), "9.0.0.42"))

	udp_proto := v1.Protocol(udp)
	var npTests = []npTest{
		{netpol("testns", "np1", &metav1.LabelSelector{},
			[]v1net.NetworkPolicyIngressRule{ingressRule(nil, nil)},
			nil, allPolicyTypes),
			makeNp(apicapi.ApicSlice{rule_0_0}, nil, name),
			nil, "allow-all"},
		{netpol("testns", "np1", &metav1.LabelSelector{},
			[]v1net.NetworkPolicyIngressRule{
				ingressRule([]v1net.NetworkPolicyPort{port(&tcp, &port80)},
					nil)}, nil, allPolicyTypes),
			makeNp(apicapi.ApicSlice{rule_1_0}, nil, name),
			nil, "allow-http"},
		{netpol("testns", "np1", &metav1.LabelSelector{},
			[]v1net.NetworkPolicyIngressRule{
				ingressRule([]v1net.NetworkPolicyPort{rangedPort(&tcp, &port80, &eport90)},
					nil)}, nil, allPolicyTypes),
			makeNp(apicapi.ApicSlice{rule_1_0_1}, nil, name),
			nil, "allow-http-portrange"},
		{netpol("testns", "np1", &metav1.LabelSelector{},
			[]v1net.NetworkPolicyIngressRule{
				ingressRule([]v1net.NetworkPolicyPort{port(&tcp, &port80)},
					[]v1net.NetworkPolicyPeer{
						peerIpBlock(peer(nil, nil),
							"8.8.8.8/24", []string{"8.8.8.9/31"}),
					},
				)}, nil, allPolicyTypes),
			makeNp(apicapi.ApicSlice{rule_2_0}, nil, name),
			nil, "allow-http-from"},
		{netpol("testns", "np1", &metav1.LabelSelector{},
			[]v1net.NetworkPolicyIngressRule{
				ingressRule([]v1net.NetworkPolicyPort{
					port(nil, &port80)}, nil)}, nil, allPolicyTypes),
			makeNp(apicapi.ApicSlice{rule_1_0}, nil, name),
			nil, "allow-http-defproto"},
		{netpol("testns", "np1", &metav1.LabelSelector{},
			[]v1net.NetworkPolicyIngressRule{
				ingressRule([]v1net.NetworkPolicyPort{
					port(&udp, &port80)}, nil)}, nil, allPolicyTypes),
			makeNp(apicapi.ApicSlice{rule_3_0}, nil, name),
			nil, "allow-80-udp"},
		{netpol("testns", "np1", &metav1.LabelSelector{},
			[]v1net.NetworkPolicyIngressRule{
				ingressRule([]v1net.NetworkPolicyPort{
					port(&udp, nil)}, nil)}, nil, allPolicyTypes),
			makeNp(apicapi.ApicSlice{rule_3_1}, nil, name),
			nil, "allow-udp"},
		{netpol("testns", "np1", &metav1.LabelSelector{},
			[]v1net.NetworkPolicyIngressRule{
				ingressRule([]v1net.NetworkPolicyPort{
					{
						Protocol: &udp_proto,
						Port:     nil,
					}}, nil)}, nil, allPolicyTypes),
			makeNp(apicapi.ApicSlice{rule_3_1}, nil, name),
			nil, "allow-udp"},
		{netpol("testns", "np1", &metav1.LabelSelector{},
			[]v1net.NetworkPolicyIngressRule{
				ingressRule([]v1net.NetworkPolicyPort{
					port(&sctp, &port80)}, nil)}, nil, allPolicyTypes),
			makeNp(apicapi.ApicSlice{rule_15_0}, nil, name),
			nil, "allow-80-sctp"},
		{netpol("testns", "np1", &metav1.LabelSelector{},
			[]v1net.NetworkPolicyIngressRule{
				ingressRule([]v1net.NetworkPolicyPort{
					port(nil, &port80), port(nil, &port443),
				}, nil)}, nil, allPolicyTypes),
			makeNp(apicapi.ApicSlice{rule_1_0, rule_4_1}, nil, name),
			nil, "allow-http-https"},
		{netpol("testns", "np1", &metav1.LabelSelector{},
			[]v1net.NetworkPolicyIngressRule{ingressRule(nil,
				[]v1net.NetworkPolicyPeer{peer(nil,
					&metav1.LabelSelector{
						MatchLabels: map[string]string{"test": "testv"},
					}),
				}),
			}, nil, allPolicyTypes),
			makeNp(apicapi.ApicSlice{rule_5_0}, nil, name),
			nil, "allow-all-from-ns"},
		{netpol("testns", "np1", &metav1.LabelSelector{},
			[]v1net.NetworkPolicyIngressRule{ingressRule(nil,
				[]v1net.NetworkPolicyPeer{peer(nil,
					&metav1.LabelSelector{
						MatchLabels: map[string]string{"test": "notathing"},
					}),
				}),
			}, nil, allPolicyTypes),
			makeNp(nil, nil, name),
			nil, "allow-all-from-ns-no-match"},
		{netpol("testns", "np1", &metav1.LabelSelector{},
			[]v1net.NetworkPolicyIngressRule{ingressRule(nil,
				[]v1net.NetworkPolicyPeer{peer(nil,
					&metav1.LabelSelector{
						MatchLabels: map[string]string{"nl": "nv"},
					}),
				}),
			}, nil, allPolicyTypes),
			makeNp(apicapi.ApicSlice{rule_6_0}, nil, name),
			nil, "allow-all-from-multiple-ns"},
		{netpol("testns", "np1", &metav1.LabelSelector{},
			[]v1net.NetworkPolicyIngressRule{ingressRule(nil,
				[]v1net.NetworkPolicyPeer{
					peer(&metav1.LabelSelector{
						MatchLabels: map[string]string{"l1": "v1"},
					}, nil),
				}),
			}, nil, allPolicyTypes),
			makeNp(apicapi.ApicSlice{rule_7_0}, nil, name),
			nil, "allow-all-select-pods"},
		{netpol("testns", "np1", &metav1.LabelSelector{},
			[]v1net.NetworkPolicyIngressRule{ingressRule(nil,
				[]v1net.NetworkPolicyPeer{
					peer(&metav1.LabelSelector{
						MatchLabels: map[string]string{"l1": "v1"},
					}, &metav1.LabelSelector{
						MatchLabels: map[string]string{"nl": "nv"},
					}),
				}),
			}, nil, allPolicyTypes),
			makeNp(apicapi.ApicSlice{rule_9_0}, nil, name),
			nil, "allow-all-select-pods-and-ns"},
		{netpol("testns", "np1", &metav1.LabelSelector{},
			[]v1net.NetworkPolicyIngressRule{
				ingressRule([]v1net.NetworkPolicyPort{
					port(nil, &port80),
				}, []v1net.NetworkPolicyPeer{
					peer(&metav1.LabelSelector{
						MatchLabels: map[string]string{"l1": "v1"},
					}, nil),
				}),
				ingressRule([]v1net.NetworkPolicyPort{
					port(nil, &port443),
				}, []v1net.NetworkPolicyPeer{
					peer(&metav1.LabelSelector{
						MatchLabels: map[string]string{"l1": "v2"},
					}, nil),
				}),
			}, nil, allPolicyTypes),
			makeNp(apicapi.ApicSlice{rule_8_0, rule_8_1}, nil, name),
			nil, "multiple-from"},
		{netpol("testns", "np1", &metav1.LabelSelector{MatchLabels: map[string]string{"l1": "v1"}},
			[]v1net.NetworkPolicyIngressRule{
				ingressRule([]v1net.NetworkPolicyPort{
					{
						Port: &intstr.IntOrString{Type: intstr.String, StrVal: "serve-80"},
					},
				}, []v1net.NetworkPolicyPeer{
					peer(&metav1.LabelSelector{
						MatchLabels: map[string]string{"l1": "v1"},
					}, nil),
				}),
				ingressRule([]v1net.NetworkPolicyPort{
					port(nil, &port443),
				}, []v1net.NetworkPolicyPeer{
					peer(&metav1.LabelSelector{
						MatchLabels: map[string]string{"l1": "v2"},
					}, nil),
				}),
			}, nil, allPolicyTypes),
			makeNp(apicapi.ApicSlice{rule_8_0, rule_8_1}, nil, name),
			nil, "multiple-from-name"},
		{netpol("testns", "np1", &metav1.LabelSelector{},
			nil, []v1net.NetworkPolicyEgressRule{
				egressRule(nil,
					[]v1net.NetworkPolicyPeer{
						peer(&metav1.LabelSelector{
							MatchLabels: map[string]string{"l1": "v1"},
						}, &metav1.LabelSelector{
							MatchLabels: map[string]string{"nl": "nv"},
						}),
					}),
			}, allPolicyTypes),
			makeNp(nil, apicapi.ApicSlice{rule_10_0}, name),
			nil, "egress-allow-all-select-pods-and-ns"},
		{netpol("testns", "np1", &metav1.LabelSelector{},
			nil, []v1net.NetworkPolicyEgressRule{
				egressRule([]v1net.NetworkPolicyPort{port(&tcp, &port80)},
					[]v1net.NetworkPolicyPeer{
						peer(&metav1.LabelSelector{
							MatchLabels: map[string]string{"l1": "v1"},
						}, nil),
					}),
			}, allPolicyTypes),
			makeNp(nil, apicapi.ApicSlice{rule_11_0}, name),
			nil, "egress-allow-http-select-pods"},
		{netpol("testns", "np1", &metav1.LabelSelector{},
			nil, []v1net.NetworkPolicyEgressRule{
				egressRule([]v1net.NetworkPolicyPort{port(&tcp, &port80)},
					[]v1net.NetworkPolicyPeer{
						peer(&metav1.LabelSelector{
							MatchLabels: map[string]string{"l1": "v1"},
						}, nil),
					}),
			}, allPolicyTypes),
			makeNp(nil, apicapi.ApicSlice{rule_11_0, rule_11_s}, name),
			&npTestAugment{
				[]*v1.Service{
					npservice("testns", "service1", "9.0.0.42",
						[]v1.ServicePort{
							servicePort("", v1.ProtocolTCP, 8080, 80),
						}),
					npservice("testns", "service2", "9.0.0.99",
						[]v1.ServicePort{
							servicePort("", v1.ProtocolTCP, 8080, 80),
						}), // should not match (no matching IPs)
					npservice("testns", "service3", "9.0.0.98",
						[]v1.ServicePort{
							servicePort("", v1.ProtocolTCP, 8080, 80),
						}), // should not match (incomplete IPs)
				},
				[]*discovery.EndpointSlice{
					makeEpSlice("testns", "service1-eps",
						[]discovery.Endpoint{
							{
								Addresses: []string{"1.1.1.1"},
								TargetRef: &v1.ObjectReference{
									Kind:      "Pod",
									Namespace: "testns",
									Name:      "pod1",
								},
							},
						},
						[]discovery.EndpointPort{
							endpointSlicePort(v1.ProtocolTCP, 80, ""),
						}, "service1"),
					makeEpSlice("testns", "service2-eps",
						[]discovery.Endpoint{
							{
								Addresses: []string{"2.2.2.2"},
								TargetRef: &v1.ObjectReference{
									Kind:      "Pod",
									Namespace: "testns",
									Name:      "pod2",
								},
							},
						},
						[]discovery.EndpointPort{
							endpointSlicePort(v1.ProtocolTCP, 80, ""),
						}, "service2"),
					makeEpSlice("testns", "service3-eps",
						[]discovery.Endpoint{
							{
								Addresses: []string{"1.1.1.1"},
								TargetRef: &v1.ObjectReference{
									Kind:      "Pod",
									Namespace: "testns",
									Name:      "pod1",
								},
							},
							{
								Addresses: []string{"2.2.2.2"},
								TargetRef: &v1.ObjectReference{
									Kind:      "Pod",
									Namespace: "testns",
									Name:      "pod2",
								},
							},
						},
						[]discovery.EndpointPort{
							endpointSlicePort(v1.ProtocolTCP, 80, ""),
						}, "service3"),
				},
			}, "egress-allow-http-augment"},
		{netpol("testns", "np1", &metav1.LabelSelector{},
			nil, []v1net.NetworkPolicyEgressRule{
				egressRule([]v1net.NetworkPolicyPort{
					{Protocol: func() *v1.Protocol { a := v1.ProtocolTCP; return &a }(),
						Port: &intstr.IntOrString{Type: intstr.String, StrVal: "serve-80"},
					},
				},
					[]v1net.NetworkPolicyPeer{
						peer(&metav1.LabelSelector{
							MatchLabels: map[string]string{"l1": "v1"},
						}, nil),
					}),
			}, allPolicyTypes),
			makeNp(nil, apicapi.ApicSlice{rule_11_0, rule_11_s}, name),
			&npTestAugment{
				[]*v1.Service{
					npservice("testns", "service1", "9.0.0.42",
						[]v1.ServicePort{
							servicePort("", v1.ProtocolTCP, 8080, 80),
						}),
					npservice("testns", "service2", "9.0.0.99",
						[]v1.ServicePort{
							servicePort("", v1.ProtocolTCP, 8080, 80),
						}), // should not match (no matching IPs)
				},
				[]*discovery.EndpointSlice{
					makeEpSlice("testns", "service1-eps",
						[]discovery.Endpoint{
							{
								Addresses: []string{"1.1.1.1"},
								TargetRef: &v1.ObjectReference{
									Kind:      "Pod",
									Namespace: "testns",
									Name:      "pod1",
								},
							},
						},
						[]discovery.EndpointPort{
							endpointSlicePort(v1.ProtocolTCP, 80, ""),
						}, "service1"),
					makeEpSlice("testns", "service2-eps",
						[]discovery.Endpoint{
							{
								Addresses: []string{"2.2.2.2"},
								TargetRef: &v1.ObjectReference{
									Kind:      "Pod",
									Namespace: "testns",
									Name:      "pod2",
								},
							},
						},
						[]discovery.EndpointPort{
							endpointSlicePort(v1.ProtocolTCP, 80, ""),
						}, "service2"),
				},
			}, "egress-allow-http-augment-namedport"},
		{netpol("testns", "np1", &metav1.LabelSelector{},
			nil, []v1net.NetworkPolicyEgressRule{
				egressRule([]v1net.NetworkPolicyPort{port(&tcp, &port80)},
					nil),
			}, allPolicyTypes),
			makeNp(nil, apicapi.ApicSlice{rule_14_0, rule_14_s}, name),
			&npTestAugment{
				[]*v1.Service{
					npservice("testns", "service1", "9.0.0.42",
						[]v1.ServicePort{
							servicePort("", v1.ProtocolTCP, 8080, 80),
						}),
					npservice("testns", "service2", "9.0.0.99",
						[]v1.ServicePort{
							servicePort("", v1.ProtocolTCP, 8080, 81),
						}), // should not match (port wrong)
				},
				[]*discovery.EndpointSlice{
					makeEpSlice("testns", "service1-eps",
						[]discovery.Endpoint{
							{
								Addresses: []string{"1.1.1.1"},
								TargetRef: &v1.ObjectReference{
									Kind:      "Pod",
									Namespace: "testns",
									Name:      "pod1",
								},
							},
						},
						[]discovery.EndpointPort{
							endpointSlicePort(v1.ProtocolTCP, 80, ""),
						}, "service1"),
					makeEpSlice("testns", "service2-eps",
						[]discovery.Endpoint{
							{
								Addresses: []string{"2.2.2.2"},
								TargetRef: &v1.ObjectReference{
									Kind:      "Pod",
									Namespace: "testns",
									Name:      "pod2",
								},
							},
						},
						[]discovery.EndpointPort{
							endpointSlicePort(v1.ProtocolTCP, 81, ""),
						}, "service2"),
				},
			}, "egress-allow-http-all-augment"},
		{netpol("testns", "np1", &metav1.LabelSelector{},
			nil, []v1net.NetworkPolicyEgressRule{
				egressRule(nil,
					[]v1net.NetworkPolicyPeer{
						peerIpBlock(peer(nil, nil), "1.1.1.0/24", nil),
					}),
			}, allPolicyTypes),
			makeNp(nil,
				apicapi.ApicSlice{rule_12_0, rule_12_s_0, rule_12_s_1}, name),
			&npTestAugment{
				[]*v1.Service{
					npservice("testns", "service1", "9.0.0.44",
						[]v1.ServicePort{
							servicePort("http", v1.ProtocolTCP, 8080, 80),
							servicePort("https", v1.ProtocolTCP, 8443, 443),
						}),
				},
				[]*discovery.EndpointSlice{
					makeEpSlice("testns", "service1-eps",
						[]discovery.Endpoint{
							{
								Addresses: []string{"1.1.1.3"},
								TargetRef: &v1.ObjectReference{
									Kind:      "Pod",
									Namespace: "ns1",
									Name:      "pod3",
								},
							},
							{
								Addresses: []string{"1.1.1.4"},
								TargetRef: &v1.ObjectReference{
									Kind:      "Pod",
									Namespace: "ns1",
									Name:      "pod4",
								},
							},
							{
								Addresses: []string{"1.1.1.5"},
								TargetRef: &v1.ObjectReference{
									Kind:      "Pod",
									Namespace: "ns2",
									Name:      "pod5",
								},
							},
						},
						[]discovery.EndpointPort{
							endpointSlicePort(v1.ProtocolTCP, 80, "http"),
							endpointSlicePort(v1.ProtocolTCP, 443, "https"),
						}, "service1"),
				},
			}, "egress-allow-subnet-augment"},
		{netpol("testns", "np1", &metav1.LabelSelector{},
			nil, []v1net.NetworkPolicyEgressRule{
				egressRule(nil, nil),
			}, allPolicyTypes),
			makeNp(nil, apicapi.ApicSlice{rule_13_0}, name),
			&npTestAugment{
				[]*v1.Service{
					npservice("testns", "service1", "9.0.0.42",
						[]v1.ServicePort{
							servicePort("", v1.ProtocolTCP, 8080, 80),
						}),
				},
				[]*discovery.EndpointSlice{
					makeEpSlice("testns", "service1-eps",
						[]discovery.Endpoint{
							{
								Addresses: []string{"1.1.1.1"},
								TargetRef: &v1.ObjectReference{
									Kind:      "Pod",
									Namespace: "testns",
									Name:      "pod1",
								},
							},
						},
						[]discovery.EndpointPort{
							endpointSlicePort(v1.ProtocolTCP, 80, ""),
						}, "service1"),
				},
			}, "egress-allow-all-augment"},
		{netpol("testns", "np1", &metav1.LabelSelector{},
			nil, []v1net.NetworkPolicyEgressRule{
				egressRule([]v1net.NetworkPolicyPort{rangedPort(&tcp, &port80, &eport90)},
					[]v1net.NetworkPolicyPeer{
						peer(&metav1.LabelSelector{
							MatchLabels: map[string]string{"l1": "v1"},
						}, nil),
					}),
			}, allPolicyTypes),
			makeNp(nil, apicapi.ApicSlice{rule_11_0_portrange, rule_11_s_portrange}, name),
			&npTestAugment{
				[]*v1.Service{
					npservice("testns", "service1", "9.0.0.42",
						[]v1.ServicePort{
							servicePort("", v1.ProtocolTCP, 8080, 80),
						}),
					npservice("testns", "service2", "9.0.0.99",
						[]v1.ServicePort{
							servicePort("", v1.ProtocolTCP, 8080, 80),
						}), // should not match (no matching IPs)
				},
				[]*discovery.EndpointSlice{
					makeEpSlice("testns", "service1-eps",
						[]discovery.Endpoint{
							{
								Addresses: []string{"1.1.1.1"},
								TargetRef: &v1.ObjectReference{
									Kind:      "Pod",
									Namespace: "testns",
									Name:      "pod1",
								},
							},
						},
						[]discovery.EndpointPort{
							endpointSlicePort(v1.ProtocolTCP, 80, ""),
						}, "service1"),
					makeEpSlice("testns", "service2-eps",
						[]discovery.Endpoint{
							{
								Addresses: []string{"2.2.2.2"},
								TargetRef: &v1.ObjectReference{
									Kind:      "Pod",
									Namespace: "testns",
									Name:      "pod2",
								},
							},
						},
						[]discovery.EndpointPort{
							endpointSlicePort(v1.ProtocolTCP, 80, ""),
						}, "service2"),
				},
			}, "egress-allow-http-portrange-augment"},
	}
	initCont := func() *testAciController {
		cont := testController()
		cont.config.AciPolicyTenant = "test-tenant"
		cont.config.NodeServiceIpPool = []ipam.IpRange{
			{Start: net.ParseIP("10.1.1.2"), End: net.ParseIP("10.1.1.3")},
		}
		cont.config.PodIpPool = []ipam.IpRange{
			{Start: net.ParseIP("10.1.1.2"), End: net.ParseIP("10.1.255.254")},
		}
		cont.AciController.initIpam()

		cont.fakeNamespaceSource.Add(namespaceLabel("testns",
			map[string]string{"test": "testv"}))
		cont.fakeNamespaceSource.Add(namespaceLabel("ns1",
			map[string]string{"nl": "nv"}))
		cont.fakeNamespaceSource.Add(namespaceLabel("ns2",
			map[string]string{"nl": "nv"}))

		return cont
	}

	{
		cont := testController()
		cont.run()
		static := cont.staticNetPolObjs()
		apicapi.PrepareApicSlice(static, "kube", staticNetPolKey())
		assert.Equal(t, static,
			cont.apicConn.GetDesiredState(staticNetPolKey()), staticNetPolKey())
		cont.stop()
	}

	ips := []string{
		"1.1.1.1", "1.1.1.2", "1.1.1.3", "1.1.1.4", "1.1.1.5", "",
	}
	for ix := range npTests {
		cont := initCont()
		cont.log.Info("Starting podsfirst ", npTests[ix].desc)
		addPods(cont, true, ips, true)
		addServices(cont, npTests[ix].augment)
		cont.run()
		cont.fakeNetworkPolicySource.Add(npTests[ix].netPol)
		checkNp(t, &npTests[ix], "podsfirst", cont)

		cont.log.Info("Starting delete ", npTests[ix].desc)
		cont.fakeNetworkPolicySource.Delete(npTests[ix].netPol)
		checkDelete(t, npTests[0], cont)
		cont.stop()
	}
	for ix := range npTests {
		cont := initCont()
		cont.log.Info("Starting npfirst ", npTests[ix].desc)
		cont.fakeNetworkPolicySource.Add(npTests[ix].netPol)
		cont.run()
		addPods(cont, false, ips, true)
		addPods(cont, true, ips, true)
		addServices(cont, npTests[ix].augment)
		checkNp(t, &npTests[ix], "npfirst", cont)
		cont.stop()
	}
}

func TestNetworkPolicyWithLongName(t *testing.T) {
	longPolicyName := "this-is-a-very-long-policy-name-designed-to-exceed-the-aci-character-limit-for-testing"
	npKey := "testns/" + longPolicyName

	name := util.AciNameForKey("kube", "np", npKey)
	baseDn := makeNp(nil, nil, name).GetDn()

	np1SDnI := fmt.Sprintf("%s/subj-networkpolicy-ingress", baseDn)
	np1SDnE := fmt.Sprintf("%s/subj-networkpolicy-egress", baseDn)

	ruleName := util.AciNameForKey("0-ipv4", "", longPolicyName)
	rule_0_0 := apicapi.NewHostprotRule(np1SDnI, fmt.Sprintf("%s", ruleName))
	rule_0_0.SetAttr("direction", "ingress")
	rule_0_0.SetAttr("ethertype", "ipv4")

	rule_1_0 := apicapi.NewHostprotRule(np1SDnE, fmt.Sprintf("%s", ruleName))
	rule_1_0.SetAttr("direction", "egress")
	rule_1_0.SetAttr("ethertype", "ipv4")
	rule_1_0.AddChild(apicapi.NewHostprotRemoteIp(rule_1_0.GetDn(), "1.1.1.3"))
	rule_1_0.AddChild(apicapi.NewHostprotRemoteIp(rule_1_0.GetDn(), "1.1.1.5"))

	ruleName = util.AciNameForKey("0_0-ipv4", "", longPolicyName)
	rule_2_0 := apicapi.NewHostprotRule(np1SDnI, fmt.Sprintf("%s", ruleName))
	rule_2_0.SetAttr("direction", "ingress")
	rule_2_0.SetAttr("ethertype", "ipv4")
	rule_2_0.SetAttr("protocol", "tcp")
	rule_2_0.SetAttr("fromPort", "80")

	rule_3_0 := apicapi.NewHostprotRule(np1SDnE, fmt.Sprintf("%s", ruleName))
	rule_3_0.SetAttr("direction", "egress")
	rule_3_0.SetAttr("ethertype", "ipv4")
	rule_3_0.SetAttr("protocol", "tcp")
	rule_3_0.SetAttr("fromPort", "80")
	rule_3_0.AddChild(apicapi.NewHostprotRemoteIp(rule_3_0.GetDn(), "1.1.1.1"))

	var npTests = []npTest{
		{netpol("testns", longPolicyName, &metav1.LabelSelector{},
			[]v1net.NetworkPolicyIngressRule{ingressRule(nil, nil)},
			nil, allPolicyTypes),
			makeNp(apicapi.ApicSlice{rule_0_0}, nil, name),
			nil, "long-name-allow-all"},
		{netpol("testns", longPolicyName, &metav1.LabelSelector{},
			[]v1net.NetworkPolicyIngressRule{
				ingressRule([]v1net.NetworkPolicyPort{port(&tcp, &port80)},
					nil)}, nil, allPolicyTypes),
			makeNp(apicapi.ApicSlice{rule_2_0}, nil, name),
			nil, "allow-http"},
		{netpol("testns", longPolicyName, &metav1.LabelSelector{},
			nil, []v1net.NetworkPolicyEgressRule{
				egressRule(nil,
					[]v1net.NetworkPolicyPeer{
						peer(&metav1.LabelSelector{
							MatchLabels: map[string]string{"l1": "v1"},
						}, &metav1.LabelSelector{
							MatchLabels: map[string]string{"nl": "nv"},
						}),
					}),
			}, allPolicyTypes),
			makeNp(nil, apicapi.ApicSlice{rule_1_0}, name),
			nil, "egress-allow-all-select-pods-and-ns"},
		{netpol("testns", longPolicyName, &metav1.LabelSelector{},
			nil, []v1net.NetworkPolicyEgressRule{
				egressRule([]v1net.NetworkPolicyPort{port(&tcp, &port80)},
					[]v1net.NetworkPolicyPeer{
						peer(&metav1.LabelSelector{
							MatchLabels: map[string]string{"l1": "v1"},
						}, nil),
					}),
			}, allPolicyTypes),
			makeNp(nil, apicapi.ApicSlice{rule_3_0}, name),
			nil, "egress-allow-http-select-pods"},
	}

	initCont := func() *testAciController {
		cont := testController()
		cont.config.AciPolicyTenant = "test-tenant"
		cont.config.NodeServiceIpPool = []ipam.IpRange{
			{Start: net.ParseIP("10.1.1.2"), End: net.ParseIP("10.1.1.3")},
		}
		cont.config.PodIpPool = []ipam.IpRange{
			{Start: net.ParseIP("10.1.1.2"), End: net.ParseIP("10.1.255.254")},
		}
		cont.AciController.initIpam()

		cont.fakeNamespaceSource.Add(namespaceLabel("testns",
			map[string]string{"test": "testv"}))
		cont.fakeNamespaceSource.Add(namespaceLabel("ns1",
			map[string]string{"nl": "nv"}))
		cont.fakeNamespaceSource.Add(namespaceLabel("ns2",
			map[string]string{"nl": "nv"}))

		return cont
	}

	{
		cont := testController()
		cont.run()
		static := cont.staticNetPolObjs()
		apicapi.PrepareApicSlice(static, "kube", staticNetPolKey())
		assert.Equal(t, static,
			cont.apicConn.GetDesiredState(staticNetPolKey()), staticNetPolKey())
		cont.stop()
	}

	ips := []string{
		"1.1.1.1", "1.1.1.2", "1.1.1.3", "1.1.1.4", "1.1.1.5", "",
	}
	for ix := range npTests {
		cont := initCont()
		cont.log.Info("Starting podsfirst ", npTests[ix].desc)
		addPods(cont, true, ips, true)
		addServices(cont, npTests[ix].augment)
		cont.run()
		cont.fakeNetworkPolicySource.Add(npTests[ix].netPol)
		checkNp(t, &npTests[ix], "podsfirst", cont)

		cont.log.Info("Starting delete ", npTests[ix].desc)
		cont.fakeNetworkPolicySource.Delete(npTests[ix].netPol)
		checkDelete(t, npTests[0], cont)
		cont.stop()
	}
	for ix := range npTests {
		cont := initCont()
		cont.log.Info("Starting npfirst ", npTests[ix].desc)
		cont.fakeNetworkPolicySource.Add(npTests[ix].netPol)
		cont.run()
		addPods(cont, false, ips, true)
		addPods(cont, true, ips, true)
		addServices(cont, npTests[ix].augment)
		checkNp(t, &npTests[ix], "npfirst", cont)
		cont.stop()
	}
}

func TestNetworkPolicyHppOptimize(t *testing.T) {
	rule_0 := map[string]string{"direction": "ingress", "ethertype": "ipv4"}
	rule_1 := map[string]string{"direction": "ingress", "ethertype": "ipv4",
		"protocol": "tcp", "fromPort": "80"}
	rule_2 := map[string]string{"direction": "ingress", "ethertype": "ipv4",
		"protocol": "udp", "fromPort": "80"}
	rule_3 := map[string]string{"direction": "ingress", "ethertype": "ipv4",
		"protocol": "tcp", "fromPort": "443"}
	rule_4 := map[string]string{"direction": "ingress", "ethertype": "ipv4",
		"protocol": "sctp", "fromPort": "80"}

	rule_5 := map[string]string{"direction": "egress", "ethertype": "ipv4"}
	rule_6 := map[string]string{"direction": "egress", "ethertype": "ipv4",
		"protocol": "tcp", "fromPort": "80"}
	rule_7 := map[string]string{"direction": "egress", "ethertype": "ipv4",
		"protocol": "tcp", "fromPort": "8080"}
	rule_8 := map[string]string{"direction": "egress", "ethertype": "ipv4",
		"protocol": "tcp", "fromPort": "8443"}
	rule_9 := map[string]string{"direction": "egress", "ethertype": "ipv4",
		"protocol": "tcp", "fromPort": "80", "toPort": "90"}

	//allow-all
	test0_np := netpol("testns", "np1", &metav1.LabelSelector{},
		[]v1net.NetworkPolicyIngressRule{ingressRule(nil, nil)},
		nil, allPolicyTypes)
	hash, _ := util.CreateHashFromNetPol(test0_np)
	test0_np_name := "kube_np_" + hash
	test0_rule := createRule(test0_np_name, true, rule_0, "0-ipv4__unspecified")

	//allow-http
	test1_np := netpol("testns", "np1", &metav1.LabelSelector{},
		[]v1net.NetworkPolicyIngressRule{
			ingressRule([]v1net.NetworkPolicyPort{port(&tcp, &port80)},
				nil)}, nil, allPolicyTypes)
	hash, _ = util.CreateHashFromNetPol(test1_np)
	test1_np_name := "kube_np_" + hash
	test1_rule := createRule(test1_np_name, true, rule_1, "0-ipv4__tcp-80")

	//allow-http-from
	test2_np := netpol("testns", "np1", &metav1.LabelSelector{},
		[]v1net.NetworkPolicyIngressRule{
			ingressRule([]v1net.NetworkPolicyPort{port(&tcp, &port80)},
				[]v1net.NetworkPolicyPeer{
					peerIpBlock(peer(nil, nil),
						"8.8.8.8/24", []string{"8.8.8.9/31"}),
				},
			)}, nil, allPolicyTypes)
	hash, _ = util.CreateHashFromNetPol(test2_np)
	test2_np_name := "kube_np_" + hash
	test2_rule := createRule(test2_np_name, true, rule_1, "0-ipv4__tcp-80")
	test2_rule.AddChild(
		apicapi.NewHostprotRemoteIp(test2_rule.GetDn(), "8.8.8.0/29"))
	test2_rule.AddChild(
		apicapi.NewHostprotRemoteIp(test2_rule.GetDn(), "8.8.8.10/31"))
	test2_rule.AddChild(
		apicapi.NewHostprotRemoteIp(test2_rule.GetDn(), "8.8.8.12/30"))
	test2_rule.AddChild(
		apicapi.NewHostprotRemoteIp(test2_rule.GetDn(), "8.8.8.128/25"))
	test2_rule.AddChild(
		apicapi.NewHostprotRemoteIp(test2_rule.GetDn(), "8.8.8.16/28"))
	test2_rule.AddChild(
		apicapi.NewHostprotRemoteIp(test2_rule.GetDn(), "8.8.8.32/27"))
	test2_rule.AddChild(
		apicapi.NewHostprotRemoteIp(test2_rule.GetDn(), "8.8.8.64/26"))

	//allow-http-defproto
	test3_np := netpol("testns", "np1", &metav1.LabelSelector{},
		[]v1net.NetworkPolicyIngressRule{
			ingressRule([]v1net.NetworkPolicyPort{
				port(nil, &port80)}, nil)}, nil, allPolicyTypes)
	hash, _ = util.CreateHashFromNetPol(test3_np)
	test3_np_name := "kube_np_" + hash
	test3_rule := createRule(test3_np_name, true, rule_1, "0-ipv4__tcp-80")

	//allow-80-udp
	test4_np := netpol("testns", "np1", &metav1.LabelSelector{},
		[]v1net.NetworkPolicyIngressRule{
			ingressRule([]v1net.NetworkPolicyPort{
				port(&udp, &port80)}, nil)}, nil, allPolicyTypes)
	hash, _ = util.CreateHashFromNetPol(test4_np)
	test4_np_name := "kube_np_" + hash
	test4_rule := createRule(test4_np_name, true, rule_2, "0-ipv4__udp-80")

	//allow-80-sctp
	test5_np := netpol("testns", "np1", &metav1.LabelSelector{},
		[]v1net.NetworkPolicyIngressRule{
			ingressRule([]v1net.NetworkPolicyPort{
				port(&sctp, &port80)}, nil)}, nil, allPolicyTypes)
	hash, _ = util.CreateHashFromNetPol(test5_np)
	test5_np_name := "kube_np_" + hash
	test5_rule := createRule(test5_np_name, true, rule_4, "0-ipv4__sctp-80")

	//allow-http-https
	test6_np := netpol("testns", "np1", &metav1.LabelSelector{},
		[]v1net.NetworkPolicyIngressRule{
			ingressRule([]v1net.NetworkPolicyPort{
				port(nil, &port80), port(nil, &port443),
			}, nil)}, nil, allPolicyTypes)
	hash, _ = util.CreateHashFromNetPol(test6_np)
	test6_np_name := "kube_np_" + hash
	test6_rule1 := createRule(test6_np_name, true, rule_1, "0-ipv4__tcp-80")
	test6_rule2 := createRule(test6_np_name, true, rule_3, "0-ipv4__tcp-443")

	//allow-all-from-ns
	test7_np := netpol("testns", "np1", &metav1.LabelSelector{},
		[]v1net.NetworkPolicyIngressRule{ingressRule(nil,
			[]v1net.NetworkPolicyPeer{peer(nil,
				&metav1.LabelSelector{
					MatchLabels: map[string]string{"test": "testv"},
				}),
			}),
		}, nil, allPolicyTypes)
	hash, _ = util.CreateHashFromNetPol(test7_np)
	test7_np_name := "kube_np_" + hash
	test7_rule := createRule(test7_np_name, true, rule_0, "0-ipv4__unspecified")
	test7_rule.AddChild(apicapi.NewHostprotRemoteIp(test7_rule.GetDn(), "1.1.1.1"))
	test7_rule.AddChild(apicapi.NewHostprotRemoteIp(test7_rule.GetDn(), "1.1.1.2"))

	//allow-all-from-ns-no-match
	test8_np := netpol("testns", "np1", &metav1.LabelSelector{},
		[]v1net.NetworkPolicyIngressRule{ingressRule(nil,
			[]v1net.NetworkPolicyPeer{peer(nil,
				&metav1.LabelSelector{
					MatchLabels: map[string]string{"test": "notathing"},
				}),
			}),
		}, nil, allPolicyTypes)
	hash, _ = util.CreateHashFromNetPol(test8_np)
	test8_np_name := "kube_np_" + hash

	//allow-all-from-multiple-ns
	test9_np := netpol("testns", "np1", &metav1.LabelSelector{},
		[]v1net.NetworkPolicyIngressRule{ingressRule(nil,
			[]v1net.NetworkPolicyPeer{peer(nil,
				&metav1.LabelSelector{
					MatchLabels: map[string]string{"nl": "nv"},
				}),
			}),
		}, nil, allPolicyTypes)
	hash, _ = util.CreateHashFromNetPol(test9_np)
	test9_np_name := "kube_np_" + hash
	test9_rule := createRule(test9_np_name, true, rule_0, "0-ipv4__unspecified")
	test9_rule.AddChild(apicapi.NewHostprotRemoteIp(test9_rule.GetDn(), "1.1.1.3"))
	test9_rule.AddChild(apicapi.NewHostprotRemoteIp(test9_rule.GetDn(), "1.1.1.4"))
	test9_rule.AddChild(apicapi.NewHostprotRemoteIp(test9_rule.GetDn(), "1.1.1.5"))

	//allow-all-select-pods
	test10_np := netpol("testns", "np1", &metav1.LabelSelector{},
		[]v1net.NetworkPolicyIngressRule{ingressRule(nil,
			[]v1net.NetworkPolicyPeer{
				peer(&metav1.LabelSelector{
					MatchLabels: map[string]string{"l1": "v1"},
				}, nil),
			}),
		}, nil, allPolicyTypes)
	hash, _ = util.CreateHashFromNetPol(test10_np)
	test10_np_name := "kube_np_" + hash
	test10_rule := createRule(test10_np_name, true, rule_0, "0-ipv4__unspecified")
	test10_rule.AddChild(apicapi.NewHostprotRemoteIp(test10_rule.GetDn(), "1.1.1.1"))

	//allow-all-select-pods-and-ns
	test11_np := netpol("testns", "np1", &metav1.LabelSelector{},
		[]v1net.NetworkPolicyIngressRule{ingressRule(nil,
			[]v1net.NetworkPolicyPeer{
				peer(&metav1.LabelSelector{
					MatchLabels: map[string]string{"l1": "v1"},
				}, &metav1.LabelSelector{
					MatchLabels: map[string]string{"nl": "nv"},
				}),
			}),
		}, nil, allPolicyTypes)
	hash, _ = util.CreateHashFromNetPol(test11_np)
	test11_np_name := "kube_np_" + hash
	test11_rule := createRule(test11_np_name, true, rule_0, "0-ipv4__unspecified")
	test11_rule.AddChild(apicapi.NewHostprotRemoteIp(test11_rule.GetDn(), "1.1.1.3"))
	test11_rule.AddChild(apicapi.NewHostprotRemoteIp(test11_rule.GetDn(), "1.1.1.5"))

	//multiple-from
	test12_np := netpol("testns", "np1", &metav1.LabelSelector{},
		[]v1net.NetworkPolicyIngressRule{
			ingressRule([]v1net.NetworkPolicyPort{
				port(nil, &port80),
			}, []v1net.NetworkPolicyPeer{
				peer(&metav1.LabelSelector{
					MatchLabels: map[string]string{"l1": "v1"},
				}, nil),
			}),
			ingressRule([]v1net.NetworkPolicyPort{
				port(nil, &port443),
			}, []v1net.NetworkPolicyPeer{
				peer(&metav1.LabelSelector{
					MatchLabels: map[string]string{"l1": "v2"},
				}, nil),
			}),
		}, nil, allPolicyTypes)
	hash, _ = util.CreateHashFromNetPol(test12_np)
	test12_np_name := "kube_np_" + hash
	test12_rule1 := createRule(test12_np_name, true, rule_1, "0-ipv4__tcp-80")
	test12_rule1.AddChild(apicapi.NewHostprotRemoteIp(test12_rule1.GetDn(), "1.1.1.1"))
	test12_rule2 := createRule(test12_np_name, true, rule_3, "1-ipv4__tcp-443")
	test12_rule2.AddChild(apicapi.NewHostprotRemoteIp(test12_rule2.GetDn(), "1.1.1.2"))

	//multiple-from-name
	test13_np := netpol("testns", "np1", &metav1.LabelSelector{MatchLabels: map[string]string{"l1": "v1"}},
		[]v1net.NetworkPolicyIngressRule{
			ingressRule([]v1net.NetworkPolicyPort{
				{
					Port: &intstr.IntOrString{Type: intstr.String, StrVal: "serve-80"},
				},
			}, []v1net.NetworkPolicyPeer{
				peer(&metav1.LabelSelector{
					MatchLabels: map[string]string{"l1": "v1"},
				}, nil),
			}),
			ingressRule([]v1net.NetworkPolicyPort{
				port(nil, &port443),
			}, []v1net.NetworkPolicyPeer{
				peer(&metav1.LabelSelector{
					MatchLabels: map[string]string{"l1": "v2"},
				}, nil),
			}),
		}, nil, allPolicyTypes)
	hash, _ = util.CreateHashFromNetPol(test13_np)
	test13_np_name := "kube_np_" + hash
	test13_rule1 := createRule(test13_np_name, true, rule_1, "0-ipv4__tcp-80")
	test13_rule1.AddChild(apicapi.NewHostprotRemoteIp(test13_rule1.GetDn(), "1.1.1.1"))
	test13_rule2 := createRule(test13_np_name, true, rule_3, "1-ipv4__tcp-443")
	test13_rule2.AddChild(apicapi.NewHostprotRemoteIp(test13_rule2.GetDn(), "1.1.1.2"))

	//egress-allow-all-select-pods-and-ns
	test14_np := netpol("testns", "np1", &metav1.LabelSelector{},
		nil, []v1net.NetworkPolicyEgressRule{
			egressRule(nil,
				[]v1net.NetworkPolicyPeer{
					peer(&metav1.LabelSelector{
						MatchLabels: map[string]string{"l1": "v1"},
					}, &metav1.LabelSelector{
						MatchLabels: map[string]string{"nl": "nv"},
					}),
				}),
		}, allPolicyTypes)
	hash, _ = util.CreateHashFromNetPol(test14_np)
	test14_np_name := "kube_np_" + hash
	test14_rule := createRule(test14_np_name, false, rule_5, "0-ipv4__unspecified")
	test14_rule.AddChild(apicapi.NewHostprotRemoteIp(test14_rule.GetDn(), "1.1.1.3"))
	test14_rule.AddChild(apicapi.NewHostprotRemoteIp(test14_rule.GetDn(), "1.1.1.5"))

	//egress-allow-http-select-pods
	test15_np := netpol("testns", "np1", &metav1.LabelSelector{},
		nil, []v1net.NetworkPolicyEgressRule{
			egressRule([]v1net.NetworkPolicyPort{port(&tcp, &port80)},
				[]v1net.NetworkPolicyPeer{
					peer(&metav1.LabelSelector{
						MatchLabels: map[string]string{"l1": "v1"},
					}, nil),
				}),
		}, allPolicyTypes)
	hash, _ = util.CreateHashFromNetPol(test15_np)
	test15_np_name := "kube_np_" + hash
	test15_rule := createRule(test15_np_name, false, rule_6, "0-ipv4__tcp-80")
	test15_rule.AddChild(apicapi.NewHostprotRemoteIp(test15_rule.GetDn(), "1.1.1.1"))

	//egress-allow-http-augment
	test16_np := netpol("testns", "np1", &metav1.LabelSelector{},
		nil, []v1net.NetworkPolicyEgressRule{
			egressRule([]v1net.NetworkPolicyPort{port(&tcp, &port80)},
				[]v1net.NetworkPolicyPeer{
					peer(&metav1.LabelSelector{
						MatchLabels: map[string]string{"l1": "v1"},
					}, nil),
				}),
		}, allPolicyTypes)
	hash, _ = util.CreateHashFromNetPol(test16_np)
	test16_np_name := "kube_np_" + hash
	test16_rule1 := createRule(test16_np_name, false, rule_6, "0-ipv4__tcp-80")
	test16_rule1.AddChild(apicapi.NewHostprotRemoteIp(test16_rule1.GetDn(), "1.1.1.1"))
	test16_rule2 := createRule(test16_np_name, false, rule_7, "service_tcp_8080-ipv4")
	test16_rule2.AddChild(apicapi.NewHostprotRemoteIp(test16_rule2.GetDn(), "9.0.0.42"))

	//egress-allow-http-augment-namedport
	test17_np := netpol("testns", "np1", &metav1.LabelSelector{},
		nil, []v1net.NetworkPolicyEgressRule{
			egressRule([]v1net.NetworkPolicyPort{
				{Protocol: func() *v1.Protocol { a := v1.ProtocolTCP; return &a }(),
					Port: &intstr.IntOrString{Type: intstr.String, StrVal: "serve-80"},
				},
			},
				[]v1net.NetworkPolicyPeer{
					peer(&metav1.LabelSelector{
						MatchLabels: map[string]string{"l1": "v1"},
					}, nil),
				}),
		}, allPolicyTypes)
	hash, _ = util.CreateHashFromNetPol(test17_np)
	test17_np_name := "kube_np_" + hash
	test17_rule1 := createRule(test17_np_name, false, rule_6, "0-ipv4__tcp-80")
	test17_rule1.AddChild(apicapi.NewHostprotRemoteIp(test17_rule1.GetDn(), "1.1.1.1"))
	test17_rule2 := createRule(test17_np_name, false, rule_7, "service_tcp_8080-ipv4")
	test17_rule2.AddChild(apicapi.NewHostprotRemoteIp(test17_rule2.GetDn(), "9.0.0.42"))

	//egress-allow-http-all-augment
	test18_np := netpol("testns", "np1", &metav1.LabelSelector{},
		nil, []v1net.NetworkPolicyEgressRule{
			egressRule([]v1net.NetworkPolicyPort{port(&tcp, &port80)},
				nil),
		}, allPolicyTypes)
	hash, _ = util.CreateHashFromNetPol(test18_np)
	test18_np_name := "kube_np_" + hash
	test18_rule1 := createRule(test18_np_name, false, rule_6, "0-ipv4__tcp-80")
	test18_rule2 := createRule(test18_np_name, false, rule_7, "service_tcp_8080-ipv4")
	test18_rule2.AddChild(apicapi.NewHostprotRemoteIp(test18_rule2.GetDn(), "9.0.0.42"))

	//egress-allow-subnet-augment
	test19_np := netpol("testns", "np1", &metav1.LabelSelector{},
		nil, []v1net.NetworkPolicyEgressRule{
			egressRule(nil,
				[]v1net.NetworkPolicyPeer{
					peerIpBlock(peer(nil, nil), "1.1.1.0/24", nil),
				}),
		}, allPolicyTypes)
	hash, _ = util.CreateHashFromNetPol(test19_np)
	test19_np_name := "kube_np_" + hash
	test19_rule1 := createRule(test19_np_name, false, rule_5, "0-ipv4__unspecified")
	test19_rule1.AddChild(apicapi.NewHostprotRemoteIp(test19_rule1.GetDn(), "1.1.1.0/24"))
	test19_rule2 := createRule(test19_np_name, false, rule_7, "service_tcp_8080-ipv4")
	test19_rule2.AddChild(apicapi.NewHostprotRemoteIp(test19_rule2.GetDn(), "9.0.0.44"))
	test19_rule3 := createRule(test19_np_name, false, rule_8, "service_tcp_8443-ipv4")
	test19_rule3.AddChild(apicapi.NewHostprotRemoteIp(test19_rule3.GetDn(), "9.0.0.44"))

	//egress-allow-all-augment
	test20_np := netpol("testns", "np1", &metav1.LabelSelector{},
		nil, []v1net.NetworkPolicyEgressRule{
			egressRule(nil, nil),
		}, allPolicyTypes)
	hash, _ = util.CreateHashFromNetPol(test20_np)
	test20_np_name := "kube_np_" + hash
	test20_rule := createRule(test20_np_name, false, rule_5, "0-ipv4__unspecified")

	//egress-allow-http-portrange
	test21_np := netpol("testns", "np1", &metav1.LabelSelector{},
		nil, []v1net.NetworkPolicyEgressRule{
			egressRule([]v1net.NetworkPolicyPort{rangedPort(&tcp, &port80, &eport90)},
				[]v1net.NetworkPolicyPeer{
					peer(&metav1.LabelSelector{
						MatchLabels: map[string]string{"l1": "v1"},
					}, nil),
				}),
		}, allPolicyTypes)
	hash, _ = util.CreateHashFromNetPol(test21_np)
	test21_np_name := "kube_np_" + hash
	test21_rule := createRule(test21_np_name, false, rule_9, "0-ipv4__tcp-80-90")
	test21_rule.AddChild(apicapi.NewHostprotRemoteIp(test21_rule.GetDn(), "1.1.1.1"))

	//egress-allow-http-portrange-augment
	test22_np := netpol("testns", "np1", &metav1.LabelSelector{},
		nil, []v1net.NetworkPolicyEgressRule{
			egressRule([]v1net.NetworkPolicyPort{rangedPort(&tcp, &port80, &eport90)},
				[]v1net.NetworkPolicyPeer{
					peer(&metav1.LabelSelector{
						MatchLabels: map[string]string{"l1": "v1"},
					}, nil),
				}),
		}, allPolicyTypes)
	hash, _ = util.CreateHashFromNetPol(test22_np)
	test22_np_name := "kube_np_" + hash
	test22_rule1 := createRule(test22_np_name, false, rule_9, "0-ipv4__tcp-80-90")
	test22_rule1.AddChild(apicapi.NewHostprotRemoteIp(test22_rule1.GetDn(), "1.1.1.1"))
	test22_rule2 := createRule(test22_np_name, false, rule_7, "service_tcp_8080-ipv4")
	test22_rule2.AddChild(apicapi.NewHostprotRemoteIp(test22_rule2.GetDn(), "9.0.0.42"))

	var npTests = []npTest{
		{test0_np,
			makeNp(apicapi.ApicSlice{test0_rule}, nil, test0_np_name),
			nil, "allow-all"},
		{test1_np,
			makeNp(apicapi.ApicSlice{test1_rule}, nil, test1_np_name),
			nil, "allow-http"},
		{test2_np,
			makeNp(apicapi.ApicSlice{test2_rule}, nil, test2_np_name),
			nil, "allow-http-from"},
		{test3_np,
			makeNp(apicapi.ApicSlice{test3_rule}, nil, test3_np_name),
			nil, "allow-http-defproto"},
		{test4_np,
			makeNp(apicapi.ApicSlice{test4_rule}, nil, test4_np_name),
			nil, "allow-80-udp"},
		{test5_np,
			makeNp(apicapi.ApicSlice{test5_rule}, nil, test5_np_name),
			nil, "allow-80-sctp"},
		{test6_np,
			makeNp(apicapi.ApicSlice{test6_rule1, test6_rule2}, nil, test6_np_name),
			nil, "allow-http-https"},
		{test7_np,
			makeNp(apicapi.ApicSlice{test7_rule}, nil, test7_np_name),
			nil, "allow-all-from-ns"},
		{test8_np,
			makeNp(nil, nil, test8_np_name),
			nil, "allow-all-from-ns-no-match"},
		{test9_np,
			makeNp(apicapi.ApicSlice{test9_rule}, nil, test9_np_name),
			nil, "allow-all-from-multiple-ns"},
		{test10_np,
			makeNp(apicapi.ApicSlice{test10_rule}, nil, test10_np_name),
			nil, "allow-all-select-pods"},
		{test11_np,
			makeNp(apicapi.ApicSlice{test11_rule}, nil, test11_np_name),
			nil, "allow-all-select-pods-and-ns"},
		{test12_np,
			makeNp(apicapi.ApicSlice{test12_rule1, test12_rule2}, nil, test12_np_name),
			nil, "multiple-from"},
		{test13_np,
			makeNp(apicapi.ApicSlice{test13_rule1, test13_rule2}, nil, test13_np_name),
			nil, "multiple-from-name"},
		{test14_np,
			makeNp(nil, apicapi.ApicSlice{test14_rule}, test14_np_name),
			nil, "egress-allow-all-select-pods-and-ns"},
		{test15_np,
			makeNp(nil, apicapi.ApicSlice{test15_rule}, test15_np_name),
			nil, "egress-allow-http-select-pods"},
		{test16_np,
			makeNp(nil, apicapi.ApicSlice{test16_rule1, test16_rule2}, test16_np_name),
			&npTestAugment{
				[]*v1.Service{
					npservice("testns", "service1", "9.0.0.42",
						[]v1.ServicePort{
							servicePort("", v1.ProtocolTCP, 8080, 80),
						}),
					npservice("testns", "service2", "9.0.0.99",
						[]v1.ServicePort{
							servicePort("", v1.ProtocolTCP, 8080, 80),
						}), // should not match (no matching IPs)
					npservice("testns", "service3", "9.0.0.98",
						[]v1.ServicePort{
							servicePort("", v1.ProtocolTCP, 8080, 80),
						}), // should not match (incomplete IPs)
				},
				[]*discovery.EndpointSlice{
					makeEpSlice("testns", "service1-eps",
						[]discovery.Endpoint{
							{
								Addresses: []string{"1.1.1.1"},
								TargetRef: &v1.ObjectReference{
									Kind:      "Pod",
									Namespace: "testns",
									Name:      "pod1",
								},
							},
						},
						[]discovery.EndpointPort{
							endpointSlicePort(v1.ProtocolTCP, 80, ""),
						}, "service1"),
					makeEpSlice("testns", "service2-eps",
						[]discovery.Endpoint{
							{
								Addresses: []string{"2.2.2.2"},
								TargetRef: &v1.ObjectReference{
									Kind:      "Pod",
									Namespace: "testns",
									Name:      "pod2",
								},
							},
						},
						[]discovery.EndpointPort{
							endpointSlicePort(v1.ProtocolTCP, 80, ""),
						}, "service2"),
					makeEpSlice("testns", "service3-eps",
						[]discovery.Endpoint{
							{
								Addresses: []string{"1.1.1.1"},
								TargetRef: &v1.ObjectReference{
									Kind:      "Pod",
									Namespace: "testns",
									Name:      "pod1",
								},
							},
							{
								Addresses: []string{"2.2.2.2"},
								TargetRef: &v1.ObjectReference{
									Kind:      "Pod",
									Namespace: "testns",
									Name:      "pod2",
								},
							},
						},
						[]discovery.EndpointPort{
							endpointSlicePort(v1.ProtocolTCP, 80, ""),
						}, "service3"),
				},
			}, "egress-allow-http-augment"},
		{test17_np,
			makeNp(nil, apicapi.ApicSlice{test17_rule1, test17_rule2}, test17_np_name),
			&npTestAugment{
				[]*v1.Service{
					npservice("testns", "service1", "9.0.0.42",
						[]v1.ServicePort{
							servicePort("", v1.ProtocolTCP, 8080, 80),
						}),
					npservice("testns", "service2", "9.0.0.99",
						[]v1.ServicePort{
							servicePort("", v1.ProtocolTCP, 8080, 80),
						}), // should not match (no matching IPs)
				},
				[]*discovery.EndpointSlice{
					makeEpSlice("testns", "service1-eps",
						[]discovery.Endpoint{
							{
								Addresses: []string{"1.1.1.1"},
								TargetRef: &v1.ObjectReference{
									Kind:      "Pod",
									Namespace: "testns",
									Name:      "pod1",
								},
							},
						},
						[]discovery.EndpointPort{
							endpointSlicePort(v1.ProtocolTCP, 80, ""),
						}, "service1"),
					makeEpSlice("testns", "service2-eps",
						[]discovery.Endpoint{
							{
								Addresses: []string{"2.2.2.2"},
								TargetRef: &v1.ObjectReference{
									Kind:      "Pod",
									Namespace: "testns",
									Name:      "pod2",
								},
							},
						},
						[]discovery.EndpointPort{
							endpointSlicePort(v1.ProtocolTCP, 80, ""),
						}, "service2"),
				},
			}, "egress-allow-http-augment-namedport"},
		{test18_np,
			makeNp(nil, apicapi.ApicSlice{test18_rule1, test18_rule2}, test18_np_name),
			&npTestAugment{
				[]*v1.Service{
					npservice("testns", "service1", "9.0.0.42",
						[]v1.ServicePort{
							servicePort("", v1.ProtocolTCP, 8080, 80),
						}),
					npservice("testns", "service2", "9.0.0.99",
						[]v1.ServicePort{
							servicePort("", v1.ProtocolTCP, 8080, 81),
						}), // should not match (port wrong)
				},
				[]*discovery.EndpointSlice{
					makeEpSlice("testns", "service1-eps",
						[]discovery.Endpoint{
							{
								Addresses: []string{"1.1.1.1"},
								TargetRef: &v1.ObjectReference{
									Kind:      "Pod",
									Namespace: "testns",
									Name:      "pod1",
								},
							},
						},
						[]discovery.EndpointPort{
							endpointSlicePort(v1.ProtocolTCP, 80, ""),
						}, "service1"),
					makeEpSlice("testns", "service2-eps",
						[]discovery.Endpoint{
							{
								Addresses: []string{"2.2.2.2"},
								TargetRef: &v1.ObjectReference{
									Kind:      "Pod",
									Namespace: "testns",
									Name:      "pod2",
								},
							},
						},
						[]discovery.EndpointPort{
							endpointSlicePort(v1.ProtocolTCP, 81, ""),
						}, "service2"),
				},
			}, "egress-allow-http-all-augment"},
		{test19_np,
			makeNp(nil,
				apicapi.ApicSlice{test19_rule1, test19_rule2, test19_rule3}, test19_np_name),
			&npTestAugment{
				[]*v1.Service{
					npservice("testns", "service1", "9.0.0.44",
						[]v1.ServicePort{
							servicePort("http", v1.ProtocolTCP, 8080, 80),
							servicePort("https", v1.ProtocolTCP, 8443, 443),
						}),
				},
				[]*discovery.EndpointSlice{
					makeEpSlice("testns", "service1-eps",
						[]discovery.Endpoint{
							{
								Addresses: []string{"1.1.1.3"},
								TargetRef: &v1.ObjectReference{
									Kind:      "Pod",
									Namespace: "ns1",
									Name:      "pod3",
								},
							},
							{
								Addresses: []string{"1.1.1.4"},
								TargetRef: &v1.ObjectReference{
									Kind:      "Pod",
									Namespace: "ns1",
									Name:      "pod4",
								},
							},
							{
								Addresses: []string{"1.1.1.5"},
								TargetRef: &v1.ObjectReference{
									Kind:      "Pod",
									Namespace: "ns2",
									Name:      "pod5",
								},
							},
						},
						[]discovery.EndpointPort{
							endpointSlicePort(v1.ProtocolTCP, 80, "http"),
							endpointSlicePort(v1.ProtocolTCP, 443, "https"),
						}, "service1"),
				},
			}, "egress-allow-subnet-augment"},
		{test20_np,
			makeNp(nil, apicapi.ApicSlice{test20_rule}, test20_np_name),
			&npTestAugment{
				[]*v1.Service{
					npservice("testns", "service1", "9.0.0.42",
						[]v1.ServicePort{
							servicePort("", v1.ProtocolTCP, 8080, 80),
						}),
				},
				[]*discovery.EndpointSlice{
					makeEpSlice("testns", "service1-eps",
						[]discovery.Endpoint{
							{
								Addresses: []string{"1.1.1.1"},
								TargetRef: &v1.ObjectReference{
									Kind:      "Pod",
									Namespace: "testns",
									Name:      "pod1",
								},
							},
						},
						[]discovery.EndpointPort{
							endpointSlicePort(v1.ProtocolTCP, 80, ""),
						}, "service1"),
				},
			}, "egress-allow-all-augment"},
		{test21_np,
			makeNp(nil, apicapi.ApicSlice{test21_rule}, test21_np_name),
			nil, "egress-allow-http-portrange"},
		{test22_np,
			makeNp(nil, apicapi.ApicSlice{test22_rule1, test22_rule2}, test22_np_name),
			&npTestAugment{
				[]*v1.Service{
					npservice("testns", "service1", "9.0.0.42",
						[]v1.ServicePort{
							servicePort("", v1.ProtocolTCP, 8080, 80),
						}),
					npservice("testns", "service2", "9.0.0.99",
						[]v1.ServicePort{
							servicePort("", v1.ProtocolTCP, 8080, 80),
						}), // should not match (no matching IPs)
				},
				[]*discovery.EndpointSlice{
					makeEpSlice("testns", "service1-eps",
						[]discovery.Endpoint{
							{
								Addresses: []string{"1.1.1.1"},
								TargetRef: &v1.ObjectReference{
									Kind:      "Pod",
									Namespace: "testns",
									Name:      "pod1",
								},
							},
						},
						[]discovery.EndpointPort{
							endpointSlicePort(v1.ProtocolTCP, 80, ""),
						}, "service1"),
					makeEpSlice("testns", "service2-eps",
						[]discovery.Endpoint{
							{
								Addresses: []string{"2.2.2.2"},
								TargetRef: &v1.ObjectReference{
									Kind:      "Pod",
									Namespace: "testns",
									Name:      "pod2",
								},
							},
						},
						[]discovery.EndpointPort{
							endpointSlicePort(v1.ProtocolTCP, 80, ""),
						}, "service2"),
				},
			}, "egress-allow-http-portrange-augment"},
	}
	initCont := func() *testAciController {
		config := NewConfig()
		config.HppOptimization = true
		config.AciPolicyTenant = "test-tenant"
		config.NodeServiceIpPool = []ipam.IpRange{
			{Start: net.ParseIP("10.1.1.2"), End: net.ParseIP("10.1.1.3")},
		}
		config.PodIpPool = []ipam.IpRange{
			{Start: net.ParseIP("10.1.1.2"), End: net.ParseIP("10.1.255.254")},
		}
		cont := testControllerWithConfig(config)
		cont.AciController.initIpam()

		cont.fakeNamespaceSource.Add(namespaceLabel("testns",
			map[string]string{"test": "testv"}))
		cont.fakeNamespaceSource.Add(namespaceLabel("ns1",
			map[string]string{"nl": "nv"}))
		cont.fakeNamespaceSource.Add(namespaceLabel("ns2",
			map[string]string{"nl": "nv"}))

		return cont
	}

	{
		config := NewConfig()
		config.HppOptimization = true
		cont := testControllerWithConfig(config)
		cont.run()
		static := cont.staticNetPolObjs()
		apicapi.PrepareApicSlice(static, "kube", staticNetPolKey())
		assert.Equal(t, static,
			cont.apicConn.GetDesiredState(staticNetPolKey()), staticNetPolKey())
		cont.stop()
	}

	ips := []string{
		"1.1.1.1", "1.1.1.2", "1.1.1.3", "1.1.1.4", "1.1.1.5", "",
	}
	for ix := range npTests {
		cont := initCont()
		cont.log.Info("Starting podsfirst ", npTests[ix].desc)
		addPods(cont, true, ips, true)
		addServices(cont, npTests[ix].augment)
		cont.run()
		cont.fakeNetworkPolicySource.Add(npTests[ix].netPol)
		checkNp(t, &npTests[ix], "podsfirst", cont)

		cont.log.Info("Starting delete ", npTests[ix].desc)
		cont.fakeNetworkPolicySource.Delete(npTests[ix].netPol)
		checkDelete(t, npTests[0], cont)
		cont.stop()
	}
	for ix := range npTests {
		cont := initCont()
		cont.log.Info("Starting npfirst ", npTests[ix].desc)
		cont.fakeNetworkPolicySource.Add(npTests[ix].netPol)
		cont.run()
		addPods(cont, false, ips, true)
		addPods(cont, true, ips, true)
		addServices(cont, npTests[ix].augment)
		checkNp(t, &npTests[ix], "npfirst", cont)
		cont.stop()
	}
}

func TestNetworkPolicyv6(t *testing.T) {
	name := "kube_np_testnsv6_npv6"
	baseDn := makeNp(nil, nil, name).GetDn()

	npv6SDnI := fmt.Sprintf("%s/subj-networkpolicy-ingress", baseDn)
	npv6SDnE := fmt.Sprintf("%s/subj-networkpolicy-egress", baseDn)

	rule_0_0_v6 := apicapi.NewHostprotRule(npv6SDnI, "0-ipv6__npv6")
	rule_0_0_v6.SetAttr("direction", "ingress")
	rule_0_0_v6.SetAttr("ethertype", "ipv6")

	rule_1_0_v6 := apicapi.NewHostprotRule(npv6SDnI, "0_0-ipv6__npv6")
	rule_1_0_v6.SetAttr("direction", "ingress")
	rule_1_0_v6.SetAttr("ethertype", "ipv6")
	rule_1_0_v6.SetAttr("protocol", "tcp")
	rule_1_0_v6.SetAttr("fromPort", "80")

	rule_1_0_1_v6 := apicapi.NewHostprotRule(npv6SDnI, "0_0-ipv6__npv6")
	rule_1_0_1_v6.SetAttr("direction", "ingress")
	rule_1_0_1_v6.SetAttr("ethertype", "ipv6")
	rule_1_0_1_v6.SetAttr("protocol", "tcp")
	rule_1_0_1_v6.SetAttr("fromPort", "80")
	rule_1_0_1_v6.SetAttr("toPort", "90")

	rule_2_0_v6 := apicapi.NewHostprotRule(npv6SDnI, "0_0-ipv6__npv6")
	rule_2_0_v6.SetAttr("direction", "ingress")
	rule_2_0_v6.SetAttr("ethertype", "ipv6")
	rule_2_0_v6.SetAttr("protocol", "tcp")
	rule_2_0_v6.SetAttr("fromPort", "80")
	rule_2_0_v6.AddChild(
		apicapi.NewHostprotRemoteIp(rule_2_0_v6.GetDn(), "2001:db8::/128"))
	rule_2_0_v6.AddChild(
		apicapi.NewHostprotRemoteIp(rule_2_0_v6.GetDn(), "2001:db8::2/127"))
	rule_2_0_v6.AddChild(
		apicapi.NewHostprotRemoteIp(rule_2_0_v6.GetDn(), "2001:db8::4/126"))

	rule_3_0_v6 := apicapi.NewHostprotRule(npv6SDnI, "0_0-ipv6__npv6")
	rule_3_0_v6.SetAttr("direction", "ingress")
	rule_3_0_v6.SetAttr("ethertype", "ipv6")
	rule_3_0_v6.SetAttr("protocol", "udp")
	rule_3_0_v6.SetAttr("fromPort", "80")

	rule_4_1_v6 := apicapi.NewHostprotRule(npv6SDnI, "0_1-ipv6__npv6")
	rule_4_1_v6.SetAttr("direction", "ingress")
	rule_4_1_v6.SetAttr("ethertype", "ipv6")
	rule_4_1_v6.SetAttr("protocol", "tcp")
	rule_4_1_v6.SetAttr("fromPort", "443")

	rule_5_0_v6 := apicapi.NewHostprotRule(npv6SDnI, "0-ipv6__npv6")
	rule_5_0_v6.SetAttr("direction", "ingress")
	rule_5_0_v6.SetAttr("ethertype", "ipv6")
	rule_5_0_v6.AddChild(apicapi.NewHostprotRemoteIp(rule_5_0_v6.GetDn(), "2001::2"))
	rule_5_0_v6.AddChild(apicapi.NewHostprotRemoteIp(rule_5_0_v6.GetDn(), "2001::3"))

	rule_6_0_v6 := apicapi.NewHostprotRule(npv6SDnI, "0-ipv6__npv6")
	rule_6_0_v6.SetAttr("direction", "ingress")
	rule_6_0_v6.SetAttr("ethertype", "ipv6")
	rule_6_0_v6.AddChild(apicapi.NewHostprotRemoteIp(rule_6_0_v6.GetDn(), "2001::4"))
	rule_6_0_v6.AddChild(apicapi.NewHostprotRemoteIp(rule_6_0_v6.GetDn(), "2001::5"))
	rule_6_0_v6.AddChild(apicapi.NewHostprotRemoteIp(rule_6_0_v6.GetDn(), "2001::6"))

	rule_7_0_v6 := apicapi.NewHostprotRule(npv6SDnI, "0-ipv6__npv6")
	rule_7_0_v6.SetAttr("direction", "ingress")
	rule_7_0_v6.SetAttr("ethertype", "ipv6")
	rule_7_0_v6.AddChild(apicapi.NewHostprotRemoteIp(rule_7_0_v6.GetDn(), "2001::2"))

	rule_8_0_v6 := apicapi.NewHostprotRule(npv6SDnI, "0_0-ipv6__npv6")
	rule_8_0_v6.SetAttr("direction", "ingress")
	rule_8_0_v6.SetAttr("ethertype", "ipv6")
	rule_8_0_v6.SetAttr("protocol", "tcp")
	rule_8_0_v6.SetAttr("fromPort", "80")
	rule_8_0_v6.AddChild(apicapi.NewHostprotRemoteIp(rule_8_0_v6.GetDn(), "2001::2"))
	rule_8_1_v6 := apicapi.NewHostprotRule(npv6SDnI, "1_0-ipv6__npv6")
	rule_8_1_v6.SetAttr("direction", "ingress")
	rule_8_1_v6.SetAttr("ethertype", "ipv6")
	rule_8_1_v6.SetAttr("protocol", "tcp")
	rule_8_1_v6.SetAttr("fromPort", "443")
	rule_8_1_v6.AddChild(apicapi.NewHostprotRemoteIp(rule_8_1_v6.GetDn(), "2001::3"))

	rule_9_0_v6 := apicapi.NewHostprotRule(npv6SDnI, "0-ipv6__npv6")
	rule_9_0_v6.SetAttr("direction", "ingress")
	rule_9_0_v6.SetAttr("ethertype", "ipv6")
	rule_9_0_v6.AddChild(apicapi.NewHostprotRemoteIp(rule_9_0_v6.GetDn(), "2001::4"))
	rule_9_0_v6.AddChild(apicapi.NewHostprotRemoteIp(rule_9_0_v6.GetDn(), "2001::6"))

	rule_10_0_v6 := apicapi.NewHostprotRule(npv6SDnE, "0-ipv6__npv6")
	rule_10_0_v6.SetAttr("direction", "egress")
	rule_10_0_v6.SetAttr("ethertype", "ipv6")
	rule_10_0_v6.AddChild(apicapi.NewHostprotRemoteIp(rule_10_0_v6.GetDn(), "2001::4"))
	rule_10_0_v6.AddChild(apicapi.NewHostprotRemoteIp(rule_10_0_v6.GetDn(), "2001::6"))

	rule_11_0_v6 := apicapi.NewHostprotRule(npv6SDnE, "0_0-ipv6__npv6")
	rule_11_0_v6.SetAttr("direction", "egress")
	rule_11_0_v6.SetAttr("ethertype", "ipv6")
	rule_11_0_v6.SetAttr("protocol", "tcp")
	rule_11_0_v6.SetAttr("fromPort", "80")
	rule_11_0_v6.AddChild(apicapi.NewHostprotRemoteIp(rule_11_0_v6.GetDn(), "2001::2"))

	rule_11_s_v6 := apicapi.NewHostprotRule(npv6SDnE, "service_tcp_8080-ipv6")
	rule_11_s_v6.SetAttr("direction", "egress")
	rule_11_s_v6.SetAttr("ethertype", "ipv6")
	rule_11_s_v6.SetAttr("protocol", "tcp")
	rule_11_s_v6.SetAttr("fromPort", "8080")
	rule_11_s_v6.AddChild(apicapi.NewHostprotRemoteIp(rule_11_s_v6.GetDn(), "fd00::1234"))

	rule_12_0_v6 := apicapi.NewHostprotRule(npv6SDnE, "0-ipv6__npv6")
	rule_12_0_v6.SetAttr("direction", "egress")
	rule_12_0_v6.SetAttr("ethertype", "ipv6")
	rule_12_0_v6.AddChild(apicapi.NewHostprotRemoteIp(rule_12_0_v6.GetDn(),
		"2001::/64"))

	rule_12_s_0_v6 := apicapi.NewHostprotRule(npv6SDnE, "service_tcp_8080-ipv6")
	rule_12_s_0_v6.SetAttr("direction", "egress")
	rule_12_s_0_v6.SetAttr("ethertype", "ipv6")
	rule_12_s_0_v6.SetAttr("protocol", "tcp")
	rule_12_s_0_v6.SetAttr("fromPort", "8080")
	rule_12_s_0_v6.AddChild(apicapi.NewHostprotRemoteIp(rule_12_s_0_v6.GetDn(),
		"fd00::1236"))

	rule_12_s_1_v6 := apicapi.NewHostprotRule(npv6SDnE, "service_tcp_8443-ipv6")
	rule_12_s_1_v6.SetAttr("direction", "egress")
	rule_12_s_1_v6.SetAttr("ethertype", "ipv6")
	rule_12_s_1_v6.SetAttr("protocol", "tcp")
	rule_12_s_1_v6.SetAttr("fromPort", "8443")
	rule_12_s_1_v6.AddChild(apicapi.NewHostprotRemoteIp(rule_12_s_1_v6.GetDn(),
		"fd00::1236"))

	rule_13_0_v6 := apicapi.NewHostprotRule(npv6SDnE, "0-ipv6__npv6")
	rule_13_0_v6.SetAttr("direction", "egress")
	rule_13_0_v6.SetAttr("ethertype", "ipv6")

	rule_14_0_v6 := apicapi.NewHostprotRule(npv6SDnE, "0_0-ipv6__npv6")
	rule_14_0_v6.SetAttr("direction", "egress")
	rule_14_0_v6.SetAttr("ethertype", "ipv6")
	rule_14_0_v6.SetAttr("protocol", "tcp")
	rule_14_0_v6.SetAttr("fromPort", "80")

	rule_14_s_v6 := apicapi.NewHostprotRule(npv6SDnE, "service_tcp_8080-ipv6")
	rule_14_s_v6.SetAttr("direction", "egress")
	rule_14_s_v6.SetAttr("ethertype", "ipv6")
	rule_14_s_v6.SetAttr("protocol", "tcp")
	rule_14_s_v6.SetAttr("fromPort", "8080")
	rule_14_s_v6.AddChild(apicapi.NewHostprotRemoteIp(rule_14_s_v6.GetDn(), "fd00::1234"))
	var np6Tests = []npTest{
		{netpol("testnsv6", "npv6", &metav1.LabelSelector{},
			[]v1net.NetworkPolicyIngressRule{ingressRule(nil, nil)},
			nil, allPolicyTypes),
			makeNp(apicapi.ApicSlice{rule_0_0_v6}, nil, name),
			nil, "v6-np-allow-all",
		},
		{netpol("testnsv6", "npv6", &metav1.LabelSelector{},
			[]v1net.NetworkPolicyIngressRule{
				ingressRule([]v1net.NetworkPolicyPort{port(&tcp, &port80)},
					nil)}, nil, allPolicyTypes),
			makeNp(apicapi.ApicSlice{rule_1_0_v6}, nil, name),
			nil, "allow-http"},
		{netpol("testnsv6", "npv6", &metav1.LabelSelector{},
			[]v1net.NetworkPolicyIngressRule{
				ingressRule([]v1net.NetworkPolicyPort{rangedPort(&tcp, &port80, &eport90)},
					nil)}, nil, allPolicyTypes),
			makeNp(apicapi.ApicSlice{rule_1_0_1_v6}, nil, name),
			nil, "allow-http-portrange"},
		{netpol("testnsv6", "npv6", &metav1.LabelSelector{},
			[]v1net.NetworkPolicyIngressRule{
				ingressRule([]v1net.NetworkPolicyPort{port(&tcp, &port80)},
					[]v1net.NetworkPolicyPeer{
						peerIpBlock(peer(nil, nil), "2001:db8::1/125", []string{"2001:db8::1/128"}),
					},
				)}, nil, allPolicyTypes),
			makeNp(apicapi.ApicSlice{rule_2_0_v6}, nil, name),
			nil, "allow-http-from"},
		{netpol("testnsv6", "npv6", &metav1.LabelSelector{},
			[]v1net.NetworkPolicyIngressRule{
				ingressRule([]v1net.NetworkPolicyPort{
					port(nil, &port80)}, nil)}, nil, allPolicyTypes),
			makeNp(apicapi.ApicSlice{rule_1_0_v6}, nil, name),
			nil, "allow-http-defproto"},
		{netpol("testnsv6", "npv6", &metav1.LabelSelector{},
			[]v1net.NetworkPolicyIngressRule{
				ingressRule([]v1net.NetworkPolicyPort{
					port(&udp, &port80)}, nil)}, nil, allPolicyTypes),
			makeNp(apicapi.ApicSlice{rule_3_0_v6}, nil, name),
			nil, "allow-80-udp"},
		{netpol("testnsv6", "npv6", &metav1.LabelSelector{},
			[]v1net.NetworkPolicyIngressRule{
				ingressRule([]v1net.NetworkPolicyPort{
					port(nil, &port80), port(nil, &port443),
				}, nil)}, nil, allPolicyTypes),
			makeNp(apicapi.ApicSlice{rule_1_0_v6, rule_4_1_v6}, nil, name),
			nil, "allow-http-https"},
		{netpol("testnsv6", "npv6", &metav1.LabelSelector{},
			[]v1net.NetworkPolicyIngressRule{ingressRule(nil,
				[]v1net.NetworkPolicyPeer{peer(nil,
					&metav1.LabelSelector{
						MatchLabels: map[string]string{"test": "testv"},
					}),
				}),
			}, nil, allPolicyTypes),
			makeNp(apicapi.ApicSlice{rule_5_0_v6}, nil, name),
			nil, "allow-all-from-ns"},
		{netpol("testnsv6", "npv6", &metav1.LabelSelector{},
			[]v1net.NetworkPolicyIngressRule{ingressRule(nil,
				[]v1net.NetworkPolicyPeer{peer(nil,
					&metav1.LabelSelector{
						MatchLabels: map[string]string{"test": "notathing"},
					}),
				}),
			}, nil, allPolicyTypes),
			makeNp(nil, nil, name),
			nil, "allow-all-from-ns-no-match"},
		{netpol("testnsv6", "npv6", &metav1.LabelSelector{},
			[]v1net.NetworkPolicyIngressRule{
				ingressRule([]v1net.NetworkPolicyPort{
					port(&udp, &port80)}, nil)}, nil, allPolicyTypes),
			makeNp(apicapi.ApicSlice{rule_3_0_v6}, nil, name),
			nil, "allow-80-udp"},
		{netpol("testnsv6", "npv6", &metav1.LabelSelector{},
			[]v1net.NetworkPolicyIngressRule{
				ingressRule([]v1net.NetworkPolicyPort{
					port(nil, &port80), port(nil, &port443),
				}, nil)}, nil, allPolicyTypes),
			makeNp(apicapi.ApicSlice{rule_1_0_v6, rule_4_1_v6}, nil, name),
			nil, "allow-http-https"},
		{netpol("testnsv6", "npv6", &metav1.LabelSelector{},
			[]v1net.NetworkPolicyIngressRule{ingressRule(nil,
				[]v1net.NetworkPolicyPeer{peer(nil,
					&metav1.LabelSelector{
						MatchLabels: map[string]string{"test": "testv"},
					}),
				}),
			}, nil, allPolicyTypes),
			makeNp(apicapi.ApicSlice{rule_5_0_v6}, nil, name),
			nil, "allow-all-from-ns"},
		{netpol("testnsv6", "npv6", &metav1.LabelSelector{},
			[]v1net.NetworkPolicyIngressRule{ingressRule(nil,
				[]v1net.NetworkPolicyPeer{peer(nil,
					&metav1.LabelSelector{
						MatchLabels: map[string]string{"test": "notathing"},
					}),
				}),
			}, nil, allPolicyTypes),
			makeNp(nil, nil, name),
			nil, "allow-all-from-ns-no-match"},
		{netpol("testnsv6", "npv6", &metav1.LabelSelector{},
			[]v1net.NetworkPolicyIngressRule{ingressRule(nil,
				[]v1net.NetworkPolicyPeer{peer(nil,
					&metav1.LabelSelector{
						MatchLabels: map[string]string{"nl": "nv"},
					}),
				}),
			}, nil, allPolicyTypes),
			makeNp(apicapi.ApicSlice{rule_6_0_v6}, nil, name),
			nil, "allow-all-from-multiple-ns"},
		{netpol("testnsv6", "npv6", &metav1.LabelSelector{},
			[]v1net.NetworkPolicyIngressRule{ingressRule(nil,
				[]v1net.NetworkPolicyPeer{
					peer(&metav1.LabelSelector{
						MatchLabels: map[string]string{"l1": "v1"},
					}, nil),
				}),
			}, nil, allPolicyTypes),
			makeNp(apicapi.ApicSlice{rule_7_0_v6}, nil, name),
			nil, "allow-all-select-pods"},
		{netpol("testnsv6", "npv6", &metav1.LabelSelector{},
			[]v1net.NetworkPolicyIngressRule{ingressRule(nil,
				[]v1net.NetworkPolicyPeer{
					peer(&metav1.LabelSelector{
						MatchLabels: map[string]string{"l1": "v1"},
					}, &metav1.LabelSelector{
						MatchLabels: map[string]string{"nl": "nv"},
					}),
				}),
			}, nil, allPolicyTypes),
			makeNp(apicapi.ApicSlice{rule_9_0_v6}, nil, name),
			nil, "allow-all-select-pods-and-ns"},
		{netpol("testnsv6", "npv6", &metav1.LabelSelector{},
			[]v1net.NetworkPolicyIngressRule{
				ingressRule([]v1net.NetworkPolicyPort{
					port(nil, &port80),
				}, []v1net.NetworkPolicyPeer{
					peer(&metav1.LabelSelector{
						MatchLabels: map[string]string{"l1": "v1"},
					}, nil),
				}),
				ingressRule([]v1net.NetworkPolicyPort{
					port(nil, &port443),
				}, []v1net.NetworkPolicyPeer{
					peer(&metav1.LabelSelector{
						MatchLabels: map[string]string{"l1": "v2"},
					}, nil),
				}),
			}, nil, allPolicyTypes),
			makeNp(apicapi.ApicSlice{rule_8_0_v6, rule_8_1_v6}, nil, name),
			nil, "multiple-from"},
		{netpol("testnsv6", "npv6", &metav1.LabelSelector{},
			nil, []v1net.NetworkPolicyEgressRule{
				egressRule(nil,
					[]v1net.NetworkPolicyPeer{
						peer(&metav1.LabelSelector{
							MatchLabels: map[string]string{"l1": "v1"},
						}, &metav1.LabelSelector{
							MatchLabels: map[string]string{"nl": "nv"},
						}),
					}),
			}, allPolicyTypes),
			makeNp(nil, apicapi.ApicSlice{rule_10_0_v6}, name),
			nil, "egress-allow-all-select-pods-and-ns"},
		{netpol("testnsv6", "npv6", &metav1.LabelSelector{},
			nil, []v1net.NetworkPolicyEgressRule{
				egressRule([]v1net.NetworkPolicyPort{port(&tcp, &port80)},
					[]v1net.NetworkPolicyPeer{
						peer(&metav1.LabelSelector{
							MatchLabels: map[string]string{"l1": "v1"},
						}, nil),
					}),
			}, allPolicyTypes),
			makeNp(nil, apicapi.ApicSlice{rule_11_0_v6}, name),
			nil, "egress-allow-http-select-pods"},
		{netpol("testnsv6", "npv6", &metav1.LabelSelector{},
			nil, []v1net.NetworkPolicyEgressRule{
				egressRule([]v1net.NetworkPolicyPort{port(&tcp, &port80)},
					//nil),
					[]v1net.NetworkPolicyPeer{
						peer(&metav1.LabelSelector{
							MatchLabels: map[string]string{"l1": "v1"},
						}, nil),
					}),
			}, allPolicyTypes),
			makeNp(nil, apicapi.ApicSlice{rule_11_0_v6, rule_11_s_v6}, name),
			&npTestAugment{
				[]*v1.Service{
					npservice("testnsv6", "service1", "fd00::1234",
						[]v1.ServicePort{
							servicePort("", v1.ProtocolTCP, 8080, 80),
						}),
					npservice("testnsv6", "service2", "fd00::1235",
						[]v1.ServicePort{
							servicePort("", v1.ProtocolTCP, 8080, 80),
						}), // should not match (no matching IPs)
					npservice("testnsv6", "service3", "fd00::1236",
						[]v1.ServicePort{
							servicePort("", v1.ProtocolTCP, 8080, 80),
						}), // should not match (incomplete IPs)
				},
				[]*discovery.EndpointSlice{
					makeEpSlice("testnsv6", "service1-eps",
						[]discovery.Endpoint{
							{
								Addresses: []string{"2001::2"},
								TargetRef: &v1.ObjectReference{
									Kind:      "Pod",
									Namespace: "testnsv6",
									Name:      "pod1",
								},
							},
						},
						[]discovery.EndpointPort{
							endpointSlicePort(v1.ProtocolTCP, 80, ""),
						}, "service1"),
					makeEpSlice("testnsv6", "service2-eps",
						[]discovery.Endpoint{
							{
								Addresses: []string{"2002:2::2"},
								TargetRef: &v1.ObjectReference{
									Kind:      "Pod",
									Namespace: "testnsv6",
									Name:      "pod2",
								},
							},
						},
						[]discovery.EndpointPort{
							endpointSlicePort(v1.ProtocolTCP, 80, ""),
						}, "service2"),
					makeEpSlice("testnsv6", "service3-eps",
						[]discovery.Endpoint{
							{
								Addresses: []string{"2001::2"},
								TargetRef: &v1.ObjectReference{
									Kind:      "Pod",
									Namespace: "testnsv6",
									Name:      "pod1",
								},
							},
							{
								Addresses: []string{"2002:2::2"},
								TargetRef: &v1.ObjectReference{
									Kind:      "Pod",
									Namespace: "testnsv6",
									Name:      "pod2",
								},
							},
						},
						[]discovery.EndpointPort{
							endpointSlicePort(v1.ProtocolTCP, 80, ""),
						}, "service3"),
				},
			}, "egress-allow-http-augment"},
		{netpol("testnsv6", "npv6", &metav1.LabelSelector{},
			nil, []v1net.NetworkPolicyEgressRule{
				egressRule([]v1net.NetworkPolicyPort{port(&tcp, &port80)},
					nil),
			}, allPolicyTypes),
			makeNp(nil, apicapi.ApicSlice{rule_14_0_v6, rule_14_s_v6}, name),
			&npTestAugment{
				[]*v1.Service{
					npservice("testns", "service1", "fd00::1234",
						[]v1.ServicePort{
							servicePort("", v1.ProtocolTCP, 8080, 80),
						}),
					npservice("testns", "service2", "fd00::1239",
						[]v1.ServicePort{
							servicePort("", v1.ProtocolTCP, 8080, 81),
						}), // should not match (port wrong)
				},
				[]*discovery.EndpointSlice{
					makeEpSlice("testnsv6", "service1-eps",
						[]discovery.Endpoint{
							{
								Addresses: []string{"2001::2"},
								TargetRef: &v1.ObjectReference{
									Kind:      "Pod",
									Namespace: "testns",
									Name:      "pod1",
								},
							},
						},
						[]discovery.EndpointPort{
							endpointSlicePort(v1.ProtocolTCP, 80, ""),
						}, "service1"),
					makeEpSlice("testns", "service2-eps",
						[]discovery.Endpoint{
							{
								Addresses: []string{"2002::2"},
								TargetRef: &v1.ObjectReference{
									Kind:      "Pod",
									Namespace: "testns",
									Name:      "pod2",
								},
							},
						},
						[]discovery.EndpointPort{
							endpointSlicePort(v1.ProtocolTCP, 81, ""),
						}, "service2"),
				},
			}, "egress-allow-http-all-augment"},
		{netpol("testnsv6", "npv6", &metav1.LabelSelector{},
			nil, []v1net.NetworkPolicyEgressRule{
				egressRule(nil,
					[]v1net.NetworkPolicyPeer{
						peerIpBlock(peer(nil, nil), "2001::0/64", nil),
					}),
			}, allPolicyTypes),
			makeNp(nil,
				apicapi.ApicSlice{rule_12_0_v6, rule_12_s_0_v6, rule_12_s_1_v6}, name),
			&npTestAugment{
				[]*v1.Service{
					npservice("testnsv6", "service1", "fd00::1236",
						[]v1.ServicePort{
							servicePort("http", v1.ProtocolTCP, 8080, 80),
							servicePort("https", v1.ProtocolTCP, 8443, 443),
						}),
				},
				[]*discovery.EndpointSlice{
					makeEpSlice("testnsv6", "service1-eps",
						[]discovery.Endpoint{
							{
								Addresses: []string{"2001::4"},
								TargetRef: &v1.ObjectReference{
									Kind:      "Pod",
									Namespace: "ns1",
									Name:      "pod3",
								},
							},
							{
								Addresses: []string{"2001::5"},
								TargetRef: &v1.ObjectReference{
									Kind:      "Pod",
									Namespace: "ns1",
									Name:      "pod4",
								},
							},
							{
								Addresses: []string{"2001::6"},
								TargetRef: &v1.ObjectReference{
									Kind:      "Pod",
									Namespace: "ns2",
									Name:      "pod5",
								},
							},
						},
						[]discovery.EndpointPort{
							endpointSlicePort(v1.ProtocolTCP, 80, "http"),
							endpointSlicePort(v1.ProtocolTCP, 443, "https"),
						}, "service1"),
				},
			}, "egress-allow-subnet-augment"},
		{netpol("testnsv6", "npv6", &metav1.LabelSelector{},
			nil, []v1net.NetworkPolicyEgressRule{
				egressRule(nil, nil),
			}, allPolicyTypes),
			makeNp(nil, apicapi.ApicSlice{rule_13_0_v6}, name),
			&npTestAugment{
				[]*v1.Service{
					npservice("testns", "service1", "fd00::1234",
						[]v1.ServicePort{
							servicePort("", v1.ProtocolTCP, 8080, 80),
						}),
				},
				[]*discovery.EndpointSlice{
					makeEpSlice("testns", "service1-eps",
						[]discovery.Endpoint{
							{
								Addresses: []string{"2001::2"},
								TargetRef: &v1.ObjectReference{
									Kind:      "Pod",
									Namespace: "testns",
									Name:      "pod1",
								},
							},
						},
						[]discovery.EndpointPort{
							endpointSlicePort(v1.ProtocolTCP, 80, ""),
						}, "service1"),
				},
			}, "egress-allow-all-augment"},
	}

	initCont := func() *testAciController {
		cont := testController()
		cont.config.AciPolicyTenant = "test-tenant"
		cont.config.NodeServiceIpPool = []ipam.IpRange{
			{Start: net.ParseIP("2002::2"), End: net.ParseIP("2002::3")},
		}
		cont.config.PodIpPool = []ipam.IpRange{
			{Start: net.ParseIP("2001::2"), End: net.ParseIP("2001::64")},
		}
		cont.AciController.initIpam()

		cont.fakeNamespaceSource.Add(namespaceLabel("testnsv6",
			map[string]string{"test": "testv"}))
		cont.fakeNamespaceSource.Add(namespaceLabel("ns1",
			map[string]string{"nl": "nv"}))
		cont.fakeNamespaceSource.Add(namespaceLabel("ns2",
			map[string]string{"nl": "nv"}))

		return cont
	}

	{
		cont := testController()
		cont.run()
		static := cont.staticNetPolObjs()
		apicapi.PrepareApicSlice(static, "kube", staticNetPolKey())
		assert.Equal(t, static,
			cont.apicConn.GetDesiredState(staticNetPolKey()), staticNetPolKey())
		cont.stop()
	}

	ips := []string{
		"2001::2", "2001::3", "2001::4", "2001::5", "2001::6", "",
	}
	for ix := range np6Tests {
		cont := initCont()
		cont.log.Info("Starting podsfirst ", np6Tests[ix].desc)
		addPods(cont, true, ips, false)
		addServices(cont, np6Tests[ix].augment)
		cont.run()
		cont.fakeNetworkPolicySource.Add(np6Tests[ix].netPol)
		checkNp(t, &np6Tests[ix], "podsfirst", cont)

		cont.log.Info("Starting delete ", np6Tests[ix].desc)
		cont.fakeNetworkPolicySource.Delete(np6Tests[ix].netPol)
		checkDelete(t, np6Tests[0], cont)
		cont.stop()
	}

	for ix := range np6Tests {
		cont := initCont()
		cont.log.Info("Starting npfirst ", np6Tests[ix].desc)
		cont.fakeNetworkPolicySource.Add(np6Tests[ix].netPol)
		cont.run()
		addPods(cont, false, ips, false)
		addPods(cont, true, ips, false)
		addServices(cont, np6Tests[ix].augment)
		checkNp(t, &np6Tests[ix], "npfirst", cont)
		cont.stop()
	}
}

func TestNetworkPolicyv6HppOptimize(t *testing.T) {
	rule_0_v6 := map[string]string{"direction": "ingress", "ethertype": "ipv6"}
	rule_1_v6 := map[string]string{"direction": "ingress", "ethertype": "ipv6",
		"protocol": "tcp", "fromPort": "80"}
	rule_2_v6 := map[string]string{"direction": "ingress", "ethertype": "ipv6",
		"protocol": "udp", "fromPort": "80"}
	rule_3_v6 := map[string]string{"direction": "ingress", "ethertype": "ipv6",
		"protocol": "tcp", "fromPort": "443"}

	rule_4_v6 := map[string]string{"direction": "egress", "ethertype": "ipv6"}
	rule_5_v6 := map[string]string{"direction": "egress", "ethertype": "ipv6",
		"protocol": "tcp", "fromPort": "80"}
	rule_6_v6 := map[string]string{"direction": "egress", "ethertype": "ipv6",
		"protocol": "tcp", "fromPort": "8080"}
	rule_7_v6 := map[string]string{"direction": "egress", "ethertype": "ipv6",
		"protocol": "tcp", "fromPort": "8443"}

	//v6-np-allow-all
	test0_np_v6 := netpol("testnsv6", "npv6", &metav1.LabelSelector{},
		[]v1net.NetworkPolicyIngressRule{ingressRule(nil, nil)},
		nil, allPolicyTypes)
	hash, _ := util.CreateHashFromNetPol(test0_np_v6)
	test0_np_name_v6 := "kube_np_" + hash
	test0_rule_v6 := createRule(test0_np_name_v6, true, rule_0_v6, "0-ipv6__unspecified")

	//allow-http
	test1_np_v6 := netpol("testnsv6", "npv6", &metav1.LabelSelector{},
		[]v1net.NetworkPolicyIngressRule{
			ingressRule([]v1net.NetworkPolicyPort{port(&tcp, &port80)},
				nil)}, nil, allPolicyTypes)
	hash, _ = util.CreateHashFromNetPol(test1_np_v6)
	test1_np_name_v6 := "kube_np_" + hash
	test1_rule_v6 := createRule(test1_np_name_v6, true, rule_1_v6, "0-ipv6__tcp-80")

	//allow-http-from
	test2_np_v6 := netpol("testnsv6", "npv6", &metav1.LabelSelector{},
		[]v1net.NetworkPolicyIngressRule{
			ingressRule([]v1net.NetworkPolicyPort{port(&tcp, &port80)},
				[]v1net.NetworkPolicyPeer{
					peerIpBlock(peer(nil, nil), "2001:db8::1/125", []string{"2001:db8::1/128"}),
				},
			)}, nil, allPolicyTypes)
	hash, _ = util.CreateHashFromNetPol(test2_np_v6)
	test2_np_name_v6 := "kube_np_" + hash
	test2_rule_v6 := createRule(test2_np_name_v6, true, rule_1_v6, "0-ipv6__tcp-80")
	test2_rule_v6.AddChild(
		apicapi.NewHostprotRemoteIp(test2_rule_v6.GetDn(), "2001:db8::/128"))
	test2_rule_v6.AddChild(
		apicapi.NewHostprotRemoteIp(test2_rule_v6.GetDn(), "2001:db8::2/127"))
	test2_rule_v6.AddChild(
		apicapi.NewHostprotRemoteIp(test2_rule_v6.GetDn(), "2001:db8::4/126"))

	//allow-http-defproto
	test3_np_v6 := netpol("testnsv6", "npv6", &metav1.LabelSelector{},
		[]v1net.NetworkPolicyIngressRule{
			ingressRule([]v1net.NetworkPolicyPort{
				port(nil, &port80)}, nil)}, nil, allPolicyTypes)
	hash, _ = util.CreateHashFromNetPol(test3_np_v6)
	test3_np_name_v6 := "kube_np_" + hash
	test3_rule_v6 := createRule(test3_np_name_v6, true, rule_1_v6, "0-ipv6__tcp-80")

	//allow-80-udp
	test4_np_v6 := netpol("testnsv6", "npv6", &metav1.LabelSelector{},
		[]v1net.NetworkPolicyIngressRule{
			ingressRule([]v1net.NetworkPolicyPort{
				port(&udp, &port80)}, nil)}, nil, allPolicyTypes)
	hash, _ = util.CreateHashFromNetPol(test4_np_v6)
	test4_np_name_v6 := "kube_np_" + hash
	test4_rule_v6 := createRule(test4_np_name_v6, true, rule_2_v6, "0-ipv6__udp-80")

	//allow-http-https
	test5_np_v6 := netpol("testnsv6", "npv6", &metav1.LabelSelector{},
		[]v1net.NetworkPolicyIngressRule{
			ingressRule([]v1net.NetworkPolicyPort{
				port(nil, &port80), port(nil, &port443),
			}, nil)}, nil, allPolicyTypes)
	hash, _ = util.CreateHashFromNetPol(test5_np_v6)
	test5_np_name_v6 := "kube_np_" + hash
	test5_rule1_v6 := createRule(test5_np_name_v6, true, rule_1_v6, "0-ipv6__tcp-80")
	test5_rule2_v6 := createRule(test5_np_name_v6, true, rule_3_v6, "0-ipv6__tcp-443")

	//allow-all-from-ns
	test6_np_v6 := netpol("testnsv6", "npv6", &metav1.LabelSelector{},
		[]v1net.NetworkPolicyIngressRule{ingressRule(nil,
			[]v1net.NetworkPolicyPeer{peer(nil,
				&metav1.LabelSelector{
					MatchLabels: map[string]string{"test": "testv"},
				}),
			}),
		}, nil, allPolicyTypes)
	hash, _ = util.CreateHashFromNetPol(test6_np_v6)
	test6_np_name_v6 := "kube_np_" + hash
	test6_rule_v6 := createRule(test6_np_name_v6, true, rule_0_v6, "0-ipv6__unspecified")
	test6_rule_v6.AddChild(apicapi.NewHostprotRemoteIp(test6_rule_v6.GetDn(), "2001::2"))
	test6_rule_v6.AddChild(apicapi.NewHostprotRemoteIp(test6_rule_v6.GetDn(), "2001::3"))

	//allow-all-from-ns-no-match
	test7_np_v6 := netpol("testnsv6", "npv6", &metav1.LabelSelector{},
		[]v1net.NetworkPolicyIngressRule{ingressRule(nil,
			[]v1net.NetworkPolicyPeer{peer(nil,
				&metav1.LabelSelector{
					MatchLabels: map[string]string{"test": "notathing"},
				}),
			}),
		}, nil, allPolicyTypes)
	hash, _ = util.CreateHashFromNetPol(test7_np_v6)
	test7_np_name_v6 := "kube_np_" + hash

	//allow-all-from-multiple-ns
	test8_np_v6 := netpol("testnsv6", "npv6", &metav1.LabelSelector{},
		[]v1net.NetworkPolicyIngressRule{ingressRule(nil,
			[]v1net.NetworkPolicyPeer{peer(nil,
				&metav1.LabelSelector{
					MatchLabels: map[string]string{"nl": "nv"},
				}),
			}),
		}, nil, allPolicyTypes)
	hash, _ = util.CreateHashFromNetPol(test8_np_v6)
	test8_np_name_v6 := "kube_np_" + hash
	test8_rule_v6 := createRule(test8_np_name_v6, true, rule_0_v6, "0-ipv6__unspecified")
	test8_rule_v6.AddChild(apicapi.NewHostprotRemoteIp(test8_rule_v6.GetDn(), "2001::4"))
	test8_rule_v6.AddChild(apicapi.NewHostprotRemoteIp(test8_rule_v6.GetDn(), "2001::5"))
	test8_rule_v6.AddChild(apicapi.NewHostprotRemoteIp(test8_rule_v6.GetDn(), "2001::6"))

	//allow-all-select-pods
	test9_np_v6 := netpol("testnsv6", "npv6", &metav1.LabelSelector{},
		[]v1net.NetworkPolicyIngressRule{ingressRule(nil,
			[]v1net.NetworkPolicyPeer{
				peer(&metav1.LabelSelector{
					MatchLabels: map[string]string{"l1": "v1"},
				}, nil),
			}),
		}, nil, allPolicyTypes)
	hash, _ = util.CreateHashFromNetPol(test9_np_v6)
	test9_np_name_v6 := "kube_np_" + hash
	test9_rule_v6 := createRule(test9_np_name_v6, true, rule_0_v6, "0-ipv6__unspecified")
	test9_rule_v6.AddChild(apicapi.NewHostprotRemoteIp(test9_rule_v6.GetDn(), "2001::2"))

	//allow-all-select-pods-and-ns
	test10_np_v6 := netpol("testnsv6", "npv6", &metav1.LabelSelector{},
		[]v1net.NetworkPolicyIngressRule{ingressRule(nil,
			[]v1net.NetworkPolicyPeer{
				peer(&metav1.LabelSelector{
					MatchLabels: map[string]string{"l1": "v1"},
				}, &metav1.LabelSelector{
					MatchLabels: map[string]string{"nl": "nv"},
				}),
			}),
		}, nil, allPolicyTypes)
	hash, _ = util.CreateHashFromNetPol(test10_np_v6)
	test10_np_name_v6 := "kube_np_" + hash
	test10_rule_v6 := createRule(test10_np_name_v6, true, rule_0_v6, "0-ipv6__unspecified")
	test10_rule_v6.AddChild(apicapi.NewHostprotRemoteIp(test10_rule_v6.GetDn(), "2001::4"))
	test10_rule_v6.AddChild(apicapi.NewHostprotRemoteIp(test10_rule_v6.GetDn(), "2001::6"))

	//multiple-from
	test11_np_v6 := netpol("testnsv6", "npv6", &metav1.LabelSelector{},
		[]v1net.NetworkPolicyIngressRule{
			ingressRule([]v1net.NetworkPolicyPort{
				port(nil, &port80),
			}, []v1net.NetworkPolicyPeer{
				peer(&metav1.LabelSelector{
					MatchLabels: map[string]string{"l1": "v1"},
				}, nil),
			}),
			ingressRule([]v1net.NetworkPolicyPort{
				port(nil, &port443),
			}, []v1net.NetworkPolicyPeer{
				peer(&metav1.LabelSelector{
					MatchLabels: map[string]string{"l1": "v2"},
				}, nil),
			}),
		}, nil, allPolicyTypes)
	hash, _ = util.CreateHashFromNetPol(test11_np_v6)
	test11_np_name_v6 := "kube_np_" + hash
	test11_rule1_v6 := createRule(test11_np_name_v6, true, rule_1_v6, "0-ipv6__tcp-80")
	test11_rule1_v6.AddChild(apicapi.NewHostprotRemoteIp(test11_rule1_v6.GetDn(), "2001::2"))
	test11_rule2_v6 := createRule(test11_np_name_v6, true, rule_3_v6, "1-ipv6__tcp-443")
	test11_rule2_v6.AddChild(apicapi.NewHostprotRemoteIp(test11_rule2_v6.GetDn(), "2001::3"))

	//egress-allow-all-select-pods-and-ns
	test12_np_v6 := netpol("testnsv6", "npv6", &metav1.LabelSelector{},
		nil, []v1net.NetworkPolicyEgressRule{
			egressRule(nil,
				[]v1net.NetworkPolicyPeer{
					peer(&metav1.LabelSelector{
						MatchLabels: map[string]string{"l1": "v1"},
					}, &metav1.LabelSelector{
						MatchLabels: map[string]string{"nl": "nv"},
					}),
				}),
		}, allPolicyTypes)
	hash, _ = util.CreateHashFromNetPol(test12_np_v6)
	test12_np_name_v6 := "kube_np_" + hash
	test12_rule_v6 := createRule(test12_np_name_v6, false, rule_4_v6, "0-ipv6__unspecified")
	test12_rule_v6.AddChild(apicapi.NewHostprotRemoteIp(test12_rule_v6.GetDn(), "2001::4"))
	test12_rule_v6.AddChild(apicapi.NewHostprotRemoteIp(test12_rule_v6.GetDn(), "2001::6"))

	//egress-allow-http-select-pods
	test13_np_v6 := netpol("testnsv6", "npv6", &metav1.LabelSelector{},
		nil, []v1net.NetworkPolicyEgressRule{
			egressRule([]v1net.NetworkPolicyPort{port(&tcp, &port80)},
				[]v1net.NetworkPolicyPeer{
					peer(&metav1.LabelSelector{
						MatchLabels: map[string]string{"l1": "v1"},
					}, nil),
				}),
		}, allPolicyTypes)
	hash, _ = util.CreateHashFromNetPol(test13_np_v6)
	test13_np_name_v6 := "kube_np_" + hash
	test13_rule_v6 := createRule(test13_np_name_v6, false, rule_5_v6, "0-ipv6__tcp-80")
	test13_rule_v6.AddChild(apicapi.NewHostprotRemoteIp(test13_rule_v6.GetDn(), "2001::2"))

	//egress-allow-http-augment
	test14_np_v6 := netpol("testnsv6", "npv6", &metav1.LabelSelector{},
		nil, []v1net.NetworkPolicyEgressRule{
			egressRule([]v1net.NetworkPolicyPort{port(&tcp, &port80)},
				//nil),
				[]v1net.NetworkPolicyPeer{
					peer(&metav1.LabelSelector{
						MatchLabels: map[string]string{"l1": "v1"},
					}, nil),
				}),
		}, allPolicyTypes)
	hash, _ = util.CreateHashFromNetPol(test14_np_v6)
	test14_np_name_v6 := "kube_np_" + hash
	test14_rule1_v6 := createRule(test14_np_name_v6, false, rule_5_v6, "0-ipv6__tcp-80")
	test14_rule1_v6.AddChild(apicapi.NewHostprotRemoteIp(test14_rule1_v6.GetDn(), "2001::2"))
	test14_rule2_v6 := createRule(test14_np_name_v6, false, rule_6_v6, "service_tcp_8080-ipv6")
	test14_rule2_v6.AddChild(apicapi.NewHostprotRemoteIp(test14_rule2_v6.GetDn(), "fd00::1234"))

	//egress-allow-http-all-augment
	test15_np_v6 := netpol("testnsv6", "npv6", &metav1.LabelSelector{},
		nil, []v1net.NetworkPolicyEgressRule{
			egressRule([]v1net.NetworkPolicyPort{port(&tcp, &port80)},
				nil),
		}, allPolicyTypes)
	hash, _ = util.CreateHashFromNetPol(test15_np_v6)
	test15_np_name_v6 := "kube_np_" + hash
	test15_rule1_v6 := createRule(test15_np_name_v6, false, rule_5_v6, "0-ipv6__tcp-80")
	test15_rule2_v6 := createRule(test15_np_name_v6, false, rule_6_v6, "service_tcp_8080-ipv6")
	test15_rule2_v6.AddChild(apicapi.NewHostprotRemoteIp(test15_rule2_v6.GetDn(), "fd00::1234"))

	//egress-allow-subnet-augment
	test16_np_v6 := netpol("testnsv6", "npv6", &metav1.LabelSelector{},
		nil, []v1net.NetworkPolicyEgressRule{
			egressRule(nil,
				[]v1net.NetworkPolicyPeer{
					peerIpBlock(peer(nil, nil), "2001::0/64", nil),
				}),
		}, allPolicyTypes)
	hash, _ = util.CreateHashFromNetPol(test16_np_v6)
	test16_np_name_v6 := "kube_np_" + hash
	test16_rule1_v6 := createRule(test16_np_name_v6, false, rule_4_v6, "0-ipv6__unspecified")
	test16_rule1_v6.AddChild(apicapi.NewHostprotRemoteIp(test16_rule1_v6.GetDn(), "2001::/64"))
	test16_rule2_v6 := createRule(test16_np_name_v6, false, rule_6_v6, "service_tcp_8080-ipv6")
	test16_rule2_v6.AddChild(apicapi.NewHostprotRemoteIp(test16_rule2_v6.GetDn(), "fd00::1236"))
	test16_rule3_v6 := createRule(test16_np_name_v6, false, rule_7_v6, "service_tcp_8443-ipv6")
	test16_rule3_v6.AddChild(apicapi.NewHostprotRemoteIp(test16_rule3_v6.GetDn(), "fd00::1236"))

	//egress-allow-all-augment
	test17_np_v6 := netpol("testnsv6", "npv6", &metav1.LabelSelector{},
		nil, []v1net.NetworkPolicyEgressRule{
			egressRule(nil, nil),
		}, allPolicyTypes)
	hash, _ = util.CreateHashFromNetPol(test17_np_v6)
	test17_np_name_v6 := "kube_np_" + hash
	test17_rule_v6 := createRule(test17_np_name_v6, false, rule_4_v6, "0-ipv6__unspecified")

	var np6Tests = []npTest{
		{test0_np_v6,
			makeNp(apicapi.ApicSlice{test0_rule_v6}, nil, test0_np_name_v6),
			nil, "v6-np-allow-all",
		},
		{test1_np_v6,
			makeNp(apicapi.ApicSlice{test1_rule_v6}, nil, test1_np_name_v6),
			nil, "allow-http"},
		{test2_np_v6,
			makeNp(apicapi.ApicSlice{test2_rule_v6}, nil, test2_np_name_v6),
			nil, "allow-http-from"},
		{test3_np_v6,
			makeNp(apicapi.ApicSlice{test3_rule_v6}, nil, test3_np_name_v6),
			nil, "allow-http-defproto"},
		{test4_np_v6,
			makeNp(apicapi.ApicSlice{test4_rule_v6}, nil, test4_np_name_v6),
			nil, "allow-80-udp"},
		{test5_np_v6,
			makeNp(apicapi.ApicSlice{test5_rule1_v6, test5_rule2_v6}, nil, test5_np_name_v6),
			nil, "allow-http-https"},
		{test6_np_v6,
			makeNp(apicapi.ApicSlice{test6_rule_v6}, nil, test6_np_name_v6),
			nil, "allow-all-from-ns"},
		{test7_np_v6,
			makeNp(nil, nil, test7_np_name_v6),
			nil, "allow-all-from-ns-no-match"},
		{test8_np_v6,
			makeNp(apicapi.ApicSlice{test8_rule_v6}, nil, test8_np_name_v6),
			nil, "allow-all-from-multiple-ns"},
		{test9_np_v6,
			makeNp(apicapi.ApicSlice{test9_rule_v6}, nil, test9_np_name_v6),
			nil, "allow-all-select-pods"},
		{test10_np_v6,
			makeNp(apicapi.ApicSlice{test10_rule_v6}, nil, test10_np_name_v6),
			nil, "allow-all-select-pods-and-ns"},
		{test11_np_v6,
			makeNp(apicapi.ApicSlice{test11_rule1_v6, test11_rule2_v6}, nil, test11_np_name_v6),
			nil, "multiple-from"},
		{test12_np_v6,
			makeNp(nil, apicapi.ApicSlice{test12_rule_v6}, test12_np_name_v6),
			nil, "egress-allow-all-select-pods-and-ns"},
		{test13_np_v6,
			makeNp(nil, apicapi.ApicSlice{test13_rule_v6}, test13_np_name_v6),
			nil, "egress-allow-http-select-pods"},
		{test14_np_v6,
			makeNp(nil, apicapi.ApicSlice{test14_rule1_v6, test14_rule2_v6}, test14_np_name_v6),
			&npTestAugment{
				[]*v1.Service{
					npservice("testnsv6", "service1", "fd00::1234",
						[]v1.ServicePort{
							servicePort("", v1.ProtocolTCP, 8080, 80),
						}),
					npservice("testnsv6", "service2", "fd00::1235",
						[]v1.ServicePort{
							servicePort("", v1.ProtocolTCP, 8080, 80),
						}), // should not match (no matching IPs)
					npservice("testnsv6", "service3", "fd00::1236",
						[]v1.ServicePort{
							servicePort("", v1.ProtocolTCP, 8080, 80),
						}), // should not match (incomplete IPs)
				},
				[]*discovery.EndpointSlice{
					makeEpSlice("testnsv6", "service1-eps",
						[]discovery.Endpoint{
							{
								Addresses: []string{"2001::2"},
								TargetRef: &v1.ObjectReference{
									Kind:      "Pod",
									Namespace: "testnsv6",
									Name:      "pod1",
								},
							},
						},
						[]discovery.EndpointPort{
							endpointSlicePort(v1.ProtocolTCP, 80, ""),
						}, "service1"),
					makeEpSlice("testnsv6", "service2-eps",
						[]discovery.Endpoint{
							{
								Addresses: []string{"2002:2::2"},
								TargetRef: &v1.ObjectReference{
									Kind:      "Pod",
									Namespace: "testnsv6",
									Name:      "pod2",
								},
							},
						},
						[]discovery.EndpointPort{
							endpointSlicePort(v1.ProtocolTCP, 80, ""),
						}, "service2"),
					makeEpSlice("testnsv6", "service3-eps",
						[]discovery.Endpoint{
							{
								Addresses: []string{"2001::2"},
								TargetRef: &v1.ObjectReference{
									Kind:      "Pod",
									Namespace: "testnsv6",
									Name:      "pod1",
								},
							},
							{
								Addresses: []string{"2002:2::2"},
								TargetRef: &v1.ObjectReference{
									Kind:      "Pod",
									Namespace: "testnsv6",
									Name:      "pod2",
								},
							},
						},
						[]discovery.EndpointPort{
							endpointSlicePort(v1.ProtocolTCP, 80, ""),
						}, "service3"),
				},
			}, "egress-allow-http-augment"},
		{test15_np_v6,
			makeNp(nil, apicapi.ApicSlice{test15_rule1_v6, test15_rule2_v6}, test15_np_name_v6),
			&npTestAugment{
				[]*v1.Service{
					npservice("testns", "service1", "fd00::1234",
						[]v1.ServicePort{
							servicePort("", v1.ProtocolTCP, 8080, 80),
						}),
					npservice("testns", "service2", "fd00::1239",
						[]v1.ServicePort{
							servicePort("", v1.ProtocolTCP, 8080, 81),
						}), // should not match (port wrong)
				},
				[]*discovery.EndpointSlice{
					makeEpSlice("testnsv6", "service1-eps",
						[]discovery.Endpoint{
							{
								Addresses: []string{"2001::2"},
								TargetRef: &v1.ObjectReference{
									Kind:      "Pod",
									Namespace: "testns",
									Name:      "pod1",
								},
							},
						},
						[]discovery.EndpointPort{
							endpointSlicePort(v1.ProtocolTCP, 80, ""),
						}, "service1"),
					makeEpSlice("testns", "service2-eps",
						[]discovery.Endpoint{
							{
								Addresses: []string{"2002::2"},
								TargetRef: &v1.ObjectReference{
									Kind:      "Pod",
									Namespace: "testns",
									Name:      "pod2",
								},
							},
						},
						[]discovery.EndpointPort{
							endpointSlicePort(v1.ProtocolTCP, 81, ""),
						}, "service2"),
				},
			}, "egress-allow-http-all-augment"},
		{test16_np_v6,
			makeNp(nil,
				apicapi.ApicSlice{test16_rule1_v6, test16_rule2_v6, test16_rule3_v6}, test16_np_name_v6),
			&npTestAugment{
				[]*v1.Service{
					npservice("testnsv6", "service1", "fd00::1236",
						[]v1.ServicePort{
							servicePort("http", v1.ProtocolTCP, 8080, 80),
							servicePort("https", v1.ProtocolTCP, 8443, 443),
						}),
				},
				[]*discovery.EndpointSlice{
					makeEpSlice("testnsv6", "service1-eps",
						[]discovery.Endpoint{
							{
								Addresses: []string{"2001::4"},
								TargetRef: &v1.ObjectReference{
									Kind:      "Pod",
									Namespace: "ns1",
									Name:      "pod3",
								},
							},
							{
								Addresses: []string{"2001::5"},
								TargetRef: &v1.ObjectReference{
									Kind:      "Pod",
									Namespace: "ns1",
									Name:      "pod4",
								},
							},
							{
								Addresses: []string{"2001::6"},
								TargetRef: &v1.ObjectReference{
									Kind:      "Pod",
									Namespace: "ns2",
									Name:      "pod5",
								},
							},
						},
						[]discovery.EndpointPort{
							endpointSlicePort(v1.ProtocolTCP, 80, "http"),
							endpointSlicePort(v1.ProtocolTCP, 443, "https"),
						}, "service1"),
				},
			}, "egress-allow-subnet-augment"},
		{test17_np_v6,
			makeNp(nil, apicapi.ApicSlice{test17_rule_v6}, test17_np_name_v6),
			&npTestAugment{
				[]*v1.Service{
					npservice("testns", "service1", "fd00::1234",
						[]v1.ServicePort{
							servicePort("", v1.ProtocolTCP, 8080, 80),
						}),
				},
				[]*discovery.EndpointSlice{
					makeEpSlice("testns", "service1-eps",
						[]discovery.Endpoint{
							{
								Addresses: []string{"2001::2"},
								TargetRef: &v1.ObjectReference{
									Kind:      "Pod",
									Namespace: "testns",
									Name:      "pod1",
								},
							},
						},
						[]discovery.EndpointPort{
							endpointSlicePort(v1.ProtocolTCP, 80, ""),
						}, "service1"),
				},
			}, "egress-allow-all-augment"},
	}

	initCont := func() *testAciController {
		config := NewConfig()
		config.HppOptimization = true
		config.AciPolicyTenant = "test-tenant"
		config.NodeServiceIpPool = []ipam.IpRange{
			{Start: net.ParseIP("2002::2"), End: net.ParseIP("2002::3")},
		}
		config.PodIpPool = []ipam.IpRange{
			{Start: net.ParseIP("2001::2"), End: net.ParseIP("2001::64")},
		}
		cont := testControllerWithConfig(config)
		cont.AciController.initIpam()

		cont.fakeNamespaceSource.Add(namespaceLabel("testnsv6",
			map[string]string{"test": "testv"}))
		cont.fakeNamespaceSource.Add(namespaceLabel("ns1",
			map[string]string{"nl": "nv"}))
		cont.fakeNamespaceSource.Add(namespaceLabel("ns2",
			map[string]string{"nl": "nv"}))

		return cont
	}

	{
		config := NewConfig()
		config.HppOptimization = true
		cont := testControllerWithConfig(config)
		cont.run()
		static := cont.staticNetPolObjs()
		apicapi.PrepareApicSlice(static, "kube", staticNetPolKey())
		assert.Equal(t, static,
			cont.apicConn.GetDesiredState(staticNetPolKey()), staticNetPolKey())
		cont.stop()
	}

	ips := []string{
		"2001::2", "2001::3", "2001::4", "2001::5", "2001::6", "",
	}
	for ix := range np6Tests {
		cont := initCont()
		cont.log.Info("Starting podsfirst ", np6Tests[ix].desc)
		addPods(cont, true, ips, false)
		addServices(cont, np6Tests[ix].augment)
		cont.run()
		cont.fakeNetworkPolicySource.Add(np6Tests[ix].netPol)
		checkNp(t, &np6Tests[ix], "podsfirst", cont)

		cont.log.Info("Starting delete ", np6Tests[ix].desc)
		cont.fakeNetworkPolicySource.Delete(np6Tests[ix].netPol)
		checkDelete(t, np6Tests[0], cont)
		cont.stop()
	}

	for ix := range np6Tests {
		cont := initCont()
		cont.log.Info("Starting npfirst ", np6Tests[ix].desc)
		cont.fakeNetworkPolicySource.Add(np6Tests[ix].netPol)
		cont.run()
		addPods(cont, false, ips, false)
		addPods(cont, true, ips, false)
		addServices(cont, np6Tests[ix].augment)
		checkNp(t, &np6Tests[ix], "npfirst", cont)
		cont.stop()
	}
}

// Test with EndPointslices
func TestNetworkPolicyWithEndPointSlice(t *testing.T) {
	name := "kube_np_testns_np1"
	baseDn := makeNp(nil, nil, name).GetDn()
	np1SDnE := fmt.Sprintf("%s/subj-networkpolicy-egress", baseDn)

	rule_11_0 := apicapi.NewHostprotRule(np1SDnE, "0_0-ipv4__np1")
	rule_11_0.SetAttr("direction", "egress")
	rule_11_0.SetAttr("ethertype", "ipv4")
	rule_11_0.SetAttr("protocol", "tcp")
	rule_11_0.SetAttr("fromPort", "80")
	rule_11_0.AddChild(apicapi.NewHostprotRemoteIp(rule_11_0.GetDn(), "1.1.1.1"))

	rule_11_s := apicapi.NewHostprotRule(np1SDnE, "service_tcp_8080-ipv4")
	rule_11_s.SetAttr("direction", "egress")
	rule_11_s.SetAttr("ethertype", "ipv4")
	rule_11_s.SetAttr("protocol", "tcp")
	rule_11_s.SetAttr("fromPort", "8080")
	rule_11_s.AddChild(apicapi.NewHostprotRemoteIp(rule_11_s.GetDn(), "9.0.0.42"))

	rule_12_0 := apicapi.NewHostprotRule(np1SDnE, "0-ipv4__np1")
	rule_12_0.SetAttr("direction", "egress")
	rule_12_0.SetAttr("ethertype", "ipv4")
	rule_12_0.AddChild(apicapi.NewHostprotRemoteIp(rule_12_0.GetDn(),
		"1.1.1.0/24"))

	rule_12_s_0 := apicapi.NewHostprotRule(np1SDnE, "service_tcp_8080-ipv4")
	rule_12_s_0.SetAttr("direction", "egress")
	rule_12_s_0.SetAttr("ethertype", "ipv4")
	rule_12_s_0.SetAttr("protocol", "tcp")
	rule_12_s_0.SetAttr("fromPort", "8080")
	rule_12_s_0.AddChild(apicapi.NewHostprotRemoteIp(rule_12_s_0.GetDn(),
		"9.0.0.44"))

	rule_12_s_1 := apicapi.NewHostprotRule(np1SDnE, "service_tcp_8443-ipv4")
	rule_12_s_1.SetAttr("direction", "egress")
	rule_12_s_1.SetAttr("ethertype", "ipv4")
	rule_12_s_1.SetAttr("protocol", "tcp")
	rule_12_s_1.SetAttr("fromPort", "8443")
	rule_12_s_1.AddChild(apicapi.NewHostprotRemoteIp(rule_12_s_1.GetDn(),
		"9.0.0.44"))

	rule_13_0 := apicapi.NewHostprotRule(np1SDnE, "0-ipv4__np1")
	rule_13_0.SetAttr("direction", "egress")
	rule_13_0.SetAttr("ethertype", "ipv4")

	rule_14_0 := apicapi.NewHostprotRule(np1SDnE, "0_0-ipv4__np1")
	rule_14_0.SetAttr("direction", "egress")
	rule_14_0.SetAttr("ethertype", "ipv4")
	rule_14_0.SetAttr("protocol", "tcp")
	rule_14_0.SetAttr("fromPort", "80")

	rule_14_s := apicapi.NewHostprotRule(np1SDnE, "service_tcp_8080-ipv4")
	rule_14_s.SetAttr("direction", "egress")
	rule_14_s.SetAttr("ethertype", "ipv4")
	rule_14_s.SetAttr("protocol", "tcp")
	rule_14_s.SetAttr("fromPort", "8080")
	rule_14_s.AddChild(apicapi.NewHostprotRemoteIp(rule_14_s.GetDn(), "9.0.0.42"))

	var npTests = []npTest{
		{netpol("testns", "np1", &metav1.LabelSelector{},
			nil, []v1net.NetworkPolicyEgressRule{
				egressRule([]v1net.NetworkPolicyPort{port(&tcp, &port80)},
					[]v1net.NetworkPolicyPeer{
						peer(&metav1.LabelSelector{
							MatchLabels: map[string]string{"l1": "v1"},
						}, nil),
					}),
			}, allPolicyTypes),
			makeNp(nil, apicapi.ApicSlice{rule_11_0}, name),
			nil, "egress-allow-http-select-pods"},
		{netpol("testns", "np1", &metav1.LabelSelector{},
			nil, []v1net.NetworkPolicyEgressRule{
				egressRule([]v1net.NetworkPolicyPort{port(&tcp, &port80)},
					[]v1net.NetworkPolicyPeer{
						peer(&metav1.LabelSelector{
							MatchLabels: map[string]string{"l1": "v1"},
						}, nil),
					}),
			}, allPolicyTypes),
			makeNp(nil, apicapi.ApicSlice{rule_11_0, rule_11_s}, name),
			&npTestAugment{
				[]*v1.Service{
					npservice("testns", "service1", "9.0.0.42",
						[]v1.ServicePort{
							servicePort("", v1.ProtocolTCP, 8080, 80),
						}),
					npservice("testns", "service2", "9.0.0.99",
						[]v1.ServicePort{
							servicePort("", v1.ProtocolTCP, 8080, 80),
						}), // should not match (no matching IPs)
					npservice("testns", "service3", "9.0.0.98",
						[]v1.ServicePort{
							servicePort("", v1.ProtocolTCP, 8080, 80),
						}), // should not match (incomplete IPs)
				},
				[]*discovery.EndpointSlice{
					makeEpSlice("testns", "service1xyz",
						[]discovery.Endpoint{
							{
								Addresses: []string{
									"1.1.1.1",
								},
								TargetRef: &v1.ObjectReference{
									Kind:      "Pod",
									Namespace: "testns",
									Name:      "pod1",
								},
							},
						}, []discovery.EndpointPort{
							endpointSlicePort(v1.ProtocolTCP, 80, ""),
						}, "service1"),
					makeEpSlice("testns", "service2xyz",
						[]discovery.Endpoint{
							{
								Addresses: []string{
									"2.2.2.2",
								},
								TargetRef: &v1.ObjectReference{
									Kind:      "Pod",
									Namespace: "testns",
									Name:      "pod2",
								},
							},
						}, []discovery.EndpointPort{
							endpointSlicePort(v1.ProtocolTCP, 80, ""),
						}, "service2"),
					makeEpSlice("testns", "service1xyz",
						[]discovery.Endpoint{
							{
								Addresses: []string{
									"1.1.1.1",
								},
								TargetRef: &v1.ObjectReference{
									Kind:      "Pod",
									Namespace: "testns",
									Name:      "pod1",
								},
							},
						}, []discovery.EndpointPort{
							endpointSlicePort(v1.ProtocolTCP, 80, ""),
						}, "service1"),
					makeEpSlice("testns", "service2xyz",
						[]discovery.Endpoint{
							{
								Addresses: []string{
									"2.2.2.2",
								},
								TargetRef: &v1.ObjectReference{
									Kind:      "Pod",
									Namespace: "testns",
									Name:      "pod2",
								},
							},
						}, []discovery.EndpointPort{
							endpointSlicePort(v1.ProtocolTCP, 80, ""),
						}, "service2"),
					makeEpSlice("testns", "service3xyz",
						[]discovery.Endpoint{
							{
								Addresses: []string{
									"1.1.1.1",
								},
								TargetRef: &v1.ObjectReference{
									Kind:      "Pod",
									Namespace: "testns",
									Name:      "pod1",
								},
							},
							{
								Addresses: []string{
									"2.2.2.2",
								},
								TargetRef: &v1.ObjectReference{
									Kind:      "Pod",
									Namespace: "testns",
									Name:      "pod2",
								},
							},
						}, []discovery.EndpointPort{
							endpointSlicePort(v1.ProtocolTCP, 80, ""),
						}, "service3"),
				},
			}, "egress-allow-http-augment"},
		{netpol("testns", "np1", &metav1.LabelSelector{},
			nil, []v1net.NetworkPolicyEgressRule{
				egressRule([]v1net.NetworkPolicyPort{
					{Protocol: func() *v1.Protocol { a := v1.ProtocolTCP; return &a }(),
						Port: &intstr.IntOrString{Type: intstr.String, StrVal: "serve-80"},
					},
				},
					[]v1net.NetworkPolicyPeer{
						peer(&metav1.LabelSelector{
							MatchLabels: map[string]string{"l1": "v1"},
						}, nil),
					}),
			}, allPolicyTypes),
			makeNp(nil, apicapi.ApicSlice{rule_11_0, rule_11_s}, name),
			&npTestAugment{
				[]*v1.Service{
					npservice("testns", "service1", "9.0.0.42",
						[]v1.ServicePort{
							servicePort("", v1.ProtocolTCP, 8080, 80),
						}),
					npservice("testns", "service2", "9.0.0.99",
						[]v1.ServicePort{
							servicePort("", v1.ProtocolTCP, 8080, 80),
						}), // should not match (no matching IPs)
					npservice("testns", "service3", "9.0.0.98",
						[]v1.ServicePort{
							servicePort("", v1.ProtocolTCP, 8080, 80),
						}), // should not match (incomplete IPs)
				},
				[]*discovery.EndpointSlice{
					makeEpSlice("testns", "service1xyz",
						[]discovery.Endpoint{
							{
								Addresses: []string{
									"1.1.1.1",
								},
								TargetRef: &v1.ObjectReference{
									Kind:      "Pod",
									Namespace: "testns",
									Name:      "pod1",
								},
							},
						}, []discovery.EndpointPort{
							endpointSlicePort(v1.ProtocolTCP, 80, ""),
						}, "service1"),
					makeEpSlice("testns", "service2xyz",
						[]discovery.Endpoint{
							{
								Addresses: []string{
									"2.2.2.2",
								},
								TargetRef: &v1.ObjectReference{
									Kind:      "Pod",
									Namespace: "testns",
									Name:      "pod2",
								},
							},
						}, []discovery.EndpointPort{
							endpointSlicePort(v1.ProtocolTCP, 80, ""),
						}, "service2"),
				},
			}, "egress-allow-http-augment-namedport"},
		{netpol("testns", "np1", &metav1.LabelSelector{},
			nil, []v1net.NetworkPolicyEgressRule{
				egressRule([]v1net.NetworkPolicyPort{port(&tcp, &port80)},
					nil),
			}, allPolicyTypes),
			makeNp(nil, apicapi.ApicSlice{rule_14_0, rule_14_s}, name),
			&npTestAugment{
				[]*v1.Service{
					npservice("testns", "service1", "9.0.0.42",
						[]v1.ServicePort{
							servicePort("", v1.ProtocolTCP, 8080, 80),
						}),
					npservice("testns", "service2", "9.0.0.99",
						[]v1.ServicePort{
							servicePort("", v1.ProtocolTCP, 8080, 81),
						}), // should not match (no matching IPs)
				},
				[]*discovery.EndpointSlice{
					makeEpSlice("testns", "service1xyz",
						[]discovery.Endpoint{
							{
								Addresses: []string{
									"1.1.1.1",
								},
								TargetRef: &v1.ObjectReference{
									Kind:      "Pod",
									Namespace: "testns",
									Name:      "pod1",
								},
							},
						}, []discovery.EndpointPort{
							endpointSlicePort(v1.ProtocolTCP, 80, ""),
						}, "service1"),
					makeEpSlice("testns", "service2xyz",
						[]discovery.Endpoint{
							{
								Addresses: []string{
									"2.2.2.2",
								},
								TargetRef: &v1.ObjectReference{
									Kind:      "Pod",
									Namespace: "testns",
									Name:      "pod2",
								},
							},
						}, []discovery.EndpointPort{
							endpointSlicePort(v1.ProtocolTCP, 81, ""),
						}, "service2"),
				},
			}, "egress-allow-http-all-augment"},
		{netpol("testns", "np1", &metav1.LabelSelector{},
			nil, []v1net.NetworkPolicyEgressRule{
				egressRule(nil,
					[]v1net.NetworkPolicyPeer{
						peerIpBlock(peer(nil, nil), "1.1.1.0/24", nil),
					}),
			}, allPolicyTypes),
			makeNp(nil,
				apicapi.ApicSlice{rule_12_0, rule_12_s_0, rule_12_s_1}, name),
			&npTestAugment{
				[]*v1.Service{
					npservice("testns", "service1", "9.0.0.44",
						[]v1.ServicePort{
							servicePort("http", v1.ProtocolTCP, 8080, 80),
							servicePort("https", v1.ProtocolTCP, 8443, 443),
						}),
				},
				[]*discovery.EndpointSlice{
					makeEpSlice("testns", "service1xyz",
						[]discovery.Endpoint{
							{
								Addresses: []string{
									"1.1.1.3",
								},
								TargetRef: &v1.ObjectReference{
									Kind:      "Pod",
									Namespace: "ns1",
									Name:      "pod3",
								},
							},
							{
								Addresses: []string{
									"1.1.1.4",
								},
								TargetRef: &v1.ObjectReference{
									Kind:      "Pod",
									Namespace: "ns1",
									Name:      "pod4",
								},
							},
							{
								Addresses: []string{
									"1.1.1.5",
								},
								TargetRef: &v1.ObjectReference{
									Kind:      "Pod",
									Namespace: "ns2",
									Name:      "pod5",
								},
							},
						}, []discovery.EndpointPort{
							endpointSlicePort(v1.ProtocolTCP, 80, "http"),
							endpointSlicePort(v1.ProtocolTCP, 443, "https"),
						}, "service1"),
				},
			}, "egress-allow-subnet-augment"},

		{netpol("testns", "np1", &metav1.LabelSelector{},
			nil, []v1net.NetworkPolicyEgressRule{
				egressRule(nil, nil),
			}, allPolicyTypes),
			makeNp(nil, apicapi.ApicSlice{rule_13_0}, name),
			&npTestAugment{
				[]*v1.Service{
					npservice("testns", "service1", "9.0.0.42",
						[]v1.ServicePort{
							servicePort("", v1.ProtocolTCP, 8080, 80),
						}),
				},
				[]*discovery.EndpointSlice{
					makeEpSlice("testns", "service1xyz",
						[]discovery.Endpoint{
							{
								Addresses: []string{
									"1.1.1.1",
								},
								TargetRef: &v1.ObjectReference{
									Kind:      "Pod",
									Namespace: "testns",
									Name:      "pod1",
								},
							},
						}, []discovery.EndpointPort{
							endpointSlicePort(v1.ProtocolTCP, 80, ""),
						}, "service1"),
				},
			}, "egress-allow-all-augment"},
	}
	initCont := func() *testAciController {
		cont := testController()
		cont.config.AciPolicyTenant = "test-tenant"
		cont.serviceEndPoints = &serviceEndpointSlice{}
		cont.serviceEndPoints.(*serviceEndpointSlice).cont = &cont.AciController
		cont.config.NodeServiceIpPool = []ipam.IpRange{
			{Start: net.ParseIP("10.1.1.2"), End: net.ParseIP("10.1.1.3")},
		}
		cont.config.PodIpPool = []ipam.IpRange{
			{Start: net.ParseIP("10.1.1.2"), End: net.ParseIP("10.1.255.254")},
		}
		cont.AciController.initIpam()

		cont.fakeNamespaceSource.Add(namespaceLabel("testns",
			map[string]string{"test": "testv"}))
		cont.fakeNamespaceSource.Add(namespaceLabel("ns1",
			map[string]string{"nl": "nv"}))
		cont.fakeNamespaceSource.Add(namespaceLabel("ns2",
			map[string]string{"nl": "nv"}))

		return cont
	}

	{
		cont := testController()
		cont.run()
		static := cont.staticNetPolObjs()
		apicapi.PrepareApicSlice(static, "kube", staticNetPolKey())
		assert.Equal(t, static,
			cont.apicConn.GetDesiredState(staticNetPolKey()), staticNetPolKey())
		cont.stop()
	}

	ips := []string{
		"1.1.1.1", "1.1.1.2", "1.1.1.3", "1.1.1.4", "1.1.1.5", "",
	}
	for ix := range npTests {
		cont := initCont()
		cont.log.Info("Starting podsfirst ", npTests[ix].desc)
		addPods(cont, true, ips, true)
		addServices(cont, npTests[ix].augment)
		cont.run()
		cont.fakeNetworkPolicySource.Add(npTests[ix].netPol)
		checkNp(t, &npTests[ix], "podsfirst", cont)

		cont.log.Info("Starting delete ", npTests[ix].desc)
		cont.fakeNetworkPolicySource.Delete(npTests[ix].netPol)
		checkDelete(t, npTests[0], cont)
		cont.stop()
	}
	for ix := range npTests {
		cont := initCont()
		cont.log.Info("Starting npfirst ", npTests[ix].desc)
		cont.fakeNetworkPolicySource.Add(npTests[ix].netPol)
		cont.run()
		addPods(cont, false, ips, true)
		addPods(cont, true, ips, true)
		addServices(cont, npTests[ix].augment)
		checkNp(t, &npTests[ix], "npfirst", cont)
		cont.stop()
	}
}

func TestNetworkPolicyWithEndPointSliceHppOptimize(t *testing.T) {
	rule_5 := map[string]string{"direction": "egress", "ethertype": "ipv4"}
	rule_6 := map[string]string{"direction": "egress", "ethertype": "ipv4",
		"protocol": "tcp", "fromPort": "80"}
	rule_7 := map[string]string{"direction": "egress", "ethertype": "ipv4",
		"protocol": "tcp", "fromPort": "8080"}
	rule_8 := map[string]string{"direction": "egress", "ethertype": "ipv4",
		"protocol": "tcp", "fromPort": "8443"}

	//egress-allow-http-select-pods
	test15_np := netpol("testns", "np1", &metav1.LabelSelector{},
		nil, []v1net.NetworkPolicyEgressRule{
			egressRule([]v1net.NetworkPolicyPort{port(&tcp, &port80)},
				[]v1net.NetworkPolicyPeer{
					peer(&metav1.LabelSelector{
						MatchLabels: map[string]string{"l1": "v1"},
					}, nil),
				}),
		}, allPolicyTypes)
	hash, _ := util.CreateHashFromNetPol(test15_np)
	test15_np_name := "kube_np_" + hash
	test15_rule := createRule(test15_np_name, false, rule_6, "0-ipv4__tcp-80")
	test15_rule.AddChild(apicapi.NewHostprotRemoteIp(test15_rule.GetDn(), "1.1.1.1"))

	//egress-allow-http-augment
	test16_np := netpol("testns", "np1", &metav1.LabelSelector{},
		nil, []v1net.NetworkPolicyEgressRule{
			egressRule([]v1net.NetworkPolicyPort{port(&tcp, &port80)},
				[]v1net.NetworkPolicyPeer{
					peer(&metav1.LabelSelector{
						MatchLabels: map[string]string{"l1": "v1"},
					}, nil),
				}),
		}, allPolicyTypes)
	hash, _ = util.CreateHashFromNetPol(test16_np)
	test16_np_name := "kube_np_" + hash
	test16_rule1 := createRule(test16_np_name, false, rule_6, "0-ipv4__tcp-80")
	test16_rule1.AddChild(apicapi.NewHostprotRemoteIp(test16_rule1.GetDn(), "1.1.1.1"))
	test16_rule2 := createRule(test16_np_name, false, rule_7, "service_tcp_8080-ipv4")
	test16_rule2.AddChild(apicapi.NewHostprotRemoteIp(test16_rule2.GetDn(), "9.0.0.42"))

	//egress-allow-http-augment-namedport
	test17_np := netpol("testns", "np1", &metav1.LabelSelector{},
		nil, []v1net.NetworkPolicyEgressRule{
			egressRule([]v1net.NetworkPolicyPort{
				{Protocol: func() *v1.Protocol { a := v1.ProtocolTCP; return &a }(),
					Port: &intstr.IntOrString{Type: intstr.String, StrVal: "serve-80"},
				},
			},
				[]v1net.NetworkPolicyPeer{
					peer(&metav1.LabelSelector{
						MatchLabels: map[string]string{"l1": "v1"},
					}, nil),
				}),
		}, allPolicyTypes)
	hash, _ = util.CreateHashFromNetPol(test17_np)
	test17_np_name := "kube_np_" + hash
	test17_rule1 := createRule(test17_np_name, false, rule_6, "0-ipv4__tcp-80")
	test17_rule1.AddChild(apicapi.NewHostprotRemoteIp(test17_rule1.GetDn(), "1.1.1.1"))
	test17_rule2 := createRule(test17_np_name, false, rule_7, "service_tcp_8080-ipv4")
	test17_rule2.AddChild(apicapi.NewHostprotRemoteIp(test17_rule2.GetDn(), "9.0.0.42"))

	//egress-allow-http-all-augment
	test18_np := netpol("testns", "np1", &metav1.LabelSelector{},
		nil, []v1net.NetworkPolicyEgressRule{
			egressRule([]v1net.NetworkPolicyPort{port(&tcp, &port80)},
				nil),
		}, allPolicyTypes)
	hash, _ = util.CreateHashFromNetPol(test18_np)
	test18_np_name := "kube_np_" + hash
	test18_rule1 := createRule(test18_np_name, false, rule_6, "0-ipv4__tcp-80")
	test18_rule2 := createRule(test18_np_name, false, rule_7, "service_tcp_8080-ipv4")
	test18_rule2.AddChild(apicapi.NewHostprotRemoteIp(test18_rule2.GetDn(), "9.0.0.42"))

	//egress-allow-subnet-augment
	test19_np := netpol("testns", "np1", &metav1.LabelSelector{},
		nil, []v1net.NetworkPolicyEgressRule{
			egressRule(nil,
				[]v1net.NetworkPolicyPeer{
					peerIpBlock(peer(nil, nil), "1.1.1.0/24", nil),
				}),
		}, allPolicyTypes)
	hash, _ = util.CreateHashFromNetPol(test19_np)
	test19_np_name := "kube_np_" + hash
	test19_rule1 := createRule(test19_np_name, false, rule_5, "0-ipv4__unspecified")
	test19_rule1.AddChild(apicapi.NewHostprotRemoteIp(test19_rule1.GetDn(), "1.1.1.0/24"))
	test19_rule2 := createRule(test19_np_name, false, rule_7, "service_tcp_8080-ipv4")
	test19_rule2.AddChild(apicapi.NewHostprotRemoteIp(test19_rule2.GetDn(), "9.0.0.44"))
	test19_rule3 := createRule(test19_np_name, false, rule_8, "service_tcp_8443-ipv4")
	test19_rule3.AddChild(apicapi.NewHostprotRemoteIp(test19_rule3.GetDn(), "9.0.0.44"))

	//egress-allow-all-augment
	test20_np := netpol("testns", "np1", &metav1.LabelSelector{},
		nil, []v1net.NetworkPolicyEgressRule{
			egressRule(nil, nil),
		}, allPolicyTypes)
	hash, _ = util.CreateHashFromNetPol(test20_np)
	test20_np_name := "kube_np_" + hash
	test20_rule := createRule(test20_np_name, false, rule_5, "0-ipv4__unspecified")

	var npTests = []npTest{
		{test15_np,
			makeNp(nil, apicapi.ApicSlice{test15_rule}, test15_np_name),
			nil, "egress-allow-http-select-pods"},
		{test16_np,
			makeNp(nil, apicapi.ApicSlice{test16_rule1, test16_rule2}, test16_np_name),
			&npTestAugment{
				[]*v1.Service{
					npservice("testns", "service1", "9.0.0.42",
						[]v1.ServicePort{
							servicePort("", v1.ProtocolTCP, 8080, 80),
						}),
					npservice("testns", "service2", "9.0.0.99",
						[]v1.ServicePort{
							servicePort("", v1.ProtocolTCP, 8080, 80),
						}), // should not match (no matching IPs)
					npservice("testns", "service3", "9.0.0.98",
						[]v1.ServicePort{
							servicePort("", v1.ProtocolTCP, 8080, 80),
						}), // should not match (incomplete IPs)
				},
				[]*discovery.EndpointSlice{
					makeEpSlice("testns", "service1xyz",
						[]discovery.Endpoint{
							{
								Addresses: []string{
									"1.1.1.1",
								},
								TargetRef: &v1.ObjectReference{
									Kind:      "Pod",
									Namespace: "testns",
									Name:      "pod1",
								},
							},
						}, []discovery.EndpointPort{
							endpointSlicePort(v1.ProtocolTCP, 80, ""),
						}, "service1"),
					makeEpSlice("testns", "service2xyz",
						[]discovery.Endpoint{
							{
								Addresses: []string{
									"2.2.2.2",
								},
								TargetRef: &v1.ObjectReference{
									Kind:      "Pod",
									Namespace: "testns",
									Name:      "pod2",
								},
							},
						}, []discovery.EndpointPort{
							endpointSlicePort(v1.ProtocolTCP, 80, ""),
						}, "service2"),
					makeEpSlice("testns", "service3xyz",
						[]discovery.Endpoint{
							{
								Addresses: []string{
									"1.1.1.1",
								},
								TargetRef: &v1.ObjectReference{
									Kind:      "Pod",
									Namespace: "testns",
									Name:      "pod1",
								},
							},
							{
								Addresses: []string{
									"2.2.2.2",
								},
								TargetRef: &v1.ObjectReference{
									Kind:      "Pod",
									Namespace: "testns",
									Name:      "pod2",
								},
							},
						}, []discovery.EndpointPort{
							endpointSlicePort(v1.ProtocolTCP, 80, ""),
						}, "service3"),
				},
			}, "egress-allow-http-augment"},
		{test17_np,
			makeNp(nil, apicapi.ApicSlice{test17_rule1, test17_rule2}, test17_np_name),
			&npTestAugment{
				[]*v1.Service{
					npservice("testns", "service1", "9.0.0.42",
						[]v1.ServicePort{
							servicePort("", v1.ProtocolTCP, 8080, 80),
						}),
					npservice("testns", "service2", "9.0.0.99",
						[]v1.ServicePort{
							servicePort("", v1.ProtocolTCP, 8080, 80),
						}), // should not match (no matching IPs)
					npservice("testns", "service3", "9.0.0.98",
						[]v1.ServicePort{
							servicePort("", v1.ProtocolTCP, 8080, 80),
						}), // should not match (incomplete IPs)
				},
				[]*discovery.EndpointSlice{
					makeEpSlice("testns", "service1xyz",
						[]discovery.Endpoint{
							{
								Addresses: []string{
									"1.1.1.1",
								},
								TargetRef: &v1.ObjectReference{
									Kind:      "Pod",
									Namespace: "testns",
									Name:      "pod1",
								},
							},
						}, []discovery.EndpointPort{
							endpointSlicePort(v1.ProtocolTCP, 80, ""),
						}, "service1"),
					makeEpSlice("testns", "service2xyz",
						[]discovery.Endpoint{
							{
								Addresses: []string{
									"2.2.2.2",
								},
								TargetRef: &v1.ObjectReference{
									Kind:      "Pod",
									Namespace: "testns",
									Name:      "pod2",
								},
							},
						}, []discovery.EndpointPort{
							endpointSlicePort(v1.ProtocolTCP, 80, ""),
						}, "service2"),
				},
			}, "egress-allow-http-augment-namedport"},
		{test18_np,
			makeNp(nil, apicapi.ApicSlice{test18_rule1, test18_rule2}, test18_np_name),
			&npTestAugment{
				[]*v1.Service{
					npservice("testns", "service1", "9.0.0.42",
						[]v1.ServicePort{
							servicePort("", v1.ProtocolTCP, 8080, 80),
						}),
					npservice("testns", "service2", "9.0.0.99",
						[]v1.ServicePort{
							servicePort("", v1.ProtocolTCP, 8080, 81),
						}), // should not match (no matching IPs)
				},
				[]*discovery.EndpointSlice{
					makeEpSlice("testns", "service1xyz",
						[]discovery.Endpoint{
							{
								Addresses: []string{
									"1.1.1.1",
								},
								TargetRef: &v1.ObjectReference{
									Kind:      "Pod",
									Namespace: "testns",
									Name:      "pod1",
								},
							},
						}, []discovery.EndpointPort{
							endpointSlicePort(v1.ProtocolTCP, 80, ""),
						}, "service1"),
					makeEpSlice("testns", "service2xyz",
						[]discovery.Endpoint{
							{
								Addresses: []string{
									"2.2.2.2",
								},
								TargetRef: &v1.ObjectReference{
									Kind:      "Pod",
									Namespace: "testns",
									Name:      "pod2",
								},
							},
						}, []discovery.EndpointPort{
							endpointSlicePort(v1.ProtocolTCP, 81, ""),
						}, "service2"),
				},
			}, "egress-allow-http-all-augment"},
		{test19_np,
			makeNp(nil,
				apicapi.ApicSlice{test19_rule1, test19_rule2, test19_rule3}, test19_np_name),
			&npTestAugment{
				[]*v1.Service{
					npservice("testns", "service1", "9.0.0.44",
						[]v1.ServicePort{
							servicePort("http", v1.ProtocolTCP, 8080, 80),
							servicePort("https", v1.ProtocolTCP, 8443, 443),
						}),
				},
				[]*discovery.EndpointSlice{
					makeEpSlice("testns", "service1xyz",
						[]discovery.Endpoint{
							{
								Addresses: []string{
									"1.1.1.3",
								},
								TargetRef: &v1.ObjectReference{
									Kind:      "Pod",
									Namespace: "ns1",
									Name:      "pod3",
								},
							},
							{
								Addresses: []string{
									"1.1.1.4",
								},
								TargetRef: &v1.ObjectReference{
									Kind:      "Pod",
									Namespace: "ns1",
									Name:      "pod4",
								},
							},
							{
								Addresses: []string{
									"1.1.1.5",
								},
								TargetRef: &v1.ObjectReference{
									Kind:      "Pod",
									Namespace: "ns2",
									Name:      "pod5",
								},
							},
						}, []discovery.EndpointPort{
							endpointSlicePort(v1.ProtocolTCP, 80, "http"),
							endpointSlicePort(v1.ProtocolTCP, 443, "https"),
						}, "service1"),
				},
			}, "egress-allow-subnet-augment"},

		{test20_np,
			makeNp(nil, apicapi.ApicSlice{test20_rule}, test20_np_name),
			&npTestAugment{
				[]*v1.Service{
					npservice("testns", "service1", "9.0.0.42",
						[]v1.ServicePort{
							servicePort("", v1.ProtocolTCP, 8080, 80),
						}),
				},
				[]*discovery.EndpointSlice{
					makeEpSlice("testns", "service1xyz",
						[]discovery.Endpoint{
							{
								Addresses: []string{
									"1.1.1.1",
								},
								TargetRef: &v1.ObjectReference{
									Kind:      "Pod",
									Namespace: "testns",
									Name:      "pod1",
								},
							},
						}, []discovery.EndpointPort{
							endpointSlicePort(v1.ProtocolTCP, 80, ""),
						}, "service1"),
				},
			}, "egress-allow-all-augment"},
	}
	initCont := func() *testAciController {
		config := NewConfig()
		config.HppOptimization = true
		config.AciPolicyTenant = "test-tenant"
		config.NodeServiceIpPool = []ipam.IpRange{
			{Start: net.ParseIP("10.1.1.2"), End: net.ParseIP("10.1.1.3")},
		}
		config.PodIpPool = []ipam.IpRange{
			{Start: net.ParseIP("10.1.1.2"), End: net.ParseIP("10.1.255.254")},
		}
		cont := testControllerWithConfig(config)
		cont.serviceEndPoints = &serviceEndpointSlice{}
		cont.serviceEndPoints.(*serviceEndpointSlice).cont = &cont.AciController
		cont.AciController.initIpam()

		cont.fakeNamespaceSource.Add(namespaceLabel("testns",
			map[string]string{"test": "testv"}))
		cont.fakeNamespaceSource.Add(namespaceLabel("ns1",
			map[string]string{"nl": "nv"}))
		cont.fakeNamespaceSource.Add(namespaceLabel("ns2",
			map[string]string{"nl": "nv"}))

		return cont
	}

	{
		config := NewConfig()
		config.HppOptimization = true
		cont := testControllerWithConfig(config)
		cont.run()
		static := cont.staticNetPolObjs()
		apicapi.PrepareApicSlice(static, "kube", staticNetPolKey())
		assert.Equal(t, static,
			cont.apicConn.GetDesiredState(staticNetPolKey()), staticNetPolKey())
		cont.stop()
	}

	ips := []string{
		"1.1.1.1", "1.1.1.2", "1.1.1.3", "1.1.1.4", "1.1.1.5", "",
	}
	for ix := range npTests {
		cont := initCont()
		cont.log.Info("Starting podsfirst ", npTests[ix].desc)
		addPods(cont, true, ips, true)
		addServices(cont, npTests[ix].augment)
		cont.run()
		cont.fakeNetworkPolicySource.Add(npTests[ix].netPol)
		checkNp(t, &npTests[ix], "podsfirst", cont)

		cont.log.Info("Starting delete ", npTests[ix].desc)
		cont.fakeNetworkPolicySource.Delete(npTests[ix].netPol)
		checkDelete(t, npTests[0], cont)
		cont.stop()
	}
	for ix := range npTests {
		cont := initCont()
		cont.log.Info("Starting npfirst ", npTests[ix].desc)
		cont.fakeNetworkPolicySource.Add(npTests[ix].netPol)
		cont.run()
		addPods(cont, false, ips, true)
		addPods(cont, true, ips, true)
		addServices(cont, npTests[ix].augment)
		checkNp(t, &npTests[ix], "npfirst", cont)
		cont.stop()
	}
}

/*
* 1. Create Pods with 2 diffrent containerPorts
* 2.  expose these pods to service1 and 2
*.3. create a wildcard network policy with  nameedport.
* 4. Check matching port is added to the NetworkPolicy
 */
func TestNetworkPolicyEgressNmPort(t *testing.T) {
	name := "kube_np_testns_np1"
	baseDn := makeNp(nil, nil, name).GetDn()
	np1SDnE := fmt.Sprintf("%s/subj-networkpolicy-egress", baseDn)

	rule_1_0 := apicapi.NewHostprotRule(np1SDnE, "0_0-ipv4__np1")
	rule_1_0.SetAttr("direction", "egress")
	rule_1_0.SetAttr("ethertype", "ipv4")
	rule_1_0.SetAttr("protocol", "tcp")
	rule_1_0.SetAttr("fromPort", "80")
	// Per-IP scoping: only allow egress to the pod that defines "serve-80".
	rule_1_0.AddChild(apicapi.NewHostprotRemoteIp(rule_1_0.GetDn(), "1.1.1.1"))

	rule_1_s := apicapi.NewHostprotRule(np1SDnE, "service_tcp_8080-ipv4")
	rule_1_s.SetAttr("direction", "egress")
	rule_1_s.SetAttr("ethertype", "ipv4")
	rule_1_s.SetAttr("protocol", "tcp")
	rule_1_s.SetAttr("fromPort", "8080")
	rule_1_s.AddChild(apicapi.NewHostprotRemoteIp(rule_1_s.GetDn(), "9.0.0.42"))
	var npTests = []npTest{
		{netpol("testns", "np1", &metav1.LabelSelector{},
			nil, []v1net.NetworkPolicyEgressRule{
				egressRule([]v1net.NetworkPolicyPort{
					{Protocol: func() *v1.Protocol { a := v1.ProtocolTCP; return &a }(),
						Port: &intstr.IntOrString{Type: intstr.String, StrVal: "serve-80"},
					},
				}, nil),
			}, allPolicyTypes),
			makeNp(nil, apicapi.ApicSlice{rule_1_0, rule_1_s}, name),
			&npTestAugment{
				[]*v1.Service{
					npservice("testns", "service1", "9.0.0.42",
						[]v1.ServicePort{
							servicePort("", v1.ProtocolTCP, 8080, 80),
						}),
					npservice("testns1", "service2", "9.0.0.99",
						[]v1.ServicePort{
							servicePort("", v1.ProtocolTCP, 8081, 81),
						}),
				},
				[]*discovery.EndpointSlice{
					makeEpSlice("testns", "service1-eps",
						[]discovery.Endpoint{
							{
								Addresses: []string{"1.1.1.1"},
								TargetRef: &v1.ObjectReference{
									Kind:      "Pod",
									Namespace: "testns",
									Name:      "pod1",
								},
							},
						},
						[]discovery.EndpointPort{
							endpointSlicePort(v1.ProtocolTCP, 80, ""),
						}, "service1"),
					makeEpSlice("testns", "service2-eps",
						[]discovery.Endpoint{
							{
								Addresses: []string{"2.2.2.2"},
								TargetRef: &v1.ObjectReference{
									Kind:      "Pod",
									Namespace: "testns",
									Name:      "pod2",
								},
							},
						},
						[]discovery.EndpointPort{
							endpointSlicePort(v1.ProtocolTCP, 81, ""),
						}, "service2"),
				},
			}, "egress-allow-http-all-augment-namedport-mathing-diffrent-ports"},
	}
	initCont := func() *testAciController {
		cont := testController()
		cont.config.AciPolicyTenant = "test-tenant"
		cont.config.NodeServiceIpPool = []ipam.IpRange{
			{Start: net.ParseIP("10.1.1.2"), End: net.ParseIP("10.1.1.3")},
		}
		cont.config.PodIpPool = []ipam.IpRange{
			{Start: net.ParseIP("10.1.1.2"), End: net.ParseIP("10.1.255.254")},
		}
		cont.AciController.initIpam()

		cont.fakeNamespaceSource.Add(namespaceLabel("testns",
			map[string]string{"test": "testv"}))
		return cont
	}

	{
		cont := testController()
		cont.run()
		static := cont.staticNetPolObjs()
		apicapi.PrepareApicSlice(static, "kube", staticNetPolKey())
		assert.Equal(t, static,
			cont.apicConn.GetDesiredState(staticNetPolKey()), staticNetPolKey())
		cont.stop()
	}

	ports := []v1.ContainerPort{
		{
			Name:          "serve-80",
			ContainerPort: int32(80),
		},
	}

	ports1 := []v1.ContainerPort{
		{
			Name:          "serve-81",
			ContainerPort: int32(81),
		},
	}
	addPodNmPort := func(cont *testAciController, namespace, name string,
		labels map[string]string, ports []v1.ContainerPort, ip string) {
		pod := &v1.Pod{
			Spec: v1.PodSpec{
				NodeName:   "test-node",
				Containers: []v1.Container{{Ports: ports}},
			},
			ObjectMeta: metav1.ObjectMeta{
				Namespace: namespace,
				Name:      name,
				Labels:    labels,
			},
			Status: v1.PodStatus{PodIP: ip},
		}
		cont.fakePodSource.Add(pod)
	}
	for ix := range npTests {
		cont := initCont()
		cont.log.Info("Starting podsfirst ", npTests[ix].desc)
		addPodNmPort(cont, "testns", "pod1", map[string]string{"l1": "v1"}, ports, "1.1.1.1")
		addPodNmPort(cont, "testns", "pod2", map[string]string{"l1": "v2"}, ports1, "2.2.2.2")
		addServices(cont, npTests[ix].augment)
		cont.run()
		cont.fakeNetworkPolicySource.Add(npTests[ix].netPol)
		checkNp(t, &npTests[ix], "podsfirst", cont)
		cont.log.Info("Starting delete ", npTests[ix].desc)
		cont.fakeNetworkPolicySource.Delete(npTests[ix].netPol)
		checkDelete(t, npTests[0], cont)
		cont.stop()
	}
	for ix := range npTests {
		cont := initCont()
		cont.log.Info("Starting npfirst ", npTests[ix].desc)
		cont.fakeNetworkPolicySource.Add(npTests[ix].netPol)
		cont.run()
		addPodNmPort(cont, "testns", "pod1", map[string]string{"l1": "v1"}, ports, "1.1.1.1")
		addPodNmPort(cont, "testns", "pod2", map[string]string{"l1": "v2"}, ports1, "2.2.2.2")
		addServices(cont, npTests[ix].augment)
		checkNp(t, &npTests[ix], "npfirst", cont)
		cont.stop()
	}
}

func TestNetworkPolicyEgressNmPortHppOptimize(t *testing.T) {
	rule_1 := map[string]string{"direction": "egress", "ethertype": "ipv4",
		"protocol": "tcp", "fromPort": "80"}
	rule_2 := map[string]string{"direction": "egress", "ethertype": "ipv4",
		"protocol": "tcp", "fromPort": "8080"}

	//egress-allow-http-all-augment-namedport-mathing-diffrent-ports
	test1_np := netpol("testns", "np1", &metav1.LabelSelector{},
		nil, []v1net.NetworkPolicyEgressRule{
			egressRule([]v1net.NetworkPolicyPort{
				{Protocol: func() *v1.Protocol { a := v1.ProtocolTCP; return &a }(),
					Port: &intstr.IntOrString{Type: intstr.String, StrVal: "serve-80"},
				},
			}, nil),
		}, allPolicyTypes)
	hash, _ := util.CreateHashFromNetPol(test1_np)
	test1_np_name := "kube_np_" + hash
	test1_rule1 := createRule(test1_np_name, false, rule_1, "0-ipv4__tcp-80")
	test1_rule1.AddChild(apicapi.NewHostprotRemoteIp(test1_rule1.GetDn(), "1.1.1.1"))
	test1_rule2 := createRule(test1_np_name, false, rule_2, "service_tcp_8080-ipv4")
	test1_rule2.AddChild(apicapi.NewHostprotRemoteIp(test1_rule2.GetDn(), "9.0.0.42"))

	var npTests = []npTest{
		{test1_np,
			makeNp(nil, apicapi.ApicSlice{test1_rule1, test1_rule2}, test1_np_name),
			&npTestAugment{
				[]*v1.Service{
					npservice("testns", "service1", "9.0.0.42",
						[]v1.ServicePort{
							servicePort("", v1.ProtocolTCP, 8080, 80),
						}),
					npservice("testns1", "service2", "9.0.0.99",
						[]v1.ServicePort{
							servicePort("", v1.ProtocolTCP, 8081, 81),
						}),
				},
				[]*discovery.EndpointSlice{
					makeEpSlice("testns", "service1-eps",
						[]discovery.Endpoint{
							{
								Addresses: []string{"1.1.1.1"},
								TargetRef: &v1.ObjectReference{
									Kind:      "Pod",
									Namespace: "testns",
									Name:      "pod1",
								},
							},
						},
						[]discovery.EndpointPort{
							endpointSlicePort(v1.ProtocolTCP, 80, ""),
						}, "service1"),
					makeEpSlice("testns", "service2-eps",
						[]discovery.Endpoint{
							{
								Addresses: []string{"2.2.2.2"},
								TargetRef: &v1.ObjectReference{
									Kind:      "Pod",
									Namespace: "testns",
									Name:      "pod2",
								},
							},
						},
						[]discovery.EndpointPort{
							endpointSlicePort(v1.ProtocolTCP, 81, ""),
						}, "service2"),
				},
			}, "egress-allow-http-all-augment-namedport-mathing-diffrent-ports"},
	}
	initCont := func() *testAciController {
		config := NewConfig()
		config.HppOptimization = true
		config.AciPolicyTenant = "test-tenant"
		config.NodeServiceIpPool = []ipam.IpRange{
			{Start: net.ParseIP("10.1.1.2"), End: net.ParseIP("10.1.1.3")},
		}
		config.PodIpPool = []ipam.IpRange{
			{Start: net.ParseIP("10.1.1.2"), End: net.ParseIP("10.1.255.254")},
		}
		cont := testControllerWithConfig(config)
		cont.AciController.initIpam()

		cont.fakeNamespaceSource.Add(namespaceLabel("testns",
			map[string]string{"test": "testv"}))
		return cont
	}

	{
		config := NewConfig()
		config.HppOptimization = true
		cont := testControllerWithConfig(config)
		cont.run()
		static := cont.staticNetPolObjs()
		apicapi.PrepareApicSlice(static, "kube", staticNetPolKey())
		assert.Equal(t, static,
			cont.apicConn.GetDesiredState(staticNetPolKey()), staticNetPolKey())
		cont.stop()
	}

	ports := []v1.ContainerPort{
		{
			Name:          "serve-80",
			ContainerPort: int32(80),
		},
	}

	ports1 := []v1.ContainerPort{
		{
			Name:          "serve-81",
			ContainerPort: int32(81),
		},
	}
	addPodHppOpt := func(cont *testAciController, namespace, name string,
		labels map[string]string, ports []v1.ContainerPort, ip string) {
		pod := &v1.Pod{
			Spec: v1.PodSpec{
				NodeName:   "test-node",
				Containers: []v1.Container{{Ports: ports}},
			},
			ObjectMeta: metav1.ObjectMeta{
				Namespace: namespace, Name: name, Labels: labels,
			},
			Status: v1.PodStatus{PodIP: ip},
		}
		cont.fakePodSource.Add(pod)
	}
	for ix := range npTests {
		cont := initCont()
		cont.log.Info("Starting podsfirst ", npTests[ix].desc)
		addPodHppOpt(cont, "testns", "pod1", map[string]string{"l1": "v1"}, ports, "1.1.1.1")
		addPodHppOpt(cont, "testns", "pod2", map[string]string{"l1": "v2"}, ports1, "2.2.2.2")
		addServices(cont, npTests[ix].augment)
		cont.run()
		cont.fakeNetworkPolicySource.Add(npTests[ix].netPol)
		checkNp(t, &npTests[ix], "podsfirst", cont)
		cont.log.Info("Starting delete ", npTests[ix].desc)
		cont.fakeNetworkPolicySource.Delete(npTests[ix].netPol)
		checkDelete(t, npTests[0], cont)
		cont.stop()
	}
	for ix := range npTests {
		cont := initCont()
		cont.log.Info("Starting npfirst ", npTests[ix].desc)
		cont.fakeNetworkPolicySource.Add(npTests[ix].netPol)
		cont.run()
		addPodHppOpt(cont, "testns", "pod1", map[string]string{"l1": "v1"}, ports, "1.1.1.1")
		addPodHppOpt(cont, "testns", "pod2", map[string]string{"l1": "v2"}, ports1, "2.2.2.2")
		addServices(cont, npTests[ix].augment)
		checkNp(t, &npTests[ix], "npfirst", cont)
		cont.stop()
	}
}

// TestNetworkPolicyIngressNamedPortsUseDistinctHPPs verifies that ingress
// named-port policies selecting different target pods do not share an APIC HPP.
func TestNetworkPolicyIngressNamedPortsUseDistinctHPPs(t *testing.T) {
	config := NewConfig()
	config.HppOptimization = true
	config.AciPolicyTenant = "test-tenant"
	config.NodeServiceIpPool = []ipam.IpRange{
		{Start: net.ParseIP("10.1.1.2"), End: net.ParseIP("10.1.1.3")},
	}
	config.PodIpPool = []ipam.IpRange{
		{Start: net.ParseIP("10.1.1.2"), End: net.ParseIP("10.1.255.254")},
	}
	cont := testControllerWithConfig(config)
	cont.AciController.initIpam()
	cont.fakeNamespaceSource.Add(namespaceLabel("testns",
		map[string]string{"test": "testv"}))

	// Create two pods with different named ports
	pod1 := &v1.Pod{
		Spec: v1.PodSpec{
			NodeName:   "test-node",
			Containers: []v1.Container{{Ports: []v1.ContainerPort{{Name: "http", ContainerPort: 80}}}},
		},
		ObjectMeta: metav1.ObjectMeta{
			Namespace: "testns", Name: "pod1",
			Labels: map[string]string{"app": "web1"},
		},
		Status: v1.PodStatus{PodIP: "1.1.1.1"},
	}

	pod2 := &v1.Pod{
		Spec: v1.PodSpec{
			NodeName:   "test-node",
			Containers: []v1.Container{{Ports: []v1.ContainerPort{{Name: "http", ContainerPort: 8080}}}},
		},
		ObjectMeta: metav1.ObjectMeta{
			Namespace: "testns", Name: "pod2",
			Labels: map[string]string{"app": "web2"},
		},
		Status: v1.PodStatus{PodIP: "1.1.1.2"},
	}
	// Two NetworkPolicies with same rules but different PodSelectors
	np1 := netpol("testns", "np1",
		&metav1.LabelSelector{MatchLabels: map[string]string{"app": "web1"}},
		[]v1net.NetworkPolicyIngressRule{
			ingressRule([]v1net.NetworkPolicyPort{
				{Protocol: func() *v1.Protocol { p := v1.ProtocolTCP; return &p }(),
					Port: &intstr.IntOrString{Type: intstr.String, StrVal: "http"}},
			}, nil),
		}, nil, allPolicyTypes)

	np2 := netpol("testns", "np2",
		&metav1.LabelSelector{MatchLabels: map[string]string{"app": "web2"}},
		[]v1net.NetworkPolicyIngressRule{
			ingressRule([]v1net.NetworkPolicyPort{
				{Protocol: func() *v1.Protocol { p := v1.ProtocolTCP; return &p }(),
					Port: &intstr.IntOrString{Type: intstr.String, StrVal: "http"}},
			}, nil),
		}, nil, allPolicyTypes)

	cont.fakePodSource.Add(pod1)
	cont.fakePodSource.Add(pod2)
	cont.run()
	cont.fakeNetworkPolicySource.Add(np1)
	cont.fakeNetworkPolicySource.Add(np2)

	hash1, err := util.CreateHashFromNetPol(np1)
	assert.NoError(t, err)
	hash2, err := util.CreateHashFromNetPol(np2)
	assert.NoError(t, err)
	assert.NotEqual(t, hash1, hash2)
	labelKey1 := cont.aciNameForKey("np", hash1)
	labelKey2 := cont.aciNameForKey("np", hash2)

	waitForOnlyIngressPort := func(labelKey, wantPort string) {
		t.Helper()
		tu.WaitFor(t, labelKey+"-port-"+wantPort, 2000*time.Millisecond,
			func(last bool) (bool, error) {
				desiredState := cont.apicConn.GetDesiredState(labelKey)
				if len(desiredState) != 1 {
					return false, nil
				}
				hppBody := desiredState[0]["hostprotPol"]
				if hppBody == nil {
					return false, nil
				}
				var ports []string
				for _, child := range hppBody.Children {
					subj := child["hostprotSubj"]
					if subj == nil || subj.Attributes["name"] != "networkpolicy-ingress" {
						continue
					}
					for _, ruleChild := range subj.Children {
						rule := ruleChild["hostprotRule"]
						if rule != nil {
							ports = append(ports,
								rule.Attributes["fromPort"].(string))
						}
					}
				}
				return len(ports) == 1 && ports[0] == wantPort, nil
			})
	}

	waitForOnlyIngressPort(labelKey1, "http")
	waitForOnlyIngressPort(labelKey2, "8080")

	cont.stop()
}

// TestNetworkPolicyIngressNamedPortsUseDistinctHPPsDirect verifies the same
// subject isolation for HPP-direct HostprotPol custom resources.
func TestNetworkPolicyIngressNamedPortsUseDistinctHPPsDirect(t *testing.T) {
	cont := getContWithEnabledLocalHpp()
	os.Setenv("SYSTEM_NAMESPACE", "kube-system")
	defer os.Unsetenv("SYSTEM_NAMESPACE")

	// Create two pods with different named port resolutions
	pod1 := &v1.Pod{
		Spec: v1.PodSpec{
			NodeName:   "test-node",
			Containers: []v1.Container{{Ports: []v1.ContainerPort{{Name: "http", ContainerPort: 80}}}},
		},
		ObjectMeta: metav1.ObjectMeta{
			Namespace: "testns", Name: "pod1",
			Labels: map[string]string{"app": "web1"},
		},
		Status: v1.PodStatus{PodIP: "1.1.1.1"},
	}

	pod2 := &v1.Pod{
		Spec: v1.PodSpec{
			NodeName:   "test-node",
			Containers: []v1.Container{{Ports: []v1.ContainerPort{{Name: "http", ContainerPort: 8080}}}},
		},
		ObjectMeta: metav1.ObjectMeta{
			Namespace: "testns", Name: "pod2",
			Labels: map[string]string{"app": "web2"},
		},
		Status: v1.PodStatus{PodIP: "1.1.1.2"},
	}

	// Two NetworkPolicies with identical rules but different PodSelectors
	np1 := netpol("testns", "np1",
		&metav1.LabelSelector{MatchLabels: map[string]string{"app": "web1"}},
		[]v1net.NetworkPolicyIngressRule{
			ingressRule([]v1net.NetworkPolicyPort{
				{Protocol: func() *v1.Protocol { p := v1.ProtocolTCP; return &p }(),
					Port: &intstr.IntOrString{Type: intstr.String, StrVal: "http"}},
			}, nil),
		}, nil, allPolicyTypes)

	np2 := netpol("testns", "np2",
		&metav1.LabelSelector{MatchLabels: map[string]string{"app": "web2"}},
		[]v1net.NetworkPolicyIngressRule{
			ingressRule([]v1net.NetworkPolicyPort{
				{Protocol: func() *v1.Protocol { p := v1.ProtocolTCP; return &p }(),
					Port: &intstr.IntOrString{Type: intstr.String, StrVal: "http"}},
			}, nil),
		}, nil, allPolicyTypes)

	cont.fakePodSource.Add(pod1)
	cont.fakePodSource.Add(pod2)
	cont.run()
	cont.fakeNetworkPolicySource.Add(np1)
	cont.fakeNetworkPolicySource.Add(np2)

	hash1, err := util.CreateCanonicalHashFromNetPol(np1)
	assert.NoError(t, err)
	hash2, err := util.CreateCanonicalHashFromNetPol(np2)
	assert.NoError(t, err)
	assert.NotEqual(t, hash1, hash2)
	hppName1 := strings.ReplaceAll(cont.aciNameForKey("np", hash1), "_", "-")
	hppName2 := strings.ReplaceAll(cont.aciNameForKey("np", hash2), "_", "-")
	ns := os.Getenv("SYSTEM_NAMESPACE")

	waitForOnlyIngressPort := func(hppName, npKey, wantPort string) {
		t.Helper()
		tu.WaitFor(t, hppName+"-port-"+wantPort, 2000*time.Millisecond,
			func(last bool) (bool, error) {
				hpp, err := cont.getHostprotPol(hppName, ns)
				if err != nil {
					return false, nil
				}
				if !reflect.DeepEqual(hpp.Spec.NetworkPolicies, []string{npKey}) {
					return false, nil
				}
				var ports []string
				for _, subj := range hpp.Spec.HostprotSubj {
					if subj.Name != "networkpolicy-ingress" {
						continue
					}
					for _, rule := range subj.HostprotRule {
						ports = append(ports, rule.FromPort)
					}
				}
				return len(ports) == 1 && ports[0] == wantPort, nil
			})
	}

	waitForOnlyIngressPort(hppName1, "testns/np1", "80")
	waitForOnlyIngressPort(hppName2, "testns/np2", "8080")

	cont.stop()
}

func TestCacheStaticNetPolCrs(t *testing.T) {
	initCont := func() *testAciController {
		config := NewConfig()
		config.EnableHppDirect = true
		config.AciPolicyTenant = "test-tenant"
		config.NodeServiceIpPool = []ipam.IpRange{
			{Start: net.ParseIP("10.1.1.2"), End: net.ParseIP("10.1.1.3")},
		}
		config.PodIpPool = []ipam.IpRange{
			{Start: net.ParseIP("10.1.1.2"), End: net.ParseIP("10.1.255.254")},
		}
		cont := testControllerWithConfig(config)
		cont.AciController.initIpam()

		hppClient := fake.NewSimpleClientset()
		cont.env.(*K8sEnvironment).hppClient = hppClient
		cont.initHppInformerFromClient(hppClient)
		cont.initHppRemoteIpInformerFromClient(hppClient)

		cont.fakeNamespaceSource.Add(namespaceLabel("testns",
			map[string]string{"test": "testv"}))
		return cont
	}

	cont := initCont()
	cont.run()
	defer cont.stop()

	cont.createStaticNetPolCrs()

	cont.hppMutex.Lock()
	assert.True(t, len(cont.hppDirRef) >= 3)
	cont.hppMutex.Unlock()
}

func TestInitStaticNetPolObjs(t *testing.T) {
	initCont := func() *testAciController {
		config := NewConfig()
		config.EnableHppDirect = true
		config.AciPolicyTenant = "test-tenant"
		config.NodeServiceIpPool = []ipam.IpRange{
			{Start: net.ParseIP("10.1.1.2"), End: net.ParseIP("10.1.1.3")},
		}
		config.PodIpPool = []ipam.IpRange{
			{Start: net.ParseIP("10.1.1.2"), End: net.ParseIP("10.1.255.254")},
		}
		cont := testControllerWithConfig(config)
		cont.AciController.initIpam()

		hppClient := fake.NewSimpleClientset()
		cont.env.(*K8sEnvironment).hppClient = hppClient
		cont.initHppInformerFromClient(hppClient)
		cont.initHppRemoteIpInformerFromClient(hppClient)

		cont.fakeNamespaceSource.Add(namespaceLabel("testns",
			map[string]string{"test": "testv"}))
		return cont
	}

	cont := initCont()
	cont.run()
	defer cont.stop()

	cont.initStaticNetPolObjs()

	cont.config.EnableHppDirect = false

	cont.initStaticNetPolObjs()
}

func TestQueueRemoteIpConUpdate(t *testing.T) {
	initCont := func() *testAciController {
		config := NewConfig()
		config.EnableHppDirect = true
		config.AciPolicyTenant = "test-tenant"
		config.NodeServiceIpPool = []ipam.IpRange{
			{Start: net.ParseIP("10.1.1.2"), End: net.ParseIP("10.1.1.3")},
		}
		config.PodIpPool = []ipam.IpRange{
			{Start: net.ParseIP("10.1.1.2"), End: net.ParseIP("10.1.255.254")},
		}
		cont := testControllerWithConfig(config)
		cont.AciController.initIpam()

		hppClient := fake.NewSimpleClientset()
		cont.env.(*K8sEnvironment).hppClient = hppClient
		cont.initHppInformerFromClient(hppClient)
		cont.initHppRemoteIpInformerFromClient(hppClient)

		cont.fakeNamespaceSource.Add(namespaceLabel("testns",
			map[string]string{"test": "testv"}))
		return cont
	}

	cont := initCont()
	cont.run()
	defer cont.stop()

	cont.remoteIpCache["kube-system/ric-1"] = []string{"10.0.0.1"}
	cont.queueRemoteIpConUpdateByKey("kube-system/ric-1")
	assert.Equal(t, 1, cont.remIpContQueue.Len())

	// A distinct RIC key is a distinct queue item.
	cont.remoteIpCache["kube-system/ric-2"] = []string{"10.0.0.2"}
	cont.queueRemoteIpConUpdateByKey("kube-system/ric-2")
	assert.Equal(t, 2, cont.remIpContQueue.Len())
}

func getContWithEnabledLocalHpp() *testAciController {
	config := NewConfig()
	config.EnableHppDirect = true
	config.AciPolicyTenant = "test-tenant"
	config.NodeServiceIpPool = []ipam.IpRange{
		{Start: net.ParseIP("10.1.1.2"), End: net.ParseIP("10.1.1.3")},
	}
	config.PodIpPool = []ipam.IpRange{
		{Start: net.ParseIP("10.1.1.2"), End: net.ParseIP("10.1.255.254")},
	}
	cont := testControllerWithConfig(config)
	cont.AciController.initIpam()

	cont.fakeNamespaceSource.Add(namespaceLabel("testns",
		map[string]string{"test": "testv"}))

	hppClient := fake.NewSimpleClientset()
	cont.env.(*K8sEnvironment).hppClient = hppClient
	cont.initHppInformerFromClient(hppClient)
	cont.initHppRemoteIpInformerFromClient(hppClient)
	return cont
}

func TestResolveNetPolPeersAndPorts(t *testing.T) {
	cont := getContWithEnabledLocalHpp()
	cont.run()
	defer cont.stop()

	// Define test data
	peers := []v1net.NetworkPolicyPeer{
		{
			PodSelector: &metav1.LabelSelector{
				MatchLabels: map[string]string{
					"app": "web",
				},
			},
		},
	}
	namespace := "default"
	peerPods := []*v1.Pod{
		{
			ObjectMeta: metav1.ObjectMeta{
				Namespace: "default",
				Labels: map[string]string{
					"app": "web",
				},
			},
			Status: v1.PodStatus{
				PodIP: "192.168.0.1",
			},
		},
	}
	peerNs := map[string]*v1.Namespace{
		"default": {
			ObjectMeta: metav1.ObjectMeta{
				Name: "default",
			},
		},
	}
	logger := logrus.New().WithField("test", "resolveNetPolPeersAndPorts")

	np := &v1net.NetworkPolicy{
		ObjectMeta: metav1.ObjectMeta{Name: "test-np", Namespace: namespace},
		Spec: v1net.NetworkPolicySpec{
			PodSelector: metav1.LabelSelector{},
		},
	}

	expectedSubnetMap := map[string]bool{"192.168.0.1": true}
	expectedRemoteSubnets := []string{"192.168.0.1"}

	resolved := cont.resolveNetPolPeersAndPorts("ingress", peers, nil, peerPods, peerNs, np, logger)

	// allRemoteIps is now carried inside each entry's ipsV4/ipsV6 fields
	assert.Equal(t, 1, len(resolved.entries), "Should have 1 entry (no port restriction)")
	assert.Equal(t, expectedRemoteSubnets, resolved.entries[0].ipsV4)
	assert.False(t, resolved.entries[0].portScoped)
	assert.Equal(t, expectedSubnetMap, resolved.subnetMap)
	assert.False(t, resolved.noPeers, "noPeers should be false when peers are specified")
	assert.False(t, resolved.hasIpBlocks, "hasIpBlocks should be false (no IPBlock peers)")
	assert.False(t, resolved.addPodSubnetAsRemIp, "addPodSubnetAsRemIp should be false (peer has a pod selector, not allow-all-namespaces)")
}

func TestResolveNetPolPeersAndPortsCombinedSelectors(t *testing.T) {
	cont := getContWithEnabledLocalHpp()
	cont.run()
	defer cont.stop()

	seedPod := podLabel("destination", "seed", map[string]string{
		"seed": "true",
		"role": "api",
	})
	seedPod.Status.PodIP = "192.168.0.1"
	allowedPod := podLabel("allowed", "api", map[string]string{"role": "api"})
	allowedPod.Status.PodIP = "192.168.0.2"
	peerPods := []*v1.Pod{seedPod, allowedPod}
	peerNamespaces := map[string]*v1.Namespace{
		"destination": namespaceLabel("destination", map[string]string{"team": "destination"}),
		"allowed":     namespaceLabel("allowed", map[string]string{"team": "allowed"}),
	}
	np := netpol("destination", "combined-selectors", &metav1.LabelSelector{}, nil, nil, nil)
	logger := logrus.New().WithField("test", "combined-peer-selectors")

	// Rule A contributes seedPod to the policy-wide candidate list. Rule B
	// must still enforce both selectors from its single NetworkPolicyPeer.
	seedPeers := []v1net.NetworkPolicyPeer{
		peer(&metav1.LabelSelector{MatchLabels: map[string]string{"seed": "true"}}, nil),
	}
	combinedPeers := []v1net.NetworkPolicyPeer{
		peer(
			&metav1.LabelSelector{MatchLabels: map[string]string{"role": "api"}},
			&metav1.LabelSelector{MatchLabels: map[string]string{"team": "allowed"}},
		),
	}

	for _, direction := range []string{"ingress", "egress"} {
		t.Run(direction, func(t *testing.T) {
			seedResult := cont.resolveNetPolPeersAndPorts(
				direction, seedPeers, nil, peerPods, peerNamespaces, np, logger)
			assert.Equal(t, map[string]bool{"192.168.0.1": true}, seedResult.subnetMap)

			combinedResult := cont.resolveNetPolPeersAndPorts(
				direction, combinedPeers, nil, peerPods, peerNamespaces, np, logger)
			assert.Equal(t, map[string]bool{"192.168.0.2": true}, combinedResult.subnetMap)
		})
	}
}

func TestBuildLocalNetPolSubjRule(t *testing.T) {
	cont := getContWithEnabledLocalHpp()
	cont.run()
	defer cont.stop()

	testCases := []struct {
		name             string
		subj             *hppv1.HostprotSubj
		ruleName         string
		direction        string
		ethertype        string
		proto            string
		port             string
		ricName          string
		serviceRemoteIps []string
		expectedRule     hppv1.HostprotRule
	}{
		{
			name:      "ingress with RIC reference",
			subj:      &hppv1.HostprotSubj{},
			ruleName:  "rule1",
			direction: "ingress",
			ethertype: "ipv4",
			proto:     "tcp",
			port:      "80",
			ricName:   "abc123",
			expectedRule: hppv1.HostprotRule{
				Name:                "rule1",
				ConnTrack:           "reflexive",
				Direction:           "ingress",
				Ethertype:           "ipv4",
				Protocol:            "tcp",
				ToPort:              "unspecified",
				FromPort:            "80",
				RsRemoteIpContainer: "abc123",
			},
		},
		{
			name:             "egress service augment",
			subj:             &hppv1.HostprotSubj{},
			ruleName:         "service_tcp_443",
			direction:        "egress",
			ethertype:        "ipv4",
			proto:            "tcp",
			port:             "443",
			serviceRemoteIps: []string{"10.96.0.1"},
			expectedRule: hppv1.HostprotRule{
				Name:                     "service_tcp_443",
				ConnTrack:                "reflexive",
				Direction:                "egress",
				Ethertype:                "ipv4",
				Protocol:                 "tcp",
				FromPort:                 "443",
				ToPort:                   "unspecified",
				HostprotServiceRemoteIps: []string{"10.96.0.1"},
			},
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			cont.buildLocalNetPolSubjRule(tc.subj, tc.ruleName, tc.direction, tc.ethertype, tc.proto, tc.port, "", tc.ricName, tc.serviceRemoteIps)
			assert.Equal(t, tc.expectedRule, tc.subj.HostprotRule[0])
		})
	}
}

func TestBuildLocalNetPolSubjRules(t *testing.T) {
	cont := getContWithEnabledLocalHpp()
	cont.run()
	defer cont.stop()

	peers := []v1net.NetworkPolicyPeer{
		{
			PodSelector: &metav1.LabelSelector{
				MatchLabels: map[string]string{"app": "test-app"},
			},
		},
	}

	// Test with port specified
	subj := &hppv1.HostprotSubj{}
	cont.buildLocalNetPolSubjRules(subj, "ingress", &resolvedPeerPorts{
		entries: []resolvedPortEntry{{proto: "tcp", fromPort: "8080", ipsV4: []string{"192.168.0.1"}}},
	}, peers, "test-namespace", make(map[string]bool))

	expectedRicName := util.CreateHashFromNetPolPeers(peers, "test-namespace")
	assert.Equal(t, 1, len(subj.HostprotRule))
	assert.Equal(t, expectedRicName+"-ipv4__tcp-8080", subj.HostprotRule[0].Name)
	assert.Equal(t, "ingress", subj.HostprotRule[0].Direction)
	assert.Equal(t, "ipv4", subj.HostprotRule[0].Ethertype)
	assert.Equal(t, "tcp", subj.HostprotRule[0].Protocol)
	assert.Equal(t, "8080", subj.HostprotRule[0].FromPort)
	assert.NotEmpty(t, subj.HostprotRule[0].RsRemoteIpContainer)

	// Test with no port (unspecified)
	subj = &hppv1.HostprotSubj{}
	cont.buildLocalNetPolSubjRules(subj, "ingress", &resolvedPeerPorts{
		entries: []resolvedPortEntry{{ipsV4: []string{"192.168.0.1"}}},
	}, peers, "test-namespace", make(map[string]bool))

	assert.Equal(t, 1, len(subj.HostprotRule))
	assert.Equal(t, expectedRicName+"-ipv4__unspecified", subj.HostprotRule[0].Name)
	assert.Equal(t, "unspecified", subj.HostprotRule[0].Protocol)
	assert.Equal(t, "unspecified", subj.HostprotRule[0].FromPort)
	assert.NotEmpty(t, subj.HostprotRule[0].RsRemoteIpContainer)
}

func TestProtoPortKey(t *testing.T) {
	assert.Equal(t, "tcp-30000-30010", protoPortKey("tcp", "30000", "30010"))
	assert.Equal(t, "tcp-30000", protoPortKey("tcp", "30000", ""))
	assert.Equal(t, "tcp-30000-30000", protoPortKey("tcp", "30000", "30000"))
	assert.NotEqual(t, protoPortKey("tcp", "80", ""), protoPortKey("tcp", "80", "80"))
}

func TestBuildLocalNetPolSubjRulesDistinctPortRanges(t *testing.T) {
	cont := getContWithEnabledLocalHpp()
	cont.run()
	defer cont.stop()

	peers := []v1net.NetworkPolicyPeer{{
		PodSelector: &metav1.LabelSelector{
			MatchLabels: map[string]string{"app": "test-app"},
		},
	}}
	subj := &hppv1.HostprotSubj{}
	cont.buildLocalNetPolSubjRules(subj, "egress", &resolvedPeerPorts{
		entries: []resolvedPortEntry{
			{proto: "tcp", fromPort: "30000", toPort: "30010", ipsV4: []string{"192.168.0.1"}},
			{proto: "tcp", fromPort: "30000", toPort: "30020", ipsV4: []string{"192.168.0.2"}},
			{proto: "tcp", fromPort: "80", ipsV4: []string{"192.168.0.1"}},
			{proto: "tcp", fromPort: "80", toPort: "80", ipsV4: []string{"192.168.0.1"}},
		},
	}, peers, "test-namespace", make(map[string]bool))

	assert.Len(t, subj.HostprotRule, 4)
	assert.NotEqual(t, subj.HostprotRule[0].Name, subj.HostprotRule[1].Name)
	assert.Equal(t, "30010", subj.HostprotRule[0].ToPort)
	assert.Equal(t, "30020", subj.HostprotRule[1].ToPort)
	assert.NotEqual(t, subj.HostprotRule[2].Name, subj.HostprotRule[3].Name)
	assert.Equal(t, "unspecified", subj.HostprotRule[2].ToPort)
	assert.Equal(t, "80", subj.HostprotRule[3].ToPort)
	assert.Len(t, canonicalizeHppRules(subj.HostprotRule, cont.log.WithField("test", "distinct-port-ranges")), 4)
}

func TestBuildNetPolSubjRulesDistinctPortRanges(t *testing.T) {
	cont := getContWithEnabledLocalHpp()
	cont.config.HppOptimization = true
	cont.configuredPodNetworkIps.V4.AddRanges([]ipam.IpRange{{
		Start: net.ParseIP("192.168.0.0"),
		End:   net.ParseIP("192.168.0.255"),
	}})
	cont.run()
	defer cont.stop()

	subj := apicapi.NewHostprotSubj("uni/tn-test/pol-test", "egress")
	np := &v1net.NetworkPolicy{ObjectMeta: metav1.ObjectMeta{Name: "np-range"}}
	cont.buildNetPolSubjRules("0", subj, "egress", &resolvedPeerPorts{
		noPeers: true,
		entries: []resolvedPortEntry{
			{proto: "tcp", fromPort: "30000", toPort: "30010", ipsV4: []string{"192.168.0.1"}},
			{proto: "tcp", fromPort: "30000", toPort: "30020", ipsV4: []string{"192.168.0.2"}},
			{proto: "tcp", fromPort: "80", ipsV4: []string{"192.168.0.1"}},
			{proto: "tcp", fromPort: "80", toPort: "80", ipsV4: []string{"192.168.0.1"}},
		},
	}, np)

	assert.Len(t, subj["hostprotSubj"].Children, 4)
	assert.NotEqual(t, subj["hostprotSubj"].Children[0].GetDn(), subj["hostprotSubj"].Children[1].GetDn())
	assert.NotEqual(t, subj["hostprotSubj"].Children[2].GetDn(), subj["hostprotSubj"].Children[3].GetDn())
}

func TestUpdateServiceAugmentForServiceClusterIPs(t *testing.T) {
	tests := []struct {
		name       string
		clusterIP  string
		clusterIPs []string
		ingress    []v1.LoadBalancerIngress
		want       map[string]bool
	}{
		{"ipv4 primary", "10.96.0.10", []string{"10.96.0.10", "fd00::10"}, nil, map[string]bool{"10.96.0.10": true, "fd00::10": true}},
		{"ipv6 primary", "fd00::10", []string{"fd00::10", "10.96.0.10"}, nil, map[string]bool{"10.96.0.10": true, "fd00::10": true}},
		{"single stack", "10.96.0.10", []string{"10.96.0.10"}, nil, map[string]bool{"10.96.0.10": true}},
		{"legacy and load balancer", "10.96.0.10", nil, []v1.LoadBalancerIngress{{IP: "fd00::11"}}, map[string]bool{"10.96.0.10": true, "fd00::11": true}},
		{"headless", v1.ClusterIPNone, []string{v1.ClusterIPNone}, nil, nil},
		{"unassigned", "", nil, nil, nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			service := &v1.Service{
				Spec: v1.ServiceSpec{ClusterIP: tt.clusterIP, ClusterIPs: tt.clusterIPs},
				Status: v1.ServiceStatus{
					LoadBalancer: v1.LoadBalancerStatus{Ingress: tt.ingress},
				},
			}
			frontends := servicePolicyFrontendIPs(service)
			if tt.want == nil {
				assert.Empty(t, frontends)
				return
			}
			augments := make(map[string]*portServiceAugment)
			updateServiceAugment(augments, "tcp", "8080", frontends)
			if assert.Contains(t, augments, "tcp-8080") {
				assert.Equal(t, tt.want, augments["tcp-8080"].ipMap)
			}
		})
	}
}

func TestBuildDualStackServiceAugment(t *testing.T) {
	for _, mode := range []struct {
		name   string
		direct bool
		opt    bool
	}{
		{"apic", false, false},
		{"apic optimized", false, true},
		{"hpp direct", true, false},
	} {
		for _, tt := range []struct {
			name       string
			clusterIP  string
			clusterIPs []string
			want       map[string]string
			ingress    []v1.LoadBalancerIngress
		}{
			{"ipv4 primary", "10.96.0.10", []string{"10.96.0.10", "fd00::10"}, map[string]string{"ipv4": "10.96.0.10", "ipv6": "fd00::10"}, nil},
			{"ipv6 primary", "fd00::10", []string{"fd00::10", "10.96.0.10"}, map[string]string{"ipv4": "10.96.0.10", "ipv6": "fd00::10"}, nil},
			{"single stack", "10.96.0.10", []string{"10.96.0.10"}, map[string]string{"ipv4": "10.96.0.10"}, nil},
			{"ipv6 single stack", "fd00::10", []string{"fd00::10"}, map[string]string{"ipv6": "fd00::10"}, nil},
			{"legacy fallback", "10.96.0.10", []string{}, map[string]string{"ipv4": "10.96.0.10"}, nil},
			{"headless", v1.ClusterIPNone, []string{v1.ClusterIPNone}, map[string]string{}, nil},
			{"clusterip and load balancer", "10.96.0.10", []string{"10.96.0.10"}, map[string]string{"ipv4": "10.96.0.10", "ipv6": "fd00::11"}, []v1.LoadBalancerIngress{{IP: "fd00::11"}}},
			{"duplicate and hostname ingress", "10.96.0.10", []string{"10.96.0.10"}, map[string]string{"ipv4": "10.96.0.10", "ipv6": "fd00::11"}, []v1.LoadBalancerIngress{{IP: "10.96.0.10"}, {IP: "fd00::11"}, {IP: "fd00::11"}, {Hostname: "lb.example.com"}}},
		} {
			t.Run(fmt.Sprintf("%s/%s", mode.name, tt.name), func(t *testing.T) {
				config := NewConfig()
				config.EnableHppDirect = mode.direct
				config.HppOptimization = mode.opt
				cont := testControllerWithConfig(config)
				service := npservice("testns", "dual", tt.clusterIP, []v1.ServicePort{
					servicePort("http", v1.ProtocolTCP, 8080, 8080),
				})
				service.Spec.ClusterIPs = tt.clusterIPs
				if len(tt.ingress) > 0 {
					service.Spec.Type = v1.ServiceTypeLoadBalancer
					service.Status.LoadBalancer.Ingress = tt.ingress
				}
				assert.NoError(t, cont.serviceIndexer.Add(service))
				cont.targetPortIndex["TCP-num-8080"] = targetSourcesByService{"testns/dual": targetPortFromService}
				proto := v1.ProtocolTCP
				portNum := intstr.FromInt(8080)
				ports := map[string]*portRemoteSubnet{
					"TCP-num-8080": {
						port:      &v1net.NetworkPolicyPort{Protocol: &proto, Port: &portNum},
						subnetMap: map[string]bool{"0.0.0.0/0": true},
					},
				}
				logger := cont.log.WithField("test", t.Name())
				for _, endpointIP := range []string{"10.1.1.2", "fd01::2"} {
					slice := &discovery.EndpointSlice{
						ObjectMeta: metav1.ObjectMeta{
							Name: "dual-" + strings.ReplaceAll(endpointIP, ":", "-"), Namespace: "testns",
							Labels: map[string]string{discovery.LabelServiceName: "dual"},
						},
						Ports:     []discovery.EndpointPort{endpointSlicePort(v1.ProtocolTCP, 8080, "http")},
						Endpoints: []discovery.Endpoint{{Addresses: []string{endpointIP}}},
					}
					assert.NoError(t, cont.endpointSliceIndexer.Add(slice))
					cont.updateIpIndex(cont.endpointsIpIndex, nil, map[string]bool{endpointIP: true}, "testns/dual")
				}
				for _, bySubnet := range []bool{false, true} {
					t.Run(fmt.Sprintf("by-subnet-%t", bySubnet), func(t *testing.T) {
						if bySubnet {
							ports["TCP-num-8080"].subnetMap = map[string]bool{"10.1.1.2/32": true, "fd01::2/128": true}
						}
						if mode.direct {
							subj := &hppv1.HostprotSubj{}
							cont.buildServiceAugment(nil, subj, ports, logger)
							rules := canonicalizeHppRules(subj.HostprotRule, logger)
							if assert.Len(t, rules, len(tt.want)) {
								got := make(map[string]string)
								for _, rule := range rules {
									assert.Equal(t, "service_tcp_8080-"+rule.Ethertype, rule.Name)
									for _, address := range rule.HostprotServiceRemoteIps {
										ip := net.ParseIP(address)
										if assert.NotNil(t, ip) {
											assert.Equal(t, rule.Ethertype == "ipv4", ip.To4() != nil)
										}
									}
									if assert.Len(t, rule.HostprotServiceRemoteIps, 1) {
										got[rule.Ethertype] = rule.HostprotServiceRemoteIps[0]
									}
								}
								assert.Equal(t, tt.want, got)
							}
						} else {
							subj := apicapi.NewHostprotSubj("uni/tn-test/pol-test", "egress")
							cont.buildServiceAugment(subj, nil, ports, logger)
							rules := subj["hostprotSubj"].Children
							if assert.Len(t, rules, len(tt.want)) {
								got := make(map[string]string)
								for _, rule := range rules {
									children := rule["hostprotRule"].Children
									if assert.Len(t, children, 1) {
										got[rule.GetAttrStr("ethertype")] = children[0].GetAttrStr("addr")
									}
								}
								assert.Equal(t, tt.want, got)
							}
						}
					})
				}
			})
		}
	}
}

func TestBuildServiceAugment(t *testing.T) {
	cont := getContWithEnabledLocalHpp()

	logger := logrus.New().WithField("test", "getContWithEnabledLocalHpp")

	t.Run("NoPortRemoteSubnets", func(t *testing.T) {
		subj := apicapi.ApicObject{}
		localsubj := &hppv1.HostprotSubj{}
		portRemoteSubs := make(map[string]*portRemoteSubnet)

		cont.buildServiceAugment(subj, localsubj, portRemoteSubs, logger)

		assert.Empty(t, subj)
		assert.Empty(t, localsubj)
	})

	t.Run("WithPortRemoteSubnets", func(t *testing.T) {
		subj := apicapi.ApicObject{}
		localsubj := &hppv1.HostprotSubj{
			HostprotRule: []hppv1.HostprotRule{
				{
					Name: "rule1",
				},
			},
		}
		portRemoteSubs := map[string]*portRemoteSubnet{
			"port1": {
				port: &v1net.NetworkPolicyPort{
					Port: &intstr.IntOrString{
						Type:   intstr.String,
						StrVal: "8080",
					},
				},
				subnetMap: map[string]bool{
					"0.0.0.0/0": true,
				},
			},
		}

		portkey := portKey(portRemoteSubs["port1"].port)
		cont.targetPortIndex = make(map[string]targetSourcesByService)

		cont.targetPortIndex[portkey] = targetSourcesByService{}

		cont.buildServiceAugment(subj, localsubj, portRemoteSubs, logger)

		expected := &hppv1.HostprotSubj{
			HostprotRule: []hppv1.HostprotRule{
				{
					Name: "rule1",
				},
			},
		}

		assert.Empty(t, subj)
		assert.Equal(t, expected, localsubj)
	})

	// Two frontends resolve to 8080 on different slices. Only the frontend
	// whose backends declare the Pod port name "http" should be augmented.
	t.Run("NamedPortServiceAugmentNoMismatch", func(t *testing.T) {
		serviceKey := "testns/bleh-svc"
		svc := npservice("testns", "bleh-svc", "10.96.0.100",
			[]v1.ServicePort{
				servicePortNamed("p9090", v1.ProtocolTCP, 9090, "http"),
				servicePortNamed("p8080", v1.ProtocolTCP, 8080, "http-alt"),
			})
		assert.NoError(t, cont.serviceIndexer.Add(svc))

		cont.indexMutex.Lock()
		cont.namedPortServiceIndex[serviceKey] = namedPortServiceIndexEntry{
			ports: map[portNameProtocol]*namedPortServiceIndexPort{
				{"p9090", v1.ProtocolTCP}: {
					resolvedPortBySlice:    map[string]int{"slice1": 8080},
					sliceKeysByPodPortName: map[string]map[int]map[string]bool{"http": {8080: {"slice1": true}}},
				},
				{"p8080", v1.ProtocolTCP}: {
					resolvedPortBySlice:    map[string]int{"slice2": 8080},
					sliceKeysByPodPortName: map[string]map[int]map[string]bool{"http-alt": {8080: {"slice2": true}}},
				},
			},
		}
		cont.targetPortIndex["TCP-name-http"] = targetSourcesByService{serviceKey: targetPortFromSlice}
		cont.indexMutex.Unlock()

		portAugments := make(map[string]*portServiceAugment)
		proto := v1.ProtocolTCP
		prs := &portRemoteSubnet{
			port: &v1net.NetworkPolicyPort{
				Protocol: &proto,
				Port:     &intstr.IntOrString{Type: intstr.String, StrVal: "http"},
			},
			subnetMap: map[string]bool{"0.0.0.0/0": true},
		}

		cont.getServiceAugmentByPort(prs, portAugments, logger)

		_, has9090 := portAugments[protoPortKey("tcp", "9090", "")]
		assert.True(t, has9090, "service port 9090 (http) should be augmented")

		_, has8080 := portAugments[protoPortKey("tcp", "8080", "")]
		assert.False(t, has8080, "service port 8080 (http-alt) must NOT be augmented for NP named port 'http'")

		// Clean up
		cont.indexMutex.Lock()
		delete(cont.namedPortServiceIndex, serviceKey)
		delete(cont.targetPortIndex, "TCP-name-http")
		delete(cont.targetPortIndex, "TCP-num-9090")
		delete(cont.targetPortIndex, "TCP-num-8080")
		cont.indexMutex.Unlock()
	})
}

func TestDirectPodNamedPortCacheIncludesInitContainers(t *testing.T) {
	cont := newIngressLifecycleController(t, "legacy")
	pod := ingressLifecyclePod("testns", "router", "selected", 8080)
	always := v1.ContainerRestartPolicyAlways
	pod.Spec.InitContainers = []v1.Container{
		{
			Name: "setup", Ports: []v1.ContainerPort{{
				Name: "setup-http", ContainerPort: 8081, Protocol: v1.ProtocolTCP,
			}},
		},
		{
			Name: "sidecar", RestartPolicy: &always, Ports: []v1.ContainerPort{{
				Name: "sidecar-http", ContainerPort: 8082, Protocol: v1.ProtocolTCP,
			}},
		},
	}
	addIngressLifecyclePod(t, cont, pod)
	key := "testns/router"
	cont.updateCtrNmPortForPod(pod, key)

	for name, number := range map[string]int{"http": 8080, "setup-http": 8081, "sidecar-http": 8082} {
		assert.Equal(t, map[int][]string{number: {pod.Status.PodIP}},
			cont.getNamedPortIPMap(name), "named port %s", name)
	}

	namedPort := intstr.FromString("setup-http")
	np := netpol("testns", "named-egress", &metav1.LabelSelector{}, nil,
		[]v1net.NetworkPolicyEgressRule{{Ports: []v1net.NetworkPolicyPort{{Port: &namedPort}}}},
		[]v1net.PolicyType{v1net.PolicyTypeEgress})
	addIngressLifecyclePolicy(t, cont, np)
	renderIngressLifecycleQueue(t, cont, "testns/named-egress")

	// The informer removes the Pod from its index before dispatching deletion.
	assert.NoError(ingressLifecycleFatalT{t}, cont.podIndexer.Delete(pod))
	cont.deleteCtrNmPortForPod(pod, key)
	assert.Empty(t, cont.ctrPortNameCache)
	renderIngressLifecycleQueue(t, cont, "testns/named-egress")
}

// TestEgressNamedPortPerIPScoping validates that egress rules for named
// ports are scoped to the IPs of pods that resolve the named port to each
// specific port number.
func TestEgressNamedPortPerIPScoping(t *testing.T) {
	name := "kube_np_testns_np1"
	baseDn := makeNp(nil, nil, name).GetDn()
	np1SDnE := fmt.Sprintf("%s/subj-networkpolicy-egress", baseDn)

	// pod1 has named port "serve-80" → 80, IP 1.1.1.1
	// pod2 has named port "serve-81" → 81 (different name, should NOT appear)
	// Expected: one egress rule for port 80 scoped to pod1's IP (1.1.1.1)
	rule_1_0 := apicapi.NewHostprotRule(np1SDnE, "0_0-ipv4__np1")
	rule_1_0.SetAttr("direction", "egress")
	rule_1_0.SetAttr("ethertype", "ipv4")
	rule_1_0.SetAttr("protocol", "tcp")
	rule_1_0.SetAttr("fromPort", "80")
	rule_1_0.AddChild(apicapi.NewHostprotRemoteIp(rule_1_0.GetDn(), "1.1.1.1"))

	// Service augment: service1 has targetPort 80, all endpoints (1.1.1.1) covered
	rule_1_s := apicapi.NewHostprotRule(np1SDnE, "service_tcp_8080-ipv4")
	rule_1_s.SetAttr("direction", "egress")
	rule_1_s.SetAttr("ethertype", "ipv4")
	rule_1_s.SetAttr("protocol", "tcp")
	rule_1_s.SetAttr("fromPort", "8080")
	rule_1_s.AddChild(apicapi.NewHostprotRemoteIp(rule_1_s.GetDn(), "9.0.0.42"))

	var npTests = []npTest{
		{netpol("testns", "np1", &metav1.LabelSelector{},
			nil, []v1net.NetworkPolicyEgressRule{
				egressRule([]v1net.NetworkPolicyPort{
					{Protocol: func() *v1.Protocol { a := v1.ProtocolTCP; return &a }(),
						Port: &intstr.IntOrString{Type: intstr.String, StrVal: "serve-80"},
					},
				}, nil),
			}, allPolicyTypes),
			makeNp(nil, apicapi.ApicSlice{rule_1_0, rule_1_s}, name),
			&npTestAugment{
				[]*v1.Service{
					npservice("testns", "service1", "9.0.0.42",
						[]v1.ServicePort{
							servicePort("", v1.ProtocolTCP, 8080, 80),
						}),
				},
				[]*discovery.EndpointSlice{
					makeEpSlice("testns", "service1-eps",
						[]discovery.Endpoint{
							{
								Addresses: []string{"1.1.1.1"},
								TargetRef: &v1.ObjectReference{
									Kind:      "Pod",
									Namespace: "testns",
									Name:      "pod1",
								},
							},
						},
						[]discovery.EndpointPort{
							endpointSlicePort(v1.ProtocolTCP, 80, ""),
						}, "service1"),
				},
			}, "egress-named-port-per-ip-scoping"},
	}
	initCont := func() *testAciController {
		cont := testController()
		cont.config.AciPolicyTenant = "test-tenant"
		cont.config.NodeServiceIpPool = []ipam.IpRange{
			{Start: net.ParseIP("10.1.1.2"), End: net.ParseIP("10.1.1.3")},
		}
		cont.config.PodIpPool = []ipam.IpRange{
			{Start: net.ParseIP("10.1.1.2"), End: net.ParseIP("10.1.255.254")},
		}
		cont.AciController.initIpam()

		cont.fakeNamespaceSource.Add(namespaceLabel("testns",
			map[string]string{"test": "testv"}))
		return cont
	}

	ports1 := []v1.ContainerPort{
		{Name: "serve-80", ContainerPort: 80},
	}
	ports2 := []v1.ContainerPort{
		{Name: "serve-81", ContainerPort: 81},
	}

	for ix := range npTests {
		cont := initCont()
		cont.log.Info("Starting podsfirst ", npTests[ix].desc)
		// Register pods in fakePodSource (populates podIndexer via informer).
		pod1obj := &v1.Pod{
			Spec: v1.PodSpec{
				NodeName:   "test-node",
				Containers: []v1.Container{{Ports: ports1}},
			},
			ObjectMeta: metav1.ObjectMeta{
				Namespace: "testns", Name: "pod1",
				Labels: map[string]string{"l1": "v1"},
			},
			Status: v1.PodStatus{PodIP: "1.1.1.1"},
		}
		pod2obj := &v1.Pod{
			Spec: v1.PodSpec{
				NodeName:   "test-node",
				Containers: []v1.Container{{Ports: ports2}},
			},
			ObjectMeta: metav1.ObjectMeta{
				Namespace: "testns", Name: "pod2",
				Labels: map[string]string{"l1": "v2"},
			},
			Status: v1.PodStatus{PodIP: "2.2.2.2"},
		}
		cont.fakePodSource.Add(pod1obj)
		cont.fakePodSource.Add(pod2obj)
		addServices(cont, npTests[ix].augment)
		cont.run()
		cont.fakeNetworkPolicySource.Add(npTests[ix].netPol)
		checkNp(t, &npTests[ix], "podsfirst", cont)
		cont.stop()
	}
}

func getHppObj() *hppv1.HostprotPol {
	hpp := hppv1.HostprotPol{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "test-hostprot-pol",
			Namespace: "test-namespace",
		},
		Spec: hppv1.HostprotPolSpec{
			Name: "test-hostprot-pol",
			HostprotSubj: []hppv1.HostprotSubj{
				{
					Name: "test-subject",
				},
			},
		},
	}

	return &hpp
}

func TestCreateHostprotPol(t *testing.T) {
	cont := getContWithEnabledLocalHpp()
	cont.run()
	defer cont.stop()

	hpp := getHppObj()

	ret := cont.createHostprotPol(hpp, "test-namespace")
	assert.True(t, ret)

	cont.env.(*K8sEnvironment).hppClient = nil

	ret = cont.createHostprotPol(hpp, "test-namespace")
	assert.False(t, ret)
}

func TestUpdateHostprotPol(t *testing.T) {
	cont := getContWithEnabledLocalHpp()
	cont.run()
	defer cont.stop()

	hpp := getHppObj()

	ret := cont.createHostprotPol(hpp, "test-namespace")
	assert.True(t, ret)

	ret = cont.updateHostprotPol(hpp, "test-namespace")
	assert.True(t, ret)

	cont.env.(*K8sEnvironment).hppClient = nil

	ret = cont.updateHostprotPol(hpp, "test-namespace")
	assert.False(t, ret)
}

func TestHandleHppUpdateEquatesNilAndEmptyRules(t *testing.T) {
	const (
		ns      = "test-namespace"
		hppName = "test-shared-hpp"
	)
	t.Setenv("SYSTEM_NAMESPACE", ns)

	tests := []struct {
		name          string
		syncEnabled   bool
		actualOwners  []string
		desiredOwners []string
	}{
		{
			name:          "before checkpoint defers ownership-only update",
			actualOwners:  []string{"test-ns/np-a", "test-ns/np-b"},
			desiredOwners: []string{"test-ns/np-a"},
		},
		{
			name:          "before checkpoint treats full spec as unchanged",
			actualOwners:  []string{"test-ns/np-a", "test-ns/np-b"},
			desiredOwners: []string{"test-ns/np-a", "test-ns/np-b"},
		},
		{
			name:          "after checkpoint treats full spec as unchanged",
			syncEnabled:   true,
			actualOwners:  []string{"test-ns/np-a", "test-ns/np-b"},
			desiredOwners: []string{"test-ns/np-a", "test-ns/np-b"},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cont := getContWithEnabledLocalHpp()
			hppClient := cont.env.(*K8sEnvironment).hppClient.(*fake.Clientset)

			actual := &hppv1.HostprotPol{
				ObjectMeta: metav1.ObjectMeta{
					Name:      hppName,
					Namespace: ns,
				},
				Spec: hppv1.HostprotPolSpec{
					Name:            "test_shared_hpp",
					NetworkPolicies: tt.actualOwners,
					HostprotSubj: []hppv1.HostprotSubj{
						{
							Name:         "networkpolicy-ingress",
							HostprotRule: nil,
						},
						{
							Name: "networkpolicy-egress",
							HostprotRule: []hppv1.HostprotRule{
								{
									Name:      "allow-dns",
									Direction: "egress",
									Protocol:  "udp",
									FromPort:  "53",
								},
							},
						},
					},
				},
			}
			created, err := hppClient.AciV1().HostprotPols(ns).Create(
				context.TODO(), actual, metav1.CreateOptions{})
			assert.NoError(t, err)
			assert.NoError(t, cont.hppInformer.GetIndexer().Add(created))

			desired := actual.DeepCopy()
			desired.Spec.NetworkPolicies = tt.desiredOwners
			desired.Spec.HostprotSubj[0].HostprotRule = []hppv1.HostprotRule{}
			cont.hppDirRef[hppName] = hppDirReference{
				RefCount: uint(len(tt.desiredOwners)),
				Npkeys:   tt.desiredOwners,
				HppCr:    *desired,
			}
			cont.hppSyncEnabled.Store(tt.syncEnabled)

			hppClient.ClearActions()
			assert.False(t, cont.handleHppUpdate(hppName))
			assert.Empty(t, hppClient.Actions(),
				"semantic nil/empty equality must not issue an HPP API update")
			assert.Zero(t, cont.hppQueue.Len())
		})
	}
}

func TestHppDirectReconciliationBeforeCheckpoint(t *testing.T) {
	cont := getContWithEnabledLocalHpp()
	client := cont.env.(*K8sEnvironment).hppClient.(*fake.Clientset)
	hpp, ric := getHppObj(), getRemoteIPContainer()
	t.Setenv("SYSTEM_NAMESPACE", hpp.Namespace)

	cont.hppDirRef[hpp.Name] = hppDirReference{HppCr: *hpp}
	cont.remoteIpCache[ric.Name] = ric.Spec.HostprotRemoteIps

	// A missing CR can be created while the initial policy cache is building.
	assert.False(t, cont.handleHppUpdate(hpp.Name))
	assert.False(t, cont.handleRemIpContUpdate(ric.Name))
	if actions := client.Actions(); assert.Len(t, actions, 2) {
		assert.True(t, actions[0].Matches("create", "hostprotpols"))
		assert.True(t, actions[1].Matches("create", "hostprotremoteipcontainers"))
	}
	assert.NoError(t, cont.hppInformer.GetIndexer().Add(hpp))
	assert.NoError(t, cont.hppRemoteIpInformer.GetIndexer().Add(ric))

	// These CRs have no desired counterpart or later informer event.
	staleHpp, staleRic := hpp.DeepCopy(), ric.DeepCopy()
	staleHpp.Name += "-stale"
	staleRic.Name += "-stale"
	assert.NoError(t, client.Tracker().Add(staleHpp))
	assert.NoError(t, client.Tracker().Add(staleRic))
	assert.NoError(t, cont.hppInformer.GetIndexer().Add(staleHpp))
	assert.NoError(t, cont.hppRemoteIpInformer.GetIndexer().Add(staleRic))

	otherHpp, otherRic := hpp.DeepCopy(), ric.DeepCopy()
	otherHpp.Namespace, otherRic.Namespace = "another-namespace", "another-namespace"
	otherHpp.Name += "-other"
	otherRic.Name += "-other"
	assert.NoError(t, cont.hppInformer.GetIndexer().Add(otherHpp))
	assert.NoError(t, cont.hppRemoteIpInformer.GetIndexer().Add(otherRic))
	client.ClearActions()

	assert.False(t, cont.handleHppUpdate(hpp.Name))
	assert.False(t, cont.handleRemIpContUpdate(ric.Name))
	hppUpdate := hpp.DeepCopy()
	hppUpdate.Spec.HostprotSubj[0].Name = "updated-subject"
	cont.hppDirRef[hpp.Name] = hppDirReference{HppCr: *hppUpdate}
	cont.remoteIpCache[ric.Name] = []string{"192.168.52.7"}
	cont.queueHppUpdateByKey(hpp.Name)
	inFlightHpp, shuttingDown := cont.hppQueue.Get()
	assert.False(t, shuttingDown)
	assert.Equal(t, hpp.Name, inFlightHpp)
	assert.False(t, cont.handleHppUpdate(hpp.Name))
	assert.False(t, cont.handleRemIpContUpdate(ric.Name))
	assert.False(t, cont.handleHppUpdate(staleHpp.Name))
	assert.False(t, cont.handleRemIpContUpdate(staleRic.Name))
	assert.Empty(t, client.Actions(), "existing CRs must remain intact before the checkpoint")
	assert.Zero(t, cont.hppQueue.Len())
	assert.Zero(t, cont.remIpContQueue.Len())

	cont.enableHppSync()
	// The checkpoint event must leave another pass for a key already in flight.
	cont.hppQueue.Done(inFlightHpp)
	for _, tc := range []struct {
		queue   workqueue.RateLimitingInterface
		handler func(string) bool
		keys    []string
	}{
		{cont.hppQueue, cont.handleHppUpdate, []string{hpp.Name, staleHpp.Name}},
		{cont.remIpContQueue, cont.handleRemIpContUpdate, []string{ric.Name, staleRic.Name}},
	} {
		var keys []string
		for range tc.queue.Len() {
			key := getQueueItem(t, tc.queue).(string)
			keys = append(keys, key)
			assert.Zero(t, tc.queue.NumRequeues(key))
			assert.False(t, tc.handler(key))
		}
		assert.ElementsMatch(t, tc.keys, keys)
	}
	var actions []string
	for _, action := range client.Actions() {
		actions = append(actions, action.GetVerb()+" "+action.GetResource().Resource)
	}
	assert.ElementsMatch(t, []string{
		"update hostprotpols", "delete hostprotpols",
		"update hostprotremoteipcontainers", "delete hostprotremoteipcontainers",
	}, actions)

	cont.enableHppSync()
	assert.Zero(t, cont.hppQueue.Len())
	assert.Zero(t, cont.remIpContQueue.Len())
}

type networkPolicyStartupTestQueue struct {
	workqueue.RateLimitingInterface
	onAdd  func(interface{})
	onGet  func(interface{})
	onDone func(interface{})
}

func (q *networkPolicyStartupTestQueue) Add(item interface{}) {
	q.RateLimitingInterface.Add(item)
	if q.onAdd != nil {
		q.onAdd(item)
	}
}

func (q *networkPolicyStartupTestQueue) Get() (interface{}, bool) {
	item, shutdown := q.RateLimitingInterface.Get()
	if !shutdown && q.onGet != nil {
		q.onGet(item)
	}
	return item, shutdown
}

func (q *networkPolicyStartupTestQueue) Done(item interface{}) {
	if q.onDone != nil {
		q.onDone(item)
	}
	q.RateLimitingInterface.Done(item)
}

func TestNetworkPolicyStartupPreservesServicePermits(t *testing.T) {
	const (
		hppNamespace = "kube-system"
		policyKey    = "testns/allow-web"
		serviceKey   = "testns/web"
		frontendIP   = "10.96.0.1"
		backendPort  = 8080
	)
	t.Setenv("SYSTEM_NAMESPACE", hppNamespace)

	backend := ingressLifecyclePod("testns", "backend", "web", backendPort)
	service := npservice("testns", "web", frontendIP, []v1.ServicePort{
		servicePortNamed("public", v1.ProtocolTCP, 18080, "http"),
	})
	service.Spec.Type = v1.ServiceTypeClusterIP
	slice := servicePolicyTestSlice("web-1", "web", "public", backend.Name, backend.Status.PodIP, v1.ProtocolTCP, backendPort)
	slice.Endpoints[0].TargetRef = nil
	protocol, portName := v1.ProtocolTCP, intstr.FromString("http")
	policy := netpol("testns", "allow-web", &metav1.LabelSelector{}, nil, []v1net.NetworkPolicyEgressRule{{
		Ports: []v1net.NetworkPolicyPort{{Protocol: &protocol, Port: &portName}},
	}}, []v1net.PolicyType{v1net.PolicyTypeEgress})

	// Render a complete HPP to represent the policy retained across a restart.
	previous := newServicePolicyTestController(t, "direct")
	addIngressLifecyclePod(t, previous, backend)
	previous.updateCtrNmPortForPod(backend, "testns/backend")
	addServicePolicyTestService(t, previous, service)
	publishServicePolicyTestSlice(t, previous, slice)
	addIngressLifecyclePolicy(t, previous, policy)
	renderIngressLifecycleQueue(t, previous, "testns/allow-web")
	assert.Equal(ingressLifecycleFatalT{t}, []string{"tcp/18080/" + frontendIP}, servicePolicyTestFrontendPorts(t, previous, policy))
	hash, err := util.CreateCanonicalHashFromNetPol(policy)
	assert.NoError(ingressLifecycleFatalT{t}, err)
	hppName := strings.ReplaceAll(previous.aciNameForKey("np", hash), "_", "-")
	oldHpp := previous.hppDirRef[hppName].HppCr
	ricName := util.CreateHashFromNetPolPeersWithNamedPort(nil, policy.Namespace, "tcp", "http", "8080") + "-ipv4"
	assert.Equal(ingressLifecycleFatalT{t}, []string{backend.Status.PodIP}, previous.remoteIpCache[ricName])
	oldRic := &hppv1.HostprotRemoteIpContainer{
		ObjectMeta: metav1.ObjectMeta{Namespace: hppNamespace, Name: ricName},
		Spec:       hppv1.HostprotRemoteIpContainerSpec{HostprotRemoteIps: []string{backend.Status.PodIP}},
	}
	previous.createStaticNetPolCrs()
	retained := []runtime.Object{oldRic}
	for _, ref := range previous.hppDirRef {
		retained = append(retained, ref.HppCr.DeepCopy())
	}

	for _, tc := range []struct {
		name       string
		mode       string
		newPort    int32
		wantUpdate bool
	}{
		{name: "normal HPP", mode: "legacy", newPort: 18080},
		{name: "HPP optimised", mode: "optimized", newPort: 18080},
		{name: "HPP Direct unchanged", mode: "direct", newPort: 18080},
		{name: "HPP Direct frontend change", mode: "direct", newPort: 18081, wantUpdate: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cont := newServicePolicyTestController(t, tc.mode)
			env := cont.env.(*K8sEnvironment)
			cont.config.DisablePeriodicSnatGlobalInfoSync = true
			cont.fakeNamespaceSource.Add(namespaceLabel("testns", nil))
			cont.fakePodSource.Add(backend.DeepCopy())
			cont.fakeServiceSource.Add(service.DeepCopy())
			cont.fakeEndpointSliceSource.Add(slice.DeepCopy())
			cont.fakeNetworkPolicySource.Add(policy.DeepCopy())
			client := fake.NewSimpleClientset(retained...)
			if cont.config.EnableHppDirect {
				env.hppClient = client
				cont.initHppInformerFromClient(client)
				cont.initHppRemoteIpInformerFromClient(client)
			}

			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			var policyCheckpoints atomic.Int32
			var policyRerendered atomic.Bool
			firstRenderDone, completeFirstRender := make(chan struct{}), make(chan struct{})
			firstPolicyCheckpoint, secondPolicyCheckpoint := make(chan struct{}), make(chan struct{})
			releaseRerender := make(chan struct{})
			policyRenders := 0
			cont.netPolQueue = &networkPolicyStartupTestQueue{
				RateLimitingInterface: cont.netPolQueue,
				onAdd: func(item interface{}) {
					if _, checkpoint := item.(chan struct{}); !checkpoint {
						return
					}
					switch policyCheckpoints.Add(1) {
					case 1:
						close(firstPolicyCheckpoint)
					case 2:
						close(secondPolicyCheckpoint)
					}
				},
				onGet: func(item interface{}) {
					if item == policyKey && policyRenders == 1 {
						select {
						case <-releaseRerender:
						case <-ctx.Done():
						}
					}
				},
				onDone: func(item interface{}) {
					if item != policyKey {
						return
					}
					policyRenders++
					if policyRenders > 1 {
						policyRerendered.Store(true)
						return
					}
					// Keep the key in flight after its first render. Once the
					// slice requeues it, Done will move it behind the marker.
					close(firstRenderDone)
					select {
					case <-completeFirstRender:
					case <-ctx.Done():
					}
				},
			}
			var hppCheckpointGates, ricCheckpointGates []bool
			if cont.config.EnableHppDirect {
				recordCheckpoints := func(queue workqueue.RateLimitingInterface, gates *[]bool) workqueue.RateLimitingInterface {
					return &networkPolicyStartupTestQueue{
						RateLimitingInterface: queue,
						onAdd: func(item interface{}) {
							if _, checkpoint := item.(chan struct{}); checkpoint {
								*gates = append(*gates, cont.hppSyncEnabled.Load())
							}
						},
					}
				}
				cont.hppQueue = recordCheckpoints(cont.hppQueue, &hppCheckpointGates)
				cont.remIpContQueue = recordCheckpoints(cont.remIpContQueue, &ricCheckpointGates)
			}
			sliceRead, releaseSlice := make(chan struct{}), make(chan struct{})
			cont.endpointSliceIndexer = &servicePolicyTestIndexer{
				Indexer: cont.endpointSliceIndexer,
				afterRead: func() {
					close(sliceRead)
					select {
					case <-releaseSlice:
					case <-ctx.Done():
					}
				},
			}

			wait := func(done <-chan struct{}, what string) {
				t.Helper()
				select {
				case <-done:
				case <-ctx.Done():
					t.Fatalf("timed out waiting for %s", what)
				}
			}
			started := make(chan struct{})
			go func() {
				cont.Run(ctx.Done())
				close(started)
			}()
			wait(sliceRead, "the initial EndpointSlice reconciliation")
			wait(firstRenderDone, "a policy render before EndpointSlice reconciliation")
			wait(started, "controller startup")
			if cont.config.EnableHppDirect {
				cont.hppMutex.Lock()
				partial := cont.hppDirRef[hppName]
				cont.hppMutex.Unlock()
				assert.Equal(t, hppName, partial.HppCr.Name)
				for _, subject := range partial.HppCr.Spec.HostprotSubj {
					for _, rule := range subject.HostprotRule {
						assert.Empty(t, rule.HostprotServiceRemoteIps)
					}
				}
				assert.False(t, cont.hppSyncEnabled.Load(), "a partial desired HPP must stay unpublished")
				// The existing HPP and the key from the partial render are both
				// visible to the active workers before the startup checkpoint.
				wait(queueCheckpoint(cont.hppQueue), "the HPP worker to handle the partial render")
				wait(queueCheckpoint(cont.remIpContQueue), "the RIC worker to handle its startup batch")
				assert.Zero(t, cont.hppQueue.NumRequeues(hppName), "the checkpoint wakes deferred HPP work")
				assert.Zero(t, cont.remIpContQueue.NumRequeues(ricName), "the checkpoint wakes deferred RIC work")
				for _, action := range client.Actions() {
					switch action.GetVerb() {
					case "update", "delete":
						t.Errorf("reconciled an existing CR before the checkpoint: %s %s",
							action.GetVerb(), action.GetResource().Resource)
					}
				}
			} else {
				assert.Empty(t, servicePolicyTestFrontendPorts(t, cont, policy))
			}

			// These fake CRD queues participate in the APIC hook but carry no
			// configuration here. Exercise the same APIC checkpoint in all modes.
			for _, queue := range []workqueue.RateLimitingInterface{cont.qosQueue, cont.netflowQueue, cont.erspanQueue} {
				go cont.processReconcileQueue(queue, nil, ctx.Done())
			}
			fullSyncDone := make(chan struct{})
			go func() {
				cont.apicConn.FullSyncHook()
				close(fullSyncDone)
			}()
			if tc.wantUpdate {
				assert.True(ingressLifecycleFatalT{t}, cache.WaitForCacheSync(ctx.Done(), cont.serviceInformer.HasSynced))
				original, found, err := cont.serviceIndexer.GetByKey(serviceKey)
				assert.NoError(ingressLifecycleFatalT{t}, err)
				assert.True(ingressLifecycleFatalT{t}, found)
				updated := original.(*v1.Service).DeepCopy()
				updated.Spec.Ports[0].Port = tc.newPort
				assert.NoError(ingressLifecycleFatalT{t}, cont.serviceIndexer.Update(updated))
				cont.serviceUpdated(original, updated)
			}
			close(releaseSlice)
			wait(firstPolicyCheckpoint, "a NetworkPolicy checkpoint after EndpointSlice reconciliation")
			close(completeFirstRender)
			select {
			case <-secondPolicyCheckpoint:
			case <-fullSyncDone:
				t.Fatal("APIC full sync passed the pending policy rerender")
			case <-ctx.Done():
				t.Fatal("the pending policy rerender did not enter a second checkpoint")
			}
			if cont.config.EnableHppDirect {
				assert.False(t, cont.hppSyncEnabled.Load(), "the pending rerender must keep existing CRs gated")
			}
			close(releaseRerender)

			wantPermit := fmt.Sprintf("tcp/%d/%s", tc.newPort, frontendIP)
			if !cont.config.EnableHppDirect {
				wait(fullSyncDone, "the APIC full sync checkpoint")
				assert.True(t, policyRerendered.Load(), "APIC must wait for the render requested by the slice worker")
				assert.Equal(t, []string{wantPermit}, servicePolicyTestFrontendPorts(t, cont, policy))
				return
			}
			wait(fullSyncDone, "the APIC full sync checkpoint")
			assert.Equal(t, []bool{false, true}, hppCheckpointGates, "APIC must queue its HPP marker after the gate opens")
			assert.Equal(t, []bool{false, true}, ricCheckpointGates, "APIC must queue its RIC marker after the gate opens")
			if tc.wantUpdate {
				tu.WaitFor(t, "the deferred HPP update", 5*time.Second, func(bool) (bool, error) {
					for _, action := range client.Actions() {
						if action.Matches("update", "hostprotpols") {
							return true, nil
						}
					}
					return false, nil
				})
			}
			wait(queueCheckpoint(cont.hppQueue), "the HPP worker to process the completed render")
			wait(queueCheckpoint(cont.remIpContQueue), "the RIC worker to process the completed render")
			wantSpec := oldHpp.DeepCopy().Spec
			for i, rule := range wantSpec.HostprotSubj[0].HostprotRule {
				if len(rule.HostprotServiceRemoteIps) != 0 {
					wantSpec.HostprotSubj[0].HostprotRule[i].Name = fmt.Sprintf("service_tcp_%d-ipv4", tc.newPort)
					wantSpec.HostprotSubj[0].HostprotRule[i].FromPort = fmt.Sprint(tc.newPort)
				}
			}
			sawUpdate := false
			for _, action := range client.Actions() {
				switch action.GetVerb() {
				case "update":
					if assert.Equal(t, "hostprotpols", action.GetResource().Resource, "the direct Pod destination has not changed") {
						updated := action.(clienttesting.UpdateAction).GetObject().(*hppv1.HostprotPol)
						assert.Equal(t, wantSpec, updated.Spec)
						sawUpdate = true
					}
				case "create", "delete":
					t.Errorf("unexpected HPP Direct write during restart: %s %s", action.GetVerb(), action.GetResource().Resource)
				}
			}
			assert.Equal(t, tc.wantUpdate, sawUpdate)

			actual, err := client.AciV1().HostprotPols(hppNamespace).Get(ctx, hppName, metav1.GetOptions{})
			assert.NoError(ingressLifecycleFatalT{t}, err)
			assert.Equal(t, wantSpec, actual.Spec, "preserve the direct Pod permit alongside the Service permit")
		})
	}
}

func TestDeleteHostprotPol(t *testing.T) {
	cont := getContWithEnabledLocalHpp()
	cont.run()
	defer cont.stop()

	hpp := getHppObj()

	ret := cont.createHostprotPol(hpp, "test-namespace")
	assert.True(t, ret)

	ret = cont.deleteHostprotPol(hpp.Name, "test-namespace")
	assert.True(t, ret)

	cont.env.(*K8sEnvironment).hppClient = nil

	ret = cont.deleteHostprotPol(hpp.Name, "test-namespace")
	assert.False(t, ret)
}

func TestGetHostprotPol(t *testing.T) {
	cont := getContWithEnabledLocalHpp()
	cont.run()
	defer cont.stop()

	hpp := getHppObj()

	ret := cont.createHostprotPol(hpp, "test-namespace")
	assert.True(t, ret)

	// Manually add to informer cache to simulate watch event delivery
	cont.hppInformer.GetIndexer().Add(hpp)

	retHpp, err := cont.getHostprotPol(hpp.Name, "test-namespace")
	assert.NoError(t, err)
	assert.Equal(t, *hpp, *retHpp)

	cont.hppInformer.GetIndexer().Delete(hpp)

	retHpp, err = cont.getHostprotPol(hpp.Name, "test-namespace")
	assert.Error(t, err)
	assert.Nil(t, retHpp)
}

func getRemoteIPContainer() *hppv1.HostprotRemoteIpContainer {
	remoteIpContainer := &hppv1.HostprotRemoteIpContainer{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "test-remote-ip-container",
			Namespace: "test-namespace",
		},
		Spec: hppv1.HostprotRemoteIpContainerSpec{
			HostprotRemoteIps: []string{"192.168.52.5"},
		},
	}

	return remoteIpContainer
}

func TestGetHostprotRemoteIpContainer(t *testing.T) {
	cont := getContWithEnabledLocalHpp()
	cont.run()
	defer cont.stop()

	remoteIpContainer := getRemoteIPContainer()

	ret := cont.createHostprotRemoteIpContainer(remoteIpContainer, "test-namespace")
	assert.True(t, ret)

	// Manually add to informer cache to simulate watch event delivery
	cont.hppRemoteIpInformer.GetIndexer().Add(remoteIpContainer)

	retRemoteIpContainer, err := cont.getHostprotRemoteIpContainer(remoteIpContainer.Name, "test-namespace")
	assert.NoError(t, err)
	assert.Equal(t, remoteIpContainer, retRemoteIpContainer)

	cont.hppRemoteIpInformer.GetIndexer().Delete(remoteIpContainer)

	retRemoteIpContainer, err = cont.getHostprotRemoteIpContainer(remoteIpContainer.Name, "test-namespace")
	assert.Error(t, err)
	assert.Nil(t, retRemoteIpContainer)
}

func TestCreateHostprotRemoteIpContainer(t *testing.T) {
	cont := getContWithEnabledLocalHpp()
	cont.run()
	defer cont.stop()

	remoteIpContainer := getRemoteIPContainer()

	ret := cont.createHostprotRemoteIpContainer(remoteIpContainer, "test-namespace")
	assert.True(t, ret)

	cont.env.(*K8sEnvironment).hppClient = nil

	ret = cont.createHostprotRemoteIpContainer(remoteIpContainer, "test-namespace")
	assert.False(t, ret)
}

func TestUpdateHostprotRemoteIpContainer(t *testing.T) {
	cont := getContWithEnabledLocalHpp()
	cont.run()
	defer cont.stop()

	remoteIpContainer := getRemoteIPContainer()

	ret := cont.createHostprotRemoteIpContainer(remoteIpContainer, "test-namespace")
	assert.True(t, ret)

	remoteIpContainer.Spec.HostprotRemoteIps[0] = "192.168.52.7"

	ret = cont.updateHostprotRemoteIpContainer(remoteIpContainer, "test-namespace")
	assert.True(t, ret)

	cont.env.(*K8sEnvironment).hppClient = nil

	ret = cont.updateHostprotRemoteIpContainer(remoteIpContainer, "test-namespace")
	assert.False(t, ret)
}

func TestDeleteHostprotRemoteIpContainer(t *testing.T) {
	cont := getContWithEnabledLocalHpp()
	cont.run()
	defer cont.stop()

	remoteIpContainer := getRemoteIPContainer()

	ret := cont.createHostprotRemoteIpContainer(remoteIpContainer, "test-namespace")
	assert.True(t, ret)

	ret = cont.deleteHostprotRemoteIpContainer(remoteIpContainer.Name, "test-namespace")
	assert.True(t, ret)

	cont.env.(*K8sEnvironment).hppClient = nil

	ret = cont.deleteHostprotRemoteIpContainer(remoteIpContainer.Name, "test-namespace")
	assert.False(t, ret)
}

func TestHandleRemIpContUpdate(t *testing.T) {
	cont := getContWithEnabledLocalHpp()
	cont.run()
	defer cont.stop()

	cont.remoteIpCache["test-ric-hash"] = []string{"192.168.10.5"}

	requeue := cont.handleRemIpContUpdate("test-ric-hash")

	assert.False(t, requeue)
}

// TestUpdateDeleteNodeIpsHostprotRemoteIpContainer is disabled because
// "nodeips" CRs are no longer required.
// func TestUpdateDeleteNodeIpsHostprotRemoteIpContainer(t *testing.T) {
// 	cont := getContWithEnabledLocalHpp()
// 	cont.run()
// 	defer cont.stop()
//
// 	nodeIps := map[string]bool{
// 		"192.168.10.45": true,
// 	}
//
// 	os.Setenv("SYSTEM_NAMESPACE", "kube-system")
//
// 	cont.updateNodeIpsHostprotRemoteIpContainer(nodeIps)
//
// 	remoteIpContainer, err := cont.getHostprotRemoteIpContainer("nodeips", "kube-system")
//
// 	assert.NoError(t, err)
// 	assert.Equal(t, "nodeips", remoteIpContainer.Name)
// 	assert.Equal(t, "kube-system", remoteIpContainer.Namespace)
// 	assert.Equal(t, 1, len(remoteIpContainer.Spec.HostprotRemoteIps))
// 	assert.Equal(t, "192.168.10.45", remoteIpContainer.Spec.HostprotRemoteIps[0])
//
// 	nodeIps = map[string]bool{
// 		"192.168.10.45": true,
// 		"192.168.10.77": true,
// 	}
//
// 	cont.updateNodeIpsHostprotRemoteIpContainer(nodeIps)
//
// 	remoteIpContainer, err = cont.getHostprotRemoteIpContainer("nodeips", "kube-system")
//
// 	assert.NoError(t, err)
// 	assert.Equal(t, "192.168.10.45", remoteIpContainer.Spec.HostprotRemoteIps[0])
// 	assert.Equal(t, "192.168.10.77", remoteIpContainer.Spec.HostprotRemoteIps[1])
// 	assert.Equal(t, 2, len(remoteIpContainer.Spec.HostprotRemoteIps))
//
// 	nodeIps = map[string]bool{
// 		"192.168.10.45": true,
// 	}
//
// 	cont.deleteNodeIpsHostprotRemoteIpContainer(nodeIps)
//
// 	remoteIpContainer, err = cont.getHostprotRemoteIpContainer("nodeips", "kube-system")
//
// 	assert.NoError(t, err)
// 	assert.Equal(t, "192.168.10.77", remoteIpContainer.Spec.HostprotRemoteIps[0])
// 	assert.Equal(t, 1, len(remoteIpContainer.Spec.HostprotRemoteIps))
//
// 	nodeIps = map[string]bool{
// 		"192.168.10.77": true,
// 	}
//
// 	cont.deleteNodeIpsHostprotRemoteIpContainer(nodeIps)
//
// 	_, err = cont.getHostprotRemoteIpContainer("nodeips", "kube-system")
//
// 	assert.Error(t, err)
// }

func TestUpdateClearNodeHostprotRemoteIpContainer(t *testing.T) {
	cont := getContWithEnabledLocalHpp()
	cont.run()
	defer cont.stop()
	cont.enableHppSync() // The unit-test APIC has no FullSyncHook to open the gate.

	nodeIps := map[string]bool{
		"192.168.10.45": true,
	}

	os.Setenv("SYSTEM_NAMESPACE", "kube-system")

	cont.updateNodeHostprotRemoteIpContainer("test-node", nodeIps)

	// updateNodeHostprotRemoteIpContainer only enqueues the update; the CR
	// is created asynchronously by the remIpContQueue reconciler and then
	// observed back via the informer watch, so poll for it.
	var remoteIpContainer *hppv1.HostprotRemoteIpContainer
	tu.WaitFor(t, "create test-node RIC", 2*time.Second,
		func(last bool) (bool, error) {
			var err error
			remoteIpContainer, err = cont.getHostprotRemoteIpContainer("test-node", "kube-system")
			return err == nil, nil
		})
	if !assert.NotNil(t, remoteIpContainer) {
		return
	}
	assert.Equal(t, "test-node", remoteIpContainer.Name)
	assert.Equal(t, "kube-system", remoteIpContainer.Namespace)
	assert.Equal(t, 1, len(remoteIpContainer.Spec.HostprotRemoteIps))
	assert.Equal(t, "192.168.10.45", remoteIpContainer.Spec.HostprotRemoteIps[0])

	nodeIps = map[string]bool{
		"192.168.10.105": true,
	}

	cont.updateNodeHostprotRemoteIpContainer("test-node", nodeIps)

	tu.WaitFor(t, "update test-node RIC", 2*time.Second,
		func(last bool) (bool, error) {
			var err error
			remoteIpContainer, err = cont.getHostprotRemoteIpContainer("test-node", "kube-system")
			if err != nil {
				return false, nil
			}
			return len(remoteIpContainer.Spec.HostprotRemoteIps) == 1 &&
				remoteIpContainer.Spec.HostprotRemoteIps[0] == "192.168.10.105", nil
		})
	assert.Equal(t, "test-node", remoteIpContainer.Name)
	assert.Equal(t, "kube-system", remoteIpContainer.Namespace)
	assert.Equal(t, 1, len(remoteIpContainer.Spec.HostprotRemoteIps))
	assert.Equal(t, "192.168.10.105", remoteIpContainer.Spec.HostprotRemoteIps[0])

	// Clear IPs — CR should still exist but with empty IPs
	cont.clearNodeHostprotRemoteIps("test-node")

	tu.WaitFor(t, "clear test-node RIC ips", 2*time.Second,
		func(last bool) (bool, error) {
			var err error
			remoteIpContainer, err = cont.getHostprotRemoteIpContainer("test-node", "kube-system")
			if err != nil {
				return false, nil
			}
			return len(remoteIpContainer.Spec.HostprotRemoteIps) == 0, nil
		})
	assert.Equal(t, 0, len(remoteIpContainer.Spec.HostprotRemoteIps))
}

func TestCreateNodeHostProtPol(t *testing.T) {
	cont := getContWithEnabledLocalHpp()
	cont.run()
	defer cont.stop()
	cont.enableHppSync() // The unit-test APIC has no FullSyncHook to open the gate.

	os.Setenv("SYSTEM_NAMESPACE", "kube-system")

	name := "ten_test_node"
	hppName := "ten-test-node"
	nodeName := "test-node"
	ns := os.Getenv("SYSTEM_NAMESPACE")

	hpp := &hppv1.HostprotPol{
		ObjectMeta: metav1.ObjectMeta{
			Name:      hppName,
			Namespace: ns,
		},
		Spec: hppv1.HostprotPolSpec{
			Name:            name,
			NetworkPolicies: []string{name},
			HostprotSubj:    []hppv1.HostprotSubj{},
		},
	}

	nodeIps := map[string]bool{
		"192.168.10.105": true,
	}

	ret := cont.createHostprotPol(hpp, ns)
	assert.True(t, ret)

	// Populate informer cache so createNodeHostProtPol finds the HPP
	cont.hppInformer.GetIndexer().Add(hpp)

	cont.createNodeHostProtPol(name, nodeName, nodeIps)

	// createNodeHostProtPol only enqueues the RIC and HPP updates; the CRs
	// are created/updated asynchronously by the remIpContQueue/hppQueue
	// reconcilers and then observed back via the informer watch, so poll
	// for them, refreshing the informer cache from the fake client each
	// iteration (as the fake client has no watch wiring to the informer).
	hppcl := cont.env.(*K8sEnvironment).hppClient
	var remoteIpContainer *hppv1.HostprotRemoteIpContainer
	tu.WaitFor(t, "create test-node RIC", 2*time.Second,
		func(last bool) (bool, error) {
			var err error
			remoteIpContainer, err = cont.getHostprotRemoteIpContainer(nodeName, ns)
			return err == nil, nil
		})
	if !assert.NotNil(t, remoteIpContainer) {
		return
	}
	assert.Equal(t, nodeName, remoteIpContainer.Name)
	assert.Equal(t, ns, remoteIpContainer.Namespace)
	assert.Equal(t, 1, len(remoteIpContainer.Spec.HostprotRemoteIps))
	assert.Equal(t, "192.168.10.105", remoteIpContainer.Spec.HostprotRemoteIps[0])

	tu.WaitFor(t, "update test-node HPP with local-node subject", 2*time.Second,
		func(last bool) (bool, error) {
			updatedHpp, geterr := hppcl.AciV1().HostprotPols(ns).Get(context.TODO(), hppName, metav1.GetOptions{})
			if geterr != nil {
				return false, nil
			}
			cont.hppInformer.GetIndexer().Update(updatedHpp)
			var geterr2 error
			hpp, geterr2 = cont.getHostprotPol(hppName, ns)
			return geterr2 == nil && len(hpp.Spec.HostprotSubj) == 1, nil
		})
	assert.Equal(t, 1, len(hpp.Spec.HostprotSubj))
	assert.Equal(t, 2, len(hpp.Spec.HostprotSubj[0].HostprotRule))

	cont.createNodeHostProtPol(name, nodeName, map[string]bool{})

	// createNodeHostProtPol with no IPs calls clearNodeHostprotRemoteIps,
	// which empties the RIC's IPs but keeps the CR (matching
	// TestUpdateClearNodeHostprotRemoteIpContainer's documented behavior),
	// and clears the HPP's local-node subject.
	tu.WaitFor(t, "clear test-node RIC ips", 2*time.Second,
		func(last bool) (bool, error) {
			var err error
			remoteIpContainer, err = cont.getHostprotRemoteIpContainer(nodeName, ns)
			if err != nil {
				return false, nil
			}
			return len(remoteIpContainer.Spec.HostprotRemoteIps) == 0, nil
		})
	assert.Equal(t, 0, len(remoteIpContainer.Spec.HostprotRemoteIps))

	tu.WaitFor(t, "clear test-node HPP local-node subject", 2*time.Second,
		func(last bool) (bool, error) {
			updatedHpp, geterr := hppcl.AciV1().HostprotPols(ns).Get(context.TODO(), hppName, metav1.GetOptions{})
			if geterr != nil {
				return false, nil
			}
			cont.hppInformer.GetIndexer().Update(updatedHpp)
			var geterr2 error
			hpp, geterr2 = cont.getHostprotPol(hppName, ns)
			return geterr2 == nil && len(hpp.Spec.HostprotSubj) == 0, nil
		})
	assert.Equal(t, 0, len(hpp.Spec.HostprotSubj))
}

func TestHandleNetPolUpdate(t *testing.T) {
	cont := getContWithEnabledLocalHpp()
	cont.run()
	defer cont.stop()

	os.Setenv("SYSTEM_NAMESPACE", "test-namespace")

	np := &v1net.NetworkPolicy{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "test-network-policy",
			Namespace: "test-namespace",
		},
		Spec: v1net.NetworkPolicySpec{
			PolicyTypes: allPolicyTypes,
			PodSelector: metav1.LabelSelector{
				MatchLabels: map[string]string{
					"app": "test-app",
				},
			},
			Ingress: []v1net.NetworkPolicyIngressRule{
				{
					Ports: []v1net.NetworkPolicyPort{
						{
							Port: &intstr.IntOrString{
								Type:   intstr.Int,
								IntVal: 8080,
							},
						},
					},
				},
			},
			Egress: []v1net.NetworkPolicyEgressRule{
				{
					Ports: []v1net.NetworkPolicyPort{
						{
							Port: &intstr.IntOrString{
								Type:   intstr.Int,
								IntVal: 8080,
							},
						},
					},
				},
			},
		},
	}

	cont.handleNetPolUpdate(np)
	hash, _ := util.CreateCanonicalHashFromNetPol(np)
	labelKey := cont.aciNameForKey("np", hash)
	hppName := strings.ReplaceAll(labelKey, "_", "-")

	// handleNetPolUpdate only enqueues the HPP update; the CR is created
	// asynchronously by the hppQueue reconciler and then observed back via
	// the informer watch, so poll for it, refreshing the informer cache
	// from the fake client each iteration (as the fake client has no watch
	// wiring to the informer).
	hppcl := cont.env.(*K8sEnvironment).hppClient
	var hpp *hppv1.HostprotPol
	var err error
	tu.WaitFor(t, "create HPP from network policy", 2*time.Second,
		func(last bool) (bool, error) {
			updatedHpp, geterr := hppcl.AciV1().HostprotPols(np.Namespace).Get(context.TODO(), hppName, metav1.GetOptions{})
			if geterr != nil {
				return false, nil
			}
			cont.hppInformer.GetIndexer().Update(updatedHpp)
			hpp, err = cont.getHostprotPol(hppName, np.Namespace)
			return err == nil && len(hpp.Spec.HostprotSubj) == 2, nil
		})

	assert.NoError(t, err)
	assert.Equal(t, 2, len(hpp.Spec.HostprotSubj))
	assert.Equal(t, 1, len(hpp.Spec.HostprotSubj[0].HostprotRule))

	npkey, _ := cache.MetaNamespaceKeyFunc(np)
	label_key, ref := cont.removeFromHppDirCache(np, npkey)

	assert.Equal(t, labelKey, label_key)
	assert.True(t, ref)
}

// TestNetworkPolicyEgressMultipleNamedPortsUniqueRuleNames tests that when a
// network policy has multiple named ports in the same egress rule, each port
// generates unique hostprotRule names (testing the ruleCounter fix).
// This tests the fix for the bug where multiple named ports in the same egress
// rule would generate duplicate rule names when the first named port resolves
// to multiple target ports.
func TestNetworkPolicyEgressMultipleNamedPortsUniqueRuleNames(t *testing.T) {
	// NetworkPolicy with multiple named ports in the same egress rule
	test_np := netpol("testns", "np1", &metav1.LabelSelector{},
		nil, []v1net.NetworkPolicyEgressRule{
			egressRule([]v1net.NetworkPolicyPort{
				{Protocol: func() *v1.Protocol { a := v1.ProtocolTCP; return &a }(),
					Port: &intstr.IntOrString{Type: intstr.String, StrVal: "http"},
				},
				{Protocol: func() *v1.Protocol { a := v1.ProtocolTCP; return &a }(),
					Port: &intstr.IntOrString{Type: intstr.String, StrVal: "https"},
				},
			}, nil),
		}, allPolicyTypes)

	initCont := func() *testAciController {
		cont := testController()
		cont.config.AciPolicyTenant = "test-tenant"
		cont.config.NodeServiceIpPool = []ipam.IpRange{
			{Start: net.ParseIP("10.1.1.2"), End: net.ParseIP("10.1.1.3")},
		}
		cont.config.PodIpPool = []ipam.IpRange{
			{Start: net.ParseIP("10.1.1.2"), End: net.ParseIP("10.1.255.254")},
		}
		cont.AciController.initIpam()
		cont.fakeNamespaceSource.Add(namespaceLabel("testns",
			map[string]string{"test": "testv"}))
		return cont
	}

	// Pod1 with http (80) and https (443) container ports
	ports1 := []v1.ContainerPort{
		{Name: "http", ContainerPort: int32(80)},
		{Name: "https", ContainerPort: int32(443)},
	}

	// Pod2 with http on different port (8080) to trigger multiple port resolution
	ports2 := []v1.ContainerPort{
		{Name: "http", ContainerPort: int32(8080)},
	}

	addPod := func(cont *testAciController, namespace string,
		name string, labels map[string]string, ports []v1.ContainerPort, ip string) {
		pod := &v1.Pod{
			Spec: v1.PodSpec{
				NodeName: "test-node",
				Containers: []v1.Container{
					{
						Ports: ports,
					},
				},
			},
			ObjectMeta: metav1.ObjectMeta{
				Namespace: namespace,
				Name:      name,
				Labels:    labels,
			},
			Status: v1.PodStatus{
				PodIPs: []v1.PodIP{{IP: ip}},
			},
		}
		cont.fakePodSource.Add(pod)
	}

	service := npservice("testns", "service1", "9.0.0.42",
		[]v1.ServicePort{
			servicePort("http", v1.ProtocolTCP, 9080, 80),
			servicePort("https", v1.ProtocolTCP, 9443, 443),
		})
	service.Spec.Selector = map[string]string{"l1": "v1"}

	epSlice := makeEpSlice("testns", "service1-slice",
		[]discovery.Endpoint{
			{
				Addresses: []string{"1.1.1.1"},
				TargetRef: &v1.ObjectReference{
					Kind:      "Pod",
					Namespace: "testns",
					Name:      "pod1",
				},
			},
		},
		[]discovery.EndpointPort{
			endpointSlicePort(v1.ProtocolTCP, 80, "http"),
			endpointSlicePort(v1.ProtocolTCP, 443, "https"),
		},
		"service1")

	cont := initCont()
	// Both Pods exercise direct named-port rendering. Only pod1 backs the Service.
	addPod(cont, "testns", "pod1", map[string]string{"l1": "v1"}, ports1, "1.1.1.1")
	addPod(cont, "testns", "pod2", map[string]string{"l1": "v2"}, ports2, "2.2.2.2")
	cont.fakeServiceSource.Add(service)
	cont.fakeEndpointSliceSource.Add(epSlice)
	cont.run()
	cont.fakeNetworkPolicySource.Add(test_np)

	tu.WaitFor(t, "network-policy", 500*time.Millisecond,
		func(last bool) (bool, error) {
			key := cont.aciNameForKey("np", test_np.Namespace+"_"+test_np.Name)
			slice := cont.apicConn.GetDesiredState(key)

			if len(slice) == 0 {
				if last {
					t.Error("No network policy object found")
				}
				return false, nil
			}

			// Get egress rules from the policy
			obj := slice[0]
			hppPol, ok := obj["hostprotPol"]
			if !ok {
				if last {
					t.Error("No hostprotPol found in object")
				}
				return false, nil
			}

			var egressSubj *apicapi.ApicObjectBody
			for _, child := range hppPol.Children {
				if subj, ok := child["hostprotSubj"]; ok {
					if name, ok := subj.Attributes["name"].(string); ok && name == "networkpolicy-egress" {
						egressSubj = subj
						break
					}
				}
			}

			if egressSubj == nil {
				if last {
					t.Error("No egress subject found")
				}
				return false, nil
			}

			// Collect all rule names to check for duplicates
			ruleNames := make(map[string]bool)
			var duplicateFound bool

			for _, rule := range egressSubj.Children {
				if ruleObj, ok := rule["hostprotRule"]; ok {
					if ruleName, ok := ruleObj.Attributes["name"].(string); ok {
						if ruleNames[ruleName] {
							t.Errorf("Duplicate rule name found: %s", ruleName)
							duplicateFound = true
						}
						ruleNames[ruleName] = true
					}
				}
			}

			// We expect at least 5 rules:
			// - 3 for the named port targets (80, 8080, 443)
			// - 2 for service augmentation (9080, 9443)
			if len(ruleNames) < 5 {
				if last {
					t.Errorf("Expected at least 5 unique rules, got %d: %v", len(ruleNames), ruleNames)
				}
				return false, nil
			}

			if duplicateFound {
				return false, fmt.Errorf("duplicate rule names found")
			}

			return true, nil
		})

	cont.log.Info("Starting delete")
	cont.fakeNetworkPolicySource.Delete(test_np)
	checkDelete(t, npTest{netPol: test_np}, cont)
	cont.stop()
}

func TestNamedPortServiceIndexBasic(t *testing.T) {
	cont := newServicePolicyTestController(t, "legacy")
	service := npservice("testns", "web-service", "10.0.0.1",
		[]v1.ServicePort{
			servicePortNamed("http", v1.ProtocolTCP, 80, "http"),
		})
	svcKey := "testns/web-service"
	addServicePolicyTestService(t, cont, service)
	assert.True(t, cont.namedTargetServices[svcKey])
	assert.Empty(t, cont.namedPortServiceIndex, "only slices own resolved port facts")

	assert.NoError(ingressLifecycleFatalT{t}, cont.serviceIndexer.Delete(service))
	cont.serviceDeleted(service)
	assert.Empty(t, cont.namedTargetServices)
}

func TestNamedPortMultipleServicesIndex(t *testing.T) {
	cont := newServicePolicyTestController(t, "legacy")
	service1 := npservice("testns", "web-service", "10.0.0.1",
		[]v1.ServicePort{servicePortNamed("http", v1.ProtocolTCP, 80, "http")})
	service2 := npservice("testns", "api-service", "10.0.0.2",
		[]v1.ServicePort{servicePortNamed("http", v1.ProtocolTCP, 8080, "http")})
	svcKey1, svcKey2 := "testns/web-service", "testns/api-service"
	addServicePolicyTestService(t, cont, service1)
	addServicePolicyTestService(t, cont, service2)
	assert.True(t, cont.namedTargetServices[svcKey1])
	assert.True(t, cont.namedTargetServices[svcKey2])

	addServicePolicyTestPod(t, cont, "pod1", "1.1.1.1", v1.ContainerPort{Name: "http", Protocol: v1.ProtocolTCP, ContainerPort: 80})
	addServicePolicyTestPod(t, cont, "pod2", "2.2.2.2", v1.ContainerPort{Name: "http", Protocol: v1.ProtocolTCP, ContainerPort: 8080})
	epSlice1 := servicePolicyTestSlice("web-service-abc", "web-service", "http", "pod1", "1.1.1.1", v1.ProtocolTCP, 80)
	epSlice2 := servicePolicyTestSlice("api-service-abc", "api-service", "http", "pod2", "2.2.2.2", v1.ProtocolTCP, 8080)
	publishServicePolicyTestSlice(t, cont, epSlice1)
	publishServicePolicyTestSlice(t, cont, epSlice2)

	portKey := portNameProtocol{"http", v1.ProtocolTCP}
	webEntry := cont.namedPortServiceIndex[svcKey1].ports[portKey]
	apiEntry := cont.namedPortServiceIndex[svcKey2].ports[portKey]
	assert.NotNil(ingressLifecycleFatalT{t}, webEntry)
	assert.NotNil(ingressLifecycleFatalT{t}, apiEntry)
	assert.Equal(t, map[string]int{"testns/web-service-abc": 80}, webEntry.resolvedPortBySlice)
	assert.Equal(t, map[string]int{"testns/api-service-abc": 8080}, apiEntry.resolvedPortBySlice)

	assert.NoError(ingressLifecycleFatalT{t}, cont.endpointSliceIndexer.Delete(epSlice2))
	cont.endpointSliceDeleted(epSlice2)
	assert.False(t, cont.reconcileEndpointSlicePolicy("testns/api-service-abc"))
	assert.NotContains(t, cont.namedPortServiceIndex, svcKey2)
	assert.Contains(t, cont.namedPortServiceIndex, svcKey1)

	assert.NoError(ingressLifecycleFatalT{t}, cont.endpointSliceIndexer.Delete(epSlice1))
	cont.endpointSliceDeleted(epSlice1)
	assert.False(t, cont.reconcileEndpointSlicePolicy("testns/web-service-abc"))
	assert.Empty(t, cont.namedPortServiceIndex)
}

func TestTargetPortIndexServiceReferenceTracking(t *testing.T) {
	cont := newServicePolicyTestController(t, "legacy")
	svcKey1, svcKey2 := "testns/web-service", "testns/api-service"
	portKey := "TCP-name-http"
	service1 := npservice("testns", "web-service", "10.0.0.1", []v1.ServicePort{
		servicePortNamed("http", v1.ProtocolTCP, 80, "http"),
		servicePort("metrics", v1.ProtocolTCP, 81, 8080),
	})
	service2 := npservice("testns", "api-service", "10.0.0.2", []v1.ServicePort{
		servicePortNamed("http", v1.ProtocolTCP, 8080, "http"),
		servicePort("metrics", v1.ProtocolTCP, 8081, 8080),
	})
	addServicePolicyTestService(t, cont, service1)
	addServicePolicyTestService(t, cont, service2)
	numericKey := "TCP-num-8080"
	assert.Equal(t, targetSourcesByService{svcKey1: targetPortFromService, svcKey2: targetPortFromService}, cont.targetPortIndex[numericKey])

	addServicePolicyTestPod(t, cont, "pod1", "1.1.1.1", v1.ContainerPort{Name: "http", Protocol: v1.ProtocolTCP, ContainerPort: 80})
	addServicePolicyTestPod(t, cont, "pod2", "2.2.2.2", v1.ContainerPort{Name: "http", Protocol: v1.ProtocolTCP, ContainerPort: 8080})
	epSlice1 := servicePolicyTestSlice("web-service-abc", "web-service", "http", "pod1", "1.1.1.1", v1.ProtocolTCP, 80)
	epSlice2 := servicePolicyTestSlice("api-service-abc", "api-service", "http", "pod2", "2.2.2.2", v1.ProtocolTCP, 8080)
	publishServicePolicyTestSlice(t, cont, epSlice1)
	publishServicePolicyTestSlice(t, cont, epSlice2)
	assert.Equal(t, targetSourcesByService{svcKey1: targetPortFromSlice, svcKey2: targetPortFromSlice}, cont.targetPortIndex[portKey])

	assert.NoError(ingressLifecycleFatalT{t}, cont.endpointSliceIndexer.Delete(epSlice2))
	cont.endpointSliceDeleted(epSlice2)
	assert.False(t, cont.reconcileEndpointSlicePolicy("testns/api-service-abc"))
	assert.Equal(t, targetSourcesByService{svcKey1: targetPortFromSlice}, cont.targetPortIndex[portKey])
	assert.NoError(ingressLifecycleFatalT{t}, cont.serviceIndexer.Delete(service2))
	cont.serviceDeleted(service2)
	assert.Equal(t, targetSourcesByService{svcKey1: targetPortFromService}, cont.targetPortIndex[numericKey])
}

// TestTargetPortIndexCleanupOnLastReference tests that targetPortIndex
// entry is properly cleaned up when all references are removed.
func TestTargetPortIndexCleanupOnLastReference(t *testing.T) {
	for _, order := range []string{"slice-first", "service-first"} {
		t.Run(order, func(t *testing.T) {
			cont := newServicePolicyTestController(t, "legacy")
			svcKey, sliceKey := "testns/web-service", "testns/web-service-abc"
			portKey, numericKey := "TCP-name-http", "TCP-num-80"
			service := npservice("testns", "web-service", "10.0.0.1", []v1.ServicePort{
				servicePortNamed("http", v1.ProtocolTCP, 80, "http"),
				servicePort("metrics", v1.ProtocolTCP, 81, 80),
			})
			addServicePolicyTestService(t, cont, service)
			addServicePolicyTestPod(t, cont, "pod1", "1.1.1.1", v1.ContainerPort{Name: "http", Protocol: v1.ProtocolTCP, ContainerPort: 80})
			slice := servicePolicyTestSlice("web-service-abc", "web-service", "http", "pod1", "1.1.1.1", v1.ProtocolTCP, 80)
			publishServicePolicyTestSlice(t, cont, slice)
			assert.Equal(t, targetSourcesByService{svcKey: targetPortFromService | targetPortFromSlice}, cont.targetPortIndex[numericKey])

			deleteService := func() {
				assert.NoError(ingressLifecycleFatalT{t}, cont.serviceIndexer.Delete(service))
				cont.serviceDeleted(service)
			}
			deleteSlice := func() {
				assert.NoError(ingressLifecycleFatalT{t}, cont.endpointSliceIndexer.Delete(slice))
				cont.endpointSliceDeleted(slice)
				assert.False(t, cont.reconcileEndpointSlicePolicy(sliceKey))
				assert.NotContains(t, cont.targetPortIndex, portKey)
			}
			if order == "slice-first" {
				deleteSlice()
				assert.Equal(t, targetSourcesByService{svcKey: targetPortFromService}, cont.targetPortIndex[numericKey])
				deleteService()
			} else {
				deleteService()
				assert.Equal(t, targetSourcesByService{svcKey: targetPortFromSlice}, cont.targetPortIndex[numericKey])
				assert.Equal(t, targetSourcesByService{svcKey: targetPortFromSlice}, cont.targetPortIndex[portKey])
				deleteSlice()
			}
			assert.NotContains(t, cont.targetPortIndex, numericKey)
		})
	}
}

// TestNetworkPolicyEgressNamedPortWithPodSelector tests egress with named port
// and a specific pod selector in the To field - should only apply to selected pods.
func TestNetworkPolicyEgressNamedPortWithPodSelector(t *testing.T) {
	// NetworkPolicy with named port "http" and pod selector targeting app=backend
	test_np := netpol("testns", "np1", &metav1.LabelSelector{},
		nil, []v1net.NetworkPolicyEgressRule{
			egressRule([]v1net.NetworkPolicyPort{
				{Protocol: func() *v1.Protocol { a := v1.ProtocolTCP; return &a }(),
					Port: &intstr.IntOrString{Type: intstr.String, StrVal: "http"},
				},
			}, []v1net.NetworkPolicyPeer{
				{
					PodSelector: &metav1.LabelSelector{
						MatchLabels: map[string]string{"app": "backend"},
					},
				},
			}),
		}, allPolicyTypes)

	name := "kube_np_testns_np1"
	baseDn := makeNp(nil, nil, name).GetDn()
	np1SDnE := fmt.Sprintf("%s/subj-networkpolicy-egress", baseDn)

	// Rule for named port "http" targeting selected pods
	rule_1_0 := apicapi.NewHostprotRule(np1SDnE, "0_0-ipv4__np1")
	rule_1_0.SetAttr("direction", "egress")
	rule_1_0.SetAttr("ethertype", "ipv4")
	rule_1_0.SetAttr("protocol", "tcp")
	rule_1_0.SetAttr("fromPort", "http")
	rule_1_0.AddChild(apicapi.NewHostprotRemoteIp(rule_1_0.GetDn(), "1.1.1.1"))

	// Service augmentation rule - only for services backing selected pods
	rule_1_s := apicapi.NewHostprotRule(np1SDnE, "service_tcp_8080-ipv4")
	rule_1_s.SetAttr("direction", "egress")
	rule_1_s.SetAttr("ethertype", "ipv4")
	rule_1_s.SetAttr("protocol", "tcp")
	rule_1_s.SetAttr("fromPort", "8080")
	rule_1_s.AddChild(apicapi.NewHostprotRemoteIp(rule_1_s.GetDn(), "9.0.0.42"))

	var npTests = []npTest{
		{test_np,
			makeNp(nil, apicapi.ApicSlice{rule_1_0, rule_1_s}, name),
			&npTestAugment{
				[]*v1.Service{
					npservice("testns", "service1", "9.0.0.42",
						[]v1.ServicePort{
							servicePortNamed("http", v1.ProtocolTCP, 8080, "http"),
						}),
				},
				[]*discovery.EndpointSlice{
					makeEpSlice("testns", "service1-abc",
						[]discovery.Endpoint{
							{
								Addresses: []string{"1.1.1.1"},
								TargetRef: &v1.ObjectReference{
									Kind:      "Pod",
									Namespace: "testns",
									Name:      "pod1",
								},
							},
						},
						[]discovery.EndpointPort{
							endpointSlicePort(v1.ProtocolTCP, 80, "http"),
						}, "service1"),
				},
			}, "egress-named-port-with-pod-selector"},
	}

	initCont := func() *testAciController {
		cont := testController()
		cont.config.AciPolicyTenant = "test-tenant"
		cont.config.NodeServiceIpPool = []ipam.IpRange{
			{Start: net.ParseIP("10.1.1.2"), End: net.ParseIP("10.1.1.3")},
		}
		cont.config.PodIpPool = []ipam.IpRange{
			{Start: net.ParseIP("10.1.1.2"), End: net.ParseIP("10.1.255.254")},
		}
		cont.AciController.initIpam()
		cont.serviceEndPoints = &serviceEndpointSlice{}
		cont.serviceEndPoints.(*serviceEndpointSlice).cont = &cont.AciController
		cont.fakeNamespaceSource.Add(namespaceLabel("testns",
			map[string]string{"test": "testv"}))
		return cont
	}

	ports := []v1.ContainerPort{
		{Name: "http", ContainerPort: int32(80)},
	}

	addPod := func(cont *testAciController, namespace string,
		name string, labels map[string]string, ports []v1.ContainerPort) {
		pod := &v1.Pod{
			Spec: v1.PodSpec{
				NodeName: "test-node",
				Containers: []v1.Container{
					{
						Ports: ports,
					},
				},
			},
			ObjectMeta: metav1.ObjectMeta{
				Namespace: namespace,
				Name:      name,
				Labels:    labels,
			},
			Status: v1.PodStatus{
				PodIP: "1.1.1.1",
			},
		}
		cont.fakePodSource.Add(pod)
	}

	for ix := range npTests {
		cont := initCont()
		cont.log.Info("Starting podsfirst ", npTests[ix].desc)
		// Add pod with app=backend label to match the selector
		addPod(cont, "testns", "pod1", map[string]string{"app": "backend"}, ports)
		addServices(cont, npTests[ix].augment)
		cont.run()
		cont.fakeNetworkPolicySource.Add(npTests[ix].netPol)
		checkNp(t, &npTests[ix], "podsfirst", cont)
		cont.log.Info("Starting delete ", npTests[ix].desc)
		cont.fakeNetworkPolicySource.Delete(npTests[ix].netPol)
		checkDelete(t, npTests[0], cont)
		cont.stop()
	}
}

func servicePolicyTestFrontendPorts(t *testing.T, cont *testAciController, np *v1net.NetworkPolicy) []string {
	t.Helper()
	var result []string
	if cont.config.EnableHppDirect {
		hash, err := util.CreateCanonicalHashFromNetPol(np)
		assert.NoError(ingressLifecycleFatalT{t}, err)
		ref := cont.hppDirRef[strings.ReplaceAll(cont.aciNameForKey("np", hash), "_", "-")]
		for _, subject := range ref.HppCr.Spec.HostprotSubj {
			for _, rule := range subject.HostprotRule {
				if strings.HasPrefix(rule.Name, "service_") {
					for _, ip := range rule.HostprotServiceRemoteIps {
						result = append(result, rule.Protocol+"/"+rule.FromPort+"/"+ip)
					}
				}
			}
		}
	} else {
		key := np.Namespace + "/" + np.Name
		if cont.config.HppOptimization {
			var err error
			key, err = util.CreateHashFromNetPol(np)
			assert.NoError(ingressLifecycleFatalT{t}, err)
		}
		for _, obj := range cont.apicConn.GetDesiredState(cont.aciNameForKey("np", key)) {
			if obj["hostprotPol"] == nil {
				continue
			}
			for _, subject := range obj["hostprotPol"].Children {
				if subject["hostprotSubj"] == nil {
					continue
				}
				for _, rule := range subject["hostprotSubj"].Children {
					if rule["hostprotRule"] == nil {
						continue
					}
					if !strings.HasPrefix(rule.GetAttrStr("name"), "service_") {
						continue
					}
					for _, ip := range rule["hostprotRule"].Children {
						if ip["hostprotRemoteIp"] != nil {
							result = append(result, rule.GetAttrStr("protocol")+"/"+rule.GetAttrStr("fromPort")+"/"+ip.GetAttrStr("addr"))
						}
					}
				}
			}
		}
	}
	sort.Strings(result)
	return result
}

func TestNetworkPolicySubnetIndexRetainsCIDR(t *testing.T) {
	for _, tc := range []struct {
		name    string
		removed string
		kept    string
		ip      string
	}{
		{"narrower prefix", "10.1.0.0/24", "10.1.0.10/32", "10.1.0.10"},
		{"equivalent spelling", "2001:db8:0:0::/64", "2001:db8::/64", "2001:db8::10"},
		{"padded prefix length", "192.0.2.0/024", "192.0.2.0/24", "192.0.2.42"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cont := newServicePolicyTestController(t, "legacy")
			np := netpol("testns", "policy", &metav1.LabelSelector{}, nil, []v1net.NetworkPolicyEgressRule{{
				To: []v1net.NetworkPolicyPeer{
					{IPBlock: &v1net.IPBlock{CIDR: tc.removed}},
					{IPBlock: &v1net.IPBlock{CIDR: tc.kept}},
				},
			}}, []v1net.PolicyType{v1net.PolicyTypeEgress})
			addIngressLifecyclePolicy(t, cont, np)

			updated := np.DeepCopy()
			updated.Spec.Egress[0].To = updated.Spec.Egress[0].To[1:]
			assert.NoError(t, cont.networkPolicyIndexer.Update(updated))
			cont.networkPolicyChanged(np, updated)

			entries, err := cont.netPolSubnetIndex.ContainingNetworks(net.ParseIP(tc.ip))
			assert.NoError(t, err)
			if assert.Len(t, entries, 1) {
				entry := entries[0].(*ipIndexEntry)
				assert.Equal(t, *parseCIDR(tc.kept), entry.Network())
				assert.True(t, entry.keys["testns/policy"])
			}

			assert.NoError(t, cont.networkPolicyIndexer.Delete(updated))
			cont.networkPolicyDeleted(updated)
			assert.Zero(t, cont.netPolSubnetIndex.Len())
		})
	}
}

func TestNetworkPolicyNamedPortEndpointSliceLifecycle(t *testing.T) {
	for _, mode := range []string{"legacy", "optimized", "direct"} {
		t.Run(mode, func(t *testing.T) {
			cont := newServicePolicyTestController(t, mode)
			svcKey := "testns/service1"
			service := npservice("testns", "service1", "9.0.0.42",
				[]v1.ServicePort{servicePortNamed("http", v1.ProtocolTCP, 8080, "http-port")})
			addServicePolicyTestService(t, cont, service)
			number := intstr.FromInt(80)
			protocol := v1.ProtocolTCP
			np := netpol("testns", "policy", &metav1.LabelSelector{}, nil, []v1net.NetworkPolicyEgressRule{{Ports: []v1net.NetworkPolicyPort{{Protocol: &protocol, Port: &number}}}}, []v1net.PolicyType{v1net.PolicyTypeEgress})
			addIngressLifecyclePolicy(t, cont, np)
			renderIngressLifecycleQueue(t, cont, "testns/policy")
			assert.Empty(t, servicePolicyTestFrontendPorts(t, cont, np))
			addServicePolicyTestPod(t, cont, "pod1", "1.1.1.1", v1.ContainerPort{Name: "http-port", Protocol: v1.ProtocolTCP, ContainerPort: 80})
			slice := servicePolicyTestSlice("service1-slice1", "service1", "http", "pod1", "1.1.1.1", v1.ProtocolTCP, 80)
			publishServicePolicyTestSlice(t, cont, slice)
			renderIngressLifecycleQueue(t, cont, "testns/policy")
			assert.Equal(t, []string{"tcp/8080/9.0.0.42"}, servicePolicyTestFrontendPorts(t, cont, np))
			updated := slice.DeepCopy()
			updated.Ports[0] = endpointSlicePort(v1.ProtocolTCP, 8080, "http")
			assert.NoError(ingressLifecycleFatalT{t}, cont.endpointSliceIndexer.Update(updated))
			cont.endpointSliceUpdated(slice, updated)
			assert.False(t, cont.reconcileEndpointSlicePolicy("testns/service1-slice1"))
			renderIngressLifecycleQueue(t, cont, "testns/policy")
			assert.Empty(t, servicePolicyTestFrontendPorts(t, cont, np), "port-only changes must withdraw the old frontend permit")
			addServicePolicyTestPod(t, cont, "pod2", "1.1.1.2", v1.ContainerPort{Name: "http-port", Protocol: v1.ProtocolTCP, ContainerPort: 80})
			second := servicePolicyTestSlice("service1-slice2", "service1", "http", "pod2", "1.1.1.2", v1.ProtocolTCP, 80)
			publishServicePolicyTestSlice(t, cont, second)
			portEntry := cont.namedPortServiceIndex[svcKey].ports[portNameProtocol{"http", v1.ProtocolTCP}]
			assert.NotNil(ingressLifecycleFatalT{t}, portEntry)
			assert.Equal(t, map[string]int{"testns/service1-slice1": 8080, "testns/service1-slice2": 80}, portEntry.resolvedPortBySlice)
			renderIngressLifecycleQueue(t, cont, "testns/policy")
			assert.Empty(t, servicePolicyTestFrontendPorts(t, cont, np), "one disallowed slice blocks the whole Service port")
			assert.Empty(t, cont.serviceAugmentConsumers(map[string]bool{svcKey: true}), "first authorization cannot depend on an existing emitted edge")
			assert.NoError(ingressLifecycleFatalT{t}, cont.endpointSliceIndexer.Delete(updated))
			cont.endpointSliceDeleted(updated)
			assert.False(t, cont.reconcileEndpointSlicePolicy("testns/service1-slice1"))
			renderIngressLifecycleQueue(t, cont, "testns/policy")
			assert.Equal(t, []string{"tcp/8080/9.0.0.42"}, servicePolicyTestFrontendPorts(t, cont, np), "deleting the blocker must grant the previously unauthorized Service")

			assert.NoError(ingressLifecycleFatalT{t}, cont.endpointSliceIndexer.Delete(second))
			cont.endpointSliceDeleted(second)
			assert.False(t, cont.reconcileEndpointSlicePolicy("testns/service1-slice2"))
			assert.NotContains(t, cont.namedPortServiceIndex, svcKey)
			assert.True(t, cont.namedTargetServices[svcKey])
			renderIngressLifecycleQueue(t, cont, "testns/policy")
			assert.Empty(t, servicePolicyTestFrontendPorts(t, cont, np))
		})
	}
}

type servicePolicyTestIndexer struct {
	cache.Indexer
	afterRead func()
}

func (index *servicePolicyTestIndexer) GetByKey(key string) (interface{}, bool, error) {
	obj, exists, err := index.Indexer.GetByKey(key)
	if afterRead := index.afterRead; afterRead != nil {
		index.afterRead = nil
		afterRead()
	}
	return obj, exists, err
}

func TestNetworkPolicyNamedPortServiceLifecycle(t *testing.T) {
	for _, mode := range []string{"legacy", "optimized", "direct"} {
		t.Run(mode, func(t *testing.T) {
			cont := newServicePolicyTestController(t, mode)
			svcKey := "testns/service1"
			number, protocol := intstr.FromInt(80), v1.ProtocolTCP
			np := netpol("testns", "policy", &metav1.LabelSelector{}, nil, []v1net.NetworkPolicyEgressRule{{
				Ports: []v1net.NetworkPolicyPort{{Protocol: &protocol, Port: &number}},
				To:    []v1net.NetworkPolicyPeer{{IPBlock: &v1net.IPBlock{CIDR: "1.1.1.1/32"}}},
			}}, []v1net.PolicyType{v1net.PolicyTypeEgress})
			addIngressLifecyclePolicy(t, cont, np)
			renderIngressLifecycleQueue(t, cont, "testns/policy")
			assert.Empty(t, servicePolicyTestFrontendPorts(t, cont, np))

			backend := addServicePolicyTestPod(t, cont, "pod1", "1.1.1.1", v1.ContainerPort{Name: "http-port", Protocol: v1.ProtocolTCP, ContainerPort: 80})
			slice := servicePolicyTestSlice("service1-slice1", "service1", "http", "pod1", "1.1.1.1", v1.ProtocolTCP, 80)
			slice.Endpoints[0].TargetRef.UID = backend.UID
			publishServicePolicyTestSlice(t, cont, slice)
			assert.Equal(ingressLifecycleFatalT{t}, 1, cont.endpointSlicePolicyQueue.Len())
			sliceKey, closed := cont.endpointSlicePolicyQueue.Get()
			assert.False(t, closed)
			cont.endpointSlicePolicyQueue.Done(sliceKey)
			assert.Equal(ingressLifecycleFatalT{t}, 1, cont.netPolQueue.Len(), "the slice must notify an existing policy before the Service arrives")
			key, shutdown := cont.netPolQueue.Get()
			assert.False(t, shutdown)
			assert.Equal(t, "testns/policy", key)
			assert.False(t, cont.handleNetPolUpdate(np), "Service arrival will requeue this policy")
			cont.netPolQueue.Done(key)
			assert.Empty(t, servicePolicyTestFrontendPorts(t, cont, np))
			service := npservice("testns", "service1", "9.0.0.42",
				[]v1.ServicePort{servicePortNamed("http", v1.ProtocolTCP, 8080, "http-port")})
			addServicePolicyTestService(t, cont, service)
			assert.Equal(ingressLifecycleFatalT{t}, 1, cont.netPolQueue.Len(), "Service arrival must notify the first consumer")
			key, shutdown = cont.netPolQueue.Get()
			assert.False(t, shutdown)
			assert.Empty(t, cont.serviceAugmentConsumers(map[string]bool{svcKey: true}))

			// The Service cache can change during the guarded frontend read.
			updated := service.DeepCopy()
			updated.Spec.Ports[0].Port = 8081
			serviceIndexer := cont.serviceIndexer
			cont.serviceIndexer = &servicePolicyTestIndexer{
				Indexer: serviceIndexer,
				afterRead: func() {
					if cont.serviceAugmentMutex.TryLock() {
						cont.serviceAugmentMutex.Unlock()
						t.Error("policy read the Service outside the augmentation lock")
					}
					assert.NoError(ingressLifecycleFatalT{t}, cont.serviceIndexer.Update(updated))
				},
			}
			assert.False(t, cont.handleNetPolUpdate(np))
			assert.Equal(t, []string{"tcp/8080/9.0.0.42"}, servicePolicyTestFrontendPorts(t, cont, np))

			// Direct consumer lookup takes hppMutex after the shared augmentation
			// lock. Stall that lookup to observe the callback holding the lock.
			if mode == "direct" {
				cont.hppMutex.Lock()
				callbackDone := make(chan struct{})
				go func() {
					defer close(callbackDone)
					cont.serviceUpdated(service, updated)
				}()
				tu.WaitFor(t, "frontend callback holds the augmentation lock", time.Second, func(bool) (bool, error) {
					if cont.serviceAugmentMutex.TryLock() {
						cont.serviceAugmentMutex.Unlock()
						return false, nil
					}
					return true, nil
				})
				cont.hppMutex.Unlock()
				select {
				case <-callbackDone:
				case <-time.After(time.Second):
					t.Fatal("frontend callback did not finish after releasing the consumer lookup")
				}
			} else {
				cont.serviceUpdated(service, updated)
			}
			assert.Zero(t, cont.endpointSlicePolicyQueue.Len())
			// The callback must mark the in-flight policy key dirty.
			cont.netPolQueue.Done(key)
			renderIngressLifecycleQueue(t, cont, "testns/policy")
			assert.Equal(t, []string{"tcp/8081/9.0.0.42"}, servicePolicyTestFrontendPorts(t, cont, np))

			assert.NoError(ingressLifecycleFatalT{t}, cont.serviceIndexer.Delete(updated))
			cont.serviceDeleted(updated)
			assert.NotContains(t, cont.namedTargetServices, svcKey)
			assert.Contains(t, cont.namedPortServiceIndex, svcKey, "the slice still owns its contribution")
			renderIngressLifecycleQueue(t, cont, "testns/policy")
			assert.Empty(t, servicePolicyTestFrontendPorts(t, cont, np))
		})
	}
}

func TestNetworkPolicyServicePortUpdateCompletesSliceMatch(t *testing.T) {
	for _, test := range []struct {
		name     string
		portName string
		protocol v1.Protocol
	}{
		{name: "name", portName: "old-name", protocol: v1.ProtocolTCP},
		{name: "protocol", portName: "public", protocol: v1.ProtocolUDP},
	} {
		t.Run(test.name, func(t *testing.T) {
			cont := newServicePolicyTestController(t, "legacy")
			service := npservice("testns", "web", "10.96.0.1", []v1.ServicePort{
				servicePortNamed(test.portName, test.protocol, 18080, "http"),
			})
			addServicePolicyTestService(t, cont, service)
			addServicePolicyTestPod(t, cont, "backend", "10.1.0.10", v1.ContainerPort{Name: "http", Protocol: v1.ProtocolTCP, ContainerPort: 8080})
			publishServicePolicyTestSlice(t, cont, servicePolicyTestSlice("web-1", "web", "public", "backend", "10.1.0.10", v1.ProtocolTCP, 8080))
			podPortName, protocol := intstr.FromString("http"), v1.ProtocolTCP
			np := netpol("testns", "policy", &metav1.LabelSelector{}, nil, []v1net.NetworkPolicyEgressRule{{
				Ports: []v1net.NetworkPolicyPort{{Protocol: &protocol, Port: &podPortName}},
			}}, []v1net.PolicyType{v1net.PolicyTypeEgress})
			addIngressLifecyclePolicy(t, cont, np)
			renderIngressLifecycleQueue(t, cont, "testns/policy")
			assert.Empty(t, servicePolicyTestFrontendPorts(t, cont, np))
			assert.Empty(t, cont.serviceAugmentConsumers(map[string]bool{"testns/web": true}))

			updated := service.DeepCopy()
			updated.Spec.Ports[0].Name = "public"
			updated.Spec.Ports[0].Protocol = v1.ProtocolTCP
			assert.NoError(ingressLifecycleFatalT{t}, cont.serviceIndexer.Update(updated))
			cont.serviceUpdated(service, updated)
			renderIngressLifecycleQueue(t, cont, "testns/policy")
			assert.Equal(t, []string{"tcp/18080/10.96.0.1"}, servicePolicyTestFrontendPorts(t, cont, np))
		})
	}
}

func TestNetworkPolicyServiceFrontendNotifications(t *testing.T) {
	for _, mode := range []string{"legacy", "optimized", "direct"} {
		t.Run(mode, func(t *testing.T) {
			cont := newServicePolicyTestController(t, mode)
			service := npservice("testns", "web", "", []v1.ServicePort{
				servicePort("public", v1.ProtocolTCP, 18080, 8080),
				servicePort("metrics", v1.ProtocolTCP, 19090, 9090),
			})
			service.Spec.Type = v1.ServiceTypeExternalName
			service.Spec.ExternalName = "web.example.com"
			addServicePolicyTestService(t, cont, service)
			number := 8080
			np := netpol("testns", "policy", &metav1.LabelSelector{}, nil,
				[]v1net.NetworkPolicyEgressRule{egressRule([]v1net.NetworkPolicyPort{port(&tcp, &number)}, nil)},
				[]v1net.PolicyType{v1net.PolicyTypeEgress})
			addIngressLifecyclePolicy(t, cont, np)
			renderIngressLifecycleQueue(t, cont, "testns/policy")
			assert.Empty(t, cont.serviceAugmentConsumers(map[string]bool{"testns/web": true}))

			withIP := service.DeepCopy()
			withIP.Spec.Type = v1.ServiceTypeLoadBalancer
			withIP.Spec.ExternalName = ""
			withIP.Spec.ClusterIP = "10.96.0.1"
			assert.NoError(ingressLifecycleFatalT{t}, cont.serviceIndexer.Update(withIP))
			cont.serviceUpdated(service, withIP)
			renderIngressLifecycleQueue(t, cont, "testns/policy")
			assert.Equal(t, []string{"tcp/18080/10.96.0.1"}, servicePolicyTestFrontendPorts(t, cont, np), "the first frontend must discover the policy with no existing dependency")

			dnsPort := 53
			unrelated := netpol("testns", "dns", &metav1.LabelSelector{}, nil,
				[]v1net.NetworkPolicyEgressRule{egressRule([]v1net.NetworkPolicyPort{port(&udp, &dnsPort)}, nil)},
				[]v1net.PolicyType{v1net.PolicyTypeEgress})
			addIngressLifecyclePolicy(t, cont, unrelated)
			renderIngressLifecycleQueue(t, cont, "testns/dns")

			withVIP := withIP.DeepCopy()
			withVIP.Status.LoadBalancer.Ingress = []v1.LoadBalancerIngress{{IP: "192.0.2.10"}}
			assert.NoError(ingressLifecycleFatalT{t}, cont.serviceIndexer.Update(withVIP))
			cont.serviceUpdated(withIP, withVIP)
			renderIngressLifecycleQueue(t, cont, "testns/policy")
			assert.Equal(t, []string{"tcp/18080/10.96.0.1", "tcp/18080/192.0.2.10"}, servicePolicyTestFrontendPorts(t, cont, np))

			newPort := withVIP.DeepCopy()
			newPort.Spec.Ports[0].Port = 18081
			assert.NoError(ingressLifecycleFatalT{t}, cont.serviceIndexer.Update(newPort))
			cont.serviceUpdated(withVIP, newPort)
			renderIngressLifecycleQueue(t, cont, "testns/policy")
			assert.Equal(t, []string{"tcp/18081/10.96.0.1", "tcp/18081/192.0.2.10"}, servicePolicyTestFrontendPorts(t, cont, np))

			reordered := newPort.DeepCopy()
			reordered.Spec.Ports[0], reordered.Spec.Ports[1] = reordered.Spec.Ports[1], reordered.Spec.Ports[0]
			assert.NoError(ingressLifecycleFatalT{t}, cont.serviceIndexer.Update(reordered))
			cont.serviceUpdated(newPort, reordered)
			renderIngressLifecycleQueue(t, cont)
			assert.Zero(t, cont.endpointSlicePolicyQueue.Len())
		})
	}
}

func TestNetworkPolicyFirstFrontendAfterServiceRelist(t *testing.T) {
	for _, mode := range []string{"legacy", "optimized", "direct"} {
		t.Run(mode, func(t *testing.T) {
			cont := newServicePolicyTestController(t, mode)
			headless := npservice("testns", "web", v1.ClusterIPNone, []v1.ServicePort{
				servicePort("http", v1.ProtocolTCP, 18080, 8080),
			})
			headless.UID = "web-original"
			headless.Spec.Type = v1.ServiceTypeClusterIP
			headless.Spec.ClusterIPs = []string{v1.ClusterIPNone}
			addServicePolicyTestService(t, cont, headless)
			pod := addServicePolicyTestPod(t, cont, "backend", "10.1.0.10")
			slice := servicePolicyTestSlice("web-1", "web", "http", "backend", "10.1.0.10", v1.ProtocolTCP, 8080)
			slice.Endpoints[0].TargetRef.UID = pod.UID
			publishServicePolicyTestSlice(t, cont, slice)

			number := 8080
			byPort := netpol("testns", "by-port", &metav1.LabelSelector{}, nil,
				[]v1net.NetworkPolicyEgressRule{egressRule([]v1net.NetworkPolicyPort{port(&tcp, &number)}, nil)},
				[]v1net.PolicyType{v1net.PolicyTypeEgress})
			byPort.UID = "by-port-original"
			bySubnet := byPort.DeepCopy()
			bySubnet.Name, bySubnet.UID = "by-subnet", "by-subnet-original"
			bySubnet.Spec.Egress[0].To = []v1net.NetworkPolicyPeer{{IPBlock: &v1net.IPBlock{CIDR: "10.1.0.10/32"}}}
			addIngressLifecyclePolicy(t, cont, byPort)
			addIngressLifecyclePolicy(t, cont, bySubnet)
			renderIngressLifecycleQueue(t, cont, "testns/by-port", "testns/by-subnet")
			assert.Empty(t, servicePolicyTestFrontendPorts(t, cont, byPort))
			assert.Empty(t, servicePolicyTestFrontendPorts(t, cont, bySubnet))
			assert.Empty(t, cont.serviceAugmentConsumers(map[string]bool{"testns/web": true}))

			// A relist can skip the intermediate ExternalName update while
			// the reconciled EndpointSlice still supplies the backend.
			observed := headless.DeepCopy()
			observed.Spec.ClusterIP = "10.96.0.1"
			observed.Spec.ClusterIPs = []string{observed.Spec.ClusterIP}
			assert.NoError(ingressLifecycleFatalT{t}, cont.serviceIndexer.Update(observed))
			cont.serviceUpdated(headless, observed)
			renderIngressLifecycleQueue(t, cont, "testns/by-port", "testns/by-subnet")
			assert.Equal(t, []string{"tcp/18080/10.96.0.1"}, servicePolicyTestFrontendPorts(t, cont, byPort))
			assert.Equal(t, []string{"tcp/18080/10.96.0.1"}, servicePolicyTestFrontendPorts(t, cont, bySubnet))
		})
	}
}

func TestNetworkPolicyServiceDeclarationNotifications(t *testing.T) {
	cont := newServicePolicyTestController(t, "legacy")
	service := npservice("testns", "web", "10.96.0.1", []v1.ServicePort{
		servicePort("public", v1.ProtocolTCP, 18080, 8080),
		servicePort("metrics", v1.ProtocolTCP, 19090, 9090),
		servicePort("shared-target", v1.ProtocolTCP, 28080, 8080),
	})
	addServicePolicyTestPod(t, cont, "backend", "10.1.0.10")
	publishServicePolicyTestSlice(t, cont, servicePolicyTestSlice("web-1", "web", "public", "backend", "10.1.0.10", v1.ProtocolTCP, 8080))

	for _, policy := range []struct {
		name     string
		protocol string
		number   int
		peers    []v1net.NetworkPolicyPeer
	}{
		{name: "public", protocol: tcp, number: 8080},
		{name: "old-target", protocol: tcp, number: 9090},
		{name: "new-target", protocol: tcp, number: 9091},
		{name: "dns", protocol: udp, number: 53},
		{name: "peer", protocol: tcp, number: 9091, peers: []v1net.NetworkPolicyPeer{{IPBlock: &v1net.IPBlock{CIDR: "10.1.0.0/24"}}}},
	} {
		np := netpol("testns", policy.name, &metav1.LabelSelector{}, nil,
			[]v1net.NetworkPolicyEgressRule{egressRule([]v1net.NetworkPolicyPort{port(&policy.protocol, &policy.number)}, policy.peers)},
			[]v1net.PolicyType{v1net.PolicyTypeEgress})
		addIngressLifecyclePolicy(t, cont, np)
	}
	// The Service add must discover the policy after its first render misses
	// the Service cache and completes without a retry.
	for cont.netPolQueue.Len() > 0 {
		key, _ := cont.netPolQueue.Get()
		if key == "testns/public" {
			np, exists, err := cont.networkPolicyIndexer.GetByKey("testns/public")
			assert.NoError(ingressLifecycleFatalT{t}, err)
			assert.True(ingressLifecycleFatalT{t}, exists)
			assert.False(t, cont.handleNetPolUpdate(np.(*v1net.NetworkPolicy)))
			assert.Empty(t, servicePolicyTestFrontendPorts(t, cont, np.(*v1net.NetworkPolicy)))
		}
		cont.netPolQueue.Done(key)
	}
	addServicePolicyTestService(t, cont, service)
	renderIngressLifecycleQueue(t, cont, "testns/public", "testns/old-target", "testns/new-target", "testns/peer", "testns/dns")

	updated := service.DeepCopy()
	updated.Spec.Ports[1].TargetPort = intstr.FromInt(9091)
	assert.NoError(ingressLifecycleFatalT{t}, cont.serviceIndexer.Update(updated))
	cont.serviceUpdated(service, updated)
	renderIngressLifecycleQueue(t, cont, "testns/public", "testns/old-target", "testns/new-target", "testns/dns")
	assert.Equal(t, map[string]bool{"testns/public": true, "testns/new-target": true},
		cont.serviceAugmentConsumers(map[string]bool{"testns/web": true}))

	removed := updated.DeepCopy()
	removed.Spec.Ports = removed.Spec.Ports[:1]
	assert.NoError(ingressLifecycleFatalT{t}, cont.serviceIndexer.Update(removed))
	cont.serviceUpdated(updated, removed)
	renderIngressLifecycleQueue(t, cont, "testns/public", "testns/new-target")
	assert.NotContains(t, cont.targetPortIndex["TCP-num-9091"], "testns/web")
	assert.Equal(t, targetPortFromService|targetPortFromSlice, cont.targetPortIndex["TCP-num-8080"]["testns/web"],
		"the remaining port still declares the shared numeric target")

	assert.NoError(ingressLifecycleFatalT{t}, cont.serviceIndexer.Delete(removed))
	cont.serviceDeleted(removed)
	assert.Equal(ingressLifecycleFatalT{t}, 1, cont.netPolQueue.Len())
	key, _ := cont.netPolQueue.Get()
	assert.Equal(t, "testns/public", key)
	np, exists, err := cont.networkPolicyIndexer.GetByKey("testns/public")
	assert.NoError(ingressLifecycleFatalT{t}, err)
	assert.True(ingressLifecycleFatalT{t}, exists)
	assert.False(t, cont.handleNetPolUpdate(np.(*v1net.NetworkPolicy)), "a slice left after Service deletion must not keep port-only policies retrying")
	cont.netPolQueue.Done(key)
	assert.Empty(t, cont.serviceAugmentConsumers(map[string]bool{"testns/web": true}))
	assert.Equal(t, targetPortFromSlice, cont.targetPortIndex["TCP-num-8080"]["testns/web"])
}

// TestNetworkPolicyNamedPortMultipleEndpoints validates network policy behavior when
// a service references a named port ("http") that resolves to different numeric ports
// across multiple endpoints.
//
// Test Setup:
// - Network policy with egress rule allowing TCP traffic to named port "http"
// - Service "service1" (ClusterIP: 9.0.0.42) with port 9090 targeting named port "http"
// - Two endpoints (pod1: 1.1.1.1, pod2: 1.1.1.2) both exposing "http" on port 80
//
// Expected Behavior:
// Two distinct egress rules should be generated:
// 1. Rule "0_0-ipv4__np1": Allows TCP traffic to named port "http" (cluster-wide resolution)
// 2. Rule "service_tcp_9090-ipv4": Allows TCP traffic to service ClusterIP 9.0.0.42:9090
//
// This validates that:
// - Named ports are resolved across all matching pods in the cluster
// - Service-specific rules are created with the service's ClusterIP and port
// - Multiple endpoints backing a service are handled correctly
func TestNetworkPolicyNamedPortMultipleEndpoints(t *testing.T) {
	test_np := netpol("testns", "np1", &metav1.LabelSelector{},
		nil, []v1net.NetworkPolicyEgressRule{
			egressRule([]v1net.NetworkPolicyPort{
				{Protocol: func() *v1.Protocol { a := v1.ProtocolTCP; return &a }(),
					Port: &intstr.IntOrString{Type: intstr.String, StrVal: "http"},
				},
			}, nil),
		}, allPolicyTypes)

	name := "kube_np_testns_np1"
	baseDn := makeNp(nil, nil, name).GetDn()
	np1SDnE := fmt.Sprintf("%s/subj-networkpolicy-egress", baseDn)

	rule_80 := apicapi.NewHostprotRule(np1SDnE, "0_0-ipv4__np1")
	rule_80.SetAttr("direction", "egress")
	rule_80.SetAttr("ethertype", "ipv4")
	rule_80.SetAttr("protocol", "tcp")
	rule_80.SetAttr("fromPort", "80")
	// Per-IP scoping: both pod1 and pod2 define "http"=80 so both IPs appear in the same rule.
	rule_80.AddChild(apicapi.NewHostprotRemoteIp(rule_80.GetDn(), "1.1.1.1"))
	rule_80.AddChild(apicapi.NewHostprotRemoteIp(rule_80.GetDn(), "1.1.1.2"))

	rule_svc := apicapi.NewHostprotRule(np1SDnE, "service_tcp_9090-ipv4")
	rule_svc.SetAttr("direction", "egress")
	rule_svc.SetAttr("ethertype", "ipv4")
	rule_svc.SetAttr("protocol", "tcp")
	rule_svc.SetAttr("fromPort", "9090")
	rule_svc.AddChild(apicapi.NewHostprotRemoteIp(rule_svc.GetDn(), "9.0.0.42"))

	var npTests = []npTest{
		{test_np,
			makeNp(nil, apicapi.ApicSlice{rule_80, rule_svc}, name),
			&npTestAugment{
				[]*v1.Service{
					npservice("testns", "service1", "9.0.0.42",
						[]v1.ServicePort{
							servicePortNamed("web", v1.ProtocolTCP, 9090, "http"),
						}),
				},
				[]*discovery.EndpointSlice{
					makeEpSlice("testns", "service1-slice1",
						[]discovery.Endpoint{
							{
								Addresses: []string{"1.1.1.1"},
								TargetRef: &v1.ObjectReference{
									Kind:      "Pod",
									Namespace: "testns",
									Name:      "pod1",
								},
							},
							{
								Addresses: []string{"1.1.1.2"},
								TargetRef: &v1.ObjectReference{
									Kind:      "Pod",
									Namespace: "testns",
									Name:      "pod2",
								},
							},
						},
						[]discovery.EndpointPort{
							endpointSlicePort(v1.ProtocolTCP, 80, "web"),
						},
						"service1"),
				},
			}, "egress-named-port-multiple-endpoints"},
	}

	initCont := func() *testAciController {
		cont := testController()
		cont.config.AciPolicyTenant = "test-tenant"
		cont.config.NodeServiceIpPool = []ipam.IpRange{
			{Start: net.ParseIP("10.1.1.2"), End: net.ParseIP("10.1.1.3")},
		}
		cont.config.PodIpPool = []ipam.IpRange{
			{Start: net.ParseIP("10.1.1.2"), End: net.ParseIP("10.1.255.254")},
		}
		cont.AciController.initIpam()

		cont.fakeNamespaceSource.Add(namespaceLabel("testns",
			map[string]string{"test": "testv"}))

		return cont
	}

	ports := []v1.ContainerPort{
		{Name: "http", ContainerPort: int32(80)},
	}

	addPod := func(cont *testAciController, namespace string,
		name string, labels map[string]string, ports []v1.ContainerPort, ip string) {
		pod := &v1.Pod{
			Spec: v1.PodSpec{
				NodeName: "test-node",
				Containers: []v1.Container{
					{
						Ports: ports,
					},
				},
			},
			ObjectMeta: metav1.ObjectMeta{
				Namespace: namespace,
				Name:      name,
				Labels:    labels,
			},
			Status: v1.PodStatus{PodIP: ip},
		}
		cont.fakePodSource.Add(pod)
	}

	for ix := range npTests {
		cont := initCont()
		addPod(cont, "testns", "pod1", map[string]string{"l1": "v1"}, ports, "1.1.1.1")
		addPod(cont, "testns", "pod2", map[string]string{"l1": "v1"}, ports, "1.1.1.2")
		addServices(cont, npTests[ix].augment)
		cont.run()
		cont.fakeNetworkPolicySource.Add(npTests[ix].netPol)
		checkNp(t, &npTests[ix], "podsfirst", cont)

		cont.fakeNetworkPolicySource.Delete(npTests[ix].netPol)
		checkDelete(t, npTests[0], cont)
		cont.stop()
	}
}

// TestNetworkPolicyEgressEmptyToWithNamedPort tests egress with empty 'to' field
// and named port - should augment all services matching the named port.
func TestNetworkPolicyEgressEmptyToWithNamedPort(t *testing.T) {
	// NetworkPolicy with empty 'to' and named port "http"
	test_np := netpol("testns", "np1", &metav1.LabelSelector{},
		nil, []v1net.NetworkPolicyEgressRule{
			{
				Ports: []v1net.NetworkPolicyPort{
					{Protocol: func() *v1.Protocol { a := v1.ProtocolTCP; return &a }(),
						Port: &intstr.IntOrString{Type: intstr.String, StrVal: "http"},
					},
				},
				// Empty 'To' field - allows all destinations on this port
			},
		}, allPolicyTypes)

	name := "kube_np_testns_np1"
	baseDn := makeNp(nil, nil, name).GetDn()
	np1SDnE := fmt.Sprintf("%s/subj-networkpolicy-egress", baseDn)

	// Rule for named port "http" — resolved to numeric 80, scoped to pod IPs that define it.
	rule_1_0 := apicapi.NewHostprotRule(np1SDnE, "0_0-ipv4__np1")
	rule_1_0.SetAttr("direction", "egress")
	rule_1_0.SetAttr("ethertype", "ipv4")
	rule_1_0.SetAttr("protocol", "tcp")
	rule_1_0.SetAttr("fromPort", "80")
	rule_1_0.AddChild(apicapi.NewHostprotRemoteIp(rule_1_0.GetDn(), "1.1.1.1"))

	// Service augmentation rule
	rule_1_s := apicapi.NewHostprotRule(np1SDnE, "service_tcp_8080-ipv4")
	rule_1_s.SetAttr("direction", "egress")
	rule_1_s.SetAttr("ethertype", "ipv4")
	rule_1_s.SetAttr("protocol", "tcp")
	rule_1_s.SetAttr("fromPort", "8080")
	rule_1_s.AddChild(apicapi.NewHostprotRemoteIp(rule_1_s.GetDn(), "9.0.0.42"))

	var npTests = []npTest{
		{test_np,
			makeNp(nil, apicapi.ApicSlice{rule_1_0, rule_1_s}, name),
			&npTestAugment{
				[]*v1.Service{
					npservice("testns", "service1", "9.0.0.42",
						[]v1.ServicePort{
							servicePortNamed("http", v1.ProtocolTCP, 8080, "http"),
						}),
				},
				[]*discovery.EndpointSlice{
					makeEpSlice("testns", "service1-abc",
						[]discovery.Endpoint{
							{
								Addresses: []string{"1.1.1.1"},
								TargetRef: &v1.ObjectReference{
									Kind:      "Pod",
									Namespace: "testns",
									Name:      "pod1",
								},
							},
						},
						[]discovery.EndpointPort{
							endpointSlicePort(v1.ProtocolTCP, 80, "http"),
						}, "service1"),
				},
			}, "egress-empty-to-named-port"},
	}

	initCont := func() *testAciController {
		cont := testController()
		cont.config.AciPolicyTenant = "test-tenant"
		cont.serviceEndPoints = &serviceEndpointSlice{}
		cont.serviceEndPoints.(*serviceEndpointSlice).cont = &cont.AciController
		cont.config.NodeServiceIpPool = []ipam.IpRange{
			{Start: net.ParseIP("10.1.1.2"), End: net.ParseIP("10.1.1.3")},
		}
		cont.config.PodIpPool = []ipam.IpRange{
			{Start: net.ParseIP("10.1.1.2"), End: net.ParseIP("10.1.255.254")},
		}
		cont.AciController.initIpam()
		cont.fakeNamespaceSource.Add(namespaceLabel("testns",
			map[string]string{"test": "testv"}))
		return cont
	}

	ports := []v1.ContainerPort{
		{Name: "http", ContainerPort: int32(80)},
	}

	addPod := func(cont *testAciController, namespace string,
		name string, labels map[string]string, ports []v1.ContainerPort, ip string) {
		pod := &v1.Pod{
			Spec: v1.PodSpec{
				NodeName: "test-node",
				Containers: []v1.Container{
					{
						Ports: ports,
					},
				},
			},
			ObjectMeta: metav1.ObjectMeta{
				Namespace: namespace,
				Name:      name,
				Labels:    labels,
			},
			Status: v1.PodStatus{PodIP: ip},
		}
		cont.fakePodSource.Add(pod)
	}

	for ix := range npTests {
		cont := initCont()
		cont.log.Info("Starting podsfirst ", npTests[ix].desc)
		addPod(cont, "testns", "pod1", map[string]string{"l1": "v1"}, ports, "1.1.1.1")
		addServices(cont, npTests[ix].augment)
		cont.run()
		cont.fakeNetworkPolicySource.Add(npTests[ix].netPol)
		checkNp(t, &npTests[ix], "podsfirst", cont)
		cont.log.Info("Starting delete ", npTests[ix].desc)
		cont.fakeNetworkPolicySource.Delete(npTests[ix].netPol)
		checkDelete(t, npTests[0], cont)
		cont.stop()
	}
}

// TestNetworkPolicyIngressNamedPort tests ingress with named port.
func TestNetworkPolicyIngressNamedPort(t *testing.T) {
	// NetworkPolicy with ingress named port "http"
	test_np := netpol("testns", "np1", &metav1.LabelSelector{
		MatchLabels: map[string]string{"app": "target"},
	},
		[]v1net.NetworkPolicyIngressRule{
			{
				Ports: []v1net.NetworkPolicyPort{
					{Protocol: func() *v1.Protocol { a := v1.ProtocolTCP; return &a }(),
						Port: &intstr.IntOrString{Type: intstr.String, StrVal: "http"},
					},
				},
				From: []v1net.NetworkPolicyPeer{
					{
						PodSelector: &metav1.LabelSelector{
							MatchLabels: map[string]string{"app": "client"},
						},
					},
				},
			},
		}, nil, allPolicyTypes)

	name := "kube_np_testns_np1"
	baseDn := makeNp(nil, nil, name).GetDn()
	np1SDnI := fmt.Sprintf("%s/subj-networkpolicy-ingress", baseDn)

	// Rule for named port "http" on ingress - resolves to pod's container port 8080
	rule_1_0 := apicapi.NewHostprotRule(np1SDnI, "0_0-ipv4__np1")
	rule_1_0.SetAttr("direction", "ingress")
	rule_1_0.SetAttr("ethertype", "ipv4")
	rule_1_0.SetAttr("protocol", "tcp")
	rule_1_0.SetAttr("fromPort", "8080")
	rule_1_0.AddChild(apicapi.NewHostprotRemoteIp(rule_1_0.GetDn(), "1.1.1.1"))

	var npTests = []npTest{
		{test_np,
			makeNp(apicapi.ApicSlice{rule_1_0}, nil, name),
			&npTestAugment{
				[]*v1.Service{},
				[]*discovery.EndpointSlice{},
			}, "ingress-named-port"},
	}

	initCont := func() *testAciController {
		cont := testController()
		cont.config.AciPolicyTenant = "test-tenant"
		cont.config.NodeServiceIpPool = []ipam.IpRange{
			{Start: net.ParseIP("10.1.1.2"), End: net.ParseIP("10.1.1.3")},
		}
		cont.config.PodIpPool = []ipam.IpRange{
			{Start: net.ParseIP("10.1.1.2"), End: net.ParseIP("10.1.255.254")},
		}
		cont.AciController.initIpam()
		cont.fakeNamespaceSource.Add(namespaceLabel("testns",
			map[string]string{"test": "testv"}))
		return cont
	}

	targetPorts := []v1.ContainerPort{
		{Name: "http", ContainerPort: int32(8080)},
	}

	addPod := func(cont *testAciController, namespace string,
		name string, labels map[string]string, ports []v1.ContainerPort) {
		pod := &v1.Pod{
			Spec: v1.PodSpec{
				NodeName: "test-node",
				Containers: []v1.Container{
					{
						Ports: ports,
					},
				},
			},
			ObjectMeta: metav1.ObjectMeta{
				Namespace: namespace,
				Name:      name,
				Labels:    labels,
			},
			Status: v1.PodStatus{
				PodIP: "1.1.1.1",
			},
		}
		cont.fakePodSource.Add(pod)
	}

	for ix := range npTests {
		cont := initCont()
		cont.log.Info("Starting podsfirst ", npTests[ix].desc)
		addPod(cont, "testns", "target-pod", map[string]string{"app": "target"}, targetPorts)
		addPod(cont, "testns", "client-pod", map[string]string{"app": "client"}, nil)
		addServices(cont, npTests[ix].augment)
		cont.run()
		cont.fakeNetworkPolicySource.Add(npTests[ix].netPol)
		checkNp(t, &npTests[ix], "podsfirst", cont)
		cont.log.Info("Starting delete ", npTests[ix].desc)
		cont.fakeNetworkPolicySource.Delete(npTests[ix].netPol)
		checkDelete(t, npTests[0], cont)
		cont.stop()
	}
}

// TestNetworkPolicyIngressMultipleNamedPorts tests ingress with multiple named ports.
func TestNetworkPolicyIngressMultipleNamedPorts(t *testing.T) {
	// NetworkPolicy with multiple ingress named ports
	test_np := netpol("testns", "np1", &metav1.LabelSelector{
		MatchLabels: map[string]string{"app": "target"},
	},
		[]v1net.NetworkPolicyIngressRule{
			{
				Ports: []v1net.NetworkPolicyPort{
					{Protocol: func() *v1.Protocol { a := v1.ProtocolTCP; return &a }(),
						Port: &intstr.IntOrString{Type: intstr.String, StrVal: "http"},
					},
					{Protocol: func() *v1.Protocol { a := v1.ProtocolTCP; return &a }(),
						Port: &intstr.IntOrString{Type: intstr.String, StrVal: "admin"},
					},
				},
				From: []v1net.NetworkPolicyPeer{
					{
						PodSelector: &metav1.LabelSelector{
							MatchLabels: map[string]string{"app": "client"},
						},
					},
				},
			},
		}, nil, allPolicyTypes)

	name := "kube_np_testns_np1"
	baseDn := makeNp(nil, nil, name).GetDn()
	np1SDnI := fmt.Sprintf("%s/subj-networkpolicy-ingress", baseDn)

	// Rules for multiple named ports with unique names - resolve to pod container ports
	rule_1_0 := apicapi.NewHostprotRule(np1SDnI, "0_0-ipv4__np1")
	rule_1_0.SetAttr("direction", "ingress")
	rule_1_0.SetAttr("ethertype", "ipv4")
	rule_1_0.SetAttr("protocol", "tcp")
	rule_1_0.SetAttr("fromPort", "8080")
	rule_1_0.AddChild(apicapi.NewHostprotRemoteIp(rule_1_0.GetDn(), "1.1.1.1"))

	rule_1_1 := apicapi.NewHostprotRule(np1SDnI, "0_1-ipv4__np1")
	rule_1_1.SetAttr("direction", "ingress")
	rule_1_1.SetAttr("ethertype", "ipv4")
	rule_1_1.SetAttr("protocol", "tcp")
	rule_1_1.SetAttr("fromPort", "9000")
	rule_1_1.AddChild(apicapi.NewHostprotRemoteIp(rule_1_1.GetDn(), "1.1.1.1"))

	var npTests = []npTest{
		{test_np,
			makeNp(apicapi.ApicSlice{rule_1_0, rule_1_1}, nil, name),
			&npTestAugment{
				[]*v1.Service{},
				[]*discovery.EndpointSlice{},
			}, "ingress-multiple-named-ports"},
	}

	initCont := func() *testAciController {
		cont := testController()
		cont.config.AciPolicyTenant = "test-tenant"
		cont.config.NodeServiceIpPool = []ipam.IpRange{
			{Start: net.ParseIP("10.1.1.2"), End: net.ParseIP("10.1.1.3")},
		}
		cont.config.PodIpPool = []ipam.IpRange{
			{Start: net.ParseIP("10.1.1.2"), End: net.ParseIP("10.1.255.254")},
		}
		cont.AciController.initIpam()
		cont.fakeNamespaceSource.Add(namespaceLabel("testns",
			map[string]string{"test": "testv"}))
		return cont
	}

	targetPorts := []v1.ContainerPort{
		{Name: "http", ContainerPort: int32(8080)},
		{Name: "admin", ContainerPort: int32(9000)},
	}

	addPod := func(cont *testAciController, namespace string,
		name string, labels map[string]string, ports []v1.ContainerPort) {
		pod := &v1.Pod{
			Spec: v1.PodSpec{
				NodeName: "test-node",
				Containers: []v1.Container{
					{
						Ports: ports,
					},
				},
			},
			ObjectMeta: metav1.ObjectMeta{
				Namespace: namespace,
				Name:      name,
				Labels:    labels,
			},
			Status: v1.PodStatus{
				PodIP: "1.1.1.1",
			},
		}
		cont.fakePodSource.Add(pod)
	}

	for ix := range npTests {
		cont := initCont()
		cont.log.Info("Starting podsfirst ", npTests[ix].desc)
		addPod(cont, "testns", "target-pod", map[string]string{"app": "target"}, targetPorts)
		addPod(cont, "testns", "client-pod", map[string]string{"app": "client"}, nil)
		addServices(cont, npTests[ix].augment)
		cont.run()
		cont.fakeNetworkPolicySource.Add(npTests[ix].netPol)
		checkNp(t, &npTests[ix], "podsfirst", cont)
		cont.log.Info("Starting delete ", npTests[ix].desc)
		cont.fakeNetworkPolicySource.Delete(npTests[ix].netPol)
		checkDelete(t, npTests[0], cont)
		cont.stop()
	}
}

// TestBuildLocalNetPolSubjRulesEgressNamedPort tests that buildLocalNetPolSubjRules
// correctly processes a named egress port in HppDirect mode. Resolution of the
// named port to a numeric port happens via resolvedPeerPorts (populated by
// resolveNetPolPeersAndPorts / ctrPortNameCache). This test constructs resolved
// directly to focus on buildLocalNetPolSubjRules behaviour.
func TestBuildLocalNetPolSubjRulesEgressNamedPort(t *testing.T) {
	cont := getContWithEnabledLocalHpp()
	cont.run()
	defer cont.stop()

	// Simulate the result of resolveNetPolPeersAndPorts for egress no-To with
	// named port "http" resolved to port 80 (portScoped since IPs are per-pod).
	resolved := &resolvedPeerPorts{
		entries: []resolvedPortEntry{
			{proto: "tcp", portName: "http", fromPort: "80", portScoped: true,
				ipsV4: []string{"10.1.1.10"}},
		},
	}

	subj := &hppv1.HostprotSubj{}
	cont.buildLocalNetPolSubjRules(subj, "egress", resolved, nil, "", make(map[string]bool))

	expectedRicName := util.CreateHashFromNetPolPeersWithNamedPort(
		nil, "", "tcp", "http", "80")
	assert.Equal(t, 1, len(subj.HostprotRule), "Should have 1 rule for resolved named port")
	assert.Equal(t, expectedRicName+"-ipv4__tcp-80", subj.HostprotRule[0].Name)
	assert.Equal(t, "egress", subj.HostprotRule[0].Direction)
	assert.Equal(t, "ipv4", subj.HostprotRule[0].Ethertype)
	assert.Equal(t, "tcp", subj.HostprotRule[0].Protocol)
	assert.Equal(t, "80", subj.HostprotRule[0].FromPort)

	// A named-port entry with no IPs in a family must not emit an empty RIC
	// rule, which the dataplane would treat as matching any address.
	resolved.entries[0].ipsV4 = nil
	subj = &hppv1.HostprotSubj{}
	cont.buildLocalNetPolSubjRules(subj, "egress", resolved, nil, "", make(map[string]bool))
	assert.Empty(t, subj.HostprotRule)
}

func TestBuildLocalNetPolSubjRulesDistinguishesNamedPortsAtSameNumber(t *testing.T) {
	cont := getContWithEnabledLocalHpp()
	proto := v1.ProtocolTCP
	http := intstr.FromString("http")
	metrics := intstr.FromString("metrics")
	peers := []v1net.NetworkPolicyPeer{{
		PodSelector: &metav1.LabelSelector{
			MatchLabels: map[string]string{"app": "backend"},
		},
	}}
	ports := []v1net.NetworkPolicyPort{
		{Protocol: &proto, Port: &http},
		{Protocol: &proto, Port: &metrics},
	}
	peerPods := []*v1.Pod{
		{
			ObjectMeta: metav1.ObjectMeta{
				Namespace: "testns",
				Name:      "http-pod",
				Labels:    map[string]string{"app": "backend"},
			},
			Spec: v1.PodSpec{Containers: []v1.Container{{
				Ports: []v1.ContainerPort{{Name: "http", ContainerPort: 8080}},
			}}},
			Status: v1.PodStatus{
				PodIP:  "10.1.1.10",
				PodIPs: []v1.PodIP{{IP: "10.1.1.10"}},
			},
		},
		{
			ObjectMeta: metav1.ObjectMeta{
				Namespace: "testns",
				Name:      "metrics-pod",
				Labels:    map[string]string{"app": "backend"},
			},
			Spec: v1.PodSpec{Containers: []v1.Container{{
				Ports: []v1.ContainerPort{{Name: "metrics", ContainerPort: 8080}},
			}}},
			Status: v1.PodStatus{
				PodIP:  "10.1.1.11",
				PodIPs: []v1.PodIP{{IP: "10.1.1.11"}},
			},
		},
	}
	peerNs := map[string]*v1.Namespace{
		"testns": {ObjectMeta: metav1.ObjectMeta{Name: "testns"}},
	}
	np := &v1net.NetworkPolicy{
		ObjectMeta: metav1.ObjectMeta{Name: "test-np", Namespace: "testns"},
	}

	resolved := cont.resolveNetPolPeersAndPorts("egress", peers, ports,
		peerPods, peerNs, np, logrus.New().WithField("test", t.Name()))
	assert.Len(t, resolved.entries, 2)

	entriesByName := make(map[string]resolvedPortEntry)
	for _, entry := range resolved.entries {
		entriesByName[entry.portName] = entry
	}
	assert.Equal(t, "8080", entriesByName["http"].fromPort)
	assert.Equal(t, []string{"10.1.1.10"}, entriesByName["http"].ipsV4)
	assert.Equal(t, "8080", entriesByName["metrics"].fromPort)
	assert.Equal(t, []string{"10.1.1.11"}, entriesByName["metrics"].ipsV4)

	subj := &hppv1.HostprotSubj{}
	rics := make(map[string]bool)
	cont.buildLocalNetPolSubjRules(subj, "egress", resolved, peers, "testns", rics)

	httpRic := util.CreateHashFromNetPolPeersWithNamedPort(
		peers, "testns", "tcp", "http", "8080") + "-ipv4"
	metricsRic := util.CreateHashFromNetPolPeersWithNamedPort(
		peers, "testns", "tcp", "metrics", "8080") + "-ipv4"
	assert.NotEqual(t, httpRic, metricsRic)
	assert.Equal(t, []string{"10.1.1.10"}, cont.remoteIpCache[httpRic])
	assert.Equal(t, []string{"10.1.1.11"}, cont.remoteIpCache[metricsRic])
	assert.True(t, rics[httpRic])
	assert.True(t, rics[metricsRic])
	assert.Len(t, subj.HostprotRule, 2)

	ruleRics := make(map[string]bool)
	for _, rule := range subj.HostprotRule {
		ruleRics[rule.RsRemoteIpContainer] = true
	}
	assert.True(t, ruleRics[httpRic])
	assert.True(t, ruleRics[metricsRic])
}

// TestBuildLocalNetPolSubjRulesEgressMultipleNamedPorts tests that
// buildLocalNetPolSubjRules produces unique rule names when multiple named ports
// resolve to multiple numeric ports in HppDirect mode. This mirrors the
// TestNetworkPolicyEgressMultipleNamedPortsUniqueRuleNames test for the local path.
func TestBuildLocalNetPolSubjRulesEgressMultipleNamedPorts(t *testing.T) {
	cont := getContWithEnabledLocalHpp()
	cont.run()
	defer cont.stop()

	// Simulate the result of resolveNetPolPeersAndPorts: "http" resolved to ports
	// 80 and 8080 (two pods), "https" to port 443. Each entry is portScoped.
	resolved := &resolvedPeerPorts{
		entries: []resolvedPortEntry{
			{proto: "tcp", portName: "http", fromPort: "80", portScoped: true, ipsV4: []string{"10.1.1.10"}},
			{proto: "tcp", portName: "http", fromPort: "8080", portScoped: true, ipsV4: []string{"10.1.1.11"}},
			{proto: "tcp", portName: "https", fromPort: "443", portScoped: true, ipsV4: []string{"10.1.1.10"}},
		},
	}

	subj := &hppv1.HostprotSubj{}
	cont.buildLocalNetPolSubjRules(subj, "egress", resolved, nil, "", make(map[string]bool))

	// Expect 3 rules: http→80, http→8080, https→443
	assert.Equal(t, 3, len(subj.HostprotRule),
		"Should have 3 rules: http resolves to 80+8080, https to 443")

	// Verify all rule names are unique
	ruleNames := make(map[string]bool)
	for _, rule := range subj.HostprotRule {
		assert.False(t, ruleNames[rule.Name], "Duplicate rule name: %s", rule.Name)
		ruleNames[rule.Name] = true
		assert.Equal(t, "egress", rule.Direction)
		assert.Equal(t, "tcp", rule.Protocol)
	}

	// Verify all expected ports are present
	ports := make(map[string]bool)
	for _, rule := range subj.HostprotRule {
		ports[rule.FromPort] = true
	}
	assert.True(t, ports["80"], "Port 80 should be present")
	assert.True(t, ports["8080"], "Port 8080 should be present")
	assert.True(t, ports["443"], "Port 443 should be present")
}

// TestBuildLocalNetPolSubjRulesIngressNamedPort tests that buildLocalNetPolSubjRules
// correctly resolves a named ingress port via pod selector in HppDirect mode.
// The named port "http" resolves to 8080 from matching pods' container ports.
func TestBuildLocalNetPolSubjRulesIngressNamedPort(t *testing.T) {
	cont := getContWithEnabledLocalHpp()
	cont.run()
	defer cont.stop()

	np := netpol("testns", "np1", &metav1.LabelSelector{
		MatchLabels: map[string]string{"app": "target"},
	},
		[]v1net.NetworkPolicyIngressRule{
			{
				Ports: []v1net.NetworkPolicyPort{
					{Protocol: func() *v1.Protocol { a := v1.ProtocolTCP; return &a }(),
						Port: &intstr.IntOrString{Type: intstr.String, StrVal: "http"},
					},
				},
				From: []v1net.NetworkPolicyPeer{
					{
						PodSelector: &metav1.LabelSelector{
							MatchLabels: map[string]string{"app": "client"},
						},
					},
				},
			},
		}, nil, allPolicyTypes)

	// Add pod matching the network policy's podSelector
	pod := &v1.Pod{
		Spec: v1.PodSpec{
			NodeName: "test-node",
			Containers: []v1.Container{
				{
					Ports: []v1.ContainerPort{
						{Name: "http", ContainerPort: int32(8080)},
					},
				},
			},
		},
		ObjectMeta: metav1.ObjectMeta{
			Namespace: "testns",
			Name:      "target-pod",
			Labels:    map[string]string{"app": "target"},
		},
		Status: v1.PodStatus{PodIP: "1.1.1.2"},
	}
	cont.fakePodSource.Add(pod)
	cont.fakeNetworkPolicySource.Add(np)

	// Wait for subject indexing, not asynchronous cache publication.
	npKey := "testns/np1"
	tu.WaitFor(t, "selected-subject-pod", 500*time.Millisecond,
		func(last bool) (bool, error) {
			return len(cont.netPolPods.GetPodForObj(npKey)) == 1, nil
		})

	podKeys := cont.netPolPods.GetPodForObj(npKey)
	portMap := cont.getIngressNamedPortNums(podKeys, "http")

	// Named port "http" should resolve to 8080 from pod's container port.
	assert.True(t, portMap[8080], "Port 8080 should be in portMap from pod")

	// Build resolved directly: port entries from the named-port resolution.
	var entries []resolvedPortEntry
	for portNum := range portMap {
		entries = append(entries, resolvedPortEntry{proto: "tcp", fromPort: fmt.Sprintf("%d", portNum), ipsV4: []string{"1.1.1.3"}})
	}
	resolved := &resolvedPeerPorts{
		entries: entries,
	}

	subj := &hppv1.HostprotSubj{}
	cont.buildLocalNetPolSubjRules(subj, "ingress", resolved, np.Spec.Ingress[0].From, "testns", make(map[string]bool))

	assert.Equal(t, 1, len(subj.HostprotRule), "Should have exactly 1 rule for named port")
	assert.Equal(t, "ingress", subj.HostprotRule[0].Direction)
	assert.Equal(t, "tcp", subj.HostprotRule[0].Protocol)
	assert.Equal(t, "8080", subj.HostprotRule[0].FromPort)
}

// TestBuildLocalServiceAugmentNamedPort tests that buildServiceAugment correctly
// produces local HostprotRule entries (not APIC objects) for service augmentation
// with named ports in HppDirect mode.
func TestBuildLocalServiceAugmentNamedPort(t *testing.T) {
	cont := getContWithEnabledLocalHpp()

	logger := cont.log.WithField("test", "local-svc-augment-named-port")

	// Set up service in the indexer
	service := npservice("testns", "service1", "9.0.0.42",
		[]v1.ServicePort{
			servicePortNamed("http", v1.ProtocolTCP, 8080, "http"),
		})
	assert.NoError(t, cont.serviceIndexer.Add(service))

	svcKey := "testns/service1"

	// Populate targetPortIndex with a named port entry that references the service.
	cont.indexMutex.Lock()
	cont.targetPortIndex["TCP-name-http"] = targetSourcesByService{svcKey: targetPortFromSlice}
	httpEntry := &namedPortServiceIndexPort{
		resolvedPortBySlice:    map[string]int{"slice1": 80},
		sliceKeysByPodPortName: map[string]map[int]map[string]bool{"http": {80: {"slice1": true}}},
	}
	svcEntry := namedPortServiceIndexEntry{
		ports: map[portNameProtocol]*namedPortServiceIndexPort{
			{"http", v1.ProtocolTCP}: httpEntry,
		},
	}
	cont.namedPortServiceIndex[svcKey] = svcEntry
	cont.indexMutex.Unlock()

	// Build service augment with named port
	localsubj := &hppv1.HostprotSubj{}
	portRemoteSubs := map[string]*portRemoteSubnet{
		"TCP-name-http": {
			port: &v1net.NetworkPolicyPort{
				Protocol: func() *v1.Protocol { a := v1.ProtocolTCP; return &a }(),
				Port:     &intstr.IntOrString{Type: intstr.String, StrVal: "http"},
			},
			subnetMap: map[string]bool{"0.0.0.0/0": true},
		},
	}

	cont.buildServiceAugment(nil, localsubj, portRemoteSubs, logger)

	// Should produce a local rule for service ClusterIP:port
	assert.GreaterOrEqual(t, len(localsubj.HostprotRule), 1,
		"Should have at least 1 service augment rule")

	// Find the service augment rule
	found := false
	for _, rule := range localsubj.HostprotRule {
		if rule.FromPort == "8080" && rule.Protocol == "tcp" {
			found = true
			assert.Equal(t, "egress", rule.Direction)
			assert.Equal(t, "ipv4", rule.Ethertype)
			// In HppDirect mode, remote IPs go to HostprotServiceRemoteIps
			assert.Contains(t, rule.HostprotServiceRemoteIps, "9.0.0.42",
				"Service ClusterIP should be in remote IPs")
			break
		}
	}
	assert.True(t, found, "Should find service augment rule with port 8080")
}

// TestBuildLocalNetPolSubjRulesEgressIPBlockNamedPort tests that egress rules
// with IPBlock peers and named ports do NOT include IPBlock CIDRs in port-scoped
// rules, since named ports cannot be resolved for non-pod destinations.
func TestBuildLocalNetPolSubjRulesEgressIPBlockNamedPort(t *testing.T) {
	cont := getContWithEnabledLocalHpp()
	cont.run()
	defer cont.stop()

	// Simulate resolved egress state: one port-scoped entry (from named port)
	// with pod IPs, plus ipBlockSubsV4 from an IPBlock peer in the same rule.
	resolved := &resolvedPeerPorts{
		entries: []resolvedPortEntry{
			{
				proto:      "tcp",
				portName:   "http",
				fromPort:   "80",
				ipsV4:      []string{"10.0.0.1", "10.0.0.2"},
				portScoped: true,
			},
		},
		ipBlockSubsV4: []string{"1.1.1.0/24"},
	}

	peers := []v1net.NetworkPolicyPeer{
		{PodSelector: &metav1.LabelSelector{MatchLabels: map[string]string{"app": "web"}}},
	}

	subj := &hppv1.HostprotSubj{}
	cont.buildLocalNetPolSubjRules(subj, "egress", resolved, peers, "testns", make(map[string]bool))

	// With the new behavior, port-scoped egress rules should NOT include
	// the IPBlock CIDRs (1.1.1.0/24). Pod-level filtering is handled by
	// the RsRemoteIpContainer reference pointing to a RIC with resolved IPs.
	assert.Equal(t, 1, len(subj.HostprotRule), "Should have 1 rule")
	rule := subj.HostprotRule[0]
	assert.Equal(t, "egress", rule.Direction)
	assert.Equal(t, "tcp", rule.Protocol)
	assert.Equal(t, "80", rule.FromPort)

	// RIC reference should be set for pod peers
	assert.NotEmpty(t, rule.RsRemoteIpContainer,
		"RsRemoteIpContainer should be set for pod peers")
}

// TestNetworkPolicyIngressNamedPortEmptySelector verifies that when a
// NetworkPolicy has an empty PodSelector (applying to all pods in the
// namespace) and an ingress rule with a named port, the named port is
// resolved directly from the selected Pods.
func TestNetworkPolicyIngressNamedPortEmptySelector(t *testing.T) {
	// NP applies to ALL pods in "testns" (empty PodSelector).
	// Ingress allows traffic on the named port "http" from any source.
	test_np := netpol("testns", "np1", &metav1.LabelSelector{},
		[]v1net.NetworkPolicyIngressRule{
			{
				Ports: []v1net.NetworkPolicyPort{
					{Protocol: func() *v1.Protocol { a := v1.ProtocolTCP; return &a }(),
						Port: &intstr.IntOrString{Type: intstr.String, StrVal: "http"},
					},
				},
				// No From clause → allow ingress from all peers.
			},
		}, nil, allPolicyTypes)

	name := "kube_np_testns_np1"
	baseDn := makeNp(nil, nil, name).GetDn()
	np1SDnI := fmt.Sprintf("%s/subj-networkpolicy-ingress", baseDn)

	rule_http_8080 := apicapi.NewHostprotRule(np1SDnI, "0_0-ipv4__np1")
	rule_http_8080.SetAttr("direction", "ingress")
	rule_http_8080.SetAttr("ethertype", "ipv4")
	rule_http_8080.SetAttr("protocol", "tcp")
	rule_http_8080.SetAttr("fromPort", "8080")

	initCont := func() *testAciController {
		cont := testController()
		cont.config.AciPolicyTenant = "test-tenant"
		cont.config.NodeServiceIpPool = []ipam.IpRange{
			{Start: net.ParseIP("10.1.1.2"), End: net.ParseIP("10.1.1.3")},
		}
		cont.config.PodIpPool = []ipam.IpRange{
			{Start: net.ParseIP("10.1.1.2"), End: net.ParseIP("10.1.255.254")},
		}
		cont.AciController.initIpam()
		cont.fakeNamespaceSource.Add(namespaceLabel("testns",
			map[string]string{"test": "testv"}))
		return cont
	}

	// A pod in "testns" that exposes the named port "http" on 8080.
	pod := &v1.Pod{
		Spec: v1.PodSpec{
			NodeName: "test-node",
			Containers: []v1.Container{
				{
					Ports: []v1.ContainerPort{
						{Name: "http", ContainerPort: 8080, Protocol: v1.ProtocolTCP},
					},
				},
			},
		},
		ObjectMeta: metav1.ObjectMeta{
			Namespace: "testns",
			Name:      "target-pod",
			Labels:    map[string]string{"app": "target"},
		},
		Status: v1.PodStatus{PodIP: "1.1.1.2"},
	}

	cont := initCont()
	cont.fakePodSource.Add(pod)
	cont.run()
	cont.fakeNetworkPolicySource.Add(test_np)

	key := cont.aciNameForKey("np", "testns/np1")
	tu.WaitFor(t, "ingress-named-port-empty-selector", 3500*time.Millisecond,
		func(last bool) (bool, error) {
			desiredState := cont.apicConn.GetDesiredState(key)
			if len(desiredState) == 0 {
				return false, nil
			}
			for _, obj := range desiredState {
				hpp, ok := obj["hostprotPol"]
				if !ok || hpp == nil {
					continue
				}
				for _, child := range hpp.Children {
					subj, ok := child["hostprotSubj"]
					if !ok || subj == nil {
						continue
					}
					if subj.Attributes["name"] != "networkpolicy-ingress" {
						continue
					}
					for _, rc := range subj.Children {
						rule, ok := rc["hostprotRule"]
						if !ok || rule == nil {
							continue
						}
						if rule.Attributes["fromPort"] == "8080" {
							return true, nil
						}
					}
				}
			}
			if last {
				t.Logf("ingress-named-port-empty-selector: desiredState=%v", desiredState)
			}
			return false, nil
		})

	// Verify the HPP disappears when the NP is deleted.
	cont.fakeNetworkPolicySource.Delete(test_np)
	tu.WaitFor(t, "ingress-named-port-empty-selector-delete", 1*time.Second,
		func(last bool) (bool, error) {
			return len(cont.apicConn.GetDesiredState(key)) == 0, nil
		})

	cont.stop()
}

func TestIngressNamedPortSubjectSelectors(t *testing.T) {
	for _, tc := range []struct {
		name     string
		selector metav1.LabelSelector
		want     map[int]bool
	}{
		{"exact-empty", metav1.LabelSelector{}, map[int]bool{8080: true, 8081: true, 9090: true}},
		{"equivalent-empty", metav1.LabelSelector{MatchLabels: map[string]string{}}, map[int]bool{8080: true, 8081: true, 9090: true}},
		{"non-empty", metav1.LabelSelector{MatchLabels: map[string]string{"app": "target"}}, map[int]bool{8080: true, 8081: true}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cont := testController()
			assert.NoError(t, cont.namespaceIndexer.Add(namespaceLabel("testns", nil)))
			assert.NoError(t, cont.namespaceIndexer.Add(namespaceLabel("otherns", nil)))
			for _, subject := range []struct {
				namespace, name, app string
				port                 int32
				ip                   string
			}{
				{"testns", "target-a", "target", 8080, "1.1.1.2"},
				{"testns", "target-b", "target", 8081, "1.1.1.3"},
				{"testns", "not-selected", "other", 9090, "1.1.1.4"},
				{"testns", "pending", "target", 9988, ""},
				{"otherns", "other-namespace", "target", 9999, "1.2.1.2"},
			} {
				pod := &v1.Pod{
					ObjectMeta: metav1.ObjectMeta{
						Namespace: subject.namespace, Name: subject.name,
						Labels: map[string]string{"app": subject.app},
					},
					Spec: v1.PodSpec{Containers: []v1.Container{{
						Name: "app", Ports: []v1.ContainerPort{{Name: "http", ContainerPort: subject.port}},
					}}},
					Status: v1.PodStatus{PodIP: subject.ip},
				}
				assert.NoError(t, cont.podIndexer.Add(pod))
			}
			np := netpol("testns", "named-ingress", &tc.selector,
				[]v1net.NetworkPolicyIngressRule{{Ports: []v1net.NetworkPolicyPort{{
					Port: &intstr.IntOrString{Type: intstr.String, StrVal: "http"},
				}}}}, nil, allPolicyTypes)
			assert.NoError(t, cont.networkPolicyIndexer.Add(np))
			cont.netPolPods.UpdateSelectorObjNoCallback(np)
			podKeys := cont.netPolPods.GetPodForObj("testns/named-ingress")
			// Selector scans can include unaddressed Pods; rendering must still exclude them.
			assert.Contains(t, podKeys, "testns/pending")

			assert.Empty(t, cont.ctrPortNameCache)
			assert.Equal(t, tc.want, cont.getIngressNamedPortNums(podKeys, "http"))
			resolved := cont.resolveNetPolPeersAndPorts("ingress", nil,
				np.Spec.Ingress[0].Ports, nil, nil, np, cont.log.WithField("test", t.Name()))
			var gotPorts, wantPorts []string
			for _, entry := range resolved.entries {
				gotPorts = append(gotPorts, entry.fromPort)
			}
			for port := range tc.want {
				wantPorts = append(wantPorts, fmt.Sprint(port))
			}
			assert.ElementsMatch(t, wantPorts, gotPorts)
			assert.Empty(t, cont.ctrPortNameCache)

			// Recheck eligibility when a selector change reintroduces the pending Pod.
			unmatched := np.DeepCopy()
			unmatched.Spec.PodSelector = metav1.LabelSelector{MatchLabels: map[string]string{"app": "absent"}}
			assert.NoError(t, cont.networkPolicyIndexer.Update(unmatched))
			cont.netPolPods.UpdateSelectorObjNoCallback(unmatched)
			assert.Empty(t, cont.netPolPods.GetPodForObj("testns/named-ingress"))
			assert.NoError(t, cont.networkPolicyIndexer.Update(np))
			cont.netPolPods.UpdateSelectorObjNoCallback(np)
			assert.Contains(t, cont.netPolPods.GetPodForObj("testns/named-ingress"), "testns/pending")
			resolved = cont.resolveNetPolPeersAndPorts("ingress", nil,
				np.Spec.Ingress[0].Ports, nil, nil, np, cont.log.WithField("test", t.Name()))
			gotPorts = nil
			for _, entry := range resolved.entries {
				gotPorts = append(gotPorts, entry.fromPort)
			}
			assert.ElementsMatch(t, wantPorts, gotPorts)
		})
	}
}

func TestGetIngressNamedPortNums(t *testing.T) {
	port := func(number int32) []v1.ContainerPort {
		return []v1.ContainerPort{{Name: "http", ContainerPort: number, Protocol: v1.ProtocolTCP}}
	}
	regular := &v1.Pod{ObjectMeta: metav1.ObjectMeta{Namespace: "testns", Name: "regular"},
		Spec:   v1.PodSpec{Containers: []v1.Container{{Name: "app", Ports: port(8080)}}},
		Status: v1.PodStatus{PodIP: "1.1.1.2"}}
	init := &v1.Pod{ObjectMeta: metav1.ObjectMeta{Namespace: "testns", Name: "init"},
		Spec:   v1.PodSpec{InitContainers: []v1.Container{{Name: "init", Ports: port(8081)}}},
		Status: v1.PodStatus{PodIP: "1.1.1.3"}}
	restartAlways := v1.ContainerRestartPolicyAlways
	sidecar := &v1.Pod{ObjectMeta: metav1.ObjectMeta{Namespace: "testns", Name: "sidecar"},
		Spec:   v1.PodSpec{InitContainers: []v1.Container{{Name: "sidecar", RestartPolicy: &restartAlways, Ports: port(8082)}}},
		Status: v1.PodStatus{PodIP: "1.1.1.4"}}
	hostNetwork := &v1.Pod{ObjectMeta: metav1.ObjectMeta{Namespace: "testns", Name: "host-network"},
		Spec:   v1.PodSpec{HostNetwork: true, Containers: []v1.Container{{Name: "app", Ports: port(9999)}}},
		Status: v1.PodStatus{PodIP: "192.168.1.2"}}
	noIP := &v1.Pod{ObjectMeta: metav1.ObjectMeta{Namespace: "testns", Name: "no-ip"},
		Spec: v1.PodSpec{Containers: []v1.Container{{Name: "app", Ports: port(9988)}}}}
	// Duplicate names are a defensive fixture, not a supported Pod configuration.
	// Preserve ordinary-container precedence over init containers.
	firstMatch := &v1.Pod{ObjectMeta: metav1.ObjectMeta{Namespace: "testns", Name: "first-match"},
		Spec: v1.PodSpec{Containers: []v1.Container{{Name: "app", Ports: port(8083)}},
			InitContainers: []v1.Container{{Name: "init", Ports: port(9093)}}},
		Status: v1.PodStatus{PodIP: "1.1.1.5"}}
	for _, tc := range []struct {
		name     string
		pods     []*v1.Pod
		portName string
		want     map[int]bool
	}{
		{"no-subjects", nil, "http", map[int]bool{}},
		{"regular-container", []*v1.Pod{regular}, "http", map[int]bool{8080: true}},
		{"ordinary-init-container", []*v1.Pod{init}, "http", map[int]bool{8081: true}},
		{"restartable-init-container", []*v1.Pod{sidecar}, "http", map[int]bool{8082: true}},
		{"host-network-excluded", []*v1.Pod{hostNetwork}, "http", map[int]bool{}},
		{"pod-without-ip-excluded", []*v1.Pod{noIP}, "http", map[int]bool{}},
		{"mixed-subjects", []*v1.Pod{regular, init, sidecar, hostNetwork, noIP}, "http", map[int]bool{8080: true, 8081: true, 8082: true}},
		{"missing-port-name", []*v1.Pod{regular, init}, "absent", map[int]bool{}},
		{"first-match-precedence", []*v1.Pod{firstMatch}, "http", map[int]bool{8083: true}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cont := testController()
			podKeys := []string{"testns/missing-from-informer"}
			for _, pod := range tc.pods {
				assert.NoError(t, cont.podIndexer.Add(pod))
				podKeys = append(podKeys, pod.Namespace+"/"+pod.Name)
			}
			assert.Empty(t, cont.ctrPortNameCache)
			assert.Equal(t, tc.want, cont.getIngressNamedPortNums(podKeys, tc.portName))
			assert.Empty(t, cont.ctrPortNameCache)
		})
	}

	t.Run("egress-still-includes-no-ip-and-host-network", func(t *testing.T) {
		cont := testController()
		assert.NoError(t, cont.podIndexer.Add(noIP))
		assert.NoError(t, cont.podIndexer.Add(hostNetwork))
		assert.Equal(t, map[int]bool{9988: true, 9999: true},
			cont.getPortNumsFromPortName([]string{"testns/no-ip", "testns/host-network"}, "http"))
	})
}

// TestGetServiceAugmentByPortRange exercises both range lookup paths and
// the fallback for a named target that resolves to several numbers.
func TestGetServiceAugmentByPortRange(t *testing.T) {
	logger := logrus.New().WithField("test", "TestGetServiceAugmentByPortRange")
	proto := v1.ProtocolTCP

	// Sub-test: rangeSize < len(targetPortIndex) → iterate port numbers one by one
	t.Run("RangeSmall_iteratesPortNumbers", func(t *testing.T) {
		cont := getContWithEnabledLocalHpp()

		serviceKey := "testns/svc-range-small"
		svc := npservice("testns", "svc-range-small", "10.96.1.10",
			[]v1.ServicePort{
				servicePort("p8080", v1.ProtocolTCP, 8080, 8080),
			})
		assert.NoError(t, cont.serviceIndexer.Add(svc))

		// The range starts at 8079, which has no index entry.
		// Its 4 ports are fewer than the 5 entries in the index.
		cont.indexMutex.Lock()
		for _, p := range []int{8080, 9000, 9001, 9002, 9003} {
			key := fmt.Sprintf("TCP-num-%d", p)
			svcKeys := targetSourcesByService{}
			if p == 8080 {
				svcKeys[serviceKey] = targetPortFromService
			}
			cont.targetPortIndex[key] = svcKeys
		}
		cont.indexMutex.Unlock()

		endPort := int32(8082)
		prs := &portRemoteSubnet{
			port: &v1net.NetworkPolicyPort{
				Protocol: &proto,
				Port:     &intstr.IntOrString{Type: intstr.Int, IntVal: 8079},
				EndPort:  &endPort,
			},
			subnetMap: map[string]bool{"0.0.0.0/0": true},
		}
		portAugments := make(map[string]*portServiceAugment)
		cont.getServiceAugmentByPort(prs, portAugments, logger)

		_, has8080 := portAugments[protoPortKey("tcp", "8080", "")]
		assert.True(t, has8080, "port 8080 should match a range whose start has no index entry")

		cont.indexMutex.Lock()
		for _, p := range []int{8080, 9000, 9001, 9002, 9003} {
			delete(cont.targetPortIndex, fmt.Sprintf("TCP-num-%d", p))
		}
		cont.indexMutex.Unlock()
	})

	// Sub-test: rangeSize >= len(targetPortIndex) → iterate index entries
	t.Run("RangeLarge_iteratesIndex", func(t *testing.T) {
		cont := getContWithEnabledLocalHpp()

		serviceKey := "testns/svc-range-large"
		svc := npservice("testns", "svc-range-large", "10.96.1.11",
			[]v1.ServicePort{
				servicePort("p8080", v1.ProtocolTCP, 8080, 8080),
			})
		assert.NoError(t, cont.serviceIndexer.Add(svc))

		// Range [8080, 8090] → rangeSize = 11.
		// Only one entry in index → rangeSize (11) >= len(1) → iterate index.
		cont.indexMutex.Lock()
		cont.targetPortIndex = map[string]targetSourcesByService{
			"TCP-num-8080": {serviceKey: targetPortFromService},
		}
		cont.indexMutex.Unlock()

		endPort := int32(8090)
		prs := &portRemoteSubnet{
			port: &v1net.NetworkPolicyPort{
				Protocol: &proto,
				Port:     &intstr.IntOrString{Type: intstr.Int, IntVal: 8080},
				EndPort:  &endPort,
			},
			subnetMap: map[string]bool{"0.0.0.0/0": true},
		}
		portAugments := make(map[string]*portServiceAugment)
		cont.getServiceAugmentByPort(prs, portAugments, logger)

		_, has8080 := portAugments[protoPortKey("tcp", "8080", "")]
		assert.True(t, has8080, "port 8080 should be augmented via iterate-index range path")

		cont.indexMutex.Lock()
		delete(cont.targetPortIndex, "TCP-num-8080")
		cont.indexMutex.Unlock()
	})

	// Sub-test: namedPortServiceIndex multi-resolution, all resolved ports in range
	t.Run("RangeWithNamedPortMultiResolution_allInRange", func(t *testing.T) {
		cont := getContWithEnabledLocalHpp()

		serviceKey := "testns/svc-named-multi"
		svc := npservice("testns", "svc-named-multi", "10.96.1.12",
			[]v1.ServicePort{
				servicePortNamed("p-svc", v1.ProtocolTCP, 8100, "multi"),
			})
		assert.NoError(t, cont.serviceIndexer.Add(svc))

		// Both backend numbers are in range. Neither has a scalar index entry.
		cont.indexMutex.Lock()
		cont.namedPortServiceIndex[serviceKey] = namedPortServiceIndexEntry{
			ports: map[portNameProtocol]*namedPortServiceIndexPort{
				{"p-svc", v1.ProtocolTCP}: {
					resolvedPortBySlice: map[string]int{"slice1": 8100, "slice2": 8200},
				},
			},
		}
		cont.namedTargetServices[serviceKey] = true
		cont.indexMutex.Unlock()

		endPort := int32(8201)
		prs := &portRemoteSubnet{
			port: &v1net.NetworkPolicyPort{
				Protocol: &proto,
				Port:     &intstr.IntOrString{Type: intstr.Int, IntVal: 8100},
				EndPort:  &endPort,
			},
			subnetMap: map[string]bool{"0.0.0.0/0": true},
		}
		portAugments := make(map[string]*portServiceAugment)
		cont.getServiceAugmentByPort(prs, portAugments, logger)

		_, hasMulti := portAugments[protoPortKey("tcp", "8100", "")]
		assert.True(t, hasMulti, "multi-resolution named port all-in-range should produce a service augment entry")

		cont.indexMutex.Lock()
		delete(cont.namedPortServiceIndex, serviceKey)
		delete(cont.namedTargetServices, serviceKey)
		cont.indexMutex.Unlock()
	})
}

// TestGetServiceAugmentByPortNumeric exercises the single numeric port path
// (the else-if branch at the end of getServiceAugmentByPort).
func TestGetServiceAugmentByPortNumeric(t *testing.T) {
	logger := logrus.New().WithField("test", "TestGetServiceAugmentByPortNumeric")
	proto := v1.ProtocolTCP

	cont := getContWithEnabledLocalHpp()

	serviceKey := "testns/svc-num"
	svc := npservice("testns", "svc-num", "10.96.2.1",
		[]v1.ServicePort{
			servicePort("p7070", v1.ProtocolTCP, 7070, 7070),
		})
	assert.NoError(t, cont.serviceIndexer.Add(svc))

	cont.indexMutex.Lock()
	cont.targetPortIndex["TCP-num-7070"] = targetSourcesByService{serviceKey: targetPortFromService}
	cont.indexMutex.Unlock()

	prs := &portRemoteSubnet{
		port: &v1net.NetworkPolicyPort{
			Protocol: &proto,
			Port:     &intstr.IntOrString{Type: intstr.Int, IntVal: 7070},
		},
		subnetMap: map[string]bool{"0.0.0.0/0": true},
	}
	portAugments := make(map[string]*portServiceAugment)
	cont.getServiceAugmentByPort(prs, portAugments, logger)

	_, has7070 := portAugments[protoPortKey("tcp", "7070", "")]
	assert.True(t, has7070, "numeric port 7070 should be augmented via single-port path")

	cont.indexMutex.Lock()
	delete(cont.targetPortIndex, "TCP-num-7070")
	cont.indexMutex.Unlock()
}

func TestServiceAugmentRequiresMatchingSlicePortName(t *testing.T) {
	for _, tt := range []struct {
		name   string
		subnet string
	}{
		{"by port", "0.0.0.0/0"},
		{"by subnet", "10.1.0.10/32"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			cont := newServicePolicyTestController(t, "direct")
			service := npservice("testns", "web", "10.96.0.1", []v1.ServicePort{
				servicePortNamed("public", v1.ProtocolTCP, 80, "http"),
			})
			addServicePolicyTestService(t, cont, service)
			addServicePolicyTestPod(t, cont, "backend", "10.1.0.10", v1.ContainerPort{Name: "http", Protocol: v1.ProtocolTCP, ContainerPort: 8080})
			slice := servicePolicyTestSlice("web-1", "web", "", "backend", "10.1.0.10", v1.ProtocolTCP, 8080)
			publishServicePolicyTestSlice(t, cont, slice)

			protocol, number := v1.ProtocolTCP, intstr.FromInt(8080)
			port := &v1net.NetworkPolicyPort{Protocol: &protocol, Port: &number}
			peers := map[string]*portRemoteSubnet{
				portKey(port): {port: port, subnetMap: map[string]bool{tt.subnet: true}},
			}
			logger := cont.log.WithField("test", t.Name())
			subject := &hppv1.HostprotSubj{}
			_, retry := cont.buildServiceAugment(nil, subject, peers, logger)
			assert.False(t, retry)
			assert.Empty(t, subject.HostprotRule, "an unnamed slice port must not authorize a named Service port")

			updated := slice.DeepCopy()
			updated.Ports[0] = endpointSlicePort(v1.ProtocolTCP, 8080, "public")
			assert.NoError(t, cont.endpointSliceIndexer.Update(updated))
			cont.endpointSliceUpdated(slice, updated)
			assert.False(t, cont.reconcileEndpointSlicePolicy("testns/web-1"))
			subject = &hppv1.HostprotSubj{}
			_, retry = cont.buildServiceAugment(nil, subject, peers, logger)
			assert.False(t, retry)
			if assert.Len(t, subject.HostprotRule, 1) {
				assert.Equal(t, "80", subject.HostprotRule[0].FromPort)
				assert.Equal(t, []string{"10.96.0.1"}, subject.HostprotRule[0].HostprotServiceRemoteIps)
			}
		})
	}
}

func TestServiceAugmentBySubnetChecksEachPort(t *testing.T) {
	cont := newServicePolicyTestController(t, "direct")
	service := npservice("testns", "web", "10.96.0.1", []v1.ServicePort{
		servicePort("public", v1.ProtocolTCP, 80, 8080),
		servicePort("admin", v1.ProtocolTCP, 81, 8080),
	})
	addServicePolicyTestService(t, cont, service)
	addServicePolicyTestPod(t, cont, "first", "10.1.0.10")
	addServicePolicyTestPod(t, cont, "second", "10.1.0.20")
	shared := servicePolicyTestSlice("web-1", "web", "public", "first", "10.1.0.10", v1.ProtocolTCP, 8080)
	shared.Ports = append(shared.Ports, endpointSlicePort(v1.ProtocolTCP, 8080, "admin"))
	publishServicePolicyTestSlice(t, cont, shared)
	other := servicePolicyTestSlice("other-1", "other", "admin", "second", "10.1.0.20", v1.ProtocolTCP, 8080)
	publishServicePolicyTestSlice(t, cont, other)

	protocol, number := v1.ProtocolTCP, intstr.FromInt(8080)
	prs := &portRemoteSubnet{
		port:      &v1net.NetworkPolicyPort{Protocol: &protocol, Port: &number},
		subnetMap: map[string]bool{"10.1.0.10/32": true},
	}
	logger := cont.log.WithField("test", t.Name())
	augments := make(map[string]*portServiceAugment)
	_, retry := cont.getServiceAugmentBySubnet(prs, augments, logger)
	assert.False(t, retry)
	assert.Len(t, augments, 2)
	assert.Contains(t, augments, "tcp-80")
	assert.Contains(t, augments, "tcp-81")

	relabeled := other.DeepCopy()
	relabeled.Labels[discovery.LabelServiceName] = "web"
	assert.NoError(ingressLifecycleFatalT{t}, cont.endpointSliceIndexer.Update(relabeled))
	cont.endpointSliceUpdated(other, relabeled)
	assert.False(t, cont.reconcileEndpointSlicePolicy("testns/other-1"))
	clear(augments)
	_, retry = cont.getServiceAugmentBySubnet(prs, augments, logger)
	assert.False(t, retry)
	assert.Len(t, augments, 1)
	assert.Contains(t, augments, "tcp-80")
}

func TestServicePolicyFindsRefLessSelectorPeer(t *testing.T) {
	cont := newServicePolicyTestController(t, "legacy")
	const policyKey, sliceKey = "testns/policy", "testns/web-1"
	backend := ingressLifecyclePod("testns", "backend", "web", 8080)
	addIngressLifecyclePod(t, cont, backend)
	protocol, number := v1.ProtocolTCP, intstr.FromInt(8080)
	policy := netpol("testns", "policy", &metav1.LabelSelector{}, nil, []v1net.NetworkPolicyEgressRule{{
		Ports: []v1net.NetworkPolicyPort{{Protocol: &protocol, Port: &number}},
		To: []v1net.NetworkPolicyPeer{{
			PodSelector: &metav1.LabelSelector{MatchLabels: map[string]string{"app": "web"}},
		}},
	}}, []v1net.PolicyType{v1net.PolicyTypeEgress})
	addIngressLifecyclePolicy(t, cont, policy)
	renderIngressLifecycleQueue(t, cont, policyKey)
	assert.Empty(t, servicePolicyTestFrontendPorts(t, cont, policy))

	slice := servicePolicyTestSlice("web-1", "web", "public", backend.Name, backend.Status.PodIP, v1.ProtocolTCP, 8080)
	slice.Endpoints[0].TargetRef = nil
	assert.NoError(ingressLifecycleFatalT{t}, cont.endpointSliceIndexer.Add(slice))
	cont.endpointSliceAdded(slice)
	reconcileQueuedServicePolicySlice(t, cont, sliceKey)
	renderIngressLifecycleQueue(t, cont, policyKey)
	assert.Empty(t, servicePolicyTestFrontendPorts(t, cont, policy))

	service := npservice("testns", "web", "10.96.0.1", []v1.ServicePort{
		servicePort("public", v1.ProtocolTCP, 18080, 8080),
	})
	addServicePolicyTestService(t, cont, service)
	renderIngressLifecycleQueue(t, cont, policyKey)
	assert.Equal(t, []string{"tcp/18080/10.96.0.1"}, servicePolicyTestFrontendPorts(t, cont, policy))

	assert.NoError(ingressLifecycleFatalT{t}, cont.podIndexer.Delete(backend))
	cont.podDeleted(cache.DeletedFinalStateUnknown{Key: "testns/backend", Obj: backend})
	reconcileQueuedServicePolicySlice(t, cont, sliceKey)
	renderIngressLifecycleQueue(t, cont, policyKey)
	assert.Empty(t, servicePolicyTestFrontendPorts(t, cont, policy))

	replacement := ingressLifecyclePod("testns", "replacement", "web", 8080)
	addIngressLifecyclePod(t, cont, replacement)
	reconcileQueuedServicePolicySlice(t, cont, sliceKey)
	renderIngressLifecycleQueue(t, cont, policyKey)
	assert.Equal(t, []string{"tcp/18080/10.96.0.1"}, servicePolicyTestFrontendPorts(t, cont, policy))
}

func TestServiceAugmentExcludesTerminalPodWithReusedIP(t *testing.T) {
	cont := newServicePolicyTestController(t, "legacy")
	const policyKey, sliceKey = "testns/policy", "testns/web-1"
	completed := ingressLifecyclePod("testns", "completed", "web", 8080)
	completed.Status.Phase = v1.PodSucceeded
	addIngressLifecyclePod(t, cont, completed)
	backend := ingressLifecyclePod("testns", "backend", "other", 8080)
	backend.Status.Phase = v1.PodRunning
	addIngressLifecyclePod(t, cont, backend)
	owners, err := cont.podIndexer.ByIndex(podIPIndex, backend.Status.PodIP)
	assert.NoError(t, err)
	assert.Equal(t, []interface{}{backend}, owners, "the completed Pod still exists but no longer claims its address")
	service := npservice("testns", "web", "10.96.0.1", []v1.ServicePort{
		servicePort("public", v1.ProtocolTCP, 18080, 8080),
	})
	addServicePolicyTestService(t, cont, service)
	slice := servicePolicyTestSlice("web-1", "web", "public", backend.Name, backend.Status.PodIP, v1.ProtocolTCP, 8080)
	slice.Endpoints[0].TargetRef = nil
	assert.NoError(ingressLifecycleFatalT{t}, cont.endpointSliceIndexer.Add(slice))
	cont.endpointSliceAdded(slice)
	reconcileQueuedServicePolicySlice(t, cont, sliceKey)
	assert.Equal(t, targetPortFromSlice, cont.targetPortIndex["TCP-name-http"]["testns/web"], "the sole active Pod supplies the named port http")

	protocol, name := v1.ProtocolTCP, intstr.FromString("http")
	policy := netpol("testns", "policy", &metav1.LabelSelector{}, nil, []v1net.NetworkPolicyEgressRule{{
		Ports: []v1net.NetworkPolicyPort{{Protocol: &protocol, Port: &name}},
		To: []v1net.NetworkPolicyPeer{{
			PodSelector: &metav1.LabelSelector{MatchLabels: map[string]string{"app": "web"}},
		}},
	}}, []v1net.PolicyType{v1net.PolicyTypeEgress})
	addIngressLifecyclePolicy(t, cont, policy)
	assert.Empty(t, cont.netPolPods.GetObjForPod("testns/completed"))
	assert.Empty(t, cont.netPolEgressPods.GetObjForPod("testns/completed"))
	renderIngressLifecycleQueue(t, cont, policyKey)
	assert.Empty(t, servicePolicyTestFrontendPorts(t, cont, policy), "the selected completed Pod cannot authorize the nonselected active Pod")

	selected := backend.DeepCopy()
	selected.Labels["app"] = "web"
	updateIngressLifecyclePod(t, cont, backend, selected)
	renderIngressLifecycleQueue(t, cont, policyKey)
	assert.Equal(t, []string{"tcp/18080/10.96.0.1"}, servicePolicyTestFrontendPorts(t, cont, policy))

	rebuilt := policy.DeepCopy()
	rebuilt.Spec.PodSelector.MatchLabels = map[string]string{"app": "web"}
	rebuilt.Spec.Egress[0].To[0].PodSelector = &metav1.LabelSelector{MatchExpressions: []metav1.LabelSelectorRequirement{{
		Key: "app", Operator: metav1.LabelSelectorOpIn, Values: []string{"web"},
	}}}
	assert.NoError(ingressLifecycleFatalT{t}, cont.networkPolicyIndexer.Update(rebuilt))
	cont.networkPolicyChanged(policy, rebuilt)
	assert.Equal(t, []string{"testns/backend"}, cont.netPolPods.GetPodForObj(policyKey))
	assert.Equal(t, []string{"testns/backend"}, cont.netPolEgressPods.GetPodForObj(policyKey))
	renderIngressLifecycleQueue(t, cont, policyKey)
	assert.Equal(t, []string{"tcp/18080/10.96.0.1"}, servicePolicyTestFrontendPorts(t, cont, rebuilt))
}

func TestServicePolicyQueuesHostNetworkSelectorPeer(t *testing.T) {
	for _, mode := range []string{"legacy", "optimized", "direct"} {
		t.Run(mode, func(t *testing.T) {
			cont := newServicePolicyTestController(t, mode)
			const policyKey, sliceKey = "testns/policy", "testns/web-1"
			backend := ingressLifecyclePod("testns", "backend", "web", 8080)
			backend.Spec.HostNetwork = true
			addIngressLifecyclePod(t, cont, backend)
			protocol, number := v1.ProtocolTCP, intstr.FromInt(8080)
			policy := netpol("testns", "policy", &metav1.LabelSelector{}, nil, []v1net.NetworkPolicyEgressRule{{
				Ports: []v1net.NetworkPolicyPort{{Protocol: &protocol, Port: &number}},
				To: []v1net.NetworkPolicyPeer{{
					PodSelector: &metav1.LabelSelector{MatchLabels: map[string]string{"app": "web"}},
				}},
			}}, []v1net.PolicyType{v1net.PolicyTypeEgress})
			addIngressLifecyclePolicy(t, cont, policy)
			renderIngressLifecycleQueue(t, cont, policyKey)
			service := npservice("testns", "web", "10.96.0.1", []v1.ServicePort{
				servicePort("public", v1.ProtocolTCP, 18080, 8080),
			})
			addServicePolicyTestService(t, cont, service)
			renderIngressLifecycleQueue(t, cont)

			slice := servicePolicyTestSlice("web-1", "web", "public", backend.Name, backend.Status.PodIP, v1.ProtocolTCP, 8080)
			slice.Endpoints[0].TargetRef = nil
			assert.NoError(ingressLifecycleFatalT{t}, cont.endpointSliceIndexer.Add(slice))
			cont.endpointSliceAdded(slice)
			reconcileQueuedServicePolicySlice(t, cont, sliceKey)
			renderIngressLifecycleQueue(t, cont, policyKey)
			assert.Equal(t, []string{"tcp/18080/10.96.0.1"}, servicePolicyTestFrontendPorts(t, cont, policy))
		})
	}
}

func TestNetworkPolicyEgressWithdrawnWhenPodBecomesTerminal(t *testing.T) {
	cont := newServicePolicyTestController(t, "direct")
	const podKey = "testns/backend"
	backend := ingressLifecyclePod("testns", "backend", "web", 8080)
	backend.Status.Phase = v1.PodRunning
	addIngressLifecyclePod(t, cont, backend)
	cont.updateCtrNmPortForPod(backend, podKey)
	protocol, number, name := v1.ProtocolTCP, intstr.FromInt(8080), intstr.FromString("http")
	policyTypes := []v1net.PolicyType{v1net.PolicyTypeEgress}
	peerPolicy := netpol("testns", "peer", &metav1.LabelSelector{}, nil, []v1net.NetworkPolicyEgressRule{{
		Ports: []v1net.NetworkPolicyPort{{Protocol: &protocol, Port: &number}},
		To: []v1net.NetworkPolicyPeer{{
			PodSelector: &metav1.LabelSelector{MatchLabels: map[string]string{"app": "web"}},
		}},
	}}, policyTypes)
	namedPolicy := netpol("testns", "named", &metav1.LabelSelector{}, nil, []v1net.NetworkPolicyEgressRule{{
		Ports: []v1net.NetworkPolicyPort{{Protocol: &protocol, Port: &name}},
	}}, policyTypes)
	addIngressLifecyclePolicy(t, cont, peerPolicy)
	addIngressLifecyclePolicy(t, cont, namedPolicy)
	renderIngressLifecycleQueue(t, cont, "testns/peer", "testns/named")
	egressPorts := func(policy *v1net.NetworkPolicy) []string {
		hash, err := util.CreateCanonicalHashFromNetPol(policy)
		assert.NoError(ingressLifecycleFatalT{t}, err)
		hppName := strings.ReplaceAll(cont.aciNameForKey("np", hash), "_", "-")
		ref, exists := cont.hppDirRef[hppName]
		assert.True(ingressLifecycleFatalT{t}, exists, "expected rendered HPP Direct policy")
		var ports []string
		for _, subject := range ref.HppCr.Spec.HostprotSubj {
			if subject.Name == "networkpolicy-egress" {
				for _, rule := range subject.HostprotRule {
					ports = append(ports, rule.FromPort)
				}
			}
		}
		return ports
	}
	assert.Equal(t, []string{"8080"}, egressPorts(peerPolicy))
	assert.Equal(t, []string{"8080"}, egressPorts(namedPolicy))

	failed := backend.DeepCopy()
	failed.Status.Phase = v1.PodFailed
	updateIngressLifecyclePod(t, cont, backend, failed)
	assert.NotContains(t, cont.ctrPortNameCache, "http", "completion removes the cached port declaration")
	renderIngressLifecycleQueue(t, cont, "testns/peer", "testns/named")
	assert.Empty(t, cont.netPolEgressPods.GetObjForPod(podKey))
	assert.Empty(t, egressPorts(peerPolicy))
	assert.Empty(t, egressPorts(namedPolicy))

	replacement := backend.DeepCopy()
	replacement.UID = "backend-replacement"
	replacement.Spec.Containers[0].Ports[0] = v1.ContainerPort{Name: "https", Protocol: v1.ProtocolTCP, ContainerPort: 8443}
	updateIngressLifecyclePod(t, cont, failed, replacement)
	cont.updateCtrNmPortForPod(replacement, podKey)
	assert.Empty(t, cont.getNamedPortIPMap("http"), "the old port name must not resolve against the replacement Pod")
	assert.Equal(t, map[int][]string{8443: {replacement.Status.PodIP}}, cont.getNamedPortIPMap("https"))

	renderIngressLifecycleQueue(t, cont, "testns/peer", "testns/named")
	assert.Equal(t, []string{"8080"}, egressPorts(peerPolicy))
	assert.Empty(t, egressPorts(namedPolicy))
}

func TestNetworkPolicyNamedEgressAfterSameNamePodReplacement(t *testing.T) {
	cont := newServicePolicyTestController(t, "direct")
	const podKey, policyKey, peerPolicyKey = "testns/backend", "testns/named", "testns/peer"
	backend := ingressLifecyclePod("testns", "backend", "web", 8080)
	backend.Status.Phase = v1.PodRunning
	addIngressLifecyclePod(t, cont, backend)
	reconcilePod := func(pod *v1.Pod) {
		t.Helper()
		assert.Equal(ingressLifecycleFatalT{t}, 1, cont.podQueue.Len())
		key, shutdown := cont.podQueue.Get()
		assert.False(ingressLifecycleFatalT{t}, shutdown)
		defer cont.podQueue.Done(key)
		assert.Equal(ingressLifecycleFatalT{t}, podKey, key)
		cont.updateCtrNmPortForPod(pod, podKey)
	}
	protocol, name := v1.ProtocolTCP, intstr.FromString("http")
	policy := netpol("testns", "named", &metav1.LabelSelector{}, nil, []v1net.NetworkPolicyEgressRule{{
		Ports: []v1net.NetworkPolicyPort{{Protocol: &protocol, Port: &name}},
	}}, []v1net.PolicyType{v1net.PolicyTypeEgress})
	peerPolicy := policy.DeepCopy()
	peerPolicy.Name = "peer"
	peerPolicy.Spec.Egress[0].To = []v1net.NetworkPolicyPeer{{
		PodSelector: &metav1.LabelSelector{MatchLabels: map[string]string{"app": "web"}},
	}}
	addIngressLifecyclePolicy(t, cont, policy)
	addIngressLifecyclePolicy(t, cont, peerPolicy)
	// Policy registration queues the subject Pod. Drain setup work before
	// checking whether the replacement event queues the Pod again.
	reconcilePod(backend)
	assert.Equal(t, map[int][]string{8080: {backend.Status.PodIP}}, cont.getNamedPortIPMap("http"))
	renderIngressLifecycleQueue(t, cont, policyKey, peerPolicyKey)
	assert.Zero(ingressLifecycleFatalT{t}, cont.podQueue.Len())

	// A relist can deliver a same-name Pod replacement as an update with a new UID.
	replacement := backend.DeepCopy()
	replacement.UID = "backend-replacement"
	replacement.Spec.Containers[0].Ports[0] = v1.ContainerPort{Name: "https", Protocol: v1.ProtocolTCP, ContainerPort: 8443}
	updateIngressLifecyclePod(t, cont, backend, replacement)
	assert.Empty(t, cont.getNamedPortIPMap("http"))
	renderIngressLifecycleQueue(t, cont, policyKey, peerPolicyKey)
	reconcilePod(replacement)
	assert.Equal(t, map[int][]string{8443: {replacement.Status.PodIP}}, cont.getNamedPortIPMap("https"))
}

func TestServiceAugmentBySubnetRetriesUnpublishedSlice(t *testing.T) {
	cont := newServicePolicyTestController(t, "direct")
	service := npservice("testns", "web", "10.96.0.1", []v1.ServicePort{
		servicePortNamed("public", v1.ProtocolTCP, 80, "http"),
	})
	addServicePolicyTestService(t, cont, service)
	addServicePolicyTestPod(t, cont, "first", "10.1.0.10", v1.ContainerPort{Name: "http", ContainerPort: 8080})
	addServicePolicyTestPod(t, cont, "second", "10.1.0.20", v1.ContainerPort{Name: "http", ContainerPort: 9090})
	publishServicePolicyTestSlice(t, cont, servicePolicyTestSlice("web-1", "web", "public", "first", "10.1.0.10", v1.ProtocolTCP, 8080))

	protocol, number := v1.ProtocolTCP, intstr.FromInt(8080)
	port := &v1net.NetworkPolicyPort{Protocol: &protocol, Port: &number}
	peers := map[string]*portRemoteSubnet{
		portKey(port): {port: port, subnetMap: map[string]bool{"10.1.0.0/24": true}},
	}
	logger := cont.log.WithField("test", t.Name())
	transient := servicePolicyTestSlice("web-2", "web", "public", "second", "10.1.0.20", v1.ProtocolTCP, 9090)
	assert.NoError(ingressLifecycleFatalT{t}, cont.endpointSliceIndexer.Add(transient))
	cont.endpointSliceAdded(transient)

	services, retry := cont.buildServiceAugment(nil, &hppv1.HostprotSubj{}, peers, logger)
	assert.True(t, retry)
	assert.Empty(t, services)

	// The worker sees the delete without ever publishing the add.
	assert.NoError(ingressLifecycleFatalT{t}, cont.endpointSliceIndexer.Delete(transient))
	cont.endpointSliceDeleted(transient)
	assert.False(t, cont.reconcileEndpointSlicePolicy("testns/web-2"))
	services, retry = cont.buildServiceAugment(nil, &hppv1.HostprotSubj{}, peers, logger)
	assert.False(t, retry)
	assert.Equal(t, map[string]bool{"testns/web": true}, services)
}

// TestNetworkPolicyChangedHppOptimization exercises the HppOptimization and
// EnableHppDirect branches of networkPolicyChanged that were previously uncovered.
func TestNetworkPolicyChangedHppOptimization(t *testing.T) {
	t.Run("HppOptimization_specChange_callsRemoveFromHppCache", func(t *testing.T) {
		config := NewConfig()
		config.HppOptimization = true
		cont := testControllerWithConfig(config)
		cont.run()
		defer cont.stop()

		np := netpol("testns", "np-hpp", &metav1.LabelSelector{},
			[]v1net.NetworkPolicyIngressRule{
				ingressRule([]v1net.NetworkPolicyPort{port(&tcp, &port80)}, nil),
			},
			nil, allPolicyTypes)
		cont.fakeNetworkPolicySource.Add(np)
		time.Sleep(300 * time.Millisecond)

		npNew := np.DeepCopy()
		npNew.Spec.Ingress = []v1net.NetworkPolicyIngressRule{
			ingressRule([]v1net.NetworkPolicyPort{port(&tcp, &port443)}, nil),
		}

		// Exercises the HppOptimization && spec-changed path (calls removeFromHppCache).
		cont.networkPolicyChanged(np, npNew)
	})

	t.Run("EnableHppDirect_specChange_removesFromCache", func(t *testing.T) {
		cont := getContWithEnabledLocalHpp()
		cont.run()
		defer cont.stop()

		np := netpol("testns", "np-hppd", &metav1.LabelSelector{},
			[]v1net.NetworkPolicyIngressRule{
				ingressRule([]v1net.NetworkPolicyPort{port(&tcp, &port80)}, nil),
			},
			nil, allPolicyTypes)
		cont.fakeNetworkPolicySource.Add(np)
		time.Sleep(300 * time.Millisecond)

		npNew := np.DeepCopy()
		npNew.Spec.Ingress = []v1net.NetworkPolicyIngressRule{
			ingressRule([]v1net.NetworkPolicyPort{port(&tcp, &port443)}, nil),
		}

		// Exercises EnableHppDirect && spec-changed path (calls removeFromHppDirCache).
		cont.networkPolicyChanged(np, npNew)
	})

	t.Run("PolicyTypesChange_queues_podUpdates", func(t *testing.T) {
		cont := testController()
		cont.run()
		defer cont.stop()

		np := netpol("testns", "np-ptypes", &metav1.LabelSelector{},
			nil, nil, []v1net.PolicyType{v1net.PolicyTypeIngress})
		cont.fakeNetworkPolicySource.Add(np)
		time.Sleep(300 * time.Millisecond)

		npNew := np.DeepCopy()
		npNew.Spec.PolicyTypes = allPolicyTypes

		// Exercises the PolicyTypes diff path (enqueues subject pods).
		cont.networkPolicyChanged(np, npNew)
	})
}

func TestIsNamedPortPresentInNpIngress(t *testing.T) {
	tcpProto := v1.ProtocolTCP
	numeric := intstr.FromInt(8080)
	named := intstr.FromString("http")
	for _, tc := range []struct {
		name    string
		ingress []v1net.NetworkPolicyIngressRule
		egress  []v1net.NetworkPolicyEgressRule
		want    bool
	}{
		{name: "empty"},
		{name: "omitted-port", ingress: []v1net.NetworkPolicyIngressRule{{
			Ports: []v1net.NetworkPolicyPort{{Protocol: &tcpProto}},
		}}},
		{name: "numeric", ingress: []v1net.NetworkPolicyIngressRule{{
			Ports: []v1net.NetworkPolicyPort{{Port: &numeric}},
		}}},
		{name: "named-ingress", ingress: []v1net.NetworkPolicyIngressRule{
			{Ports: []v1net.NetworkPolicyPort{{Port: &numeric}}},
			{Ports: []v1net.NetworkPolicyPort{{}, {Port: &named}}},
		}, want: true},
		{name: "named-egress-only", egress: []v1net.NetworkPolicyEgressRule{{
			Ports: []v1net.NetworkPolicyPort{{Port: &named}},
		}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			np := &v1net.NetworkPolicy{Spec: v1net.NetworkPolicySpec{
				Ingress: tc.ingress,
				Egress:  tc.egress,
			}}
			assert.Equal(t, tc.want, isNamedPortPresentInNpIngress(np))
		})
	}
}

func TestIsNamedPortPresenInNpNilPort(t *testing.T) {
	udpProto := v1.ProtocolUDP
	np := &v1net.NetworkPolicy{
		Spec: v1net.NetworkPolicySpec{
			Egress: []v1net.NetworkPolicyEgressRule{
				{
					Ports: []v1net.NetworkPolicyPort{
						{Protocol: &udpProto},
					},
				},
			},
		},
	}

	assert.NotPanics(t, func() {
		assert.False(t, isNamedPortPresenInNp(np))
	})

	named := intstr.FromString("dns")
	np.Spec.Egress[0].Ports = []v1net.NetworkPolicyPort{{
		Protocol: &udpProto,
		Port:     &named,
	}}
	assert.True(t, isNamedPortPresenInNp(np))
}

func TestNetworkPolicyAddDeleteProtocolOnlyNoPanic(t *testing.T) {
	cont := testController()
	cont.fakeNamespaceSource.Add(namespaceLabel("testns", map[string]string{}))
	cont.run()
	defer cont.stop()

	protos := []v1.Protocol{v1.ProtocolUDP, v1.ProtocolTCP, v1.ProtocolSCTP}
	for _, proto := range protos {
		proto := proto
		t.Run(strings.ToLower(string(proto)), func(t *testing.T) {
			np := netpol("testns", "np-proto-only-"+strings.ToLower(string(proto)),
				&metav1.LabelSelector{}, nil,
				[]v1net.NetworkPolicyEgressRule{
					egressRule([]v1net.NetworkPolicyPort{{Protocol: &proto}}, nil),
				},
				[]v1net.PolicyType{v1net.PolicyTypeEgress})

			assert.NotPanics(t, func() {
				cont.networkPolicyAdded(np)
			})
			assert.NotPanics(t, func() {
				cont.networkPolicyDeleted(np)
			})
		})
	}
}

func TestHppDirectProtocolOnlyRulesUnspecifiedPorts(t *testing.T) {
	cont := getContWithEnabledLocalHpp()
	cont.run()
	defer cont.stop()

	subj := &hppv1.HostprotSubj{}
	peers := []v1net.NetworkPolicyPeer{{
		PodSelector: &metav1.LabelSelector{MatchLabels: map[string]string{"app": "peer"}},
	}}
	resolved := &resolvedPeerPorts{
		entries: []resolvedPortEntry{
			{proto: "udp", ipsV4: []string{"192.168.1.10"}},
			{proto: "tcp", ipsV4: []string{"192.168.1.10"}},
			{proto: "sctp", ipsV4: []string{"192.168.1.10"}},
		},
	}

	cont.buildLocalNetPolSubjRules(subj, "egress", resolved, peers, "testns", make(map[string]bool))

	assert.Len(t, subj.HostprotRule, 3)
	seen := map[string]bool{}
	for _, rule := range subj.HostprotRule {
		seen[rule.Protocol] = true
		assert.Equal(t, "egress", rule.Direction)
		assert.Equal(t, "ipv4", rule.Ethertype)
		assert.Equal(t, "unspecified", rule.FromPort)
		assert.Equal(t, "unspecified", rule.ToPort)
	}
	assert.True(t, seen["udp"])
	assert.True(t, seen["tcp"])
	assert.True(t, seen["sctp"])
}

func TestResolveNetPolPeersAndPortsMultipleProtocolOnlyRules(t *testing.T) {
	cont := getContWithEnabledLocalHpp()
	cont.run()
	defer cont.stop()

	udpProto := v1.ProtocolUDP
	tcpProto := v1.ProtocolTCP
	sctpProto := v1.ProtocolSCTP
	np := &v1net.NetworkPolicy{
		ObjectMeta: metav1.ObjectMeta{Name: "np-multi-proto-only", Namespace: "testns"},
		Spec: v1net.NetworkPolicySpec{
			PodSelector: metav1.LabelSelector{},
			Egress: []v1net.NetworkPolicyEgressRule{
				{
					Ports: []v1net.NetworkPolicyPort{
						{Protocol: &udpProto},
						{Protocol: &tcpProto},
						{Protocol: &sctpProto},
					},
				},
			},
		},
	}

	logger := logrus.New().WithField("test", "resolve-protocol-only")
	resolved := cont.resolveNetPolPeersAndPorts("egress", nil, np.Spec.Egress[0].Ports, nil, nil, np, logger)

	assert.Len(t, resolved.entries, 3)
	seen := map[string]bool{}
	for _, entry := range resolved.entries {
		seen[entry.proto] = true
		assert.Empty(t, entry.fromPort)
		assert.Empty(t, entry.toPort)
	}
	assert.True(t, seen["udp"])
	assert.True(t, seen["tcp"])
	assert.True(t, seen["sctp"])
}

func TestPortKeyProtocolOnlyDistinct(t *testing.T) {
	udpProto := v1.ProtocolUDP
	tcpProto := v1.ProtocolTCP
	sctpProto := v1.ProtocolSCTP

	udpKey := portKey(&v1net.NetworkPolicyPort{Protocol: &udpProto})
	tcpKey := portKey(&v1net.NetworkPolicyPort{Protocol: &tcpProto})
	sctpKey := portKey(&v1net.NetworkPolicyPort{Protocol: &sctpProto})

	assert.Equal(t, "UDP-none-", udpKey)
	assert.Equal(t, "TCP-none-", tcpKey)
	assert.Equal(t, "SCTP-none-", sctpKey)
	assert.NotEqual(t, udpKey, tcpKey)
	assert.NotEqual(t, udpKey, sctpKey)
	assert.NotEqual(t, tcpKey, sctpKey)
}

func TestNetworkPolicyRenderPolicyTypes(t *testing.T) {
	const ingress = "networkpolicy-ingress"
	const egress = "networkpolicy-egress"
	allowEgress := []v1net.NetworkPolicyEgressRule{{}}
	for _, mode := range []string{"legacy", "optimized", "direct"} {
		for _, test := range []struct {
			name     string
			types    []v1net.PolicyType
			rules    []v1net.NetworkPolicyEgressRule
			subjects []string
		}{
			{"ingress-only", []v1net.PolicyType{v1net.PolicyTypeIngress}, nil, []string{ingress}},
			{"ingress-and-egress", allPolicyTypes, allowEgress, []string{ingress, egress}},
			{"egress-deny-all", []v1net.PolicyType{v1net.PolicyTypeEgress}, nil, []string{egress}},
		} {
			t.Run(mode+"/"+test.name, func(t *testing.T) {
				cont := newIngressLifecycleController(t, mode)
				np := netpol("testns", "policy", &metav1.LabelSelector{}, nil, test.rules, test.types)
				addIngressLifecyclePolicy(t, cont, np)
				renderIngressLifecycleQueue(t, cont, "testns/policy")

				var subjects []string
				var egressRules int
				addSubject := func(name string, rules int) {
					subjects = append(subjects, name)
					if name == egress {
						egressRules = rules
					}
				}
				if cont.config.EnableHppDirect {
					hash, err := util.CreateCanonicalHashFromNetPol(np)
					assert.NoError(ingressLifecycleFatalT{t}, err)
					ref := cont.hppDirRef[strings.ReplaceAll(cont.aciNameForKey("np", hash), "_", "-")]
					for _, subject := range ref.HppCr.Spec.HostprotSubj {
						addSubject(subject.Name, len(subject.HostprotRule))
					}
				} else {
					key := "testns/policy"
					if cont.config.HppOptimization {
						var err error
						key, err = util.CreateHashFromNetPol(np)
						assert.NoError(ingressLifecycleFatalT{t}, err)
					}
					for _, obj := range cont.apicConn.GetDesiredState(cont.aciNameForKey("np", key)) {
						if obj["hostprotPol"] == nil {
							continue
						}
						for _, subject := range obj["hostprotPol"].Children {
							if body := subject["hostprotSubj"]; body != nil {
								rules := 0
								for _, child := range body.Children {
									if child["hostprotRule"] != nil {
										rules++
									}
								}
								addSubject(subject.GetAttrStr("name"), rules)
							}
						}
					}
				}
				assert.ElementsMatch(t, test.subjects, subjects)
				if len(test.rules) == 0 {
					assert.Zero(t, egressRules)
				} else {
					assert.Positive(t, egressRules)
				}
			})
		}
	}
}

func dualStackNetPolCont() *testAciController {
	cont := getContWithEnabledLocalHpp()
	cont.config.PodSubnet = []string{"10.1.1.1/16", "fd00:1::1/64"}
	cont.configuredPodNetworkIps.V6.AddRanges([]ipam.IpRange{{
		Start: net.ParseIP("fd00:1::2"),
		End:   net.ParseIP("fd00:1::ffff"),
	}})
	return cont
}

func singleFamilyIpBlockNp(cidr string) *v1net.NetworkPolicy {
	tcp := v1.ProtocolTCP
	port := intstr.FromInt(80)
	return &v1net.NetworkPolicy{
		ObjectMeta: metav1.ObjectMeta{Name: "np-ipblock", Namespace: "testns"},
		Spec: v1net.NetworkPolicySpec{
			PolicyTypes: []v1net.PolicyType{v1net.PolicyTypeEgress},
			Egress: []v1net.NetworkPolicyEgressRule{{
				To:    []v1net.NetworkPolicyPeer{{IPBlock: &v1net.IPBlock{CIDR: cidr}}},
				Ports: []v1net.NetworkPolicyPort{{Protocol: &tcp, Port: &port}},
			}},
		},
	}
}

func TestSingleFamilyIpBlockDoesNotEmitOppositeFamilyRule(t *testing.T) {
	cont := dualStackNetPolCont()
	cont.run()
	defer cont.stop()
	logger := cont.log.WithField("test", "single-family-ipblock")

	for _, tc := range []struct {
		cidr, want string
	}{
		{"fd00:10::/64", "ipv6"},
		{"192.168.50.0/24", "ipv4"},
	} {
		np := singleFamilyIpBlockNp(tc.cidr)
		egress := np.Spec.Egress[0]
		resolved := cont.resolveNetPolPeersAndPorts("egress", egress.To, egress.Ports, nil, nil, np, logger)

		subj := apicapi.NewHostprotSubj("uni/tn-test/pol-test", "networkpolicy-egress")
		cont.buildNetPolSubjRules("0", subj, "egress", resolved, np)
		rules := subj["hostprotSubj"].Children
		if assert.Len(t, rules, 1, tc.cidr) {
			assert.Equal(t, tc.want, rules[0].GetAttrStr("ethertype"))
			assert.NotEmpty(t, rules[0]["hostprotRule"].Children)
		}

		local := &hppv1.HostprotSubj{}
		rics := make(map[string]bool)
		cont.buildLocalNetPolSubjRules(local, "egress", resolved, egress.To, "testns", rics)
		if assert.Len(t, local.HostprotRule, 1, tc.cidr) {
			assert.Equal(t, tc.want, local.HostprotRule[0].Ethertype)
			assert.NotEmpty(t, local.HostprotRule[0].RsRemoteIpContainer)
		}
		assert.Len(t, rics, 1)
	}
}

func TestOmittedPeersStillEmitBothFamilies(t *testing.T) {
	cont := dualStackNetPolCont()
	cont.run()
	defer cont.stop()
	logger := cont.log.WithField("test", "omitted-peers")

	np := singleFamilyIpBlockNp("fd00:10::/64")
	np.Spec.Egress[0].To = nil
	egress := np.Spec.Egress[0]
	resolved := cont.resolveNetPolPeersAndPorts("egress", egress.To, egress.Ports, nil, nil, np, logger)

	subj := apicapi.NewHostprotSubj("uni/tn-test/pol-test", "networkpolicy-egress")
	cont.buildNetPolSubjRules("0", subj, "egress", resolved, np)
	assert.Len(t, subj["hostprotSubj"].Children, 2)

	local := &hppv1.HostprotSubj{}
	cont.buildLocalNetPolSubjRules(local, "egress", resolved, egress.To, "testns", make(map[string]bool))
	assert.Len(t, local.HostprotRule, 2)
}

func TestAllNamespacesPeerEmitsBothFamiliesViaPodSubnet(t *testing.T) {
	cont := dualStackNetPolCont()
	cont.run()
	defer cont.stop()

	resolved := &resolvedPeerPorts{
		addPodSubnetAsRemIp: true,
		subnetMap:           map[string]bool{"x": true},
		entries:             []resolvedPortEntry{{proto: "tcp", fromPort: "80"}},
	}
	subj := apicapi.NewHostprotSubj("uni/tn-test/pol-test", "networkpolicy-egress")
	cont.buildNetPolSubjRules("0", subj, "egress", resolved, &v1net.NetworkPolicy{ObjectMeta: metav1.ObjectMeta{Name: "np"}})
	assert.Len(t, subj["hostprotSubj"].Children, 2)
}

func TestSingleStackOppositeFamilyIpBlockEmitsNoRule(t *testing.T) {
	cont := getContWithEnabledLocalHpp()
	cont.run()
	defer cont.stop()
	logger := cont.log.WithField("test", "single-stack-opposite-family-ipblock")

	np := singleFamilyIpBlockNp("fd00:10::/64")
	egress := np.Spec.Egress[0]
	resolved := cont.resolveNetPolPeersAndPorts("egress", egress.To, egress.Ports, nil, nil, np, logger)

	subj := apicapi.NewHostprotSubj("uni/tn-test/pol-test", "networkpolicy-egress")
	cont.buildNetPolSubjRules("0", subj, "egress", resolved, np)
	assert.Empty(t, subj["hostprotSubj"].Children)

	local := &hppv1.HostprotSubj{}
	rics := make(map[string]bool)
	cont.buildLocalNetPolSubjRules(local, "egress", resolved, egress.To, "testns", rics)
	assert.Empty(t, local.HostprotRule)
	assert.Empty(t, rics)
}

func TestBuildNetPolSubjRulesSkipsEmptyFamilyNamedPort(t *testing.T) {
	cont := getContWithEnabledLocalHpp()
	resolved := &resolvedPeerPorts{
		noPeers: true,
		entries: []resolvedPortEntry{
			{proto: "tcp", portName: "http", fromPort: "80", portScoped: true},
		},
	}
	subj := apicapi.NewHostprotSubj("uni/tn-test/pol-test", "networkpolicy-egress")
	cont.buildNetPolSubjRules("0", subj, "egress", resolved,
		&v1net.NetworkPolicy{ObjectMeta: metav1.ObjectMeta{Name: "np"}})
	assert.Empty(t, subj["hostprotSubj"].Children)
}
