// Copyright 2019 Cisco Systems, Inc.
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
	"strings"
	"testing"
	"time"

	"github.com/noironetworks/aci-containers/pkg/apicapi"
	"github.com/noironetworks/aci-containers/pkg/metadata"
	snatpolicy "github.com/noironetworks/aci-containers/pkg/snatpolicy/apis/aci.snat/v1"
	tu "github.com/noironetworks/aci-containers/pkg/testutil"
	"github.com/sirupsen/logrus"
	"github.com/stretchr/testify/assert"
	v1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

func testsnatpolicy(name string, namespace string, deploy string,
	snatIp []string, labels map[string]string) *snatpolicy.SnatPolicy {
	policy := &snatpolicy.SnatPolicy{
		Spec: snatpolicy.SnatPolicySpec{
			SnatIp: snatIp,
		},
		ObjectMeta: metav1.ObjectMeta{
			Name: name,
		},
		Status: snatpolicy.SnatPolicyStatus{
			State: snatpolicy.Ready,
		},
	}
	var podSelector snatpolicy.PodSelector
	podSelector.Namespace = namespace
	podSelector.Labels = labels
	policy.Spec.Selector = podSelector

	return policy
}

func TestSnatGraph(t *testing.T) {
	cont := sgCont()
	name := "kube_snat_" + snatGraphName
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

	redirect := func(nmap seMap, relation string) apicapi.ApicObject {
		var nodes []string
		for node := range nmap {
			nodes = append(nodes, node)
		}
		sort.Strings(nodes)
		monPolDn := fmt.Sprintf("uni/tn-%s/ipslaMonitoringPol-%s",
			"common", "kube_monPol_kubernetes-service")
		dc, _ := cont.apicRedirectPol(name+relation, "common", nodes,
			nmap, monPolDn, true)
		return dc
	}
	twoNodeRedirectCons := redirect(seMap{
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
	}, "_Cons")
	twoNodeRedirectProv := redirect(seMap{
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
	}, "_Prov")
	extNet := apicExtNet(name, "common", "l3out", []string{"10.4.2.2", "10.20.30.40/20"}, true, true)
	rsProv := apicExtNetProv(name, "common", "l3out", "ext1")

	portRanges := []portRangeSnat{
		{
			start: 5000,
			end:   65000,
		},
	}
	contract := apicContract(name, "common", graphName, "global", true, false)
	filterIn := apicFilterSnat(name+"_fromCons-toProv", "common", portRanges, false)
	filterOut := apicFilterSnat(name+"_fromProv-toCons", "common", portRanges, true)
	cc := apicDevCtx(name, "common", graphName, graphName,
		"kube_bd_kubernetes-service", strings.TrimSuffix(twoNodeRedirectCons.GetDn(), "_Cons"), true)

	snatIp := []string{"10.4.2.2", "10.20.30.40/20"}
	labels := map[string]string{
		"lab_key": "lab_value"}
	policy := testsnatpolicy("testpolicy", "common", "deployment",
		snatIp, labels)

	snatIp2 := []string{"172.2.2.1/32"}
	labels2 := map[string]string{
		"lab_key2": "lab_value2"}
	policy2 := testsnatpolicy("testpolicy2", "common", "deployment2",
		snatIp2, labels2)

	node1 := node("node1")
	node1.ObjectMeta.Annotations[metadata.ServiceEpAnnotation] =
		"{\"health-group-dn\":\"uni/tn-common/svcCont/redirectHealthGroup-kube_svc_node1\",\"mac\":\"8a:35:a1:a6:e4:60\",\"ipv4\":\"10.6.1.1\"}"
	node2 := node("node2")
	node2.ObjectMeta.Annotations[metadata.ServiceEpAnnotation] =
		"{\"health-group-dn\":\"uni/tn-common/svcCont/redirectHealthGroup-kube_svc_node2\",\"mac\":\"a2:7e:45:57:a0:d4\",\"ipv4\":\"10.6.1.2\"}"
	node3 := node("node3")
	node3.ObjectMeta.Annotations[metadata.ServiceEpAnnotation] =
		"{\"health-group-dn\":\"uni/tn-common/svcCont/redirectHealthGroup-kube_svc_node3\",\"mac\":\"3e:13:a1:a1:34:60\",\"ipv4\":\"10.6.1.3\"}"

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
	cont.config.MaxSvcGraphNodes = 2
	cont.fakeNodeSource.Add(node1)
	cont.fakeNodeSource.Add(node2)

	cont.run()
	cont.fakeSnatPolicySource.Add(policy)

	cont.opflexDeviceChanged(opflexDevice1)
	cont.opflexDeviceChanged(opflexDevice2)

	expected := map[string]apicapi.ApicSlice{
		graphName: apicapi.PrepareApicSlice(apicapi.ApicSlice{twoNodeCluster,
			graph}, "kube", graphName),
		name: apicapi.PrepareApicSlice(apicapi.ApicSlice{twoNodeRedirectProv, twoNodeRedirectCons, extNet, contract, rsProv, filterIn, filterOut, cc},
			"kube", name),
	}
	sgWait(t, "snat graph creation", cont, expected)

	cont.fakeSnatPolicySource.Add(policy2)
	time.Sleep(2 * time.Second)
	extNet2 := apicExtNet(name, "common", "l3out", []string{"10.4.2.2", "10.20.30.40/20", "172.2.2.1/32"}, true, true)
	expected2 := map[string]apicapi.ApicSlice{
		graphName: apicapi.PrepareApicSlice(apicapi.ApicSlice{twoNodeCluster,
			graph}, "kube", graphName),
		name: apicapi.PrepareApicSlice(apicapi.ApicSlice{twoNodeRedirectProv, twoNodeRedirectCons, extNet2, contract, rsProv, filterIn, filterOut, cc},
			"kube", name),
	}
	sgWait(t, "snat graph addition", cont, expected2)

	cont.fakeSnatPolicySource.Delete(policy2)
	time.Sleep(2 * time.Second)
	expectedDeleteSnatPolicy := map[string]apicapi.ApicSlice{
		graphName: apicapi.PrepareApicSlice(apicapi.ApicSlice{twoNodeCluster,
			graph}, "kube", graphName),
		name: apicapi.PrepareApicSlice(apicapi.ApicSlice{twoNodeRedirectProv, twoNodeRedirectCons, extNet, contract, rsProv, filterIn, filterOut, cc},
			"kube", name),
	}
	sgWait(t, "snat policy deleted", cont, expectedDeleteSnatPolicy)

	cont.fakeSnatPolicySource.Delete(policy)
	time.Sleep(2 * time.Second)
	expectedNoSnat := map[string]apicapi.ApicSlice{
		graphName: apicapi.PrepareApicSlice(apicapi.ApicSlice{twoNodeCluster,
			graph}, "kube", graphName),
		name: nil,
	}
	sgWait(t, "snat graph deleted", cont, expectedNoSnat)
	cont.stop()
}

// snatRedirectNodes returns the sorted redirect destination node names for
// each vnsSvcRedirectPol in the desired state of key.
func snatRedirectNodes(cont *testAciController, key string) map[string][]string {
	res := make(map[string][]string)
	for _, obj := range cont.apicConn.GetDesiredState(key) {
		body, ok := obj["vnsSvcRedirectPol"]
		if !ok {
			continue
		}
		nodes := []string{}
		for _, child := range body.Children {
			if dst, ok := child["vnsRedirectDest"]; ok {
				nodes = append(nodes, dst.Attributes["descr"].(string))
			}
		}
		sort.Strings(nodes)
		res[obj.GetDn()] = nodes
	}
	return res
}

func TestSnatGraphNodeRedirectExcludeLabelChange(t *testing.T) {
	cont := sgCont()
	name := "kube_snat_" + snatGraphName
	cont.config.AciVmmDomain = "kube"
	cont.config.AciVmmController = "kube"
	cont.config.MaxSvcGraphNodes = 2
	cont.config.NodeSnatRedirectExclude = []NodeSnatRedirectExclude{
		{Group: "single", Labels: []string{"excl"}},
		{Group: "multi", Labels: []string{"a", "b"}},
	}

	node1 := node("node1")
	node1.ObjectMeta.Annotations[metadata.ServiceEpAnnotation] =
		"{\"health-group-dn\":\"uni/tn-common/svcCont/redirectHealthGroup-kube_svc_node1\",\"mac\":\"8a:35:a1:a6:e4:60\",\"ipv4\":\"10.6.1.1\"}"
	node2 := node("node2")
	node2.ObjectMeta.Annotations[metadata.ServiceEpAnnotation] =
		"{\"health-group-dn\":\"uni/tn-common/svcCont/redirectHealthGroup-kube_svc_node2\",\"mac\":\"a2:7e:45:57:a0:d4\",\"ipv4\":\"10.6.1.2\"}"
	node2.ObjectMeta.Labels = map[string]string{"node-role.kubernetes.io/worker": ""}

	opflexDevice := func(dn, host, path string) apicapi.ApicObject {
		dev := apicapi.EmptyApicObject("opflexODev", dn)
		dev.SetAttr("hostName", host)
		dev.SetAttr("fabricPathDn", path)
		dev.SetAttr("devType", "k8s")
		dev.SetAttr("domName", "kube")
		dev.SetAttr("ctrlrName", "kube")
		dev.SetAttr("state", "connected")
		return dev
	}

	cont.fakeNodeSource.Add(node1)
	cont.fakeNodeSource.Add(node2)
	cont.run()
	defer cont.stop()
	cont.fakeSnatPolicySource.Add(testsnatpolicy("testpolicy", "common",
		"deployment", []string{"10.4.2.2"}, map[string]string{"lab_key": "lab_value"}))
	cont.opflexDeviceChanged(opflexDevice("dev1", "node1",
		"topology/pod-1/paths-301/pathep-[eth1/33]"))
	cont.opflexDeviceChanged(opflexDevice("dev2", "node2",
		"topology/pod-1/paths-301/pathep-[eth1/34]"))

	waitRedirectNodes := func(desc string, want []string) {
		tu.WaitFor(t, desc, 5*time.Second, func(last bool) (bool, error) {
			got := snatRedirectNodes(cont, name)
			if !tu.WaitCondition(t, last, func() bool { return len(got) > 0 },
				desc+": no SNAT redirect policy") {
				return false, nil
			}
			for dn, nodes := range got {
				if !tu.WaitEqual(t, last, want, nodes, desc+": "+dn) {
					return false, nil
				}
			}
			return true, nil
		})
	}
	// Each update is a label-only change applied to the node as already
	// processed by the controller, so the service EP annotation is unchanged.
	setRoles := func(roles ...string) {
		cached, exists, err := cont.nodeIndexer.GetByKey("node2")
		if !assert.NoError(t, err) || !assert.True(t, exists) {
			t.FailNow()
		}
		updated := cached.(*v1.Node).DeepCopy()
		updated.ObjectMeta.Labels = map[string]string{"node-role.kubernetes.io/worker": ""}
		for _, role := range roles {
			updated.ObjectMeta.Labels["node-role.kubernetes.io/"+role] = ""
		}
		cont.fakeNodeSource.Modify(updated)
	}

	both := []string{"node1", "node2"}
	onlyNode1 := []string{"node1"}
	waitRedirectNodes("baseline", both)

	setRoles("excl")
	waitRedirectNodes("enter single-label exclude group", onlyNode1)
	setRoles()
	waitRedirectNodes("leave single-label exclude group", both)

	setRoles("a")
	waitRedirectNodes("partial multi-label match", both)
	setRoles("a", "b")
	waitRedirectNodes("enter multi-label exclude group", onlyNode1)
	setRoles("b")
	waitRedirectNodes("leave multi-label exclude group", both)
}

func snatPolicyCount(t *testing.T, desc string, cont *testAciController, count int) {
	tu.WaitFor(t, desc, 100*time.Millisecond, func(last bool) (bool, error) {
		if len(cont.snatPolicyCache) != count {
			return false, nil
		}
		return true, nil
	})
	assert.Equal(t, count, len(cont.snatPolicyCache))
}

func snatStatusCheck(t *testing.T, desc string, cont *testAciController, policy *snatpolicy.SnatPolicy, state snatpolicy.PolicyState) {
	tu.WaitFor(t, desc, 100*time.Millisecond, func(last bool) (bool, error) {
		if policy.Status.State != state {
			return false, nil
		}
		return true, nil
	})
	assert.Equal(t, state, policy.Status.State)
}

func TestSnatPolicyVerify(t *testing.T) {
	snatIp := []string{"10.4.2.2", "10.20.30.40/20"}
	labels := map[string]string{}
	policy := testsnatpolicy("testpolicy", "common", "deployment",
		snatIp, labels)

	snatIp2 := []string{"10.4.2.2"}
	labels2 := map[string]string{
		"lab_key2": "lab_value2"}
	policy2 := testsnatpolicy("testpolicy2", "common", "deployment2",
		snatIp2, labels2)
	cont := sgCont()
	cont.run()
	cont.fakeSnatPolicySource.Add(policy)
	snatPolicyCount(t, "snat test", cont, 1)
	policy2.Status.State = ""
	cont.fakeSnatPolicySource.Add(policy2)
	// Check the policy is rejected with same SnatIp
	snatPolicyCount(t, "snat test", cont, 1)
	policy2.Spec.SnatIp = []string{"11.4.2.2"}
	policy2.Spec.Selector.Labels = map[string]string{}
	cont.fakeSnatPolicySource.Modify(policy2)
	// Check the policy is rejected with same namespace
	snatPolicyCount(t, "snat test", cont, 1)
	snatIp3 := []string{"10.4.2.3"}
	policy3 := testsnatpolicy("testpolicy3", "common", "deployment2",
		snatIp3, labels2)
	policy3.Spec.DestIp = []string{"10.3.4.256"}
	policy3.Status.State = ""
	// Check invalid destIP is rejected
	cont.fakeSnatPolicySource.Add(policy3)
	snatPolicyCount(t, "snat test", cont, 1)
	cont.stop()
}

func TestServiceSnatPolicyVerify(t *testing.T) {
	snatIp := []string{}
	labels := map[string]string{}
	policy := testsnatpolicy("testpolicy", "testns", "deployment",
		snatIp, labels)
	cont := sgCont()
	cont.run()
	// Add service
	cont.fakeServiceSource.Add(service("testns", "service1", "10.4.2.1"))
	time.Sleep(time.Millisecond * 100)
	// Add service snat policy
	cont.fakeSnatPolicySource.Add(policy)
	snatPolicyCount(t, "snat test", cont, 1)
	// Delete service snat policy
	cont.fakeSnatPolicySource.Delete(policy)
	snatPolicyCount(t, "snat test", cont, 0)
	policy.Status.State = snatpolicy.IpPortsExhausted
	cont.fakeSnatPolicySource.Add(policy)
	snatPolicyCount(t, "snat test", cont, 0)
	cont.stop()
}

func TestSnatPolicyValidateCr(t *testing.T) {
	snatIp := []string{"10.4.2.3"}
	labels := map[string]string{}
	policy := testsnatpolicy("testpolicy", "common", "deployment",
		snatIp, labels)

	policy.Status.State = ""

	snatIp2 := []string{"10.4.2.2"}
	labels2 := map[string]string{}
	policy2 := testsnatpolicy("testpolicy2", "common", "deployment2",
		snatIp2, labels2)

	policy2.Status.State = ""

	cont := sgCont()
	cont.run()

	// With invalid SNAT IP
	policy.Spec.SnatIp = []string{"10.4.2.256"}
	cont.fakeSnatPolicySource.Add(policy)
	snatStatusCheck(t, "snat test", cont, policy, snatpolicy.Failed)

	// Add service invalid destIP
	policy.Spec.DestIp = []string{"10.3.4.256"}
	policy.Spec.SnatIp = []string{"10.4.2.3"}
	policy.Status.State = ""
	cont.fakeSnatPolicySource.Add(policy)
	snatStatusCheck(t, "snat test", cont, policy, snatpolicy.Failed)

	// Add service snat policy with valid IP
	policy.Spec.SnatIp = []string{"10.4.2.3"}
	policy.Spec.DestIp = []string{}
	policy.Status.State = ""
	cont.fakeSnatPolicySource.Add(policy)
	snatStatusCheck(t, "snat test", cont, policy, snatpolicy.Ready)

	// Add service snat policy with the Updated status
	cont.fakeSnatPolicySource.Modify(policy)
	snatPolicyCount(t, "snat test", cont, 1)

	// Conflicting Namespace, state should not be updated
	cont.fakeSnatPolicySource.Add(policy2)
	snatStatusCheck(t, "snat test", cont, policy2, snatpolicy.Failed)
	snatPolicyCount(t, "snat test", cont, 1)

	// With invalid IP
	policy2.Spec.Selector.Namespace = "common2"
	policy2.Spec.SnatIp = []string{"10.4.2.256"}
	policy2.Status.State = ""
	cont.fakeSnatPolicySource.Add(policy2)
	time.Sleep(1 * time.Second)
	snatStatusCheck(t, "snat test", cont, policy2, snatpolicy.Failed)
	snatPolicyCount(t, "snat test", cont, 1)

	// With conflcting IP
	policy2.Spec.SnatIp = []string{"10.4.2.3"}
	policy2.Status.State = ""
	cont.fakeSnatPolicySource.Add(policy2)
	snatStatusCheck(t, "snat test", cont, policy2, snatpolicy.Failed)
	snatPolicyCount(t, "snat test", cont, 1)

	cont.stop()
}

func TestSnatPolicyValidationWithEmptyServicePolicy(t *testing.T) {
	for _, test := range []struct {
		name     string
		cacheKey string
		snatIPs  []string
		expected snatpolicy.PolicyState
	}{
		{name: "invalid-after-service-policy", cacheKey: "service-policy", snatIPs: []string{"10.4.2.256"}, expected: snatpolicy.Failed},
		{name: "invalid-after-valid-ip", cacheKey: "service-policy", snatIPs: []string{"10.4.2.3", "10.4.2.256"}, expected: snatpolicy.Failed},
		{name: "invalid-self-cache", cacheKey: "incoming", snatIPs: []string{"10.4.2.256"}, expected: snatpolicy.Failed},
		{name: "valid-after-service-policy", cacheKey: "service-policy", snatIPs: []string{"10.4.2.3"}, expected: snatpolicy.Ready},
	} {
		t.Run(test.name, func(t *testing.T) {
			cont := testController()
			cont.snatPolicyCache[test.cacheKey] = &ContSnatPolicy{
				Selector: ContPodSelector{Namespace: "service-namespace"},
			}
			policy := testsnatpolicy("incoming", "other-namespace", "", test.snatIPs, nil)
			policy.Status.State = ""
			assert.NoError(t, cont.snatIndexer.Add(policy))

			assert.False(t, cont.handleSnatUpdate(policy))
			assert.Equal(t, test.expected, policy.Status.State)
		})
	}
}

func TestSnatPolicyValidationPreservesIPConflicts(t *testing.T) {
	cont := testController()
	cont.snatPolicyCache["existing"] = &ContSnatPolicy{
		SnatIp:   []string{"10.4.2.0/24", "2001:db8::/64"},
		Selector: ContPodSelector{Namespace: "existing-namespace"},
	}
	for _, test := range []struct {
		name  string
		ip    string
		valid bool
	}{
		{name: "overlapping-ipv4", ip: "10.4.2.3", valid: false},
		{name: "overlapping-ipv6", ip: "2001:db8::1", valid: false},
		{name: "non-overlapping", ip: "10.4.3.3", valid: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			policy := testsnatpolicy("incoming", "other-namespace", "", []string{test.ip}, nil)
			valid, reason := cont.validateCr(policy)
			assert.Equal(t, test.valid, valid, reason)
			if !test.valid {
				assert.Contains(t, reason, "conflicting")
			}
		})
	}
}

func TestSnatPolicyLogger(t *testing.T) {
	logger := SnatPolicyLogger(&logrus.Logger{}, &snatpolicy.SnatPolicy{ObjectMeta: metav1.ObjectMeta{Name: "testpolicy", Namespace: "testns"}, Spec: snatpolicy.SnatPolicySpec{SnatIp: []string{"10.10.1.114"}}})
	assert.Equal(t, "testpolicy", logger.Data["name"])
	assert.Equal(t, "testns", logger.Data["namespace"])
	snatPolSpec := logger.Data["spec"]
	assert.Equal(t, []string{"10.10.1.114"}, snatPolSpec.(snatpolicy.SnatPolicySpec).SnatIp)
}
