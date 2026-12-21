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

// Handlers for network policy updates.  Generate ACI security groups
// based on Kubernetes network policies.

package controller

import (
	"bytes"
	"context"
	"fmt"
	"maps"
	"net"
	"net/netip"
	"os"
	"reflect"
	"slices"
	"sort"
	"strconv"
	"strings"

	"github.com/sirupsen/logrus"
	"github.com/yl2chen/cidranger"

	v1 "k8s.io/api/core/v1"
	v1net "k8s.io/api/networking/v1"
	apiequality "k8s.io/apimachinery/pkg/api/equality"
	"k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/fields"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/util/intstr"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/tools/cache"
	k8util "k8s.io/kubectl/pkg/util"
	podutil "k8s.io/kubernetes/pkg/api/v1/pod"

	"github.com/noironetworks/aci-containers/pkg/apicapi"
	hppv1 "github.com/noironetworks/aci-containers/pkg/hpp/apis/aci.hpp/v1"
	hppclset "github.com/noironetworks/aci-containers/pkg/hpp/clientset/versioned"
	"github.com/noironetworks/aci-containers/pkg/index"
	"github.com/noironetworks/aci-containers/pkg/ipam"
	"github.com/noironetworks/aci-containers/pkg/util"
	discovery "k8s.io/api/discovery/v1"
)

func (cont *AciController) initNetworkPolicyInformerFromClient(
	kubeClient kubernetes.Interface) {
	cont.initNetworkPolicyInformerBase(
		cache.NewListWatchFromClient(
			kubeClient.NetworkingV1().RESTClient(), "networkpolicies",
			metav1.NamespaceAll, fields.Everything()))
}

func (cont *AciController) initNetworkPolicyInformerBase(listWatch *cache.ListWatch) {
	cont.networkPolicyIndexer, cont.networkPolicyInformer =
		cache.NewIndexerInformer(
			listWatch, &v1net.NetworkPolicy{}, 0,
			cache.ResourceEventHandlerFuncs{
				AddFunc: func(obj interface{}) {
					cont.networkPolicyAdded(obj)
				},
				UpdateFunc: func(oldobj interface{}, newobj interface{}) {
					cont.networkPolicyChanged(oldobj, newobj)
				},
				DeleteFunc: func(obj interface{}) {
					cont.networkPolicyDeleted(obj)
				},
			},
			cache.Indexers{cache.NamespaceIndex: cache.MetaNamespaceIndexFunc},
		)
}

func (cont *AciController) peerPodSelector(np *v1net.NetworkPolicy,
	peers []v1net.NetworkPolicyPeer) []index.PodSelector {
	var ret []index.PodSelector
	for _, peer := range peers {
		podselector, err :=
			metav1.LabelSelectorAsSelector(peer.PodSelector)
		if err != nil {
			networkPolicyLogger(cont.log, np).
				Error("Could not create selector: ", err)
			continue
		}
		nsselector, err := metav1.
			LabelSelectorAsSelector(peer.NamespaceSelector)
		if err != nil {
			networkPolicyLogger(cont.log, np).
				Error("Could not create selector: ", err)
			continue
		}

		switch {
		case peer.PodSelector != nil && peer.NamespaceSelector != nil:
			ret = append(ret, index.PodSelector{
				NsSelector:  nsselector,
				PodSelector: podselector,
			})
		case peer.PodSelector != nil:
			ret = append(ret, index.PodSelector{
				Namespace:   &np.ObjectMeta.Namespace,
				PodSelector: podselector,
			})
		case peer.NamespaceSelector != nil:
			ret = append(ret, index.PodSelector{
				NsSelector:  nsselector,
				PodSelector: labels.Everything(),
			})
		}
	}
	return ret
}

func (cont *AciController) egressPodSelector(np *v1net.NetworkPolicy) []index.PodSelector {
	var ret []index.PodSelector

	for _, egress := range np.Spec.Egress {
		ret = append(ret, cont.peerPodSelector(np, egress.To)...)
	}

	return ret
}

func (cont *AciController) ingressPodSelector(np *v1net.NetworkPolicy) []index.PodSelector {
	var ret []index.PodSelector

	for _, ingress := range np.Spec.Ingress {
		ret = append(ret, cont.peerPodSelector(np, ingress.From)...)
	}

	return ret
}

func (cont *AciController) initNetPolPodIndex() {
	// Completed Pods can retain their labels and IPs after CNI releases the
	// addresses. Filter completed Pods on Pod events and selector rebuilds to
	// avoid permits based on the previous holder of an IP.
	nonTerminalPod := func(pod *v1.Pod) bool {
		return !podutil.IsPodTerminal(pod)
	}
	cont.netPolPods = index.NewPodSelectorIndex(
		cont.log,
		cont.podIndexer, cont.namespaceIndexer, cont.networkPolicyIndexer,
		cache.MetaNamespaceKeyFunc,
		func(obj interface{}) []index.PodSelector {
			np := obj.(*v1net.NetworkPolicy)
			return index.PodSelectorFromNsAndSelector(np.ObjectMeta.Namespace,
				&np.Spec.PodSelector)
		},
	)
	cont.netPolPods.SetPodFilter(nonTerminalPod)
	cont.netPolPods.SetPodUpdateCallback(func(podkey string) {
		podobj, exists, err := cont.podIndexer.GetByKey(podkey)
		if exists && err == nil {
			cont.queuePodUpdate(podobj.(*v1.Pod))
		}
	})
	cont.netPolPods.SetPodHashFunc(func(pod *v1.Pod) string {
		return getIngressNamedPortState(pod).fingerprint
	})

	cont.netPolIngressPods = index.NewPodSelectorIndex(
		cont.log,
		cont.podIndexer, cont.namespaceIndexer, cont.networkPolicyIndexer,
		cache.MetaNamespaceKeyFunc,
		func(obj interface{}) []index.PodSelector {
			return cont.ingressPodSelector(obj.(*v1net.NetworkPolicy))
		},
	)
	cont.netPolIngressPods.SetPodFilter(nonTerminalPod)
	cont.netPolEgressPods = index.NewPodSelectorIndex(
		cont.log,
		cont.podIndexer, cont.namespaceIndexer, cont.networkPolicyIndexer,
		cache.MetaNamespaceKeyFunc,
		func(obj interface{}) []index.PodSelector {
			return cont.egressPodSelector(obj.(*v1net.NetworkPolicy))
		},
	)
	cont.netPolEgressPods.SetPodFilter(nonTerminalPod)
	npupdate := func(npkey string) {
		npobj, exists, err := cont.networkPolicyIndexer.GetByKey(npkey)
		if exists && err == nil {
			cont.queueNetPolUpdate(npobj.(*v1net.NetworkPolicy))
		}
	}
	nphash := func(pod *v1.Pod) string {
		return pod.Status.PodIP
	}

	cont.netPolIngressPods.SetObjUpdateCallback(npupdate)
	cont.netPolIngressPods.SetPodHashFunc(nphash)
	cont.netPolEgressPods.SetObjUpdateCallback(npupdate)
	cont.netPolEgressPods.SetPodHashFunc(nphash)
}

func (cont *AciController) staticNetPolObjs() apicapi.ApicSlice {
	hppIngress :=
		apicapi.NewHostprotPol(cont.config.AciPolicyTenant,
			cont.aciNameForKey("np", "static-ingress"))
	{
		ingressSubj := apicapi.NewHostprotSubj(hppIngress.GetDn(), "ingress")
		if !cont.configuredPodNetworkIps.V6.Empty() {
			outbound := apicapi.NewHostprotRule(ingressSubj.GetDn(),
				"allow-all-reflexive-v6")
			outbound.SetAttr("direction", "ingress")
			outbound.SetAttr("ethertype", "ipv6")
			ingressSubj.AddChild(outbound)
		}
		if !cont.configuredPodNetworkIps.V4.Empty() {
			outbound := apicapi.NewHostprotRule(ingressSubj.GetDn(),
				"allow-all-reflexive")
			outbound.SetAttr("direction", "ingress")
			outbound.SetAttr("ethertype", "ipv4")
			ingressSubj.AddChild(outbound)
		}
		hppIngress.AddChild(ingressSubj)
	}

	hppEgress :=
		apicapi.NewHostprotPol(cont.config.AciPolicyTenant,
			cont.aciNameForKey("np", "static-egress"))
	{
		egressSubj := apicapi.NewHostprotSubj(hppEgress.GetDn(), "egress")
		if !cont.configuredPodNetworkIps.V6.Empty() {
			outbound := apicapi.NewHostprotRule(egressSubj.GetDn(),
				"allow-all-reflexive-v6")
			outbound.SetAttr("direction", "egress")
			outbound.SetAttr("ethertype", "ipv6")
			egressSubj.AddChild(outbound)
		}
		if !cont.configuredPodNetworkIps.V4.Empty() {
			outbound := apicapi.NewHostprotRule(egressSubj.GetDn(),
				"allow-all-reflexive")
			outbound.SetAttr("direction", "egress")
			outbound.SetAttr("ethertype", "ipv4")
			egressSubj.AddChild(outbound)
		}
		hppEgress.AddChild(egressSubj)
	}

	hppDiscovery :=
		apicapi.NewHostprotPol(cont.config.AciPolicyTenant,
			cont.aciNameForKey("np", "static-discovery"))
	{
		discSubj := apicapi.NewHostprotSubj(hppDiscovery.GetDn(), "discovery")
		discDn := discSubj.GetDn()
		{
			arpin := apicapi.NewHostprotRule(discDn, "arp-ingress")
			arpin.SetAttr("direction", "ingress")
			arpin.SetAttr("ethertype", "arp")
			arpin.SetAttr("connTrack", "normal")
			discSubj.AddChild(arpin)
		}
		{
			arpout := apicapi.NewHostprotRule(discDn, "arp-egress")
			arpout.SetAttr("direction", "egress")
			arpout.SetAttr("ethertype", "arp")
			arpout.SetAttr("connTrack", "normal")
			discSubj.AddChild(arpout)
		}
		if !cont.configuredPodNetworkIps.V4.Empty() {
			icmpin := apicapi.NewHostprotRule(discDn, "icmp-ingress")
			icmpin.SetAttr("direction", "ingress")
			icmpin.SetAttr("ethertype", "ipv4")
			icmpin.SetAttr("protocol", "icmp")
			icmpin.SetAttr("connTrack", "normal")
			discSubj.AddChild(icmpin)
		}

		if !cont.configuredPodNetworkIps.V6.Empty() {
			icmpin := apicapi.NewHostprotRule(discDn, "icmpv6-ingress")
			icmpin.SetAttr("direction", "ingress")
			icmpin.SetAttr("ethertype", "ipv6")
			icmpin.SetAttr("protocol", "icmpv6")
			icmpin.SetAttr("connTrack", "normal")
			discSubj.AddChild(icmpin)
		}
		if !cont.configuredPodNetworkIps.V4.Empty() {
			icmpout := apicapi.NewHostprotRule(discDn, "icmp-egress")
			icmpout.SetAttr("direction", "egress")
			icmpout.SetAttr("ethertype", "ipv4")
			icmpout.SetAttr("protocol", "icmp")
			icmpout.SetAttr("connTrack", "normal")
			discSubj.AddChild(icmpout)
		}

		if !cont.configuredPodNetworkIps.V6.Empty() {
			icmpout := apicapi.NewHostprotRule(discDn, "icmpv6-egress")
			icmpout.SetAttr("direction", "egress")
			icmpout.SetAttr("ethertype", "ipv6")
			icmpout.SetAttr("protocol", "icmpv6")
			icmpout.SetAttr("connTrack", "normal")
			discSubj.AddChild(icmpout)
		}

		hppDiscovery.AddChild(discSubj)
	}

	return apicapi.ApicSlice{hppIngress, hppEgress, hppDiscovery}
}

func (cont *AciController) getHppClient() (hppclset.Interface, bool) {
	env := cont.env.(*K8sEnvironment)
	hppcl := env.hppClient
	if hppcl == nil {
		cont.log.Error("hpp client not found")
		return nil, false
	}
	return hppcl, true
}

func (cont *AciController) validateHppCr(hpp *hppv1.HostprotPol) bool {
	allowedProtocols := map[string]bool{
		"tcp":         true,
		"udp":         true,
		"sctp":        true,
		"icmp":        true,
		"icmpv6":      true,
		"unspecified": true,
	}

	for _, subj := range hpp.Spec.HostprotSubj {
		for _, rule := range subj.HostprotRule {
			if rule.Protocol != "" {
				if !allowedProtocols[rule.Protocol] {
					cont.log.Error("unknown protocol value: ", rule.Protocol, ", hostprotPol CR: ", hpp)
					return false
				}
			}
		}
	}
	return true
}

func (cont *AciController) createHostprotPol(hpp *hppv1.HostprotPol, ns string) bool {
	if !cont.validateHppCr(hpp) {
		return false
	}
	hppcl, ok := cont.getHppClient()
	if !ok {
		return false
	}

	cont.log.Debug("Creating HPP CR: ", hpp)
	_, err := hppcl.AciV1().HostprotPols(ns).Create(context.TODO(), hpp, metav1.CreateOptions{})
	if err != nil {
		cont.log.Error("Error creating HPP CR: ", err)
		return false
	}

	return true
}

func (cont *AciController) updateHostprotPol(hpp *hppv1.HostprotPol, ns string) bool {
	if !cont.validateHppCr(hpp) {
		cont.deleteHostprotPol(hpp.Name, hpp.Namespace)
		return false
	}
	hppcl, ok := cont.getHppClient()
	if !ok {
		return false
	}

	cont.log.Debug("Updating HPP CR: ", hpp)
	_, err := hppcl.AciV1().HostprotPols(ns).Update(context.TODO(), hpp, metav1.UpdateOptions{})
	if err != nil {
		cont.log.Error("Error updating HPP CR: ", err)
		return false
	}

	return true
}

func (cont *AciController) deleteAllHostprotPol() error {
	sysNs := os.Getenv("SYSTEM_NAMESPACE")
	hppcl, ok := cont.getHppClient()
	if !ok {
		cont.log.Error("Failed to delete HostprotPol CRs")
		return fmt.Errorf("HppClient not initialized")
	}

	cont.log.Debug("Deleting all HostprotPol CRs")
	err := hppcl.AciV1().HostprotPols(sysNs).DeleteCollection(context.TODO(), metav1.DeleteOptions{}, metav1.ListOptions{})
	if err != nil {
		cont.log.Error("Failed to delete HostprotPol CRs: ", err)
	}
	return err
}

func (cont *AciController) deleteHostprotPol(hppName string, ns string) bool {
	hppcl, ok := cont.getHppClient()
	if !ok {
		return false
	}

	cont.log.Debug("Deleting HPP CR: ", hppName)
	err := hppcl.AciV1().HostprotPols(ns).Delete(context.TODO(), hppName, metav1.DeleteOptions{})
	if err != nil {
		cont.log.Error("Error deleting HPP CR: ", err)
		return false
	}

	return true
}

func (cont *AciController) getHostprotPol(hppName string, ns string) (*hppv1.HostprotPol, error) {
	if cont.hppInformer == nil {
		return nil, fmt.Errorf("HPP informer not initialized")
	}
	key := ns + "/" + hppName
	obj, exists, err := cont.hppInformer.GetIndexer().GetByKey(key)
	if err != nil {
		return nil, err
	}
	if !exists {
		return nil, errors.NewNotFound(v1net.Resource("hostprotpol"), hppName)
	}
	hpp, ok := obj.(*hppv1.HostprotPol)
	if !ok {
		return nil, fmt.Errorf("failed to cast object to HostprotPol")
	}
	return hpp, nil
}

func (cont *AciController) getHostprotRemoteIpContainer(name string, ns string) (*hppv1.HostprotRemoteIpContainer, error) {
	if cont.hppRemoteIpInformer == nil {
		return nil, fmt.Errorf("HPP RemoteIp informer not initialized")
	}
	key := ns + "/" + name
	obj, exists, err := cont.hppRemoteIpInformer.GetIndexer().GetByKey(key)
	if err != nil {
		return nil, err
	}
	if !exists {
		return nil, errors.NewNotFound(v1net.Resource("hostprotremoteipcontainer"), name)
	}
	hppRIC, ok := obj.(*hppv1.HostprotRemoteIpContainer)
	if !ok {
		return nil, fmt.Errorf("failed to cast object to HostprotRemoteIpContainer")
	}
	return hppRIC, nil
}

func (cont *AciController) createHostprotRemoteIpContainer(hppIpCont *hppv1.HostprotRemoteIpContainer, ns string) bool {
	hppcl, ok := cont.getHppClient()
	if !ok {
		return false
	}

	cont.log.Debug("Creating HostprotRemoteIpContainer CR: ", hppIpCont)
	_, err := hppcl.AciV1().HostprotRemoteIpContainers(ns).Create(context.TODO(), hppIpCont, metav1.CreateOptions{})
	if err != nil {
		cont.log.Error("Error creating HostprotRemoteIpContainer CR: ", err)
		return false
	}

	return true
}

func (cont *AciController) updateHostprotRemoteIpContainer(hppIpCont *hppv1.HostprotRemoteIpContainer, ns string) bool {
	hppcl, ok := cont.getHppClient()
	if !ok {
		return false
	}

	cont.log.Debug("Updating HostprotRemoteIpContainer CR: ", hppIpCont)
	_, err := hppcl.AciV1().HostprotRemoteIpContainers(ns).Update(context.TODO(), hppIpCont, metav1.UpdateOptions{})
	if err != nil {
		cont.log.Error("Error updating HostprotRemoteIpContainer CR: ", err)
		return false
	}

	return true
}

func (cont *AciController) deleteAllHostprotRemoteIpContainers() error {
	sysNs := os.Getenv("SYSTEM_NAMESPACE")
	hppcl, ok := cont.getHppClient()
	if !ok {
		cont.log.Error("Failed to delete HostprotRemoteIpContainer CRs")
		return fmt.Errorf("HppClient not initialized")
	}

	cont.log.Debug("Deleting all HostprotRemoteIpContainer CRs")
	err := hppcl.AciV1().HostprotRemoteIpContainers(sysNs).DeleteCollection(context.TODO(), metav1.DeleteOptions{}, metav1.ListOptions{})
	if err != nil {
		cont.log.Error("Failed to delete HostprotRemoteIpContainer CRs: ", err)
	}
	return err
}

func (cont *AciController) deleteHostprotRemoteIpContainer(hppIpContName string, ns string) bool {
	hppcl, ok := cont.getHppClient()
	if !ok {
		cont.log.Error("Can't get HPP client. Failed to delete HostprotRemoteIpContainer CR: ", hppIpContName)
		return false
	}

	cont.log.Debug("Deleting HostprotRemoteIpContainer CR: ", hppIpContName)
	err := hppcl.AciV1().HostprotRemoteIpContainers(ns).Delete(context.TODO(), hppIpContName, metav1.DeleteOptions{})
	if err != nil {
		cont.log.Error("Error deleting HostprotRemoteIpContainer CR: ", err)
		return false
	}

	return true
}

func (cont *AciController) listHostprotPol(ns string) (*hppv1.HostprotPolList, error) {
	hppcl, ok := cont.getHppClient()
	if !ok {
		return nil, fmt.Errorf("hpp client not found")
	}

	hpps, err := hppcl.AciV1().HostprotPols(ns).List(context.TODO(), metav1.ListOptions{})
	if err != nil {
		cont.log.Error("Error listing HPP CR: ", err)
		return nil, err
	}
	return hpps, nil
}

func (cont *AciController) listHostprotRemoteIpContainers(ns string) (*hppv1.HostprotRemoteIpContainerList, error) {
	hppcl, ok := cont.getHppClient()
	if !ok {
		return nil, fmt.Errorf("hpp client not found")
	}

	hpRemoteIpConts, err := hppcl.AciV1().HostprotRemoteIpContainers(ns).List(context.TODO(), metav1.ListOptions{})
	if err != nil {
		cont.log.Error("Error getting HostprotRemoteIpContainers CRs: ", err)
		return nil, err
	}
	return hpRemoteIpConts, nil
}

func (cont *AciController) createStaticNetPolCrs() {
	ns := os.Getenv("SYSTEM_NAMESPACE")

	createPol := func(labelKey, subjName string, rules []hppv1.HostprotRule) {
		hppName := strings.ReplaceAll(labelKey, "_", "-")
		hpp := &hppv1.HostprotPol{
			ObjectMeta: metav1.ObjectMeta{
				Name:      hppName,
				Namespace: ns,
			},
			Spec: hppv1.HostprotPolSpec{
				Name:            labelKey,
				NetworkPolicies: []string{labelKey},
				HostprotSubj: []hppv1.HostprotSubj{
					{
						Name:         subjName,
						HostprotRule: rules,
					},
				},
			},
		}
		cont.addToHppDirCache(hppName, labelKey, hpp, nil, nil)
		cont.queueHppUpdateByKey(hppName)
	}

	createPol(cont.aciNameForKey("np", "static-ingress"), "ingress", cont.getStaticHostprotRules("ingress"))
	createPol(cont.aciNameForKey("np", "static-egress"), "egress", cont.getStaticHostprotRules("egress"))
	createPol(cont.aciNameForKey("np", "static-discovery"), "discovery", cont.getDiscoveryRules())
}

func (cont *AciController) getStaticHostprotRules(direction string) []hppv1.HostprotRule {
	var rules []hppv1.HostprotRule
	outbound := hppv1.HostprotRule{
		ConnTrack: "reflexive",
		Protocol:  "unspecified",
		FromPort:  "unspecified",
		ToPort:    "unspecified",
		Direction: direction,
	}

	if !cont.configuredPodNetworkIps.V6.Empty() {
		outbound.Name = "allow-all-reflexive-v6"
		outbound.Ethertype = "ipv6"
		rules = append(rules, outbound)
	}
	if !cont.configuredPodNetworkIps.V4.Empty() {
		outbound.Name = "allow-all-reflexive"
		outbound.Ethertype = "ipv4"
		rules = append(rules, outbound)
	}

	return rules
}

func (cont *AciController) getDiscoveryRules() []hppv1.HostprotRule {
	rules := []hppv1.HostprotRule{
		{
			Name:      "arp-ingress",
			Direction: "ingress",
			Ethertype: "arp",
			ConnTrack: "normal",
		},
		{
			Name:      "arp-egress",
			Direction: "egress",
			Ethertype: "arp",
			ConnTrack: "normal",
		},
	}

	if !cont.configuredPodNetworkIps.V4.Empty() {
		rules = append(rules,
			hppv1.HostprotRule{
				Name:      "icmp-ingress",
				Direction: "ingress",
				Ethertype: "ipv4",
				Protocol:  "icmp",
				ConnTrack: "normal",
			},
			hppv1.HostprotRule{
				Name:      "icmp-egress",
				Direction: "egress",
				Ethertype: "ipv4",
				Protocol:  "icmp",
				ConnTrack: "normal",
			},
		)
	}

	if !cont.configuredPodNetworkIps.V6.Empty() {
		rules = append(rules,
			hppv1.HostprotRule{
				Name:      "icmpv6-ingress",
				Direction: "ingress",
				Ethertype: "ipv6",
				Protocol:  "icmpv6",
				ConnTrack: "normal",
			},
			hppv1.HostprotRule{
				Name:      "icmpv6-egress",
				Direction: "egress",
				Ethertype: "ipv6",
				Protocol:  "icmpv6",
				ConnTrack: "normal",
			},
		)
	}

	return rules
}

func (cont *AciController) cleanStaleHppCrs() {
	sysNs := os.Getenv("SYSTEM_NAMESPACE")
	npNames := make(map[string]struct{})

	namespaces, err := cont.listNamespaces()
	if err != nil {
		cont.log.Error("Error listing namespaces: ", err)
		return
	}

	for _, ns := range namespaces.Items {
		netpols, err := cont.listNetworkPolicies(ns.Name)
		if err != nil {
			cont.log.Error("Error listing network policies in namespace ", ns.Name, ": ", err)
			continue
		}
		for _, np := range netpols.Items {
			nsName := np.ObjectMeta.Namespace + "/" + np.ObjectMeta.Name
			npNames[nsName] = struct{}{}
		}
	}

	hpps, err := cont.listHostprotPol(sysNs)
	if err != nil {
		cont.log.Error("Error listing HostprotPols: ", err)
		return
	}

	for _, hpp := range hpps.Items {
		for _, npName := range hpp.Spec.NetworkPolicies {
			if _, exists := npNames[npName]; !exists {
				if !cont.deleteHostprotPol(hpp.ObjectMeta.Name, sysNs) {
					cont.log.Error("Error deleting stale HostprotPol: ", hpp.ObjectMeta.Name)
				}
			}
		}
	}
}

func (cont *AciController) cleanStaleHostprotRemoteIpContainers() {
	sysNs := os.Getenv("SYSTEM_NAMESPACE")
	nsNames := make(map[string]struct{})

	namespaces, err := cont.listNamespaces()
	if err != nil {
		cont.log.Error("Error listing namespaces: ", err)
		return
	}

	for _, ns := range namespaces.Items {
		nsNames[ns.Name] = struct{}{}
	}

	hpRemIpConts, err := cont.listHostprotRemoteIpContainers(sysNs)
	if err != nil {
		cont.log.Error("Error listing HostprotRemoteIpContainers: ", err)
		return
	}

	for _, hpRemIpCont := range hpRemIpConts.Items {
		if _, exists := nsNames[hpRemIpCont.ObjectMeta.Name]; !exists {
			if !cont.deleteHostprotRemoteIpContainer(hpRemIpCont.ObjectMeta.Name, sysNs) {
				cont.log.Error("Error deleting stale HostprotRemoteIpContainer: ", hpRemIpCont.ObjectMeta.Name)
			}
		}
	}
}

func (cont *AciController) initStaticNetPolObjs() {
	if cont.config.EnableHppDirect {
		cont.createStaticNetPolCrs()
		return
	}
	cont.deleteAllHostprotPol()
	cont.deleteAllHostprotRemoteIpContainers()
	cont.apicConn.WriteApicObjects(cont.config.AciPrefix+"_np_static", cont.staticNetPolObjs())
}

func networkPolicyLogger(log *logrus.Logger,
	np *v1net.NetworkPolicy) *logrus.Entry {
	return log.WithFields(logrus.Fields{
		"namespace": np.ObjectMeta.Namespace,
		"name":      np.ObjectMeta.Name,
	})
}

func (cont *AciController) queueNetPolUpdateByKey(key string) {
	cont.netPolQueue.Add(key)
}

func (cont *AciController) queueRemoteIpConUpdateByKey(ricName string) {
	cont.remIpContQueue.Add(ricName)
}

func (cont *AciController) queueHppUpdateByKey(labelKey string) {
	cont.hppQueue.Add(labelKey)
}

// Caller must hold hppMutex.
func (cont *AciController) removeRemoteIpCacheEntry(ricName string) {
	_, exists := cont.remoteIpCache[ricName]
	if !exists {
		return
	}
	delete(cont.remoteIpCache, ricName)

	cont.remIpContQueue.Add(ricName)
}

func (cont *AciController) queueNetPolUpdate(netpol *v1net.NetworkPolicy) {
	key, err := cache.MetaNamespaceKeyFunc(netpol)
	if err != nil {
		networkPolicyLogger(cont.log, netpol).
			Error("Could not create network policy key: ", err)
		return
	}
	cont.netPolQueue.Add(key)
}

func (cont *AciController) peerMatchesPod(npNs string,
	peer *v1net.NetworkPolicyPeer, pod *v1.Pod, podNs *v1.Namespace) bool {
	if peer.PodSelector != nil && npNs == pod.ObjectMeta.Namespace {
		selector, err :=
			metav1.LabelSelectorAsSelector(peer.PodSelector)
		if err != nil {
			cont.log.Error("Could not parse pod selector: ", err)
		} else {
			return selector.Matches(labels.Set(pod.ObjectMeta.Labels))
		}
	}
	if peer.NamespaceSelector != nil {
		selector, err :=
			metav1.LabelSelectorAsSelector(peer.NamespaceSelector)
		if err != nil {
			cont.log.Error("Could not parse namespace selector: ", err)
		} else {
			match := selector.Matches(labels.Set(podNs.ObjectMeta.Labels))
			if match && peer.PodSelector != nil {
				podSelector, err :=
					metav1.LabelSelectorAsSelector(peer.PodSelector)
				if err != nil {
					cont.log.Error("Could not parse pod selector: ", err)
				} else {
					return podSelector.Matches(labels.Set(pod.ObjectMeta.Labels))
				}
			}
			return match
		}
	}
	return false
}

func ipsForPod(pod *v1.Pod) []string {
	var ips []string
	podIPsField := reflect.ValueOf(pod.Status).FieldByName("PodIPs")
	if podIPsField.IsValid() {
		if len(pod.Status.PodIPs) > 0 {
			for _, ip := range pod.Status.PodIPs {
				ips = append(ips, ip.IP)
			}
			return ips
		}
	}
	if pod.Status.PodIP != "" {
		return []string{pod.Status.PodIP}
	}
	return nil
}

func ipBlockToSubnets(ipblock *v1net.IPBlock) ([]string, error) {
	_, nw, err := net.ParseCIDR(ipblock.CIDR)
	if err != nil {
		return nil, err
	}
	ips := ipam.New()
	ips.AddSubnet(nw)
	for _, except := range ipblock.Except {
		_, nw, err = net.ParseCIDR(except)
		if err != nil {
			return nil, err
		}
		ips.RemoveSubnet(nw)
	}
	var subnets []string
	for _, r := range ips.FreeList {
		ipnets := ipam.Range2Cidr(r.Start, r.End)
		for _, n := range ipnets {
			subnets = append(subnets, n.String())
		}
	}
	return subnets, nil
}

func parseCIDR(sub string) *net.IPNet {
	_, netw, err := net.ParseCIDR(sub)
	if err == nil {
		return netw
	}
	ip := net.ParseIP(sub)
	if ip == nil {
		return nil
	}
	var mask net.IPMask
	if ip.To4() != nil {
		mask = net.CIDRMask(32, 32)
	} else if ip.To16() != nil {
		mask = net.CIDRMask(128, 128)
	} else {
		return nil
	}
	return &net.IPNet{
		IP:   ip,
		Mask: mask,
	}
}

func netEqual(a, b net.IPNet) bool {
	return a.IP.Equal(b.IP) && bytes.Equal(a.Mask, b.Mask)
}

func (cont *AciController) updateIpIndexEntry(index cidranger.Ranger,
	subnetStr string, key string, add bool) bool {
	cidr := parseCIDR(subnetStr)
	if cidr == nil {
		cont.log.WithFields(logrus.Fields{
			"subnet": subnetStr,
			"netpol": key,
		}).Warning("Invalid subnet or IP")
		return false
	}

	entries, err := index.CoveredNetworks(*cidr)
	if err != nil {
		cont.log.Error("Corrupted subnet index: ", err)
		return false
	}
	if add {
		for _, entryObj := range entries {
			if netEqual(entryObj.Network(), *cidr) {
				entry := entryObj.(*ipIndexEntry)
				existing := entry.keys[key]
				entry.keys[key] = true
				return !existing
			}
		}

		entry := &ipIndexEntry{
			ipNet: *cidr,
			keys: map[string]bool{
				key: true,
			},
		}
		index.Insert(entry)
		return true
	} else {
		var existing bool
		for _, entryObj := range entries {
			// More-specific prefixes have independent registrations.
			if !netEqual(entryObj.Network(), *cidr) {
				continue
			}
			entry := entryObj.(*ipIndexEntry)
			if entry.keys[key] {
				existing = true
				delete(entry.keys, key)
			}
			if len(entry.keys) == 0 {
				index.Remove(entry.Network())
			}
		}
		return existing
	}
}

// resolvedPeerPorts holds the fully-resolved peer+port data for one NP
// ingress/egress rule. Peer IP resolution and named port resolution are
// performed together so that each resolvedPortEntry carries the exact set of
// remote IPs to which the port applies.
type resolvedPeerPorts struct {
	// entries is the list of port-scoped IP groups. Each entry becomes one
	// or more APIC/HPP rules (split by ethertype).
	entries []resolvedPortEntry

	// subnetMap is the set of all matched peer IPs + IPBlock subnets.
	subnetMap map[string]bool
	// ipBlockSubsV4/V6 are the IPBlock-derived subnets split by address family.
	ipBlockSubsV4 []string
	ipBlockSubsV6 []string

	// noPeers is true when there are no peer selectors (egress no-To / ingress no-From).
	noPeers bool
	// addPodSubnetAsRemIp is true when the rule allows all namespaces.
	addPodSubnetAsRemIp bool
	// hasIpBlocks is true when there are IPBlock peers in this rule.
	hasIpBlocks bool
}

// resolvedPortEntry is a single port (or port range) with its associated remote IPs.
type resolvedPortEntry struct {
	proto    string
	portName string
	fromPort string
	toPort   string
	// ipsV4/ipsV6 contain the remote IPs for this entry split by address family.
	ipsV4 []string
	ipsV6 []string
	// portScoped is true when ipsV4/ipsV6 contain only the pod IPs that
	// define a named port at a specific number, rather than the full peer IP
	// set. When true, consumption sites must also include ipBlockSubsV4/V6.
	portScoped bool
}

func (cont *AciController) updateIpIndex(index cidranger.Ranger,
	oldSubnets map[string]bool, newSubnets map[string]bool, key string) {
	for subStr := range oldSubnets {
		if newSubnets[subStr] {
			continue
		}
		cont.updateIpIndexEntry(index, subStr, key, false)
	}
	for subStr := range newSubnets {
		if oldSubnets[subStr] {
			continue
		}
		cont.updateIpIndexEntry(index, subStr, key, true)
	}
}

func (cont *AciController) getPortNumsFromPortName(podKeys []string, portName string) map[int]bool {
	return cont.getPodPortNumsFromPortName(podKeys, portName, false)
}

func (cont *AciController) getIngressNamedPortNums(podKeys []string, portName string) map[int]bool {
	return cont.getPodPortNumsFromPortName(podKeys, portName, true)
}

func (cont *AciController) getPodPortNumsFromPortName(podKeys []string, portName string, ingress bool) map[int]bool {
	ports := make(map[int]bool)
	for _, podkey := range podKeys {
		podobj, exists, err := cont.podIndexer.GetByKey(podkey)
		if exists && err == nil {
			pod := podobj.(*v1.Pod)
			if podutil.IsPodTerminal(pod) || (ingress && (pod.Spec.HostNetwork || pod.Status.PodIP == "")) {
				continue
			}
			port, err := k8util.LookupContainerPortNumberByName(*pod, portName)
			if err != nil {
				continue
			}
			ports[int(port)] = true
		}
	}
	if len(ports) == 0 {
		cont.log.Infof("No matching portnumbers for portname %s: ", portName)
	}
	cont.log.Debug("PortName: ", portName, "Mapping port numbers: ", ports)
	return ports
}

// resolveNetPolPeersAndPorts resolves NP peers and ports together in a single
// pass over matched pods. For egress named ports, port resolution is performed
// during pod iteration so that each resolvedPortEntry carries the exact IPs
// that define the named port at that number. This avoids repeated pod lookups.
func (cont *AciController) resolveNetPolPeersAndPorts(
	direction string,
	peers []v1net.NetworkPolicyPeer,
	ports []v1net.NetworkPolicyPort,
	peerPods []*v1.Pod,
	peerNs map[string]*v1.Namespace,
	np *v1net.NetworkPolicy,
	logger *logrus.Entry,
) *resolvedPeerPorts {
	namespace := np.Namespace
	result := &resolvedPeerPorts{
		subnetMap:           make(map[string]bool),
		addPodSubnetAsRemIp: isAllowAllForAllNamespaces(peers),
		noPeers:             len(peers) == 0,
	}

	// --- Phase 1: Resolve peers to IPs ---
	hasV4 := !cont.configuredPodNetworkIps.V4.Empty()
	hasV6 := !cont.configuredPodNetworkIps.V6.Empty()
	var namedPortIps map[string]map[int][]string
	var allRemoteIpsV4, allRemoteIpsV6 []string
	// For egress with specific peers, track named port → pod IP
	// mappings during peer iteration to avoid repeated pod lookups later.
	if direction == "egress" && len(peers) > 0 {
		for _, p := range ports {
			if p.Port != nil && p.Port.Type == intstr.String {
				if namedPortIps == nil {
					namedPortIps = make(map[string]map[int][]string)
				}
				namedPortIps[p.Port.String()] = make(map[int][]string)
			}
		}
	}
	for _, pod := range peerPods {
		podNs, ok := peerNs[pod.ObjectMeta.Namespace]
		if !ok {
			continue
		}
		for peerIx := range peers {
			if !cont.peerMatchesPod(namespace, &peers[peerIx], pod, podNs) {
				continue
			}
			podIps := ipsForPod(pod)
			if len(podIps) == 0 || result.subnetMap[podIps[0]] {
				break // pod already processed or has no IPs
			}
			for _, ip := range podIps {
				result.subnetMap[ip] = true
			}
			for _, ip := range podIps {
				if parsedIP := net.ParseIP(ip); parsedIP != nil {
					if hasV4 && parsedIP.To4() != nil {
						allRemoteIpsV4 = append(allRemoteIpsV4, ip)
					} else if hasV6 && parsedIP.To4() == nil {
						allRemoteIpsV6 = append(allRemoteIpsV6, ip)
					}
				}
			}
			// Resolve named ports on this pod — port number is pod-level,
			// so look it up once and associate all of the pod's IPs.
			for portName, portMap := range namedPortIps {
				if portNum, err := k8util.LookupContainerPortNumberByName(*pod, portName); err == nil {
					portMap[int(portNum)] = append(portMap[int(portNum)], podIps...)
				}
			}
			break // pod matched this peer; no need to check remaining peers
		}
	}
	// IPBlock peers.
	for i := range peers {
		if peers[i].IPBlock == nil {
			continue
		}
		subs, err := ipBlockToSubnets(peers[i].IPBlock)
		if err != nil {
			logger.Warning("Invalid IPBlock in network policy rule: ", err)
			continue
		}
		for _, subnet := range subs {
			result.subnetMap[subnet] = true
		}
		result.hasIpBlocks = true
		for _, sub := range subs {
			if _, cidr, err2 := net.ParseCIDR(sub); err2 == nil && cidr != nil {
				if hasV4 && cidr.IP.To4() != nil {
					allRemoteIpsV4 = append(allRemoteIpsV4, sub)
					result.ipBlockSubsV4 = append(result.ipBlockSubsV4, sub)
				} else if hasV6 && cidr.IP.To4() == nil {
					allRemoteIpsV6 = append(allRemoteIpsV6, sub)
					result.ipBlockSubsV6 = append(result.ipBlockSubsV6, sub)
				}
			}
		}
	}
	sort.Strings(allRemoteIpsV4)
	sort.Strings(allRemoteIpsV6)

	// --- Phase 2: Build port entries ---
	if len(ports) == 0 {
		result.entries = []resolvedPortEntry{{ipsV4: allRemoteIpsV4, ipsV6: allRemoteIpsV6}}
		return result
	}

	for j := range ports {
		proto := portProto(ports[j].Protocol)

		if ports[j].Port == nil {
			result.entries = append(result.entries, resolvedPortEntry{proto: proto, ipsV4: allRemoteIpsV4, ipsV6: allRemoteIpsV6})
			continue
		}

		if ports[j].Port.Type == intstr.Int {
			entry := resolvedPortEntry{
				proto:    proto,
				fromPort: ports[j].Port.String(),
				ipsV4:    allRemoteIpsV4,
				ipsV6:    allRemoteIpsV6,
			}
			if ports[j].EndPort != nil {
				entry.toPort = strconv.Itoa(int(*ports[j].EndPort))
			}
			result.entries = append(result.entries, entry)
			continue
		}

		// Named port resolution.
		portName := ports[j].Port.String()

		if direction == "ingress" {
			npKey := np.Namespace + "/" + np.Name
			podKeys := cont.netPolPods.GetPodForObj(npKey)
			portMap := cont.getIngressNamedPortNums(podKeys, portName)
			if len(portMap) > 1 {
				resolved := make([]int, 0, len(portMap))
				for p := range portMap {
					resolved = append(resolved, p)
				}
				logger.WithFields(logrus.Fields{
					"namedPort":     portName,
					"resolvedPorts": resolved,
				}).Warning("Ingress named port resolves to multiple port numbers " +
					"across subject pods; rules will be over-permissive. " +
					"Use numeric ports in this NetworkPolicy to avoid ambiguity.")
			}
			for portNum := range portMap {
				result.entries = append(result.entries, resolvedPortEntry{
					proto:    proto,
					fromPort: strconv.Itoa(portNum),
					ipsV4:    allRemoteIpsV4,
					ipsV6:    allRemoteIpsV6,
				})
			}
			continue
		}

		// Egress named port: always resolve to per-pod-IP scoped entries so a
		// named port only permits traffic to pods that actually expose it, on
		// the specific number each pod maps it to. This applies even to
		// allow-all-for-all-namespaces rules: those allow all pod IPs but must
		// still honor the named port and must not blanket-allow every resolved
		// number to the whole pod subnet (which would let a pod be reached on a
		// number it never mapped the named port to). Two sources: with specific
		// peers (namedPortIps built during peer iteration) and no-To / allow-all
		// (global ctrPortNameCache, which covers all namespaces).
		var portMap map[int][]string
		if namedPortIps != nil {
			portMap = namedPortIps[portName]
		} else {
			portMap = cont.getNamedPortIPMap(portName)
		}
		for portNum, ips := range portMap {
			var ipsV4, ipsV6 []string
			for _, ip := range ips {
				if parsedIP := net.ParseIP(ip); parsedIP != nil {
					if hasV4 && parsedIP.To4() != nil {
						ipsV4 = append(ipsV4, ip)
					} else if hasV6 && parsedIP.To4() == nil {
						ipsV6 = append(ipsV6, ip)
					}
				}
			}
			sort.Strings(ipsV4)
			sort.Strings(ipsV6)
			result.entries = append(result.entries, resolvedPortEntry{
				proto:      proto,
				portName:   portName,
				fromPort:   strconv.Itoa(portNum),
				ipsV4:      ipsV4,
				ipsV6:      ipsV6,
				portScoped: true,
			})
		}
	}

	// Warn if egress has IPBlock CIDRs alongside port-scoped (named port) entries.
	if direction == "egress" && result.hasIpBlocks {
		for _, e := range result.entries {
			if e.portScoped {
				logger.WithFields(logrus.Fields{
					"namedPort": e.fromPort,
				}).Warning("Egress rule has IPBlock peers with named ports; " +
					"named ports cannot be resolved for IPBlock destinations. " +
					"Traffic to IPBlock CIDRs named ports will be blocked by this policy rule.")
				break
			}
		}
	}

	return result
}

func (cont *AciController) ipInPodSubnet(ip net.IP) bool {
	for _, podsubnet := range cont.config.PodSubnet {
		_, subnet, err := net.ParseCIDR(podsubnet)
		if err == nil && subnet != nil {
			if subnet.Contains(ip) {
				return true
			}
		}
	}
	return false
}

func (cont *AciController) buildNetPolSubjRule(subj apicapi.ApicObject, ruleName,
	direction, ethertype, proto, port string, endPort string, remoteSubnets []string,
	addPodSubnetAsRemIp bool) {
	rule := apicapi.NewHostprotRule(subj.GetDn(), ruleName)
	rule.SetAttr("direction", direction)
	rule.SetAttr("ethertype", ethertype)
	if proto != "" {
		rule.SetAttr("protocol", proto)
	}

	if addPodSubnetAsRemIp {
		for _, podsubnet := range cont.config.PodSubnet {
			_, subnet, err := net.ParseCIDR(podsubnet)
			if err == nil && subnet != nil {
				if (ethertype == "ipv4" && subnet.IP.To4() != nil) || (ethertype == "ipv6" && subnet.IP.To4() == nil) {
					rule.AddChild(apicapi.NewHostprotRemoteIp(rule.GetDn(), podsubnet))
				}
			}
		}
	}
	for _, subnetStr := range remoteSubnets {
		_, subnet, err := net.ParseCIDR(subnetStr)
		if err == nil && subnet != nil {
			// subnetStr is a valid CIDR notation, check its IP version and add the subnet to the rule
			if (ethertype == "ipv4" && subnet.IP.To4() != nil) || (ethertype == "ipv6" && subnet.IP.To4() == nil) {
				rule.AddChild(apicapi.NewHostprotRemoteIp(rule.GetDn(), subnetStr))
			}
		} else if ip := net.ParseIP(subnetStr); ip != nil {
			if addPodSubnetAsRemIp && cont.ipInPodSubnet(ip) {
				continue
			}
			if ethertype == "ipv6" && (ip.To16() != nil && ip.To4() == nil) || ethertype == "ipv4" && ip.To4() != nil {
				rule.AddChild(apicapi.NewHostprotRemoteIp(rule.GetDn(), subnetStr))
			}
		}
	}
	if port != "" {
		rule.SetAttr("fromPort", port)
		if endPort != "" {
			rule.SetAttr("toPort", endPort)
		}
	}

	subj.AddChild(rule)
}

func (cont *AciController) buildLocalNetPolSubjRule(subj *hppv1.HostprotSubj, ruleName,
	direction, ethertype, proto, port, endPort, rsRemoteIpContainer string, serviceRemoteIps []string) {
	rule := hppv1.HostprotRule{
		Name:                ruleName,
		ConnTrack:           "reflexive",
		Direction:           direction,
		Ethertype:           ethertype,
		Protocol:            "unspecified",
		FromPort:            "unspecified",
		ToPort:              "unspecified",
		RsRemoteIpContainer: rsRemoteIpContainer,
	}
	if proto != "" {
		rule.Protocol = proto
	}
	if port != "" {
		rule.FromPort = port
		if endPort != "" {
			rule.ToPort = endPort
		}
	}
	if len(serviceRemoteIps) > 0 {
		rule.HostprotServiceRemoteIps = serviceRemoteIps
	}
	subj.HostprotRule = append(subj.HostprotRule, rule)
}

func (cont *AciController) buildNetPolSubjRules(ruleName string,
	subj apicapi.ApicObject, direction string,
	resolved *resolvedPeerPorts, np *v1net.NetworkPolicy) {
	if !resolved.noPeers && len(resolved.subnetMap) == 0 {
		// Peers specified but match nothing; don't create rules.
		return
	}
	hasV4 := !cont.configuredPodNetworkIps.V4.Empty()
	hasV6 := !cont.configuredPodNetworkIps.V6.Empty()
	ruleCounter := 0
	for _, entry := range resolved.entries {
		addPodSubnet := resolved.addPodSubnetAsRemIp
		if entry.portScoped {
			// Port-scoped: only pod IPs that define the named port.
			addPodSubnet = false
		}
		// In HPP-opt mode the HPP is shared across sibling NPs with the same
		// spec hash. Using np.Name in rule names would cause gratuitous renames
		// whenever a different sibling triggers the rebuild. Use proto-port
		// instead to keep names stable and unique per port entry.
		entryName := np.Name
		if cont.config.HppOptimization {
			if entry.proto != "" {
				entryName = protoPortKey(entry.proto, entry.fromPort, entry.toPort)
			} else {
				entryName = "unspecified"
			}
		}

		if entry.proto == "" && entry.fromPort == "" {
			if hasV4 {
				policyRuleName := util.AciNameForKey(ruleName+"-ipv4", "", entryName)
				cont.buildNetPolSubjRule(subj, policyRuleName, direction,
					"ipv4", "", "", "", entry.ipsV4, addPodSubnet)
			}
			if hasV6 {
				policyRuleName := util.AciNameForKey(ruleName+"-ipv6", "", entryName)
				cont.buildNetPolSubjRule(subj, policyRuleName, direction,
					"ipv6", "", "", "", entry.ipsV6, addPodSubnet)
			}
		} else {
			if hasV4 {
				var prefix string
				if cont.config.HppOptimization {
					prefix = ruleName + "-ipv4"
				} else {
					prefix = fmt.Sprintf("%s_%d-ipv4", ruleName, ruleCounter)
				}
				policyRuleName := util.AciNameForKey(prefix, "", entryName)
				cont.buildNetPolSubjRule(subj, policyRuleName, direction,
					"ipv4", entry.proto, entry.fromPort, entry.toPort, entry.ipsV4, addPodSubnet)
			}
			if hasV6 {
				var prefix string
				if cont.config.HppOptimization {
					prefix = ruleName + "-ipv6"
				} else {
					prefix = fmt.Sprintf("%s_%d-ipv6", ruleName, ruleCounter)
				}
				policyRuleName := util.AciNameForKey(prefix, "", entryName)
				cont.buildNetPolSubjRule(subj, policyRuleName, direction,
					"ipv6", entry.proto, entry.fromPort, entry.toPort, entry.ipsV6, addPodSubnet)
			}
			ruleCounter++
		}
	}
}

// canonicalizeHppRules sorts rules deterministically by name regardless of
// NP spec rule ordering, then collapses adjacent rules that share the same
// Name into a single entry. Rule names are content-derived (they encode the
// peer/RIC hash, namespace, protocol and port, or a fixed literal for
// allow-all/service-augment rules), so two rules sharing a Name are expected
// to carry identical content. If that invariant is ever violated, only the
// first occurrence is kept and a warning is logged rather than writing both
// to the HPP CR: opflex-agent's GBP MOs are keyed by URI (which embeds the
// rule Name), so a duplicate Name would otherwise silently overwrite one
// rule's remote-IP restriction on the agent side with no diagnostic.
func canonicalizeHppRules(rules []hppv1.HostprotRule, logger *logrus.Entry) []hppv1.HostprotRule {
	sort.SliceStable(rules, func(i, j int) bool {
		return rules[i].Name < rules[j].Name
	})
	deduped := rules[:0]
	for _, rule := range rules {
		if n := len(deduped); n > 0 && deduped[n-1].Name == rule.Name {
			if !reflect.DeepEqual(deduped[n-1], rule) {
				logger.Warningf("HostprotRule name collision with differing "+
					"content, dropping duplicate: %s", rule.Name)
			}
			continue
		}
		deduped = append(deduped, rule)
	}
	return deduped
}

func (cont *AciController) buildPodSubnetRemoteIps(ips []string, ipBlockSubs []string, ethertype string) []string {
	var podSubnetRemoteIps []string
	for _, podsubnet := range cont.config.PodSubnet {
		_, subnet, err := net.ParseCIDR(podsubnet)
		if err == nil && subnet != nil {
			if (ethertype == "ipv4" && subnet.IP.To4() != nil) || (ethertype == "ipv6" && subnet.IP.To4() == nil) {
				podSubnetRemoteIps = append(podSubnetRemoteIps, podsubnet)
			}
		}
	}
	podSubnetRemoteIps = append(podSubnetRemoteIps, ipBlockSubs...)
	for _, ip := range ips {
		if netIP := net.ParseIP(ip); netIP != nil && !cont.ipInPodSubnet(netIP) {
			podSubnetRemoteIps = append(podSubnetRemoteIps, ip)
		}
	}
	return podSubnetRemoteIps
}

func (cont *AciController) buildLocalNetPolSubjRules(
	subj *hppv1.HostprotSubj, direction string,
	resolved *resolvedPeerPorts, peers []v1net.NetworkPolicyPeer, netPolNs string, rics map[string]bool) {
	hasV4 := !cont.configuredPodNetworkIps.V4.Empty()
	hasV6 := !cont.configuredPodNetworkIps.V6.Empty()
	for _, entry := range resolved.entries {
		entryName := "unspecified"
		if entry.proto != "" {
			entryName = protoPortKey(entry.proto, entry.fromPort, entry.toPort)
		}
		// A rule with no peer selector at all (ingress: - {} / egress: - {})
		// has no remote-IP restriction to express: its resolved IP lists are
		// structurally always empty, not just currently empty. Omit
		// RsRemoteIpContainer entirely in that case, consistent with the
		// static/discovery allow-all rules, instead of referencing a RIC
		// that will forever hold zero IPs. Named-port entries are exempt:
		// they carry a real, pod-specific IP restriction even when the rule
		// itself has no From/To (see resolveNetPolPeersAndPorts).
		noRic := resolved.noPeers && !entry.portScoped

		var ricHash string
		if !noRic {
			if entry.portScoped {
				ricHash = util.CreateHashFromNetPolPeersWithNamedPort(peers,
					netPolNs, entry.proto, entry.portName, entry.fromPort)
			} else {
				ricHash = util.CreateHashFromNetPolPeers(peers, netPolNs)
			}
		}

		if hasV4 {
			namePrefix := "ipv4"
			var ricNameV4 string
			if !noRic {
				var ricIpsV4 []string
				if resolved.addPodSubnetAsRemIp && !entry.portScoped {
					ricIpsV4 = cont.buildPodSubnetRemoteIps(entry.ipsV4, resolved.ipBlockSubsV4, "ipv4")
				} else {
					ricIpsV4 = entry.ipsV4
				}
				ricNameV4 = ricHash + "-ipv4"
				namePrefix = ricNameV4
				cont.hppMutex.Lock()
				cont.remoteIpCache[ricNameV4] = ricIpsV4
				cont.queueRemoteIpConUpdateByKey(ricNameV4)
				rics[ricNameV4] = true
				cont.hppMutex.Unlock()
			}
			policyRuleName := util.AciNameForKey(namePrefix, "", entryName)
			if entry.proto == "" && entry.fromPort == "" {
				cont.buildLocalNetPolSubjRule(subj, policyRuleName, direction,
					"ipv4", "", "", "", ricNameV4, nil)
			} else {
				cont.buildLocalNetPolSubjRule(subj, policyRuleName, direction,
					"ipv4", entry.proto, entry.fromPort, entry.toPort, ricNameV4, nil)
			}
		}
		if hasV6 {
			namePrefix := "ipv6"
			var ricNameV6 string
			if !noRic {
				var ricIpsV6 []string
				if resolved.addPodSubnetAsRemIp && !entry.portScoped {
					ricIpsV6 = cont.buildPodSubnetRemoteIps(entry.ipsV6, resolved.ipBlockSubsV6, "ipv6")
				} else {
					ricIpsV6 = entry.ipsV6
				}
				ricNameV6 = ricHash + "-ipv6"
				namePrefix = ricNameV6
				cont.hppMutex.Lock()
				cont.remoteIpCache[ricNameV6] = ricIpsV6
				cont.queueRemoteIpConUpdateByKey(ricNameV6)
				rics[ricNameV6] = true
				cont.hppMutex.Unlock()
			}
			policyRuleName := util.AciNameForKey(namePrefix, "", entryName)
			if entry.proto == "" && entry.fromPort == "" {
				cont.buildLocalNetPolSubjRule(subj, policyRuleName, direction,
					"ipv6", "", "", "", ricNameV6, nil)
			} else {
				cont.buildLocalNetPolSubjRule(subj, policyRuleName, direction,
					"ipv6", entry.proto, entry.fromPort, entry.toPort, ricNameV6, nil)
			}
		}
	}
}

// getNamedPortIPMap resolves a named port to a map of portNumber -> []podIPs.
// Each pod that defines the named port contributes its IP to the list for the
// specific port number that the named port resolves to on that pod. This allows
// creating per-destination-IP scoped egress rules so that traffic is only
// allowed to a port number on pods that actually define the named port as that
// number.
func (cont *AciController) getNamedPortIPMap(portName string) map[int][]string {
	result := make(map[int][]string)
	cont.indexMutex.Lock()
	ctrNmpEntry, ok := cont.ctrPortNameCache[portName]
	if !ok {
		cont.indexMutex.Unlock()
		return result
	}
	// ctrNmpToPods maps "proto-portnum" -> set of pod keys
	for key, podkeys := range ctrNmpEntry.ctrNmpToPods {
		val := strings.Split(key, "-")
		if len(val) != 2 {
			continue
		}
		portNum, err := strconv.Atoi(val[1])
		if err != nil {
			continue
		}
		for podkey := range podkeys {
			podobj, exists, err := cont.podIndexer.GetByKey(podkey)
			if !exists || err != nil {
				continue
			}
			pod := podobj.(*v1.Pod)
			// The Pod informer can report completion before ctrPortNameCache
			// drops that Pod's declarations.
			if podutil.IsPodTerminal(pod) {
				continue
			}
			for _, ip := range ipsForPod(pod) {
				result[portNum] = append(result[portNum], ip)
			}
		}
	}
	cont.indexMutex.Unlock()
	return result
}

func portProto(protocol *v1.Protocol) string {
	proto := "tcp"
	if protocol != nil && *protocol == v1.ProtocolUDP {
		proto = "udp"
	} else if protocol != nil && *protocol == v1.ProtocolSCTP {
		proto = "sctp"
	}
	return proto
}

func portKey(p *v1net.NetworkPolicyPort) string {
	proto := string(normalizedServiceProtocol(p.Protocol))
	if p.Port == nil {
		return proto + "-none-"
	}

	portType := ""
	port := ""
	if p.Port.Type == intstr.Int {
		portType = "num"
	} else {
		portType = "name"
	}
	port = p.Port.String()
	portkey := proto + "-" + portType + "-" + port
	if p.Port.Type == intstr.Int && p.EndPort != nil {
		portkey += "-end-" + strconv.Itoa(int(*p.EndPort))
	}
	return portkey
}

func checkEndpointslices(subnetIndex cidranger.Ranger, endpoints []discovery.Endpoint) bool {
	for _, endpoint := range endpoints {
		for _, addr := range endpoint.Addresses {
			ip := net.ParseIP(addr)
			if ip == nil {
				return false
			}
			contains, err := subnetIndex.Contains(ip)
			if err != nil || !contains {
				return false
			}
		}
	}
	return true
}

type portRemoteSubnet struct {
	port      *v1net.NetworkPolicyPort
	subnetMap map[string]bool
}

func updatePortRemoteSubnets(portRemoteSubs map[string]*portRemoteSubnet,
	portkey string, port *v1net.NetworkPolicyPort, subnetMap map[string]bool) {
	if prs, ok := portRemoteSubs[portkey]; ok {
		for s := range subnetMap {
			prs.subnetMap[s] = true
		}
	} else {
		portRemoteSubs[portkey] = &portRemoteSubnet{
			port:      port,
			subnetMap: subnetMap,
		}
	}
}

func protoPortKey(proto, fromPort, toPort string) string {
	if toPort == "" {
		return proto + "-" + fromPort
	}
	return proto + "-" + fromPort + "-" + toPort
}

type portServiceAugment struct {
	proto string
	port  string
	ipMap map[string]bool
}

// updateServiceAugment merges a nonempty frontend IP set into one protocol and port rule.
func updateServiceAugment(portAugments map[string]*portServiceAugment, proto, frontendPort string, frontendIPs map[string]bool) {
	key := protoPortKey(proto, frontendPort, "")
	augment := portAugments[key]
	if augment == nil {
		augment = &portServiceAugment{
			proto: proto,
			port:  frontendPort,
			ipMap: make(map[string]bool, len(frontendIPs)),
		}
		portAugments[key] = augment
	}
	maps.Copy(augment.ipMap, frontendIPs)
}

func servicePolicyPortBounds(port *v1net.NetworkPolicyPort) (int, int) {
	start := port.Port.IntValue()
	end := start
	if port.EndPort != nil {
		end = int(*port.EndPort)
	}
	return start, end
}

// servicePolicyPortAllowed checks every published backend of one Service port.
// With no slice ports, a numeric policy can match the declared numeric target.
func servicePolicyPortAllowed(port *v1net.NetworkPolicyPort, startPort, endPort int, servicePort v1.ServicePort,
	indexedPort *namedPortServiceIndexPort) bool {
	if port.Port.Type == intstr.String {
		if indexedPort == nil || len(indexedPort.resolvedPortBySlice) == 0 {
			return false
		}
		return countContributingSlices(indexedPort.sliceKeysByPodPortName[port.Port.String()]) == len(indexedPort.resolvedPortBySlice)
	}
	if indexedPort == nil || len(indexedPort.resolvedPortBySlice) == 0 {
		target := servicePolicyTargetPort(servicePort)
		targetPortNumber := int(target.IntVal)
		return target.Type == intstr.Int && targetPortNumber >= startPort && targetPortNumber <= endPort
	}
	for _, resolvedPortNumber := range indexedPort.resolvedPortBySlice {
		if resolvedPortNumber < startPort || resolvedPortNumber > endPort {
			return false
		}
	}
	return true
}

// getServiceAugmentBySubnet finds Services through indexed representative IPs
// and verifies every backend of each candidate port in the live slice cache.
func (cont *AciController) getServiceAugmentBySubnet(
	prs *portRemoteSubnet, portAugments map[string]*portServiceAugment,
	logger *logrus.Entry) (map[string]bool, bool) {
	candidateServiceKeys := make(map[string]bool)
	augmentedServiceKeys := make(map[string]bool)
	subnetIndex := cidranger.NewPCTrieRanger()

	cont.indexMutex.Lock()
	for sub := range prs.subnetMap {
		cidr := parseCIDR(sub)
		if cidr == nil {
			continue
		}
		subnetIndex.Insert(cidranger.NewBasicRangerEntry(*cidr))

		entries, err := cont.endpointsIpIndex.CoveredNetworks(*cidr)
		if err != nil {
			logger.Error("endpointsIpIndex corrupted: ", err)
			continue
		}
		for _, entry := range entries {
			maps.Copy(candidateServiceKeys, entry.(*ipIndexEntry).keys)
		}
	}
	cont.indexMutex.Unlock()

	retry := false
	for serviceKey := range candidateServiceKeys {
		obj, exists, err := cont.serviceIndexer.GetByKey(serviceKey)
		if err != nil {
			logger.Error("Could not lookup service for "+
				serviceKey+": ", err.Error())
			continue
		}
		if !exists {
			// Service add requeues peer policies using the indexed representatives.
			continue
		}
		addedFrontendPermit, needsRetry := cont.serviceEndPoints.SetNpServiceAugmentForService(serviceKey,
			obj.(*v1.Service), prs, portAugments, subnetIndex, logger)
		if addedFrontendPermit {
			augmentedServiceKeys[serviceKey] = true
		}
		retry = retry || needsRetry
	}
	return augmentedServiceKeys, retry
}

// getServiceAugmentByPort finds Services by target port and verifies each port
// against the published slice contributions for its name and protocol.
func (cont *AciController) getServiceAugmentByPort(
	prs *portRemoteSubnet, portAugments map[string]*portServiceAugment,
	logger *logrus.Entry) map[string]bool {
	// nil port means it matches against all ports.  If we're here, it
	// means this is a rule that matches all ports with all
	// destinations, so there's no need to augment anything.
	policyPort := prs.port
	if policyPort == nil || policyPort.Port == nil {
		return nil
	}
	cont.indexMutex.Lock()
	defer cont.indexMutex.Unlock()

	candidateServiceKeys := make(map[string]bool)
	addCandidates := func(sourcesByService targetSourcesByService) {
		for serviceKey := range sourcesByService {
			candidateServiceKeys[serviceKey] = true
		}
	}
	protocol := normalizedServiceProtocol(policyPort.Protocol)
	proto := portProto(&protocol)
	var startPort, endPort int
	if policyPort.EndPort != nil || policyPort.Port.Type != intstr.String {
		startPort, endPort = servicePolicyPortBounds(policyPort)
	}
	if policyPort.EndPort == nil {
		addCandidates(cont.targetPortIndex[portKey(policyPort)])
	} else {
		rangeSize := endPort - startPort + 1
		protoPrefix := string(protocol) + "-num-"
		if rangeSize < len(cont.targetPortIndex) {
			for portNum := startPort; portNum <= endPort; portNum++ {
				addCandidates(cont.targetPortIndex[protoPrefix+strconv.Itoa(portNum)])
			}
		} else {
			for targetKey, sourcesByService := range cont.targetPortIndex {
				if !strings.HasPrefix(targetKey, protoPrefix) {
					continue
				}
				portNumStr := strings.TrimPrefix(targetKey, protoPrefix)
				portNum, err := strconv.Atoi(portNumStr)
				if err != nil {
					continue
				}
				if portNum >= startPort && portNum <= endPort {
					addCandidates(sourcesByService)
				}
			}
		}
		// Slices that resolve a named target to different backend numbers
		// publish no single -num- key for that port. Check the numbers for range matches.
	namedTargets:
		for serviceKey := range cont.namedTargetServices {
			if candidateServiceKeys[serviceKey] {
				continue
			}
			for portKey, indexedPort := range cont.namedPortServiceIndex[serviceKey].ports {
				if portKey.protocol != protocol {
					continue
				}
				for _, resolvedPortNumber := range indexedPort.resolvedPortBySlice {
					if resolvedPortNumber >= startPort && resolvedPortNumber <= endPort {
						candidateServiceKeys[serviceKey] = true
						continue namedTargets
					}
				}
			}
		}
	}

	augmentedServiceKeys := make(map[string]bool)
	for servicekey := range candidateServiceKeys {
		serviceobj, exists, err := cont.serviceIndexer.GetByKey(servicekey)
		if err != nil {
			logger.Error("Could not lookup service for "+
				servicekey+": ", err.Error())
			continue
		}
		if !exists {
			// Service add requeues port-only policies after publishing its targets.
			continue
		}
		service := serviceobj.(*v1.Service)
		indexedServicePorts := cont.namedPortServiceIndex[servicekey].ports
		var frontendIPs map[string]bool
		for _, svcPort := range service.Spec.Ports {
			if normalizedServiceProtocol(&svcPort.Protocol) != protocol {
				continue
			}
			indexedPort := indexedServicePorts[portNameProtocol{svcPort.Name, protocol}]
			if !servicePolicyPortAllowed(policyPort, startPort, endPort, svcPort, indexedPort) {
				continue
			}
			if frontendIPs == nil {
				frontendIPs = servicePolicyFrontendIPs(service)
				if len(frontendIPs) == 0 {
					break
				}
			}
			frontendPort := strconv.Itoa(int(svcPort.Port))
			updateServiceAugment(portAugments, proto, frontendPort, frontendIPs)
			augmentedServiceKeys[servicekey] = true
			logger.WithFields(logrus.Fields{
				"proto":   proto,
				"port":    frontendPort,
				"service": servicekey,
			}).Debug("Allowing egress for service by port")
		}
	}
	return augmentedServiceKeys
}

// The egress NetworkPolicy API were designed with the iptables
// implementation in mind and don't contemplate that the layer 4 load
// balancer could happen separately from the policy.  In particular,
// it expects load balancer operations to be applied before the policy
// is applied in both directions, so network policies would apply only
// to pods and not to service IPs. This presents a problem for egress
// policies on ACI since the security groups are applied before load
// balancer operations when egressing, and after when ingressing.
//
// To solve this problem, we use some indexes to discover situations
// when an egress policy covers all the endpoints associated with a
// particular service, and automatically add a rule that allows egress
// to the corresponding service cluster IP and ports.
//
// Note that this differs slightly from the behavior you'd see if you
// applied the load balancer rule first: If the egress policy allows
// access to a subset of the allowed IPs you'd see random failures
// depending on which destination is chosen, while with this approach
// it's all or nothing.  This should not impact any correctly-written
// network policies.
//
// To do this, we work first from the set of pods and subnets matches
// by the egress policy.  We use this to find using the
// endpointsIpIndex all services that contain at least one of the
// matched pods or subnets.  For each of these candidate services, we
// find service ports for which _all_ referenced endpoints are allowed
// by the egress policy.  Note that a service will have the service
// port and the target port; the NetworkPolicy (confusingly) refers to
// the target port.
//
// Once confirmed matches are found, we augment the egress policy with
// extra rules to allow egress to the service IPs and service ports.
//
// As a special case, for rules that match everything, we also have a
// backup index that works through ports which should allow more
// efficient matching when allowing egress to all.
func (cont *AciController) buildServiceAugment(subj apicapi.ApicObject,
	localsubj *hppv1.HostprotSubj,
	portRemoteSubs map[string]*portRemoteSubnet, logger *logrus.Entry) (map[string]bool, bool) {
	portAugments := make(map[string]*portServiceAugment)
	augmentedServiceKeys := make(map[string]bool)
	requeue := false
	for _, prs := range portRemoteSubs {
		// TODO ipv6
		if prs.subnetMap["0.0.0.0/0"] {
			maps.Copy(augmentedServiceKeys, cont.getServiceAugmentByPort(prs, portAugments, logger))
			continue
		}
		ruleAugmentedServiceKeys, ruleNeedsRetry := cont.getServiceAugmentBySubnet(prs, portAugments, logger)
		maps.Copy(augmentedServiceKeys, ruleAugmentedServiceKeys)
		requeue = requeue || ruleNeedsRetry
	}
	for _, augment := range portAugments {
		var remoteIpsv4 []string
		var remoteIpsv6 []string
		for ipstr := range augment.ipMap {
			ip := net.ParseIP(ipstr)
			if ip == nil {
				continue
			} else if ip.To4() != nil {
				remoteIpsv4 = append(remoteIpsv4, ipstr)
			} else if ip.To16() != nil {
				remoteIpsv6 = append(remoteIpsv6, ipstr)
			}
		}
		cont.log.Debug("Service Augment: ", augment)
		if !cont.config.EnableHppDirect && subj != nil {
			if len(remoteIpsv4) > 0 {
				serviceName := fmt.Sprintf("service_%s_%s-ipv4", augment.proto, augment.port)
				cont.buildNetPolSubjRule(subj,
					serviceName,
					"egress", "ipv4", augment.proto, augment.port, "", remoteIpsv4, false)
			}
			if len(remoteIpsv6) > 0 {
				serviceName := fmt.Sprintf("service_%s_%s-ipv6", augment.proto, augment.port)
				cont.buildNetPolSubjRule(subj,
					serviceName,
					"egress", "ipv6", augment.proto, augment.port, "", remoteIpsv6, false)
			}
		} else if cont.config.EnableHppDirect && localsubj != nil {
			if len(remoteIpsv4) > 0 {
				sort.Strings(remoteIpsv4)
				cont.buildLocalNetPolSubjRule(localsubj,
					"service_"+augment.proto+"_"+augment.port+"-ipv4",
					"egress", "ipv4", augment.proto, augment.port, "", "", remoteIpsv4)
			}
			if len(remoteIpsv6) > 0 {
				sort.Strings(remoteIpsv6)
				cont.buildLocalNetPolSubjRule(localsubj,
					"service_"+augment.proto+"_"+augment.port+"-ipv6",
					"egress", "ipv6", augment.proto, augment.port, "", "", remoteIpsv6)
			}
		}
	}
	return augmentedServiceKeys, requeue
}

func isAllowAllForAllNamespaces(peers []v1net.NetworkPolicyPeer) bool {
	addPodSubnetAsRemIp := false
	if peers != nil && len(peers) > 0 {
		var emptyPodSel, emptyNsSel bool
		emptyPodSel = true
		for _, peer := range peers {
			// namespaceSelector: {}
			if peer.NamespaceSelector != nil && peer.NamespaceSelector.MatchLabels == nil && peer.NamespaceSelector.MatchExpressions == nil {
				emptyNsSel = true
			}
			// podSelector has some fields
			if peer.PodSelector != nil && (peer.PodSelector.MatchLabels != nil || peer.PodSelector.MatchExpressions != nil) {
				emptyPodSel = false
			}
		}
		if emptyNsSel && emptyPodSel {
			addPodSubnetAsRemIp = true
		}
	}
	return addPodSubnetAsRemIp
}

func (cont *AciController) handleRemIpContUpdate(ricName string) bool {
	ns := os.Getenv("SYSTEM_NAMESPACE")
	// Read desired state
	cont.hppMutex.Lock()
	desiredIps, desiredExists := cont.remoteIpCache[ricName]
	cont.hppMutex.Unlock()

	// Read actual state from informer cache
	actual, err := cont.getHostprotRemoteIpContainer(ricName, ns)
	actualExists := err == nil

	if err != nil && !errors.IsNotFound(err) {
		cont.log.Error("Error getting HostprotRemoteIpContainer from cache: ", err)
		return true // requeue
	}

	// Reconcile: desired vs actual
	switch {
	case !desiredExists && !actualExists:
		// Nothing to do
		return false

	case !desiredExists && actualExists:
		if !cont.hppSyncEnabled.Load() {
			return true // requeue until NP sync completes
		}
		// Desired state removed — delete the CR
		cont.log.Debug("Deleting HostprotRemoteIpContainer (no desired state): ", ricName)
		return !cont.deleteHostprotRemoteIpContainer(ricName, ns)

	case desiredExists && !actualExists:
		// CR doesn't exist yet — create it
		obj := &hppv1.HostprotRemoteIpContainer{
			ObjectMeta: metav1.ObjectMeta{
				Name:      ricName,
				Namespace: ns,
			},
			Spec: hppv1.HostprotRemoteIpContainerSpec{
				HostprotRemoteIps: desiredIps,
			},
		}
		cont.log.Debug("Creating HostprotRemoteIpContainer: ", ricName)
		return !cont.createHostprotRemoteIpContainer(obj, ns)

	default:
		// Both exist — compare and update if changed
		if slices.Equal(actual.Spec.HostprotRemoteIps, desiredIps) {
			return false // no-op
		}
		actual = actual.DeepCopy()
		actual.Spec.HostprotRemoteIps = desiredIps
		cont.log.Debug("Updating HostprotRemoteIpContainer: ", ricName)
		return !cont.updateHostprotRemoteIpContainer(actual, ns)
	}
}

func (cont *AciController) handleHppUpdate(hppName string) bool {
	ns := os.Getenv("SYSTEM_NAMESPACE")
	// Read desired state from the NP-derived cache.
	cont.hppMutex.Lock()
	ref, desiredExists := cont.hppDirRef[hppName]
	var desired *hppv1.HostprotPol
	if desiredExists {
		desired = ref.HppCr.DeepCopy()
	}
	cont.hppMutex.Unlock()

	// Read actual state from the informer cache.
	actual, err := cont.getHostprotPol(hppName, ns)
	actualExists := err == nil
	if err != nil && !errors.IsNotFound(err) {
		cont.log.Error("Error getting HostprotPol from cache: ", err)
		return true // requeue
	}

	switch {
	case !desiredExists && !actualExists:
		// Nothing to do.
		return false

	case !desiredExists && actualExists:
		if !cont.hppSyncEnabled.Load() {
			return true // requeue until NP sync completes
		}
		// Desired state removed — delete the CR.
		cont.log.Debug("Deleting HostprotPol (no desired state): ", hppName)
		return !cont.deleteHostprotPol(hppName, ns)

	case desiredExists && !actualExists:
		// CR doesn't exist yet — create it.
		cont.log.Debug("Creating HostprotPol: ", hppName)
		return !cont.createHostprotPol(desired, ns)

	default:
		if !cont.hppSyncEnabled.Load() {

			if actual.Spec.Name == desired.Spec.Name {
				if apiequality.Semantic.DeepEqual(actual.Spec.HostprotSubj, desired.Spec.HostprotSubj) {
					if !apiequality.Semantic.DeepEqual(actual.Spec.NetworkPolicies, desired.Spec.NetworkPolicies) {
						// Until the NP sync and HPP cache build is complete, we don't have the full
						// desired list of network policies to compare against, so we can't determine
						// if an update is needed.
						return true // requeue until NP sync completes
					}
					return false // no-op
				}
			}
		} else {
			// Both exist — compare and update if changed.
			if apiequality.Semantic.DeepEqual(actual.Spec, desired.Spec) {
				return false // no-op
			}
		}
		updated := actual.DeepCopy()
		updated.Spec = desired.Spec
		cont.log.Debug("Updating HostprotPol: ", hppName)
		return !cont.updateHostprotPol(updated, ns)
	}
}

func (cont *AciController) updateNodeHostprotRemoteIpContainer(name string, nodeIps map[string]bool) {
	ips := make([]string, 0, len(nodeIps))
	for ip := range nodeIps {
		ips = append(ips, ip)
	}
	slices.Sort(ips)
	cont.hppMutex.Lock()
	cont.remoteIpCache[name] = ips
	cont.hppMutex.Unlock()
	cont.queueRemoteIpConUpdateByKey(name)
}

// clearNodeHostprotRemoteIps sets the RIC's IPs to empty but keeps the
// cache entry so the CR is updated (not deleted). The HPP still references
// this RIC by name.
func (cont *AciController) clearNodeHostprotRemoteIps(name string) {
	cont.hppMutex.Lock()
	cont.remoteIpCache[name] = nil
	cont.hppMutex.Unlock()
	cont.queueRemoteIpConUpdateByKey(name)
}

func (cont *AciController) createNodeHostProtPol(name, nodeName string, nodeIps map[string]bool) {
	ns := os.Getenv("SYSTEM_NAMESPACE")
	hppName := strings.ReplaceAll(name, "_", "-")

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

	if len(nodeIps) > 0 {
		cont.updateNodeHostprotRemoteIpContainer(nodeName, nodeIps)

		hpp.Spec.HostprotSubj = append(hpp.Spec.HostprotSubj, hppv1.HostprotSubj{
			Name: "local-node",
			HostprotRule: []hppv1.HostprotRule{
				{
					Name:                "allow-all-egress",
					Direction:           "egress",
					Ethertype:           "ipv4",
					ConnTrack:           "normal",
					RsRemoteIpContainer: nodeName,
				},
				{
					Name:                "allow-all-ingress",
					Direction:           "ingress",
					Ethertype:           "ipv4",
					ConnTrack:           "normal",
					RsRemoteIpContainer: nodeName,
				},
			},
		})
	} else {
		cont.clearNodeHostprotRemoteIps(nodeName)
	}

	cont.addToHppDirCache(hppName, name, hpp, nil, nil)
	cont.queueHppUpdateByKey(hppName)
}

func (cont *AciController) deleteNodeHostProtPol(name, nodeName string) {
	hppName := strings.ReplaceAll(name, "_", "-")

	cont.hppMutex.Lock()
	cont.removeRemoteIpCacheEntry(nodeName)
	delete(cont.hppDirRef, hppName)
	cont.hppMutex.Unlock()
	cont.queueHppUpdateByKey(hppName)
}

func (cont *AciController) handleNetPolUpdate(np *v1net.NetworkPolicy) bool {
	if cont.isCNOEnabled() {
		return false
	}
	key, err := cache.MetaNamespaceKeyFunc(np)
	logger := networkPolicyLogger(cont.log, np)
	if err != nil {
		logger.Error("Could not create network policy key: ", err)
		return false
	}

	peerPodKeys := cont.netPolIngressPods.GetPodForObj(key)
	peerPodKeys =
		append(peerPodKeys, cont.netPolEgressPods.GetPodForObj(key)...)
	var peerPods []*v1.Pod
	peerNs := make(map[string]*v1.Namespace)
	for _, podkey := range peerPodKeys {
		podobj, exists, err := cont.podIndexer.GetByKey(podkey)
		if exists && err == nil {
			pod := podobj.(*v1.Pod)
			if _, nsok := peerNs[pod.ObjectMeta.Namespace]; !nsok {
				nsobj, exists, err :=
					cont.namespaceIndexer.GetByKey(pod.ObjectMeta.Namespace)
				if !exists || err != nil {
					continue
				}
				peerNs[pod.ObjectMeta.Namespace] = nsobj.(*v1.Namespace)
			}
			peerPods = append(peerPods, pod)
		}
	}
	// The API server defaults policyTypes before the informer sees the policy.
	ptypeset := make(map[v1net.PolicyType]bool)
	for _, t := range np.Spec.PolicyTypes {
		ptypeset[t] = true
	}
	var augmentedServiceKeys map[string]bool
	var retry bool

	if !cont.config.EnableHppDirect {
		var labelKey string
		if cont.config.HppOptimization {
			hash, err := util.CreateHashFromNetPol(np)
			if err != nil {
				logger.Error("Could not create hash from network policy: ", err)
				return false
			}
			labelKey = cont.aciNameForKey("np", hash)
		} else {
			labelKey = cont.aciNameForKey("np", key)
		}
		hpp := apicapi.NewHostprotPol(cont.config.AciPolicyTenant, labelKey)

		// Generate ingress policies
		if ptypeset[v1net.PolicyTypeIngress] {
			subjIngress :=
				apicapi.NewHostprotSubj(hpp.GetDn(), "networkpolicy-ingress")

			for i, ingress := range np.Spec.Ingress {
				resolved := cont.resolveNetPolPeersAndPorts("ingress",
					ingress.From, ingress.Ports, peerPods, peerNs, np, logger)
				cont.buildNetPolSubjRules(strconv.Itoa(i), subjIngress, "ingress", resolved, np)
			}
			hpp.AddChild(subjIngress)
		}
		// Generate egress policies
		var subjEgress apicapi.ApicObject
		portRemoteSubs := make(map[string]*portRemoteSubnet)
		if ptypeset[v1net.PolicyTypeEgress] {
			subjEgress = apicapi.NewHostprotSubj(hpp.GetDn(), "networkpolicy-egress")
			for i, egress := range np.Spec.Egress {
				resolved := cont.resolveNetPolPeersAndPorts("egress",
					egress.To, egress.Ports, peerPods, peerNs, np, logger)
				cont.buildNetPolSubjRules(strconv.Itoa(i), subjEgress, "egress", resolved, np)

				subnetMap := resolved.subnetMap
				if len(egress.To) == 0 {
					subnetMap = map[string]bool{
						"0.0.0.0/0": true,
					}
				}
				for idx := range egress.Ports {
					port := egress.Ports[idx]
					portkey := portKey(&port)
					updatePortRemoteSubnets(portRemoteSubs, portkey, &port, subnetMap)
				}
				if len(egress.Ports) == 0 {
					updatePortRemoteSubnets(portRemoteSubs, "", nil, subnetMap)
				}
			}
		}

		cont.serviceAugmentMutex.Lock()
		if ptypeset[v1net.PolicyTypeEgress] {
			augmentedServiceKeys, retry = cont.buildServiceAugment(subjEgress, nil, portRemoteSubs, logger)
			hpp.AddChild(subjEgress)
		}
		if cont.config.HppOptimization {
			cont.addToHppOptCache(labelKey, key, apicapi.ApicSlice{hpp}, augmentedServiceKeys)
		} else {
			cont.updateLegacyServiceAugment(key, augmentedServiceKeys)
		}
		cont.serviceAugmentMutex.Unlock()
		cont.apicConn.WriteApicObjects(labelKey, apicapi.ApicSlice{hpp})
	} else {
		var hppACIName string
		hash, err := util.CreateCanonicalHashFromNetPol(np)
		if err != nil {
			logger.Error("Could not create hash from network policy: ", err)
			return false
		}
		hppACIName = cont.aciNameForKey("np", hash)
		ns := os.Getenv("SYSTEM_NAMESPACE")
		hppName := strings.ReplaceAll(hppACIName, "_", "-")

		hpp := &hppv1.HostprotPol{
			ObjectMeta: metav1.ObjectMeta{
				Name:      hppName,
				Namespace: ns,
			},
			Spec: hppv1.HostprotPolSpec{
				Name:            hppACIName,
				NetworkPolicies: []string{key},
				HostprotSubj:    nil,
			},
		}
		var rics = make(map[string]bool)

		// Generate ingress policies
		if ptypeset[v1net.PolicyTypeIngress] {
			subjIngress := &hppv1.HostprotSubj{
				Name:         "networkpolicy-ingress",
				HostprotRule: []hppv1.HostprotRule{},
			}

			for _, ingress := range np.Spec.Ingress {
				resolved := cont.resolveNetPolPeersAndPorts("ingress",
					ingress.From, ingress.Ports, peerPods, peerNs, np, logger)
				if !(!resolved.noPeers && len(resolved.subnetMap) == 0) {
					cont.buildLocalNetPolSubjRules(subjIngress, "ingress", resolved, ingress.From, np.ObjectMeta.Namespace, rics)
				}
			}
			subjIngress.HostprotRule = canonicalizeHppRules(subjIngress.HostprotRule, logger)
			hpp.Spec.HostprotSubj = append(hpp.Spec.HostprotSubj, *subjIngress)
		}

		var subjEgress *hppv1.HostprotSubj
		portRemoteSubs := make(map[string]*portRemoteSubnet)
		if ptypeset[v1net.PolicyTypeEgress] {
			subjEgress = &hppv1.HostprotSubj{
				Name:         "networkpolicy-egress",
				HostprotRule: []hppv1.HostprotRule{},
			}

			for _, egress := range np.Spec.Egress {
				resolved := cont.resolveNetPolPeersAndPorts("egress",
					egress.To, egress.Ports, peerPods, peerNs, np, logger)
				if !(!resolved.noPeers && len(resolved.subnetMap) == 0) {
					cont.buildLocalNetPolSubjRules(subjEgress, "egress", resolved, egress.To, np.ObjectMeta.Namespace, rics)
				}

				subnetMap := resolved.subnetMap
				if len(egress.To) == 0 {
					subnetMap = map[string]bool{"0.0.0.0/0": true}
				}
				for idx := range egress.Ports {
					port := egress.Ports[idx]
					portkey := portKey(&port)
					updatePortRemoteSubnets(portRemoteSubs, portkey, &port, subnetMap)
				}
				if len(egress.Ports) == 0 {
					updatePortRemoteSubnets(portRemoteSubs, "", nil, subnetMap)
				}
			}
		}

		cont.serviceAugmentMutex.Lock()
		if ptypeset[v1net.PolicyTypeEgress] {
			augmentedServiceKeys, retry = cont.buildServiceAugment(nil, subjEgress, portRemoteSubs, logger)
			subjEgress.HostprotRule = canonicalizeHppRules(subjEgress.HostprotRule, logger)
			hpp.Spec.HostprotSubj = append(hpp.Spec.HostprotSubj, *subjEgress)
		}

		cont.addToHppDirCache(hppName, key, hpp, rics, augmentedServiceKeys)
		cont.serviceAugmentMutex.Unlock()
		cont.queueHppUpdateByKey(hppName)
	}
	return retry
}

// replaceServiceAugmentRefs updates the Service-to-render index. The caller
// holds indexMutex for APIC references or hppMutex for direct references.
func replaceServiceAugmentRefs(refs *map[string]map[string]bool, renderKey string, oldServiceKeys, newServiceKeys map[string]bool) {
	for serviceKey := range oldServiceKeys {
		if newServiceKeys[serviceKey] {
			continue
		}
		renders := (*refs)[serviceKey]
		delete(renders, renderKey)
		if len(renders) == 0 {
			delete(*refs, serviceKey)
		}
	}
	for serviceKey := range newServiceKeys {
		if oldServiceKeys[serviceKey] {
			continue
		}
		if *refs == nil {
			*refs = make(map[string]map[string]bool)
		}
		if (*refs)[serviceKey] == nil {
			(*refs)[serviceKey] = make(map[string]bool)
		}
		(*refs)[serviceKey][renderKey] = true
	}
}

// serviceAugmentConsumers returns the policy keys recorded against the given
// Services, expanding shared HPP references to all their policy owners.
func (cont *AciController) serviceAugmentConsumers(serviceKeys map[string]bool) map[string]bool {
	policyKeys := make(map[string]bool)
	if cont.config.EnableHppDirect {
		cont.hppMutex.Lock()
		for serviceKey := range serviceKeys {
			for hppName := range cont.serviceAugmentDirectRefs[serviceKey] {
				for _, npKey := range cont.hppDirRef[hppName].Npkeys {
					policyKeys[npKey] = true
				}
			}
		}
		cont.hppMutex.Unlock()
		return policyKeys
	}
	cont.indexMutex.Lock()
	for serviceKey := range serviceKeys {
		for renderKey := range cont.serviceAugmentApicRefs[serviceKey] {
			if cont.config.HppOptimization {
				for _, npKey := range cont.hppOptRef[renderKey].Npkeys {
					policyKeys[npKey] = true
				}
			} else {
				policyKeys[renderKey] = true
			}
		}
	}
	cont.indexMutex.Unlock()
	return policyKeys
}

// updateLegacyServiceAugment records the Services permitted by a legacy HPP.
func (cont *AciController) updateLegacyServiceAugment(key string, serviceKeys map[string]bool) {
	cont.indexMutex.Lock()
	defer cont.indexMutex.Unlock()
	replaceServiceAugmentRefs(&cont.serviceAugmentApicRefs, key, cont.serviceAugmentLegacy[key], serviceKeys)
	if len(serviceKeys) == 0 {
		delete(cont.serviceAugmentLegacy, key)
	} else {
		if cont.serviceAugmentLegacy == nil {
			cont.serviceAugmentLegacy = make(map[string]map[string]bool)
		}
		cont.serviceAugmentLegacy[key] = serviceKeys
	}
}

func (cont *AciController) addToHppOptCache(labelKey, key string, hpp apicapi.ApicSlice, serviceKeys map[string]bool) {
	cont.indexMutex.Lock()
	defer cont.indexMutex.Unlock()
	ref, ok := cont.hppOptRef[labelKey]
	if ok {
		var found bool
		for _, npkey := range ref.Npkeys {
			if npkey == key {
				found = true
				break
			}
		}
		if !found {
			ref.RefCount++
			ref.Npkeys = append(ref.Npkeys, key)
		}
	} else {
		ref = hppOptReference{
			RefCount: 1,
			Npkeys:   []string{key},
		}
	}
	ref.HppObj = hpp
	replaceServiceAugmentRefs(&cont.serviceAugmentApicRefs, labelKey, ref.ServiceKeys, serviceKeys)
	ref.ServiceKeys = serviceKeys
	cont.hppOptRef[labelKey] = ref
}

func (cont *AciController) addToHppDirCache(hppName, key string, hppcr *hppv1.HostprotPol, newRicNames, serviceKeys map[string]bool) {
	cont.hppMutex.Lock()
	defer cont.hppMutex.Unlock()
	ref, ok := cont.hppDirRef[hppName]
	if ok {
		pos, found := slices.BinarySearch(ref.Npkeys, key)
		if !found {
			ref.Npkeys = slices.Insert(ref.Npkeys, pos, key)
			ref.RefCount++
		}
		ref.HppCr = *hppcr
	} else {
		ref = hppDirReference{
			RefCount: 1,
			Npkeys:   []string{key},
			HppCr:    *hppcr,
		}
	}
	ref.HppCr.Spec.NetworkPolicies = ref.Npkeys

	// Update RIC reverse index: remove stale, add new.
	oldRicNames := ref.RicNames
	for ric := range oldRicNames {
		if !newRicNames[ric] {
			if hpps := cont.ricRefCount[ric]; hpps != nil {
				delete(hpps, hppName)
				if len(hpps) == 0 {
					delete(cont.ricRefCount, ric)
					cont.removeRemoteIpCacheEntry(ric)
				}
			}
		}
	}
	for ric := range newRicNames {
		if !oldRicNames[ric] {
			if cont.ricRefCount[ric] == nil {
				cont.ricRefCount[ric] = make(map[string]bool)
			}
			cont.ricRefCount[ric][hppName] = true
		}
	}
	ref.RicNames = newRicNames

	replaceServiceAugmentRefs(&cont.serviceAugmentDirectRefs, hppName, ref.ServiceKeys, serviceKeys)
	ref.ServiceKeys = serviceKeys
	cont.hppDirRef[hppName] = ref
}

func (cont *AciController) removeFromHppDirCache(np *v1net.NetworkPolicy, key string) (string, bool) {
	hash, err := util.CreateCanonicalHashFromNetPol(np)
	if err != nil {
		cont.log.Error("Could not create hash from network policy: ", err)
		cont.log.Error("Failed to remove np from hpp cache")
		return "", false
	}
	hppACIName := cont.aciNameForKey("np", hash)
	hppName := strings.ReplaceAll(hppACIName, "_", "-")
	var noRef bool
	cont.hppMutex.Lock()
	ref, ok := cont.hppDirRef[hppName]
	if ok {
		pos, found := slices.BinarySearch(ref.Npkeys, key)
		if found {
			ref.Npkeys = slices.Delete(ref.Npkeys, pos, pos+1)
			ref.RefCount--
		}
		if ref.RefCount > 0 {
			ref.HppCr.Spec.NetworkPolicies = ref.Npkeys
			cont.hppDirRef[hppName] = ref
			// NetworkPolicies list changed; reconcile the HPP CR.
			cont.queueHppUpdateByKey(hppName)
		} else {
			// Clean up RIC reverse index for this HPP.
			for ric := range ref.RicNames {
				if hpps := cont.ricRefCount[ric]; hpps != nil {
					delete(hpps, hppName)
					if len(hpps) == 0 {
						delete(cont.ricRefCount, ric)
						cont.removeRemoteIpCacheEntry(ric)
					}
				}
			}
			replaceServiceAugmentRefs(&cont.serviceAugmentDirectRefs, hppName, ref.ServiceKeys, nil)
			delete(cont.hppDirRef, hppName)
			noRef = true
			// Desired state gone — reconcile to delete the HPP CR.
			cont.queueHppUpdateByKey(hppName)
		}
	}
	cont.hppMutex.Unlock()
	return hppACIName, noRef
}

func (cont *AciController) removeFromHppOptCache(np *v1net.NetworkPolicy, key string) (string, bool) {
	hash, err := util.CreateHashFromNetPol(np)
	if err != nil {
		cont.log.Error("Could not create hash from network policy: ", err)
		cont.log.Error("Failed to remove np from hpp cache")
		return "", false
	}
	labelKey := cont.aciNameForKey("np", hash)
	var noRef bool
	cont.indexMutex.Lock()
	ref, ok := cont.hppOptRef[labelKey]
	if ok {
		for i, npkey := range ref.Npkeys {
			if npkey == key {
				ref.Npkeys = append(ref.Npkeys[:i], ref.Npkeys[i+1:]...)
				ref.RefCount--
				break
			}
		}
		if ref.RefCount > 0 {
			cont.hppOptRef[labelKey] = ref
		} else {
			replaceServiceAugmentRefs(&cont.serviceAugmentApicRefs, labelKey, ref.ServiceKeys, nil)
			delete(cont.hppOptRef, labelKey)
			noRef = true
		}
	}
	cont.indexMutex.Unlock()
	return labelKey, noRef
}

func getNetworkPolicyEgressIpBlocks(np *v1net.NetworkPolicy) map[string]bool {
	subnets := make(map[string]bool)
	for _, egress := range np.Spec.Egress {
		for _, to := range egress.To {
			if to.IPBlock != nil && to.IPBlock.CIDR != "" {
				cidr := to.IPBlock.CIDR
				// Diff equivalent spellings as one prefix, preserving the IP family.
				if prefix, err := netip.ParsePrefix(cidr); err == nil {
					cidr = prefix.Masked().String()
				} else if _, network, err := net.ParseCIDR(cidr); err == nil {
					// The index parser also accepts legacy lengths like /024.
					addr, _ := netip.AddrFromSlice(network.IP)
					bits, _ := network.Mask.Size()
					cidr = netip.PrefixFrom(addr, bits).String()
				}
				subnets[cidr] = true
			}
		}
	}
	return subnets
}

// updateServicePolicyRegistrationLocked tracks egress named-port policies and
// policies that can augment Services without peer matches. The caller holds
// indexMutex.
func (cont *AciController) updateServicePolicyRegistrationLocked(key string, np *v1net.NetworkPolicy) {
	if np == nil || !isNamedPortPresenInNp(np) {
		delete(cont.nmPortNp, key)
	} else {
		cont.nmPortNp[key] = true
	}
	delete(cont.byPortEgressPolicies, key)
	if np == nil {
		return
	}
	for _, rule := range np.Spec.Egress {
		byPort := len(rule.To) == 0
		for _, peer := range rule.To {
			if peer.IPBlock != nil {
				if cidr := parseCIDR(peer.IPBlock.CIDR); cidr != nil && cidr.String() == "0.0.0.0/0" {
					byPort = true
				}
			}
		}
		if !byPort {
			continue
		}
		for _, port := range rule.Ports {
			if port.Port != nil {
				if cont.byPortEgressPolicies == nil {
					cont.byPortEgressPolicies = make(map[string]bool)
				}
				cont.byPortEgressPolicies[key] = true
				return
			}
		}
	}
}

// servicePolicyCandidateKeys finds candidates from IPBlock CIDRs covering
// representative backend IPs and selectors matching Pods that claim those IPs.
func (cont *AciController) servicePolicyCandidateKeys(changes []servicePolicyChange, discoverByPort bool) map[string]bool {
	representativeIPs := changes[0].representativeIPs
	for _, change := range changes[1:] {
		maps.Copy(representativeIPs, change.representativeIPs)
	}
	cont.indexMutex.Lock()
	policyKeys := make(map[string]bool)
	if discoverByPort {
		maps.Copy(policyKeys, cont.byPortEgressPolicies)
	}
	for address := range representativeIPs {
		ip := net.ParseIP(address)
		if ip == nil || cont.netPolSubnetIndex == nil {
			continue
		}
		entries, err := cont.netPolSubnetIndex.ContainingNetworks(ip)
		if err != nil {
			cont.log.WithError(err).WithField("backendIP", address).
				Error("Could not look up Service backend policy consumers")
			continue
		}
		for _, entry := range entries {
			maps.Copy(policyKeys, entry.(*ipIndexEntry).keys)
		}
	}
	cont.indexMutex.Unlock()
	if cont.netPolEgressPods != nil {
		for address := range representativeIPs {
			// Pods sharing a node IP or temporarily claiming the same reused IP
			// can match different selectors.
			for _, obj := range cont.podsByIP(address) {
				pod := obj.(*v1.Pod)
				for _, policyKey := range cont.netPolEgressPods.GetObjForPod(pod.Namespace + "/" + pod.Name) {
					policyKeys[policyKey] = true
				}
			}
		}
	}
	return policyKeys
}

// queueServicePolicyConsumers queues candidates for first permits and prior
// consumers for changes to existing permits.
func (cont *AciController) queueServicePolicyConsumers(changes []servicePolicyChange, discoverByPort bool) {
	if len(changes) == 0 || cont.isCNOEnabled() || cont.config.DisableHppRendering {
		return
	}
	policyKeys := cont.servicePolicyCandidateKeys(changes, discoverByPort)
	affectedServiceKeys := make(map[string]bool, len(changes))
	for _, change := range changes {
		affectedServiceKeys[change.serviceKey] = true
	}
	cont.serviceAugmentMutex.Lock()
	renderedPolicyKeys := cont.serviceAugmentConsumers(affectedServiceKeys)
	cont.serviceAugmentMutex.Unlock()
	maps.Copy(policyKeys, renderedPolicyKeys)
	for policyKey := range policyKeys {
		cont.queueNetPolUpdateByKey(policyKey)
	}
}

func (cont *AciController) networkPolicyAdded(obj interface{}) {
	np := obj.(*v1net.NetworkPolicy)
	npkey, err := cache.MetaNamespaceKeyFunc(np)
	if err != nil {
		networkPolicyLogger(cont.log, np).
			Error("Could not create network policy key: ", err)
		return
	}
	if cont.isCNOEnabled() {
		return
	}
	cont.netPolPods.UpdateSelectorObj(obj)
	cont.netPolIngressPods.UpdateSelectorObj(obj)
	cont.netPolEgressPods.UpdateSelectorObj(obj)
	cont.indexMutex.Lock()
	subnets := getNetworkPolicyEgressIpBlocks(np)
	cont.updateIpIndex(cont.netPolSubnetIndex, nil, subnets, npkey)

	cont.updateServicePolicyRegistrationLocked(npkey, np)
	cont.indexMutex.Unlock()
	cont.queueNetPolUpdateByKey(npkey)
}

func (cont *AciController) networkPolicyChanged(oldobj interface{},
	newobj interface{}) {
	oldnp := oldobj.(*v1net.NetworkPolicy)
	newnp := newobj.(*v1net.NetworkPolicy)
	npkey, err := cache.MetaNamespaceKeyFunc(newnp)
	if err != nil {
		networkPolicyLogger(cont.log, newnp).
			Error("Could not create network policy key: ", err)
		return
	}
	var queue bool
	if cont.config.EnableHppDirect && !reflect.DeepEqual(oldnp.Spec, newnp.Spec) {
		cont.removeFromHppDirCache(oldnp, npkey)
		queue = true
	} else if cont.config.HppOptimization && !reflect.DeepEqual(oldnp.Spec, newnp.Spec) {
		labelKey, noHppRef := cont.removeFromHppOptCache(oldnp, npkey)
		if noHppRef && labelKey != "" {
			cont.apicConn.ClearApicObjects(labelKey)
		}
		queue = true
	}

	cont.indexMutex.Lock()
	oldSubnets := getNetworkPolicyEgressIpBlocks(oldnp)
	newSubnets := getNetworkPolicyEgressIpBlocks(newnp)
	cont.updateIpIndex(cont.netPolSubnetIndex, oldSubnets, newSubnets, npkey)

	cont.updateServicePolicyRegistrationLocked(npkey, newnp)
	cont.indexMutex.Unlock()

	if !reflect.DeepEqual(oldnp.Spec.PodSelector, newnp.Spec.PodSelector) {
		cont.netPolPods.UpdateSelectorObjNoCallback(newobj)
		// Changing the selected Pods can change a named port's numeric value.
		if isNamedPortPresentInNpIngress(newnp) {
			queue = true
		}
	}
	if !reflect.DeepEqual(oldnp.Spec.PolicyTypes, newnp.Spec.PolicyTypes) {
		peerPodKeys := cont.netPolPods.GetPodForObj(npkey)
		for _, podkey := range peerPodKeys {
			cont.podQueue.Add(podkey)
		}
	}
	if !reflect.DeepEqual(oldnp.Spec.Ingress, newnp.Spec.Ingress) {
		cont.netPolIngressPods.UpdateSelectorObjNoCallback(newobj)
		queue = true
	}
	if !reflect.DeepEqual(oldnp.Spec.Egress, newnp.Spec.Egress) {
		cont.netPolEgressPods.UpdateSelectorObjNoCallback(newobj)
		queue = true
	}
	if queue {
		cont.queueNetPolUpdateByKey(npkey)
	}
}

func (cont *AciController) networkPolicyDeleted(obj interface{}) {
	np, isNetworkpolicy := obj.(*v1net.NetworkPolicy)
	if !isNetworkpolicy {
		deletedState, ok := obj.(cache.DeletedFinalStateUnknown)
		if !ok {
			networkPolicyLogger(cont.log, np).
				Error("Received unexpected object: ", obj)
			return
		}
		np, ok = deletedState.Obj.(*v1net.NetworkPolicy)
		if !ok {
			cont.log.Error("DeletedFinalStateUnknown contained non-Networkpolicy object: ", deletedState.Obj)
			return
		}
	}
	npkey, err := cache.MetaNamespaceKeyFunc(np)
	if err != nil {
		networkPolicyLogger(cont.log, np).
			Error("Could not create network policy key: ", err)
		return
	}

	cont.indexMutex.Lock()
	subnets := getNetworkPolicyEgressIpBlocks(np)
	cont.updateIpIndex(cont.netPolSubnetIndex, subnets, nil, npkey)

	cont.updateServicePolicyRegistrationLocked(npkey, nil)
	replaceServiceAugmentRefs(&cont.serviceAugmentApicRefs, npkey, cont.serviceAugmentLegacy[npkey], nil)
	delete(cont.serviceAugmentLegacy, npkey)
	cont.indexMutex.Unlock()

	cont.netPolPods.DeleteSelectorObj(obj)
	cont.netPolIngressPods.DeleteSelectorObj(obj)
	cont.netPolEgressPods.DeleteSelectorObj(obj)

	if cont.config.HppOptimization {
		labelKey, noHppRef := cont.removeFromHppOptCache(np, npkey)
		if noHppRef && labelKey != "" {
			cont.apicConn.ClearApicObjects(labelKey)
		}
	} else if cont.config.EnableHppDirect {
		// HPP obj delete handled by removeFromHppDirCache, skip setting labelKey and noHppRef for clearApicObjects
		cont.removeFromHppDirCache(np, npkey)
	} else {
		labelKey := cont.aciNameForKey("np", npkey)
		cont.apicConn.ClearApicObjects(labelKey)
	}
}

// SetNpServiceAugmentForService checks the port and peer constraints against all
// live backends for each candidate Service port. It reports whether it added a
// frontend permit and whether the policy should retry.
func (seps *serviceEndpointSlice) SetNpServiceAugmentForService(servicekey string, service *v1.Service,
	prs *portRemoteSubnet, portAugments map[string]*portServiceAugment,
	subnetIndex cidranger.Ranger, logger *logrus.Entry) (bool, bool) {
	cont := seps.cont
	endpointSliceList, err := cont.endpointSliceIndexer.ByIndex(endpointSliceServiceIndex, servicekey)
	if err != nil {
		logger.WithError(err).WithField("service", servicekey).Error("Could not list EndpointSlices")
		return false, false
	}

	var policyProtocol v1.Protocol
	if prs.port != nil {
		policyProtocol = normalizedServiceProtocol(prs.port.Protocol)
	}
	hasPort := prs.port != nil && prs.port.Port != nil
	named := hasPort && prs.port.Port.Type == intstr.String
	var startPort, endPort int
	var namedPortSlicesByServicePort map[portNameProtocol]map[int]map[string]bool
	if named {
		// Copy the slice keys contributing the requested Pod port name so the
		// live slice and backend address checks can run without the index lock.
		namedPortSlicesByServicePort = make(map[portNameProtocol]map[int]map[string]bool)
		podPortName := prs.port.Port.String()
		cont.indexMutex.Lock()
		for portKey, indexedPort := range cont.namedPortServiceIndex[servicekey].ports {
			if portKey.protocol != policyProtocol {
				continue
			}
			sliceKeysByPortNumber := indexedPort.sliceKeysByPodPortName[podPortName]
			if len(sliceKeysByPortNumber) == 0 {
				continue
			}
			sliceKeysByResolvedPort := make(map[int]map[string]bool, len(sliceKeysByPortNumber))
			for resolvedPortNumber, sliceKeys := range sliceKeysByPortNumber {
				sliceKeysByResolvedPort[resolvedPortNumber] = maps.Clone(sliceKeys)
			}
			namedPortSlicesByServicePort[portKey] = sliceKeysByResolvedPort
		}
		cont.indexMutex.Unlock()
	} else if hasPort {
		startPort, endPort = servicePolicyPortBounds(prs.port)
	}

	// A slice's endpoints are shared by all its ports. Reuse the peer check
	// across ports within this subnet set.
	var peerMatches map[*discovery.EndpointSlice]bool
	if len(service.Spec.Ports) > 1 {
		peerMatches = make(map[*discovery.EndpointSlice]bool)
	}
	var frontendIPs map[string]bool
	addedFrontendPermit := false
	retry := false
	for _, svcPort := range service.Spec.Ports {
		backendRejected := false
		hasValidatedSlice := false
		protocol := normalizedServiceProtocol(&svcPort.Protocol)
		if prs.port != nil && policyProtocol != protocol {
			continue
		}
		servicePortKey := portNameProtocol{svcPort.Name, protocol}
		sliceKeysByPortNumber := namedPortSlicesByServicePort[servicePortKey]
		if named && len(sliceKeysByPortNumber) == 0 {
			continue
		}

		for _, sliceObj := range endpointSliceList {
			endpointSlice := sliceObj.(*discovery.EndpointSlice)
			if len(endpointSlice.Endpoints) == 0 {
				continue
			}

			var matchedSlicePort *discovery.EndpointPort
			for ix := range endpointSlice.Ports {
				slicePort := &endpointSlice.Ports[ix]
				slicePortName := ""
				if slicePort.Name != nil {
					slicePortName = *slicePort.Name
				}
				if slicePortName != svcPort.Name || normalizedServiceProtocol(slicePort.Protocol) != protocol ||
					slicePort.Port == nil || *slicePort.Port < 1 || *slicePort.Port > 65535 {
					continue
				}
				matchedSlicePort = slicePort
				break
			}
			if matchedSlicePort == nil {
				continue
			}
			resolvedPortNumber := int(*matchedSlicePort.Port)
			sliceKey := endpointSlice.Namespace + "/" + endpointSlice.Name
			if !retry {
				// A live slice can affect this permit and disappear before the
				// worker publishes its contribution. Retry so its removal is observed.
				cont.indexMutex.Lock()
				publishedPort := cont.namedPortServiceIndex[servicekey].ports[servicePortKey]
				retry = publishedPort == nil || publishedPort.resolvedPortBySlice[sliceKey] != resolvedPortNumber
				cont.indexMutex.Unlock()
			}
			if named {
				backendRejected = !sliceKeysByPortNumber[resolvedPortNumber][sliceKey]
			} else if hasPort {
				backendRejected = resolvedPortNumber < startPort || resolvedPortNumber > endPort
			}
			if backendRejected {
				break
			}
			// @FIXME for non ready address
			matches, checked := peerMatches[endpointSlice]
			if !checked {
				matches = checkEndpointslices(subnetIndex, endpointSlice.Endpoints)
				if peerMatches != nil {
					peerMatches[endpointSlice] = matches
				}
			}
			if !matches {
				backendRejected = true
				break
			}
			hasValidatedSlice = true
		}
		if !backendRejected && hasValidatedSlice {
			if frontendIPs == nil {
				frontendIPs = servicePolicyFrontendIPs(service)
				if len(frontendIPs) == 0 {
					break
				}
			}
			proto := portProto(&protocol)
			frontendPort := strconv.Itoa(int(svcPort.Port))
			updateServiceAugment(portAugments, proto, frontendPort, frontendIPs)
			addedFrontendPermit = true
			logger.WithFields(logrus.Fields{
				"proto":   proto,
				"port":    frontendPort,
				"service": servicekey,
			}).Debug("Allowing egress for service by subnet match")
		}
	}
	return addedFrontendPermit, retry
}

func isNamedPortPresenInNp(np *v1net.NetworkPolicy) bool {
	for _, egress := range np.Spec.Egress {
		for _, p := range egress.Ports {
			if p.Port != nil && p.Port.Type == intstr.String {
				return true
			}
		}
	}
	return false
}

func isNamedPortPresentInNpIngress(np *v1net.NetworkPolicy) bool {
	for _, ingress := range np.Spec.Ingress {
		for _, port := range ingress.Ports {
			if port.Port != nil && port.Port.Type == intstr.String {
				return true
			}
		}
	}
	return false
}

func (cont *AciController) checkPodNmpMatchesNp(npkey, podkey string) bool {
	podobj, exists, err := cont.podIndexer.GetByKey(podkey)
	if err != nil {
		return false
	}
	if !exists || podobj == nil {
		return false
	}
	return cont.podMatchesEgressNamedPort(npkey, podobj.(*v1.Pod))
}

func (cont *AciController) podMatchesEgressNamedPort(npkey string, pod *v1.Pod) bool {
	npobj, npexists, nperr := cont.networkPolicyIndexer.GetByKey(npkey)
	if npexists && nperr == nil && npobj != nil {
		np := npobj.(*v1net.NetworkPolicy)
		for _, egress := range np.Spec.Egress {
			for _, p := range egress.Ports {
				if p.Port != nil && p.Port.Type == intstr.String {
					_, err := k8util.LookupContainerPortNumberByName(*pod, p.Port.String())
					if err == nil {
						return true
					}
				}
			}
		}
	}
	return false
}

func (cont *AciController) checkNamedPortPresentInNpIngress(npkey string, namedPorts map[string]bool) bool {
	obj, exists, err := cont.networkPolicyIndexer.GetByKey(npkey)
	if exists && err == nil {
		np := obj.(*v1net.NetworkPolicy)
		for _, ingress := range np.Spec.Ingress {
			for _, p := range ingress.Ports {
				if p.Port != nil && p.Port.Type == intstr.String && namedPorts[p.Port.String()] {
					return true
				}
			}
		}
	}
	return false
}
