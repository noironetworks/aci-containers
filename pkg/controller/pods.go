// Copyright 2016 Cisco Systems, Inc.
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

// Handlers for pod updates.  Pods map to opflex endpoints

package controller

import (
	"fmt"
	"maps"
	"net"
	"reflect"
	"slices"
	"strconv"

	"github.com/sirupsen/logrus"

	"github.com/noironetworks/aci-containers/pkg/apicapi"
	"github.com/noironetworks/aci-containers/pkg/metadata"
	v1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/fields"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/tools/cache"
	podutil "k8s.io/kubernetes/pkg/api/v1/pod"
)

type Severity int

const (
	cleared  Severity = iota
	info              = iota
	warning           = iota
	minor             = iota
	major             = iota
	critical          = iota
)

const (
	podFaultCode = 10
	nsFaultCode  = 11
	depFaultCode = 12
)

const podIPIndex = "ip"

func (cont *AciController) initPodInformerFromClient(
	kubeClient kubernetes.Interface) {
	cont.initPodInformerBase(
		cache.NewListWatchFromClient(
			kubeClient.CoreV1().RESTClient(), "pods",
			metav1.NamespaceAll, fields.Everything()))
}

func (cont *AciController) initPodInformerBase(listWatch *cache.ListWatch) {
	cont.podIndexer, cont.podInformer = cache.NewIndexerInformer(
		listWatch, &v1.Pod{}, 0,
		cache.ResourceEventHandlerFuncs{
			AddFunc: func(obj interface{}) {
				cont.podAdded(obj)
			},
			UpdateFunc: func(oldobj interface{}, newobj interface{}) {
				cont.podUpdated(oldobj, newobj)
			},
			DeleteFunc: func(obj interface{}) {
				cont.podDeleted(obj)
			},
		},
		cache.Indexers{
			cache.NamespaceIndex: cache.MetaNamespaceIndexFunc,
			podIPIndex: func(obj interface{}) ([]string, error) {
				return podIPIndexKeys(obj.(*v1.Pod)), nil
			},
		},
	)
}

// podIPIndexKeys normalizes addresses so Pod and EndpointSlice lookups agree.
// Exclude terminal Pods because their status can retain a released IP. Keep
// host-network Pods so EndpointSlice resolution can detect shared node IPs.
func podIPIndexKeys(pod *v1.Pod) []string {
	if pod == nil || podutil.IsPodTerminal(pod) {
		return nil
	}
	addresses := ipsForPod(pod)
	normalized := addresses[:0]
	for _, address := range addresses {
		if ip := net.ParseIP(address); ip != nil {
			normalized = append(normalized, ip.String())
		}
	}
	return normalized
}

func (cont *AciController) queueEndpointSlicesForPod(pod *v1.Pod) {
	if cont.config.DisableHppRendering || cont.endpointSliceIndexer == nil {
		return
	}
	for _, address := range podIPIndexKeys(pod) {
		cont.queueEndpointSlicesForAddress(address)
	}
}

// queueEndpointSlicesForPodAddressChange handles updates within one Pod UID.
// Port declarations are fixed for that UID, so refresh named-port resolutions
// only for addresses the Pod gained or lost.
func (cont *AciController) queueEndpointSlicesForPodAddressChange(oldPod, newPod *v1.Pod) {
	if cont.config.DisableHppRendering || cont.endpointSliceIndexer == nil {
		return
	}
	oldIPs, newIPs := podIPIndexKeys(oldPod), podIPIndexKeys(newPod)
	// Pod status allows one address per family.
	for _, address := range oldIPs {
		if !slices.Contains(newIPs, address) {
			cont.queueEndpointSlicesForAddress(address)
		}
	}
	for _, address := range newIPs {
		if !slices.Contains(oldIPs, address) {
			cont.queueEndpointSlicesForAddress(address)
		}
	}
}

func (cont *AciController) queueEndpointSlicesForAddress(address string) {
	// A Pod event can arrive before the policy worker reconciles an indexed
	// EndpointSlice. The informer lookup still finds that slice.
	keys, err := cont.endpointSliceIndexer.IndexKeys(endpointSliceAddressIndex, address)
	if err != nil {
		cont.log.WithError(err).Error("Could not look up EndpointSlices by Pod IP")
		return
	}
	for _, key := range keys {
		cont.endpointSlicePolicyQueue.Add(key)
	}
}

func podLogger(log *logrus.Logger, pod *v1.Pod) *logrus.Entry {
	return log.WithFields(logrus.Fields{
		"namespace": pod.ObjectMeta.Namespace,
		"name":      pod.ObjectMeta.Name,
		"node":      pod.Spec.NodeName,
	})
}

func podFilter(pod *v1.Pod) bool {
	return !(pod.Spec.HostNetwork)
}

func (cont *AciController) queuePodUpdate(pod *v1.Pod) {
	podkey, err := cache.MetaNamespaceKeyFunc(pod)
	if err != nil {
		podLogger(cont.log, pod).Error("Could not create pod key: ", err)
		return
	}
	cont.podQueue.Add(podkey)
}

func (cont *AciController) checkIfEpgExistPod(pod *v1.Pod) {
	podkey, err := cache.MetaNamespaceKeyFunc(pod)
	if err != nil {
		podLogger(cont.log, pod).Error("Could not create pod key: ", err)
		return
	}

	key := cont.aciNameForKey("podfs", podkey)
	epGroup, ok := pod.ObjectMeta.Annotations[metadata.EgAnnotation]
	if ok {
		severity := major
		cont.handleEpgAnnotationUpdate(key, podFaultCode, severity, pod.Name, epGroup)
	}
}

func (cont *AciController) handleEpgAnnotationUpdate(key string, faultCode, severity int, entity, epGroup string) bool {
	var egval metadata.OpflexGroup
	epgExist, egval, setFaultInst := cont.checkEpgCache(epGroup, "EpgAnnotation")

	if epgExist {
		//clearing existing faults upon correct annotation
		cont.apicConn.ClearApicObjects(key)
	} else if !epgExist {
		if setFaultInst {
			desc := fmt.Sprintf("Annotation failed on Ns/Dep/Pod for the entity %s, Reason being: Cannot resolve the EPG:%s for the tenant:%s and app-profile:%s",

				entity, egval.Name, egval.Tenant, egval.AppProfile)

			cont.log.Error(desc)
			faultcode := strconv.Itoa(faultCode)
			severity := strconv.Itoa(severity)

			aPrObj := apicapi.NewVmmInjectedClusterInfo(cont.vmmDomainProvider(),
				cont.config.AciVmmDomain, cont.config.AciVmmController)
			aPrObjDn := aPrObj.GetDn()
			aObj := apicapi.NewVmmClusterFaultInfo(aPrObjDn, faultcode)
			aObj.SetAttr("faultDesc", desc)
			aObj.SetAttr("faultCode", faultcode)
			aObj.SetAttr("faultSeverity", severity)

			if faultCode == nsFaultCode {
				cont.apicConn.WriteApicContainer(key, apicapi.ApicSlice{aObj})
			} else {
				cont.apicConn.WriteApicObjects(key, apicapi.ApicSlice{aObj})
			}
			return true
		}
	}
	return false
}

func (cont *AciController) handlePodUpdate(pod *v1.Pod) bool {
	if !podFilter(pod) {
		return false
	}
	if cont.isCNOEnabled() {
		return false
	}

	logger := podLogger(cont.log, pod)

	podkey, err := cache.MetaNamespaceKeyFunc(pod)
	if err != nil {
		logger.Error("Could not create pod key: ", err)
		return false
	}

	cont.indexMutex.Lock()
	if pod.Spec.NodeName != "" {
		// note here we're assuming pods do not change nodes
		cont.addPodToNode(pod.Spec.NodeName, podkey)
	}
	cont.indexMutex.Unlock()
	if !podutil.IsPodTerminal(pod) {
		go cont.updateCtrNmPortForPod(pod, podkey)
	}
	return false
}

func (cont *AciController) writeApicPod(pod *v1.Pod) {
	if cont.isCNOEnabled() {
		return
	}
	podkey, err := cache.MetaNamespaceKeyFunc(pod)
	if err != nil {
		podLogger(cont.log, pod).Error("Could not create pod key: ", err)
		return
	}
	podns := pod.ObjectMeta.Namespace
	_, exists, err := cont.namespaceIndexer.GetByKey(podns)
	if err != nil {
		cont.log.Error("Failed to lookup ns : ", podns, " ", err)
		return
	}
	if !exists {
		cont.log.Debug("Namespace of pod ", pod.ObjectMeta.Name, ": ", podns, " doesn't exist, hence not sending an update to the APIC")
		return
	}

	key := cont.aciNameForKey("pod", podkey)
	if !podFilter(pod) || pod.Spec.NodeName == "" {
		cont.apicConn.ClearApicObjects(key)
		return
	}

	aobj := apicapi.NewVmmInjectedContGrp(cont.vmmDomainProvider(),
		cont.config.AciVmmDomain, cont.config.AciVmmController,
		pod.Namespace, pod.Name)
	aobj.SetAttr("guid", string(pod.UID))
	aobj.SetAttr("hostName", pod.Spec.NodeName)
	aobj.SetAttr("computeNodeName", pod.Spec.NodeName)
	for _, or := range pod.OwnerReferences {
		if or.Kind == "ReplicaSet" && or.Name != "" {
			aobj.SetAttr("replicaSetName", or.Name)
			break
		}
	}
	if cont.config.EnableVmmInjectedLabels && pod.ObjectMeta.Labels != nil && apicapi.ApicVersion >= "5.0" {
		for key, val := range pod.ObjectMeta.Labels {
			newLabelKey := cont.aciNameForKey("label", key)
			label := apicapi.NewVmmInjectedLabel(aobj.GetDn(),
				newLabelKey, val)
			aobj.AddChild(label)
		}
	}
	cont.apicConn.WriteApicObjects(key, apicapi.ApicSlice{aobj})
}

func (cont *AciController) podAdded(obj interface{}) {
	pod := obj.(*v1.Pod)
	cont.writeApicPod(pod)
	cont.depPods.UpdatePodNoCallback(pod)
	if !cont.isCNOEnabled() {
		var ingressState ingressNamedPortState
		var npKeys []string
		cont.erspanPolPods.UpdatePodNoCallback(pod)
		ingressState = getIngressNamedPortState(pod)
		_, npKeys = cont.netPolPods.UpdatePodNoCallbackWithHash(pod, ingressState.fingerprint)
		cont.netPolIngressPods.UpdatePodNoCallback(pod)
		cont.netPolEgressPods.UpdatePodNoCallback(pod)
		cont.queueIngressNamedPortUpdates(npKeys, ingressState)
		cont.queueEndpointSlicesForPod(pod)
	}
	cont.queuePodUpdate(pod)
	cont.checkIfEpgExistPod(pod)
}

func (cont *AciController) podUpdated(oldobj, newobj interface{}) {
	oldpod := oldobj.(*v1.Pod)
	newpod := newobj.(*v1.Pod)

	cont.writeApicPod(newpod)

	shouldqueue := false
	podIPChanged := oldpod.Status.PodIP != newpod.Status.PodIP
	labelsChanged := !reflect.DeepEqual(oldpod.ObjectMeta.Labels, newpod.ObjectMeta.Labels)
	if podIPChanged || labelsChanged {
		shouldqueue = cont.depPods.UpdatePodNoCallback(newpod)
	}
	if !cont.isCNOEnabled() {
		oldIngressState := getIngressNamedPortState(oldpod)
		newIngressState := getIngressNamedPortState(newpod)
		terminal := podutil.IsPodTerminal(newpod)
		terminalStateChanged := podutil.IsPodTerminal(oldpod) != terminal
		podReplaced := oldpod.UID != newpod.UID
		var npKeys []string
		if labelsChanged || terminalStateChanged || oldIngressState.fingerprint != newIngressState.fingerprint {
			_, npKeys = cont.netPolPods.UpdatePodNoCallbackWithHash(newpod, newIngressState.fingerprint)
		}
		if podIPChanged || labelsChanged {
			shouldqueue =
				cont.erspanPolPods.UpdatePodNoCallback(newpod) || shouldqueue
		}
		// A completed Pod can keep the same labels and IP. Reconcile its peer
		// memberships so previously rendered permits are withdrawn on phase change.
		if podIPChanged || labelsChanged || terminalStateChanged {
			shouldqueue =
				cont.netPolIngressPods.UpdatePodNoCallback(newpod) || shouldqueue
			shouldqueue =
				cont.netPolEgressPods.UpdatePodNoCallback(newpod) || shouldqueue
		}
		// Queue Netpol updates only after the local indexes have been updated.
		cont.queueIngressNamedPortUpdates(npKeys, oldIngressState, newIngressState)
		if podReplaced || (terminalStateChanged && terminal) {
			// ctrPortNameCache identifies Pods by namespace/name. A relist can
			// deliver a new UID for that key, so retire the old port declarations.
			cont.retireCtrNamedPortsForPod(oldpod)
		}
		// The kubelet preserves terminal phases for a Pod UID. A replacement with
		// unchanged labels and IP still needs to register its port declarations.
		shouldqueue = shouldqueue || (podReplaced && !terminal)
		switch {
		case podReplaced:
			// Refresh slices for both Pods because a replacement can change the
			// port declarations even at an address it reuses.
			cont.queueEndpointSlicesForPod(oldpod)
			cont.queueEndpointSlicesForPod(newpod)
		case terminalStateChanged && terminal:
			cont.queueEndpointSlicesForPod(oldpod)
		case podIPChanged || !slices.Equal(oldpod.Status.PodIPs, newpod.Status.PodIPs):
			cont.queueEndpointSlicesForPodAddressChange(oldpod, newpod)
		}
	}
	if !reflect.DeepEqual(oldpod.ObjectMeta.Annotations,
		newpod.ObjectMeta.Annotations) {
		shouldqueue = true
	} else if oldpod.Spec.NodeName != newpod.Spec.NodeName {
		shouldqueue = true
	}

	if shouldqueue {
		cont.queuePodUpdate(newpod)
	}
	cont.checkIfEpgExistPod(newpod)
}

func (cont *AciController) podDeleted(obj interface{}) {
	pod, isPod := obj.(*v1.Pod)
	if !isPod {
		deletedState, ok := obj.(cache.DeletedFinalStateUnknown)
		if !ok {
			cont.log.Error("Received unexpected object: ", obj)
			return
		}
		pod, ok = deletedState.Obj.(*v1.Pod)
		if !ok {
			cont.log.Error("DeletedFinalStateUnknown contained non-Pod object: ", deletedState.Obj)
			return
		}
	}
	logger := podLogger(cont.log, pod)
	podkey, err := cache.MetaNamespaceKeyFunc(pod)
	if err != nil {
		logger.Error("Could not create pod key:" + err.Error())
		return
	}

	cont.apicConn.ClearApicObjects(cont.aciNameForKey("pod", podkey))
	cont.apicConn.ClearApicObjects(cont.aciNameForKey("podfs", podkey))
	cont.depPods.DeletePod(pod)
	if !cont.isCNOEnabled() {
		var npKeys []string
		var ingressState ingressNamedPortState
		cont.erspanPolPods.DeletePod(pod)
		// Read affected policies before DeletePod removes their mappings.
		npKeys = cont.netPolPods.GetObjForPod(podkey)
		ingressState = getIngressNamedPortState(pod)
		cont.netPolPods.DeletePod(pod)
		cont.netPolIngressPods.DeletePod(pod)
		cont.netPolEgressPods.DeletePod(pod)
		cont.queueIngressNamedPortUpdates(npKeys, ingressState)
		cont.queueEndpointSlicesForPod(pod)
	}

	cont.indexMutex.Lock()
	cont.removePodFromNode(pod.Spec.NodeName, podkey)
	cont.indexMutex.Unlock()
	go cont.deleteCtrNmPortForPod(pod, podkey)
	logger.Debug("Pod deleted")
}

func (cont *AciController) updateCtrNmPortForPod(pod *v1.Pod, podkey string) {
	cont.indexMutex.Lock()
	nmport := false
	for container := range podutil.ContainerIter(&pod.Spec, podutil.Containers|podutil.InitContainers) {
		for _, ctrportspec := range container.Ports {
			if ctrportspec.Name != "" {
				key := portProto(&ctrportspec.Protocol) + "-" + strconv.Itoa(int(ctrportspec.ContainerPort))
				ctrNmpEntry, ok := cont.ctrPortNameCache[ctrportspec.Name]
				if !ok {
					ctrNmpEntry := &ctrPortNameEntry{}
					ctrNmpEntry.ctrNmpToPods = make(map[string]map[string]bool)
					ctrNmpEntry.ctrNmpToPods[key] = make(map[string]bool)
					ctrNmpEntry.ctrNmpToPods[key][podkey] = true
					cont.ctrPortNameCache[ctrportspec.Name] = ctrNmpEntry
				} else {
					if _, present := ctrNmpEntry.ctrNmpToPods[key]; !present {
						ctrNmpEntry.ctrNmpToPods[key] = make(map[string]bool)
					}
					ctrNmpEntry.ctrNmpToPods[key][podkey] = true
				}
				nmport = true
			}
		}
	}
	var policyKeys []string
	if nmport {
		policyKeys = slices.Collect(maps.Keys(cont.nmPortNp))
	}
	cont.indexMutex.Unlock()
	for _, npkey := range policyKeys {
		if !cont.checkPodNmpMatchesNp(npkey, podkey) {
			continue
		}
		cont.queueNetPolUpdateByKey(npkey)
	}
}

func (cont *AciController) deleteCtrNmPortForPod(pod *v1.Pod, podkey string) {
	cont.indexMutex.Lock()
	cont.removePodFromNode(pod.Spec.NodeName, podkey)
	nmport := cont.removeCtrNamedPortsLocked(pod, podkey)
	cont.indexMutex.Unlock()
	if nmport {
		cont.queueEgressNamedPortPoliciesForPod(pod)
	}
}

func (cont *AciController) retireCtrNamedPortsForPod(pod *v1.Pod) {
	podkey, err := cache.MetaNamespaceKeyFunc(pod)
	if err != nil {
		return
	}
	cont.indexMutex.Lock()
	nmport := cont.removeCtrNamedPortsLocked(pod, podkey)
	cont.indexMutex.Unlock()
	if nmport {
		cont.queueEgressNamedPortPoliciesForPod(pod)
	}
}

func (cont *AciController) removeCtrNamedPortsLocked(pod *v1.Pod, podkey string) bool {
	nmport := false
	for container := range podutil.ContainerIter(&pod.Spec, podutil.Containers|podutil.InitContainers) {
		for _, ctrportspec := range container.Ports {
			if ctrportspec.Name != "" {
				ctrNmpEntry, ok := cont.ctrPortNameCache[ctrportspec.Name]
				if ok {
					key := portProto(&ctrportspec.Protocol) + "-" + strconv.Itoa(int(ctrportspec.ContainerPort))
					pods, present := ctrNmpEntry.ctrNmpToPods[key]
					if present {
						delete(pods, podkey)
						if len(pods) == 0 {
							delete(ctrNmpEntry.ctrNmpToPods, key)
						}
					}
					if len(ctrNmpEntry.ctrNmpToPods) == 0 {
						delete(cont.ctrPortNameCache, ctrportspec.Name)
					}
				}
				nmport = true
			}
		}
	}
	return nmport
}

func (cont *AciController) queueEgressNamedPortPoliciesForPod(pod *v1.Pod) {
	cont.indexMutex.Lock()
	policyKeys := slices.Collect(maps.Keys(cont.nmPortNp))
	cont.indexMutex.Unlock()
	for _, npkey := range policyKeys {
		if !cont.podMatchesEgressNamedPort(npkey, pod) {
			continue
		}
		cont.queueNetPolUpdateByKey(npkey)
	}
}
