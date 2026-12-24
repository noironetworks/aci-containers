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

package controller

import (
	"errors"
	"fmt"
	"maps"
	"net"
	"reflect"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/noironetworks/aci-containers/pkg/apicapi"
	"github.com/noironetworks/aci-containers/pkg/metadata"
	"github.com/noironetworks/aci-containers/pkg/util"
	"github.com/sirupsen/logrus"
	v1 "k8s.io/api/core/v1"
	discovery "k8s.io/api/discovery/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/fields"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/util/intstr"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/tools/cache"
)

// Default service contract scope value
const DefaultServiceContractScope = "context"

// Default service ext subnet scope - enable shared security
const DefaultServiceExtSubNetShared = false

const (
	endpointSliceServiceIndex = "service"
	endpointSliceAddressIndex = "address"
)

func (cont *AciController) initEndpointSliceInformerFromClient(
	kubeClient kubernetes.Interface) {
	cont.initEndpointSliceInformerBase(
		cache.NewListWatchFromClient(
			kubeClient.DiscoveryV1().RESTClient(), "endpointslices",
			metav1.NamespaceAll, fields.Everything()))
}

func (cont *AciController) initEndpointSliceInformerBase(listWatch *cache.ListWatch) {
	cont.endpointSliceIndexer, cont.endpointSliceInformer = cache.NewIndexerInformer(
		listWatch, &discovery.EndpointSlice{}, 0,
		cache.ResourceEventHandlerFuncs{
			AddFunc: func(obj interface{}) {
				cont.endpointSliceAdded(obj)
			},
			UpdateFunc: func(oldobj interface{}, newobj interface{}) {
				cont.endpointSliceUpdated(oldobj, newobj)
			},
			DeleteFunc: func(obj interface{}) {
				cont.endpointSliceDeleted(obj)
			},
		},
		cache.Indexers{
			cache.NamespaceIndex: cache.MetaNamespaceIndexFunc,
			endpointSliceServiceIndex: func(obj interface{}) ([]string, error) {
				key, valid := getServiceKey(obj.(*discovery.EndpointSlice))
				if !valid {
					return nil, nil
				}
				return []string{key}, nil
			},
			endpointSliceAddressIndex: func(obj interface{}) ([]string, error) {
				slice := obj.(*discovery.EndpointSlice)
				if _, valid := getServiceKey(slice); !valid {
					return nil, nil
				}
				addresses := make([]string, 0, len(slice.Endpoints))
				for _, endpoint := range slice.Endpoints {
					for _, address := range endpoint.Addresses {
						if ip := net.ParseIP(address); ip != nil {
							addresses = append(addresses, ip.String())
						}
					}
				}
				return addresses, nil
			},
		},
	)
}

func (cont *AciController) initServiceInformerFromClient(
	kubeClient *kubernetes.Clientset) {
	cont.initServiceInformerBase(
		cache.NewListWatchFromClient(
			kubeClient.CoreV1().RESTClient(), "services",
			metav1.NamespaceAll, fields.Everything()))
}

func (cont *AciController) initServiceInformerBase(listWatch *cache.ListWatch) {
	cont.serviceIndexer, cont.serviceInformer = cache.NewIndexerInformer(
		listWatch, &v1.Service{}, 0,
		cache.ResourceEventHandlerFuncs{
			AddFunc: func(obj interface{}) {
				cont.serviceAdded(obj)
			},
			UpdateFunc: func(old interface{}, new interface{}) {
				cont.serviceUpdated(old, new)
			},
			DeleteFunc: func(obj interface{}) {
				cont.serviceDeleted(obj)
			},
		},
		cache.Indexers{cache.NamespaceIndex: cache.MetaNamespaceIndexFunc},
	)
}

func serviceLogger(log *logrus.Logger, as *v1.Service) *logrus.Entry {
	return log.WithFields(logrus.Fields{
		"namespace": as.ObjectMeta.Namespace,
		"name":      as.ObjectMeta.Name,
		"type":      as.Spec.Type,
	})
}

func (cont *AciController) returnServiceIps(ips []net.IP) {
	for _, ip := range ips {
		if ip.To4() != nil {
			cont.serviceIps.DeallocateIp(ip)
		} else if ip.To16() != nil {
			cont.serviceIps.DeallocateIp(ip)
		}
	}
}

func returnIps(pool *netIps, ips []net.IP) {
	for _, ip := range ips {
		if ip.To4() != nil {
			pool.V4.AddIp(ip)
		} else if ip.To16() != nil {
			pool.V6.AddIp(ip)
		}
	}
}

func (cont *AciController) staticMonPolName() string {
	return cont.aciNameForKey("monPol", cont.env.ServiceBd())
}

func (cont *AciController) staticMonPolDn() string {
	if cont.config.AciServiceMonitorInterval > 0 {
		return fmt.Sprintf("uni/tn-%s/ipslaMonitoringPol-%s",
			cont.config.AciVrfTenant, cont.staticMonPolName())
	}
	return ""
}

func (cont *AciController) staticServiceObjs() apicapi.ApicSlice {
	var serviceObjs apicapi.ApicSlice

	// Service bridge domain
	bdName := cont.aciNameForKey("bd", cont.env.ServiceBd())
	bd := apicapi.NewFvBD(cont.config.AciVrfTenant, bdName)
	if apicapi.ApicVersion >= "6.0(4c)" {
		bd.SetAttr("serviceBdRoutingDisable", "yes")
	}
	bd.SetAttr("arpFlood", "yes")
	bd.SetAttr("ipLearning", "no")
	bd.SetAttr("unkMacUcastAct", cont.config.UnknownMacUnicastAction)
	bdToOut := apicapi.NewRsBdToOut(bd.GetDn(), cont.config.AciL3Out)
	bd.AddChild(bdToOut)
	bdToVrf := apicapi.NewRsCtx(bd.GetDn(), cont.config.AciVrf)
	bd.AddChild(bdToVrf)

	bdn := bd.GetDn()
	for _, cidr := range cont.config.NodeServiceSubnets {
		sn := apicapi.NewFvSubnet(bdn, cidr)
		bd.AddChild(sn)
	}
	serviceObjs = append(serviceObjs, bd)

	// Service IP SLA monitoring policy
	if cont.config.AciServiceMonitorInterval > 0 {
		monPol := apicapi.NewFvIPSLAMonitoringPol(cont.config.AciVrfTenant,
			cont.staticMonPolName())
		monPol.SetAttr("slaFrequency",
			strconv.Itoa(cont.config.AciServiceMonitorInterval))
		serviceObjs = append(serviceObjs, monPol)
	}

	return serviceObjs
}

func (cont *AciController) initStaticServiceObjs() {
	cont.apicConn.WriteApicObjects(cont.config.AciPrefix+"_service_static",
		cont.staticServiceObjs())
}

func (cont *AciController) updateServicesForNode(nodename string) {
	cont.serviceEndPoints.UpdateServicesForNode(nodename)
}

// must have index lock
func (cont *AciController) getActiveFabricPathDn(node string) string {
	var fabricPathDn string
	sz := len(cont.nodeOpflexDevice[node])
	for i := range cont.nodeOpflexDevice[node] {
		device := cont.nodeOpflexDevice[node][sz-1-i]
		if device.GetAttrStr("state") == "connected" {
			fabricPathDn = device.GetAttrStr("fabricPathDn")
			break
		}
	}
	return fabricPathDn
}

func (cont *AciController) getOpflexOdevCount(node string) (int, string) {
	fabricPathDnCount := make(map[string]int)
	var maxCount int
	var fabricPathDn string
	for _, device := range cont.nodeOpflexDevice[node] {
		fabricpathdn := device.GetAttrStr("fabricPathDn")
		count, ok := fabricPathDnCount[fabricpathdn]
		if ok {
			fabricPathDnCount[fabricpathdn] = count + 1
		} else {
			fabricPathDnCount[fabricpathdn] = 1
		}
		if fabricPathDnCount[fabricpathdn] >= maxCount {
			maxCount = fabricPathDnCount[fabricpathdn]
			fabricPathDn = fabricpathdn
		}
	}
	return maxCount, fabricPathDn
}

func deleteDevicesFromList(delDevices, devices apicapi.ApicSlice) apicapi.ApicSlice {
	var newDevices apicapi.ApicSlice
	for _, device := range devices {
		found := false
		for _, delDev := range delDevices {
			if reflect.DeepEqual(delDev, device) {
				found = true
			}
		}
		if !found {
			newDevices = append(newDevices, device)
		}
	}
	return newDevices
}

func (cont *AciController) getAciPodSubnet(pod string) (string, error) {
	podslice := strings.Split(pod, "-")
	if len(podslice) < 2 {
		return "", fmt.Errorf("Failed to get podid from pod")
	}
	podid := podslice[1]
	var subnet string
	args := []string{
		"query-target=self",
	}
	url := fmt.Sprintf("/api/node/mo/uni/controller/setuppol/setupp-%s.json?%s", podid, strings.Join(args, "&"))
	apicresp, err := cont.apicConn.GetApicResponse(url)
	if err != nil {
		cont.log.Debug("Failed to get APIC response, err: ", err.Error())
		return subnet, err
	}
	for _, obj := range apicresp.Imdata {
		for _, body := range obj {
			tepPool, ok := body.Attributes["tepPool"].(string)
			if ok {
				subnet = tepPool
				break
			}
		}
	}
	return subnet, nil
}

func (cont *AciController) isSingleOpflexOdev(fabricPathDn string) (bool, error) {
	pathSlice := strings.Split(fabricPathDn, "/")
	if len(pathSlice) > 2 {
		path := pathSlice[2]
		// topology/<aci_pod_name>/paths-<id>/pathep-<iface> - fabricPathDn if
		// host is connnected via single link
		// topology/<aci_pod_name>/protpaths-<id_1>-<id_2>/pathep-<iface> - fabricPathDn if
		// host is connected to vpc pair
		if strings.Contains(path, "protpaths-") {
			args := []string{
				"query-target=self",
			}
			url := fmt.Sprintf("/api/node/class/vpcDom.json?%s", strings.Join(args, "&"))
			apicresp, err := cont.apicConn.GetApicResponse(url)
			if err != nil {
				cont.log.Debug("Failed to get APIC response, err: ", err.Error())
				return false, err
			}
			nodeIdSlice := strings.Split(path, "-")
			if len(nodeIdSlice) != 3 {
				cont.log.Error("Invalid fabricPathDn ", fabricPathDn)
				return false, fmt.Errorf("Invalid path in fabricPathDn %s", fabricPathDn)
			}
			// As host is connected to vpc pair, check if the status of any of the vpcDom is down
			upCount := 0
			for i, nodeId := range nodeIdSlice {
				instDn := fmt.Sprintf("topology/%s/node-%s/sys/vpc/inst", pathSlice[1], nodeId)
				if i == 0 {
					continue
				}
				for _, obj := range apicresp.Imdata {
					for _, body := range obj {
						dn, ok := body.Attributes["dn"].(string)
						if ok && strings.Contains(dn, instDn) {
							peerSt, ok := body.Attributes["peerSt"].(string)
							if ok && peerSt == "up" {
								upCount++
							}
						}
					}
				}
			}
			if upCount < 2 {
				return true, nil
			}
			return false, nil
		} else {
			return true, nil
		}
	}
	return false, fmt.Errorf("Invalid fabricPathDn %s ", fabricPathDn)
}

func (cont *AciController) createAciPodAnnotation(node string) (aciPodAnnot, error) {
	odevCount, fabricPathDn := cont.getOpflexOdevCount(node)
	nodeAciPodAnnot := cont.nodeACIPod[node]
	isSingleOdev := false
	if odevCount == 1 {
		var err error
		isSingleOdev, err = cont.isSingleOpflexOdev(fabricPathDn)
		if err != nil {
			cont.log.Error(err)
			return nodeAciPodAnnot, err
		}
	}
	if (odevCount == 0) ||
		(odevCount == 1 && !isSingleOdev) {
		if nodeAciPodAnnot.aciPod != "none" {
			if nodeAciPodAnnot.disconnectTime.IsZero() {
				nodeAciPodAnnot.disconnectTime = time.Now()
			} else {
				currentTime := time.Now()
				diff := currentTime.Sub(nodeAciPodAnnot.disconnectTime)
				if diff.Seconds() > float64(cont.config.OpflexDeviceReconnectWaitTimeout) {
					nodeAciPodAnnot.aciPod = "none"
					nodeAciPodAnnot.disconnectTime = time.Time{}
				}
			}
		}
		return nodeAciPodAnnot, nil
	} else if (odevCount == 2) ||
		(odevCount == 1 && isSingleOdev) {
		// when there is already a connected opflex device,
		// fabricPathDn will have latest pod iformation
		// and annotation will be in the form pod-<podid>-<subnet of pod>
		nodeAciPodAnnot.disconnectTime = time.Time{}
		nodeAciPod := nodeAciPodAnnot.aciPod
		pathSlice := strings.Split(fabricPathDn, "/")
		if len(pathSlice) > 1 {
			pod := pathSlice[1]

			// when there is difference in pod info avaliable from fabricPathDn
			// and what we have in cache, update info in cache and change annotation on node
			if !strings.Contains(nodeAciPod, pod) {
				subnet, err := cont.getAciPodSubnet(pod)
				if err != nil {
					cont.log.Error("Failed to get subnet of aci pod ", err.Error())
					return nodeAciPodAnnot, err
				} else {
					nodeAciPodAnnot.aciPod = pod + "-" + subnet
					return nodeAciPodAnnot, nil
				}
			} else {
				return nodeAciPodAnnot, nil
			}
		} else {
			cont.log.Error("Invalid fabricPathDn of opflexOdev of node ", node)
			return nodeAciPodAnnot, fmt.Errorf("Invalid fabricPathDn of opflexOdev")
		}
	}
	return nodeAciPodAnnot, fmt.Errorf("Failed to get annotation for node %s", node)
}

func (cont *AciController) createNodeAciPodAnnotation(node string) (aciPodAnnot, error) {
	odevCount, fabricPathDn := cont.getOpflexOdevCount(node)
	nodeAciPodAnnot := cont.nodeACIPodAnnot[node]
	isSingleOdev := false
	if odevCount == 1 {
		var err error
		isSingleOdev, err = cont.isSingleOpflexOdev(fabricPathDn)
		if err != nil {
			cont.log.Error(err)
			return nodeAciPodAnnot, err
		}
	}
	if (odevCount == 0) ||
		(odevCount == 1 && !isSingleOdev) {
		if nodeAciPodAnnot.aciPod != "none" {
			nodeAciPodAnnot.aciPod = "none"
		}
		return nodeAciPodAnnot, nil
	} else if (odevCount == 2) ||
		(odevCount == 1 && isSingleOdev) {
		pathSlice := strings.Split(fabricPathDn, "/")
		if len(pathSlice) > 1 {

			nodeAciPodAnnot.aciPod = pathSlice[1]
			return nodeAciPodAnnot, nil
		} else {
			cont.log.Error("Invalid fabricPathDn of opflexOdev of node ", node)
			return nodeAciPodAnnot, fmt.Errorf("Invalid fabricPathDn of opflexOdev")
		}
	}
	return nodeAciPodAnnot, fmt.Errorf("Failed to get annotation for node %s", node)
}

func (cont *AciController) checkChangeOfOpflexOdevAciPod() {
	var nodeAnnotationUpdates []string
	cont.apicConn.SyncMutex.Lock()
	syncDone := cont.apicConn.SyncDone
	cont.apicConn.SyncMutex.Unlock()

	if !syncDone {
		return
	}

	cont.indexMutex.Lock()
	for node := range cont.nodeACIPodAnnot {
		annot, err := cont.createNodeAciPodAnnotation(node)
		if err != nil {
			if strings.Contains(fmt.Sprint(err), "Failed to get annotation") {
				now := time.Now()
				if annot.lastErrorTime.IsZero() || now.Sub(annot.lastErrorTime).Seconds() >= 60 {
					annot.lastErrorTime = now
					cont.nodeACIPodAnnot[node] = annot
					cont.log.Error(err.Error())
				}
			} else {
				cont.log.Error(err.Error())
			}
		} else {
			if annot != cont.nodeACIPodAnnot[node] {
				cont.nodeACIPodAnnot[node] = annot
				nodeAnnotationUpdates = append(nodeAnnotationUpdates, node)
			}
		}
	}
	cont.indexMutex.Unlock()
	if len(nodeAnnotationUpdates) > 0 {
		for _, updatednode := range nodeAnnotationUpdates {
			go cont.env.NodeAnnotationChanged(updatednode)
		}
	}
}

func (cont *AciController) checkChangeOfOdevAciPod() {
	var nodeAnnotationUpdates []string
	cont.apicConn.SyncMutex.Lock()
	syncDone := cont.apicConn.SyncDone
	cont.apicConn.SyncMutex.Unlock()

	if !syncDone {
		return
	}

	cont.indexMutex.Lock()
	for node := range cont.nodeACIPod {
		annot, err := cont.createAciPodAnnotation(node)
		if err != nil {
			if strings.Contains(fmt.Sprint(err), "Failed to get annotation") {
				now := time.Now()
				if annot.lastErrorTime.IsZero() || now.Sub(annot.lastErrorTime).Seconds() >= 60 {
					annot.lastErrorTime = now
					cont.nodeACIPod[node] = annot
					cont.log.Error(err.Error())
				}
			} else {
				cont.log.Error(err.Error())
			}
		} else {
			if annot != cont.nodeACIPod[node] {
				cont.nodeACIPod[node] = annot
				nodeAnnotationUpdates = append(nodeAnnotationUpdates, node)
			}
		}
	}
	cont.indexMutex.Unlock()
	if len(nodeAnnotationUpdates) > 0 {
		for _, updatednode := range nodeAnnotationUpdates {
			go cont.env.NodeAnnotationChanged(updatednode)
		}
	}
}

func (cont *AciController) getStaleOpflexODevs(devices apicapi.ApicSlice) apicapi.ApicSlice {
	var staleDevices apicapi.ApicSlice
	deviceMap := make(map[string]apicapi.ApicObject)

	// Group devices by DN prefix and track the latest one by modTs
	for _, device := range devices {
		dn := device.GetAttrStr("dn")
		dnPrefix := extractDNPrefix(dn)

		if existing, exists := deviceMap[dnPrefix]; exists {
			// Mark device as stale if an existing device with the same
			// DN prefix has a newer modTs.
			if isNewer(device, existing) {
				staleDevices = append(staleDevices, existing)
				deviceMap[dnPrefix] = device
			} else {
				staleDevices = append(staleDevices, device)
			}
		} else {
			deviceMap[dnPrefix] = device
		}
	}
	return staleDevices
}

// Helper function to extract DN prefix without devId
func extractDNPrefix(dn string) string {
	lastSlash := strings.LastIndex(dn, "/")
	if lastSlash == -1 {
		return dn
	}
	return dn[:lastSlash]
}

// Helper function to compare if device1 is newer than device2.
func isNewer(device1, device2 apicapi.ApicObject) bool {
	modTs1 := device1.GetAttrStr("modTs")
	modTs2 := device2.GetAttrStr("modTs")

	t1, err1 := time.Parse(time.RFC3339Nano, modTs1)
	t2, err2 := time.Parse(time.RFC3339Nano, modTs2)
	if err1 != nil || err2 != nil {
		// Fallback to string comparison if parsing fails.
		return modTs1 > modTs2
	}
	return t1.After(t2)
}

func (cont *AciController) deleteOldOpflexDevices() {
	var nodeUpdates []string
	cont.indexMutex.Lock()
	for node, devices := range cont.nodeOpflexDevice {
		var delDevices apicapi.ApicSlice
		fabricPathDn := cont.getActiveFabricPathDn(node)
		if fabricPathDn != "" {
			staleDevices := cont.getStaleOpflexODevs(devices)
			for _, device := range devices {
				if device.GetAttrStr("delete") == "true" && device.GetAttrStr("fabricPathDn") != fabricPathDn {
					deleteTimeStr := device.GetAttrStr("deleteTime")
					deleteTime, err := time.Parse(time.RFC3339, deleteTimeStr)
					if err != nil {
						cont.log.Error("Failed to parse opflex device delete time: ", err)
						continue
					}
					now := time.Now()
					diff := now.Sub(deleteTime)
					if diff.Seconds() >= cont.config.OpflexDeviceDeleteTimeout {
						delDevices = append(delDevices, device)
					}
				}
			}
			delDevices = append(delDevices, staleDevices...)
			if len(delDevices) > 0 {
				newDevices := deleteDevicesFromList(delDevices, devices)
				cont.nodeOpflexDevice[node] = newDevices
				cont.log.Info("Opflex device list for node ", node, " after deleting stale entries: ", cont.nodeOpflexDevice[node])
				if len(newDevices) == 0 {
					delete(cont.nodeOpflexDevice, node)
				}
				nodeUpdates = append(nodeUpdates, node)
			}
		}
	}
	cont.indexMutex.Unlock()
	if len(nodeUpdates) > 0 {
		cont.postOpflexDeviceDelete(nodeUpdates)
	}
}

// must have index lock
func (cont *AciController) setDeleteFlagForOldDevices(node, fabricPathDn string) {
	for _, device := range cont.nodeOpflexDevice[node] {
		if device.GetAttrStr("fabricPathDn") != fabricPathDn {
			t := time.Now()
			device.SetAttr("delete", "true")
			device.SetAttr("deleteTime", t.Format(time.RFC3339))
		}
	}
}

func hasFabricPath(path string) bool {
	return strings.TrimSpace(path) != ""
}

// must have index lock
func (cont *AciController) fabricPathForNode(name string) (string, bool) {
	sz := len(cont.nodeOpflexDevice[name])
	for i := range cont.nodeOpflexDevice[name] {
		device := cont.nodeOpflexDevice[name][sz-1-i]
		deviceState := device.GetAttrStr("state")
		if deviceState == "connected" {
			if deviceState != device.GetAttrStr("prevState") {
				cont.fabricPathLogger(device.GetAttrStr("hostName"), device).Info("Processing fabric path for node ",
					"when connected device state is found")
				device.SetAttr("prevState", deviceState)
			}
			fabricPathDn := device.GetAttrStr("fabricPathDn")
			if !hasFabricPath(fabricPathDn) {
				return "", false
			}
			cont.setDeleteFlagForOldDevices(name, fabricPathDn)
			return fabricPathDn, true
		} else {
			device.SetAttr("prevState", deviceState)
		}
	}
	if sz > 0 {
		// When the opflex-device for a node changes, for example during a live migration,
		// we end up with both the old and the new device objects till the old object
		// ages out on APIC. The new object is at end of the devices list (see opflexDeviceChanged),
		// so we return the fabricPathDn of the last opflex-device.
		cont.fabricPathLogger(cont.nodeOpflexDevice[name][sz-1].GetAttrStr("hostName"),
			cont.nodeOpflexDevice[name][sz-1]).Info("Processing fabricPathDn for node")
		fabricPathDn := cont.nodeOpflexDevice[name][sz-1].GetAttrStr("fabricPathDn")
		if !hasFabricPath(fabricPathDn) {
			return "", false
		}
		return fabricPathDn, true
	}
	return "", false
}

// must have index lock
func (cont *AciController) deviceMacForNode(name string) (string, bool) {
	sz := len(cont.nodeOpflexDevice[name])
	if sz > 0 {
		// When the opflex-device for a node changes, for example when the
		// node is recreated, we end up with both the old and the new
		// device objects till the old object ages out on APIC. The
		// new object is at end of the devices list (see
		// opflexDeviceChanged), so we return the MAC address of the
		// last opflex-device.
		return cont.nodeOpflexDevice[name][sz-1].GetAttrStr("mac"), true
	}
	return "", false
}

func apicRedirectDst(rpDn string, ip string, mac string,
	descr string, healthGroupDn string, enablePbrTracking bool) apicapi.ApicObject {
	dst := apicapi.NewVnsRedirectDest(rpDn, ip, mac).SetAttr("descr", descr)
	if healthGroupDn != "" && enablePbrTracking {
		dst.AddChild(apicapi.NewVnsRsRedirectHealthGroup(dst.GetDn(),
			healthGroupDn))
	}
	return dst
}

func (cont *AciController) apicRedirectPol(name string, tenantName string, nodes []string,
	nodeMap map[string]*metadata.ServiceEndpoint,
	monPolDn string, enablePbrTracking bool) (apicapi.ApicObject, string) {
	rp := apicapi.NewVnsSvcRedirectPol(tenantName, name)
	rp.SetAttr("thresholdDownAction", "deny")
	if cont.config.DisableResilientHashing {
		rp.SetAttr("resilientHashEnabled", "no")
	}
	rpDn := rp.GetDn()
	for _, node := range nodes {
		cont.indexMutex.Lock()
		serviceEp, ok := nodeMap[node]
		if !ok {
			continue
		}
		if serviceEp.Ipv4 != nil {
			rp.AddChild(apicRedirectDst(rpDn, serviceEp.Ipv4.String(),
				serviceEp.Mac, node, serviceEp.HealthGroupDn, enablePbrTracking))
		}
		if serviceEp.Ipv6 != nil {
			rp.AddChild(apicRedirectDst(rpDn, serviceEp.Ipv6.String(),
				serviceEp.Mac, node, serviceEp.HealthGroupDn, enablePbrTracking))
		}
		cont.indexMutex.Unlock()
	}
	if monPolDn != "" && enablePbrTracking {
		rp.AddChild(apicapi.NewVnsRsIPSLAMonitoringPol(rpDn, monPolDn))
	}
	return rp, rpDn
}

func apicExtNetCreate(enDn string, ingress string, ipv4 bool,
	cidr bool, sharedSec bool) apicapi.ApicObject {
	if !cidr {
		if ipv4 {
			ingress += "/32"
		} else {
			ingress += "/128"
		}
	}
	subnet := apicapi.NewL3extSubnet(enDn, ingress, "", "")
	if sharedSec {
		subnet.SetAttr("scope", "import-security,shared-security")
	}
	return subnet
}

func apicExtNet(name string, tenantName string, l3Out string,
	ingresses []string, sharedSecurity bool, snat bool) apicapi.ApicObject {
	en := apicapi.NewL3extInstP(tenantName, l3Out, name)
	enDn := en.GetDn()
	if snat {
		en.AddChild(apicapi.NewFvRsCons(enDn, name))
	} else {
		en.AddChild(apicapi.NewFvRsProv(enDn, name))
	}

	for _, ingress := range ingresses {
		ip, _, _ := net.ParseCIDR(ingress)
		// If ingress is a subnet
		if ip != nil {
			if ip != nil && ip.To4() != nil {
				subnet := apicExtNetCreate(enDn, ingress, true, true, sharedSecurity)
				en.AddChild(subnet)
			} else if ip != nil && ip.To16() != nil {
				subnet := apicExtNetCreate(enDn, ingress, false, true, sharedSecurity)
				en.AddChild(subnet)
			}
		} else {
			// If ingress is an IP address
			ip := net.ParseIP(ingress)
			if ip != nil && ip.To4() != nil {
				subnet := apicExtNetCreate(enDn, ingress, true, false, sharedSecurity)
				en.AddChild(subnet)
			} else if ip != nil && ip.To16() != nil {
				subnet := apicExtNetCreate(enDn, ingress, false, false, sharedSecurity)
				en.AddChild(subnet)
			}
		}
	}
	return en
}

func apicDefaultEgCons(conName string, tenantName string,
	appProfile string, epg string) apicapi.ApicObject {
	enDn := fmt.Sprintf("uni/tn-%s/ap-%s/epg-%s", tenantName, appProfile, epg)
	return apicapi.NewFvRsCons(enDn, conName)
}

func apicExtNetCons(conName string, tenantName string,
	l3Out string, net string) apicapi.ApicObject {
	enDn := fmt.Sprintf("uni/tn-%s/out-%s/instP-%s", tenantName, l3Out, net)
	return apicapi.NewFvRsCons(enDn, conName)
}

func apicExtNetProv(conName string, tenantName string,
	l3Out string, net string) apicapi.ApicObject {
	enDn := fmt.Sprintf("uni/tn-%s/out-%s/instP-%s", tenantName, l3Out, net)
	return apicapi.NewFvRsProv(enDn, conName)
}

// Helper function to check if a string item exists in a slice
func stringInSlice(str string, list []string) bool {
	for _, v := range list {
		if v == str {
			return true
		}
	}
	return false
}

func validScope(scope string) bool {
	validValues := []string{"", "context", "tenant", "global"}
	return stringInSlice(scope, validValues)
}

func (cont *AciController) getGraphNameFromContract(name, tenantName string) (string, error) {
	var graphName string
	args := []string{
		"query-target=subtree",
	}
	url := fmt.Sprintf("/api/node/mo/uni/tn-%s/brc-%s.json?%s", tenantName, name, strings.Join(args, "&"))
	apicresp, err := cont.apicConn.GetApicResponse(url)
	if err != nil {
		cont.log.Debug("Failed to get APIC response, err: ", err.Error())
		return graphName, err
	}
	for _, obj := range apicresp.Imdata {
		for class, body := range obj {
			if class == "vzRsSubjGraphAtt" {
				tnVnsAbsGraphName, ok := body.Attributes["tnVnsAbsGraphName"].(string)
				if ok {
					graphName = tnVnsAbsGraphName
				}
				break
			}
		}
	}
	cont.log.Debug("graphName: ", graphName)
	return graphName, err
}

func apicContract(conName string, tenantName string,
	graphName string, scopeName string, isSnatPbrFltrChain bool,
	customSGAnnot bool) apicapi.ApicObject {
	con := apicapi.NewVzBrCP(tenantName, conName)
	if scopeName != "" && scopeName != "context" {
		con.SetAttr("scope", scopeName)
	}
	cs := apicapi.NewVzSubj(con.GetDn(), "loadbalancedservice")
	csDn := cs.GetDn()
	if isSnatPbrFltrChain {
		cs.SetAttr("revFltPorts", "no")
		inTerm := apicapi.NewVzInTerm(csDn)
		outTerm := apicapi.NewVzOutTerm(csDn)
		inTerm.AddChild(apicapi.NewVzRsInTermGraphAtt(inTerm.GetDn(), graphName))
		inTerm.AddChild(apicapi.NewVzRsFiltAtt(inTerm.GetDn(), conName+"_fromCons-toProv"))
		outTerm.AddChild(apicapi.NewVzRsOutTermGraphAtt(outTerm.GetDn(), graphName))
		outTerm.AddChild(apicapi.NewVzRsFiltAtt(outTerm.GetDn(), conName+"_fromProv-toCons"))
		cs.AddChild(inTerm)
		cs.AddChild(outTerm)
	} else {
		cs.AddChild(apicapi.NewVzRsSubjGraphAtt(csDn, graphName, customSGAnnot))
		cs.AddChild(apicapi.NewVzRsSubjFiltAtt(csDn, conName))
	}
	con.AddChild(cs)
	return con
}

func apicDevCtx(name string, tenantName string,
	graphName string, deviceName string, bdName string, rpDn string, isSnatPbrFltrChain bool) apicapi.ApicObject {
	cc := apicapi.NewVnsLDevCtx(tenantName, name, graphName, "loadbalancer")
	ccDn := cc.GetDn()
	graphDn := fmt.Sprintf("uni/tn-%s/lDevVip-%s", tenantName, deviceName)
	lifDn := fmt.Sprintf("%s/lIf-%s", graphDn, "interface")
	bdDn := fmt.Sprintf("uni/tn-%s/BD-%s", tenantName, bdName)
	cc.AddChild(apicapi.NewVnsRsLDevCtxToLDev(ccDn, graphDn))
	rpDnBase := rpDn
	for _, ctxConn := range []string{"consumer", "provider"} {
		lifCtx := apicapi.NewVnsLIfCtx(ccDn, ctxConn)
		if isSnatPbrFltrChain {
			if ctxConn == "consumer" {
				rpDn = rpDnBase + "_Cons"
			} else {
				rpDn = rpDnBase + "_Prov"
			}
		}
		lifCtxDn := lifCtx.GetDn()
		lifCtx.AddChild(apicapi.NewVnsRsLIfCtxToSvcRedirectPol(lifCtxDn, rpDn))
		lifCtx.AddChild(apicapi.NewVnsRsLIfCtxToBD(lifCtxDn, bdDn))
		lifCtx.AddChild(apicapi.NewVnsRsLIfCtxToLIf(lifCtxDn, lifDn))
		cc.AddChild(lifCtx)
	}
	return cc
}

func apicFilterEntry(filterDn string, count string, p_start string,
	p_end string, protocol string, stateful string, snat bool, outTerm bool) apicapi.ApicObject {
	fe := apicapi.NewVzEntry(filterDn, count)
	fe.SetAttr("etherT", "ip")
	fe.SetAttr("prot", protocol)
	if snat {
		if outTerm {
			if protocol == "tcp" {
				fe.SetAttr("tcpRules", "est")
			}
			// Reverse the ports for outTerm
			fe.SetAttr("dFromPort", p_start)
			fe.SetAttr("dToPort", p_end)
		} else {
			fe.SetAttr("sFromPort", p_start)
			fe.SetAttr("sToPort", p_end)
		}
	} else {
		fe.SetAttr("dFromPort", p_start)
		fe.SetAttr("dToPort", p_end)
	}
	fe.SetAttr("stateful", stateful)
	return fe
}
func apicFilter(name string, tenantName string,
	portSpec []v1.ServicePort, snat bool, snatRange portRangeSnat) apicapi.ApicObject {
	filter := apicapi.NewVzFilter(tenantName, name)
	filterDn := filter.GetDn()

	var i int
	var port v1.ServicePort
	for i, port = range portSpec {
		pstr := strconv.Itoa(int(port.Port))
		proto := getProtocolStr(port.Protocol)
		fe := apicFilterEntry(filterDn, strconv.Itoa(i), pstr,
			pstr, proto, "no", false, false)
		filter.AddChild(fe)
	}

	if snat {
		portSpec := []portRangeSnat{snatRange}
		p_start := strconv.Itoa(portSpec[0].start)
		p_end := strconv.Itoa(portSpec[0].end)

		fe1 := apicFilterEntry(filterDn, strconv.Itoa(i+1), p_start,
			p_end, "tcp", "no", false, false)
		filter.AddChild(fe1)
		fe2 := apicFilterEntry(filterDn, strconv.Itoa(i+2), p_start,
			p_end, "udp", "no", false, false)
		filter.AddChild(fe2)
	}
	return filter
}

func apicFilterSnat(name string, tenantName string,
	portSpec []portRangeSnat, outTerm bool) apicapi.ApicObject {
	filter := apicapi.NewVzFilter(tenantName, name)
	filterDn := filter.GetDn()

	p_start := strconv.Itoa(portSpec[0].start)
	p_end := strconv.Itoa(portSpec[0].end)

	fe := apicFilterEntry(filterDn, "0", p_start,
		p_end, "tcp", "no", true, outTerm)
	filter.AddChild(fe)
	fe1 := apicFilterEntry(filterDn, "1", p_start,
		p_end, "udp", "no", true, outTerm)
	filter.AddChild(fe1)

	return filter
}

func (cont *AciController) updateServiceDeviceInstance(key string,
	service *v1.Service) error {
	cont.indexMutex.Lock()
	nodeMap := make(map[string]*metadata.ServiceEndpoint)
	cont.serviceEndPoints.GetnodesMetadata(key, service, nodeMap)
	cont.indexMutex.Unlock()

	var nodes []string
	for node := range nodeMap {
		nodes = append(nodes, node)
	}
	sort.Strings(nodes)
	name := cont.aciNameForKey("svc", key)
	var conScope string
	scopeVal, ok := service.ObjectMeta.Annotations[metadata.ServiceContractScopeAnnotation]
	if ok {
		normScopeVal := strings.ToLower(scopeVal)
		if !validScope(normScopeVal) {
			errString := "Invalid service contract scope value provided " + scopeVal
			err := errors.New(errString)
			serviceLogger(cont.log, service).Error("Could not create contract: ", err)
			return err
		} else {
			conScope = normScopeVal
		}
	} else {
		conScope = DefaultServiceContractScope
	}

	var sharedSecurity bool
	if conScope == "global" {
		sharedSecurity = true
	} else {
		sharedSecurity = DefaultServiceExtSubNetShared
	}

	graphName := cont.aciNameForKey("svc", "global")
	deviceName := cont.aciNameForKey("svc", "global")
	_, customSGAnnPresent := service.ObjectMeta.Annotations[metadata.ServiceGraphNameAnnotation]
	if customSGAnnPresent {
		customSG, err := cont.getGraphNameFromContract(name, cont.config.AciVrfTenant)
		if err == nil {
			graphName = customSG
		}
	}
	cont.log.Debug("Using service graph ", graphName, " for service ", key)

	var serviceObjs apicapi.ApicSlice
	if len(nodes) > 0 {
		// 1. Service redirect policy
		// The service redirect policy contains the MAC address
		// and IP address of each of the service endpoints for
		// each node that hosts a pod for this service.  The
		// example below shows the case of two nodes.
		rp, rpDn :=
			cont.apicRedirectPol(name, cont.config.AciVrfTenant, nodes,
				nodeMap, cont.staticMonPolDn(), cont.config.AciPbrTrackingNonSnat)
		serviceObjs = append(serviceObjs, rp)

		// 2. Service graph contract and external network
		// The service graph contract must be bound to the service
		// graph.  This contract must be consumed by the default
		// layer 3 network and provided by the service layer 3
		// network.
		{
			var ingresses []string
			for _, ingress := range service.Status.LoadBalancer.Ingress {
				ingresses = append(ingresses, ingress.IP)
			}
			serviceObjs = append(serviceObjs,
				apicExtNet(name, cont.config.AciVrfTenant,
					cont.config.AciL3Out, ingresses, sharedSecurity, false))
		}

		contract := apicContract(name, cont.config.AciVrfTenant, graphName, conScope, false, customSGAnnPresent)
		serviceObjs = append(serviceObjs, contract)
		for _, net := range cont.config.AciExtNetworks {
			serviceObjs = append(serviceObjs,
				apicExtNetCons(name, cont.config.AciVrfTenant,
					cont.config.AciL3Out, net))
		}

		if cont.config.AddExternalContractToDefaultEPG && service.Spec.Type == v1.ServiceTypeLoadBalancer {
			defaultEpgTenant := cont.config.DefaultEg.PolicySpace
			defaultEpgStringSplit := strings.Split(cont.config.DefaultEg.Name, "|")
			var defaultEpgName, appProfile string
			if len(defaultEpgStringSplit) > 1 {
				appProfile = defaultEpgStringSplit[0]
				defaultEpgName = defaultEpgStringSplit[1]
			} else {
				appProfile = cont.config.AppProfile
				defaultEpgName = defaultEpgStringSplit[0]
			}
			serviceObjs = append(serviceObjs,
				apicDefaultEgCons(name, defaultEpgTenant, appProfile, defaultEpgName))
		}

		defaultPortRange := portRangeSnat{start: cont.config.SnatDefaultPortRangeStart,
			end: cont.config.SnatDefaultPortRangeEnd}

		_, snat := cont.snatServices[key]
		filter := apicFilter(name, cont.config.AciVrfTenant,
			service.Spec.Ports, snat, defaultPortRange)
		serviceObjs = append(serviceObjs, filter)

		// 3. Device cluster context
		// The logical device context binds the service contract
		// to the redirect policy and the device cluster and
		// bridge domain for the device cluster.
		serviceObjs = append(serviceObjs,
			apicDevCtx(name, cont.config.AciVrfTenant, graphName, deviceName,
				cont.aciNameForKey("bd", cont.env.ServiceBd()), rpDn, false))
	}

	cont.apicConn.WriteApicObjects(name, serviceObjs)
	return nil
}

func (cont *AciController) updateServiceDeviceInstanceSnat(key string) error {
	nodeList := cont.nodeIndexer.List()
	cont.indexMutex.Lock()
	if len(cont.nodeServiceMetaCache) == 0 {
		cont.indexMutex.Unlock()
		return nil
	}
	nodeMap := make(map[string]*metadata.ServiceEndpoint)
	sort.Slice(nodeList, func(i, j int) bool {
		nodeA := nodeList[i].(*v1.Node)
		nodeB := nodeList[j].(*v1.Node)
		return nodeA.ObjectMeta.Name < nodeB.ObjectMeta.Name
	})
	for itr, nodeItem := range nodeList {
		if itr == cont.config.MaxSvcGraphNodes {
			break
		}
		node := nodeItem.(*v1.Node)
		nodeName := node.ObjectMeta.Name
		nodeMeta, ok := cont.nodeServiceMetaCache[nodeName]
		if !ok {
			continue
		}
		_, ok = cont.fabricPathForNode(nodeName)
		if !ok {
			continue
		}
		nodeLabels := node.ObjectMeta.Labels
		excludeNode := cont.nodeLabelsInExcludeList(nodeLabels)
		if excludeNode {
			continue
		}
		nodeMap[nodeName] = &nodeMeta.serviceEp
	}
	cont.indexMutex.Unlock()

	var nodes []string
	for node := range nodeMap {
		nodes = append(nodes, node)
	}
	sort.Strings(nodes)
	name := cont.aciNameForKey("snat", key)
	var conScope = cont.config.SnatSvcContractScope
	sharedSecurity := true

	graphName := cont.aciNameForKey("svc", "global")
	var serviceObjs apicapi.ApicSlice
	if len(nodes) > 0 {
		// 1. Service redirect policy
		// The service redirect policy contains the MAC address
		// and IP address of each of the service endpoints for
		// each node that hosts a pod for this service.
		// For SNAT with the introduction of filter-chain usage, to work-around
		// an APIC limitation, creating two PBR policies with same nodes.
		var rpDn string
		var rp apicapi.ApicObject
		if cont.apicConn.SnatPbrFltrChain {
			rpCons, rpDnCons :=
				cont.apicRedirectPol(name+"_Cons", cont.config.AciVrfTenant, nodes,
					nodeMap, cont.staticMonPolDn(), true)
			serviceObjs = append(serviceObjs, rpCons)
			rpProv, _ :=
				cont.apicRedirectPol(name+"_Prov", cont.config.AciVrfTenant, nodes,
					nodeMap, cont.staticMonPolDn(), true)
			serviceObjs = append(serviceObjs, rpProv)
			rpDn = strings.TrimSuffix(rpDnCons, "_Cons")
		} else {
			rp, rpDn =
				cont.apicRedirectPol(name, cont.config.AciVrfTenant, nodes,
					nodeMap, cont.staticMonPolDn(), true)
			serviceObjs = append(serviceObjs, rp)
		}
		// 2. Service graph contract and external network
		// The service graph contract must be bound to the
		// service
		// graph.  This contract must be consumed by the default
		// layer 3 network and provided by the service layer 3
		// network.
		{
			var ingresses []string
			for _, policy := range cont.snatPolicyCache {
				ingresses = append(ingresses, policy.SnatIp...)
			}
			serviceObjs = append(serviceObjs,
				apicExtNet(name, cont.config.AciVrfTenant,
					cont.config.AciL3Out, ingresses, sharedSecurity, true))
		}

		contract := apicContract(name, cont.config.AciVrfTenant, graphName, conScope, cont.apicConn.SnatPbrFltrChain, false)
		serviceObjs = append(serviceObjs, contract)

		for _, net := range cont.config.AciExtNetworks {
			serviceObjs = append(serviceObjs,
				apicExtNetProv(name, cont.config.AciVrfTenant,
					cont.config.AciL3Out, net))
		}

		defaultPortRange := portRangeSnat{start: cont.config.SnatDefaultPortRangeStart,
			end: cont.config.SnatDefaultPortRangeEnd}
		portSpec := []portRangeSnat{defaultPortRange}
		if cont.apicConn.SnatPbrFltrChain {
			filterIn := apicFilterSnat(name+"_fromCons-toProv", cont.config.AciVrfTenant, portSpec, false)
			serviceObjs = append(serviceObjs, filterIn)
			filterOut := apicFilterSnat(name+"_fromProv-toCons", cont.config.AciVrfTenant, portSpec, true)
			serviceObjs = append(serviceObjs, filterOut)
		} else {
			filter := apicFilterSnat(name, cont.config.AciVrfTenant, portSpec, false)
			serviceObjs = append(serviceObjs, filter)
		}
		// 3. Device cluster context
		// The logical device context binds the service contract
		// to the redirect policy and the device cluster and
		// bridge domain for the device cluster.
		serviceObjs = append(serviceObjs,
			apicDevCtx(name, cont.config.AciVrfTenant, graphName, graphName,
				cont.aciNameForKey("bd", cont.env.ServiceBd()), rpDn, cont.apicConn.SnatPbrFltrChain))
	}
	cont.apicConn.WriteApicObjects(name, serviceObjs)
	return nil
}

func (cont *AciController) nodeLabelsInExcludeList(Labels map[string]string) bool {
	nodeSnatRedirectExclude := cont.config.NodeSnatRedirectExclude

	for _, nodeGroup := range nodeSnatRedirectExclude {
		if len(nodeGroup.Labels) == 0 {
			continue
		}
		matchFound := true
		for _, label := range nodeGroup.Labels {
			if _, ok := Labels["node-role.kubernetes.io/"+label]; !ok {
				matchFound = false
				break
			}
		}
		if matchFound {
			return true
		}
	}
	return false
}

func (cont *AciController) queueServiceUpdateByKey(key string) {
	cont.serviceQueue.Add(key)
}

func (cont *AciController) queueServiceUpdate(service *v1.Service) {
	key, err := cache.MetaNamespaceKeyFunc(service)
	if err != nil {
		serviceLogger(cont.log, service).
			Error("Could not create service key: ", err)
		return
	}
	cont.serviceQueue.Add(key)
}

func apicDeviceCluster(name string, vrfTenant string,
	physDom string, encap string,
	nodes []string, nodeMap map[string]string) (apicapi.ApicObject, string) {
	dc := apicapi.NewVnsLDevVip(vrfTenant, name)
	dc.SetAttr("managed", "no")
	dcDn := dc.GetDn()
	dc.AddChild(apicapi.NewVnsRsALDevToPhysDomP(dcDn,
		fmt.Sprintf("uni/phys-%s", physDom)))
	lif := apicapi.NewVnsLIf(dcDn, "interface")
	lif.SetAttr("encap", encap)
	lifDn := lif.GetDn()

	for _, node := range nodes {
		path, ok := nodeMap[node]
		if !ok || !hasFabricPath(path) {
			continue
		}

		cdev := apicapi.NewVnsCDev(dcDn, node)
		cif := apicapi.NewVnsCif(cdev.GetDn(), "interface")
		cif.AddChild(apicapi.NewVnsRsCIfPathAtt(cif.GetDn(), path))
		cdev.AddChild(cif)
		lif.AddChild(apicapi.NewVnsRsCIfAttN(lifDn, cif.GetDn()))
		dc.AddChild(cdev)
	}

	dc.AddChild(lif)

	return dc, dcDn
}

func apicServiceGraph(name string, tenantName string,
	dcDn string) apicapi.ApicObject {
	sg := apicapi.NewVnsAbsGraph(tenantName, name)
	sgDn := sg.GetDn()
	var provDn string
	var consDn string
	var cTermDn string
	var pTermDn string
	{
		an := apicapi.NewVnsAbsNode(sgDn, "loadbalancer")
		an.SetAttr("managed", "no")
		an.SetAttr("routingMode", "Redirect")
		anDn := an.GetDn()
		cons := apicapi.NewVnsAbsFuncConn(anDn, "consumer")
		consDn = cons.GetDn()
		an.AddChild(cons)
		prov := apicapi.NewVnsAbsFuncConn(anDn, "provider")
		provDn = prov.GetDn()
		an.AddChild(prov)
		an.AddChild(apicapi.NewVnsRsNodeToLDev(anDn, dcDn))
		sg.AddChild(an)
	}
	{
		tnc := apicapi.NewVnsAbsTermNodeCon(sgDn, "T1")
		tncDn := tnc.GetDn()
		cTerm := apicapi.NewVnsAbsTermConn(tncDn)
		cTermDn = cTerm.GetDn()
		tnc.AddChild(cTerm)
		tnc.AddChild(apicapi.NewVnsInTerm(tncDn))
		tnc.AddChild(apicapi.NewVnsOutTerm(tncDn))
		sg.AddChild(tnc)
	}
	{
		tnp := apicapi.NewVnsAbsTermNodeProv(sgDn, "T2")
		tnpDn := tnp.GetDn()
		pTerm := apicapi.NewVnsAbsTermConn(tnpDn)
		pTermDn = pTerm.GetDn()
		tnp.AddChild(pTerm)
		tnp.AddChild(apicapi.NewVnsInTerm(tnpDn))
		tnp.AddChild(apicapi.NewVnsOutTerm(tnpDn))
		sg.AddChild(tnp)
	}
	{
		acc := apicapi.NewVnsAbsConnection(sgDn, "C1")
		acc.SetAttr("connDir", "provider")
		accDn := acc.GetDn()
		acc.AddChild(apicapi.NewVnsRsAbsConnectionConns(accDn, consDn))
		acc.AddChild(apicapi.NewVnsRsAbsConnectionConns(accDn, cTermDn))
		sg.AddChild(acc)
	}
	{
		acp := apicapi.NewVnsAbsConnection(sgDn, "C2")
		acp.SetAttr("connDir", "provider")
		acpDn := acp.GetDn()
		acp.AddChild(apicapi.NewVnsRsAbsConnectionConns(acpDn, provDn))
		acp.AddChild(apicapi.NewVnsRsAbsConnectionConns(acpDn, pTermDn))
		sg.AddChild(acp)
	}
	return sg
}
func (cont *AciController) updateDeviceCluster() {
	nodeMap := make(map[string]string)
	cont.indexMutex.Lock()
	for node := range cont.nodeOpflexDevice {
		cont.log.Debug("Processing node in nodeOpflexDevice cache : ", node)
		fabricPath, ok := cont.fabricPathForNode(node)
		if !ok {
			continue
		}
		nodeMap[node] = fabricPath
	}

	// For clusters other than OpenShift On OpenStack,
	// openStackFabricPathDnMap will be empty
	for host, opflexOdevInfo := range cont.openStackFabricPathDnMap {
		nodeMap[host] = opflexOdevInfo.fabricPathDn
	}

	// For OpenShift On OpenStack clusters,
	// hostFabricPathDnMap will be empty
	for _, hostInfo := range cont.hostFabricPathDnMap {
		if hasFabricPath(hostInfo.fabricPathDn) {
			nodeMap[hostInfo.host] = hostInfo.fabricPathDn
		}
	}
	cont.indexMutex.Unlock()

	var nodes []string
	for node := range nodeMap {
		nodes = append(nodes, node)
	}
	sort.Strings(nodes)

	name := cont.aciNameForKey("svc", "global")
	var serviceObjs apicapi.ApicSlice

	// 1. Device cluster:
	// The device cluster is a set of physical paths that need to be
	// created for each node in the cluster, that correspond to the
	// service interface for each node.
	dc, dcDn := apicDeviceCluster(name, cont.config.AciVrfTenant,
		cont.config.AciServicePhysDom, cont.config.AciServiceEncap,
		nodes, nodeMap)
	serviceObjs = append(serviceObjs, dc)

	// 2. Service graph template
	// The service graph controls how the traffic will be redirected.
	// A service graph must be created for each device cluster.
	serviceObjs = append(serviceObjs,
		apicServiceGraph(name, cont.config.AciVrfTenant, dcDn))

	cont.apicConn.WriteApicObjects(name, serviceObjs)
}

func (cont *AciController) fabricPathLogger(node string,
	obj apicapi.ApicObject) *logrus.Entry {
	return cont.log.WithFields(logrus.Fields{
		"fabricPath": obj.GetAttr("fabricPathDn"),
		"mac":        obj.GetAttr("mac"),
		"node":       node,
		"obj":        obj,
	})
}

func (cont *AciController) setOpenStackSystemId() string {

	// 1) get opflexIDEp with containerName == <node name of any one of the openshift nodes>
	// 2) extract OpenStack system id from compHvDn attribute
	//    comp/prov-OpenStack/ctrlr-[k8s-scale]-k8s-scale/hv-overcloud-novacompute-0 - sample compHvDn,
	//    where k8s-scale is the system id

	var systemId string
	nodeList := cont.nodeIndexer.List()
	if len(nodeList) < 1 {
		return systemId
	}
	node := nodeList[0].(*v1.Node)
	nodeName := node.ObjectMeta.Name
	opflexIDEpFilter := fmt.Sprintf("query-target-filter=and(eq(opflexIDEp.containerName,\"%s\"))", nodeName)
	opflexIDEpArgs := []string{
		opflexIDEpFilter,
	}
	url := fmt.Sprintf("/api/node/class/opflexIDEp.json?%s", strings.Join(opflexIDEpArgs, "&"))
	apicresp, err := cont.apicConn.GetApicResponse(url)
	if err != nil {
		cont.log.Error("Failed to get APIC response, err: ", err.Error())
		return systemId
	}
	for _, obj := range apicresp.Imdata {
		for _, body := range obj {
			compHvDn, ok := body.Attributes["compHvDn"].(string)
			if ok {
				systemId = compHvDn[strings.IndexByte(compHvDn, '[')+1 : strings.IndexByte(compHvDn, ']')]
				break
			}
		}
	}
	cont.indexMutex.Lock()
	cont.openStackSystemId = systemId
	cont.log.Info("Setting OpenStack system id : ", cont.openStackSystemId)
	cont.indexMutex.Unlock()
	return systemId
}

// Returns true when an OpenStack fabric path is added or changed.
func (cont *AciController) openStackOpflexOdevUpdate(obj apicapi.ApicObject) bool {

	// If opflexOdev compHvDn contains comp/prov-OpenShift/ctrlr-[<systemid>]-<systemid>,
	// it means that it is an OpenStack OpflexOdev which belongs to OpenStack with system id <systemid>

	var deviceClusterUpdate bool
	compHvDn := obj.GetAttrStr("compHvDn")
	if strings.Contains(compHvDn, "prov-OpenStack") {
		cont.indexMutex.Lock()
		systemId := cont.openStackSystemId
		cont.indexMutex.Unlock()
		if systemId == "" {
			systemId = cont.setOpenStackSystemId()
		}
		if systemId == "" {
			cont.log.Error("Failed  to get OpenStack system id")
			return deviceClusterUpdate
		}
		prefix := fmt.Sprintf("comp/prov-OpenStack/ctrlr-[%s]-%s", systemId, systemId)
		if strings.Contains(compHvDn, prefix) {
			host := obj.GetAttrStr("hostName")
			dn := obj.GetDn()
			fabricPathDn := obj.GetAttrStr("fabricPathDn")
			if strings.TrimSpace(host) == "" || strings.TrimSpace(dn) == "" || !hasFabricPath(fabricPathDn) {
				cont.log.Warn("Skipping incomplete OpenStack opflexODev: ", dn)
				return false
			}
			cont.log.Info("Received notification for OpenStack opflexODev update, hostName: ",
				host, " dn: ", dn)
			cont.indexMutex.Lock()
			opflexOdevInfo, ok := cont.openStackFabricPathDnMap[host]
			if ok {
				opflexOdevInfo.opflexODevDn[dn] = struct{}{}
			} else {
				opflexOdevInfo = openstackOpflexOdevInfo{
					opflexODevDn: map[string]struct{}{dn: {}},
					fabricPathDn: fabricPathDn,
				}
				deviceClusterUpdate = true
			}
			cont.openStackFabricPathDnMap[host] = opflexOdevInfo
			cont.indexMutex.Unlock()
		}
	}
	return deviceClusterUpdate
}

func (cont *AciController) infraRtAttEntPDeleted(dn string) {
	// dn format : uni/infra/attentp-k8s-scale-esxi-aaep/rtattEntP-[uni/infra/funcprof/accbundle-esxi1-vpc-ipg]
	cont.log.Info("Processing delete of infraRtAttEntP: ", dn)

	// extract uni/infra/funcprof/accbundle-esxi1-vpc-ipg
	re := regexp.MustCompile(`\[(.*?)\]`)
	matches := re.FindStringSubmatch(dn)

	if len(matches) < 2 {
		cont.log.Error("Failed to extract ipg from dn : ", dn)
		return
	}
	tdn := matches[1]

	cont.indexMutex.Lock()
	_, ok := cont.hostFabricPathDnMap[tdn]
	if ok {
		delete(cont.hostFabricPathDnMap, tdn)
		cont.log.Info("Deleted ipg : ", tdn)
	}
	cont.indexMutex.Unlock()

	if ok {
		cont.updateDeviceCluster()
	}
}

func (cont *AciController) vpcIfDeleted(dn string) {
	var deleted bool
	cont.indexMutex.Lock()
	for tDn, hostInfo := range cont.hostFabricPathDnMap {
		if _, present := hostInfo.vpcIfDn[dn]; present {
			cont.log.Info("Deleting vpcIf, dn :", dn)
			delete(hostInfo.vpcIfDn, dn)
			if len(hostInfo.vpcIfDn) == 0 {
				cont.log.Infof("Removing fabricPathDn(%s) of ipg : %s ", hostInfo.fabricPathDn, hostInfo.host)
				hostInfo.fabricPathDn = ""
				deleted = true
			}
			cont.hostFabricPathDnMap[tDn] = hostInfo
		}
	}
	cont.indexMutex.Unlock()
	if deleted {
		cont.updateDeviceCluster()
	}
}

func (cont *AciController) vpcIfChanged(obj apicapi.ApicObject) {
	if cont.updateHostFabricPathDnMap(obj) {
		cont.updateDeviceCluster()
	}
}

func (cont *AciController) updateHostFabricPathDnMap(obj apicapi.ApicObject) bool {
	var accBndlGrpDn, fabricPathDn, dn string
	for _, body := range obj {
		var ok bool
		accBndlGrpDn, ok = body.Attributes["accBndlGrpDn"].(string)
		if !ok || (ok && accBndlGrpDn == "") {
			cont.log.Error("accBndlGrpDn missing/empty in vpcIf")
			return false
		}
		fabricPathDn, ok = body.Attributes["fabricPathDn"].(string)
		if !ok || !hasFabricPath(fabricPathDn) {
			cont.log.Error("fabricPathDn missing/empty in vpcIf")
			return false
		}
		dn, ok = body.Attributes["dn"].(string)
		if !ok || strings.TrimSpace(dn) == "" {
			cont.log.Error("dn missing/empty in vpcIf")
			return false
		}
	}
	var updated bool
	cont.indexMutex.Lock()
	// If accBndlGrpDn exists in hostFabricPathDnMap, the vpcIf belongs to the cluster AEP
	hostInfo, exists := cont.hostFabricPathDnMap[accBndlGrpDn]
	if exists {
		if _, present := hostInfo.vpcIfDn[dn]; !present {
			hostInfo.vpcIfDn[dn] = struct{}{}
			cont.log.Infof("vpcIf processing, dn : %s, accBndlGrpDn: %s", dn, accBndlGrpDn)
		}
		if hostInfo.fabricPathDn != fabricPathDn {
			hostInfo.fabricPathDn = fabricPathDn
			cont.log.Info("Updated fabricPathDn of ipg :", hostInfo.host, " to: ", hostInfo.fabricPathDn)
			updated = true
		}
		cont.hostFabricPathDnMap[accBndlGrpDn] = hostInfo
	}
	cont.indexMutex.Unlock()
	return updated
}

func (cont *AciController) infraRtAttEntPChanged(obj apicapi.ApicObject) {
	var tdn string
	for _, body := range obj {
		var ok bool
		tdn, ok = body.Attributes["tDn"].(string)
		if !ok || (ok && tdn == "") {
			cont.log.Error("tDn missing/empty in infraRtAttEntP")
			return
		}
	}
	var updated bool
	cont.log.Info("infraRtAttEntP updated, tDn : ", tdn)

	// tdn format for vpc : /uni/infra/funcprof/accbundle-esxi1-vpc-ipg
	// tdn format for single leaf : /uni/infra/funcprof/accportgrp-IPG_CLIENT_SIM

	// Ignore processing of single leaf
	if !strings.Contains(tdn, "/accbundle-") {
		cont.log.Info("Skipping processing of infraRtAttEntP update, not applicable for non-VPC configuration: ", tdn)
		return
	}

	// extract esxi1-vpc-ipg
	parts := strings.Split(tdn, "/")
	lastPart := parts[len(parts)-1]
	host := strings.TrimPrefix(lastPart, "accbundle-")

	// adding entry for ipg in hostFabricPathDnMap
	cont.indexMutex.Lock()
	_, exists := cont.hostFabricPathDnMap[tdn]
	if !exists {
		var hostInfo hostFabricInfo
		hostInfo.host = host
		hostInfo.vpcIfDn = make(map[string]struct{})
		cont.hostFabricPathDnMap[tdn] = hostInfo
	}
	cont.indexMutex.Unlock()

	accBndlGrpFilter := fmt.Sprintf(`query-target-filter=and(eq(vpcIf.accBndlGrpDn,"%s"))`, tdn)
	url := fmt.Sprintf("/api/class/vpcIf.json?%s", accBndlGrpFilter)
	apicresp, err := cont.apicConn.GetApicResponse(url)
	if err != nil {
		cont.log.Error("Failed to get APIC response, err: ", err.Error())
		return
	}

	for _, obj := range apicresp.Imdata {
		if cont.updateHostFabricPathDnMap(obj) && !updated {
			updated = true
		}
	}

	if updated {
		cont.updateDeviceCluster()
	}
	return
}

func (cont *AciController) opflexDeviceChanged(obj apicapi.ApicObject) {
	devType := obj.GetAttrStr("devType")
	domName := obj.GetAttrStr("domName")
	ctrlrName := obj.GetAttrStr("ctrlrName")

	if !cont.config.DisableServiceVlanPreprovisioning && strings.Contains(cont.config.Flavor, "openstack") {
		if cont.openStackOpflexOdevUpdate(obj) {
			cont.log.Info("OpenStack opflexODev for ", obj.GetAttrStr("hostName"), " is added")
			cont.updateDeviceCluster()
		}
	}
	if (devType == cont.env.OpFlexDeviceType()) && (domName == cont.config.AciVmmDomain) && (ctrlrName == cont.config.AciVmmController) {
		cont.fabricPathLogger(obj.GetAttrStr("hostName"), obj).Debug("Processing opflex device update")
		if obj.GetAttrStr("state") == "disconnected" {
			cont.fabricPathLogger(obj.GetAttrStr("hostName"), obj).Debug("Opflex device disconnected")
			cont.indexMutex.Lock()
			for node, devices := range cont.nodeOpflexDevice {
				if node == obj.GetAttrStr("hostName") {
					for _, device := range devices {
						if device.GetDn() == obj.GetDn() {
							device.SetAttr("state", "disconnected")
							cont.fabricPathLogger(device.GetAttrStr("hostName"), device).Debug("Opflex device cache updated for disconnected node")
						}
					}
					cont.log.Info("Opflex device list for node ", obj.GetAttrStr("hostName"), ": ", devices)
					break
				}
			}
			cont.indexMutex.Unlock()
			cont.updateDeviceCluster()
			return
		}
		var nodeUpdates []string

		cont.indexMutex.Lock()
		nodefound := false
		for node, devices := range cont.nodeOpflexDevice {
			found := false

			if node == obj.GetAttrStr("hostName") {
				nodefound = true
			}

			for i, device := range devices {
				if device.GetDn() != obj.GetDn() {
					continue
				}
				found = true

				if obj.GetAttrStr("hostName") != node {
					cont.fabricPathLogger(node, device).
						Debug("Moving opflex device from node")

					devices = append(devices[:i], devices[i+1:]...)
					cont.nodeOpflexDevice[node] = devices
					nodeUpdates = append(nodeUpdates, node)
					break
				} else if (device.GetAttrStr("mac") != obj.GetAttrStr("mac")) ||
					(device.GetAttrStr("fabricPathDn") != obj.GetAttrStr("fabricPathDn")) ||
					(device.GetAttrStr("state") != obj.GetAttrStr("state")) {
					cont.fabricPathLogger(node, obj).
						Debug("Updating opflex device")

					devices = append(append(devices[:i], devices[i+1:]...), obj)
					cont.nodeOpflexDevice[node] = devices
					nodeUpdates = append(nodeUpdates, node)
					break
				}
			}
			if !found && obj.GetAttrStr("hostName") == node {
				cont.fabricPathLogger(node, obj).
					Debug("Appending opflex device")

				devices = append(devices, obj)
				cont.nodeOpflexDevice[node] = devices
				nodeUpdates = append(nodeUpdates, node)
			}
		}
		if !nodefound {
			node := obj.GetAttrStr("hostName")
			cont.fabricPathLogger(node, obj).Debug("Adding opflex device")
			cont.nodeOpflexDevice[node] = apicapi.ApicSlice{obj}
			nodeUpdates = append(nodeUpdates, node)
		}
		cont.log.Info("Opflex device list for node ", obj.GetAttrStr("hostName"), ": ", cont.nodeOpflexDevice[obj.GetAttrStr("hostName")])
		cont.indexMutex.Unlock()

		for _, node := range nodeUpdates {
			cont.env.NodeServiceChanged(node)
			cont.erspanSyncOpflexDev()
		}
		cont.updateDeviceCluster()
	}
}

func (cont *AciController) postOpflexDeviceDelete(nodes []string) {
	cont.updateDeviceCluster()
	for _, node := range nodes {
		cont.env.NodeServiceChanged(node)
		cont.erspanSyncOpflexDev()
	}
}

func (cont *AciController) opflexDeviceDeleted(dn string) {
	var nodeUpdates []string
	var dnFound bool //to check if the dn belongs to this cluster
	cont.log.Info("Processing opflex device delete notification of ", dn)
	cont.indexMutex.Lock()
	for node, devices := range cont.nodeOpflexDevice {
		for i, device := range devices {
			if device.GetDn() != dn {
				continue
			}
			dnFound = true
			cont.fabricPathLogger(node, device).
				Debug("Deleting opflex device path")
			devices = append(devices[:i], devices[i+1:]...)
			cont.nodeOpflexDevice[node] = devices
			cont.log.Info("Deleted opflex device of node ", node, ": ", dn)
			nodeUpdates = append(nodeUpdates, node)
			break
		}
		if len(devices) == 0 {
			delete(cont.nodeOpflexDevice, node)
		}
	}

	// For clusters other than OpenShift On OpenStack,
	// openStackFabricPathDnMap will be empty
	for host, opflexOdevInfo := range cont.openStackFabricPathDnMap {
		if _, ok := opflexOdevInfo.opflexODevDn[dn]; ok {
			cont.log.Info("Received OpenStack opflexODev delete notification for ", dn)
			delete(opflexOdevInfo.opflexODevDn, dn)
			if len(opflexOdevInfo.opflexODevDn) < 1 {
				delete(cont.openStackFabricPathDnMap, host)
				cont.log.Info("OpenStack opflexODev of host ", host, " is deleted from cache")
				dnFound = true
			} else {
				cont.openStackFabricPathDnMap[host] = opflexOdevInfo
			}
			break
		}
	}
	cont.indexMutex.Unlock()

	if dnFound {
		cont.postOpflexDeviceDelete(nodeUpdates)
	}
}

func (cont *AciController) writeApicSvc(key string, service *v1.Service) {
	if cont.isCNOEnabled() {
		return
	}
	aobj := apicapi.NewVmmInjectedSvc(cont.vmmDomainProvider(),
		cont.config.AciVmmDomain, cont.config.AciVmmController,
		service.Namespace, service.Name)
	aobjDn := aobj.GetDn()
	aobj.SetAttr("guid", string(service.UID))

	svcns := service.ObjectMeta.Namespace
	_, exists, err := cont.namespaceIndexer.GetByKey(svcns)
	if err != nil {
		cont.log.Error("Failed to lookup ns : ", svcns, " ", err)
		return
	}
	if !exists {
		cont.log.Debug("Namespace of service ", service.ObjectMeta.Name, ": ", svcns, " doesn't exist, hence not sending an update to the APIC")
		return
	}

	if !cont.serviceEndPoints.SetServiceApicObject(aobj, service) {
		return
	}
	var setApicSvcDnsName bool
	if len(cont.config.ApicHosts) != 0 && apicapi.ApicVersion >= "5.1" {
		setApicSvcDnsName = true
	}
	// APIC model only allows one of these
	for _, ingress := range service.Status.LoadBalancer.Ingress {
		if ingress.IP != "" && ingress.IP != "0.0.0.0" {
			aobj.SetAttr("lbIp", ingress.IP)
		} else if ingress.Hostname != "" {
			ipList, err := net.LookupHost(ingress.Hostname)
			if err == nil && len(ipList) > 0 {
				aobj.SetAttr("lbIp", ipList[0])
			} else {
				cont.log.Errorf("Lookup: err: %v, ipList: %+v", err, ipList)
			}
		}
		break
	}
	if service.Spec.ClusterIP != "" && service.Spec.ClusterIP != "None" {
		aobj.SetAttr("clusterIp", service.Spec.ClusterIP)
	}

	var t string
	switch service.Spec.Type {
	case v1.ServiceTypeClusterIP:
		t = "clusterIp"
	case v1.ServiceTypeNodePort:
		t = "nodePort"
	case v1.ServiceTypeLoadBalancer:
		t = "loadBalancer"
	case v1.ServiceTypeExternalName:
		t = "externalName"
	}
	if t != "" {
		aobj.SetAttr("type", t)
	}

	if setApicSvcDnsName || cont.config.Flavor == "k8s-overlay" {
		dnsName := fmt.Sprintf("%s.%s.svc.cluster.local", service.Name, service.Namespace)

		for _, ingress := range service.Status.LoadBalancer.Ingress {
			if ingress.Hostname != "" {
				aobj.SetAttr("dnsName", ingress.Hostname)
			} else if ingress.IP != "" && ingress.IP != "0.0.0.0" {
				aobj.SetAttr("dnsName", dnsName)
			}
		}
		if t == "clusterIp" || t == "nodePort" || t == "externalName" {
			aobj.SetAttr("dnsName", dnsName)
		}
	}
	for _, port := range service.Spec.Ports {
		proto := getProtocolStr(port.Protocol)
		p := apicapi.NewVmmInjectedSvcPort(aobjDn,
			strconv.Itoa(int(port.Port)), proto, port.TargetPort.String())
		p.SetAttr("nodePort", strconv.Itoa(int(port.NodePort)))
		aobj.AddChild(p)
	}
	if cont.config.EnableVmmInjectedLabels && service.ObjectMeta.Labels != nil && apicapi.ApicVersion >= "5.2" {
		for key, val := range service.ObjectMeta.Labels {
			newLabelKey := cont.aciNameForKey("label", key)
			label := apicapi.NewVmmInjectedLabel(aobj.GetDn(),
				newLabelKey, val)
			aobj.AddChild(label)
		}
	}
	name := cont.aciNameForKey("service-vmm", key)
	cont.log.Debug("Write Service Object: ", aobj)
	cont.apicConn.WriteApicObjects(name, apicapi.ApicSlice{aobj})
	cont.log.Debugf("svcObject: %+v", aobj)
}

func removeAllConditions(conditions []metav1.Condition, conditionType string) []metav1.Condition {
	i := 0
	for _, cond := range conditions {
		if cond.Type != conditionType {
			conditions[i] = cond
		}
	}
	return conditions[:i]
}

func (cont *AciController) updateServiceCondition(service *v1.Service, success bool, reason string, message string) bool {
	conditionType := "LbIpamAllocation"

	var condition metav1.Condition
	if success {
		condition.Status = metav1.ConditionTrue
	} else {
		condition.Status = metav1.ConditionFalse
		condition.Message = message
	}
	condition.Type = conditionType
	condition.Reason = reason
	condition.LastTransitionTime = metav1.Time{time.Now()}
	for _, cond := range service.Status.Conditions {
		if cond.Type == conditionType &&
			cond.Status == condition.Status &&
			cond.Message == condition.Message &&
			cond.Reason == condition.Reason {
			return false
		}
	}

	service.Status.Conditions = removeAllConditions(service.Status.Conditions, conditionType)
	service.Status.Conditions = append(service.Status.Conditions, condition)
	return true
}

func (cont *AciController) validateRequestedIps(lbIpList []string) (net.IP, net.IP, bool) {
	var ipv4, ipv6 net.IP
	for _, lbIp := range lbIpList {
		ip := net.ParseIP(lbIp)
		if ip != nil {
			if ip.To4() != nil {
				if ipv4.Equal(net.IP{}) {
					ipv4 = ip
				} else {
					cont.log.Error("Annotation should have only one ipv4")
					return ipv4, ipv6, false
				}
			} else if ip.To16() != nil {
				if ipv6.Equal(net.IP{}) {
					ipv6 = ip
				} else {
					cont.log.Error("Annotation should have only one ipv6")
					return ipv4, ipv6, false
				}
			}
		}
	}
	return ipv4, ipv6, true
}

func (cont *AciController) returnUnusedStaticIngressIps(staticIngressIps, requestedIps []net.IP) {
	for _, staticIp := range staticIngressIps {
		found := false
		for _, reqIp := range requestedIps {
			if reqIp.Equal(staticIp) {
				found = true
			}
		}
		if !found {
			returnIps(cont.staticServiceIps, []net.IP{staticIp})
		}
	}
}

func (cont *AciController) allocateServiceIps(servicekey string,
	service *v1.Service) bool {
	logger := serviceLogger(cont.log, service)
	cont.indexMutex.Lock()
	meta, ok := cont.serviceMetaCache[servicekey]
	if !ok {
		meta = &serviceMeta{}
		cont.serviceMetaCache[servicekey] = meta

		// Read any existing IPs and attempt to allocate them to the pod
		for _, ingress := range service.Status.LoadBalancer.Ingress {
			ip := net.ParseIP(ingress.IP)
			if ip == nil {
				continue
			}
			if ip.To4() != nil {
				if cont.serviceIps.GetV4IpCache()[0].RemoveIp(ip) {
					meta.ingressIps = append(meta.ingressIps, ip)
				} else if cont.staticServiceIps.V4.RemoveIp(ip) {
					meta.staticIngressIps = append(meta.staticIngressIps, ip)
				}
			} else if ip.To16() != nil {
				if cont.serviceIps.GetV6IpCache()[0].RemoveIp(ip) {
					meta.ingressIps = append(meta.ingressIps, ip)
				} else if cont.staticServiceIps.V6.RemoveIp(ip) {
					meta.staticIngressIps = append(meta.staticIngressIps, ip)
				}
			}
		}
	}

	if !cont.serviceSyncEnabled {
		cont.indexMutex.Unlock()
		return false
	}

	var requestedIps []net.IP
	// try to give the requested load balancer IP to the pod
	lbIps, ok := service.ObjectMeta.Annotations[metadata.LbIpAnnotation]
	if ok {
		lbIpList := strings.Split(lbIps, ",")
		ipv4, ipv6, valid := cont.validateRequestedIps(lbIpList)
		if valid {
			if ipv4 != nil {
				requestedIps = append(requestedIps, ipv4)
			}
			if ipv6 != nil {
				requestedIps = append(requestedIps, ipv6)
			}
		} else {
			cont.returnServiceIps(meta.ingressIps)
			cont.log.Error("Invalid LB IP annotation for service ", servicekey)
			condUpdated := cont.updateServiceCondition(service, false, "InvalidAnnotation", "Invalid Loadbalancer IP annotation")
			if condUpdated {
				_, err := cont.updateServiceStatus(service)
				if err != nil {
					logger.Error("Failed to update service status : ", err)
					cont.indexMutex.Unlock()
					return true
				}
			}
			cont.indexMutex.Unlock()
			return false
		}
	} else {
		requestedIp := net.ParseIP(service.Spec.LoadBalancerIP)
		if requestedIp != nil {
			requestedIps = append(requestedIps, requestedIp)
		}
	}
	if len(requestedIps) > 0 {
		meta.requestedIps = []net.IP{}
		for _, requestedIp := range requestedIps {
			hasRequestedIp := false
			for _, ip := range meta.staticIngressIps {
				if reflect.DeepEqual(requestedIp, ip) {
					hasRequestedIp = true
				}
			}
			if !hasRequestedIp {
				if requestedIp.To4() != nil &&
					cont.staticServiceIps.V4.RemoveIp(requestedIp) {
					hasRequestedIp = true
				} else if requestedIp.To16() != nil &&
					cont.staticServiceIps.V6.RemoveIp(requestedIp) {
					hasRequestedIp = true
				}
			}
			if hasRequestedIp {
				meta.requestedIps = append(meta.requestedIps, requestedIp)
			}
		}
		cont.returnUnusedStaticIngressIps(meta.staticIngressIps, meta.requestedIps)
		meta.staticIngressIps = meta.requestedIps
		cont.returnServiceIps(meta.ingressIps)
		meta.ingressIps = nil
		// If no requested ips are allocatable
		if len(meta.requestedIps) < 1 {
			logger.Error("No Requested Ip addresses available for service ", servicekey)
			condUpdated := cont.updateServiceCondition(service, false, "RequestedIpsNotAllocatable", "The requested ips for loadbalancer service are not available or not in extern static range")
			if condUpdated {
				_, err := cont.updateServiceStatus(service)
				if err != nil {
					cont.indexMutex.Unlock()
					logger.Error("Failed to update service status: ", err)
					return true
				}
			}
			cont.indexMutex.Unlock()
			return false
		}
	} else if len(meta.requestedIps) > 0 {
		meta.requestedIps = nil
		returnIps(cont.staticServiceIps, meta.staticIngressIps)
		meta.staticIngressIps = nil
	}
	ingressIps := make([]net.IP, 0)
	ingressIps = append(ingressIps, meta.ingressIps...)
	ingressIps = append(ingressIps, meta.staticIngressIps...)

	var ipv4, ipv6 net.IP
	for _, ip := range ingressIps {
		if ip.To4() != nil {
			ipv4 = ip
		} else if ip.To16() != nil {
			ipv6 = ip
		}
	}
	var clusterIPv4, clusterIPv6 net.IP
	clusterIPs := append([]string{service.Spec.ClusterIP}, service.Spec.ClusterIPs...)
	for _, ipStr := range clusterIPs {
		ip := net.ParseIP(ipStr)
		if ip == nil {
			continue
		}
		if ip.To4() != nil && clusterIPv4 == nil {
			clusterIPv4 = ip
		} else if ip.To16() != nil && strings.Contains(ip.String(), ":") && clusterIPv6 == nil {
			clusterIPv6 = ip
		}
	}
	if clusterIPv4 != nil && ipv4 == nil {
		if len(requestedIps) < 1 {
			ipv4, _ = cont.serviceIps.AllocateIp(true)
			if ipv4 != nil {
				ingressIps = append(ingressIps, ipv4)
			}
		}
	} else if clusterIPv4 == nil && ipv4 != nil {
		cont.removeIpFromIngressIPList(&ingressIps, ipv4)
	}

	if clusterIPv6 != nil && ipv6 == nil {
		if len(requestedIps) < 1 {
			ipv6, _ = cont.serviceIps.AllocateIp(false)
			if ipv6 != nil {
				ingressIps = append(ingressIps, ipv6)
			}
		}
	} else if clusterIPv6 == nil && ipv6 != nil {
		cont.removeIpFromIngressIPList(&ingressIps, ipv6)
	}

	if len(requestedIps) < 1 {
		meta.ingressIps = ingressIps
	}
	if ipv4 == nil && ipv6 == nil {
		logger.Error("No IP addresses available for service")
		cont.indexMutex.Unlock()
		return true
	}
	cont.indexMutex.Unlock()
	var newIngress []v1.LoadBalancerIngress
	for _, ip := range meta.ingressIps {
		newIngress = append(newIngress, v1.LoadBalancerIngress{IP: ip.String()})
	}
	for _, ip := range meta.staticIngressIps {
		newIngress = append(newIngress, v1.LoadBalancerIngress{IP: ip.String()})
	}

	ipUpdated := false
	if !reflect.DeepEqual(newIngress, service.Status.LoadBalancer.Ingress) {
		service.Status.LoadBalancer.Ingress = newIngress

		logger.WithFields(logrus.Fields{
			"status": service.Status.LoadBalancer.Ingress,
		}).Info("Updating service load balancer status")

		ipUpdated = true
	}

	success := true
	reason := "Success"
	message := ""
	if len(requestedIps) > 0 && len(requestedIps) != len(meta.staticIngressIps) {
		success = false
		reason = "OneIpNotAllocatable"
		message = "One of the requested Ips is not allocatable"
	}
	condUpdated := cont.updateServiceCondition(service, success, reason, message)
	if ipUpdated || condUpdated {
		_, err := cont.updateServiceStatus(service)
		if err != nil {
			logger.Error("Failed to update service status: ", err)
			return true
		}
	}
	return false
}

func (cont *AciController) handleServiceDelete(servicekey string) bool {
	if cont.isCNOEnabled() {
		return false
	}
	cont.clearLbService(servicekey)
	cont.apicConn.ClearApicObjects(cont.aciNameForKey("service-vmm",
		servicekey))
	return false
}

func (cont *AciController) handleServiceUpdate(service *v1.Service) bool {
	servicekey, err := cache.MetaNamespaceKeyFunc(service)
	if err != nil {
		serviceLogger(cont.log, service).
			Error("Could not create service key: ", err)
		return false
	}
	if cont.isCNOEnabled() {
		return false
	}
	var requeue bool
	isLoadBalancer := service.Spec.Type == v1.ServiceTypeLoadBalancer
	if isLoadBalancer {
		if *cont.config.AllocateServiceIps {
			// Take a deep copy so as not to directly update the informer cache object.
			// Preserves the old status in the informer cache for the watch update.
			service = service.DeepCopy()
			requeue = cont.allocateServiceIps(servicekey, service)
		}
		// Check if any existing SNAT policy (with no explicit SnatIp)
		// matches this service. This handles the case where the SNAT
		// policy was created before the service existed.
		cont.indexMutex.Lock()
		delete(cont.snatServices, servicekey)
		for _, policy := range cont.snatPolicyCache {
			if len(policy.SnatIp) == 0 {
				if len(policy.Selector.Namespace) == 0 ||
					policy.Selector.Namespace == service.ObjectMeta.Namespace {
					selector := labels.SelectorFromSet(labels.Set(policy.Selector.Labels))
					if selector.Matches(labels.Set(service.ObjectMeta.Labels)) {
						cont.snatServices[servicekey] = true
						break
					}
				}
			}
		}
		cont.indexMutex.Unlock()
		cont.queueNodeInfoForServiceBackedPolicies(service.Namespace)
		if cont.serviceSyncEnabled {
			err = cont.updateServiceDeviceInstance(servicekey, service)
			if err != nil {
				serviceLogger(cont.log, service).
					Error("Failed to update service device Instance: ", err)
				return true
			}
		}
	} else {
		cont.clearLbService(servicekey)
	}
	cont.writeApicSvc(servicekey, service)
	return requeue
}

func (cont *AciController) clearLbService(servicekey string) {
	cont.indexMutex.Lock()
	if meta, ok := cont.serviceMetaCache[servicekey]; ok {
		cont.returnServiceIps(meta.ingressIps)
		returnIps(cont.staticServiceIps, meta.staticIngressIps)
		delete(cont.serviceMetaCache, servicekey)
	}
	delete(cont.snatServices, servicekey)
	cont.indexMutex.Unlock()
	if namespace, _, err := cache.SplitMetaNamespaceKey(servicekey); err == nil {
		cont.queueNodeInfoForServiceBackedPolicies(namespace)
	}
	cont.apicConn.ClearApicObjects(cont.aciNameForKey("svc", servicekey))
}

func (cont *AciController) queueNodeInfoForServiceBackedPolicies(namespace string) {
	nodeInfoKeys := make(map[string]bool)
	cont.indexMutex.Lock()
	for name, policy := range cont.snatPolicyCache {
		if len(policy.SnatIp) == 0 &&
			(policy.Selector.Namespace == "" || policy.Selector.Namespace == namespace) {
			cont.getNodeInfoKeys(name, nodeInfoKeys)
		}
	}
	cont.indexMutex.Unlock()
	for key := range nodeInfoKeys {
		cont.queueNodeInfoUpdateByKey(key)
	}
}

func normalizedServiceProtocol(protocol *v1.Protocol) v1.Protocol {
	if protocol == nil || *protocol == "" {
		return v1.ProtocolTCP
	}
	return *protocol
}

func servicePolicyTargetPort(port v1.ServicePort) intstr.IntOrString {
	if port.TargetPort.Type == intstr.Int && port.TargetPort.IntValue() == 0 {
		return intstr.FromInt32(port.Port)
	}
	return port.TargetPort
}

func recordServicePolicyNumericTarget(targetKeys map[string]struct{}, protocol v1.Protocol, target intstr.IntOrString) {
	if target.Type == intstr.Int && target.IntVal > 0 {
		targetKeys[string(protocol)+"-num-"+strconv.Itoa(int(target.IntVal))] = struct{}{}
	}
}

func servicePolicyFrontendIPs(service *v1.Service) map[string]bool {
	ips := make(map[string]bool)
	clusterIPs := service.Spec.ClusterIPs
	if len(clusterIPs) == 0 {
		clusterIPs = []string{service.Spec.ClusterIP}
	}
	for _, ip := range clusterIPs {
		if parsed := net.ParseIP(ip); parsed != nil {
			ips[parsed.String()] = true
		}
	}
	for _, ingress := range service.Status.LoadBalancer.Ingress {
		if ip := net.ParseIP(ingress.IP); ip != nil {
			ips[ip.String()] = true
		}
	}
	return ips
}

func servicePolicyDeclaredTargets(service *v1.Service) (map[string]struct{}, bool) {
	if service == nil {
		return nil, false
	}
	targetKeys := make(map[string]struct{})
	hasNamedTarget := false
	for _, port := range service.Spec.Ports {
		target := servicePolicyTargetPort(port)
		hasNamedTarget = hasNamedTarget || target.Type == intstr.String
		recordServicePolicyNumericTarget(targetKeys, normalizedServiceProtocol(&port.Protocol), target)
	}
	return targetKeys, hasNamedTarget
}

func (cont *AciController) addServicePolicyDeclarations(serviceKey string, service *v1.Service) {
	if cont.isCNOEnabled() || cont.config.DisableHppRendering {
		return
	}
	targetKeys, hasNamedTarget := servicePolicyDeclaredTargets(service)
	cont.indexMutex.Lock()
	cont.updateServicePolicyTargetsLocked(serviceKey, nil, targetKeys, hasNamedTarget)
	cont.indexMutex.Unlock()
}

func (cont *AciController) deleteServicePolicyDeclarations(serviceKey string, service *v1.Service) {
	if cont.isCNOEnabled() || cont.config.DisableHppRendering {
		return
	}
	targetKeys, _ := servicePolicyDeclaredTargets(service)
	cont.indexMutex.Lock()
	if service == nil {
		// A delete tombstone can carry an older Service than we indexed.
		for targetKey, sourcesByService := range cont.targetPortIndex {
			if sourcesByService[serviceKey]&targetPortFromService != 0 {
				cont.removeServicePolicyTargetLocked(serviceKey, targetKey, targetPortFromService)
			}
		}
	}
	cont.updateServicePolicyTargetsLocked(serviceKey, targetKeys, nil, false)
	cont.indexMutex.Unlock()
}

type servicePortChanges struct {
	notifyConsumers bool
	discoverByPort  bool
	discoverPeers   bool
}

// updateServicePolicyPorts applies the target delta and reports how a port
// change should notify policies.
func (cont *AciController) updateServicePolicyPorts(serviceKey string, oldPorts, newPorts []v1.ServicePort) servicePortChanges {
	if cont.isCNOEnabled() || cont.config.DisableHppRendering {
		return servicePortChanges{}
	}

	type portValues struct {
		target   intstr.IntOrString
		frontend int32
	}
	oldPortValues := make(map[portNameProtocol]portValues, len(oldPorts))
	oldTargetKeys := make(map[string]struct{})
	for _, port := range oldPorts {
		key := portNameProtocol{port.Name, normalizedServiceProtocol(&port.Protocol)}
		target := servicePolicyTargetPort(port)
		oldPortValues[key] = portValues{target, port.Port}
		recordServicePolicyNumericTarget(oldTargetKeys, key.protocol, target)
	}

	portCountChanged := len(oldPorts) != len(newPorts)
	// Removing a port can leave an existing permit to withdraw.
	change := servicePortChanges{notifyConsumers: portCountChanged}
	newTargetKeys := make(map[string]struct{})
	hasNamedTarget := false
	for _, port := range newPorts {
		key := portNameProtocol{port.Name, normalizedServiceProtocol(&port.Protocol)}
		target := servicePolicyTargetPort(port)
		oldPort, exists := oldPortValues[key]
		// Peer checks join Service and slice ports by name and protocol, then
		// use the backend number from the slice. A slice event can trigger a
		// render before the Service cache has the new port. Discover peers
		// when the Service completes the match. A target-only edit preserves
		// the pair, so the slice event can drive that render.
		change.discoverPeers = change.discoverPeers || !exists
		// Port-only policies can gain a first permit from a numeric Service
		// declaration when that port has no published slice backends.
		change.discoverByPort = change.discoverByPort || !exists || oldPort.target != target
		// Existing permits must follow changes to the frontend port number.
		change.notifyConsumers = change.notifyConsumers || (exists && oldPort.frontend != port.Port)
		// Range lookup scans Services with named targets when slices resolve
		// to different numbers. Numeric declarations supply index keys directly.
		hasNamedTarget = hasNamedTarget || target.Type == intstr.String
		recordServicePolicyNumericTarget(newTargetKeys, key.protocol, target)
	}
	// A target edit can invalidate a prior permit as well as create one.
	change.notifyConsumers = change.notifyConsumers || change.discoverByPort
	if portCountChanged || change.discoverByPort {
		cont.indexMutex.Lock()
		cont.updateServicePolicyTargetsLocked(serviceKey, oldTargetKeys, newTargetKeys, hasNamedTarget)
		cont.indexMutex.Unlock()
	}
	return change
}

func (cont *AciController) queueServicePolicyChange(servicekey string, discoverByPort, discoverPeers bool) {
	if cont.isCNOEnabled() || cont.config.DisableHppRendering {
		return
	}
	change := servicePolicyChange{serviceKey: servicekey}
	if discoverPeers {
		cont.indexMutex.Lock()
		change = cont.servicePolicyChangeLocked(servicekey, "")
		cont.indexMutex.Unlock()
	}
	cont.queueServicePolicyConsumers([]servicePolicyChange{change}, discoverByPort)
}

type slicePolicyTarget struct {
	protocol    v1.Protocol
	number      int
	podPortName string
}

func (target slicePolicyTarget) indexKey() string {
	if target.number != 0 {
		return string(target.protocol) + "-num-" + strconv.Itoa(target.number)
	}
	return string(target.protocol) + "-name-" + target.podPortName
}

func allSlicesResolveToPort(resolvedPortBySlice map[string]int, resolvedPortNumber int) bool {
	for _, backend := range resolvedPortBySlice {
		if backend != resolvedPortNumber {
			return false
		}
	}
	return len(resolvedPortBySlice) != 0
}

func countContributingSlices(sliceKeysByPortNumber map[int]map[string]bool) int {
	contributingSliceCount := 0
	for _, sliceKeys := range sliceKeysByPortNumber {
		contributingSliceCount += len(sliceKeys)
	}
	return contributingSliceCount
}

// slicePolicyUniformPortNumbers derives both numeric targets from the unchanged
// slices in one pass. Zero means the port has no uniform backend number.
func slicePolicyUniformPortNumbers(resolvedPortBySlice map[string]int, sliceKey string, oldResolvedPort, newResolvedPort int) (int, int) {
	otherResolvedPort := 0
	for key, backend := range resolvedPortBySlice {
		if key == sliceKey {
			continue
		}
		if otherResolvedPort != 0 && backend != otherResolvedPort {
			return 0, 0
		}
		otherResolvedPort = backend
	}
	if otherResolvedPort == 0 {
		return oldResolvedPort, newResolvedPort
	}
	oldTarget, newTarget := 0, 0
	if oldResolvedPort == 0 || oldResolvedPort == otherResolvedPort {
		oldTarget = otherResolvedPort
	}
	if newResolvedPort == 0 || newResolvedPort == otherResolvedPort {
		newTarget = otherResolvedPort
	}
	return oldTarget, newTarget
}

// cancelSharedTargetWithdrawals cancels withdrawals for keys still supplied by
// another Service port. Test only keys pending withdrawal.
func cancelSharedTargetWithdrawals(withdrawals map[slicePolicyTarget]struct{}, ports map[portNameProtocol]*namedPortServiceIndexPort) {
	for portKey, indexedPort := range ports {
		if len(withdrawals) == 0 {
			return
		}
		for _, resolvedPortNumber := range indexedPort.resolvedPortBySlice {
			target := slicePolicyTarget{protocol: portKey.protocol, number: resolvedPortNumber}
			if _, pending := withdrawals[target]; pending && allSlicesResolveToPort(indexedPort.resolvedPortBySlice, resolvedPortNumber) {
				delete(withdrawals, target)
			}
			break
		}
		for podPortName, sliceKeysByPortNumber := range indexedPort.sliceKeysByPodPortName {
			target := slicePolicyTarget{protocol: portKey.protocol, podPortName: podPortName}
			if _, pending := withdrawals[target]; pending && countContributingSlices(sliceKeysByPortNumber) == len(indexedPort.resolvedPortBySlice) {
				delete(withdrawals, target)
			}
		}
	}
}

func (cont *AciController) addServicePolicyTargetLocked(serviceKey, targetKey string, source targetPortSources) {
	sourcesByService := cont.targetPortIndex[targetKey]
	if sourcesByService == nil {
		sourcesByService = make(targetSourcesByService)
		cont.targetPortIndex[targetKey] = sourcesByService
	}
	if oldSources := sourcesByService[serviceKey]; oldSources&source == 0 {
		sourcesByService[serviceKey] = oldSources | source
	}
}

func (cont *AciController) removeServicePolicyTargetLocked(serviceKey, targetKey string, source targetPortSources) {
	sourcesByService := cont.targetPortIndex[targetKey]
	// Clear this source's bit while preserving any other source.
	if remainingSources := sourcesByService[serviceKey] &^ source; remainingSources != 0 {
		sourcesByService[serviceKey] = remainingSources
		return
	}
	delete(sourcesByService, serviceKey)
	if len(sourcesByService) == 0 {
		delete(cont.targetPortIndex, targetKey)
	}
}

// updateServicePolicyTargetsLocked applies the Service-wide target membership diff.
// On update, oldTargetKeys describes the keys published by the previous Service callback.
func (cont *AciController) updateServicePolicyTargetsLocked(serviceKey string, oldTargetKeys, newTargetKeys map[string]struct{}, hasNamedTarget bool) {
	for targetKey := range oldTargetKeys {
		if _, remains := newTargetKeys[targetKey]; !remains {
			cont.removeServicePolicyTargetLocked(serviceKey, targetKey, targetPortFromService)
		}
	}
	for targetKey := range newTargetKeys {
		if _, existed := oldTargetKeys[targetKey]; !existed {
			cont.addServicePolicyTargetLocked(serviceKey, targetKey, targetPortFromService)
		}
	}
	if hasNamedTarget {
		cont.namedTargetServices[serviceKey] = true
	} else {
		delete(cont.namedTargetServices, serviceKey)
	}
}

func (cont *AciController) serviceAdded(obj interface{}) {
	service := obj.(*v1.Service)
	servicekey, err := cache.MetaNamespaceKeyFunc(service)
	if err != nil {
		serviceLogger(cont.log, service).
			Error("Could not create service key: ", err)
		return
	}

	cont.addServicePolicyDeclarations(servicekey, service)
	cont.queueServicePolicyChange(servicekey, true, true)

	cont.queueServiceUpdateByKey(servicekey)
}

func (cont *AciController) serviceUpdated(oldSvc, newSvc interface{}) {
	oldservice := oldSvc.(*v1.Service)
	newservice := newSvc.(*v1.Service)
	servicekey, err := cache.MetaNamespaceKeyFunc(newservice)
	if err != nil {
		serviceLogger(cont.log, newservice).
			Error("Could not create service key: ", err)
		return
	}
	replaced := oldservice.UID != newservice.UID
	change := cont.updateServicePolicyPorts(servicekey, oldservice.Spec.Ports, newservice.Spec.Ports)

	// Discover policies that may gain a first permit after Service replacement
	// or ClusterIP allocation. A relist can skip the ExternalName state between
	// a headless Service and one with an allocated ClusterIP.
	oldClusterIP, newClusterIP := oldservice.Spec.ClusterIP, newservice.Spec.ClusterIP
	firstClusterIP := (oldClusterIP == "" || oldClusterIP == v1.ClusterIPNone) &&
		newClusterIP != "" && newClusterIP != v1.ClusterIPNone
	discoverFirstPermit := replaced || firstClusterIP
	if discoverFirstPermit || change.notifyConsumers ||
		!maps.Equal(servicePolicyFrontendIPs(oldservice), servicePolicyFrontendIPs(newservice)) {
		cont.queueServicePolicyChange(servicekey, discoverFirstPermit || change.discoverByPort, discoverFirstPermit || change.discoverPeers)
	}
	cont.queueServiceUpdateByKey(servicekey)
}

func (cont *AciController) serviceDeleted(obj interface{}) {
	service, isService := obj.(*v1.Service)
	_, isTombstone := obj.(cache.DeletedFinalStateUnknown)
	if !isService && !isTombstone {
		cont.log.Errorf("Unexpected object in Service delete: %T", obj)
		return
	}
	servicekey, err := cache.DeletionHandlingMetaNamespaceKeyFunc(obj)
	if err != nil {
		cont.log.WithError(err).Error("Could not create service key")
		return
	}

	cont.deleteServicePolicyDeclarations(servicekey, service)
	cont.queueServicePolicyChange(servicekey, false, false)

	deletedServiceKey := "DELETED_" + servicekey
	cont.queueServiceUpdateByKey(deletedServiceKey)
}

func (cont *AciController) serviceFullSync() {
	cache.ListAll(cont.serviceIndexer, labels.Everything(),
		func(sobj interface{}) {
			cont.queueServiceUpdate(sobj.(*v1.Service))
		})
}

func (cont *AciController) notReadyEndpointPresent(endpointSlice *discovery.EndpointSlice) bool {
	for _, endpoints := range endpointSlice.Endpoints {
		if (endpoints.Conditions.Ready != nil && !*endpoints.Conditions.Ready) &&
			(endpoints.Conditions.Terminating == nil || !*endpoints.Conditions.Terminating) {
			return true
		}
	}
	return false
}

func (cont *AciController) getEndpointSliceEpIps(endpoints *discovery.Endpoint) map[string]bool {
	ips := make(map[string]bool)
	for _, addr := range endpoints.Addresses {
		ips[addr] = true
	}
	return ips
}

func (cont *AciController) processDelayedEpSlices() {
	var processEps []DelayedEpSlice
	cont.indexMutex.Lock()
	for i := 0; i < len(cont.delayedEpSlices); i++ {
		delayedepslice := cont.delayedEpSlices[i]
		if time.Now().After(delayedepslice.DelayedTime) {
			var toprocess DelayedEpSlice
			err := util.DeepCopyObj(&delayedepslice, &toprocess)
			if err != nil {
				cont.log.Error(err)
				continue
			}
			processEps = append(processEps, toprocess)
			cont.delayedEpSlices = append(cont.delayedEpSlices[:i], cont.delayedEpSlices[i+1:]...)
		}
	}

	cont.indexMutex.Unlock()
	for _, epslice := range processEps {
		//ignore the epslice if newly added endpoint is not ready
		if cont.notReadyEndpointPresent(epslice.NewEpSlice) {
			cont.log.Debug("Ignoring the update as the new endpoint is not ready : ", epslice.NewEpSlice)
		} else {
			cont.log.Debug("Processing update of epslice : ", epslice.NewEpSlice)
			cont.doendpointSliceUpdated(epslice.OldEpSlice, epslice.NewEpSlice)
		}
	}
}

func (cont *AciController) queueEndpointSlicePolicy(slice *discovery.EndpointSlice) {
	if cont.isCNOEnabled() || cont.config.DisableHppRendering {
		return
	}
	key, err := cache.MetaNamespaceKeyFunc(slice)
	if err == nil {
		cont.endpointSlicePolicyQueue.Add(key)
	}
}

// podServicePortDeclarations collects Pod port names for matching NetworkPolicy
// ports against the resolved backend ports in an EndpointSlice.
// Kubernetes documents Pod-wide port-name uniqueness. As of v1.37.3, the API
// server still accepts duplicate port names across containers with a warning.
// Keep the first number per name and protocol, searching regular containers
// before init containers.
func podServicePortDeclarations(pod *v1.Pod) map[portNameProtocol]int {
	declaredPodPorts := make(map[portNameProtocol]int)
	add := func(container v1.Container) {
		for _, port := range container.Ports {
			if port.Name == "" {
				continue
			}
			key := portNameProtocol{port.Name, normalizedServiceProtocol(&port.Protocol)}
			if _, exists := declaredPodPorts[key]; !exists {
				declaredPodPorts[key] = int(port.ContainerPort)
			}
		}
	}
	for _, container := range pod.Spec.Containers {
		add(container)
	}
	for _, container := range pod.Spec.InitContainers {
		add(container)
	}
	return declaredPodPorts
}

type endpointSlicePolicyPort struct {
	resolvedPortNumber int
	podPortNames       map[string]bool
}

// podsByIP returns the nonterminal Pods indexed under a canonical IP address.
func (cont *AciController) podsByIP(address string) []interface{} {
	if cont.podIndexer == nil {
		return nil
	}
	pods, err := cont.podIndexer.ByIndex(podIPIndex, address)
	if err != nil {
		cont.log.WithError(err).Error("Could not look up Pods by endpoint IP")
		return nil
	}
	return pods
}

// podForEndpoint requires all canonical endpoint IPs to identify the same Pod.
// Check any supplied TargetRef even for a single match because a slice can
// still list an IP after that address has been assigned to a different Pod.
func (cont *AciController) podForEndpoint(endpointIPs []string, ref *v1.ObjectReference) *v1.Pod {
	var pod *v1.Pod
	for _, address := range endpointIPs {
		matches := cont.podsByIP(address)
		var match *v1.Pod
		switch len(matches) {
		case 0:
			return nil
		case 1:
			match = matches[0].(*v1.Pod)
		default:
			match = referencedHostNetworkPod(matches, ref)
			if match == nil {
				return nil
			}
		}
		if pod == nil {
			pod = match
		} else if pod.UID != match.UID || pod.Namespace != match.Namespace || pod.Name != match.Name {
			return nil
		}
	}
	if pod != nil && ref != nil {
		if (ref.Kind != "" && ref.Kind != "Pod") || (ref.UID != "" && ref.UID != pod.UID) ||
			(ref.Namespace != "" && ref.Namespace != pod.Namespace) || (ref.Name != "" && ref.Name != pod.Name) {
			return nil
		}
	}
	return pod
}

// referencedHostNetworkPod uses TargetRef to distinguish Pods sharing a node IP
// only when every claimant is a host-network Pod.
func referencedHostNetworkPod(matches []interface{}, ref *v1.ObjectReference) *v1.Pod {
	if ref == nil || ref.Kind != "Pod" || ref.Namespace == "" || ref.Name == "" {
		return nil
	}
	var referencedPod *v1.Pod
	for _, obj := range matches {
		pod := obj.(*v1.Pod)
		if !pod.Spec.HostNetwork {
			return nil
		}
		if pod.Namespace == ref.Namespace && pod.Name == ref.Name {
			referencedPod = pod
		}
	}
	return referencedPod
}

// buildEndpointSlicePolicy reads backend port numbers and representative IPs
// from the EndpointSlice. Pod lookups supply the Pod's port names.
func (cont *AciController) buildEndpointSlicePolicy(slice *discovery.EndpointSlice) (map[portNameProtocol]endpointSlicePolicyPort, []string) {
	if len(slice.Endpoints) == 0 {
		return nil, nil
	}

	computedSlicePorts := make(map[portNameProtocol]endpointSlicePolicyPort)
	for _, endpointPort := range slice.Ports {
		if endpointPort.Port == nil || *endpointPort.Port <= 0 || *endpointPort.Port > 65535 {
			continue
		}
		var name string
		if endpointPort.Name != nil {
			name = *endpointPort.Name
		}
		computedSlicePorts[portNameProtocol{name, normalizedServiceProtocol(endpointPort.Protocol)}] = endpointSlicePolicyPort{
			resolvedPortNumber: int(*endpointPort.Port),
			podPortNames:       make(map[string]bool),
		}
	}
	if len(computedSlicePorts) == 0 {
		return nil, nil
	}

	var representativeIPs []string
	endpointIPs := make([]string, 0, 1)
	for i, endpoint := range slice.Endpoints {
		endpointIPs = endpointIPs[:0]
		for _, address := range endpoint.Addresses {
			if ip := net.ParseIP(address); ip != nil {
				endpointIPs = append(endpointIPs, ip.String())
			}
		}
		var declaredPodPorts map[portNameProtocol]int
		if pod := cont.podForEndpoint(endpointIPs, endpoint.TargetRef); pod != nil {
			declaredPodPorts = podServicePortDeclarations(pod)
		}
		// A representative IP can identify the Service for IPBlock policies
		// even when no Pod matches the endpoint.
		if len(representativeIPs) == 0 {
			for _, address := range endpointIPs {
				if !slices.Contains(representativeIPs, address) {
					representativeIPs = append(representativeIPs, address)
				}
			}
		}

		// A slice port applies to every endpoint. Contribute a Pod port name
		// only if every endpoint resolves to a Pod declaring that name at the
		// slice's backend number and protocol.
		for portKey, computedSlicePort := range computedSlicePorts {
			if i == 0 {
				for declaration, declaredPortNumber := range declaredPodPorts {
					if declaration.protocol == portKey.protocol && declaredPortNumber == computedSlicePort.resolvedPortNumber {
						computedSlicePort.podPortNames[declaration.name] = true
					}
				}
				continue
			}
			for podPortName := range computedSlicePort.podPortNames {
				if declaredPodPorts[portNameProtocol{podPortName, portKey.protocol}] != computedSlicePort.resolvedPortNumber {
					delete(computedSlicePort.podPortNames, podPortName)
				}
			}
		}
	}
	if len(representativeIPs) == 0 {
		return nil, nil
	}
	return computedSlicePorts, representativeIPs
}

func setSlicePortNameContribution(sliceKeysByPortNumber map[int]map[string]bool, resolvedPortNumber int, sliceKey string, add bool) {
	if add {
		if sliceKeysByPortNumber[resolvedPortNumber] == nil {
			sliceKeysByPortNumber[resolvedPortNumber] = make(map[string]bool)
		}
		sliceKeysByPortNumber[resolvedPortNumber][sliceKey] = true
		return
	}
	delete(sliceKeysByPortNumber[resolvedPortNumber], sliceKey)
	if len(sliceKeysByPortNumber[resolvedPortNumber]) == 0 {
		delete(sliceKeysByPortNumber, resolvedPortNumber)
	}
}

// replaceSlicePolicyPort updates numeric and named target coverage. A slice
// joining or leaving can change coverage for every Pod port name.
func replaceSlicePolicyPort(sliceKey string, portKey portNameProtocol, indexedPort *namedPortServiceIndexPort,
	computedSlicePort endpointSlicePolicyPort, withdrawals, additions map[slicePolicyTarget]struct{}) bool {
	oldResolvedPort := indexedPort.resolvedPortBySlice[sliceKey]
	newResolvedPort := computedSlicePort.resolvedPortNumber
	if oldResolvedPort == 0 && newResolvedPort == 0 {
		return false
	}
	oldSliceCount := len(indexedPort.resolvedPortBySlice)
	resolvedPortChanged := oldResolvedPort != newResolvedPort
	if resolvedPortChanged {
		oldTarget, newTarget := slicePolicyUniformPortNumbers(indexedPort.resolvedPortBySlice, sliceKey, oldResolvedPort, newResolvedPort)
		if oldTarget != newTarget {
			if oldTarget != 0 {
				withdrawals[slicePolicyTarget{protocol: portKey.protocol, number: oldTarget}] = struct{}{}
			}
			if newTarget != 0 {
				additions[slicePolicyTarget{protocol: portKey.protocol, number: newTarget}] = struct{}{}
			}
		}
		if newResolvedPort == 0 {
			delete(indexedPort.resolvedPortBySlice, sliceKey)
		} else {
			indexedPort.resolvedPortBySlice[sliceKey] = newResolvedPort
		}
	}
	changed := resolvedPortChanged
	newSliceCount := len(indexedPort.resolvedPortBySlice)
	sliceCountChanged := oldSliceCount != newSliceCount
	for podPortName, sliceKeysByPortNumber := range indexedPort.sliceKeysByPodPortName {
		hadPortName := sliceKeysByPortNumber[oldResolvedPort][sliceKey]
		hasPortName := computedSlicePort.podPortNames[podPortName]
		contributionChanged := hadPortName != hasPortName
		checkCoverage := contributionChanged || sliceCountChanged
		if !checkCoverage && (!resolvedPortChanged || !hadPortName) {
			continue
		}
		if checkCoverage {
			contributingSliceCount := countContributingSlices(sliceKeysByPortNumber)
			wasCovered := oldSliceCount != 0 && contributingSliceCount == oldSliceCount
			if contributionChanged {
				if hasPortName {
					contributingSliceCount++
				} else {
					contributingSliceCount--
				}
			}
			isCovered := newSliceCount != 0 && contributingSliceCount == newSliceCount
			if wasCovered != isCovered {
				target := slicePolicyTarget{protocol: portKey.protocol, podPortName: podPortName}
				if isCovered {
					additions[target] = struct{}{}
				} else {
					withdrawals[target] = struct{}{}
				}
			}
		}
		if hadPortName {
			setSlicePortNameContribution(sliceKeysByPortNumber, oldResolvedPort, sliceKey, false)
		}
		if hasPortName {
			setSlicePortNameContribution(sliceKeysByPortNumber, newResolvedPort, sliceKey, true)
		}
		if len(sliceKeysByPortNumber) == 0 {
			delete(indexedPort.sliceKeysByPodPortName, podPortName)
		}
		changed = changed || contributionChanged
	}
	for podPortName := range computedSlicePort.podPortNames {
		if indexedPort.sliceKeysByPodPortName[podPortName] != nil {
			continue
		}
		indexedPort.sliceKeysByPodPortName[podPortName] = map[int]map[string]bool{newResolvedPort: {sliceKey: true}}
		if newSliceCount == 1 {
			additions[slicePolicyTarget{protocol: portKey.protocol, podPortName: podPortName}] = struct{}{}
		}
		changed = true
	}
	return changed
}

// replaceEndpointSlicePolicyLocked applies one slice's contributions and
// returns representatives for policy discovery and whether port facts changed.
func (cont *AciController) replaceEndpointSlicePolicyLocked(serviceKey, sliceKey string,
	computedSlicePorts map[portNameProtocol]endpointSlicePolicyPort, newRepresentativeIPs []string) (servicePolicyChange, bool) {
	serviceIndexEntry := cont.namedPortServiceIndex[serviceKey]
	withdrawals := make(map[slicePolicyTarget]struct{})
	additions := make(map[slicePolicyTarget]struct{})
	portsChanged := false
	for portKey, indexedPort := range serviceIndexEntry.ports {
		if !replaceSlicePolicyPort(sliceKey, portKey, indexedPort, computedSlicePorts[portKey], withdrawals, additions) {
			continue
		}
		portsChanged = true
		if len(indexedPort.resolvedPortBySlice) == 0 {
			delete(serviceIndexEntry.ports, portKey)
		}
	}
	for portKey, computedSlicePort := range computedSlicePorts {
		if serviceIndexEntry.ports[portKey] != nil {
			continue
		}
		if serviceIndexEntry.ports == nil {
			serviceIndexEntry.ports = make(map[portNameProtocol]*namedPortServiceIndexPort)
		}
		indexedPort := &namedPortServiceIndexPort{
			resolvedPortBySlice:    make(map[string]int),
			sliceKeysByPodPortName: make(map[string]map[int]map[string]bool),
		}
		replaceSlicePolicyPort(sliceKey, portKey, indexedPort, computedSlicePort, withdrawals, additions)
		serviceIndexEntry.ports[portKey] = indexedPort
		portsChanged = true
	}
	for target := range additions {
		if _, pending := withdrawals[target]; pending {
			delete(withdrawals, target)
		} else {
			cont.addServicePolicyTargetLocked(serviceKey, target.indexKey(), targetPortFromSlice)
		}
	}
	// A port can keep supplying one key while this update changes another.
	// Check all surviving ports before withdrawing a shared key.
	if len(withdrawals) != 0 {
		cancelSharedTargetWithdrawals(withdrawals, serviceIndexEntry.ports)
	}
	for target := range withdrawals {
		cont.removeServicePolicyTargetLocked(serviceKey, target.indexKey(), targetPortFromSlice)
	}

	// Slices of one Service share a single IP index membership per
	// representative IP. Keep it while another slice still supplies that IP.
	// Use surviving representatives to find policies that may gain a first
	// Service permit after a backend is removed.
	change := cont.servicePolicyChangeLocked(serviceKey, sliceKey)
	oldRepresentativeIPs := serviceIndexEntry.representatives[sliceKey]
	for _, ip := range oldRepresentativeIPs {
		if !change.representativeIPs[ip] && !slices.Contains(newRepresentativeIPs, ip) {
			cont.updateIpIndexEntry(cont.endpointsIpIndex, ip, serviceKey, false)
		}
	}
	for _, ip := range newRepresentativeIPs {
		if !change.representativeIPs[ip] && !slices.Contains(oldRepresentativeIPs, ip) {
			cont.updateIpIndexEntry(cont.endpointsIpIndex, ip, serviceKey, true)
		}
	}
	change.addRepresentativeIPs(oldRepresentativeIPs)
	change.addRepresentativeIPs(newRepresentativeIPs)
	if len(computedSlicePorts) == 0 {
		delete(serviceIndexEntry.representatives, sliceKey)
	} else {
		if serviceIndexEntry.representatives == nil {
			serviceIndexEntry.representatives = make(map[string][]string)
		}
		serviceIndexEntry.representatives[sliceKey] = newRepresentativeIPs
	}
	if len(serviceIndexEntry.ports) == 0 {
		delete(cont.namedPortServiceIndex, serviceKey)
	} else {
		cont.namedPortServiceIndex[serviceKey] = serviceIndexEntry
	}
	return change, portsChanged
}

func (change *servicePolicyChange) addRepresentativeIPs(addresses []string) {
	for _, ip := range addresses {
		change.representativeIPs[ip] = true
	}
}

// servicePolicyChangeLocked collects representatives for policy discovery.
// Pass a slice key to exclude its representative during a replacement.
func (cont *AciController) servicePolicyChangeLocked(serviceKey, excludedSliceKey string) servicePolicyChange {
	change := servicePolicyChange{
		serviceKey:        serviceKey,
		representativeIPs: make(map[string]bool),
	}
	for sliceKey, addresses := range cont.namedPortServiceIndex[serviceKey].representatives {
		if sliceKey != excludedSliceKey {
			change.addRepresentativeIPs(addresses)
		}
	}
	return change
}

// reconcileEndpointSlicePolicy publishes the latest slice contribution or
// withdraws it when the slice disappears or stops contributing usable backends.
func (cont *AciController) reconcileEndpointSlicePolicy(sliceKey string) bool {
	obj, exists, err := cont.endpointSliceIndexer.GetByKey(sliceKey)
	if err != nil {
		cont.log.WithError(err).WithField("endpointSlice", sliceKey).
			Error("Could not read EndpointSlice for policy reconciliation")
		return true
	}
	var newServiceKey string
	var computedSlicePorts map[portNameProtocol]endpointSlicePolicyPort
	var representativeIPs []string
	if exists {
		slice := obj.(*discovery.EndpointSlice)
		if serviceKey, valid := getServiceKey(slice); valid {
			computedSlicePorts, representativeIPs = cont.buildEndpointSlicePolicy(slice)
			if len(computedSlicePorts) != 0 {
				newServiceKey = serviceKey
			}
		}
	}

	cont.indexMutex.Lock()
	oldServiceKey := cont.endpointSliceServiceKeys[sliceKey]
	changes := make([]servicePolicyChange, 0, 2)
	portsChanged := false
	if oldServiceKey != "" && oldServiceKey != newServiceKey {
		change, changed := cont.replaceEndpointSlicePolicyLocked(oldServiceKey, sliceKey, nil, nil)
		changes = append(changes, change)
		portsChanged = changed
	}
	if newServiceKey == "" {
		delete(cont.endpointSliceServiceKeys, sliceKey)
	} else {
		change, changed := cont.replaceEndpointSlicePolicyLocked(newServiceKey, sliceKey, computedSlicePorts, representativeIPs)
		changes = append(changes, change)
		portsChanged = portsChanged || changed
		cont.endpointSliceServiceKeys[sliceKey] = newServiceKey
	}
	cont.indexMutex.Unlock()

	// Subnet rendering reads live slices. Notify even when coalesced edits
	// leave the published state unchanged, since a render may have seen one
	// of the intermediate versions.
	cont.queueServicePolicyConsumers(changes, portsChanged)
	return false
}

func (cont *AciController) endpointSliceAdded(obj interface{}) {
	endpointslice, ok := obj.(*discovery.EndpointSlice)
	if !ok {
		cont.log.Error("error processing Endpointslice object: ", obj)
		return
	}
	cont.queueEndpointSlicePolicy(endpointslice)
	servicekey, valid := getServiceKey(endpointslice)
	if !valid {
		return
	}
	cont.queueServiceUpdateByKey(servicekey)
	cont.log.Info("EndPointSlice Object Added: ", servicekey)
}

func (cont *AciController) endpointSliceDeleted(obj interface{}) {
	endpointslice, isEndpointslice := obj.(*discovery.EndpointSlice)
	if !isEndpointslice {
		deletedState, ok := obj.(cache.DeletedFinalStateUnknown)
		if !ok {
			cont.log.Error("Received unexpected object: ", obj)
			return
		}
		endpointslice, ok = deletedState.Obj.(*discovery.EndpointSlice)
		if !ok {
			cont.log.Error("DeletedFinalStateUnknown contained non-Endpointslice object: ", deletedState.Obj)
			return
		}
	}
	cont.queueEndpointSlicePolicy(endpointslice)
	servicekey, valid := getServiceKey(endpointslice)
	if !valid {
		return
	}
	cont.queueServiceUpdateByKey(servicekey)
}

// Checks if the given service is present in the user configured list of services
// for pbr delay and if present, returns the servie specific delay if configured
func (cont *AciController) svcInAddDelayList(name, ns string) (int, bool) {
	for _, svc := range cont.config.ServiceGraphEndpointAddDelay.Services {
		if svc.Name == name && svc.Namespace == ns {
			return svc.Delay, true
		}
	}
	return 0, false
}

// Check if the endpointslice update notification has any deletion of enpoint
func (cont *AciController) isDeleteEndpointSlice(oldendpointslice, newendpointslice *discovery.EndpointSlice) bool {
	del := false

	// if any endpoint is removed from endpontslice
	if len(newendpointslice.Endpoints) < len(oldendpointslice.Endpoints) {
		del = true
	}

	if !del {
		// if any one of the endpoint is in terminating state
		for _, endpoint := range newendpointslice.Endpoints {
			if endpoint.Conditions.Terminating != nil && *endpoint.Conditions.Terminating {
				del = true
				break
			}
		}
	}
	if !del {
		// if any one of endpoint moved from ready state to not-ready state
		for ix := range oldendpointslice.Endpoints {
			oldips := cont.getEndpointSliceEpIps(&oldendpointslice.Endpoints[ix])
			for newIx := range newendpointslice.Endpoints {
				newips := cont.getEndpointSliceEpIps(&newendpointslice.Endpoints[newIx])
				if reflect.DeepEqual(oldips, newips) {
					if (oldendpointslice.Endpoints[ix].Conditions.Ready != nil && *oldendpointslice.Endpoints[ix].Conditions.Ready) &&
						(newendpointslice.Endpoints[newIx].Conditions.Ready != nil && !*newendpointslice.Endpoints[newIx].Conditions.Ready) {
						del = true
					}
					break
				}
			}
		}
	}
	return del
}

func (cont *AciController) doendpointSliceUpdatedDelay(oldendpointslice *discovery.EndpointSlice,
	newendpointslice *discovery.EndpointSlice) {
	svckey, valid := getServiceKey(newendpointslice)
	if !valid {
		// If the Service label was removed, bypass the graph delay so the policy
		// worker can withdraw the slice's contribution to its previous Service.
		cont.doendpointSliceUpdated(oldendpointslice, newendpointslice)
		return
	}
	svc, ns := newendpointslice.Labels[discovery.LabelServiceName], newendpointslice.Namespace
	delay := cont.config.ServiceGraphEndpointAddDelay.Delay
	svcDelay, exists := cont.svcInAddDelayList(svc, ns)
	if svcDelay > 0 {
		delay = svcDelay
	}
	delayedsvc := exists && delay > 0
	if delayedsvc {
		cont.log.Debug("Delay of ", delay, " seconds is applicable for svc :", svc, " in ns: ", ns)
		var delayedepslice DelayedEpSlice
		delayedepslice.OldEpSlice = oldendpointslice
		delayedepslice.ServiceKey = svckey
		delayedepslice.NewEpSlice = newendpointslice
		currentTime := time.Now()
		delayedepslice.DelayedTime = currentTime.Add(time.Duration(delay) * time.Second)
		cont.indexMutex.Lock()
		cont.delayedEpSlices = append(cont.delayedEpSlices, &delayedepslice)
		cont.indexMutex.Unlock()
	} else {
		cont.doendpointSliceUpdated(oldendpointslice, newendpointslice)
	}

	if delayedsvc && cont.isDeleteEndpointSlice(oldendpointslice, newendpointslice) {
		cont.log.Debug("Proceeding by ignoring delay as the update is due to delete of endpoint")
		cont.doendpointSliceUpdated(oldendpointslice, newendpointslice)
	}
}

func (cont *AciController) endpointSliceUpdated(oldobj, newobj interface{}) {
	oldendpointslice, ok := oldobj.(*discovery.EndpointSlice)
	if !ok {
		cont.log.Error("error processing Endpointslice object: ", oldobj)
		return
	}
	newendpointslice, ok := newobj.(*discovery.EndpointSlice)
	if !ok {
		cont.log.Error("error processing Endpointslice object: ", newobj)
		return
	}
	if cont.config.ServiceGraphEndpointAddDelay.Delay > 0 {
		cont.doendpointSliceUpdatedDelay(oldendpointslice, newendpointslice)
	} else {
		cont.doendpointSliceUpdated(oldendpointslice, newendpointslice)
	}
}

func (cont *AciController) doendpointSliceUpdated(oldendpointslice *discovery.EndpointSlice,
	newendpointslice *discovery.EndpointSlice) {
	// A Service frontend permit depends on which backend addresses and ports
	// the policy allows. Addresses and Pod references also affect named-port
	// resolution.
	if oldendpointslice.UID != newendpointslice.UID ||
		oldendpointslice.Labels[discovery.LabelServiceName] != newendpointslice.Labels[discovery.LabelServiceName] ||
		!reflect.DeepEqual(oldendpointslice.Ports, newendpointslice.Ports) ||
		!reflect.DeepEqual(oldendpointslice.Endpoints, newendpointslice.Endpoints) {
		cont.queueEndpointSlicePolicy(newendpointslice)
	}
	servicekey, valid := getServiceKey(newendpointslice)
	if !valid {
		return
	}
	cont.log.Debug("EndPointSlice Object Update: ", servicekey)
	cont.queueServiceUpdateByKey(servicekey)
}

func getServiceKey(endPointSlice *discovery.EndpointSlice) (string, bool) {
	serviceName := endPointSlice.Labels[discovery.LabelServiceName]
	if serviceName == "" {
		return "", false
	}
	return endPointSlice.ObjectMeta.Namespace + "/" + serviceName, true
}

func (seps *serviceEndpointSlice) UpdateServicesForNode(nodename string) {
	// 1. List all the endpointslice and check for matching nodename
	// 2. if it matches trigger the Service update and mark it visited
	cont := seps.cont
	visited := make(map[string]bool)
	cache.ListAll(cont.endpointSliceIndexer, labels.Everything(),
		func(endpointSliceobj interface{}) {
			endpointSlices := endpointSliceobj.(*discovery.EndpointSlice)
			for _, endpoint := range endpointSlices.Endpoints {
				if endpoint.NodeName != nil && *endpoint.NodeName == nodename {
					servicekey, valid := getServiceKey(endpointSlices)
					if !valid {
						return
					}
					if _, ok := visited[servicekey]; !ok {
						cont.queueServiceUpdateByKey(servicekey)
						visited[servicekey] = true
						return
					}
				}
			}
		})
}
func (cont *AciController) setNodeMap(nodeMap map[string]*metadata.ServiceEndpoint, nodeName string) {
	nodeMeta, ok := cont.nodeServiceMetaCache[nodeName]
	if !ok {
		return
	}
	_, ok = cont.fabricPathForNode(nodeName)
	if !ok {
		return
	}
	nodeMap[nodeName] = &nodeMeta.serviceEp
}

// 2 cases when epslices corresponding to given service is presnt in delayedEpSlices:
//  1. endpoint not present in delayedEpSlices of the service
//  2. endpoint present in delayedEpSlices of the service but in not ready state
//
// indexMutex lock must be acquired before calling the function
func (cont *AciController) isDelayedEndpoint(endpoint *discovery.Endpoint, svckey string) bool {
	delayed := false
	endpointips := cont.getEndpointSliceEpIps(endpoint)
	for _, delayedepslices := range cont.delayedEpSlices {
		if delayedepslices.ServiceKey == svckey {
			var found bool
			epslice := delayedepslices.OldEpSlice
			for ix := range epslice.Endpoints {
				epips := cont.getEndpointSliceEpIps(&epslice.Endpoints[ix])
				if reflect.DeepEqual(endpointips, epips) {
					// case 2
					if epslice.Endpoints[ix].Conditions.Ready != nil && !*epslice.Endpoints[ix].Conditions.Ready {
						delayed = true
					}
					found = true
				}
			}
			// case 1
			if !found {
				delayed = true
			}
		}
	}
	return delayed
}

// set nodemap only if endoint is ready and not in delayedEpSlices
func (cont *AciController) setNodeMapDelay(nodeMap map[string]*metadata.ServiceEndpoint,
	endpoint *discovery.Endpoint, service *v1.Service) {
	svckey, err := cache.MetaNamespaceKeyFunc(service)
	if err != nil {
		cont.log.Error("Could not create service key: ", err)
		return
	}
	if cont.config.NoWaitForServiceEpReadiness ||
		(endpoint.Conditions.Ready != nil && *endpoint.Conditions.Ready) {
		if endpoint.NodeName != nil && *endpoint.NodeName != "" {
			// donot setNodeMap for endpoint if:
			//   endpoint is newly added
			//   endpoint status changed from not ready to ready
			if !cont.isDelayedEndpoint(endpoint, svckey) {
				cont.setNodeMap(nodeMap, *endpoint.NodeName)
			}
		}
	}
}

func (seps *serviceEndpointSlice) GetnodesMetadata(key string,
	service *v1.Service, nodeMap map[string]*metadata.ServiceEndpoint) {
	cont := seps.cont
	// 1. Get all the Endpoint slices matching the label service-name
	// 2. update the node map matching with endpoints nodes name
	label := map[string]string{discovery.LabelServiceName: service.ObjectMeta.Name}
	selector := labels.SelectorFromSet(label)
	cache.ListAllByNamespace(cont.endpointSliceIndexer, service.ObjectMeta.Namespace, selector,
		func(endpointSliceobj interface{}) {
			endpointSlices := endpointSliceobj.(*discovery.EndpointSlice)
			for ix := range endpointSlices.Endpoints {
				if cont.config.ServiceGraphEndpointAddDelay.Delay > 0 {
					cont.setNodeMapDelay(nodeMap, &endpointSlices.Endpoints[ix], service)
				} else if cont.config.NoWaitForServiceEpReadiness ||
					(endpointSlices.Endpoints[ix].Conditions.Ready != nil && *endpointSlices.Endpoints[ix].Conditions.Ready) {
					if endpointSlices.Endpoints[ix].NodeName != nil && *endpointSlices.Endpoints[ix].NodeName != "" {
						cont.setNodeMap(nodeMap, *endpointSlices.Endpoints[ix].NodeName)
					}
				}
			}
		})
	cont.log.Debug("NodeMap: ", nodeMap)
}

func (seps *serviceEndpointSlice) SetServiceApicObject(aobj apicapi.ApicObject, service *v1.Service) bool {
	cont := seps.cont
	label := map[string]string{discovery.LabelServiceName: service.ObjectMeta.Name}
	selector := labels.SelectorFromSet(label)
	epcount := 0
	childs := make(map[string]struct{})
	var exists = struct{}{}
	cache.ListAllByNamespace(cont.endpointSliceIndexer, service.ObjectMeta.Namespace, selector,
		func(endpointSliceobj interface{}) {
			endpointSlices := endpointSliceobj.(*discovery.EndpointSlice)
			for _, endpoint := range endpointSlices.Endpoints {
				if endpoint.TargetRef == nil || endpoint.TargetRef.Kind != "Pod" {
					continue
				}
				epcount++
				childs[endpoint.TargetRef.Name] = exists
				cont.log.Debug("EndPoint added: ", endpoint.TargetRef.Name)
			}
		})
	for child := range childs {
		aobj.AddChild(apicapi.NewVmmInjectedSvcEp(aobj.GetDn(), child))
	}
	return epcount != 0
}

func getProtocolStr(proto v1.Protocol) string {
	var protostring string
	switch proto {
	case v1.ProtocolUDP:
		protostring = "udp"
	case v1.ProtocolTCP:
		protostring = "tcp"
	case v1.ProtocolSCTP:
		protostring = "sctp"
	default:
		protostring = "tcp"
	}
	return protostring
}

func (cont *AciController) removeIpFromIngressIPList(ingressIps *[]net.IP, ip net.IP) {
	cont.returnServiceIps([]net.IP{ip})
	index := -1
	for i, v := range *ingressIps {
		if v.Equal(ip) {
			index = i
			break
		}
	}
	if index == -1 {
		return
	}
	*ingressIps = append((*ingressIps)[:index], (*ingressIps)[index+1:]...)
}
