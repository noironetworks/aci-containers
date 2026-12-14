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

package index

import (
	"reflect"
	"sort"
	"sync"
	"testing"
	"time"

	"github.com/sirupsen/logrus"

	v1 "k8s.io/api/core/v1"
	v1beta1 "k8s.io/api/extensions/v1beta1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/tools/cache"
	framework "k8s.io/client-go/tools/cache/testing"

	tu "github.com/noironetworks/aci-containers/pkg/testutil"
)

type testIndex struct {
	stopCh chan struct{}

	fakeNamespaceSource *framework.FakeControllerSource
	fakePodSource       *framework.FakeControllerSource
	fakeObjSource       *framework.FakeControllerSource

	si *PodSelectorIndex

	mutex   sync.Mutex
	updates map[string]bool
}

type TestKubeObj struct {
	metav1.TypeMeta   `json:",inline"`
	metav1.ObjectMeta `json:"metadata,omitempty" protobuf:"bytes,1,opt,name=metadata"`

	selector []PodSelector
}

func (in *TestKubeObj) DeepCopyInto(out *TestKubeObj) {
	*out = *in
}

func (in *TestKubeObj) DeepCopy() *TestKubeObj {
	if in == nil {
		return nil
	}
	out := new(TestKubeObj)
	in.DeepCopyInto(out)
	return out
}

func (in *TestKubeObj) DeepCopyObject() runtime.Object {
	return in.DeepCopy()
}

func newTestIndex(log *logrus.Logger, dep bool) *testIndex {
	log.Level = logrus.DebugLevel

	testIndex := &testIndex{
		stopCh:              make(chan struct{}),
		fakeNamespaceSource: framework.NewFakeControllerSource(),
		fakePodSource:       framework.NewFakeControllerSource(),
		fakeObjSource:       framework.NewFakeControllerSource(),
	}
	namespaceIndexer, namespaceInformer := cache.NewIndexerInformer(
		&cache.ListWatch{
			ListFunc:  testIndex.fakeNamespaceSource.List,
			WatchFunc: testIndex.fakeNamespaceSource.Watch,
		},
		&v1.Namespace{}, 0,
		cache.ResourceEventHandlerFuncs{
			AddFunc: func(obj interface{}) {
				testIndex.si.UpdateNamespace(obj.(*v1.Namespace))
			},
			UpdateFunc: func(_ interface{}, obj interface{}) {
				testIndex.si.UpdateNamespace(obj.(*v1.Namespace))
			},
			DeleteFunc: func(obj interface{}) {
				testIndex.si.DeleteNamespace(obj.(*v1.Namespace))
			},
		},
		cache.Indexers{cache.NamespaceIndex: cache.MetaNamespaceIndexFunc},
	)
	podIndexer, podInformer := cache.NewIndexerInformer(
		&cache.ListWatch{
			ListFunc:  testIndex.fakePodSource.List,
			WatchFunc: testIndex.fakePodSource.Watch,
		},
		&v1.Pod{}, 0,
		cache.ResourceEventHandlerFuncs{
			AddFunc: func(obj interface{}) {
				testIndex.si.UpdatePod(obj.(*v1.Pod))
			},
			UpdateFunc: func(_ interface{}, obj interface{}) {
				testIndex.si.UpdatePod(obj.(*v1.Pod))
			},
			DeleteFunc: func(obj interface{}) {
				testIndex.si.DeletePod(obj.(*v1.Pod))
			},
		},
		cache.Indexers{cache.NamespaceIndex: cache.MetaNamespaceIndexFunc},
	)
	var objtype runtime.Object
	if dep {
		objtype = &v1beta1.Deployment{}
	} else {
		objtype = &TestKubeObj{}
	}
	objIndexer, objInformer := cache.NewIndexerInformer(
		&cache.ListWatch{
			ListFunc:  testIndex.fakeObjSource.List,
			WatchFunc: testIndex.fakeObjSource.Watch,
		},
		objtype, 0,
		cache.ResourceEventHandlerFuncs{
			AddFunc: func(obj interface{}) {
				testIndex.si.UpdateSelectorObj(obj)
			},
			UpdateFunc: func(_ interface{}, obj interface{}) {
				testIndex.si.UpdateSelectorObj(obj)
			},
			DeleteFunc: func(obj interface{}) {
				testIndex.si.DeleteSelectorObj(obj)
			},
		},
		cache.Indexers{cache.NamespaceIndex: cache.MetaNamespaceIndexFunc},
	)

	updateCb := func(key string) {
		testIndex.mutex.Lock()
		testIndex.updates[key] = true
		testIndex.mutex.Unlock()
	}

	if dep {
		testIndex.si = NewPodSelectorIndex(
			log, podIndexer, namespaceIndexer, objIndexer,
			cache.MetaNamespaceKeyFunc,
			func(obj interface{}) []PodSelector {
				dep := obj.(*v1beta1.Deployment)
				return PodSelectorFromNsAndSelector(dep.ObjectMeta.Namespace,
					dep.Spec.Selector)
			})
		testIndex.si.SetPodUpdateCallback(updateCb)
	} else {
		testIndex.si = NewPodSelectorIndex(
			log, podIndexer, namespaceIndexer, objIndexer,
			cache.MetaNamespaceKeyFunc,
			func(obj interface{}) []PodSelector {
				to := obj.(*TestKubeObj)
				return to.selector
			})
		testIndex.si.SetObjUpdateCallback(updateCb)
	}

	go podInformer.Run(testIndex.stopCh)
	go namespaceInformer.Run(testIndex.stopCh)
	go objInformer.Run(testIndex.stopCh)

	return testIndex
}

func (i *testIndex) stop() {
	close(i.stopCh)
}

func pod(namespace, name string, podLabels map[string]string) *v1.Pod {
	return &v1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: namespace,
			Name:      name,
			Labels:    podLabels,
		},
	}
}

func namespace(namespace string, nsLabels map[string]string) *v1.Namespace {
	return &v1.Namespace{
		ObjectMeta: metav1.ObjectMeta{
			Name:   namespace,
			Labels: nsLabels,
		},
	}
}

func deployment(namespace, name string,
	matchLabels map[string]string) *v1beta1.Deployment {
	return &v1beta1.Deployment{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: namespace,
			Name:      name,
		},
		Spec: v1beta1.DeploymentSpec{
			Selector: &metav1.LabelSelector{
				MatchLabels: matchLabels,
			},
		},
	}
}

type updateTest struct {
	op      string
	thing   interface{}
	updates []string
	keys    map[string][]string
	desc    string
}

var depUpdateTests = []updateTest{
	{
		"add",
		deployment("testns1", "testdep1", map[string]string{
			"label1": "value1",
			"label2": "value2"}),
		[]string{"testns1/testpod1"},
		map[string][]string{
			"testns1/testpod1": {"testns1/testdep1"},
			"testns1/testpod2": nil,
		},
		"simple",
	},
	{
		"add",
		deployment("testns1", "testdep1", map[string]string{
			"label1": "value3",
			"label2": "value4"}),
		[]string{"testns1/testpod2", "testns1/testpod1"},
		map[string][]string{
			"testns1/testpod1": nil,
			"testns1/testpod2": {"testns1/testdep1"},
		},
		"change",
	},
	{
		"add",
		deployment("testns2", "testdep2", map[string]string{
			"label1": "value1",
			"label2": "value2"}),
		[]string{"testns2/testpod3"},
		map[string][]string{
			"testns1/testpod1": nil,
			"testns1/testpod2": {"testns1/testdep1"},
			"testns2/testpod3": {"testns2/testdep2"},
		},
		"diffns",
	},
	{
		"add",
		deployment("testns1", "testdep3", map[string]string{}),
		[]string{"testns1/testpod1", "testns1/testpod2"},
		map[string][]string{
			"testns1/testpod1": {"testns1/testdep3"},
			"testns1/testpod2": {"testns1/testdep1", "testns1/testdep3"},
		},
		"multimatch",
	},
	{
		"remove",
		deployment("testns1", "testdep3", map[string]string{}),
		[]string{"testns1/testpod1", "testns1/testpod2"},
		map[string][]string{
			"testns1/testpod1": nil,
			"testns1/testpod2": {"testns1/testdep1"},
		},
		"remove",
	},
	{
		"add",
		pod("testns1", "testpod2", map[string]string{
			"label1": "value1",
			"label2": "value3"}),
		[]string{"testns1/testpod2"},
		map[string][]string{
			"testns1/testpod2": nil,
		},
		"changepod",
	},
	{
		"add",
		pod("testns1", "testpod4", map[string]string{
			"label1": "value3",
			"label2": "value4"}),
		[]string{"testns1/testpod4"},
		map[string][]string{
			"testns1/testpod4": {"testns1/testdep1"},
		},
		"addpodafterdep",
	},
}

func TestPodIndexDeployment(t *testing.T) {
	log := logrus.New()
	testIndex := newTestIndex(log, true)

	ns1 := namespace("testns1", nil)
	ns2 := namespace("testns2", nil)
	pod1 := pod("testns1", "testpod1", map[string]string{
		"label1": "value1",
		"label2": "value2"})
	pod2 := pod("testns1", "testpod2", map[string]string{
		"label1": "value3",
		"label2": "value4"})
	pod3 := pod("testns2", "testpod3", map[string]string{
		"label1": "value1",
		"label2": "value2"})

	testIndex.fakeNamespaceSource.Add(ns1)
	testIndex.fakeNamespaceSource.Add(ns2)

	testIndex.fakePodSource.Add(pod1)
	testIndex.fakePodSource.Add(pod2)
	testIndex.fakePodSource.Add(pod3)

	testIndex.updates = make(map[string]bool)
	for _, dt := range depUpdateTests {
		log.Info("Starting ", dt.desc)

		switch dt.op {
		case "add":
			switch o := dt.thing.(type) {
			case *v1beta1.Deployment:
				testIndex.fakeObjSource.Add(o)
			case *v1.Namespace:
				testIndex.fakeNamespaceSource.Add(o)
			case *v1.Pod:
				testIndex.fakePodSource.Add(o)
			}
		case "remove":
			switch o := dt.thing.(type) {
			case *v1beta1.Deployment:
				testIndex.fakeObjSource.Delete(o)
			case *v1.Namespace:
				testIndex.fakeNamespaceSource.Delete(o)
			case *v1.Pod:
				testIndex.fakePodSource.Delete(o)
			}
		}

		tu.WaitFor(t, dt.desc, 2000*time.Millisecond,
			func(last bool) (bool, error) {
				tupd := make(map[string]bool)
				for _, k := range dt.updates {
					tupd[k] = true
				}
				testIndex.mutex.Lock()
				if !tu.WaitEqual(t, last, tupd,
					testIndex.updates, dt.desc, "updates") {
					testIndex.mutex.Unlock()
					return false, nil
				}
				testIndex.mutex.Unlock()
				for k, v := range dt.keys {
					if !tu.WaitEqual(t, last, v, testIndex.si.GetObjForPod(k),
						dt.desc, "objForPod", k) {
						return false, nil
					}
				}
				return true, nil
			})

		testIndex.updates = make(map[string]bool)
	}

	testIndex.stop()
}

func testObj(namespace, name string, s []PodSelector) *TestKubeObj {
	return &TestKubeObj{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: namespace,
			Name:      name,
		},
		selector: s,
	}
}

var ns1 = "testns1"

var nsMatchTests = []updateTest{
	{
		"add",
		testObj("testns1", "testobj1", []PodSelector{
			{
				NsSelector: labels.SelectorFromSet(labels.Set{
					"nslabel1": "value1",
					"nslabel2": "value2"}),
				PodSelector: labels.Everything(),
			},
		}),
		[]string{"testns1/testobj1"},
		map[string][]string{
			"testns1/testobj1": {
				"testns1/testpod1",
				"testns1/testpod2"},
		},
		"nsselector",
	},
	{
		"remove",
		namespace("testns1", map[string]string{}),
		[]string{"testns1/testobj1"},
		map[string][]string{
			"testns1/testobj1": nil,
		},
		"removens",
	},
	{
		"add",
		namespace("testns1", map[string]string{
			"nslabel1": "value1",
			"nslabel2": "value2"}),
		[]string{"testns1/testobj1"},
		map[string][]string{
			"testns1/testobj1": {
				"testns1/testpod1",
				"testns1/testpod2"},
		},
		"addns",
	},
	{
		"add",
		testObj("testns1", "testobj1", []PodSelector{
			{
				Namespace: &ns1,
				PodSelector: labels.SelectorFromSet(labels.Set{
					"label1": "value1",
					"label2": "value2"}),
			},
		}),
		[]string{"testns1/testobj1"},
		map[string][]string{
			"testns1/testobj1": {
				"testns1/testpod1"},
		},
		"podselector",
	},
	{
		"remove",
		pod("testns1", "testpod1", map[string]string{}),
		[]string{"testns1/testobj1"},
		map[string][]string{
			"testns1/testobj1": nil,
		},
		"removepod",
	},
	{
		"add",
		testObj("", "testobj2", []PodSelector{
			{
				Namespace: nil,
				PodSelector: labels.SelectorFromSet(labels.Set{
					"label1": "value1",
					"label2": "value2"}),
				NsSelector: labels.Everything(),
			},
		}),
		[]string{"testobj2"},
		map[string][]string{
			"testobj2": {
				"testns2/testpod3"},
		},
		"cluster_level_podselector",
	},
	{
		"remove",
		pod("testns2", "testpod3", map[string]string{}),
		[]string{"testobj2"},
		map[string][]string{
			"testobj2": nil,
		},
		"removepod3",
	},
}

func TestPodIndexNSMatch(t *testing.T) {
	log := logrus.New()
	testIndex := newTestIndex(log, false)

	ns1 := namespace("testns1", map[string]string{
		"nslabel1": "value1",
		"nslabel2": "value2"})
	ns2 := namespace("testns2", map[string]string{
		"nslabel1": "value3",
		"nslabel2": "value4"})
	pod1 := pod("testns1", "testpod1", map[string]string{
		"label1": "value1",
		"label2": "value2"})
	pod2 := pod("testns1", "testpod2", map[string]string{
		"label1": "value3",
		"label2": "value4"})
	pod3 := pod("testns2", "testpod3", map[string]string{
		"label1": "value1",
		"label2": "value2"})

	testIndex.fakeNamespaceSource.Add(ns1)
	testIndex.fakeNamespaceSource.Add(ns2)

	testIndex.fakePodSource.Add(pod1)
	testIndex.fakePodSource.Add(pod2)
	testIndex.fakePodSource.Add(pod3)

	testIndex.updates = make(map[string]bool)
	for _, dt := range nsMatchTests {
		log.Info("Starting ", dt.desc)

		switch dt.op {
		case "add":
			switch o := dt.thing.(type) {
			case *TestKubeObj:
				testIndex.fakeObjSource.Add(o)
			case *v1.Namespace:
				testIndex.fakeNamespaceSource.Add(o)
			case *v1.Pod:
				testIndex.fakePodSource.Add(o)
			}
		case "remove":
			switch o := dt.thing.(type) {
			case *TestKubeObj:
				testIndex.fakeObjSource.Delete(o)
			case *v1.Namespace:
				testIndex.fakeNamespaceSource.Delete(o)
			case *v1.Pod:
				testIndex.fakePodSource.Delete(o)
			}
		}

		tu.WaitFor(t, dt.desc, 2000*time.Millisecond,
			func(last bool) (bool, error) {
				tupd := make(map[string]bool)
				for _, k := range dt.updates {
					tupd[k] = true
				}
				testIndex.mutex.Lock()
				if !tu.WaitEqual(t, last, tupd,
					testIndex.updates, dt.desc, "updates") {
					testIndex.mutex.Unlock()
					return false, nil
				}
				testIndex.mutex.Unlock()
				for k, v := range dt.keys {
					sort.Strings(v)
					act := testIndex.si.GetPodForObj(k)
					sort.Strings(act)

					if !tu.WaitEqual(t, last, v, act,
						dt.desc, "podForObj", k) {
						return false, nil
					}
				}
				return true, nil
			})

		testIndex.updates = make(map[string]bool)
	}

	testIndex.stop()
}

func newPodHashTestIndex(t *testing.T) (*PodSelectorIndex, *v1.Pod) {
	t.Helper()
	podStore := cache.NewIndexer(cache.MetaNamespaceKeyFunc,
		cache.Indexers{cache.NamespaceIndex: cache.MetaNamespaceIndexFunc})
	namespaceStore := cache.NewIndexer(cache.MetaNamespaceKeyFunc, nil)
	objectStore := cache.NewIndexer(cache.MetaNamespaceKeyFunc, nil)
	si := NewPodSelectorIndex(logrus.New(), podStore, namespaceStore, objectStore,
		cache.MetaNamespaceKeyFunc, func(obj interface{}) []PodSelector {
			return obj.(*TestKubeObj).selector
		})
	ns := "testns"
	for name, selector := range map[string]labels.Selector{
		"all": labels.Everything(),
		"a":   labels.SelectorFromSet(labels.Set{"app": "a"}),
		"b":   labels.SelectorFromSet(labels.Set{"app": "b"}),
	} {
		obj := testObj(ns, name, []PodSelector{{Namespace: &ns, PodSelector: selector}})
		if err := objectStore.Add(obj); err != nil {
			t.Fatal(err)
		}
		si.UpdateSelectorObjNoCallback(obj)
	}
	return si, pod(ns, "testpod", map[string]string{"app": "a"})
}

func requirePodHashKeys(t *testing.T, got, want []string) {
	t.Helper()
	actual := append([]string(nil), got...)
	expected := append([]string(nil), want...)
	sort.Strings(actual)
	sort.Strings(expected)
	if !reflect.DeepEqual(actual, expected) {
		t.Fatalf("object keys: got %v, want %v", actual, expected)
	}
}

func TestPodIndexUpdatePodNoCallbackWithHash(t *testing.T) {
	si, p := newPodHashTestIndex(t)
	si.SetPodHashFunc(func(*v1.Pod) string {
		t.Fatal("precomputed hash must not call the configured hash function")
		return ""
	})
	si.SetPodUpdateCallback(func(string) {
		t.Fatal("NoCallback must not invoke the Pod callback")
	})
	callbacks := make(map[string]int)
	si.SetObjUpdateCallback(func(key string) {
		// Reenter the index to detect callbacks invoked while its lock is held.
		si.GetPodForObj(key)
		callbacks[key]++
	})

	updated, keys := si.UpdatePodNoCallbackWithHash(p, "ports-v1")
	if !updated {
		t.Fatal("first membership must request a Pod update")
	}
	requirePodHashKeys(t, keys, []string{"testns/a", "testns/all"})
	if !reflect.DeepEqual(callbacks, map[string]int{"testns/a": 1, "testns/all": 1}) {
		t.Fatalf("unexpected callbacks: %v", callbacks)
	}

	updated, keys = si.UpdatePodNoCallbackWithHash(p, "ports-v1")
	if updated || len(keys) != 0 {
		t.Fatalf("unchanged Pod: updated=%v keys=%v", updated, keys)
	}
	if !reflect.DeepEqual(callbacks, map[string]int{"testns/a": 1, "testns/all": 1}) {
		t.Fatalf("unchanged Pod triggered callbacks: %v", callbacks)
	}

	updated, keys = si.UpdatePodNoCallbackWithHash(p, "ports-v2")
	if updated {
		t.Fatal("hash-only change must preserve the false membership-change boolean")
	}
	requirePodHashKeys(t, keys, []string{"testns/a", "testns/all"})
	if !reflect.DeepEqual(callbacks, map[string]int{"testns/a": 2, "testns/all": 2}) {
		t.Fatalf("hash-only callbacks: %v", callbacks)
	}

	// Returned keys must not alias index state or later results.
	keys[0] = "not-an-object"
	requirePodHashKeys(t, si.GetObjForPod("testns/testpod"), []string{"testns/a", "testns/all"})
	returned := append([]string(nil), keys...)
	p = p.DeepCopy()
	p.Labels = map[string]string{"app": "b"}
	updated, newKeys := si.UpdatePodNoCallbackWithHash(p, "ports-v2")
	if !updated {
		t.Fatal("label transition must report changed membership")
	}
	requirePodHashKeys(t, newKeys, []string{"testns/a", "testns/b"})
	if !reflect.DeepEqual(returned, keys) {
		t.Fatalf("later update changed previously returned keys: %v -> %v", returned, keys)
	}
	requirePodHashKeys(t, si.GetObjForPod("testns/testpod"), []string{"testns/b", "testns/all"})
	if !reflect.DeepEqual(callbacks, map[string]int{"testns/a": 3, "testns/b": 1, "testns/all": 2}) {
		t.Fatalf("label transition callbacks: %v", callbacks)
	}
}

func TestPodIndexHashDeletionNotifications(t *testing.T) {
	for _, path := range []string{"explicit-empty", "configured-empty", "delete"} {
		t.Run(path, func(t *testing.T) {
			si, p := newPodHashTestIndex(t)
			si.UpdatePodNoCallbackWithHash(p, "ports-v1")
			callbacks := make(map[string]int)
			si.SetObjUpdateCallback(func(key string) {
				if pods := si.GetPodForObj(key); len(pods) != 0 {
					t.Fatalf("deletion callback saw stale membership: %v", pods)
				}
				callbacks[key]++
			})
			si.SetPodUpdateCallback(func(string) {
				t.Fatal("deletion must not invoke the Pod callback")
			})
			switch path {
			case "explicit-empty":
				updated, keys := si.UpdatePodNoCallbackWithHash(p, "")
				if updated {
					t.Fatal("empty hash must retain deletion's false boolean")
				}
				requirePodHashKeys(t, keys, []string{"testns/a", "testns/all"})
				updated, keys = si.UpdatePodNoCallbackWithHash(p, "")
				if updated || len(keys) != 0 {
					t.Fatalf("repeated deletion: updated=%v keys=%v", updated, keys)
				}
			case "configured-empty":
				si.SetPodHashFunc(func(*v1.Pod) string { return "" })
				if si.UpdatePodNoCallback(p) {
					t.Fatal("configured empty hash must retain the false boolean")
				}
			case "delete":
				si.DeletePod(p)
			}
			if len(si.GetObjForPod("testns/testpod")) != 0 {
				t.Fatal("deleted Pod retained object membership")
			}
			if !reflect.DeepEqual(callbacks, map[string]int{"testns/a": 1, "testns/all": 1}) {
				t.Fatalf("deletion must notify each object exactly once: %v", callbacks)
			}
		})
	}
}

func TestPodIndexLegacyHashCallbackCompatibility(t *testing.T) {
	si, p := newPodHashTestIndex(t)
	callbacks := make(map[string]int)
	podCallbacks := 0
	si.SetObjUpdateCallback(func(key string) {
		si.GetPodForObj(key)
		callbacks[key]++
	})
	si.SetPodUpdateCallback(func(string) { podCallbacks++ })
	// No configured hash is not the same thing as an explicitly empty hash.
	if !si.UpdatePodNoCallback(p) {
		t.Fatal("unhashed Pod must still acquire membership")
	}
	requirePodHashKeys(t, si.GetObjForPod("testns/testpod"), []string{"testns/a", "testns/all"})
	hashCalls := 0
	si.SetPodHashFunc(func(*v1.Pod) string {
		hashCalls++
		return "configured-hash"
	})
	if si.UpdatePodNoCallback(p) {
		t.Fatal("legacy hash-only change must not change the boolean")
	}
	if hashCalls != 1 || podCallbacks != 0 {
		t.Fatalf("hash calls=%d Pod callbacks=%d", hashCalls, podCallbacks)
	}
	if !reflect.DeepEqual(callbacks, map[string]int{"testns/a": 2, "testns/all": 2}) {
		t.Fatalf("legacy object callbacks: %v", callbacks)
	}
	p = p.DeepCopy()
	p.Labels = map[string]string{"app": "b"}
	si.UpdatePod(p)
	if hashCalls != 2 || podCallbacks != 1 {
		t.Fatalf("UpdatePod compatibility: hash calls=%d Pod callbacks=%d", hashCalls, podCallbacks)
	}
}

func TestPodIndexFilterPodUpdates(t *testing.T) {
	for _, hashSource := range []string{"configured", "supplied"} {
		t.Run(hashSource, func(t *testing.T) {
			si, running := newPodHashTestIndex(t)
			si.SetPodFilter(func(p *v1.Pod) bool { return p.Status.Phase == v1.PodRunning })
			si.SetPodHashFunc(func(*v1.Pod) string { return "unchanged" })
			var callbacks []string
			si.SetObjUpdateCallback(func(key string) {
				si.GetPodForObj(key)
				callbacks = append(callbacks, key)
			})
			updatePod := func(p *v1.Pod) bool {
				if hashSource == "configured" {
					return si.UpdatePodNoCallback(p)
				}
				updated, keys := si.UpdatePodNoCallbackWithHash(p, "unchanged")
				requirePodHashKeys(t, keys, callbacks)
				return updated
			}
			const podKey = "testns/testpod"
			wantKeys := []string{"testns/a", "testns/all"}
			running.Status.Phase = v1.PodRunning
			if !updatePod(running) {
				t.Fatal("an eligible Pod should acquire membership")
			}
			requirePodHashKeys(t, si.GetObjForPod(podKey), wantKeys)
			requirePodHashKeys(t, callbacks, wantKeys)

			callbacks = nil
			terminal := running.DeepCopy()
			terminal.Status.Phase = v1.PodSucceeded
			if !updatePod(terminal) {
				t.Fatal("an ineligible Pod should lose membership")
			}
			requirePodHashKeys(t, si.GetObjForPod(podKey), nil)
			for _, key := range wantKeys {
				requirePodHashKeys(t, si.GetPodForObj(key), nil)
			}
			requirePodHashKeys(t, callbacks, wantKeys)

			callbacks = nil
			if updatePod(terminal) || len(callbacks) != 0 {
				t.Fatal("an unchanged ineligible Pod should not trigger updates")
			}
		})
	}
}

func TestPodIndexFilterSelectorRebuilds(t *testing.T) {
	podStore := cache.NewIndexer(cache.MetaNamespaceKeyFunc,
		cache.Indexers{cache.NamespaceIndex: cache.MetaNamespaceIndexFunc})
	namespaceStore := cache.NewIndexer(cache.MetaNamespaceKeyFunc, nil)
	objectStore := cache.NewIndexer(cache.MetaNamespaceKeyFunc, nil)
	si := NewPodSelectorIndex(logrus.New(), podStore, namespaceStore, objectStore,
		cache.MetaNamespaceKeyFunc, func(obj interface{}) []PodSelector {
			return obj.(*TestKubeObj).selector
		})
	si.SetPodFilter(func(p *v1.Pod) bool { return p.Status.Phase == v1.PodRunning })
	requireStoreUpdate := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	const nsName = "testns"
	running := pod(nsName, "running", nil)
	running.Status.Phase = v1.PodRunning
	completed := pod(nsName, "completed", nil)
	completed.Status.Phase = v1.PodSucceeded
	requireStoreUpdate(podStore.Add(running))
	requireStoreUpdate(podStore.Add(completed))
	ns := namespace(nsName, nil)
	requireStoreUpdate(namespaceStore.Add(ns))

	selector := PodSelector{
		NsSelector:  labels.SelectorFromSet(labels.Set{"selected": "yes"}),
		PodSelector: labels.Everything(),
	}
	early := testObj(nsName, "early", []PodSelector{selector})
	requireStoreUpdate(objectStore.Add(early))
	si.UpdateSelectorObj(early)
	requirePodHashKeys(t, si.GetPodForObj("testns/early"), nil)

	selectedNS := namespace(nsName, map[string]string{"selected": "yes"})
	requireStoreUpdate(namespaceStore.Update(selectedNS))
	si.UpdateNamespace(selectedNS)
	requirePodHashKeys(t, si.GetPodForObj("testns/early"), []string{"testns/running"})

	late := testObj(nsName, "late", []PodSelector{selector})
	requireStoreUpdate(objectStore.Add(late))
	si.UpdateSelectorObj(late)
	requirePodHashKeys(t, si.GetPodForObj("testns/late"), []string{"testns/running"})
	requirePodHashKeys(t, si.GetObjForPod("testns/completed"), nil)

	// Rebuild selector matches after the terminal phase reaches the informer
	// store and before the Pod callback updates selector membership.
	terminal := running.DeepCopy()
	terminal.Status.Phase = v1.PodFailed
	requireStoreUpdate(podStore.Update(terminal))
	si.UpdateSelectorObj(late)
	requirePodHashKeys(t, si.GetPodForObj("testns/late"), nil)

	requireStoreUpdate(namespaceStore.Update(ns))
	si.UpdateNamespace(ns)
	requireStoreUpdate(namespaceStore.Update(selectedNS))
	si.UpdateNamespace(selectedNS)
	requirePodHashKeys(t, si.GetPodForObj("testns/early"), nil)
	requirePodHashKeys(t, si.GetPodForObj("testns/late"), nil)
	requirePodHashKeys(t, si.GetObjForPod("testns/running"), nil)
}
