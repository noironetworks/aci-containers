package hostagent

import (
	"encoding/json"
	"fmt"
	"net"
	"net/netip"
	"os"
	"strings"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/fields"
	coreinformers "k8s.io/client-go/informers/core/v1"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/tools/cache"
)

type tepPool struct {
	Subnet            netip.Prefix
	OpflexBootstrapIP netip.Addr
	VxlanFtepIP       netip.Addr
}

// newTepPoolInformer creates a new informer for the aci-tep-pools ConfigMap.
func newTepPoolInformer(client kubernetes.Interface, namespace string) cache.SharedIndexInformer {
	return coreinformers.NewFilteredConfigMapInformer(
		client,
		namespace,
		0,
		cache.Indexers{},
		func(options *metav1.ListOptions) {
			options.FieldSelector = fields.OneTermEqualSelector(
				"metadata.name", "aci-tep-pools",
			).String()
		},
	)
}

// Get the namespace where the TEP pool ConfigMap is located. It first checks the SYSTEM_NAMESPACE environment variable,
// and if not set, it reads the namespace from the service account file.
func tepPoolNamespace() (string, error) {
	namespace := strings.TrimSpace(os.Getenv("SYSTEM_NAMESPACE"))
	if namespace != "" {
		return namespace, nil
	}

	const namespaceFile = "/var/run/secrets/kubernetes.io/serviceaccount/namespace"
	content, err := os.ReadFile(namespaceFile)
	if err != nil {
		return "", fmt.Errorf("read pod namespace: %w", err)
	}

	namespace = strings.TrimSpace(string(content))
	if namespace == "" {
		return "", fmt.Errorf("pod namespace file is empty")
	}
	return namespace, nil
}

// Start the TEP pool informer to watch for changes in the aci-tep-pools ConfigMap.
func (agent *HostAgent) startTepPoolInformer(client kubernetes.Interface, stopCh <-chan struct{}) error {
	namespace, err := tepPoolNamespace()
	if err != nil {
		return err
	}

	informer := newTepPoolInformer(client, namespace)
	logConfigMap := func(obj interface{}) {
		cm, ok := obj.(*corev1.ConfigMap)
		if !ok {
			return
		}
		agent.log.Infof("TEP pool informer received %s/%s (version %s)",
			cm.Namespace, cm.Name, cm.ResourceVersion)
		agent.storeTepPools(cm)
	}

	_, err = informer.AddEventHandler(cache.ResourceEventHandlerFuncs{
		AddFunc: logConfigMap,
		UpdateFunc: func(_, obj interface{}) {
			logConfigMap(obj)
		},
	})
	if err != nil {
		return err
	}

	go informer.Run(stopCh)
	return nil
}

func (agent *HostAgent) storeTepPools(cm *corev1.ConfigMap) {
	var pools []tepPool
	err := json.Unmarshal([]byte(cm.Data["pools.json"]), &pools)
	if err != nil || pools == nil {
		agent.log.Warn("Could not save TEP pools: pools.json must be a JSON array")
		return
	}
	agent.tepPoolMu.Lock()
	agent.tepPools = pools
	agent.tepPoolMu.Unlock()
	agent.log.Infof("Saved %d TEP pools rows in memory (version %s)", len(pools), cm.ResourceVersion)
}

// matchTepPool finds the pool that matches the given subnet.
func matchTepPool(pools []tepPool, subnet netip.Prefix) (tepPool, error) {
	var match tepPool
	found := false
	for _, pool := range pools {
		fmt.Printf("XXX matchTepPool Function | in loop = pool: %v, subnet Masked: %v\n", pool, subnet.Masked())
		if pool.Subnet.Masked() != subnet {
			continue
		}
		if found {
			return tepPool{}, fmt.Errorf("multiple TEP pools match infra subnet %s", subnet)
		}
		match = pool
		found = true
	}

	if !found {
		return tepPool{}, fmt.Errorf("no TEP pool matches infra subnet %s", subnet)
	}
	return match, nil
}

// readMatchingTepPool reads the TEP pool ConfigMap and finds the pool that matches the given VLAN subnet.
func (agent *HostAgent) readMatchingTepPool(vlan *net.IPNet) (tepPool, error) {
	if vlan == nil {
		return tepPool{}, fmt.Errorf("infra VLAN subnet is missing")
	}

	prefix, err := netip.ParsePrefix(vlan.String())
	if err != nil || !prefix.Addr().Is4() {
		return tepPool{}, fmt.Errorf("invalid IPv4 infra VLAN subnet %v", vlan)
	}

	subnet := prefix.Masked()

	agent.tepPoolMu.RLock()
	defer agent.tepPoolMu.RUnlock()

	if agent.tepPools == nil {
		return tepPool{}, fmt.Errorf("TEP pool table has not arrived yet")
	}

	return matchTepPool(agent.tepPools, subnet)
}
