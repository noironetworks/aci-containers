package hostagent

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/netip"
	"os"
	"strings"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

type tepPool struct {
	Subnet            netip.Prefix
	OpflexBootstrapIP netip.Addr
	VxlanFtepIP       netip.Addr
}

func matchTepPool(data string, subnet netip.Prefix) (tepPool, error) {
	var pools []tepPool
	if err := json.Unmarshal([]byte(data), &pools); err != nil {
		return tepPool{}, fmt.Errorf("decode TEP pool table: %w", err)
	}

	var match tepPool
	found := false
	for _, pool := range pools {
		fmt.Printf("XXX 4 in loop = pool: %v, subnet Masked: %v\n", pool, subnet.Masked())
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

func (agent *HostAgent) readMatchingTepPool(vlan *net.IPNet) (tepPool, error) {
	if vlan == nil {
		return tepPool{}, fmt.Errorf("infra VLAN subnet is missing")
	}

	prefix, err := netip.ParsePrefix(vlan.String())
	if err != nil || !prefix.Addr().Is4() {
		return tepPool{}, fmt.Errorf("invalid IPv4 infra VLAN subnet %v", vlan)
	}

	subnet := prefix.Masked()

	env, ok := agent.env.(*K8sEnvironment)
	if !ok {
		return tepPool{}, fmt.Errorf("TEP pool discovery needs a Kubernetes client")
	}

	namespace := strings.TrimSpace(os.Getenv("SYSTEM_NAMESPACE"))
	fmt.Printf("XXX 1 SYSTEM_NAMESPACE: %s\n", namespace)
	if namespace == "" {
		const namespaceFile = "/var/run/secrets/kubernetes.io/serviceaccount/namespace"
		content, err := os.ReadFile(namespaceFile)
		if err != nil {
			return tepPool{}, fmt.Errorf("SYSTEM_NAMESPACE is unset and pod namespace could not be read: %w", err)
		}
		namespace = strings.TrimSpace(string(content))
		fmt.Printf("XXX 2 SYSTEM_NAMESPACE: %s\n", namespace)
		if namespace == "" {
			return tepPool{}, fmt.Errorf("SYSTEM_NAMESPACE is unset and pod namespace file is empty")
		}
	}

	fmt.Printf("YYY 1 Reached here \n")
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	fmt.Printf("YYY 2 Reached here \n")
	cm, err := env.kubeClient.CoreV1().ConfigMaps(namespace).
		Get(ctx, "aci-tep-pools", metav1.GetOptions{})
	fmt.Printf("YYY 3 Reached here and cm is %v\n", cm)
	if err != nil {
		return tepPool{}, fmt.Errorf("read ConfigMap %s/aci-tep-pools: %w", namespace, err)
	}

	data, ok := cm.Data["pools.json"]
	fmt.Printf("XXX 3 pools.json data: %s\n", data)
	if !ok {
		return tepPool{}, fmt.Errorf("aci-tep-pools ConfigMap is missing pools.json")
	}

	return matchTepPool(data, subnet)
}
