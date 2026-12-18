package controller

import (
	"encoding/json"
	"fmt"
	"net/netip"

	"github.com/noironetworks/aci-containers/pkg/apicapi"

	"context"
	"os"
	"time"

	v1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/util/retry"
)

const podTepPoolClass = "fvTepPoolDef"

type tepPool struct {
	Subnet            netip.Prefix
	OpflexBootstrapIP netip.Addr
	VxlanFtepIP       netip.Addr
}

func tepPoolConfigMapData(pools []tepPool) (map[string]string, error) {
	encoded, err := json.Marshal(pools)
	if err != nil {
		return nil, err
	}

	return map[string]string{
		"pools.json": string(encoded),
	}, nil
}

// readPodTepPools returns the addresses assigned by APIC for ordinary fabric Pods.
func (cont *AciController) readPodTepPools() ([]tepPool, error) {
	response, err := cont.apicConn.GetApicResponse("/api/class/" + podTepPoolClass + ".json")
	if err != nil {
		return nil, fmt.Errorf("read APIC %s: %w", podTepPoolClass, err)
	}
	return parsePodTepPools(response)
}

func parsePodTepPools(response apicapi.ApicResponse) ([]tepPool, error) {
	// fmt.Printf("parsePodTepPools called with %d APIC objects\n", len(response.Imdata))
	if response.Imdata == nil {
		return nil, fmt.Errorf("APIC %s response is missing imdata", podTepPoolClass)
	}
	pools := make([]tepPool, 0, len(response.Imdata))
	for i, object := range response.Imdata {
		body := object[podTepPoolClass]
		if body == nil || len(object) != 1 {
			return nil, fmt.Errorf("unexpected APIC object in %s response at index %d", podTepPoolClass, i)
		}
		poolCIDR, _ := body.Attributes["tepPool"].(string)
		subnet, err := netip.ParsePrefix(poolCIDR)
		if err != nil || !subnet.Addr().Is4() {
			return nil, fmt.Errorf("invalid tepPool in APIC %s at index %d", podTepPoolClass, i)
		}
		infraSVI, err := parseTepEndpoint(body.Attributes["infraSVI"])
		if err != nil {
			return nil, fmt.Errorf("invalid infraSVI in APIC %s at index %d: %w", podTepPoolClass, i, err)
		}
		ftep, err := parseTepEndpoint(body.Attributes["fTep"])
		if err != nil {
			return nil, fmt.Errorf("invalid fTep in APIC %s at index %d: %w", podTepPoolClass, i, err)
		}
		pools = append(pools, tepPool{
			Subnet:            subnet.Masked(),
			OpflexBootstrapIP: infraSVI,
			VxlanFtepIP:       ftep,
		})
	}
	return pools, nil
}

func parseTepEndpoint(attribute interface{}) (netip.Addr, error) {
	value, _ := attribute.(string)
	prefix, err := netip.ParsePrefix(value)
	addr := prefix.Addr()
	if err != nil || !addr.Is4() || !addr.IsGlobalUnicast() {
		return netip.Addr{}, fmt.Errorf("expected a unicast IPv4 address with a prefix length")
	}
	// Keep the host address. Masking infraSVI would turn 10.0.0.30/27 into 10.0.0.0.
	return addr, nil
}

func (cont *AciController) publishTepPoolConfigMap(data map[string]string) error {
	const name = "aci-tep-pools"
	const key = "pools.json"

	env, ok := cont.env.(*K8sEnvironment)
	if !ok {
		return nil
	}

	namespace := os.Getenv("SYSTEM_NAMESPACE")
	if namespace == "" {
		return fmt.Errorf("SYSTEM_NAMESPACE is empty")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	maps := env.kubeClient.CoreV1().ConfigMaps(namespace)
	return retry.OnError(retry.DefaultRetry, func(err error) bool {
		return apierrors.IsConflict(err) || apierrors.IsAlreadyExists(err)
	}, func() error {
		cm, err := maps.Get(ctx, name, metav1.GetOptions{})
		if apierrors.IsNotFound(err) {
			_, err = maps.Create(ctx, &v1.ConfigMap{
				ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: namespace},
				Data:       data,
			}, metav1.CreateOptions{})
			return err
		}
		if err != nil {
			return err
		}

		if cm.Data[key] == data[key] {
			return nil
		}
		if cm.Data == nil {
			cm.Data = make(map[string]string)
		}
		cm.Data[key] = data[key]
		_, err = maps.Update(ctx, cm, metav1.UpdateOptions{})
		return err
	})
}
