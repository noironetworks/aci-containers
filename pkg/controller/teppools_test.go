package controller

import (
	"encoding/json"
	"net/netip"
	"slices"
	"strings"
	"testing"

	"github.com/noironetworks/aci-containers/pkg/apicapi"
)

// Relevant attributes from a lab APIC response for an ordinary fabric Pod.
const podTepPoolResponse = `{"totalCount":"1","imdata":[{"fvTepPoolDef":{"attributes":{"tepPool":"10.0.0.0/16","infraSVI":"10.0.0.30/27","fTep":"10.0.0.32/32","gatewayAddress":"0.0.0.0"}}}]}`

// Relevant attributes from the lab with three ordinary pools and one external pool.
const multiPodTepPoolResponse = `{"totalCount":"3","imdata":[
	{"fvTepPoolDef":{"attributes":{"tepPool":"10.3.0.0/16","infraSVI":"10.3.0.30/27","fTep":"10.3.0.32/32"}}},
	{"fvTepPoolDef":{"attributes":{"tepPool":"10.2.0.0/16","infraSVI":"10.2.0.30/27","fTep":"10.2.0.32/32"}}},
	{"fvTepPoolDef":{"attributes":{"tepPool":"10.0.0.0/16","infraSVI":"10.0.0.30/27","fTep":"10.0.0.32/32"}}}
]}`

const extTepPoolResponse = `{"totalCount":"1","imdata":[
	{"fvExtTepPoolDef":{"attributes":{"extPoolId":"1","tepPool":"3.7.0.0/24","infraSVI":"3.7.0.30/32","fTep":"3.7.0.32/32"}}}
]}`

func TestTepPoolConfigMapData(t *testing.T) {
	var pools []tepPool
	for _, fixture := range []struct{ class, data string }{
		{podTepPoolClass, multiPodTepPoolResponse},
		{extTepPoolClass, extTepPoolResponse},
	} {
		var response apicapi.ApicResponse
		if err := json.Unmarshal([]byte(fixture.data), &response); err != nil {
			t.Fatal(err)
		}
		rows, err := parseTepPools(response, fixture.class)
		if err != nil {
			t.Fatal(err)
		}
		pools = append(pools, rows...)
	}

	data, err := tepPoolConfigMapData(pools)
	if err != nil {
		t.Fatal(err)
	}
	var got []tepPool
	if err := json.Unmarshal([]byte(data["pools.json"]), &got); err != nil {
		t.Fatal(err)
	}
	want := []tepPool{
		{netip.MustParsePrefix("10.3.0.0/16"), netip.MustParseAddr("10.3.0.30"), netip.MustParseAddr("10.3.0.32")},
		{netip.MustParsePrefix("10.2.0.0/16"), netip.MustParseAddr("10.2.0.30"), netip.MustParseAddr("10.2.0.32")},
		{netip.MustParsePrefix("10.0.0.0/16"), netip.MustParseAddr("10.0.0.30"), netip.MustParseAddr("10.0.0.32")},
		{netip.MustParsePrefix("3.7.0.0/24"), netip.MustParseAddr("3.7.0.30"), netip.MustParseAddr("3.7.0.32")},
	}
	if !slices.Equal(got, want) {
		t.Fatalf("got %+v, want %+v", got, want)
	}
}

func TestParsePodTepPools(t *testing.T) {
	for _, tt := range []struct {
		name, response, wantError string
		wantCount                 int
	}{
		{name: "lab response", response: podTepPoolResponse, wantCount: 1},
		{name: "empty class", response: `{"totalCount":"0","imdata":[]}`},
		{name: "missing imdata", response: `{}`, wantError: "missing imdata"},
		{name: "APIC error object", response: `{"imdata":[{"error":{"attributes":{"code":"403"}}}]}`, wantError: "unexpected APIC object"},
		{name: "invalid subnet", response: strings.Replace(podTepPoolResponse, "10.0.0.0/16", "10.0.0.0/99", 1), wantError: "invalid tepPool"},
		{name: "missing OpFlex address", response: strings.Replace(podTepPoolResponse, "10.0.0.30/27", "", 1), wantError: "invalid infraSVI"},
		{name: "unspecified FTEP", response: strings.Replace(podTepPoolResponse, "10.0.0.32/32", "0.0.0.0/32", 1), wantError: "invalid fTep"},
		{name: "numeric OpFlex address", response: strings.Replace(podTepPoolResponse, `"10.0.0.30/27"`, "30", 1), wantError: "invalid infraSVI"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			var response apicapi.ApicResponse
			if err := json.Unmarshal([]byte(tt.response), &response); err != nil {
				t.Fatal(err)
			}
			pools, err := parseTepPools(response, podTepPoolClass)
			if tt.wantError != "" {
				if err == nil || !strings.Contains(err.Error(), tt.wantError) || pools != nil {
					t.Fatalf("got pools %v and error %v, want no pools and error containing %q", pools, err, tt.wantError)
				}
				return
			}
			if err != nil || len(pools) != tt.wantCount {
				t.Fatalf("got pools %v and error %v, want %d pools", pools, err, tt.wantCount)
			}
			if tt.wantCount == 1 {
				want := tepPool{
					Subnet:            netip.MustParsePrefix("10.0.0.0/16"),
					OpflexBootstrapIP: netip.MustParseAddr("10.0.0.30"),
					VxlanFtepIP:       netip.MustParseAddr("10.0.0.32"),
				}
				if pools[0] != want {
					t.Fatalf("got %+v, want %+v", pools[0], want)
				}
			}
		})
	}
}
