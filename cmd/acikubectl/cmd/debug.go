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

package cmd

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	kubecontext "context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"time"

	"k8s.io/apimachinery/pkg/util/intstr"

	v1 "k8s.io/api/core/v1"
	discoveryv1 "k8s.io/api/discovery/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes"

	"github.com/spf13/cobra"
)

var logFileSize string
var dropLogFilenamePattern = regexp.MustCompile(`^[A-Za-z0-9_.-]+$`)

func getNodes() (*v1.NodeList, error) {
	kubeClient := initClientPrintError()
	if kubeClient == nil {
		fmt.Fprintln(os.Stderr, "Could not get kubeclient", nil)
		return nil, nil
	}

	nodes, err :=
		kubeClient.CoreV1().Nodes().List(kubecontext.TODO(), metav1.ListOptions{})
	if err != nil {
		fmt.Fprintln(os.Stderr, "Could not list nodes:", err)
	}

	return nodes, err
}

func getDropLogFile(kubeClient kubernetes.Interface, systemNamespace string) string {
	cfgMap, err := kubeClient.CoreV1().ConfigMaps(systemNamespace).Get(kubecontext.TODO(), "acc-provision-config", metav1.GetOptions{})
	if err != nil {
		fmt.Fprintln(os.Stderr, "Could not get acc-provision-config configmap:", err)
		return ""
	}

	var result map[string]interface{}
	if err = json.Unmarshal([]byte(cfgMap.Data["spec"]), &result); err != nil {
		fmt.Fprintln(os.Stderr, "Could not unmarshal configMap spec:", err)
		return ""
	}

	accProvisionInput, ok := result["acc_provision_input"].(map[string]interface{})
	if !ok {
		fmt.Fprintln(os.Stderr, "[warn] acc_provision_input is absent in configMap, skipping droplog collection")
		return ""
	}

	dropLogConfig, ok := accProvisionInput["drop_log_config"].(map[string]interface{})
	if !ok {
		fmt.Fprintln(os.Stderr, "[warn] drop_log_config is absent in acc_provision_input, skipping droplog collection")
		return ""
	}

	redirectDropLogs, ok := dropLogConfig["opflex_redirect_drop_logs"].(string)
	if !ok || redirectDropLogs == "" || redirectDropLogs == "syslog" {
		return ""
	}
	if redirectDropLogs == "." || redirectDropLogs == ".." || !dropLogFilenamePattern.MatchString(redirectDropLogs) {
		fmt.Fprintln(os.Stderr, "[warn] invalid drop log filename, skipping droplog collection")
		return ""
	}

	return redirectDropLogs
}

func getLogFileSize() (string, error) {
	kubeClient := initClientPrintError()
	if kubeClient == nil {
		fmt.Fprintln(os.Stderr, "Could not get kubeclient", nil)
		return "", nil
	}

	cfgMap, err :=
		kubeClient.CoreV1().ConfigMaps("aci-containers-system").Get(kubecontext.TODO(), "acc-provision-config", metav1.GetOptions{})
	if err != nil {
		fmt.Fprintln(os.Stderr, "Could not get config-map:", err)
		return "", err
	}

	var result map[string]interface{}
	if err = json.Unmarshal([]byte(cfgMap.Data["spec"]), &result); err != nil {
		fmt.Fprintln(os.Stderr, "Could not Unmarshall configMap:", err)
		return "", err
	}
	if _, ok := result["acc_provision_input"]; !ok {
		fmt.Fprintln(os.Stderr, "Acc-provision-input is empty in configMap")
		return "", nil
	}
	acc_provision_input := result["acc_provision_input"].(map[string]interface{})
	if _, ok := acc_provision_input["logging"]; !ok {
		fmt.Fprintln(os.Stderr, "Logging is not provided in acc-provision-input")
		return "", nil
	}
	logging := acc_provision_input["logging"].(map[string]interface{})
	if _, ok := logging["size"]; !ok {
		fmt.Fprintln(os.Stderr, "Size is not provided in logging of acc-provision-input")
		return "", nil
	}
	size := logging["size"].(float64)
	return strconv.Itoa(int(size)), err
}

func execKubectl(args []string, out io.Writer) error {
	baseargs := []string{"--kubeconfig", kubeconfig, "--context", context}
	var argsNoPipe, argsAfterPipe []string
	for i, str := range args {
		if str == "|" {
			argsAfterPipe = args[i+2:]
			break
		}
		argsNoPipe = append(argsNoPipe, str)
	}
	if len(argsAfterPipe) != 0 {
		cmd1 := exec.Command("kubectl", append(baseargs, argsNoPipe...)...)
		cmd2 := exec.Command("tail", argsAfterPipe...)

		reader, writer := io.Pipe()
		var buf bytes.Buffer
		cmd1.Stdout = writer
		cmd2.Stdin = reader
		cmd2.Stdout = &buf

		err := cmd1.Start()
		if err != nil {
			return err
		}
		err = cmd2.Start()
		if err != nil {
			return err
		}

		cmd1.Wait()
		writer.Close()

		cmd2.Wait()
		reader.Close()

		io.Copy(out, &buf)
	} else {
		cmd := exec.Command("kubectl", append(baseargs, argsNoPipe...)...)
		cmd.Stdout = out
		cmd.Stderr = os.Stderr
		err := cmd.Start()
		if err != nil {
			return err
		}
		cmd.Wait()
	}
	return nil
}

type reportCmdElem struct {
	name           string
	args           []string
	skipOutputFile bool
}

type reportNodeCmd struct {
	path     string
	cont     string
	selector string
	args     []string
	argFunc  nodeCmdArgFunc
}

func addFileToTarball(path string, tarWriter *tar.Writer) error {
	file, err := os.Open(path)
	if err != nil {
		fmt.Fprintln(os.Stderr, "Can not open the file", path)
		return err
	}
	defer file.Close()

	if stat, err := file.Stat(); err == nil {
		// now lets create the header as needed for this file within the tarball
		header := new(tar.Header)
		header.Name = "cluster-report/" + path
		header.Size = stat.Size()
		header.Mode = 0644
		header.ModTime = time.Now()
		// write the header to the tarball archive
		if err := tarWriter.WriteHeader(header); err != nil {
			fmt.Fprintf(os.Stderr, "Can not write file %s header to tarball", path)
			return err
		}
		// copy the file data to the tarball
		if _, err := io.Copy(tarWriter, file); err != nil {
			fmt.Fprintf(os.Stderr, "Can not copy file %s to tarball", path)
			return err
		}
	}
	return nil
}

func createTarForClusterReport(tarWriter *tar.Writer) error {
	// Create tar file out for all kubectl cp files
	createTarCmd := exec.Command("tar", "-cvf", "hostfiles.tar", "hostfiles/")
	err := createTarCmd.Run()
	if err != nil {
		fmt.Fprintln(os.Stderr, "Error while running command")
		return err
	}

	// write hostfiles.tar file to cluster-report tar
	err = addFileToTarball("hostfiles.tar", tarWriter)
	if err != nil {
		fmt.Fprintln(os.Stderr, "Could not add hostfiles.tar to cluster-report tar")
		return err
	}

	// Create tar file for pod logs
	createTarCmd = exec.Command("tar", "-cvf", "pod-logs.tar", "pod-logs")
	err = createTarCmd.Run()
	if err != nil {
		fmt.Fprintln(os.Stderr, "Error while running command")
		return err
	}

	// write pod-logs.tar file to cluster-report tar
	err = addFileToTarball("pod-logs.tar", tarWriter)
	if err != nil {
		fmt.Fprintln(os.Stderr, "Could not add pod-logs.tar to cluster-report tar")
		return err
	}

	// Create tar file for drop logs if the directory exists
	if _, statErr := os.Stat("droplogs"); statErr == nil {
		createTarCmd = exec.Command("tar", "-cvf", "droplogs.tar", "droplogs")
		err = createTarCmd.Run()
		if err != nil {
			fmt.Fprintln(os.Stderr, "Error while running command")
			return err
		}

		// write droplogs.tar file to cluster-report tar
		err = addFileToTarball("droplogs.tar", tarWriter)
		if err != nil {
			fmt.Fprintln(os.Stderr, "Could not add droplogs.tar to cluster-report tar")
			return err
		}
	}

	// Delete tar and cluster-report/files dir
	deleteCmds := []string{"rm -rf cluster-report/",
		"rm -rf hostfiles.tar",
		"rm -rf hostfiles",
		"rm -rf pod-logs.tar",
		"rm -rf pod-logs",
		"rm -rf droplogs.tar",
		"rm -rf droplogs",
	}

	for _, cmd := range deleteCmds {
		cmdOp := exec.Command("/bin/sh", "-c", cmd)
		err = cmdOp.Run()
		if err != nil {
			fmt.Fprintln(os.Stderr, "Error while running command ", cmd)
			return err
		}
	}

	return nil
}

func clusterReport(cmd *cobra.Command, args []string) {
	logFileSize, _ = getLogFileSize()
	if logFileSize == "" {
		fmt.Fprintln(os.Stderr, "Generating cluster report with complete logs of containers.")
	}
	output, err := cmd.PersistentFlags().GetString("output")
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return
	}
	if output == "" {
		fmt.Fprintln(os.Stderr, "Output file not specified (use --output)")
		return
	}

	kubeClient := initClientPrintError()
	if kubeClient == nil {
		return
	}

	systemNamespace, err := findSystemNamespace(kubeClient)
	if err != nil {
		fmt.Fprintln(os.Stderr,
			"Could not find aci-containers system namespace:", err)
		return
	}

	collectPodLogs(kubeClient, systemNamespace)

	ipam_path := "-o=jsonpath={range.items[*]}{@.metadata.name}\n{@.metadata.annotations.opflex\\.cisco\\.com/pod-network-ranges}\n"

	cmds := []reportCmdElem{
		{
			name: "cluster-report/logs/controller/acc.log",
			args: accLogCmdArgs(systemNamespace),
		},
		{
			name: "cluster-report/logs/controller/controller-config.log",
			args: controllerConfigCmdArgs(systemNamespace),
		},
		{
			name: "cluster-report/logs/controller/controller-status.log",
			args: controllerStatusCmdArgs(systemNamespace),
		},
		{
			name: "cluster-report/logs/controller/acc-version.log",
			args: accVersionCmdArgs(systemNamespace),
		},
		{
			name: "cluster-report/logs/operator/acioperator.log",
			args: acioperatorLogCmdArgs(systemNamespace),
		},
		{
			name: "cluster-report/logs/operator/accprovisionoperator.log",
			args: accprovisionoperatorLogCmdArgs(systemNamespace),
		},
		{
			name: "cluster-report/status/get_nodes_status.log",
			args: []string{"-n", systemNamespace, "get", "nodes", "-o", "yaml"},
		},
		{
			name: "cluster-report/status/controller_deployment_status.log",
			args: []string{"-n", systemNamespace, "get", "deployment",
				"aci-containers-controller", "-o", "yaml"},
		},
		{
			name: "cluster-report/status/acioperator_deployment_status.log",
			args: []string{"-n", systemNamespace, "get", "deployment",
				"aci-containers-operator", "-o", "yaml"},
		},
		{
			name: "cluster-report/status/host_daemonset_status.log",
			args: []string{"-n", systemNamespace, "get", "daemonset",
				"aci-containers-host", "-o", "yaml"},
		},
		{
			name: "cluster-report/status/ovs_daemonset_status.log",
			args: []string{"-n", systemNamespace, "get", "daemonset",
				"aci-containers-openvswitch", "-o", "yaml"},
		},
		{
			name: "cluster-report/status/pods_status.log",
			args: []string{"get", "pods", "--all-namespaces", "--output=wide"},
		},
		{
			name: "cluster-report/status/services_status.log",
			args: []string{"get", "services", "--all-namespaces"},
		},
		{
			name: "cluster-report/status/cluster-info.log",
			args: []string{"cluster-info"},
		},
		{
			name: "cluster-report/status/configmap_controller.log",
			args: []string{"-n", systemNamespace, "get", "configmap", "aci-containers-config", "-o", "yaml"},
		},
		{
			name: "cluster-report/status/configmap_snatoperator.log",
			args: []string{"-n", systemNamespace, "get", "configmap", "snat-operator-config", "-o", "yaml"},
		},
		{
			name: "cluster-report/status/configmap_acioperator.log",
			args: []string{"-n", systemNamespace, "get", "configmap", "aci-operator-config", "-o", "yaml"},
		},
		{
			name: "cluster-report/status/configmap_accprovisionoperator.log",
			args: []string{"-n", systemNamespace, "get", "configmap", "acc-provision-config", "-o", "yaml"},
		},
		{
			name: "cluster-report/status/snat_policy.log",
			args: []string{"get", "snatpolicy", "-o", "yaml"},
		},
		{
			name: "cluster-report/status/snat_localinfo.log",
			args: []string{"-n", systemNamespace, "get", "snatlocalinfo", "-o", "yaml"},
		},
		{
			name: "cluster-report/status/snat_globalinfo.log",
			args: []string{"-n", systemNamespace, "get", "snatglobalinfo", "-o", "yaml"},
		},
		{
			name: "cluster-report/status/node_info.log",
			args: []string{"get", "nodeinfo", "--all-namespaces", "-o", "yaml"},
		},
		{
			name: "cluster-report/status/node_podifs.log",
			args: []string{"get", "nodepodifs", "--all-namespaces", "-o", "yaml"},
		},
		{
			name: "cluster-report/status/erspan_policy.log",
			args: []string{"get", "erspanpolicy", "--all-namespaces", "-o", "yaml"},
		},
		{
			name: "cluster-report/status/netflow_policy.log",
			args: []string{"get", "netflowpolicy", "--all-namespaces", "-o", "yaml"},
		},
		{
			name: "cluster-report/status/qos_policy.log",
			args: []string{"get", "qospolicy", "--all-namespaces", "-o", "yaml"},
		},
		{
			name: "cluster-report/logs/versions/kubectl_version.log",
			args: []string{"version"},
		},
		{
			name: "cluster-report/status/get_aci_namespace_status.log",
			args: []string{"get", "-n", systemNamespace, "all", "-o", "yaml"},
		},
		{
			name: "cluster-report/status/ipam_details_all_nodes.log",
			args: []string{"get", "nodes", ipam_path},
		},
		{
			name: "cluster-report/status/network_policy.log",
			args: []string{"get", "networkpolicy", "--all-namespaces", "-o", "yaml"},
		},
	}

	// Get all nodes of k8s cluster
	nodes, _ := getNodes()

	nodeItems := []reportNodeCmd{
		{
			path:     "cluster-report/logs/node-%s/opflex-agent.log",
			cont:     "opflex-agent",
			selector: opflexAgentSelector,
			argFunc:  nodeLogCmdArgs,
		},
		{
			path:     "cluster-report/logs/node-%s/mcast-daemon.log",
			cont:     "mcast-daemon",
			selector: mcastDaemonSelector,
			argFunc:  nodeLogCmdArgs,
		},
		{
			path:     "cluster-report/logs/node-%s/aci-containers-host.log",
			cont:     "aci-containers-host",
			selector: hostAgentSelector,
			argFunc:  nodeLogCmdArgs,
		},
		{
			path:     "cluster-report/logs/node-%s/host-ipam.log",
			cont:     "aci-containers-host",
			selector: hostAgentSelector,
			argFunc:  hostAgentLogCmdArgs,
			args:     []string{"--", "curl", "-s", "localhost:8090/ipam"},
		},
		{
			path:     "cluster-report/logs/node-%s/host-status.log",
			cont:     "aci-containers-host",
			selector: hostAgentSelector,
			argFunc:  hostAgentLogCmdArgs,
			args:     []string{"--", "curl", "-s", "localhost:8090/status"},
		},
		{
			path:     "cluster-report/logs/node-%s/host-services.log",
			cont:     "aci-containers-host",
			selector: hostAgentSelector,
			argFunc:  hostAgentLogCmdArgs,
			args:     []string{"--", "curl", "-s", "localhost:8090/services"},
		},
		{
			path:     "cluster-report/logs/node-%s/host-config.log",
			cont:     "aci-containers-host",
			selector: hostAgentSelector,
			argFunc:  hostAgentLogCmdArgs,
			args:     []string{"--", "curl", "-s", "localhost:8090/config"},
		},
		{
			path:     "cluster-report/logs/node-%s/host-endpoints.log",
			cont:     "aci-containers-host",
			selector: hostAgentSelector,
			argFunc:  hostAgentLogCmdArgs,
			args:     []string{"--", "curl", "-s", "localhost:8090/endpoints"},
		},
		{
			path:     "cluster-report/logs/node-%s/aci-containers-openvswitch.log",
			cont:     "aci-containers-openvswitch",
			selector: openvswitchSelector,
			argFunc:  nodeLogCmdArgs,
		},
		{
			path:     "cluster-report/cmds/node-%s/agent-version-githash.log",
			cont:     "opflex-agent",
			selector: opflexAgentSelector,
			argFunc:  inspectArgs,
			args:     []string{"-v"},
		},
		{
			path:     "cluster-report/cmds/node-%s/gbp-inspect.log",
			cont:     "opflex-agent",
			selector: opflexAgentSelector,
			argFunc:  inspectArgs,
			args:     []string{"-rfpq", "DmtreeRoot", "-t", "dump"},
		},
		{
			path:     "cluster-report/cmds/node-%s/gbp-unresolved.log",
			cont:     "opflex-agent",
			selector: opflexAgentSelector,
			argFunc:  inspectArgs,
			args:     []string{"-urq", "DmtreeRoot"},
		},
		{
			path:     "cluster-report/cmds/node-%s/opflex-agent-conn-status.log",
			cont:     "opflex-agent",
			selector: opflexAgentSelector,
			argFunc:  otherNodeArgs,
			args:     []string{"sh", "-c", "netstat -antp | grep 8009"},
		},
		{
			path:     "cluster-report/cmds/node-%s/ovs-ofctl-show-int.log",
			cont:     "aci-containers-openvswitch",
			selector: openvswitchSelector,
			argFunc:  ovsOfCtlArgs,
			args:     []string{"show", "br-int"},
		},
		{
			path:     "cluster-report/cmds/node-%s/ovs-ofctl-show-access.log",
			cont:     "aci-containers-openvswitch",
			selector: openvswitchSelector,
			argFunc:  ovsOfCtlArgs,
			args:     []string{"show", "br-access"},
		},
		{
			path:     "cluster-report/cmds/node-%s/ovs-ofctl-dump-flows-int.log",
			cont:     "aci-containers-openvswitch",
			selector: openvswitchSelector,
			argFunc:  ovsOfCtlArgs,
			args:     []string{"dump-flows", "br-int"},
		},
		{
			path:     "cluster-report/cmds/node-%s/ovs-ofctl-dump-flows-access.log",
			cont:     "aci-containers-openvswitch",
			selector: openvswitchSelector,
			argFunc:  ovsOfCtlArgs,
			args:     []string{"dump-flows", "br-access"},
		},
		{
			path:     "cluster-report/cmds/node-%s/ovs-vsctl-show.log",
			cont:     "aci-containers-openvswitch",
			selector: openvswitchSelector,
			argFunc:  ovsVsCtlArgs,
			args:     []string{"show"},
		},
		{
			path:     "cluster-report/cmds/node-%s/ip-a.log",
			cont:     "aci-containers-host",
			selector: hostAgentSelector,
			argFunc:  hostAgentLogCmdArgs,
			args:     []string{"--", "ip", "a"},
		},
		{
			path:     "cluster-report/cmds/node-%s/ip-r.log",
			cont:     "aci-containers-host",
			selector: hostAgentSelector,
			argFunc:  hostAgentLogCmdArgs,
			args:     []string{"--", "ip", "r"},
		},
		{
			path:     "cluster-report/cmds/node-%s/ovs-conf-db.log",
			cont:     "aci-containers-openvswitch",
			selector: openvswitchSelector,
			argFunc:  otherNodeArgs,
			args:     []string{"cat", "/usr/local/etc/openvswitch/conf.db"},
		},
	}

	// Collect drop logs from all nodes if redirected to a file
	const dropLogDir = "/usr/local/var/lib/opflex-agent-ovs-logs"
	const legacyDropLogDir = "/usr/local/var/log"
	dropLogFile := getDropLogFile(kubeClient, systemNamespace)
	if dropLogFile != "" {
		fmt.Fprintf(os.Stderr, "Drop log file configured: %s, collecting from all nodes (including rotated files)\n", dropLogFile)
	} else {
		fmt.Fprintln(os.Stderr, "opflex_redirect_drop_logs is not enabled, skipping droplog collection")
	}

	nodePodMap := make(map[string]string)
	for ix := range nodes.Items {
		for index := range nodeItems {
			key := nodes.Items[ix].Name + ";" + nodeItems[index].selector
			podName, cached := nodePodMap[key]
			if !cached {
				podName, err = podForNode(kubeClient, systemNamespace,
					nodes.Items[ix].Name, nodeItems[index].selector)
				if err != nil {
					fmt.Fprintln(os.Stderr, err)
					continue
				}
			}
			// Prepare kubectl cp command for opflex-agent-ovs
			tempName := fmt.Sprintf("hostfiles/node-%s/opflex-agent-ovs/", nodes.Items[ix].Name)
			cmds = append(cmds, reportCmdElem{
				name: tempName,
				args: []string{"cp", systemNamespace + "/" + podName + ":" +
					"/usr/local/var/lib/opflex-agent-ovs", tempName},
				skipOutputFile: true,
			}, reportCmdElem{
				name: fmt.Sprintf(nodeItems[index].path, nodes.Items[ix].Name),
				args: nodeItems[index].argFunc(systemNamespace, podName,
					nodeItems[index].cont, nodeItems[index].args),
			})

			//Prepare kubectl cp command for aci-conatiners-host
			veth_mode := os.Getenv("GENERIC_VETH_MODE")
			metadata_path := ""
			// Check if the environment variable is set
			if veth_mode != "True" {
				tempName = fmt.Sprintf("hostfiles/node-%s/aci-containers/k8s-pod-network/", nodes.Items[ix].Name)
				metadata_path = "/usr/local/var/lib/aci-containers/k8s-pod-network"
			} else {
				tempName = fmt.Sprintf("hostfiles/node-%s/aci-containers/generic-veth/", nodes.Items[ix].Name)
				metadata_path = "/usr/local/var/lib/aci-containers/generic-veth"
			}

			cmds = append(cmds, reportCmdElem{
				name: tempName,
				args: []string{"cp", systemNamespace + "/" + podName + ":" +
					metadata_path, tempName},
				skipOutputFile: true,
			})
		}
		//Prepare kubectl exec command for aci-conatiners-host version
		tempName := fmt.Sprintf("cluster-report/logs/node-%s/aci-containers-host-version.log", nodes.Items[ix].Name)
		cmds = append(cmds, reportCmdElem{
			name: tempName,
			args: aciContainerHostVersionCmdArgs(systemNamespace),
		})

		// Collect drop log files (base + rotated like droplog.1, droplog.2, etc.)
		if dropLogFile != "" {
			dropLogKey := nodes.Items[ix].Name + ";" + opflexAgentSelector
			podName, cached := nodePodMap[dropLogKey]
			if !cached {
				podName, err = podForNode(kubeClient, systemNamespace,
					nodes.Items[ix].Name, opflexAgentSelector)
				if err != nil {
					fmt.Fprintln(os.Stderr, "Could not find pod for drop log collection on node", nodes.Items[ix].Name, ":", err)
					continue
				}
			}
			// Older opflex-agent images still write to the legacy directory.
			const listDropLogs = `
for dir in "$1" "$2"; do
    [ -d "$dir" ] || continue
    files=$(find "$dir" -maxdepth 1 -type f \( -name "$3" -o -name "$3.*" \)) || exit 1
    if [ -n "$files" ]; then
        printf '%s\n' "$files"
        exit 0
    fi
done`
			var listBuf bytes.Buffer
			listArgs := otherNodeArgs(systemNamespace, podName, "opflex-agent",
				[]string{"sh", "-c", listDropLogs, "list-droplogs", dropLogDir, legacyDropLogDir, dropLogFile})
			listErr := execKubectl(listArgs, &listBuf)
			if listErr == nil && strings.TrimSpace(listBuf.String()) != "" {
				files := strings.Split(strings.TrimSpace(listBuf.String()), "\n")
				for _, remoteFilePath := range files {
					remoteFilePath = strings.TrimSpace(remoteFilePath)
					if remoteFilePath == "" {
						continue
					}
					// Extract the filename from the full path
					parts := strings.Split(remoteFilePath, "/")
					fileName := parts[len(parts)-1]
					tempName := fmt.Sprintf("droplogs/node-%s/%s", nodes.Items[ix].Name, fileName)
					cmds = append(cmds, reportCmdElem{
						name:           tempName,
						args:           []string{"cp", systemNamespace + "/" + podName + ":" + remoteFilePath, tempName},
						skipOutputFile: true,
					})
				}
			} else {
				fmt.Fprintln(os.Stderr, "No drop log files found on node", nodes.Items[ix].Name)
			}
		}
	}
	output, outfile, err := getOutfile(output)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return
	}
	defer outfile.Close()

	gzWriter := gzip.NewWriter(outfile)
	tarWriter := tar.NewWriter(gzWriter)
	now := time.Now()
	hasErrors := false
	// Execute kubectl commands
	for _, cmd := range cmds {
		buffer := new(bytes.Buffer)

		fmt.Fprintln(os.Stderr, "Running command: kubectl", strings.Join(cmd.args, " "))
		err := execKubectl(cmd.args, buffer)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			hasErrors = true
			continue
		}
		//To avoid having double hostfiles
		if !cmd.skipOutputFile {
			tarWriter.WriteHeader(&tar.Header{
				Name:    cmd.name,
				Mode:    0644,
				ModTime: now,
				Size:    int64(buffer.Len()),
			})
			buffer.WriteTo(tarWriter)
		}
	}

	createTarForClusterReport(tarWriter)

	tarWriter.Close()
	gzWriter.Close()
	if hasErrors {
		fmt.Fprintln(os.Stderr, "Wrote report (with errors) to", output)
	} else {
		fmt.Fprintln(os.Stderr, "Finished writing report to", output)
	}
}

func collectPodLogs(kubeClient kubernetes.Interface, systemNamespace string) {
	/*
		Collect pod logs.
		Collect *ALL* available log files in: /var/log/pods/<namespace>_<pod_name>_<poduid>/<container>
		e.g
			/var/log/pods/aci-containers-system_aci-containers-host-<uid>/opflex-agent/*
			/var/log/pods/aci-containers-system_aci-containers-host-<uid>/mcast-daemon/*
			/var/log/pods/aci-containers-system_aci-containers-host-<uid>/aci-containers-host/*
			/var/log/pods/aci-containers-system_aci-containers-openvswitch-<uid>/aci-containers-openvswitch/*
			/var/log/pods/aci-containers-system_aci-containers-controller-<uid>/aci-containers-controller/*
			/var/log/pods/aci-containers-system_aci-containers-operator-<uid>/aci-containers-operator/*
	*/

	pod_logs_dir := "pod-logs"
	err := os.MkdirAll(pod_logs_dir, os.ModePerm)
	if err != nil {
		fmt.Println(err)
	}

	pods, _ := ListPods(kubeClient, systemNamespace)

	// create slice of kubectl pod log collect cmds
	pod_logs_cmds := make([]string, 0)

	for _, pod := range pods.Items {
		podname := pod.Name
		poduid := fmt.Sprintf("%v", pod.UID)
		container := ""
		// fmt.Println("Pod details - ", pod)
		if strings.Contains(podname, "aci-containers-host") {
			container = "aci-containers-host"
		} else if strings.Contains(podname, "aci-containers-controller") {
			container = "aci-containers-controller"
		} else if strings.Contains(podname, "aci-containers-openvswitch") {
			container = "aci-containers-openvswitch"
		} else if strings.Contains(podname, "aci-containers-operator") {
			container = "aci-containers-operator"
		} else {
			continue
		}
		cmd := []string{"kubectl", "--kubeconfig", kubeconfig, "-n", systemNamespace, "exec", podname, "-c", container,
			"--", "tar cfh - var/log/pods/" + systemNamespace + "_" + podname + "_" + poduid,
			"| tar xf - -C", pod_logs_dir, "--strip-components=3"}

		pod_logs_cmds = append(pod_logs_cmds, strings.Join(cmd, " "))
	}

	// execute all pod_log_cmds one by one
	for _, value := range pod_logs_cmds {
		run_cmd := exec.Command("/bin/sh", "-c", value)
		fmt.Println("Running command: ", run_cmd)
		var stderr bytes.Buffer
		run_cmd.Stderr = &stderr
		err := run_cmd.Run()
		if err != nil {
			fmt.Println(fmt.Sprint(err) + " : " + stderr.String())
		}
	}
}

func ListPods(kubeClient kubernetes.Interface, systemNamespace string) (*v1.PodList, error) {
	pods, err := kubeClient.CoreV1().Pods(systemNamespace).List(kubecontext.TODO(), metav1.ListOptions{})
	if err != nil {
		fmt.Fprintln(os.Stderr, "Could not get aci pods list:", err)
		return nil, err
	}
	return pods, nil
}

func getOutfile(output string) (string, *os.File, error) {
	if output == "-" {
		return "standard output", os.Stdout, nil
	} else {
		outfile, err := os.Create(output)
		if err != nil {
			return output, nil, err
		}
		return output, outfile, nil
	}
}

func accLogCmdArgs(systemNamespace string) []string {
	if logFileSize != "" {
		return []string{"-n", systemNamespace, "logs",
			"deployment/aci-containers-controller", "-c", "aci-containers-controller", "|", "tail", "-c", logFileSize}
	}
	return []string{"-n", systemNamespace, "logs",
		"deployment/aci-containers-controller", "-c", "aci-containers-controller"}
}

func accprovisionoperatorLogCmdArgs(systemNamespace string) []string {
	if logFileSize != "" {
		return []string{"-n", systemNamespace, "logs",
			"deployment/aci-containers-operator", "-c", "acc-provision-operator", "|", "tail", "-c", logFileSize}
	}
	return []string{"-n", systemNamespace, "logs",
		"deployment/aci-containers-operator", "-c", "acc-provision-operator"}
}

func acioperatorLogCmdArgs(systemNamespace string) []string {
	if logFileSize != "" {
		return []string{"-n", systemNamespace, "logs",
			"deployment/aci-containers-operator", "-c", "aci-containers-operator", "|", "tail", "-c", logFileSize}
	}
	return []string{"-n", systemNamespace, "logs",
		"deployment/aci-containers-operator", "-c", "aci-containers-operator"}
}

func accVersionCmdArgs(systemNamespace string) []string {
	return []string{"-n", systemNamespace, "exec", "deployment/aci-containers-controller",
		"-c", "aci-containers-controller", "-i", "--",
		"aci-containers-controller", "--version"}
}

func controllerConfigCmdArgs(systemNamespace string) []string {
	return []string{"-n", systemNamespace, "exec", "deployment/aci-containers-controller",
		"-c", "aci-containers-controller", "--", "curl", "-s", "localhost:8091/config"}
}

func controllerStatusCmdArgs(systemNamespace string) []string {
	return []string{"-n", systemNamespace, "exec", "deployment/aci-containers-controller",
		"-c", "aci-containers-controller", "--", "curl", "-s", "localhost:8091/status"}
}

func aciContainerHostVersionCmdArgs(systemNamespace string) []string {
	return []string{"-n", systemNamespace, "exec", "daemonsets/aci-containers-host",
		"-c", "aci-containers-host", "-i", "--",
		"aci-containers-host-agent", "--version"}
}

func hostAgentLogCmdArgs(systemNamespace, podName, containerName string, args []string) []string {
	return append([]string{"-n", systemNamespace, "exec", podName,
		"-c", containerName}, args...)
}

type nodeCmdArgFunc func(string, string, string, []string) []string

func nodeLogCmdArgs(systemNamespace string, podName string,
	containerName string, args []string) []string {
	if logFileSize != "" {
		return []string{"-n", systemNamespace, "logs",
			podName, "-c", containerName, "|", "tail", "-c", logFileSize}
	}
	return []string{"-n", systemNamespace, "logs", podName, "-c", containerName}
}

func findSystemNamespace(kubeClient kubernetes.Interface) (string, error) {
	opts := metav1.ListOptions{
		LabelSelector: namespaceSelector,
	}
	namespaces, err :=
		kubeClient.CoreV1().Namespaces().List(kubecontext.TODO(), opts)
	if err != nil {
		return "", err
	}
	for ix := range namespaces.Items {
		return namespaces.Items[ix].Name, nil
	}
	return "kube-system", nil
}

func validNamespace(kubeClient kubernetes.Interface, namespace string) bool {
	namespaces, err :=
		kubeClient.CoreV1().Namespaces().List(kubecontext.TODO(), metav1.ListOptions{})
	if err != nil {
		return false
	}
	for ix := range namespaces.Items {
		if namespaces.Items[ix].Name == namespace {
			return true
		}

	}
	return false
}

func getPod(kubeClient kubernetes.Interface,
	Namespace string, podname string) (*v1.Pod, error) {

	pod, err := kubeClient.CoreV1().Pods(Namespace).Get(kubecontext.TODO(), podname, metav1.GetOptions{})

	return pod, err
}

func getSvc(kubeClient kubernetes.Interface,
	Namespace string, svcname string) (*v1.Service, error) {

	svc, err := kubeClient.CoreV1().Services(Namespace).Get(kubecontext.TODO(), svcname, metav1.GetOptions{})

	return svc, err
}

func findNodeByIP(kubeClient kubernetes.Interface, ip string) (string, error) {

	nodes, err := kubeClient.CoreV1().Nodes().List(kubecontext.TODO(), metav1.ListOptions{})
	if err != nil {
		return "", err
	}

	for _, node := range nodes.Items {
		for _, addr := range node.Status.Addresses {
			if addr.Type == "InternalIP" && addr.Address == ip {
				return node.Name, nil
			}
		}
	}

	return "", fmt.Errorf("Could not find node with IP:", ip)
}

func findEndpoint(kubeClient kubernetes.Interface, ip string, tcp_port int, svc *v1.Service) (*v1.Pod, error) {
	slices, err := kubeClient.DiscoveryV1().EndpointSlices(svc.Namespace).List(kubecontext.TODO(), metav1.ListOptions{
		LabelSelector: discoveryv1.LabelServiceName + "=" + svc.Name,
	})
	if err != nil {
		fmt.Printf("Error getting endpoint slices: %s\n", err.Error())
		return nil, err
	}
	for _, slice := range slices.Items {
		for _, endpoint := range slice.Endpoints {
			for _, addr := range endpoint.Addresses {
				if addr == ip && endpoint.TargetRef != nil {
					pod, err := kubeClient.CoreV1().Pods(endpoint.TargetRef.Namespace).Get(kubecontext.TODO(), endpoint.TargetRef.Name, metav1.GetOptions{})
					if err != nil {
						return nil, err
					}
					return pod, nil
				}
			}
		}
	}
	pod, err := findPodByIPAndTargetPort(kubeClient, ip, tcp_port, svc)
	if err != nil {
		return nil, err
	}

	return pod, nil
}

func findPodByIPAndTargetPort(kubeClient kubernetes.Interface, ip string, tcp_port int, svc *v1.Service) (*v1.Pod, error) {
	var targetPort int32

	for _, port := range svc.Spec.Ports {
		if port.Port == int32(tcp_port) {
			if port.TargetPort.Type == intstr.Int {
				targetPort = port.TargetPort.IntVal
			} else {
				return nil, fmt.Errorf("unsupported targetPort type")
			}
		}
	}

	pods, err := kubeClient.CoreV1().Pods("").List(kubecontext.TODO(), metav1.ListOptions{})
	if err != nil {
		return nil, fmt.Errorf("error listing pods: %s", err.Error())
	}

	for _, pod := range pods.Items {
		for _, status := range pod.Status.PodIPs {
			if status.IP == ip {
				for _, container := range pod.Spec.Containers {
					for _, port := range container.Ports {
						if port.ContainerPort == targetPort {
							return &pod, nil
						}
					}
				}
			}
		}
	}

	return nil, fmt.Errorf("No Pod with ip:%s and targetPort:%d found", ip, targetPort)
}
func podForNode(kubeClient kubernetes.Interface,
	systemNamespace string, node string, selector string) (string, error) {
	opts := metav1.ListOptions{
		LabelSelector: selector,
	}
	pods, err :=
		kubeClient.CoreV1().Pods(systemNamespace).List(kubecontext.TODO(), opts)
	if err != nil {
		return "", err
	}
	for ix := range pods.Items {
		if pods.Items[ix].Spec.NodeName == node {
			return pods.Items[ix].Name, nil
		}
	}
	return "", errors.New("Could not find pod on node: " + node)
}

const namespaceSelector = "network-plugin=aci-containers"
const opflexAgentSelector = "network-plugin=aci-containers,name=aci-containers-host"
const mcastDaemonSelector = "network-plugin=aci-containers,name=aci-containers-host"
const hostAgentSelector = "network-plugin=aci-containers,name=aci-containers-host"
const openvswitchSelector = "network-plugin=aci-containers,name=aci-containers-openvswitch"

func inspectArgs(systemNamespace string, podName string,
	containerName string, args []string) []string {
	return append([]string{"-n", systemNamespace, "exec",
		podName, "-c", containerName, "--", "gbp_inspect"}, args...)
}

func ovsVsCtlArgs(systemNamespace string, podName string, containerName string,
	args []string) []string {
	return append([]string{"-n", systemNamespace, "exec",
		podName, "-c", containerName, "--", "ovs-vsctl"}, args...)
}

func ovsOfCtlArgs(systemNamespace string, podName string, containerName string,
	args []string) []string {
	return append([]string{"-n", systemNamespace, "exec",
		podName, "-c", containerName, "--",
		"ovs-ofctl", "-OOpenFlow13"}, args...)
}

func otherNodeArgs(systemNamespace string, podName string,
	containerName string, args []string) []string {
	return append([]string{"-n", systemNamespace, "exec",
		podName, "-c", containerName, "--"}, args...)
}

var debugCmd = &cobra.Command{
	Use:   "debug",
	Short: "Commands to help diagnose problems with ACI containers",
	Long: `Commands in the debug section may be added, removed, or changed in
different versions of ACI Containers`,
	Example: `acikubectl debug cluster-report -o cluster-report.tar.gz`,
}

var reportCmd = &cobra.Command{
	Use:   "cluster-report",
	Short: "Generate a diagnostic report for your cluster",
	Long: `Generate a report containing diagnostic information related to ACI
containers, including logs, status, and other information.`,
	Run: clusterReport,
}

func init() {
	reportCmd.PersistentFlags().StringP("output", "o", "",
		"Output to the specified file")
	debugCmd.AddCommand(reportCmd)
	RootCmd.AddCommand(debugCmd)
}
