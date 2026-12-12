package runner

import (
	"context"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"testing"
	"time"

	"covey/internal/homestore"
	"github.com/google/uuid"
	v1 "k8s.io/api/core/v1"
	meta "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/kubernetes/fake"
)

func kubeFixture() (*Kubernetes, *fake.Clientset) {
	c := fake.NewSimpleClientset()
	n := NewNode(uuid.New(), uuid.New(), &Docker{}, nil)
	k := &Kubernetes{dnsServer: "10.96.0.10", core: c.CoreV1(), net: c.NetworkingV1(), runner: n.RunnerID.String(), node: n, helper: "runner", ns: "covey-sandboxes"}
	return k, c
}
func TestIsolatedWorkplaces(t *testing.T) {
	k, c := kubeFixture()
	ctx := t.Context()
	for _, id := range []uuid.UUID{uuid.New(), uuid.New()} {
		if err := k.claim(ctx, id); err != nil {
			t.Fatal(err)
		}
		if err := k.claim(ctx, id); err != nil {
			t.Fatal(err)
		}
		p := k.sandboxPod(StartSandbox{AgentID: id, Image: "base", EgressToken: "test"}, nil, "/opt/engine")
		dns := p.Spec.DNSConfig
		if p.Spec.DNSPolicy != v1.DNSNone || dns == nil || len(dns.Nameservers) != 1 || dns.Nameservers[0] != k.dnsServer || len(dns.Searches) != 1 || dns.Searches[0] != p.Name+".covey-sandboxes.svc.cluster.local" {
			t.Fatal("agent must use only its own service search domain")
		}
		p.UID = types.UID(id.String())
		if *p.Spec.RuntimeClassName != "covey-gvisor" || *p.Spec.AutomountServiceAccountToken || len(p.Spec.InitContainers) != 1 || p.Spec.Containers[1].VolumeMounts[0].SubPath != "homes/"+id.String() {
			t.Fatal("unsafe pod")
		}
		if err := k.serviceNetwork(ctx, p, id); err != nil {
			t.Fatal(err)
		}
		for _, dir := range []string{"-in", "-out"} {
			pol, e := c.NetworkingV1().NetworkPolicies(k.ns).Get(ctx, p.Name+dir, meta.GetOptions{})
			if e != nil || pol.Spec.PodSelector.MatchLabels[agentKey] != id.String() || pol.OwnerReferences[0].UID != p.UID {
				t.Fatal("wrong policy", e)
			}
		}
		svc, e := c.CoreV1().Services(k.ns).Get(ctx, p.Name, meta.GetOptions{})
		if e != nil || svc.Spec.Selector[agentKey] != id.String() || svc.Spec.ClusterIP != "None" {
			t.Fatal("wrong DNS scope", e)
		}
	}
	claims, _ := c.CoreV1().PersistentVolumeClaims(k.ns).List(ctx, meta.ListOptions{})
	if len(claims.Items) != 2 || claims.Items[0].Spec.AccessModes[0] != v1.ReadWriteOncePod {
		t.Fatal("writers not fenced")
	}
	k.runner = "another"
	if k.claim(ctx, uuid.MustParse(claims.Items[0].Labels[agentKey])) == nil {
		t.Fatal("claimed foreign home")
	}
}
func TestKubeRejectsUnapproved(t *testing.T) {
	k, _ := kubeFixture()
	if _, _, e := k.Start(t.Context(), StartSandbox{AgentID: uuid.New(), OrgID: k.node.OrgID, EgressToken: "token", Image: "unknown"}); e == nil {
		t.Fatal("unknown image")
	}
	if _, e := k.Pull(t.Context(), "unknown"); e == nil {
		t.Fatal("unknown pull")
	}
}
func TestHomeChannelSync(t *testing.T) {
	k, _ := kubeFixture()
	n := k.node
	id := uuid.New()
	store, err := homestore.NewDir(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	n.Blobs = store
	dir := t.TempDir()
	home := filepath.Join(dir, "homes", id.String())
	if e := os.MkdirAll(home, 0700); e != nil {
		t.Fatal(e)
	}
	if e := os.WriteFile(filepath.Join(home, "note"), []byte("persistent"), 0600); e != nil {
		t.Fatal(e)
	}
	in, send := io.Pipe()
	recv, out := io.Pipe()
	defer send.Close()
	defer recv.Close()
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	control, transport := NewInProc()
	go func() {
		p := &homePipe{in: json.NewDecoder(in), out: json.NewEncoder(out)}
		var q homeRequest
		e := p.in.Decode(&q)
		if e == nil {
			e = serveHome(ctx, p, q, dir)
		}
		out.CloseWithError(e)
	}()
	q := homeRequest{Agent: id, Sync: &SyncHome{OrgID: n.OrgID, AgentID: id}}
	// The in-process transport buffers this small transfer. Wait for the
	// final frame before closing either end, even after the snapshot reply.
	if err := exchangeHome(ctx, n, transport, "hello", q, recv, send); err != nil {
		t.Fatal(err)
	}
	for {
		m, e := control.Receive(ctx)
		if e != nil {
			t.Fatal(e)
		}
		if m.Type != TypeHomeSynced {
			continue
		}
		r, e := decode[HomeSynced](m)
		if e != nil || r.Err != "" || r.ManifestHash == "" || m.ID != "hello" {
			t.Fatal(r, e)
		}
		manifest, e := homestore.Load(ctx, n.Blobs, n.OrgID, r.ManifestHash)
		if e != nil {
			t.Fatal(e)
		}
		dest := t.TempDir()
		if _, err := homestore.Materialize(ctx, n.Blobs, n.OrgID, dest, manifest); err != nil {
			t.Fatal(err)
		}
		data, err := os.ReadFile(filepath.Join(dest, "note"))
		if err != nil || string(data) != "persistent" {
			t.Fatal("restore mismatch", err)
		}
		break
	}
}

func TestKubeAdoptAndStop(t *testing.T) {
	k, c := kubeFixture()
	ctx := t.Context()
	id := uuid.New()
	p := k.sandboxPod(StartSandbox{AgentID: id, Image: "base"}, nil, "")
	p.UID = "old"
	p.Status.ContainerStatuses = []v1.ContainerStatus{{Name: "agent", State: v1.ContainerState{Running: &v1.ContainerStateRunning{}}}}
	pods := c.CoreV1().Pods(k.ns)
	if _, err := pods.Create(ctx, p, meta.CreateOptions{}); err != nil {
		t.Fatal(err)
	}
	found, err := k.Running(ctx)
	if err != nil || len(found) != 1 || found[0].AgentID != id {
		t.Fatal(found, err)
	}
	if err = k.Stop(ctx, p.Name); err != nil {
		t.Fatal(err)
	}
	if err = k.Stop(ctx, p.Name); err != nil {
		t.Fatal("idempotent stop", err)
	}
}
