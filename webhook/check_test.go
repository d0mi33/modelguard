package main

import (
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

const servingPod = `{"metadata":{"name":"model","annotations":{
	"modelguard.io/scan-id":"a1","modelguard.io/model-path":"/models/m.pt",
	"kubectl.kubernetes.io/default-container":"app"}},
"spec":{
	"initContainers":[{"name":"download","image":"curl:8","env":[{"name":"URL","value":"s3://models"}]}],
	"containers":[
		{"name":"proxy","image":"proxy:1"},
		{"name":"app","image":"app:1","securityContext":{"runAsUser":1000},"resources":{"limits":{"cpu":"2"}},
		"env":[{"name":"VERSION","value":"v1"}],"volumeMounts":[
			{"name":"models","mountPath":"/models","subPathExpr":"$(VERSION)"},
			{"name":"token","mountPath":"/var/run/secrets/kubernetes.io/serviceaccount","readOnly":true}]}],
	"volumes":[{"name":"models","emptyDir":{"sizeLimit":"1Gi"}}]}}`

// applied does what the API server does with the patch.
func applied(t *testing.T, object string, resp *admissionResponse) string {
	t.Helper()
	var doc map[string]map[string]any
	var ops []struct {
		Op, Path string
		Value    any
	}
	if err := json.Unmarshal([]byte(object), &doc); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(resp.Patch, &ops); err != nil || resp.PatchType != "JSONPatch" {
		t.Fatalf("patch %q %q: %v", resp.PatchType, resp.Patch, err)
	}
	for _, op := range ops {
		field, ok := strings.CutPrefix(op.Path, "/spec/")
		if op.Op != "add" || !ok {
			t.Fatalf("unexpected %s %s", op.Op, op.Path)
		}
		doc["spec"][field] = op.Value
	}
	out, _ := json.Marshal(doc)
	return string(out)
}

func TestFileCheckIsAdded(t *testing.T) {
	wh := &webhook{api: scanAPI(t).URL, client: http.DefaultClient, image: "webhook:1"}
	patched := applied(t, servingPod, send(t, wh, "/mutate", servingPod))

	var p struct {
		Spec struct {
			InitContainers []container
			Volumes        []map[string]any
		}
	}
	if err := json.Unmarshal([]byte(patched), &p); err != nil {
		t.Fatal(err)
	}
	inits := p.Spec.InitContainers
	if len(inits) != 3 || inits[0].Name != "download" || inits[1].Image != "webhook:1" {
		t.Fatalf("init containers: %+v", inits)
	}
	check := inits[2]
	if check.Image != "app:1" || string(check.SecurityContext) != `{"runAsUser":1000}` ||
		string(check.Env) != `[{"name":"VERSION","value":"v1"}]` {
		t.Errorf("the check has to run as the app does: %+v", check)
	}
	for _, c := range inits[1:] {
		if string(c.Resources) != `{"limits":{"cpu":"2"}}` {
			t.Errorf("%s asks for %s", c.Name, c.Resources)
		}
	}
	if want := []string{"/modelguard/check", "verify", "abc123", "/models/m.pt"}; !reflect.DeepEqual(check.Command, want) {
		t.Errorf("command %q, want %q", check.Command, want)
	}
	want := []mount{
		{Name: "modelguard-check", MountPath: "/modelguard", ReadOnly: true},
		{Name: "models", MountPath: "/models", SubPathExpr: "$(VERSION)", ReadOnly: true},
	}
	if !reflect.DeepEqual(check.VolumeMounts, want) {
		t.Errorf("mounts %+v, want %+v", check.VolumeMounts, want)
	}
	if len(p.Spec.Volumes) != 2 || !strings.Contains(patched, `"sizeLimit":"1Gi"`) || !strings.Contains(patched, "s3://models") {
		t.Errorf("the rest of the pod changed: %s", patched)
	}

	if again := applied(t, patched, send(t, wh, "/mutate", patched)); again != patched {
		t.Errorf("a second run changed the pod\n%s\n%s", patched, again)
	}
	if resp := send(t, wh, "/validate", patched); !resp.Allowed {
		t.Errorf("refused: %s", resp.Status.Message)
	}
}

func TestPodsWithoutTheRightCheckAreRefused(t *testing.T) {
	wh := &webhook{api: scanAPI(t).URL, client: http.DefaultClient, image: "webhook:1"}
	patched := applied(t, servingPod, send(t, wh, "/mutate", servingPod))
	for name, object := range map[string]string{
		"no check":      servingPod,
		"other file":    strings.Replace(patched, `"abc123","/models/m.pt"`, `"abc123","/models/x.pt"`, 1),
		"other hash":    strings.Replace(patched, `"abc123","/models/m.pt"`, `"def456","/models/m.pt"`, 1),
		"other command": strings.Replace(patched, `"/modelguard/check","verify"`, `"/bin/true","verify"`, 1),
	} {
		if object == patched {
			t.Fatalf("%s: nothing was replaced", name)
		}
		if resp := send(t, wh, "/validate", object); resp.Allowed || !strings.Contains(resp.Status.Message, "file check") {
			t.Errorf("%s: %+v", name, resp)
		}
	}
}

func TestVerify(t *testing.T) {
	file := filepath.Join(t.TempDir(), "m.pt")
	if err := os.WriteFile(file, []byte("hello"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := verify("2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824", file); err != nil {
		t.Error(err)
	}
	if err := verify("abc123", file); err == nil || !strings.Contains(err.Error(), "not the file that was scanned") {
		t.Errorf("wrong hash: %v", err)
	}
	if err := verify("abc123", file+".missing"); err == nil {
		t.Error("a missing file has to fail")
	}
}

func TestInstall(t *testing.T) {
	target := filepath.Join(t.TempDir(), "check")
	if err := install(target); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(target)
	if err != nil || info.Mode().Perm() != 0o755 || info.Size() == 0 {
		t.Errorf("%v %v", info, err)
	}
}
