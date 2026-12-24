// The file check. Two init containers go in front of the app. The first drops this binary into a shared
// folder, the second runs it inside the app's own image with the app's own mounts. So it hashes the file
// the app is about to load, no matter if that sits on a volume or in the image. Both ask for the same
// resources as the app, so the pod costs what it did before and keeps its QoS class.
package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"slices"
)

const (
	installName = "modelguard-install"
	verifyName  = "modelguard-verify"
	checkVolume = "modelguard-check"
	checkDir    = "/modelguard"
	checkBinary = checkDir + "/check"
	tokenDir    = "/var/run/secrets/kubernetes.io/serviceaccount"
)

var (
	installContext = json.RawMessage(`{"runAsNonRoot":true,"runAsUser":65534,"allowPrivilegeEscalation":false,` +
		`"readOnlyRootFilesystem":true,"capabilities":{"drop":["ALL"]},"seccompProfile":{"type":"RuntimeDefault"}}`)
	// In memory, because the cluster autoscaler won't remove a node with a pod that has files on its disk.
	checkFolder = json.RawMessage(`{"name":"` + checkVolume + `","emptyDir":{"medium":"Memory","sizeLimit":"32Mi"}}`)
)

// Init containers and volumes stay raw, so whatever is in them goes back out untouched.
type podSpec struct {
	Containers     []container       `json:"containers"`
	InitContainers []json.RawMessage `json:"initContainers"`
	Volumes        []json.RawMessage `json:"volumes"`
}

type container struct {
	Name                     string          `json:"name"`
	Image                    string          `json:"image"`
	ImagePullPolicy          string          `json:"imagePullPolicy,omitempty"`
	Command                  []string        `json:"command,omitempty"`
	Env                      json.RawMessage `json:"env,omitempty"`
	EnvFrom                  json.RawMessage `json:"envFrom,omitempty"`
	SecurityContext          json.RawMessage `json:"securityContext,omitempty"`
	Resources                json.RawMessage `json:"resources,omitempty"`
	TerminationMessagePolicy string          `json:"terminationMessagePolicy,omitempty"`
	VolumeMounts             []mount         `json:"volumeMounts,omitempty"`
}

type mount struct {
	Name        string `json:"name"`
	MountPath   string `json:"mountPath"`
	SubPath     string `json:"subPath,omitempty"`
	SubPathExpr string `json:"subPathExpr,omitempty"` // may use the app's variables, so those come along
	ReadOnly    bool   `json:"readOnly,omitempty"`
}

// app is the container that loads the model: the one kubectl would pick too.
func (p pod) app() container {
	for _, c := range p.Spec.Containers {
		if c.Name == p.Metadata.Annotations["kubectl.kubernetes.io/default-container"] {
			return c
		}
	}
	if len(p.Spec.Containers) == 0 {
		return container{}
	}
	return p.Spec.Containers[0]
}

func (wh *webhook) fileCheck(p pod, digest, path string) []container {
	app := p.app()
	mounts := []mount{{Name: checkVolume, MountPath: checkDir, ReadOnly: true}}
	for _, m := range app.VolumeMounts {
		if m.MountPath != tokenDir {
			m.ReadOnly = true
			mounts = append(mounts, m)
		}
	}
	return []container{
		{
			Name:            installName,
			Image:           wh.image,
			Command:         []string{"/webhook", "install", checkBinary},
			SecurityContext: installContext,
			Resources:       app.Resources,
			VolumeMounts:    []mount{{Name: checkVolume, MountPath: checkDir}},
		},
		{
			Name:                     verifyName,
			Image:                    app.Image,
			ImagePullPolicy:          app.ImagePullPolicy,
			Command:                  []string{checkBinary, "verify", digest, path},
			Env:                      app.Env,
			EnvFrom:                  app.EnvFrom,
			SecurityContext:          app.SecurityContext,
			Resources:                app.Resources,
			TerminationMessagePolicy: "FallbackToLogsOnError",
			VolumeMounts:             mounts,
		},
	}
}

// patch puts the check behind all other init containers, because one of them may fetch the model.
// Doing it twice changes nothing.
func (p pod) patch(check []container) []byte {
	inits := without(p.Spec.InitContainers, installName, verifyName)
	for _, c := range check {
		inits = append(inits, c)
	}
	volumes := append(without(p.Spec.Volumes, checkVolume), checkFolder)
	ops, err := json.Marshal([]map[string]any{
		{"op": "add", "path": "/spec/initContainers", "value": inits},
		{"op": "add", "path": "/spec/volumes", "value": volumes},
	})
	if err != nil {
		panic(err) // only plain structs and JSON that was just parsed
	}
	return ops
}

func (p pod) has(check []container) bool {
	for _, want := range check {
		if !slices.ContainsFunc(p.Spec.InitContainers, func(raw json.RawMessage) bool {
			var got container
			return json.Unmarshal(raw, &got) == nil && got.Name == want.Name && slices.Equal(got.Command, want.Command) &&
				(got.Name != verifyName || got.Image == want.Image)
		}) {
			return false
		}
	}
	return true
}

func without(items []json.RawMessage, names ...string) []any {
	kept := []any{}
	for _, raw := range items {
		var item struct {
			Name string `json:"name"`
		}
		if json.Unmarshal(raw, &item) != nil || !slices.Contains(names, item.Name) {
			kept = append(kept, raw)
		}
	}
	return kept
}

func runCheck(args []string) error {
	switch {
	case len(args) == 2 && args[0] == "install":
		return install(args[1])
	case len(args) == 3 && args[0] == "verify":
		return verify(args[1], args[2])
	}
	return errors.New("usage: webhook [install <path> | verify <sha256> <file>]")
}

func install(target string) error {
	self, err := os.Executable()
	if err != nil {
		return err
	}
	binary, err := os.ReadFile(self)
	if err != nil {
		return err
	}
	return os.WriteFile(target, binary, 0o755)
}

func verify(digest, path string) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return err
	}
	if found := hex.EncodeToString(h.Sum(nil)); found != digest {
		return fmt.Errorf("%s is not the file that was scanned\nscanned %s\nfound   %s", path, digest, found)
	}
	fmt.Println(path, "is the file that was scanned")
	return nil
}
