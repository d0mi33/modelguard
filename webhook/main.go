// Admission webhook: a pod that names a scan only starts if that scan came back good, and only with
// the file that was scanned.
package main

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"os/signal"
	"regexp"
	"strings"
	"syscall"
	"time"
)

const (
	prefix            = "modelguard.io/"
	scanAnnotation    = prefix + "scan-id"
	pathAnnotation    = prefix + "model-path"
	warningAnnotation = prefix + "allow-warnings"

	apiTimeout   = 5 * time.Second
	maxBodyBytes = 3 << 20 // same limit the API server puts on objects
)

var (
	// Hex only, so an annotation can't point the request at another API path.
	scanIDPattern = regexp.MustCompile(`^[0-9a-f]{1,64}$`)
	errNoSuchScan = errors.New("no such scan")
)

type admissionReview struct {
	APIVersion string             `json:"apiVersion"`
	Kind       string             `json:"kind"`
	Request    *admissionRequest  `json:"request,omitempty"`
	Response   *admissionResponse `json:"response,omitempty"`
}

type admissionRequest struct {
	UID  string `json:"uid"`
	Kind struct {
		Kind string `json:"kind"`
	} `json:"kind"`
	Namespace string          `json:"namespace"`
	Operation string          `json:"operation"`
	Object    json.RawMessage `json:"object"`
}

type admissionResponse struct {
	UID       string   `json:"uid"`
	Allowed   bool     `json:"allowed"`
	Status    *status  `json:"status,omitempty"`
	Warnings  []string `json:"warnings,omitempty"`
	PatchType string   `json:"patchType,omitempty"`
	Patch     []byte   `json:"patch,omitempty"`
}

type status struct {
	Message string `json:"message"`
	Code    int32  `json:"code"`
}

type pod struct {
	Metadata struct {
		Name         string            `json:"name"`
		GenerateName string            `json:"generateName"`
		Annotations  map[string]string `json:"annotations"`
	} `json:"metadata"`
	Spec podSpec `json:"spec"`
}

type scan struct {
	Status  string `json:"status"`
	Verdict string `json:"verdict"`
	Summary string `json:"summary"`
	SHA256  string `json:"sha256"`
}

type webhook struct {
	api      string
	client   *http.Client
	image    string // this webhook's own image, the file check comes from it
	failOpen bool   // let pods through when the scan API can't be reached
}

func (wh *webhook) routes() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /mutate", answer(wh.mutate))
	mux.HandleFunc("POST /validate", answer(wh.validate))
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) { fmt.Fprint(w, "ok") })
	return mux
}

func answer(decide func(context.Context, *admissionRequest) *admissionResponse) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var review admissionReview
		err := json.NewDecoder(io.LimitReader(r.Body, maxBodyBytes)).Decode(&review)
		if err != nil || review.Request == nil {
			http.Error(w, "expected an AdmissionReview with a request", http.StatusBadRequest)
			return
		}

		review.Response = decide(r.Context(), review.Request)
		review.Request = nil
		w.Header().Set("Content-Type", "application/json")
		if err := json.NewEncoder(w).Encode(review); err != nil {
			log.Printf("writing response: %v", err)
		}
	}
}

// mutate runs first. It turns bad pods away and adds the file check to the others.
func (wh *webhook) mutate(ctx context.Context, req *admissionRequest) *admissionResponse {
	resp, p, check := wh.decide(ctx, req)
	if check != nil {
		resp.PatchType, resp.Patch = "JSONPatch", p.patch(check)
	}
	return resp
}

// validate runs last, on the pod as it will be stored, so nothing can drop the file check in between.
func (wh *webhook) validate(ctx context.Context, req *admissionRequest) *admissionResponse {
	resp, p, check := wh.decide(ctx, req)
	if check != nil && !p.has(check) {
		return deny(resp, req, p, "the file check is missing from the pod")
	}
	return resp
}

// decide looks up the scan. For a pod that may start it also returns the init containers that make up
// the file check.
func (wh *webhook) decide(ctx context.Context, req *admissionRequest) (*admissionResponse, pod, []container) {
	resp, p := &admissionResponse{UID: req.UID, Allowed: true}, pod{}
	if req.Kind.Kind != "Pod" || req.Operation != "CREATE" {
		return resp, p, nil
	}
	if err := json.Unmarshal(req.Object, &p); err != nil {
		return deny(resp, req, p, "can't read the pod"), p, nil
	}
	id, path := p.Metadata.Annotations[scanAnnotation], p.Metadata.Annotations[pathAnnotation]
	switch {
	case !p.namesAModel():
		return resp, p, nil
	case id == "":
		return deny(resp, req, p, fmt.Sprintf("%s is missing", scanAnnotation)), p, nil
	case !scanIDPattern.MatchString(id):
		return deny(resp, req, p, fmt.Sprintf("%s: %q is not a scan id", scanAnnotation, id)), p, nil
	case !strings.HasPrefix(path, "/"):
		return deny(resp, req, p, fmt.Sprintf("%s has to say which file the pod loads", pathAnnotation)), p, nil
	}

	s, err := wh.fetch(ctx, id)
	switch {
	case errors.Is(err, errNoSuchScan):
		return deny(resp, req, p, fmt.Sprintf("scan %s does not exist", id)), p, nil
	case err != nil && wh.failOpen:
		log.Printf("ALLOW %s scan=%s unchecked: %v", podName(req, p), id, err)
		resp.Warnings = []string{fmt.Sprintf("modelguard: could not check scan %s, letting the pod through", id)}
		return resp, p, nil
	case err != nil:
		log.Printf("scan API: %v", err)
		return deny(resp, req, p, fmt.Sprintf("could not check scan %s", id)), p, nil
	}

	switch {
	case s.Verdict == "":
		return deny(resp, req, p, fmt.Sprintf("scan %s is still %s", id, s.Status)), p, nil
	case s.Verdict == "WARN" && p.Metadata.Annotations[warningAnnotation] == "true":
		resp.Warnings = []string{fmt.Sprintf("modelguard: scan %s: WARN, %s", id, s.Summary)}
	case s.Verdict == "WARN":
		return deny(resp, req, p, fmt.Sprintf("scan %s: WARN, %s, set %s to \"true\" if that is fine",
			id, s.Summary, warningAnnotation)), p, nil
	case s.Verdict != "PASS":
		return deny(resp, req, p, fmt.Sprintf("scan %s: %s, %s", id, s.Verdict, s.Summary)), p, nil
	}
	if s.SHA256 == "" {
		return deny(resp, req, p, fmt.Sprintf("scan %s has no hash to check the file against", id)), p, nil
	}
	log.Printf("ALLOW %s scan=%s verdict=%s", podName(req, p), id, s.Verdict)
	return resp, p, wh.fileCheck(p, s.SHA256, path)
}

// namesAModel is true for any annotation of ours, so a typo in one can't switch the check off.
func (p pod) namesAModel() bool {
	for key := range p.Metadata.Annotations {
		if strings.HasPrefix(key, prefix) {
			return true
		}
	}
	return false
}

func deny(resp *admissionResponse, req *admissionRequest, p pod, reason string) *admissionResponse {
	log.Printf("DENY %s %s", podName(req, p), reason)
	resp.Allowed = false
	resp.Status = &status{Message: reason, Code: http.StatusForbidden}
	return resp
}

func podName(req *admissionRequest, p pod) string {
	name := p.Metadata.Name
	if name == "" {
		name = p.Metadata.GenerateName + "*"
	}
	return req.Namespace + "/" + name
}

func (wh *webhook) fetch(ctx context.Context, id string) (scan, error) {
	var s scan
	ctx, cancel := context.WithTimeout(ctx, apiTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, wh.api+"/scan/"+id, nil)
	if err != nil {
		return s, err
	}
	resp, err := wh.client.Do(req)
	if err != nil {
		return s, err
	}
	defer resp.Body.Close()
	switch resp.StatusCode {
	case http.StatusOK:
		err = json.NewDecoder(resp.Body).Decode(&s)
		return s, err
	case http.StatusNotFound:
		return s, errNoSuchScan
	default:
		return s, fmt.Errorf("status %d", resp.StatusCode)
	}
}

func env(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}

func main() {
	if len(os.Args) > 1 {
		log.SetFlags(0)
		if err := runCheck(os.Args[1:]); err != nil {
			log.Fatal(err)
		}
		return
	}

	wh := &webhook{
		api:      strings.TrimRight(env("MODELGUARD_API", "http://modelguard-api.modelguard.svc:8000"), "/"),
		client:   &http.Client{Timeout: apiTimeout},
		image:    env("CHECK_IMAGE", "modelguard-webhook"),
		failOpen: env("FAIL_OPEN", "false") == "true",
	}
	server := &http.Server{
		Addr:         env("LISTEN_ADDR", ":8443"),
		Handler:      wh.routes(),
		ReadTimeout:  10 * time.Second,
		WriteTimeout: 10 * time.Second,
		// Read for each connection, so a new certificate needs no restart.
		TLSConfig: &tls.Config{GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
			cert, err := tls.LoadX509KeyPair(env("TLS_CERT", "/tls/tls.crt"), env("TLS_KEY", "/tls/tls.key"))
			return &cert, err
		}},
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	defer stop()
	go func() {
		<-ctx.Done()
		grace, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		_ = server.Shutdown(grace)
	}()

	log.Printf("listening on %s, scan API %s, fail open %t", server.Addr, wh.api, wh.failOpen)
	if err := server.ListenAndServeTLS("", ""); !errors.Is(err, http.ErrServerClosed) {
		log.Fatal(err)
	}
}
