// Admission webhook: a pod that names a scan is only admitted if that scan came back good.
package main

import (
	"context"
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
	annotation   = "modelguard.io/scan-id"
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
	UID      string   `json:"uid"`
	Allowed  bool     `json:"allowed"`
	Status   *status  `json:"status,omitempty"`
	Warnings []string `json:"warnings,omitempty"`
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
}

type scan struct {
	Status  string `json:"status"`
	Verdict string `json:"verdict"`
	Summary string `json:"summary"`
}

type webhook struct {
	api      string
	client   *http.Client
	failOpen bool // let pods through when the scan API can't be reached
}

func (wh *webhook) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	var review admissionReview
	err := json.NewDecoder(io.LimitReader(r.Body, maxBodyBytes)).Decode(&review)
	if err != nil || review.Request == nil {
		http.Error(w, "expected an AdmissionReview with a request", http.StatusBadRequest)
		return
	}

	review.Response = wh.decide(r.Context(), review.Request)
	review.Request = nil
	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(review); err != nil {
		log.Printf("writing response: %v", err)
	}
}

func (wh *webhook) decide(ctx context.Context, req *admissionRequest) *admissionResponse {
	resp := &admissionResponse{UID: req.UID, Allowed: true}
	if req.Kind.Kind != "Pod" || req.Operation != "CREATE" {
		return resp
	}

	var p pod
	if err := json.Unmarshal(req.Object, &p); err != nil {
		return deny(resp, req, p, "can't read the pod")
	}
	id, ok := p.Metadata.Annotations[annotation]
	if !ok {
		return resp
	}
	if !scanIDPattern.MatchString(id) {
		return deny(resp, req, p, fmt.Sprintf("%q is not a scan id", id))
	}

	s, err := wh.fetch(ctx, id)
	switch {
	case errors.Is(err, errNoSuchScan):
		return deny(resp, req, p, fmt.Sprintf("scan %s does not exist", id))
	case err != nil && wh.failOpen:
		log.Printf("ALLOW %s scan=%s unchecked: %v", podName(req, p), id, err)
		resp.Warnings = []string{fmt.Sprintf("modelguard: could not check scan %s, letting the pod through", id)}
		return resp
	case err != nil:
		log.Printf("scan API: %v", err)
		return deny(resp, req, p, fmt.Sprintf("could not check scan %s", id))
	}

	switch s.Verdict {
	case "PASS":
	case "WARN":
		resp.Warnings = []string{fmt.Sprintf("modelguard: scan %s has a warning: %s", id, s.Summary)}
	case "":
		return deny(resp, req, p, fmt.Sprintf("scan %s is still %s", id, s.Status))
	default:
		return deny(resp, req, p, fmt.Sprintf("scan %s: %s, %s", id, s.Verdict, s.Summary))
	}
	log.Printf("ALLOW %s scan=%s verdict=%s", podName(req, p), id, s.Verdict)
	return resp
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
		return s, json.NewDecoder(resp.Body).Decode(&s)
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
	wh := &webhook{
		api:      strings.TrimRight(env("MODELGUARD_API", "http://modelguard-api.modelguard.svc:8000"), "/"),
		client:   &http.Client{Timeout: apiTimeout},
		failOpen: env("FAIL_OPEN", "false") == "true",
	}
	mux := http.NewServeMux()
	mux.Handle("POST /validate", wh)
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) { fmt.Fprint(w, "ok") })
	server := &http.Server{
		Addr:         env("LISTEN_ADDR", ":8443"),
		Handler:      mux,
		ReadTimeout:  10 * time.Second,
		WriteTimeout: 10 * time.Second,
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
	err := server.ListenAndServeTLS(env("TLS_CERT", "/tls/tls.crt"), env("TLS_KEY", "/tls/tls.key"))
	if !errors.Is(err, http.ErrServerClosed) {
		log.Fatal(err)
	}
}
