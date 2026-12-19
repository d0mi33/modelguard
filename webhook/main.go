package main

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"
)

type AdmissionReview struct {
	APIVersion string            `json:"apiVersion"`
	Kind       string            `json:"kind"`
	Request    *AdmissionRequest `json:"request,omitempty"`
	Response   *AdmissionResponse `json:"response,omitempty"`
}

type AdmissionRequest struct {
	UID       string          `json:"uid"`
	Kind      GroupVersionKind `json:"kind"`
	Resource  GroupVersionResource `json:"resource"`
	Operation string          `json:"operation"`
	Object    json.RawMessage `json:"object"`
}

type AdmissionResponse struct {
	UID     string         `json:"uid"`
	Allowed bool           `json:"allowed"`
	Status  *StatusResult  `json:"status,omitempty"`
	Warnings []string      `json:"warnings,omitempty"`
}

type GroupVersionKind struct {
	Group   string `json:"group"`
	Version string `json:"version"`
	Kind    string `json:"kind"`
}

type GroupVersionResource struct {
	Group    string `json:"group"`
	Version  string `json:"version"`
	Resource string `json:"resource"`
}

type StatusResult struct {
	Message string `json:"message,omitempty"`
	Code    int32  `json:"code,omitempty"`
}

type PodMeta struct {
	Metadata struct {
		Name        string            `json:"name"`
		Namespace   string            `json:"namespace"`
		Annotations map[string]string `json:"annotations"`
		Labels      map[string]string `json:"labels"`
	} `json:"metadata"`
}

type ScanResult struct {
	ScanID  string `json:"scan_id"`
	Verdict string `json:"verdict"`
	Message string `json:"message"`
}

const (
	annotationKey    = "modelguard.io/scan-id"
	defaultAPIBase   = "http://modelguard-api.modelguard.svc:8000"
	defaultCertPath  = "/tls/tls.crt"
	defaultKeyPath   = "/tls/tls.key"
	defaultAddr      = ":8443"
	apiTimeout       = 5 * time.Second
	maxBodyBytes     = 1 << 20 // 1 MiB
)

func envOr(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}

type webhookHandler struct {
	apiBase    string
	httpClient *http.Client
}

func (wh *webhookHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if ct := r.Header.Get("Content-Type"); !strings.HasPrefix(ct, "application/json") {
		http.Error(w, "unsupported content type", http.StatusUnsupportedMediaType)
		return
	}

	body, err := io.ReadAll(io.LimitReader(r.Body, maxBodyBytes))
	if err != nil {
		log.Printf("ERROR reading body: %v", err)
		http.Error(w, "failed to read body", http.StatusBadRequest)
		return
	}
	defer r.Body.Close()

	if len(body) == 0 {
		log.Printf("ERROR empty body")
		http.Error(w, "empty body", http.StatusBadRequest)
		return
	}

	var review AdmissionReview
	if err := json.Unmarshal(body, &review); err != nil {
		log.Printf("ERROR unmarshalling AdmissionReview: %v", err)
		http.Error(w, "malformed JSON", http.StatusBadRequest)
		return
	}

	if review.Request == nil {
		log.Printf("ERROR AdmissionReview has no request field")
		http.Error(w, "missing request in AdmissionReview", http.StatusBadRequest)
		return
	}

	resp := wh.evaluate(review.Request)

	review.Response = resp
	review.Request = nil // response-only per convention

	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(review); err != nil {
		log.Printf("ERROR encoding response: %v", err)
	}
}

func (wh *webhookHandler) evaluate(req *AdmissionRequest) *AdmissionResponse {
	resp := &AdmissionResponse{
		UID:     req.UID,
		Allowed: true,
	}

	if req.Kind.Kind != "Pod" || req.Operation != "CREATE" {
		log.Printf("ALLOW uid=%s reason=non-pod-create kind=%s op=%s", req.UID, req.Kind.Kind, req.Operation)
		return resp
	}

	var pod PodMeta
	if err := json.Unmarshal(req.Object, &pod); err != nil {
		log.Printf("ALLOW uid=%s reason=pod-parse-error err=%v", req.UID, err)
		resp.Warnings = append(resp.Warnings, "modelguard: could not parse pod spec, skipping scan check")
		return resp
	}

	scanID, ok := pod.Metadata.Annotations[annotationKey]
	if !ok || scanID == "" {
		log.Printf("ALLOW uid=%s reason=no-annotation pod=%s/%s", req.UID, pod.Metadata.Namespace, pod.Metadata.Name)
		return resp
	}

	// Reject scan IDs that aren't hex to prevent path injection in the API URL.
	if !isHexString(scanID) || len(scanID) > 64 {
		log.Printf("ALLOW uid=%s reason=invalid-scan-id scan_id=%s", req.UID, scanID)
		resp.Warnings = append(resp.Warnings, "modelguard: invalid scan-id format, skipping")
		return resp
	}

	verdict, msg, err := wh.fetchScanVerdict(scanID)
	if err != nil {
		log.Printf("ALLOW uid=%s reason=api-error scan_id=%s err=%v", req.UID, scanID, err)
		resp.Warnings = append(resp.Warnings, fmt.Sprintf("modelguard: scan API unreachable (%v), allowing pod", err))
		return resp
	}

	switch strings.ToUpper(verdict) {
	case "PASS":
		log.Printf("ALLOW uid=%s reason=scan-pass scan_id=%s pod=%s/%s", req.UID, scanID, pod.Metadata.Namespace, pod.Metadata.Name)
		return resp
	case "FAIL":
		reason := fmt.Sprintf("modelguard: scan %s FAILED - %s", scanID, msg)
		log.Printf("DENY uid=%s reason=scan-fail scan_id=%s pod=%s/%s message=%s", req.UID, scanID, pod.Metadata.Namespace, pod.Metadata.Name, msg)
		resp.Allowed = false
		resp.Status = &StatusResult{
			Message: reason,
			Code:    403,
		}
		return resp
	default:
		log.Printf("ALLOW uid=%s reason=unknown-verdict scan_id=%s verdict=%s", req.UID, scanID, verdict)
		resp.Warnings = append(resp.Warnings, fmt.Sprintf("modelguard: unexpected scan verdict %q, allowing pod", verdict))
		return resp
	}
}

func (wh *webhookHandler) fetchScanVerdict(scanID string) (verdict string, message string, err error) {
	url := fmt.Sprintf("%s/scan/%s", strings.TrimRight(wh.apiBase, "/"), scanID)

	ctx, cancel := context.WithTimeout(context.Background(), apiTimeout)
	defer cancel()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return "", "", fmt.Errorf("building request: %w", err)
	}
	req.Header.Set("Accept", "application/json")

	resp, err := wh.httpClient.Do(req)
	if err != nil {
		return "", "", fmt.Errorf("calling scan API: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return "", "", fmt.Errorf("scan API returned status %d", resp.StatusCode)
	}

	var result ScanResult
	if err := json.NewDecoder(resp.Body).Decode(&result); err != nil {
		return "", "", fmt.Errorf("decoding scan result: %w", err)
	}

	return result.Verdict, result.Message, nil
}

func isHexString(s string) bool {
	for _, c := range s {
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')) {
			return false
		}
	}
	return len(s) > 0
}

func healthz(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "text/plain")
	w.WriteHeader(http.StatusOK)
	fmt.Fprint(w, "ok")
}

func main() {
	log.SetFlags(log.LstdFlags | log.Lmicroseconds | log.LUTC)
	log.Println("modelguard-webhook starting")

	certFile := envOr("TLS_CERT", defaultCertPath)
	keyFile := envOr("TLS_KEY", defaultKeyPath)
	addr := envOr("LISTEN_ADDR", defaultAddr)
	apiBase := envOr("MODELGUARD_API", defaultAPIBase)

	wh := &webhookHandler{
		apiBase: apiBase,
		httpClient: &http.Client{
			Timeout: apiTimeout,
			Transport: &http.Transport{
				MaxIdleConns:        10,
				IdleConnTimeout:     30 * time.Second,
				DisableCompression:  true,
			},
		},
	}

	mux := http.NewServeMux()
	mux.Handle("/validate", wh)
	mux.HandleFunc("/healthz", healthz)

	tlsCert, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		log.Fatalf("FATAL loading TLS cert: %v", err)
	}

	server := &http.Server{
		Addr:    addr,
		Handler: mux,
		TLSConfig: &tls.Config{
			Certificates: []tls.Certificate{tlsCert},
			MinVersion:   tls.VersionTLS12,
		},
		ReadTimeout:  10 * time.Second,
		WriteTimeout: 10 * time.Second,
		IdleTimeout:  60 * time.Second,
	}

	stop := make(chan os.Signal, 1)
	signal.Notify(stop, syscall.SIGTERM, syscall.SIGINT)

	go func() {
		log.Printf("listening on %s (TLS)", addr)
		if err := server.ListenAndServeTLS("", ""); err != nil && err != http.ErrServerClosed {
			log.Fatalf("FATAL server error: %v", err)
		}
	}()

	<-stop
	log.Println("shutting down")

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := server.Shutdown(ctx); err != nil {
		log.Printf("ERROR during shutdown: %v", err)
	}
	log.Println("stopped")
}
