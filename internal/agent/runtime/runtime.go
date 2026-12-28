package runtime

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"sync"

	"github.com/honeynet/honeynet/internal/agent/pots"
	"github.com/honeynet/honeynet/internal/agent/protocol"
)

type instance struct {
	target  protocol.PotTarget
	service pots.Service
	done    <-chan struct{}
	stopErr error
}

func (i *instance) running() bool {
	select {
	case <-i.done:
		return false
	default:
		return i.stopErr == nil
	}
}

// Options configures optional Runtime providers.
type Options struct {
	TLS          pots.TLSProvider
	TemplateRoot string
	WebBundleDir string
	StateDir     string
}

type Runtime struct {
	mu           sync.Mutex
	instances    map[string]*instance
	applied      bool
	sink         pots.Sink
	tls          pots.TLSProvider
	templates    string
	webBundleDir string
	stateDir     string
	darkIPLookup func(dstIP string) (protocol.Provenance, bool)
	edgeMu       sync.Mutex
	edgeConns    map[edgeConnKey]*edgeConnEntry
}

// SetDarkIPLookup installs an O(1) destination-IP matcher that attaches
// darkip_migration provenance to events arriving on migrated Dark IPs.
func (r *Runtime) SetDarkIPLookup(fn func(dstIP string) (protocol.Provenance, bool)) {
	r.mu.Lock()
	r.darkIPLookup = fn
	r.mu.Unlock()
}

// SetWebBundleDir configures the trusted directory containing synced WebBundles.
func (r *Runtime) SetWebBundleDir(dir string) {
	r.mu.Lock()
	r.webBundleDir = dir
	r.mu.Unlock()
}

// MarkApplyFailed clears the applied readiness flag when an external
// prerequisite (such as WebBundle sync) prevented reconciling a target.
func (r *Runtime) MarkApplyFailed() {
	r.mu.Lock()
	r.applied = false
	r.mu.Unlock()
}

type serviceProvider struct {
	tls          pots.TLSProvider
	templates    string
	webBundleDir string
	stateDir     string
}

func (p serviceProvider) TLSConfig() *tls.Config {
	if p.tls == nil {
		return nil
	}
	return p.tls.TLSConfig()
}

func (p serviceProvider) TemplateRoot() string  { return p.templates }
func (p serviceProvider) WebBundleRoot() string { return p.webBundleDir }
func (p serviceProvider) StateDir() string      { return p.stateDir }

func New(sink pots.Sink) *Runtime { return &Runtime{instances: map[string]*instance{}, sink: sink} }
func NewWithTLS(sink pots.Sink, provider pots.TLSProvider) *Runtime {
	return &Runtime{instances: map[string]*instance{}, sink: sink, tls: provider}
}
func NewWithTLSAndTemplates(sink pots.Sink, provider pots.TLSProvider, templateRoot string) *Runtime {
	return &Runtime{instances: map[string]*instance{}, sink: sink, tls: provider, templates: templateRoot}
}
func NewWithOptions(sink pots.Sink, opts Options) *Runtime {
	return &Runtime{
		instances:    map[string]*instance{},
		sink:         sink,
		tls:          opts.TLS,
		templates:    opts.TemplateRoot,
		webBundleDir: opts.WebBundleDir,
		stateDir:     opts.StateDir,
	}
}

func (r *Runtime) Apply(ctx context.Context, targets []protocol.PotTarget) []protocol.PotResult {
	r.mu.Lock()
	defer r.mu.Unlock()
	desired := make(map[string]protocol.PotTarget, len(targets))
	for _, target := range targets {
		desired[target.ID] = target
	}
	results := make([]protocol.PotResult, 0, len(targets))
	r.applied = true
	for id, current := range r.instances {
		target, exists := desired[id]
		if exists && target.DesiredStatus == "running" && current.running() && sameTarget(current.target, target) {
			continue
		}
		if err := current.service.Stop(); err != nil && !errors.Is(err, net.ErrClosed) {
			current.stopErr = err
			r.applied = false
			results = append(results, protocol.PotResult{PotID: id, Status: "error", Error: err.Error()})
			continue
		}
		delete(r.instances, id)
	}
	for _, target := range targets {
		if current := r.instances[target.ID]; current != nil {
			if current.stopErr == nil {
				results = append(results, protocol.PotResult{PotID: target.ID, Status: "running", Success: true})
			}
			continue
		}
		if target.DesiredStatus != "running" {
			results = append(results, protocol.PotResult{PotID: target.ID, Status: "stopped", Success: true})
			continue
		}
		provider := serviceProvider{tls: r.tls, templates: r.templates, webBundleDir: r.webBundleDir, stateDir: r.stateDir}
		service, err := pots.New(target.Service, provider)
		unsupported := errors.Is(err, pots.ErrUnsupportedService)
		var done <-chan struct{}
		if err == nil {
			lookup := r.darkIPLookup
			sink := func(event protocol.Event) {
				event.PotID = target.ID
				event.Service = target.Service
				if event.Dst.Port == 0 {
					event.Dst.Port = target.Port
				}
				if r.applyEdgeAttribution(target.ID, &event) {
					r.sink(event)
					return
				}
				if lookup != nil && event.Dst.IP != "" && protocol.ReadProvenance(event.Payload, event.Tags).IngressMode == protocol.IngressDirect {
					if prov, ok := lookup(event.Dst.IP); ok {
						protocol.AttachProvenance(&event, prov)
					}
				}
				r.sink(event)
			}
			done, err = pots.StartMonitored(ctx, service, target, sink)
		}
		if err != nil {
			r.applied = false
			status := "error"
			if unsupported {
				status = "unsupported"
			}
			results = append(results, protocol.PotResult{PotID: target.ID, Status: status, Success: false, Error: err.Error()})
			continue
		}
		r.instances[target.ID] = &instance{target: target, service: service, done: done}
		results = append(results, protocol.PotResult{PotID: target.ID, Status: "running", Success: true})
	}
	return results
}

func (r *Runtime) Ready() bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, item := range r.instances {
		if !item.running() {
			return false
		}
	}
	return r.applied
}

func (r *Runtime) Statuses() []map[string]string {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([]map[string]string, 0, len(r.instances))
	for id, item := range r.instances {
		status := "running"
		if !item.running() {
			status = "error"
		}
		out = append(out, map[string]string{"id": id, "status": status})
	}
	return out
}
func (r *Runtime) Shutdown() {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.applied = false
	r.edgeMu.Lock()
	for key, entry := range r.edgeConns {
		if entry.timer != nil {
			entry.timer.Stop()
		}
		delete(r.edgeConns, key)
	}
	r.edgeMu.Unlock()
	for id, item := range r.instances {
		_ = item.service.Stop()
		delete(r.instances, id)
	}
}
func sameTarget(a, b protocol.PotTarget) bool {
	left, _ := json.Marshal(a)
	right, _ := json.Marshal(b)
	return string(left) == string(right)
}
func (r *Runtime) Count() int     { r.mu.Lock(); defer r.mu.Unlock(); return len(r.instances) }
func (r *Runtime) String() string { return fmt.Sprintf("%d pot instances", r.Count()) }
