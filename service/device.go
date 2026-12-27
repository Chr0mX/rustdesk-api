package service

import (
	"errors"
	"sort"
	"strconv"
	"sync"
	"time"
)

const (
	PolicySettingName = "policy"
	liveFor           = 60 * time.Second
	disconnectFor     = 5 * time.Minute
)

// PolicyOptions are the client settings a policy may push, with the values each
// accepts. A nil list means a whole number of minutes.
var PolicyOptions = map[string][]string{
	"enable-keyboard":                  {"Y", "N"},
	"enable-clipboard":                 {"Y", "N"},
	"enable-file-transfer":             {"Y", "N"},
	"enable-audio":                     {"Y", "N"},
	"enable-camera":                    {"Y", "N"},
	"enable-terminal":                  {"Y", "N"},
	"enable-tunnel":                    {"Y", "N"},
	"enable-remote-restart":            {"Y", "N"},
	"enable-record-session":            {"Y", "N"},
	"enable-block-input":               {"Y", "N"},
	"enable-remote-printer":            {"Y", "N"},
	"enable-lan-discovery":             {"Y", "N"},
	"direct-server":                    {"Y", "N"},
	"allow-remote-config-modification": {"Y", "N"},
	"allow-auto-disconnect":            {"Y", "N"},
	"auto-disconnect-timeout":          nil,
	"approve-mode":                     {"password", "click"},
	"verification-method":              {"use-temporary-password", "use-permanent-password", "use-both-passwords"},
}

// Policy is what every device is told to set. An empty value tells a device to
// drop a setting an earlier version of the policy had set.
type Policy struct {
	ModifiedAt int64             `json:"modified_at"`
	Options    map[string]string `json:"options"`
}

type liveDevice struct {
	conns map[int64]bool
	at    time.Time
}

// DeviceService holds what heartbeats tell us and what they should be told.
type DeviceService struct {
	mu      sync.Mutex
	live    map[string]liveDevice
	pending map[string]map[int64]time.Time
}

// Seen records a device's open connections and returns those it should close.
// trusted is false when the sender could not show the device's uuid.
func (s *DeviceService) Seen(peerId string, conns []int64, trusted bool) []int64 {
	if !trusted {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.live == nil {
		s.live = map[string]liveDevice{}
	}
	open := map[int64]bool{}
	for _, c := range conns {
		open[c] = true
	}
	s.live[peerId] = liveDevice{conns: open, at: time.Now()}

	var closeThese []int64
	for conn, until := range s.pending[peerId] {
		if time.Now().Before(until) {
			closeThese = append(closeThese, conn)
		}
	}
	delete(s.pending, peerId)
	sort.Slice(closeThese, func(i, j int) bool { return closeThese[i] < closeThese[j] })
	return closeThese
}

// IsLive reports whether the device recently said this connection is open.
func (s *DeviceService) IsLive(peerId string, conn int64) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	d, ok := s.live[peerId]
	return ok && time.Since(d.at) < liveFor && d.conns[conn]
}

// Disconnect asks the device to close a connection at its next heartbeat.
func (s *DeviceService) Disconnect(peerId string, conn int64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.pending == nil {
		s.pending = map[string]map[int64]time.Time{}
	}
	if s.pending[peerId] == nil {
		s.pending[peerId] = map[int64]time.Time{}
	}
	s.pending[peerId][conn] = time.Now().Add(disconnectFor)
}

func (s *DeviceService) Policy() Policy {
	p := Policy{}
	AllService.SettingService.Load(PolicySettingName, &p)
	if p.Options == nil {
		p.Options = map[string]string{}
	}
	return p
}

// SavePolicy stores the settings to manage. Anything managed before and left
// out now is kept as empty, so devices are told to let go of it.
func (s *DeviceService) SavePolicy(chosen map[string]string) (Policy, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	old := s.Policy()
	next := Policy{Options: map[string]string{}}
	for name, value := range chosen {
		allowed, known := PolicyOptions[name]
		if !known {
			return old, errors.New("unknown setting " + name)
		}
		if value == "" {
			continue
		}
		ok := false
		if allowed == nil {
			n, err := strconv.Atoi(value)
			ok = err == nil && n >= 1 && n <= 10080
		}
		for _, a := range allowed {
			ok = ok || a == value
		}
		if !ok {
			return old, errors.New("bad value for " + name)
		}
		next.Options[name] = value
	}
	for name := range old.Options {
		if _, still := next.Options[name]; !still {
			next.Options[name] = ""
		}
	}
	next.ModifiedAt = time.Now().Unix()
	if next.ModifiedAt <= old.ModifiedAt {
		next.ModifiedAt = old.ModifiedAt + 1
	}
	return next, AllService.SettingService.Save(PolicySettingName, next)
}
