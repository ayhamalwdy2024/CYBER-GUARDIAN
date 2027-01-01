package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"sync"
)

type appError struct {
	Code   string
	Params map[string]any
}

func (e *appError) Error() string { return e.Code }

type Settings struct {
	Language string `json:"language"`
	Range    string `json:"range"`
	Profile  string `json:"profile"`
	Timeout  int    `json:"timeout"`
	Demo     bool   `json:"demo"`
	Consent  bool   `json:"consent"`
	Watch    bool   `json:"watch"`
	Icons    string `json:"icons"` // "": not decided yet, "on" or "off"
}
type Port struct {
	Port    int    `json:"port"`
	Service string `json:"service"`
}
type Evidence struct {
	Code   string         `json:"code"`
	Params map[string]any `json:"params"`
}
type Camera struct {
	Confidence string     `json:"confidence"`
	Evidence   []Evidence `json:"evidence"`
}
type Device struct {
	IP       string   `json:"ip"`
	MAC      string   `json:"mac"`
	Vendor   string   `json:"vendor"`
	Hostname string   `json:"hostname"`
	Type     string   `json:"type"`
	Ports    []Port   `json:"ports"`
	Camera   *Camera  `json:"camera"`
	Known    bool     `json:"known"`
	RTT      *float64 `json:"rtt"`
	First    float64  `json:"first"`
	Last     float64  `json:"last"`
	Online   bool     `json:"online"`
	Self     bool     `json:"self"`
}
type Finding struct {
	Code     string `json:"code"`
	Severity string `json:"severity"`
	IP       string `json:"ip"`
	Port     *int   `json:"port"`
}
type Note struct {
	ID     int            `json:"id"`
	Code   string         `json:"code"`
	Level  string         `json:"level"`
	Params map[string]any `json:"params"`
	Time   float64        `json:"time"`
	Read   bool           `json:"read"`
}
type Run struct {
	Time     float64 `json:"time"`
	Duration float64 `json:"duration"`
	Devices  int     `json:"devices"`
	Open     int     `json:"open"`
	Score    int     `json:"score"`
}
type Data struct {
	Devices  []Device       `json:"devices"`
	Findings []Finding      `json:"findings"`
	Notes    []Note         `json:"notes"`
	History  []Run          `json:"history"`
	Known    []string       `json:"known"`
	Score    *int           `json:"score"`
	Range    string         `json:"range"`
	Ports    map[string]int `json:"ports"`
	Format   int            `json:"format"`
}

const dataFormat = 2 // version 1 could contain devices that were never there

func emptyData() Data {
	return Data{Devices: []Device{}, Findings: []Finding{}, Notes: []Note{}, History: []Run{}, Known: []string{},
		Ports: map[string]int{"open": 0, "closed": 0, "filtered": 0}, Format: dataFormat}
}

// Store keeps settings and results in one folder on this computer.
type Store struct {
	mu       sync.Mutex
	folder   string
	Settings Settings
	Data     Data
}

func openStore() (*Store, error) {
	folder := os.Getenv("CYBER_GUARDIAN_HOME")
	if folder == "" {
		home, err := os.UserHomeDir()
		if err != nil {
			return nil, err
		}
		folder = filepath.Join(home, ".cyber-guardian")
	}
	if err := os.MkdirAll(folder, 0o700); err != nil {
		return nil, err
	}
	s := &Store{folder: folder, Settings: Settings{Language: "en", Profile: "quick", Timeout: 600, Watch: true}, Data: emptyData()}
	// A damaged file is ignored and the defaults stay.
	if raw, err := os.ReadFile(filepath.Join(folder, "settings.json")); err == nil {
		saved := s.Settings
		if json.Unmarshal(raw, &saved) == nil {
			s.Settings = saved
		}
	}
	if !languages[s.Settings.Language] {
		s.Settings.Language = "en"
	}
	if raw, err := os.ReadFile(filepath.Join(folder, "state.json")); err == nil {
		saved := emptyData()
		saved.Format = 1
		if json.Unmarshal(raw, &saved) == nil {
			if saved.Format < dataFormat {
				known := saved.Known
				saved = emptyData()
				saved.Known = known
			}
			s.Data = saved
		}
	}
	return s, nil
}

var languages = map[string]bool{"en": true, "ar": true, "de": true}

func (s *Store) write(name string, v any) error {
	raw, err := json.MarshalIndent(v, "", " ")
	if err != nil {
		return err
	}
	path := filepath.Join(s.folder, name)
	if err := os.WriteFile(path+".tmp", raw, 0o600); err != nil {
		return err
	}
	return os.Rename(path+".tmp", path)
}

func (s *Store) change(work func(*Data)) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	work(&s.Data)
	return s.write("state.json", s.Data)
}

// updateSettings keeps only known keys with valid values.
func (s *Store) updateSettings(in map[string]any) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	n := &s.Settings
	if v, ok := in["language"].(string); ok && languages[v] {
		n.Language = v
	}
	if v, ok := in["profile"].(string); ok && (v == "quick" || v == "full") {
		n.Profile = v
	}
	if v, ok := in["range"].(string); ok && len(v) <= 43 {
		n.Range = strings.TrimSpace(v)
	}
	if v, ok := in["timeout"].(float64); ok {
		n.Timeout = max(200, min(3000, int(v)))
	}
	if v, ok := in["demo"].(bool); ok {
		n.Demo = v
	}
	if v, ok := in["consent"].(bool); ok {
		n.Consent = v
	}
	if v, ok := in["watch"].(bool); ok {
		n.Watch = v
	}
	if v, ok := in["icons"].(string); ok && (v == "on" || v == "off") {
		n.Icons = v
	}
	return s.write("settings.json", s.Settings)
}

func deviceKey(d Device) string {
	if d.MAC != "" {
		return d.MAC
	}
	return d.IP
}

func (s *Store) setKnown(ip string, known bool) error {
	return s.change(func(d *Data) {
		for i := range d.Devices {
			if d.Devices[i].IP != ip {
				continue
			}
			key, rest := deviceKey(d.Devices[i]), []string{}
			for _, k := range d.Known {
				if k != key {
					rest = append(rest, k)
				}
			}
			if known {
				rest = append(rest, key)
			}
			d.Known, d.Devices[i].Known = rest, known
			d.Findings, d.Score = assess(d.Devices)
		}
	})
}
