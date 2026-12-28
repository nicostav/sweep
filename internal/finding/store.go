package finding

import (
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"sync"
	"time"
)

// Store appends findings to a JSONL file (one JSON object per line) as the
// run progresses. Line-based writes mean a partial run still has all results
// that were collected up to the failure. Every finding passes through the
// policy first: disabled or below-min-severity results are dropped here, so
// they never reach the file, the console summary or the JSON report.
type Store struct {
	mu  sync.Mutex
	f   *os.File
	all []Finding
	pol *Policy
}

func NewStore(path string, pol *Policy) (*Store, error) {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
	if err != nil {
		return nil, err
	}
	return &Store{f: f, pol: pol}, nil
}

// Add fills in the timestamp when unset, applies the policy and appends the
// finding to the file and the in-memory slice. Safe for concurrent use by
// the ssl workers.
func (s *Store) Add(f Finding) error {
	if s.pol != nil {
		var keep bool
		f, keep = s.pol.Apply(f)
		if !keep {
			return nil
		}
	}
	if f.Time.IsZero() {
		f.Time = time.Now().UTC()
	}
	b, err := json.Marshal(f)
	if err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, err := s.f.Write(append(b, '\n')); err != nil {
		return err
	}
	s.all = append(s.all, f)
	return nil
}

func (s *Store) AddAll(fs []Finding) error {
	for i := range fs {
		if err := s.Add(fs[i]); err != nil {
			return err
		}
	}
	return nil
}

// All returns a copy of all findings added so far.
func (s *Store) All() []Finding {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]Finding, len(s.all))
	copy(out, s.all)
	return out
}

func (s *Store) Close() error {
	return s.f.Close()
}

// ReadAll loads findings from a JSONL file written by Store.
func ReadAll(path string) ([]Finding, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var out []Finding
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		var f Finding
		if err := json.Unmarshal([]byte(line), &f); err != nil {
			return nil, fmt.Errorf("%s: %w", path, err)
		}
		out = append(out, f)
	}
	return out, nil
}
