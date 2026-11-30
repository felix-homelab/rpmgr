// SPDX-License-Identifier: Apache-2.0

package revlog

import (
	"bytes"
	"errors"
	"fmt"
	"net/http"
	"sort"
	"strings"
	"sync"

	"github.com/felix-homelab/rpmgr/internal/objstore"
)

// versionPage is how many versions one listing asks for; a variable for tests.
var versionPage = objstore.MaxListPage

// ErrListVersionsDenied is the answer for credentials that may not list the versions of the bucket:
// a restore from a sink with Object Lock needs s3:ListBucketVersions.
var ErrListVersionsDenied = errors.New("revlog: the credentials may not list object versions: they need s3:ListBucketVersions")

// ErrGetVersionDenied is the answer for credentials that may not read a version of an object by its
// ID: a restore from a sink with Object Lock needs s3:GetObjectVersion.
var ErrGetVersionDenied = errors.New("revlog: the credentials may not read an object version: they need s3:GetObjectVersion")

func accessDenied(err error) bool {
	var oe *objstore.Error
	return errors.As(err, &oe) && oe.Status == http.StatusForbidden
}

// Originals is a read-only Backend over the first version of every sink object, for a restore from a
// sink written with Object Lock. A plain PUT to a locked key succeeds and becomes the current
// version, and a plain DELETE adds a delete marker; the versions below stay, locked. A reader of
// current versions would take the overwrite for the entry. Originals lists the versions, reads the
// oldest of each key by its version ID, never a later one, and reports in Findings each key whose
// current version is not the original (docs/04-security.md, "Revocation log").
type Originals struct {
	b *S3Backend

	mu       sync.Mutex
	loaded   bool
	keys     []string          // the keys with an original, ascending
	original map[string]string // key -> version ID of its original
	current  map[string]string // key -> version ID of its current version, when that differs
	findings map[string]string // key -> what differs
}

// Originals returns the view of the backend's sink that reads original versions. It needs the
// credentials to list and read versions, which the sink's writer does not.
func (b *S3Backend) Originals() *Originals {
	return &Originals{b: b}
}

// load lists every version under the prefix once. A key's versions come together, newest first; a
// listing that breaks that is an error, since the oldest version could not be told from a later one.
func (o *Originals) load() error {
	if o.loaded {
		return nil
	}
	b := o.b
	o.original, o.current, o.findings = map[string]string{}, map[string]string{}, map[string]string{}
	var (
		group  []objstore.Version
		prev   string
		keys   []string
		marker [2]string
		seen   = map[[2]string]bool{}
	)
	flush := func() error {
		if len(group) == 0 {
			return nil
		}
		defer func() { group = nil }()
		k := strings.TrimPrefix(group[0].Key, b.prefix)
		if strings.HasPrefix(k, "_probe/") {
			return nil
		}
		if _, ok := parseKey(k); !ok {
			return fmt.Errorf("%w: the sink holds the unexpected key %q", ErrBroken, k)
		}
		if !group[0].IsLatest {
			return fmt.Errorf("%w: the listing of versions of %q does not start with the current version", ErrListing, k)
		}
		for i := 1; i < len(group); i++ {
			if group[i].IsLatest || group[i].LastModified.After(group[i-1].LastModified) {
				return fmt.Errorf("%w: the versions of %q are not listed newest first", ErrListing, k)
			}
		}
		oldest := group[len(group)-1]
		if oldest.DeleteMarker {
			o.findings[k] = fmt.Sprintf("entry %s: its oldest version is a delete marker, so there is no original to read", k)
			return nil
		}
		keys = append(keys, k)
		o.original[k] = oldest.VersionID
		if group[0].DeleteMarker {
			o.findings[k] = fmt.Sprintf("entry %s: a delete marker hides it; the original version was read", k)
		} else if len(group) > 1 {
			o.current[k] = group[0].VersionID
		}
		return nil
	}
	for pages := 0; ; pages++ {
		if pages >= maxListPages {
			return fmt.Errorf("%w: more than %d pages of versions", ErrListing, maxListPages)
		}
		page, err := b.client.ListVersions(b.ctx, b.prefix, marker[0], marker[1], versionPage)
		if err != nil {
			if accessDenied(err) {
				return fmt.Errorf("%w: %w", ErrListVersionsDenied, err)
			}
			return err
		}
		for _, v := range page.Versions {
			if v.Key < prev {
				return fmt.Errorf("%w: key %q follows %q in the versions", ErrListing, v.Key, prev)
			}
			if v.Key != prev {
				if err := flush(); err != nil {
					return err
				}
			}
			prev = v.Key
			group = append(group, v)
		}
		if page.NextKeyMarker == "" {
			break
		}
		next := [2]string{page.NextKeyMarker, page.NextVersionIDMarker}
		if seen[next] {
			return fmt.Errorf("%w: the markers of the versions repeat", ErrListing)
		}
		seen[next], marker = true, next
	}
	if err := flush(); err != nil {
		return err
	}
	sort.Strings(keys)
	o.keys, o.loaded = keys, true
	return nil
}

// List returns the keys after the given key in ascending order, those that have an original.
func (o *Originals) List(after string) ([]string, error) {
	o.mu.Lock()
	defer o.mu.Unlock()
	if err := o.load(); err != nil {
		return nil, err
	}
	var out []string
	for _, k := range o.keys {
		if k > after {
			out = append(out, k)
		}
	}
	return out, nil
}

// Get returns the original version of the object at key. A key with more than one version also
// reads its current version, and a difference is a finding.
func (o *Originals) Get(key string) ([]byte, error) {
	o.mu.Lock()
	defer o.mu.Unlock()
	if err := o.load(); err != nil {
		return nil, err
	}
	id, ok := o.original[key]
	if !ok {
		return nil, objstore.ErrNotFound
	}
	b := o.b
	orig, err := b.client.GetVersion(b.ctx, b.prefix+key, id)
	if err != nil {
		if accessDenied(err) {
			return nil, fmt.Errorf("%w: %w", ErrGetVersionDenied, err)
		}
		return nil, err
	}
	if cur, ok := o.current[key]; ok {
		now, err := b.client.GetVersion(b.ctx, b.prefix+key, cur)
		if err != nil {
			if accessDenied(err) {
				return nil, fmt.Errorf("%w: %w", ErrGetVersionDenied, err)
			}
			return nil, err
		}
		if !bytes.Equal(now, orig) {
			o.findings[key] = fmt.Sprintf("entry %s: the current version differs from the original, so it was overwritten; the original version was read", key)
		}
	}
	return orig, nil
}

// CreateIfAbsent refuses: a restore only reads.
func (o *Originals) CreateIfAbsent(string, []byte) error {
	return errors.New("revlog: the original-version view of a sink is read-only")
}

// Findings returns, in key order, what the versions showed: a key whose current version is a delete
// marker, or an overwrite that differs from the original, or an original that is a delete marker.
// It is complete once the view has been read.
func (o *Originals) Findings() []string {
	o.mu.Lock()
	defer o.mu.Unlock()
	keys := make([]string, 0, len(o.findings))
	for k := range o.findings {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	out := make([]string, len(keys))
	for i, k := range keys {
		out[i] = o.findings[k]
	}
	return out
}
