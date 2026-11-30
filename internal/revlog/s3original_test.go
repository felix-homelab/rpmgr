// SPDX-License-Identifier: Apache-2.0

package revlog_test

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/felix-homelab/rpmgr/internal/objstore/objstoretest"
	"github.com/felix-homelab/rpmgr/internal/revlog"
)

// lockedSink ships n entries to a store through a backend that writes with Object Lock and returns
// the store, the backend and the entries' subjects.
func lockedSink(t *testing.T, n int) (*objstoretest.Server, *revlog.S3Backend) {
	t.Helper()
	s := objstoretest.New(t)
	b := revlog.NewS3Backend(context.Background(), s.Target().Client(t, 0), testPrefix)
	b.LockDays = 30
	path, _ := logWith(t, subjectsOf("s", n)...)
	if left, err := revlog.NewSink(b).Ship(path, "node-a"); err != nil || len(left) != 0 {
		t.Fatalf("ship: %d left, %v", len(left), err)
	}
	return s, b
}

func subjectsIn(t *testing.T, sink *revlog.Sink) string {
	t.Helper()
	got, err := sink.Read()
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	var out []string
	for _, e := range got {
		out = append(out, e.Entry.Subject)
	}
	return strings.Join(out, " ")
}

// TestOriginals_ReadsFirstVersion (issue #1239): with Object Lock a restore reads the first version
// of each object, and a current version that is not the original is a finding; it never takes a
// later version.
func TestOriginals_ReadsFirstVersion(t *testing.T) {
	t.Run("one version each: no finding", func(t *testing.T) {
		_, b := lockedSink(t, 3)
		o := b.Originals()
		if got := subjectsIn(t, revlog.NewSink(o)); got != "s_1 s_2 s_3" {
			t.Errorf("entries %q", got)
		}
		if f := o.Findings(); len(f) != 0 {
			t.Errorf("findings %v, want none", f)
		}
	})

	t.Run("an overwritten object: the original is read, the overwrite is a finding", func(t *testing.T) {
		s, b := lockedSink(t, 3)
		key := testPrefix + revlog.Key(2)
		s.Overwrite(key, []byte(`{"seq":2,"replica":"evil","entry":{},"prev":"","hash":""}`))
		// The reader of current versions sees the forgery.
		if _, err := revlog.NewSink(b).Read(); !errors.Is(err, revlog.ErrBroken) {
			t.Fatalf("a read of current versions: %v, want ErrBroken", err)
		}
		o := b.Originals()
		if got := subjectsIn(t, revlog.NewSink(o)); got != "s_1 s_2 s_3" {
			t.Errorf("entries %q: the original was not read", got)
		}
		f := o.Findings()
		if len(f) != 1 || !strings.Contains(f[0], revlog.Key(2)) || !strings.Contains(f[0], "overwritten") {
			t.Errorf("findings %v", f)
		}
	})

	t.Run("an overwrite with the same bytes is no finding", func(t *testing.T) {
		s, b := lockedSink(t, 2)
		key := testPrefix + revlog.Key(1)
		same, _ := s.Get(key)
		s.Overwrite(key, same)
		o := b.Originals()
		if got := subjectsIn(t, revlog.NewSink(o)); got != "s_1 s_2" || len(o.Findings()) != 0 {
			t.Errorf("entries %q, findings %v", got, o.Findings())
		}
	})

	t.Run("a delete marker: the original is read, the marker is a finding", func(t *testing.T) {
		s, b := lockedSink(t, 3)
		s.Hide(testPrefix + revlog.Key(3))
		// The reader of current versions sees a sink that ends at entry 2, and notices nothing.
		if got := subjectsIn(t, revlog.NewSink(b)); got != "s_1 s_2" {
			t.Fatalf("current versions: %q", got)
		}
		o := b.Originals()
		if got := subjectsIn(t, revlog.NewSink(o)); got != "s_1 s_2 s_3" {
			t.Errorf("entries %q: the hidden entry was lost", got)
		}
		f := o.Findings()
		if len(f) != 1 || !strings.Contains(f[0], revlog.Key(3)) || !strings.Contains(f[0], "delete marker") {
			t.Errorf("findings %v", f)
		}
	})

	t.Run("several changes: the first version is read, findings in key order", func(t *testing.T) {
		s, b := lockedSink(t, 3)
		for _, n := range []uint64{3, 1} {
			s.Overwrite(testPrefix+revlog.Key(n), []byte("one"))
			s.Overwrite(testPrefix+revlog.Key(n), []byte("two"))
		}
		s.Hide(testPrefix + revlog.Key(1))
		o := b.Originals()
		if got := subjectsIn(t, revlog.NewSink(o)); got != "s_1 s_2 s_3" {
			t.Errorf("entries %q", got)
		}
		f := o.Findings()
		if len(f) != 2 || !strings.Contains(f[0], revlog.Key(1)) || !strings.Contains(f[1], revlog.Key(3)) {
			t.Errorf("findings %v", f)
		}
	})

	t.Run("an object whose first version is a delete marker has no original", func(t *testing.T) {
		s, b := lockedSink(t, 2)
		s.Hide(testPrefix + revlog.Key(3))
		s.Overwrite(testPrefix+revlog.Key(3), []byte("late"))
		o := b.Originals()
		_, err := revlog.NewSink(o).Read()
		if err != nil {
			t.Fatalf("read: %v", err) // entry 3 is not listed, so the sink ends at 2
		}
		if f := o.Findings(); len(f) != 1 || !strings.Contains(f[0], "no original") {
			t.Errorf("findings %v", f)
		}
	})

	t.Run("the probe object and other prefixes are not entries", func(t *testing.T) {
		s, b := lockedSink(t, 1)
		if err := b.Probe(context.Background()); err != nil {
			t.Fatal(err)
		}
		s.Overwrite("other/"+revlog.Key(1), []byte("x"))
		o := b.Originals()
		if got := subjectsIn(t, revlog.NewSink(o)); got != "s_1" || len(o.Findings()) != 0 {
			t.Errorf("entries %q, findings %v", got, o.Findings())
		}
	})

	t.Run("a key that is no entry is a break", func(t *testing.T) {
		s, b := lockedSink(t, 1)
		s.Overwrite(testPrefix+"stray", []byte("x"))
		if _, err := b.Originals().List(""); !errors.Is(err, revlog.ErrBroken) {
			t.Errorf("a stray key: %v", err)
		}
	})

	t.Run("a paginated listing of versions", func(t *testing.T) {
		s, b := lockedSink(t, 7)
		for _, n := range []uint64{2, 5, 7} {
			s.Overwrite(testPrefix+revlog.Key(n), []byte("x"))
			s.Overwrite(testPrefix+revlog.Key(n), []byte("y"))
		}
		s.Hide(testPrefix + revlog.Key(4))
		for _, page := range []int{1, 2, 3, 4} { // pages that end inside a key's versions too
			revlog.SetVersionPage(t, page)
			o := b.Originals()
			if got := subjectsIn(t, revlog.NewSink(o)); got != "s_1 s_2 s_3 s_4 s_5 s_6 s_7" {
				t.Errorf("page %d: entries %q", page, got)
			}
			f := o.Findings()
			if len(f) != 4 || !strings.Contains(f[0], revlog.Key(2)) || !strings.Contains(f[1], revlog.Key(4)) ||
				!strings.Contains(f[2], revlog.Key(5)) || !strings.Contains(f[3], revlog.Key(7)) {
				t.Errorf("page %d: findings %v", page, f)
			}
		}
	})

	t.Run("it is read-only", func(t *testing.T) {
		_, b := lockedSink(t, 1)
		if err := b.Originals().CreateIfAbsent(revlog.Key(2), []byte("x")); err == nil {
			t.Error("a create through the original view succeeded")
		}
	})
}

// TestOriginals_Errors: a listing that cannot be trusted, and credentials without the permissions
// that a restore from a locked sink needs, are errors that name what is missing.
func TestOriginals_Errors(t *testing.T) {
	t.Run("version listing denied", func(t *testing.T) {
		s, b := lockedSink(t, 2)
		s.DenyListVersions = true
		_, err := revlog.NewSink(b.Originals()).Read()
		if !errors.Is(err, revlog.ErrListVersionsDenied) || !strings.Contains(err.Error(), "s3:ListBucketVersions") {
			t.Errorf("read: %v", err)
		}
	})

	t.Run("read of a version denied", func(t *testing.T) {
		s, b := lockedSink(t, 2)
		s.DenyGetVersion = true
		_, err := revlog.NewSink(b.Originals()).Read()
		if !errors.Is(err, revlog.ErrGetVersionDenied) || !strings.Contains(err.Error(), "s3:GetObjectVersion") {
			t.Errorf("read: %v", err)
		}
	})

	t.Run("read of the current version denied", func(t *testing.T) {
		s, b := lockedSink(t, 2)
		s.Overwrite(testPrefix+revlog.Key(1), []byte("x"))
		s.DenyGetVersion = true
		if _, err := revlog.NewSink(b.Originals()).Read(); !errors.Is(err, revlog.ErrGetVersionDenied) {
			t.Errorf("read: %v", err)
		}
	})

	t.Run("an endless listing of versions", func(t *testing.T) {
		s, b := lockedSink(t, 3)
		s.Overwrite(testPrefix+revlog.Key(1), []byte("x"))
		revlog.SetVersionPage(t, 1)
		revlog.SetMaxListPages(t, 2)
		if _, err := revlog.NewSink(b.Originals()).Read(); !errors.Is(err, revlog.ErrListing) {
			t.Errorf("read: %v", err)
		}
	})

	t.Run("a failing store is an error, not a finding", func(t *testing.T) {
		s, b := lockedSink(t, 2)
		s.Fault = func(method, key string) (int, time.Duration) {
			if method == "GET" && key == "" {
				return 503, 0
			}
			return 0, 0
		}
		if _, err := revlog.NewSink(b.Originals()).Read(); err == nil {
			t.Error("read of a failing store succeeded")
		}
	})
}
