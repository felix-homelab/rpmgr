// SPDX-License-Identifier: Apache-2.0

package audit

import (
	"bytes"
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/felix-homelab/rpmgr/internal/ids"
	"github.com/felix-homelab/rpmgr/internal/pki"
	"github.com/felix-homelab/rpmgr/internal/store/ent"
	"github.com/felix-homelab/rpmgr/internal/store/ent/cakey"
)

// What the replacement of a compromised root records in every audit chain (docs/04-security.md, "Root
// compromise" and "Audit log"): one entry, whose seq is the anchor that the checkpoints under the replaced
// roots are held to, and whose Diff names those roots.
const (
	// ActionRootCompromised is the action of that entry.
	ActionRootCompromised = "ca.root_compromised"
	rootsDiffPrefix       = "roots:"
)

// RootsDiff is the Diff of the entry of ActionRootCompromised: the SHA-256 hashes of the public keys of the
// roots it replaced.
func RootsDiff(hashes []string) string { return rootsDiffPrefix + strings.Join(hashes, ",") }

// Compromise is a root that was replaced as compromised.
type Compromise struct {
	Root *x509.Certificate
	// Cutoff is, per chain, the seq of the entry that records the replacement: a checkpoint the root vouches
	// for counts only below it. A chain with no entry has no checkpoint that counts.
	Cutoff map[string]int64
}

// WithCompromises returns t with the roots replaced as compromised and their cutoffs, as tx reads them:
// the roots from ca_keys, the cutoffs from root_compromises, the copy of the entries' seqs that audit
// retention never prunes (AnchorCompromise).
func (t Trust) WithCompromises(ctx context.Context, tx *ent.Tx) (Trust, error) {
	// Raw SQL: the verification of an org's chain runs in that org's scope, which sees no CA key through the
	// store's privacy rules, and this reads only certificates, which are public.
	keys, err := tx.QueryContext(ctx, "SELECT certificate, public_key FROM ca_keys WHERE kind = $1 AND status = $2", string(cakey.KindRoot), string(cakey.StatusCompromised))
	if err != nil {
		return t, err
	}
	type replaced struct{ cert, pub []byte }
	var rows []replaced
	for keys.Next() {
		var r replaced
		if err := keys.Scan(&r.cert, &r.pub); err != nil {
			_ = keys.Close()
			return t, err
		}
		rows = append(rows, r)
	}
	if err := errors.Join(keys.Err(), keys.Close()); err != nil || len(rows) == 0 {
		return t, err
	}
	cuts, err := loadCutoffs(ctx, tx)
	if err != nil {
		return t, err
	}
	out := t
	out.Compromised = nil
	for _, r := range rows {
		cert, err := x509.ParseCertificate(r.cert)
		if err != nil {
			return t, fmt.Errorf("audit: certificate of a replaced root: %w", err)
		}
		out.Compromised = append(out.Compromised, Compromise{Root: cert, Cutoff: cuts[pki.PublicKeyHash(r.pub)]})
	}
	return out, nil
}

// AnchorCompromise records the replacement of the roots with the given hashes in the chain of orgID (empty:
// the instance chain): the audit entry, which is the audited record, and the row of root_compromises that
// holds its seq for every root, which VerifyChain and the sink verification hold the checkpoints under
// those roots to. It returns the entry.
func AnchorCompromise(ctx context.Context, tx *ent.Tx, orgID string, hashes []string, reason string) (Entry, error) {
	e, err := Append(ctx, tx, Entry{OrgID: orgID, ActorType: ActorSystem, ActorID: "local-cli", Action: ActionRootCompromised,
		TargetType: "ca", Result: Success, Diff: RootsDiff(hashes), Reason: reason})
	if err != nil {
		return e, err
	}
	for _, h := range hashes {
		if _, err := tx.ExecContext(ctx, `INSERT INTO root_compromises (id, chain, root_hash, seq, created_at) VALUES ($1, $2, $3, $4, $5)`,
			ids.New("rcp"), chainOf(orgID), h, e.Seq, e.Time.UTC()); err != nil {
			return e, fmt.Errorf("audit: record the cutoff of a replaced root: %w", err)
		}
	}
	return e, nil
}

// withoutReplaced drops from cps, the checkpoints of chain in seq order, those that a root replaced as compromised
// certifies, once a checkpoint of another root at or after the replacement's entry anchors the chain, and says from
// which seq the export must then start (0: from its first entry). Nothing it relies on is taken on trust: a
// checkpoint is dropped only if its signature verifies (so one past the cutoff stays) and its head hash is that
// of the entry it names, and the anchor must match its entry too; whatever does not stays, and the export then
// fails to verify, which is the safe way. entryHash gives the hash of the chain's entry at a seq. When retention cut
// the chain and the checkpoint just before its first entry is one of a replaced root, that checkpoint cannot be
// checked against an entry that is gone, so the export starts after the anchor instead, with the anchor as its own
// start.
func (t Trust) withoutReplaced(cps []Checkpoint, chain string, first *int64, entryHash func(seq int64) ([]byte, bool)) ([]Checkpoint, int64) {
	var cut int64
	for _, k := range t.Compromised {
		cut = max(cut, k.Cutoff[chain])
	}
	if cut == 0 {
		return cps, 0
	}
	good := func(c Checkpoint) bool {
		if t.VerifySignature(c) != nil {
			return false
		}
		h, ok := entryHash(c.Seq)
		return ok && bytes.Equal(h, c.HeadHash)
	}
	var anchor *Checkpoint
	for i := range cps {
		if cps[i].Seq >= cut && !t.underReplaced(cps[i]) && good(cps[i]) {
			anchor = &cps[i]
			break
		}
	}
	if anchor == nil {
		return cps, 0
	}
	var start int64
	if first != nil && *first > 1 {
		for _, c := range cps {
			if c.Seq == *first-1 && t.underReplaced(c) {
				start = anchor.Seq
			}
		}
	}
	return slices.DeleteFunc(slices.Clone(cps), func(c Checkpoint) bool {
		if !t.underReplaced(c) {
			return false
		}
		if start > 0 {
			return c.Seq <= start && t.VerifySignature(c) == nil
		}
		return good(c)
	}), start
}

// loadCutoffs reads root_compromises and holds each row to the audit log, which the hash chain protects, so that
// a row that was edited cannot move a cutoff: a row at or after the chain's first remaining entry needs an entry of
// ActionRootCompromised at exactly that seq that names the root (else the read fails, and so does every
// verification that needs it); the cutoff is the smallest seq of any entry of the chain that names the root; a row
// below the first remaining entry covers only history that retention removed. It returns root hash -> chain -> seq.
func loadCutoffs(ctx context.Context, tx *ent.Tx) (map[string]map[string]int64, error) {
	chainOfRow := func(org *string) string {
		if org == nil {
			return InstanceChain
		}
		return *org
	}
	firsts := map[string]int64{}
	rs, err := tx.QueryContext(ctx, "SELECT org_id, min(seq) FROM audit_log GROUP BY org_id")
	if err != nil {
		return nil, err
	}
	for rs.Next() {
		var org *string
		var first int64
		if err := rs.Scan(&org, &first); err != nil {
			_ = rs.Close()
			return nil, err
		}
		firsts[chainOfRow(org)] = first
	}
	if err := errors.Join(rs.Err(), rs.Close()); err != nil {
		return nil, err
	}
	named := map[string]map[int64]bool{} // chain + NUL + root hash -> seqs of entries naming it
	rs, err = tx.QueryContext(ctx, "SELECT org_id, seq, diff FROM audit_log WHERE action = $1", ActionRootCompromised)
	if err != nil {
		return nil, err
	}
	for rs.Next() {
		var org *string
		var seq int64
		var diff string
		if err := rs.Scan(&org, &seq, &diff); err != nil {
			_ = rs.Close()
			return nil, err
		}
		list, _ := strings.CutPrefix(diff, rootsDiffPrefix)
		for _, h := range strings.Split(list, ",") {
			k := chainOfRow(org) + "\x00" + h
			if named[k] == nil {
				named[k] = map[int64]bool{}
			}
			named[k][seq] = true
		}
	}
	if err := errors.Join(rs.Err(), rs.Close()); err != nil {
		return nil, err
	}
	cuts := map[string]map[string]int64{}
	rs, err = tx.QueryContext(ctx, "SELECT chain, root_hash, seq FROM root_compromises")
	if err != nil {
		return nil, err
	}
	for rs.Next() {
		var chain, hash string
		var seq int64
		if err := rs.Scan(&chain, &hash, &seq); err != nil {
			_ = rs.Close()
			return nil, err
		}
		seqs := named[chain+"\x00"+hash]
		if first, ok := firsts[chain]; ok && seq >= first && !seqs[seq] {
			_ = rs.Close()
			return nil, fmt.Errorf("audit: the cutoff of a replaced root in chain %s (seq %d) has no entry of the replacement at that seq: the table was altered", chain, seq)
		}
		for s := range seqs {
			seq = min(seq, s)
		}
		if cuts[hash] == nil {
			cuts[hash] = map[string]int64{}
		}
		cuts[hash][chain] = seq
	}
	return cuts, errors.Join(rs.Err(), rs.Close())
}

// WithAnchors returns t with, for each chain of cps, the lowest seq of a checkpoint that a root which was not
// replaced vouches for. A checkpoint under a replaced root then counts only below it as well as below the cutoff
// (checkAnchored): the cutoff is read from the database, which whoever can write it can forge, and this bound is
// set by the checkpoints of a key that did not leak. cps is the set being verified: the database's checkpoints of
// the chain, or the objects of a sink.
func (t Trust) WithAnchors(cps []Checkpoint) Trust {
	if len(t.Compromised) == 0 {
		return t
	}
	out := t
	out.anchors = map[string]int64{}
	for _, c := range cps {
		if _, root, err := t.signerRoot(c); err != nil || t.isReplaced(root) {
			continue
		}
		if a, ok := out.anchors[c.Chain()]; !ok || c.Seq < a {
			out.anchors[c.Chain()] = c.Seq
		}
	}
	return out
}

func (t Trust) isReplaced(root *x509.Certificate) bool {
	return slices.ContainsFunc(t.Compromised, func(k Compromise) bool { return k.Root.Equal(root) })
}
