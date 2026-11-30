// SPDX-License-Identifier: Apache-2.0

package controller

import (
	"context"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"entgo.io/ent/dialect/sql"

	"github.com/felix-homelab/rpmgr/internal/audit"
	"github.com/felix-homelab/rpmgr/internal/config"
	"github.com/felix-homelab/rpmgr/internal/pki"
	"github.com/felix-homelab/rpmgr/internal/pki/castore"
	"github.com/felix-homelab/rpmgr/internal/revlog"
	"github.com/felix-homelab/rpmgr/internal/secret"
	"github.com/felix-homelab/rpmgr/internal/settings"
	"github.com/felix-homelab/rpmgr/internal/store"
	"github.com/felix-homelab/rpmgr/internal/store/ent"
	"github.com/felix-homelab/rpmgr/internal/store/ent/agentsession"
	"github.com/felix-homelab/rpmgr/internal/store/ent/cakey"
	"github.com/felix-homelab/rpmgr/internal/store/ent/connector"
	"github.com/felix-homelab/rpmgr/internal/store/ent/gateway"
	"github.com/felix-homelab/rpmgr/internal/store/ent/issuedcertificate"
)

// The rotation of the root by cross-signing (docs/04-security.md, "Root rotation"; docs/10-operations.md,
// "Rotate the root").

// RotationOverlap is how long the old root stays in the bundle after issuing moved to the new one:
// the longest agent leaf lifetime plus the Reauth grace period (7 + 30 days with the defaults), so
// that an agent that was offline can still reauthenticate through it.
func RotationOverlap(ctx context.Context, c *ent.Client) (time.Duration, error) {
	inst, _, err := settings.Instance(ctx, c)
	if err != nil {
		return 0, err
	}
	return inst.GetLeafCertificateLifetime().AsDuration() + inst.GetExpiredCertificateGrace().AsDuration(), nil
}

// holdsNewRoot reports, for a roots digest an agent sent in Hello (lower-case hexadecimal), whether
// the agent holds the new root: the digest is that of the bundle's roots, or of the new root with any
// of the old ones. An agent without the capability "trust.roots" sends none and never does.
func holdsNewRoot(digest string, roots []*x509.Certificate) bool {
	if digest == "" || len(roots) == 0 {
		return false
	}
	old := roots[1:]
	// The new root is roots[0]; the old ones may or may not be held.
	for mask := 0; mask < 1<<len(old); mask++ {
		subset := []*x509.Certificate{roots[0]}
		for i, r := range old {
			if mask&(1<<i) != 0 {
				subset = append(subset, r)
			}
		}
		if digest == hex.EncodeToString(pki.RootsDigest(subset)) {
			return true
		}
	}
	return false
}

// Stragglers lists the enabled agents that were seen since `since` and do not hold the new root,
// from the roots digest of their Hello (docs/04-security.md, "Root rotation"): an agent that never
// connected, or was not seen since, is not one, as it has no session to learn the root in. It reads
// through tx and needs the system scope.
func Stragglers(ctx context.Context, tx *ent.Tx, since time.Time) ([]string, error) {
	enabled, _, err := lackingNewRoot(ctx, tx, since)
	return enabled, err
}

// DisabledStragglers lists the disabled agents, not decommissioned, that were seen since `since` and
// do not hold the new root. They do not hold the drop back, but they cannot reconnect after it
// without re-enrolling, so the operator is told.
func DisabledStragglers(ctx context.Context, tx *ent.Tx, since time.Time) ([]string, error) {
	_, disabled, err := lackingNewRoot(ctx, tx, since)
	return disabled, err
}

// lackingNewRoot lists the gateways and connectors, not decommissioned, with a session seen since `since`
// whose Hello digest says they do not hold the new root: the enabled ones and the disabled ones, each sorted.
func lackingNewRoot(ctx context.Context, tx *ent.Tx, since time.Time) (enabled, disabled []string, err error) {
	bundle, err := castore.BundleOf(ctx, tx.CAKey)
	if err != nil {
		return nil, nil, err
	}
	var roots []*x509.Certificate // the issuing root first: BundleOf lists it first
	for _, c := range bundle {
		if c.CheckSignatureFrom(c) == nil {
			roots = append(roots, c)
		}
	}
	sessions, err := tx.AgentSession.Query().Where(agentsession.LastSeenAtGTE(since)).All(ctx)
	if err != nil {
		return nil, nil, err
	}
	var lacking []string
	for _, s := range sessions {
		if !holdsNewRoot(s.RootsDigest, roots) {
			lacking = append(lacking, s.ID)
		}
	}
	// A window that reaches back past the switch is a forced drop's: an agent that enrolled before the
	// switch in it and has not connected since has no session, but holds the old root alone.
	unseen, err := unseenBeforeSwitch(ctx, tx, since)
	if err != nil {
		return nil, nil, err
	}
	lacking = append(lacking, unseen...)
	if len(lacking) == 0 {
		return nil, nil, nil
	}
	gws, err := tx.Gateway.Query().Where(gateway.IDIn(lacking...), gateway.DecommissionedAtIsNil()).All(ctx)
	if err != nil {
		return nil, nil, err
	}
	cons, err := tx.Connector.Query().Where(connector.IDIn(lacking...), connector.DecommissionedAtIsNil()).All(ctx)
	if err != nil {
		return nil, nil, err
	}
	for _, g := range gws {
		if g.Enabled {
			enabled = append(enabled, g.ID)
		} else {
			disabled = append(disabled, g.ID)
		}
	}
	for _, c := range cons {
		if c.Enabled {
			enabled = append(enabled, c.ID)
		} else {
			disabled = append(disabled, c.ID)
		}
	}
	slices.Sort(enabled)
	slices.Sort(disabled)
	return enabled, disabled, nil
}

// stragglerCount is castore.StragglerCount over Stragglers.
func stragglerCount(ctx context.Context, tx *ent.Tx, since time.Time) (int, error) {
	l, err := Stragglers(ctx, tx, since)
	return len(l), err
}

// NewRootResult is what `rpmgr ca new-root` reports.
type NewRootResult struct {
	// Pin is the pin of the new root, with an online old root: issuing moved to it at once.
	Pin string
	// Requests are what the offline old root signs, with an offline one: the files written are
	// Out and Out + IntermediateSuffix.
	Requests *castore.RootRequests
	Done     []string
}

// IntermediateSuffix is appended to the --csr-out file for the request of the new intermediate.
const IntermediateSuffix = ".intermediate"

// NewRoot is `rpmgr ca new-root`: it makes the new root and its first intermediate, and with an
// online old root signs the cross-certificates and moves issuing to the new root at once, in one
// transaction. With an offline old root it needs csrOut and stops after it wrote the request of the
// new root there and that of the new intermediate to csrOut + IntermediateSuffix (neither may exist);
// the old root signs both on its host, and the rotation job moves issuing when they are imported. It
// needs the KEK. Beside a running controller, which loads the new keys within a minute.
func NewRoot(ctx context.Context, path, csrOut string, getenv func(string) string, now func() time.Time) (NewRootResult, error) {
	var res NewRootResult
	cfg, err := loadController(path)
	if err != nil {
		return res, err
	}
	kek, err := localWrapper(ctx, cfg, getenv)
	if err != nil {
		return res, err
	}
	sealer, err := secret.NewSealerWith(kek.Wrapper)
	if err != nil {
		return res, err
	}
	if csrOut != "" {
		if err := errors.Join(mustNotExist(csrOut), mustNotExist(csrOut+IntermediateSuffix)); err != nil {
			return res, err
		}
	}
	_, db, sys, err := openLocal(ctx, path, "rpmgr ca new-root")
	if err != nil {
		return res, err
	}
	defer func() { _ = db.Close() }()
	rl, err := openRevLog(cfg, now)
	if err != nil {
		return res, err
	}
	// The keys are made and sealed before the transaction: sealing may wait for a key service. If the
	// keys changed meanwhile, plan again.
	for attempt := 0; ; attempt++ {
		var plan *castore.Plan
		if plan, err = castore.PlanNewRoot(sys, db.ReadClient().CAKey, sealer, now()); err != nil {
			return res, err
		}
		if res.Requests = plan.Requests(); res.Requests != nil && csrOut == "" {
			return res, fmt.Errorf("%w: the old root is offline, so the new root's request goes to a file for it to sign: "+
				"run with --csr-out <file>", castore.ErrRootOffline)
		}
		overlap, oerr := RotationOverlap(sys, db.ReadClient())
		if oerr != nil {
			return res, oerr
		}
		plan.WithOverlap(overlap)
		if err = fault("planned", csrOut); err != nil {
			return res, err
		}
		res.Done, err = applyNewRoot(sys, db, plan, rl)
		if !errors.Is(err, castore.ErrRotated) || attempt == 2 {
			if err == nil && plan.NewRoot() != nil && plan.Requests() == nil {
				res.Pin = pki.RootPin(plan.NewRoot())
			}
			break
		}
	}
	if errors.Is(err, castore.ErrRotated) {
		return res, fmt.Errorf("controller: the CA's keys changed on each of three attempts to make the new root (another rotation or "+
			"ceremony ran at the same time); look at `rpmgr ca status` and try again: %w", err)
	}
	if err != nil {
		return res, err
	}
	if res.Requests != nil {
		if err := writeNew(csrOut, res.Requests.Cross, 0o644); err != nil {
			return res, err
		}
		return res, writeNew(csrOut+IntermediateSuffix, res.Requests.Intermediate, 0o644)
	}
	return res, nil
}

// applyNewRoot writes the plan and the audit entry of the call: in a configuration transaction when
// it changes the trust bundle, so that agents get snapshots of a new revision that carry it.
func applyNewRoot(sys context.Context, db *store.DB, plan *castore.Plan, rl *revlog.Log) ([]string, error) {
	var done []string
	write := func(tx *ent.Tx) error {
		var err error
		if done, err = plan.Apply(sys, tx); err != nil {
			return err
		}
		action, reason := "ca.new_root", "a new root, cross-signed by the old one, issues from now on"
		if plan.Requests() != nil {
			action, reason = "ca.request_new_root", "a new root and intermediate that wait for the offline root's signatures"
		}
		if len(done) == 0 {
			return nil // the requests that waited are shown again; nothing changed
		}
		if _, err = audit.Append(sys, tx, audit.Entry{ActorType: audit.ActorSystem, ActorID: "local-cli", Action: action,
			TargetType: "ca", Result: audit.Success, Reason: reason}); err != nil {
			return err
		}
		from, to := plan.RootSwitch()
		return markRoot(rl, revlog.RootSwitched, from, to, "local-cli")
	}
	if plan.Config() {
		_, err := store.ConfigTx(sys, db, func(tx *ent.Tx) ([]string, error) { return []string{"pki"}, write(tx) })
		return done, err
	}
	return done, store.WriteTx(sys, db, write)
}

// DropRootResult is what `rpmgr ca drop-root` reports.
type DropRootResult struct {
	Done []string
	// Stranded are the enabled agents the drop left without the new root (--strand-stragglers).
	Stranded []string
	// Disabled are the disabled agents, seen within the longest a leaf and the Reauth grace reach back, that
	// do not hold the new root: they re-enroll before they can connect again.
	Disabled []string
}

// DropRoot is `rpmgr ca drop-root`: the old root of a rotation leaves the bundle, which becomes the
// new root alone. It is refused before the overlap has passed since issuing moved (castore.DropEarlyError,
// naming the date), unless force is set and no agent is a straggler, and while enabled agents that were
// seen since lack the new root (castore.StragglersError), unless strand is set, which is accepted only after
// the overlap. It needs no KEK; running controllers load the new bundle within a minute and send agents a
// snapshot of a new revision that carries it.
func DropRoot(ctx context.Context, path string, force, strand bool, now func() time.Time) (DropRootResult, error) {
	var res DropRootResult
	cfg, db, sys, err := openLocal(ctx, path, "rpmgr ca drop-root")
	if err != nil {
		return res, err
	}
	defer func() { _ = db.Close() }()
	rl, err := openRevLog(cfg, now)
	if err != nil {
		return res, err
	}
	overlap, err := RotationOverlap(sys, db.ReadClient())
	if err != nil {
		return res, err
	}
	if res.Disabled, err = disabledLacking(sys, db, now(), overlap); err != nil {
		return res, err
	}
	plan, err := castore.PlanDropRoot(sys, db.ReadClient().CAKey, now(), castore.DropOptions{Overlap: overlap, Force: force,
		Strand: strand, Stragglers: stragglerCount, StragglerIDs: Stragglers})
	if err != nil {
		return res, err
	}
	res.Done, err = applyDrop(sys, db, plan, rl, "local-cli", "the old root dropped from the trust bundle")
	if err == nil {
		res.Stranded = plan.Stranded()
	}
	return res, err
}

// maxAuditedAgents is how many stranded agents the audit entry of a drop names; it counts the rest.
const maxAuditedAgents = 20

// dropDetail says in the audit reason of a drop what the operator overrode: a drop before the earliest
// date (--force) and the agents it left without the new root (--strand-stragglers).
func dropDetail(plan *castore.DropPlan) string {
	var parts []string
	if early, at := plan.Early(); early {
		parts = append(parts, "before the earliest date "+at.UTC().Format(time.RFC3339)+" (--force)")
	}
	if st := plan.Stranded(); len(st) > 0 {
		d := fmt.Sprintf("%d enabled agents stranded without the new root (--strand-stragglers): %s", len(st), auditedIDs(st))
		parts = append(parts, d)
	}
	if len(parts) == 0 {
		return ""
	}
	return "; " + strings.Join(parts, "; ")
}

// disabledLacking lists the disabled agents that were seen within the widest window a leaf and the grace
// reach back and do not hold the new root; nil when no rotation is in its overlap.
func disabledLacking(sys context.Context, db *store.DB, now time.Time, overlap time.Duration) ([]string, error) {
	old, err := db.ReadClient().CAKey.Query().Where(cakey.KindEQ(cakey.KindRoot), cakey.StatusEQ(cakey.StatusOverlap)).Only(sys)
	if ent.IsNotFound(err) || err == nil && old.RotatedAt == nil {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	since := castore.StragglersSince(old, now, castore.DropOptions{Force: true, Overlap: overlap})
	var out []string
	err = store.ReadTx(sys, db, func(tx *ent.Tx, _ store.Revision) error {
		var err error
		out, err = DisabledStragglers(sys, tx, since)
		return err
	})
	return out, err
}

// applyDrop writes the drop of the old root and its audit entry in a configuration transaction. The
// caller adds to tx through fenced, if it must.
func applyDrop(sys context.Context, db *store.DB, plan *castore.DropPlan, rl *revlog.Log, actor, reason string, fenced ...func(*ent.Tx) error) ([]string, error) {
	var done []string
	_, err := store.ConfigTx(sys, db, func(tx *ent.Tx) ([]string, error) {
		for _, f := range fenced {
			if err := f(tx); err != nil {
				return nil, err
			}
		}
		var err error
		if done, err = plan.Apply(sys, tx); err != nil {
			return nil, err
		}
		_, err = audit.Append(sys, tx, audit.Entry{ActorType: audit.ActorSystem, ActorID: actor, Action: "ca.drop_root",
			TargetType: "ca", Result: audit.Success, Reason: reason + dropDetail(plan)})
		if err == nil {
			err = markRoot(rl, revlog.RootDropped, plan.Dropped(), "", actor)
		}
		return []string{"pki"}, err
	})
	return done, err
}

// RotationStatus is the state of a root rotation, for `rpmgr ca status`.
type RotationStatus struct {
	// Waiting is true after `ca new-root --csr-out`, until the old root's signatures are imported and the
	// rotation job moved issuing: the keys of the requests are KeyHashes.
	Waiting      bool
	KeyHashes    []string
	NeedsCross   bool // X was not imported yet
	NeedsInter   bool // Y was not imported yet
	Overlap      bool // issuing moved; the old root is in the bundle
	IssuingSince time.Time
	DropAfter    time.Time // when the old root can be dropped
	Roots        []RotationRoot
	Stragglers   []string // enabled agents seen since the overlap began that lack the new root
	// Disabled are the disabled agents, seen since the longest a leaf and the grace reach back, that lack it.
	Disabled []string
	// IssuingRootOnline is set when the root that issues has its key in the database although the deployment
	// had an offline root: a rotation made the new root online, and `ca offline-root` takes it out again.
	IssuingRootOnline bool
	// IntermediateExpiring is set when the active intermediate expires within castore.IntermediateSigningCritical
	// while a rotation runs: the intermediate cannot be rotated until it ends. IntermediateExpires is its end.
	IntermediateExpiring bool
	IntermediateExpires  time.Time
}

// RotationRoot is a root of the bundle.
type RotationRoot struct {
	Pin       string
	Issuing   bool
	NotAfter  time.Time
	Offline   bool
	CrossSign bool // the bundle carries a cross-certificate for it
}

// CARotationStatus is what `rpmgr ca status` adds during a root rotation. It needs no KEK; the
// zero value says no rotation runs.
func CARotationStatus(ctx context.Context, path string, now func() time.Time) (RotationStatus, error) {
	var st RotationStatus
	_, db, sys, err := openLocal(ctx, path, "rpmgr ca status")
	if err != nil {
		return st, err
	}
	defer func() { _ = db.Close() }()
	return rotationStatus(sys, db, now())
}

func rotationStatus(sys context.Context, db *store.DB, now time.Time) (RotationStatus, error) {
	var st RotationStatus
	c := db.ReadClient()
	rows, err := c.CAKey.Query().Where(cakey.KindIn(cakey.KindRoot, cakey.KindIntermediate),
		cakey.StatusIn(cakey.StatusActive, cakey.StatusNext, cakey.StatusOverlap)).Order(ent.Asc(cakey.FieldID)).All(sys)
	if err != nil {
		return st, err
	}
	var old *ent.CAKey
	if err := st.issuingRootOnline(sys, c); err != nil {
		return st, err
	}
	// A next intermediate alone is an ordinary rotation of the intermediate that waits for the offline
	// root, not a root rotation: only a next root row makes one.
	nextRoot := slices.ContainsFunc(rows, func(r *ent.CAKey) bool { return r.Kind == cakey.KindRoot && r.Status == cakey.StatusNext })
	for _, r := range rows {
		switch r.Status {
		case cakey.StatusNext:
			if !nextRoot {
				continue
			}
			st.Waiting = true
			st.KeyHashes = append(st.KeyHashes, pki.PublicKeyHash(r.PublicKey))
			if len(r.CrossCertificate) == 0 {
				st.NeedsCross = st.NeedsCross || r.Kind == cakey.KindRoot
				st.NeedsInter = st.NeedsInter || r.Kind == cakey.KindIntermediate
			}
		case cakey.StatusOverlap:
			st.Overlap, old = true, r
		}
		if r.Kind != cakey.KindRoot || r.Status == cakey.StatusNext {
			continue
		}
		cert, err := x509.ParseCertificate(r.Certificate)
		if err != nil {
			return st, err
		}
		st.Roots = append(st.Roots, RotationRoot{Pin: pki.RootPin(cert), Issuing: r.Status == cakey.StatusActive, NotAfter: r.NotAfter,
			Offline: r.KeyEnc == nil || len(*r.KeyEnc) == 0, CrossSign: r.Status == cakey.StatusActive && len(r.CrossCertificate) > 0})
	}
	// The root that issues first.
	slices.SortStableFunc(st.Roots, func(a, b RotationRoot) int {
		switch {
		case a.Issuing == b.Issuing:
			return 0
		case a.Issuing:
			return -1
		}
		return 1
	})
	if st.Waiting || st.Overlap {
		for _, r := range rows {
			if r.Kind == cakey.KindIntermediate && r.Status == cakey.StatusActive && !now.Before(r.NotAfter.Add(-castore.IntermediateSigningCritical)) {
				st.IntermediateExpiring, st.IntermediateExpires = true, r.NotAfter
			}
		}
	}
	if old == nil || old.RotatedAt == nil {
		return st, nil
	}
	st.IssuingSince = *old.RotatedAt
	overlap, err := RotationOverlap(sys, c)
	if err != nil {
		return st, err
	}
	st.DropAfter = castore.DropAfter(old, overlap)
	// A read transaction for the stragglers, which read through one.
	err = store.ReadTx(sys, db, func(tx *ent.Tx, _ store.Revision) error {
		var err error
		st.Stragglers, err = Stragglers(sys, tx, *old.RotatedAt)
		return err
	})
	if err != nil {
		return st, err
	}
	st.Disabled, err = disabledLacking(sys, db, now, overlap)
	return st, err
}

// issuingRootOnline sets IssuingRootOnline: the active root has its key in the database while an old root of
// a rotation, in the overlap or retired, was offline when issuing moved (was_offline).
func (st *RotationStatus) issuingRootOnline(sys context.Context, c *ent.Client) error {
	roots, err := c.CAKey.Query().Where(cakey.KindEQ(cakey.KindRoot), cakey.StatusIn(cakey.StatusActive, cakey.StatusOverlap, cakey.StatusRetired)).All(sys)
	if err != nil {
		return err
	}
	online, hadOffline := false, false
	for _, r := range roots {
		hasKey := r.KeyEnc != nil && len(*r.KeyEnc) != 0
		switch {
		case r.Status == cakey.StatusActive:
			online = hasKey
		case r.WasOffline != nil && *r.WasOffline:
			hadOffline = true
		}
	}
	st.IssuingRootOnline = online && hadOffline
	return nil
}

// AbortNewRoot is `rpmgr ca new-root --abort`: it removes the new root and the new intermediate of a rotation
// that waits for the old root's signatures and has not moved issuing, in a planned apply with an audit entry.
// The requests written earlier are void; the files may be deleted. It needs no KEK.
func AbortNewRoot(ctx context.Context, path string, now func() time.Time) ([]string, error) {
	_, db, sys, err := openLocal(ctx, path, "rpmgr ca new-root --abort")
	if err != nil {
		return nil, err
	}
	defer func() { _ = db.Close() }()
	plan, err := castore.PlanAbortNewRoot(sys, db.ReadClient().CAKey, now())
	if err != nil {
		return nil, err
	}
	var done []string
	err = store.WriteTx(sys, db, func(tx *ent.Tx) error {
		var err error
		if done, err = plan.Apply(sys, tx); err != nil {
			return err
		}
		_, err = audit.Append(sys, tx, audit.Entry{ActorType: audit.ActorSystem, ActorID: "local-cli", Action: "ca.abort_new_root",
			TargetType: "ca", Result: audit.Success, Reason: "the new root and intermediate that waited for the offline root's signatures removed"})
		return err
	})
	return done, err
}

// openRevLog opens the revocation log in the state directory of the boot file, where a command run on
// the controller host appends the markers of a root change.
func openRevLog(cfg config.Controller, now func() time.Time) (*revlog.Log, error) {
	return revlog.Open(filepath.Join(cfg.State(), "revocations.log"), now)
}

// markRoot appends the marker of a root change to rl, as the last step of the transaction that makes the
// change: a restore of an archive older than the change then refuses (docs/04-security.md, "Revocation
// log"). If the transaction fails to commit after that, the marker stays: a restore refuses an archive
// that is still current until the change is made, which is the safe way to be wrong, and running the
// command again makes it. It does nothing for a nil log, which only tests use, or an empty subject.
func markRoot(rl *revlog.Log, kind revlog.Kind, subject, detail, actor string) error {
	if rl == nil || subject == "" {
		return nil
	}
	_, err := rl.Append(revlog.Entry{Kind: kind, Subject: subject, Detail: detail, Actor: actor})
	return err
}

// unseenBeforeSwitch lists the agents, not decommissioned, that hold a leaf the old root's chain issued in
// the window from `since` to the switch, not revoked or superseded, and have no session seen since `since`:
// they cannot have learned the new root. The leaf is what shows an agent enrolled, or enrolled again, in the
// window; the agent's own row may be older, or made ahead by an admin. Empty when the window starts at the
// switch, as for a plain drop. The sessions and the agents are subqueries, not lists of bind parameters.
func unseenBeforeSwitch(ctx context.Context, tx *ent.Tx, since time.Time) ([]string, error) {
	old, err := tx.CAKey.Query().Where(cakey.KindEQ(cakey.KindRoot), cakey.StatusEQ(cakey.StatusOverlap)).Only(ctx)
	if ent.IsNotFound(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if old.RotatedAt == nil || !since.Before(*old.RotatedAt) {
		return nil, nil
	}
	notSeen := func(s *sql.Selector) {
		sess := sql.Table(agentsession.Table)
		s.Where(sql.NotIn(s.C(issuedcertificate.FieldSubjectID),
			sql.Select(sess.C(agentsession.FieldID)).From(sess).Where(sql.GTE(sess.C(agentsession.FieldLastSeenAt), since))))
	}
	live := func(s *sql.Selector) {
		con, gw := sql.Table(connector.Table), sql.Table(gateway.Table)
		s.Where(sql.Or(
			sql.In(s.C(issuedcertificate.FieldSubjectID), sql.Select(con.C(connector.FieldID)).From(con).Where(sql.IsNull(con.C(connector.FieldDecommissionedAt)))),
			sql.In(s.C(issuedcertificate.FieldSubjectID), sql.Select(gw.C(gateway.FieldID)).From(gw).Where(sql.IsNull(gw.C(gateway.FieldDecommissionedAt))))))
	}
	return tx.IssuedCertificate.Query().Where(issuedcertificate.SubjectTypeIn(issuedcertificate.SubjectTypeConnector, issuedcertificate.SubjectTypeGateway),
		issuedcertificate.NotBeforeGTE(since), issuedcertificate.NotBeforeLT(*old.RotatedAt), issuedcertificate.RevokedAtIsNil(),
		issuedcertificate.SupersededAtIsNil(), notSeen, live).Unique(true).Select(issuedcertificate.FieldSubjectID).Strings(ctx)
}

// auditedIDs lists agents in an audit reason, up to maxAuditedAgents, and counts the rest.
func auditedIDs(ids []string) string {
	if len(ids) <= maxAuditedAgents {
		return strings.Join(ids, ", ")
	}
	return fmt.Sprintf("%s and %d more", strings.Join(ids[:maxAuditedAgents], ", "), len(ids)-maxAuditedAgents)
}

// disabledDetail names the disabled agents that lack the new root in an audit reason.
func disabledDetail(ids []string) string {
	return fmt.Sprintf("%d disabled agents lack the new root and have to re-enroll: %s", len(ids), auditedIDs(ids))
}

// rotationRuns reports whether a next root waits or an old root is in the overlap.
func rotationRuns(ctx context.Context, db *store.DB) bool {
	n, err := db.ReadClient().CAKey.Query().Where(cakey.KindEQ(cakey.KindRoot), cakey.StatusIn(cakey.StatusNext, cakey.StatusOverlap)).Count(ctx)
	return err != nil || n > 0 // when it cannot tell, look
}
