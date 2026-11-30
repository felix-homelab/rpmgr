// SPDX-License-Identifier: Apache-2.0

package audit_test

import (
	"context"
	"crypto/rand"
	"strings"
	"testing"
	"time"

	"github.com/felix-homelab/rpmgr/internal/audit"
	"github.com/felix-homelab/rpmgr/internal/ids"
	"github.com/felix-homelab/rpmgr/internal/pki"
	"github.com/felix-homelab/rpmgr/internal/pki/castore"
	"github.com/felix-homelab/rpmgr/internal/secret"
	"github.com/felix-homelab/rpmgr/internal/store"
	"github.com/felix-homelab/rpmgr/internal/store/ent"
	"github.com/felix-homelab/rpmgr/internal/store/ent/auditentry"
	"github.com/felix-homelab/rpmgr/internal/store/storetest"
)

// signedBy signs a checkpoint of every chain that has entries after its last with the key of ca, as the job
// does; with the old CA's key after a replacement it is what whoever holds the leaked key can do.
func signedBy(t *testing.T, e env, signer pki.KeyPair, now time.Time) []audit.Checkpoint {
	t.Helper()
	var out []audit.Checkpoint
	if err := store.WriteTx(sys(t), e.db, func(tx *ent.Tx) error {
		var err error
		out, err = audit.WriteCheckpoints(sys(t), tx, signer, now, audit.Pending)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	return out
}

// TestVerifyChain_CompromisedRootCheckpoints: after a root was replaced as compromised, a checkpoint that the
// old root vouches for counts only below the seq of the entry that records the replacement in its chain.
// The signer chooses a checkpoint's time, so a time would bound nothing; whoever holds the leaked key can
// sign a checkpoint for a head the replacement did not see, and it is refused, as is one at the entry itself,
// and one in a chain with no such entry; a checkpoint of the new key verifies at any seq.
func TestVerifyChain_CompromisedRootCheckpoints(t *testing.T) {
	setup(t, func(t *testing.T, e env) {
		raw := make([]byte, 32)
		_, _ = rand.Read(raw)
		kek, err := secret.NewKEK(raw)
		if err != nil {
			t.Fatal(err)
		}
		s, _ := secret.NewSealer(kek)
		ctx := sys(t)
		now := time.Now()
		if err := store.WriteTx(ctx, e.db, func(tx *ent.Tx) error {
			return castore.InitCA(ctx, tx, s, "rpmgr-teststor", now.Add(-time.Hour))
		}); err != nil {
			t.Fatal(err)
		}
		old, err := castore.LoadCA(ctx, e.db, s, time.Now)
		if err != nil {
			t.Fatal(err)
		}
		leaked := old.AuditSigner() // what the attacker has
		for range 3 {
			record(t, e.db, login(e.a, "usr_1"))
			record(t, e.db, login(e.b, "usr_2"))
		}
		if cps := signedBy(t, e, leaked, now); len(cps) != 2 {
			t.Fatalf("%d checkpoints before the replacement", len(cps))
		}

		// The replacement: new keys; the entry of the replacement in the chain of a only.
		plan, err := castore.PlanCompromisedRoot(ctx, e.db.ReadClient().CAKey, s, now)
		if err != nil {
			t.Fatal(err)
		}
		if err := store.WriteTx(ctx, e.db, func(tx *ent.Tx) error {
			if _, err := plan.Apply(ctx, tx); err != nil {
				return err
			}
			_, err := audit.AnchorCompromise(ctx, tx, e.a, plan.Replaced(), "test")
			return err
		}); err != nil {
			t.Fatal(err)
		}
		fresh, err := castore.LoadCA(ctx, e.db, s, time.Now)
		if err != nil {
			t.Fatal(err)
		}
		signers, inters, roots, err := castore.SignerCertificates(ctx, e.db, pki.PurposeAuditCheckpoint)
		if err != nil || len(roots) != 2 || !roots[0].Equal(plan.NewRoot()) {
			t.Fatalf("signer certificates: %d roots, %v", len(roots), err)
		}
		trust := audit.Trust{Root: roots[0], Roots: roots, Intermediates: inters, Signers: signers}

		// As the org's own admin verifies: the scope of the org, which sees no CA key through the store.
		verifyA := func() error { _, _, err := audit.VerifyChain(storetest.OrgCtx(t, e.a), e.db, e.a, trust); return err }
		refused := func(what string, err error) {
			t.Helper()
			if err == nil || !strings.Contains(err.Error(), audit.ErrCompromisedRoot.Error()) {
				t.Fatalf("%s: %v, want the refusal of a checkpoint under the replaced root", what, err)
			}
		}
		// What was signed before the replacement counts, in the chain that records it.
		if err := verifyA(); err != nil {
			t.Fatalf("chain a with its checkpoint from before: %v", err)
		}
		// The chain with no entry of the replacement has no cutoff, so nothing under the replaced root counts.
		_, _, err = audit.VerifyChain(ctx, e.db, e.b, trust)
		refused("chain b, with no entry of the replacement", err)

		// The leaked key signs a checkpoint of the entry that records the replacement, then, later, one of a
		// head the replacement never saw: both are refused; a checkpoint of the new key verifies at any seq.
		at := signedBy(t, e, leaked, now.Add(time.Minute))
		if c := chainOf(at, e.a); c == nil || c.Seq != 4 {
			t.Fatalf("the checkpoint under the leaked key: %+v", at)
		}
		refused("a checkpoint at the replacement's entry under the leaked key", verifyA())
		if err := store.WriteTx(ctx, e.db, func(tx *ent.Tx) error {
			_, err := tx.ExecContext(ctx, "DELETE FROM audit_checkpoints WHERE id = $1", chainOf(at, e.a).ID)
			return err
		}); err != nil {
			t.Fatal(err)
		}
		if cps := signedBy(t, e, fresh.AuditSigner(), now.Add(2*time.Minute)); chainOf(cps, e.a) == nil || chainOf(cps, e.a).Seq != 4 {
			t.Fatalf("the checkpoint of the new key: %+v", cps)
		}
		if err := verifyA(); err != nil {
			t.Fatalf("chain a with the new key's checkpoint at the replacement's entry: %v", err)
		}
		// An export leaves out the checkpoints of the replaced root once the new key anchors the replacement, so
		// that it verifies with the new pin alone; the chain it carries is still checked entry by entry.
		var lines []string
		if err := audit.Export(ctx, e.db, e.a, trust, now, func(l []byte) error { lines = append(lines, string(l)); return nil }); err != nil {
			t.Fatal(err)
		}
		exported := strings.Join(lines, "\n") + "\n"
		if strings.Contains(exported, pki.KeyID(leaked.Cert)) {
			t.Fatal("the export holds a checkpoint of the replaced key")
		}
		if res, err := audit.VerifyExport(strings.NewReader(exported), pki.RootPin(plan.NewRoot())); err != nil || res.Entries == 0 {
			t.Fatalf("an export after the replacement with the new pin: %+v, %v", res, err)
		}
		if _, err := audit.VerifyExport(strings.NewReader(exported), pki.RootPin(old.Root())); err == nil {
			t.Fatal("an export after the replacement verified with the old pin")
		}
		record(t, e.db, login(e.a, "usr_1"))
		if cps := signedBy(t, e, leaked, now.Add(3*time.Minute)); chainOf(cps, e.a) == nil || chainOf(cps, e.a).Seq != 5 {
			t.Fatalf("the forged checkpoint: %+v", cps)
		}
		refused("a checkpoint after the replacement under the leaked key", verifyA())
	})
}

// freshCA initialises a CA for the audit tests and returns its sealer and the CA.
func freshCA(t *testing.T, e env, age time.Duration) (*secret.Sealer, *castore.CA) {
	t.Helper()
	raw := make([]byte, 32)
	_, _ = rand.Read(raw)
	kek, err := secret.NewKEK(raw)
	if err != nil {
		t.Fatal(err)
	}
	s, _ := secret.NewSealer(kek)
	if err := store.WriteTx(sys(t), e.db, func(tx *ent.Tx) error {
		return castore.InitCA(sys(t), tx, s, "rpmgr-teststor", time.Now().Add(-age))
	}); err != nil {
		t.Fatal(err)
	}
	ca, err := castore.LoadCA(sys(t), e.db, s, time.Now)
	if err != nil {
		t.Fatal(err)
	}
	return s, ca
}

// replace replaces the roots as the command does, recording the replacement in the chain of each org.
func replace(t *testing.T, e env, s *secret.Sealer, now time.Time, orgs ...string) *castore.CompromisePlan {
	t.Helper()
	plan, err := castore.PlanCompromisedRoot(sys(t), e.db.ReadClient().CAKey, s, now)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.WriteTx(sys(t), e.db, func(tx *ent.Tx) error {
		if _, err := plan.Apply(sys(t), tx); err != nil {
			return err
		}
		for _, org := range orgs {
			if _, err := audit.AnchorCompromise(sys(t), tx, org, plan.Replaced(), "test"); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	return plan
}

func trustOf(t *testing.T, e env) audit.Trust {
	t.Helper()
	signers, inters, roots, err := castore.SignerCertificates(sys(t), e.db, pki.PurposeAuditCheckpoint)
	if err != nil {
		t.Fatal(err)
	}
	return audit.Trust{Root: roots[0], Roots: roots, Intermediates: inters, Signers: signers}
}

// A root that an earlier rotation retired is ended by a later replacement too, and gets its cutoff: after
// R1 to R2, the drop of R1 and the replacement of R2, a checkpoint under R1 from before still verifies, one
// under the leaked R1 key after the replacement is refused, and nothing is left retired under a leaked key.
func TestVerifyChain_RetiredRootCompromisedToo(t *testing.T) {
	setup(t, func(t *testing.T, e env) {
		ctx := sys(t)
		now := time.Now()
		s, ca1 := freshCA(t, e, 100*24*time.Hour)
		leaked1 := ca1.AuditSigner()
		for range 3 {
			record(t, e.db, login(e.a, "usr_1"))
		}
		signedBy(t, e, leaked1, now.Add(-time.Hour))
		rp, err := castore.PlanNewRoot(ctx, e.db.ReadClient().CAKey, s, now)
		if err != nil {
			t.Fatal(err)
		}
		if err := store.WriteTx(ctx, e.db, func(tx *ent.Tx) error { _, err := rp.Apply(ctx, tx); return err }); err != nil {
			t.Fatal(err)
		}
		dp, err := castore.PlanDropRoot(ctx, e.db.ReadClient().CAKey, now.Add(time.Minute), castore.DropOptions{})
		if err != nil {
			t.Fatal(err)
		}
		if err := store.WriteTx(ctx, e.db, func(tx *ent.Tx) error { _, err := dp.Apply(ctx, tx); return err }); err != nil {
			t.Fatal(err)
		}
		plan := replace(t, e, s, now.Add(2*time.Minute), e.a)
		if len(plan.Replaced()) != 2 {
			t.Fatalf("the replacement ended %d roots, want the retired R1 and R2", len(plan.Replaced()))
		}
		if n := e.db.Client().CAKey.Query().CountX(ctx); n != 12 {
			t.Fatalf("%d CA keys", n)
		}
		trust := trustOf(t, e)
		verify := func() error {
			_, _, err := audit.VerifyChain(storetest.OrgCtx(t, e.a), e.db, e.a, trust)
			return err
		}
		if err := verify(); err != nil {
			t.Fatalf("the checkpoint under the retired root, from before: %v", err)
		}
		record(t, e.db, login(e.a, "usr_1"))
		signedBy(t, e, leaked1, now.Add(3*time.Minute))
		if err := verify(); err == nil || !strings.Contains(err.Error(), audit.ErrCompromisedRoot.Error()) {
			t.Fatalf("a checkpoint under the leaked retired root after the replacement: %v", err)
		}
	})
}

// The cutoff outlives the audit entry: retention removes the entry that records the replacement, and the
// checkpoints that count are still told from those that do not.
func TestVerifyChain_CompromiseCutoffSurvivesPrune(t *testing.T) {
	setup(t, func(t *testing.T, e env) {
		ctx := sys(t)
		now := time.Now()
		s, ca1 := freshCA(t, e, time.Hour)
		leaked := ca1.AuditSigner()
		for range 3 {
			record(t, e.db, login(e.a, "usr_1"))
		}
		signedBy(t, e, leaked, now)
		plan := replace(t, e, s, now, e.a)
		fresh, err := castore.LoadCA(ctx, e.db, s, time.Now)
		if err != nil {
			t.Fatal(err)
		}
		signedBy(t, e, fresh.AuditSigner(), now.Add(time.Minute)) // seq 4
		record(t, e.db, login(e.a, "usr_1"))
		signedBy(t, e, fresh.AuditSigner(), now.Add(2*time.Minute)) // seq 5
		trust := trustOf(t, e)
		verify := func() error {
			_, _, err := audit.VerifyChain(storetest.OrgCtx(t, e.a), e.db, e.a, trust)
			return err
		}
		if err := verify(); err != nil {
			t.Fatal(err)
		}
		var pruned int64
		if err := store.WriteTx(ctx, e.db, func(tx *ent.Tx) (err error) {
			pruned, err = audit.Prune(ctx, tx, e.a, time.Now().Add(time.Hour))
			return err
		}); err != nil || pruned < 4 {
			t.Fatalf("prune removed up to %d: %v", pruned, err)
		}
		if n := e.db.Client().AuditEntry.Query().Where(auditentry.Action(audit.ActionRootCompromised)).CountX(ctx); n != 0 {
			t.Fatalf("the entry of the replacement is still there (%d)", n)
		}
		if err := store.ReadTx(ctx, e.db, func(tx *ent.Tx, _ store.Revision) error {
			ct, err := trust.WithCompromises(ctx, tx)
			if err != nil || len(ct.Compromised) != 1 || ct.Compromised[0].Cutoff[e.a] != 4 || pki.PublicKeyHash(ct.Compromised[0].Root.RawSubjectPublicKeyInfo) != plan.Replaced()[0] {
				t.Fatalf("cutoffs after the prune: %+v, %v", ct.Compromised, err)
			}
			return nil
		}); err != nil {
			t.Fatal(err)
		}
		if err := verify(); err != nil {
			t.Fatalf("after retention removed the entry of the replacement: %v", err)
		}
		record(t, e.db, login(e.a, "usr_1"))
		signedBy(t, e, leaked, now.Add(3*time.Minute))
		if err := verify(); err == nil || !strings.Contains(err.Error(), audit.ErrCompromisedRoot.Error()) {
			t.Fatalf("a forged checkpoint after the entry was pruned: %v", err)
		}
	})
}

func execSQL(t *testing.T, e env, q string, args ...any) {
	t.Helper()
	if _, err := e.db.Writer.ExecContext(context.Background(), q, args...); err != nil {
		t.Fatal(err)
	}
}

// root_compromises is held to the audit log: a row edited to a later seq, to an earlier one, or deleted does not move
// the cutoff to where a checkpoint of the leaked key would pass. Raised or lowered it fails the verification as
// altered (the entry of the replacement is not at that seq), and deleted it leaves no cutoff, so every checkpoint
// under the replaced root is refused.
func TestVerifyChain_TamperedCutoffRow(t *testing.T) {
	for name, tc := range map[string]struct {
		tamper func(t *testing.T, e env)
		want   string
	}{
		"raised": {func(t *testing.T, e env) {
			execSQL(t, e, "UPDATE root_compromises SET seq = 1000 WHERE chain = $1", e.a)
		}, "table was altered"},
		"lowered": {func(t *testing.T, e env) { execSQL(t, e, "UPDATE root_compromises SET seq = 2 WHERE chain = $1", e.a) }, "table was altered"},
		"deleted": {func(t *testing.T, e env) { execSQL(t, e, "DELETE FROM root_compromises WHERE chain = $1", e.a) }, audit.ErrCompromisedRoot.Error()},
	} {
		t.Run(name, func(t *testing.T) {
			setup(t, func(t *testing.T, e env) {
				now := time.Now()
				s, ca1 := freshCA(t, e, time.Hour)
				leaked := ca1.AuditSigner()
				for range 3 {
					record(t, e.db, login(e.a, "usr_1"))
				}
				replace(t, e, s, now, e.a)
				record(t, e.db, login(e.a, "usr_1"))
				signedBy(t, e, leaked, now.Add(time.Minute)) // seq 5, after the replacement
				trust := trustOf(t, e)
				verify := func() error {
					_, _, err := audit.VerifyChain(storetest.OrgCtx(t, e.a), e.db, e.a, trust)
					return err
				}
				if err := verify(); err == nil || !strings.Contains(err.Error(), audit.ErrCompromisedRoot.Error()) {
					t.Fatalf("the premise: %v", err)
				}
				tc.tamper(t, e)
				if err := verify(); err == nil || !strings.Contains(err.Error(), tc.want) {
					t.Fatalf("after the row was edited: %v, want %q", err, tc.want)
				}
			})
		})
	}
}

// Two entries name the root, the real one and a later forged one with the row raised to it: the earlier seq wins,
// so a checkpoint of the leaked key between them is still refused.
func TestVerifyChain_TheEarliestEntryNamingTheRootWins(t *testing.T) {
	setup(t, func(t *testing.T, e env) {
		now := time.Now()
		s, ca1 := freshCA(t, e, time.Hour)
		leaked := ca1.AuditSigner()
		for range 3 {
			record(t, e.db, login(e.a, "usr_1"))
		}
		plan := replace(t, e, s, now, e.a) // entry 4
		record(t, e.db, login(e.a, "usr_1"))
		signedBy(t, e, leaked, now.Add(time.Minute)) // seq 5, between the two
		fake := record(t, e.db, audit.Entry{OrgID: e.a, ActorType: audit.ActorSystem, ActorID: "local-cli", Action: audit.ActionRootCompromised,
			TargetType: "ca", Result: audit.Success, Diff: audit.RootsDiff(plan.Replaced())}) // seq 6
		execSQL(t, e, "UPDATE root_compromises SET seq = $1 WHERE chain = $2", fake.Seq, e.a)
		_, _, err := audit.VerifyChain(storetest.OrgCtx(t, e.a), e.db, e.a, trustOf(t, e))
		if err == nil || !strings.Contains(err.Error(), audit.ErrCompromisedRoot.Error()) {
			t.Fatalf("a checkpoint of the leaked key before the forged entry: %v", err)
		}
	})
}

// A row that no entry backs fails the read: with the entry of the replacement gone, a row raised past every
// checkpoint is not taken as it stands.
func TestWithCompromises_ARowWithNoEntryFails(t *testing.T) {
	setup(t, func(t *testing.T, e env) {
		s, _ := freshCA(t, e, time.Hour)
		for range 3 {
			record(t, e.db, login(e.a, "usr_1"))
		}
		replace(t, e, s, time.Now(), e.a)
		execSQL(t, e, "DELETE FROM audit_log WHERE org_id = $1 AND action = $2", e.a, audit.ActionRootCompromised)
		execSQL(t, e, "UPDATE root_compromises SET seq = 1000 WHERE chain = $1", e.a)
		err := store.ReadTx(sys(t), e.db, func(tx *ent.Tx, _ store.Revision) error {
			_, err := trustOf(t, e).WithCompromises(sys(t), tx)
			return err
		})
		if err == nil || !strings.Contains(err.Error(), "table was altered") {
			t.Fatalf("WithCompromises with a row no entry backs: %v", err)
		}
	})
}

// Attack A (the review's): retention pruned the entry of the replacement; the writer appends a tampered entry, a
// checkpoint signed with the leaked key, and a fake entry of the replacement, and raises the row to it. The leaked
// checkpoint lies above the checkpoints of the new key, which it cannot raise.
func TestVerifyChain_AForgedCutoffAfterRetentionDoesNotAdmitTheLeakedKey(t *testing.T) {
	setup(t, func(t *testing.T, e env) {
		ctx := sys(t)
		now := time.Now()
		s, ca1 := freshCA(t, e, time.Hour)
		leaked := ca1.AuditSigner()
		for range 3 {
			record(t, e.db, login(e.a, "usr_1"))
		}
		signedBy(t, e, leaked, now)
		plan := replace(t, e, s, now, e.a)
		fresh, err := castore.LoadCA(ctx, e.db, s, time.Now)
		if err != nil {
			t.Fatal(err)
		}
		signedBy(t, e, fresh.AuditSigner(), now.Add(time.Minute)) // seq 4
		record(t, e.db, login(e.a, "usr_1"))
		signedBy(t, e, fresh.AuditSigner(), now.Add(2*time.Minute)) // seq 5
		if err := store.WriteTx(ctx, e.db, func(tx *ent.Tx) (err error) {
			_, err = audit.Prune(ctx, tx, e.a, time.Now().Add(time.Hour))
			return err
		}); err != nil {
			t.Fatal(err)
		}
		trust := trustOf(t, e)
		verify := func() error {
			_, _, err := audit.VerifyChain(storetest.OrgCtx(t, e.a), e.db, e.a, trust)
			return err
		}
		if err := verify(); err != nil {
			t.Fatal(err)
		}
		record(t, e.db, login(e.a, "usr_evil")) // seq 6
		signedBy(t, e, leaked, now.Add(3*time.Minute))
		fake := record(t, e.db, audit.Entry{OrgID: e.a, ActorType: audit.ActorSystem, ActorID: "local-cli", Action: audit.ActionRootCompromised,
			TargetType: "ca", Result: audit.Success, Diff: audit.RootsDiff(plan.Replaced())})
		execSQL(t, e, "UPDATE root_compromises SET seq = $1 WHERE chain = $2", fake.Seq, e.a)
		if err := verify(); err == nil {
			t.Fatal("a checkpoint of the leaked key after the replacement verifies")
		}
	})
}

// Attack B (the review's), as it can happen: an org created after the replacement has checkpoints of the new key
// only; a writer plants a fake entry of the replacement, a row for it and a checkpoint of the leaked key after the
// first new-key one. It lies above that checkpoint, so it is refused whatever the row says.
func TestVerifyChain_APlantedRowForAChainCreatedAfterTheReplacement(t *testing.T) {
	setup(t, func(t *testing.T, e env) {
		ctx := sys(t)
		now := time.Now()
		s, ca1 := freshCA(t, e, time.Hour)
		leaked := ca1.AuditSigner()
		record(t, e.db, login(e.a, "usr_1"))
		plan := replace(t, e, s, now, e.a) // org b is not anchored, as an org created later is not
		fresh, err := castore.LoadCA(ctx, e.db, s, time.Now)
		if err != nil {
			t.Fatal(err)
		}
		record(t, e.db, login(e.b, "usr_2"))
		signedBy(t, e, fresh.AuditSigner(), now.Add(time.Minute)) // the job's first checkpoint of b, seq 1
		record(t, e.db, login(e.b, "usr_evil"))
		signedBy(t, e, leaked, now.Add(2*time.Minute)) // seq 2, the leaked key's
		fake := record(t, e.db, audit.Entry{OrgID: e.b, ActorType: audit.ActorSystem, ActorID: "local-cli", Action: audit.ActionRootCompromised,
			TargetType: "ca", Result: audit.Success, Diff: audit.RootsDiff(plan.Replaced())})
		execSQL(t, e, "INSERT INTO root_compromises (id, chain, root_hash, seq, created_at) VALUES ($1, $2, $3, $4, $5)",
			ids.New("rcp"), e.b, plan.Replaced()[0], fake.Seq, time.Now().UTC())
		if _, _, err := audit.VerifyChain(storetest.OrgCtx(t, e.b), e.db, e.b, trustOf(t, e)); err == nil {
			t.Fatal("a checkpoint of the leaked key verifies in a chain with a planted row")
		}
	})
}

// Attack C (the review's): retention cut the chain on a checkpoint of the replaced root and an entry between it and
// the new key's anchor is altered. The online chain is broken, so the export takes no shortcut and does not verify
// with the new pin.
func TestExport_AnAlteredEntryBelowTheAnchorDoesNotExportClean(t *testing.T) {
	setup(t, func(t *testing.T, e env) {
		ctx := sys(t)
		now := time.Now()
		s, ca1 := freshCA(t, e, time.Hour)
		for range 2 {
			record(t, e.db, login(e.a, "usr_1"))
		}
		signedBy(t, e, ca1.AuditSigner(), now)
		record(t, e.db, login(e.a, "usr_1"))
		plan := replace(t, e, s, now, e.a)
		fresh, err := castore.LoadCA(ctx, e.db, s, time.Now)
		if err != nil {
			t.Fatal(err)
		}
		signedBy(t, e, fresh.AuditSigner(), now.Add(time.Minute))
		record(t, e.db, login(e.a, "usr_1"))
		signedBy(t, e, fresh.AuditSigner(), now.Add(2*time.Minute))
		execSQL(t, e, "DELETE FROM audit_log WHERE org_id = $1 AND seq <= 2", e.a)
		execSQL(t, e, "UPDATE audit_log SET actor_id = 'usr_evil' WHERE org_id = $1 AND seq = 3", e.a)
		trust := trustOf(t, e)
		if _, _, err := audit.VerifyChain(storetest.OrgCtx(t, e.a), e.db, e.a, trust); err == nil {
			t.Fatal("the premise: the online chain is broken")
		}
		var lines []string
		if err := audit.Export(ctx, e.db, e.a, trust, now, func(l []byte) error { lines = append(lines, string(l)); return nil }); err != nil {
			t.Fatal(err)
		}
		if _, err := audit.VerifyExport(strings.NewReader(strings.Join(lines, "\n")+"\n"), pki.RootPin(plan.NewRoot())); err == nil {
			t.Fatal("an export of a chain with an altered entry verified with the new pin")
		}
	})
}

// An export that spans a replacement and a retention cut starts after the new key's checkpoint at the replacement's
// entry, with that checkpoint as its start, and verifies with the new pin.
func TestExport_AfterAReplacementAndARetentionCut(t *testing.T) {
	setup(t, func(t *testing.T, e env) {
		ctx := sys(t)
		now := time.Now()
		s, ca1 := freshCA(t, e, time.Hour)
		for range 2 {
			record(t, e.db, login(e.a, "usr_1"))
		}
		signedBy(t, e, ca1.AuditSigner(), now) // seq 2, the checkpoint retention will anchor on
		record(t, e.db, login(e.a, "usr_1"))
		plan := replace(t, e, s, now, e.a) // entry 4
		fresh, err := castore.LoadCA(ctx, e.db, s, time.Now)
		if err != nil {
			t.Fatal(err)
		}
		signedBy(t, e, fresh.AuditSigner(), now.Add(time.Minute)) // seq 4
		record(t, e.db, login(e.a, "usr_1"))
		signedBy(t, e, fresh.AuditSigner(), now.Add(2*time.Minute)) // seq 5
		execSQL(t, e, "DELETE FROM audit_log WHERE org_id = $1 AND seq <= 2", e.a)
		trust := trustOf(t, e)
		var lines []string
		if err := audit.Export(ctx, e.db, e.a, trust, now, func(l []byte) error { lines = append(lines, string(l)); return nil }); err != nil {
			t.Fatal(err)
		}
		res, err := audit.VerifyExport(strings.NewReader(strings.Join(lines, "\n")+"\n"), pki.RootPin(plan.NewRoot()))
		if err != nil || res.FirstSeq != 5 || res.Entries != 1 || res.AnchoredSeq != 5 {
			t.Fatalf("the export after the cut: %+v, %v", res, err)
		}
	})
}

// A chain rewritten consistently before the replacement does not export clean: the checkpoint of the old key no
// longer matches the entry it names, so it is not left out, and the export fails with the new pin, though the
// new key's checkpoint was signed over the rewritten head.
func TestExport_ARewrittenChainDoesNotExportClean(t *testing.T) {
	setup(t, func(t *testing.T, e env) {
		ctx := sys(t)
		now := time.Now()
		s, ca1 := freshCA(t, e, time.Hour)
		for range 3 {
			record(t, e.db, login(e.a, "usr_1"))
		}
		signedBy(t, e, ca1.AuditSigner(), now) // seq 3
		e2 := entryAt(t, e, e.a, 2)
		e2.Action = "session.logout"
		h2 := audit.ChainHash(e2.PrevHash, e2)
		e3 := entryAt(t, e, e.a, 3)
		e3.PrevHash = h2
		h3 := audit.ChainHash(h2, e3)
		execSQL(t, e, "UPDATE audit_log SET action = $1, hash = $2 WHERE org_id = $3 AND seq = 2", e2.Action, h2, e.a)
		execSQL(t, e, "UPDATE audit_log SET prev_hash = $1, hash = $2 WHERE org_id = $3 AND seq = 3", h2, h3, e.a)
		execSQL(t, e, "UPDATE audit_heads SET hash = $1 WHERE chain = $2", h3, e.a)
		plan := replace(t, e, s, now, e.a)
		fresh, err := castore.LoadCA(ctx, e.db, s, time.Now)
		if err != nil {
			t.Fatal(err)
		}
		signedBy(t, e, fresh.AuditSigner(), now.Add(time.Minute))
		var lines []string
		if err := audit.Export(ctx, e.db, e.a, trustOf(t, e), now, func(l []byte) error { lines = append(lines, string(l)); return nil }); err != nil {
			t.Fatal(err)
		}
		if _, err := audit.VerifyExport(strings.NewReader(strings.Join(lines, "\n")+"\n"), pki.RootPin(plan.NewRoot())); err == nil {
			t.Fatal("a chain rewritten before the replacement exported clean")
		}
	})
}
