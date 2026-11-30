// SPDX-License-Identifier: Apache-2.0

package audit

import (
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"testing"
	"time"

	"github.com/felix-homelab/rpmgr/internal/pki"
)

// signerOf makes a root, an intermediate and an audit-checkpoint key under it.
func signerOf(t *testing.T, td string, now time.Time) (root, inter pki.KeyPair, signer pki.KeyPair) {
	t.Helper()
	root, err := pki.NewRoot(td, now)
	if err != nil {
		t.Fatal(err)
	}
	if inter, err = pki.NewIntermediate(root, now); err != nil {
		t.Fatal(err)
	}
	is, err := pki.NewIssuer(root.Cert, inter, func() time.Time { return now })
	if err != nil {
		t.Fatal(err)
	}
	key, err := pki.NewKey()
	if err != nil {
		t.Fatal(err)
	}
	cert, err := is.IssueSigner(&key.PublicKey, pki.PurposeAuditCheckpoint)
	if err != nil {
		t.Fatal(err)
	}
	return root, inter, pki.KeyPair{Cert: cert, Key: key}
}

func signed(t *testing.T, kp pki.KeyPair, c Checkpoint) Checkpoint {
	t.Helper()
	c.KeyID, c.Certificate = pki.KeyID(kp.Cert), kp.Cert.Raw
	d := sha256.Sum256(c.signed())
	sig, err := ecdsa.SignASN1(rand.Reader, kp.Key, d[:])
	if err != nil {
		t.Fatal(err)
	}
	c.Signature = sig
	return c
}

// An export that starts after the new key's checkpoint (retention cut the chain on a checkpoint of the replaced
// root) drops that checkpoint only if its signature verifies: one that does not stays, and the export then fails.
func TestWithoutReplaced_TheStartPathChecksTheSignature(t *testing.T) {
	now := time.Now()
	oldRoot, oldInter, oldSigner := signerOf(t, "rpmgr-teststor", now)
	newRoot, newInter, newSigner := signerOf(t, "rpmgr-teststor", now)
	trust := Trust{Root: newRoot.Cert, Roots: []*x509.Certificate{newRoot.Cert, oldRoot.Cert}, Intermediates: []*x509.Certificate{oldInter.Cert, newInter.Cert},
		Signers:     []*x509.Certificate{oldSigner.Cert, newSigner.Cert},
		Compromised: []Compromise{{Root: oldRoot.Cert, Cutoff: map[string]int64{"a": 4}}}}
	first := int64(3)
	hash := []byte("0123456789abcdef0123456789abcdef")
	anchor := signed(t, newSigner, Checkpoint{OrgID: "a", Seq: 4, HeadHash: hash, Time: now})
	entryHash := func(seq int64) ([]byte, bool) { return hash, seq == 4 }

	good := signed(t, oldSigner, Checkpoint{OrgID: "a", Seq: 2, HeadHash: []byte("x"), Time: now})
	out, start := trust.withoutReplaced([]Checkpoint{good, anchor}, "a", &first, entryHash)
	if start != 4 || len(out) != 1 || out[0].Seq != 4 {
		t.Fatalf("a checkpoint of the replaced root that verifies: start %d, %d left", start, len(out))
	}
	forged := good
	forged.Signature = []byte("forged")
	out, start = trust.withoutReplaced([]Checkpoint{forged, anchor}, "a", &first, entryHash)
	if len(out) != 2 {
		t.Fatalf("a checkpoint with a forged signature was dropped (start %d, %d left)", start, len(out))
	}
}
