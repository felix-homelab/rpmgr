// SPDX-License-Identifier: Apache-2.0

package schema

import (
	"time"

	"entgo.io/ent"
	"entgo.io/ent/dialect/entsql"
	"entgo.io/ent/schema"
	"entgo.io/ent/schema/edge"
	"entgo.io/ent/schema/field"
	"entgo.io/ent/schema/index"
)

// CAKey is one of the instance's CA and signing keys (docs/04-security.md, "CA hierarchy"): its
// certificate and its private key, envelope-encrypted under the KEK. Only the system scope reads or
// writes them.
type CAKey struct{ ent.Schema }

// Mixin makes CA keys system-only.
func (CAKey) Mixin() []ent.Mixin { return []ent.Mixin{SystemMixin{}} }

// Annotations name the table as docs/06-data-model.md does.
func (CAKey) Annotations() []schema.Annotation {
	return []schema.Annotation{entsql.Annotation{Table: "ca_keys"}}
}

// Fields of a CA key. key_enc is null for an offline root (Phase 2). Each kind has one active key;
// the CA refuses to load otherwise. (A partial unique index would say so, but PostgreSQL rewrites
// its predicate with casts, so the live schema would never equal the Ent schema.)
func (CAKey) Fields() []ent.Field {
	return []ent.Field{
		idField("cak"),
		field.Enum("kind").Values("root", "intermediate", "config_signing", "audit_checkpoint").Immutable(),
		field.String("algorithm").NotEmpty().Immutable(),
		field.Bytes("public_key").NotEmpty().Immutable(),
		// certificate is null for a next intermediate that waits for the signature of an offline root,
		// until its signed certificate is imported; not_before and not_after then hold the expected
		// validity and are replaced by the certificate's.
		field.Bytes("certificate").Optional(),
		// csr is the PEM request of such a key.
		field.Bytes("csr").Optional(),
		field.Bytes("key_enc").Optional().Nillable().Sensitive(),
		field.Time("not_before"),
		field.Time("not_after"),
		// status: a root in the overlap of a rotation is "overlap": still in the trust bundle, no longer
		// issuing (docs/04-security.md, "Root rotation"); the drop makes it retired. A key replaced as
		// compromised is "compromised", with its key wiped ("Root compromise").
		field.Enum("status").Values("next", "active", "retired", "overlap", "compromised"),
		// cross_certificate is the certificate the old root signed for this key during a root rotation:
		// the cross-certificate X on the new root's row, Y on the new intermediate's row.
		field.Bytes("cross_certificate").Optional(),
		// rotated_at is when a root entered the overlap, that is when issuing moved to the new root.
		field.Time("rotated_at").Optional().Nillable(),
		// drop_after is the earliest date the old root may be dropped, fixed when issuing moved: the overlap
		// of that moment, so that a later change of the leaf lifetime or the grace cannot shorten it.
		field.Time("drop_after").Optional().Nillable(),
		// was_offline is set on the old root when it enters the overlap: its key was not in the database. The
		// drop wipes the key, so this is what `ca status` tells an online new root from afterwards.
		field.Bool("was_offline").Optional().Nillable(),
	}
}

// IssuedCertificate records a leaf the CA issued (docs/04-security.md, "Revocation"): the source
// of revocation and Reauth decisions. Agent certificates belong to their org; controller node
// certificates have no org, so only the system scope sees them.
type IssuedCertificate struct{ ent.Schema }

// Annotations name the table as docs/06-data-model.md does.
func (IssuedCertificate) Annotations() []schema.Annotation {
	return []schema.Annotation{entsql.Annotation{Table: "issued_certificates"}}
}

// Fields of an issued certificate; the ID is the serial number in lower-case hexadecimal.
func (IssuedCertificate) Fields() []ent.Field {
	return []ent.Field{
		field.String("id").StorageKey("serial").NotEmpty().Immutable(),
		field.String("org_id").Optional().Nillable().Immutable(),
		field.Enum("subject_type").Values("connector", "gateway", "controller").Immutable(),
		field.String("subject_id").NotEmpty().Immutable(),
		field.String("spiffe_id").NotEmpty().Immutable(),
		field.String("pubkey_sha256").NotEmpty().Immutable(),
		field.Time("not_before").Immutable(),
		field.Time("not_after").Immutable(),
		field.Time("first_seen_at").Optional().Nillable(),
		field.Time("superseded_at").Optional().Nillable(),
		field.Time("revoked_at").Optional().Nillable(),
		field.String("revocation_reason").Default(""),
		// certificate is the DER the agent received, so a retried enrollment gets the same one.
		field.Bytes("certificate").Optional().Immutable(),
		// enrollment_token_id is the token an enrollment consumed for this certificate.
		field.String("enrollment_token_id").Optional().Nillable().Immutable(),
	}
}

// Edges of an issued certificate.
func (IssuedCertificate) Edges() []ent.Edge {
	return []ent.Edge{
		edge.To("enrollment_token", EnrollmentToken.Type).Field("enrollment_token_id").Unique().Immutable(),
	}
}

// Indexes find the certificates of a subject.
func (IssuedCertificate) Indexes() []ent.Index {
	return []ent.Index{index.Fields("subject_id"), index.Fields("enrollment_token_id")}
}

// Policy denies every query and mutation without a scope.
func (IssuedCertificate) Policy() ent.Policy { return scopePolicy() }

// Interceptors show an org scope only its own org's certificates.
func (IssuedCertificate) Interceptors() []ent.Interceptor {
	return []ent.Interceptor{filterInterceptor("org_id")}
}

// Hooks scope every mutation to the scope's org, as for org-owned tables; certificates without an
// org are changed only in the system scope.
func (IssuedCertificate) Hooks() []ent.Hook { return []ent.Hook{orgMutationHook} }

// RevokedIdentity records a revoked identity (docs/04-security.md, "Revocation"): every
// certificate of it is refused, also one issued later, and the deny-list names it until its last
// certificate expires.
type RevokedIdentity struct{ ent.Schema }

// Annotations name the table as docs/06-data-model.md does.
func (RevokedIdentity) Annotations() []schema.Annotation {
	return []schema.Annotation{entsql.Annotation{Table: "revoked_identities"}}
}

// Fields of a revoked identity; the ID is its SPIFFE ID.
func (RevokedIdentity) Fields() []ent.Field {
	return []ent.Field{
		field.String("id").StorageKey("spiffe_id").NotEmpty().Immutable(),
		field.String("org_id").Optional().Nillable().Immutable(),
		field.Enum("subject_type").Values("connector", "gateway", "controller").Immutable(),
		field.String("subject_id").NotEmpty().Immutable(),
		field.Time("revoked_at").Immutable(),
		field.String("reason").Default("").Immutable(),
		// not_after is the latest expiry of the identity's certificates; the deny-list keeps the
		// identity until then.
		field.Time("not_after"),
	}
}

// Policy denies every query and mutation without a scope.
func (RevokedIdentity) Policy() ent.Policy { return scopePolicy() }

// Interceptors show an org scope only its own org's identities.
func (RevokedIdentity) Interceptors() []ent.Interceptor {
	return []ent.Interceptor{filterInterceptor("org_id")}
}

// Hooks scope every mutation to the scope's org.
func (RevokedIdentity) Hooks() []ent.Hook { return []ent.Hook{orgMutationHook} }

// RootCompromise records, for a root replaced as compromised and for each audit chain, the seq of the audit
// entry that records the replacement (docs/04-security.md, "Root compromise"): a checkpoint that root vouches
// for counts only below it. The audit entry is the audited record; this row is its copy that audit retention
// never prunes, so the rule outlives the entry.
type RootCompromise struct{ ent.Schema }

// Annotations name the table as docs/06-data-model.md does.
func (RootCompromise) Annotations() []schema.Annotation {
	return []schema.Annotation{entsql.Annotation{Table: "root_compromises"}}
}

// Mixin makes root compromises usable in the system scope only.
func (RootCompromise) Mixin() []ent.Mixin { return []ent.Mixin{SystemMixin{}} }

// Fields of a root compromise; chain is an org ID or "instance", root_hash the SHA-256 of the root's public key.
func (RootCompromise) Fields() []ent.Field {
	return []ent.Field{
		idField("rcp"),
		field.String("chain").NotEmpty().Immutable(),
		field.String("root_hash").NotEmpty().Immutable(),
		field.Int64("seq").Positive().Immutable(),
		field.Time("created_at").Immutable().Default(time.Now),
	}
}

// Indexes: one cutoff per root and chain.
func (RootCompromise) Indexes() []ent.Index {
	return []ent.Index{index.Fields("chain", "root_hash").Unique()}
}

// Policy denies every query and mutation without a scope.
func (RootCompromise) Policy() ent.Policy { return scopePolicy() }

// RevokedSerial records a certificate revoked after the backup a restore came from, which the
// restored issued_certificates does not hold: the restore keeps it on the deny-list until it
// expires (docs/10-operations.md, "Backup and restore").
type RevokedSerial struct{ ent.Schema }

// Annotations name the table as docs/06-data-model.md does.
func (RevokedSerial) Annotations() []schema.Annotation {
	return []schema.Annotation{entsql.Annotation{Table: "revoked_serials"}}
}

// Fields of a revoked serial; the ID is the serial, lower-case hexadecimal.
func (RevokedSerial) Fields() []ent.Field {
	return []ent.Field{
		field.String("id").StorageKey("serial").NotEmpty().Immutable(),
		field.String("org_id").Optional().Nillable().Immutable(),
		field.Time("revoked_at").Immutable(),
		field.String("reason").Default("").Immutable(),
		field.Time("not_after").Immutable(),
	}
}

// Policy denies every query and mutation without a scope.
func (RevokedSerial) Policy() ent.Policy { return scopePolicy() }

// Interceptors show an org scope only its own org's serials.
func (RevokedSerial) Interceptors() []ent.Interceptor {
	return []ent.Interceptor{filterInterceptor("org_id")}
}

// Hooks scope every mutation to the scope's org.
func (RevokedSerial) Hooks() []ent.Hook { return []ent.Hook{orgMutationHook} }

// SecretMeta records which KEK version seals each envelope-encrypted column of a row, so that
// `rpmgr kek status` lists what a KEK rotation has not re-wrapped yet (docs/04-security.md,
// "Secrets at rest and in logs").
type SecretMeta struct{ ent.Schema }

// Mixin makes the records instance-level: every scope that seals a secret writes one.
func (SecretMeta) Mixin() []ent.Mixin { return []ent.Mixin{InstanceMixin{}} }

// Annotations name the table as docs/06-data-model.md does.
func (SecretMeta) Annotations() []schema.Annotation {
	return []schema.Annotation{entsql.Annotation{Table: "secrets_meta"}}
}

// Fields of a record.
func (SecretMeta) Fields() []ent.Field {
	return []ent.Field{
		field.String("table_name").NotEmpty().Immutable(),
		field.String("row_id").NotEmpty().Immutable(),
		field.String("column_name").NotEmpty().Immutable(),
		field.String("kek_version").NotEmpty(),
		field.Time("created_at").Immutable().Default(time.Now),
	}
}

// Indexes allow one record per sealed column of a row.
func (SecretMeta) Indexes() []ent.Index {
	return []ent.Index{index.Fields("table_name", "row_id", "column_name").Unique()}
}
